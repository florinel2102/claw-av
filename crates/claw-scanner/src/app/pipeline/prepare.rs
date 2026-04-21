// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::artifact::{ArtifactContent, ArtifactIdentity, ArtifactRequest, PreparedArtifact};
use crate::{
    Result,
    domain::{AnalysisTarget, ArchiveKind, ArchiveMetadata, ScriptKind},
    infra::{
        archive, elf,
        filesystem::{self, LoadedFileBytes},
        hashing, macho, pe, script,
    },
};
use tracing::debug;

pub(crate) fn identify_artifact(input: &ArtifactRequest<'_>) -> Result<ArtifactIdentity> {
    let sha256 = match input.content {
        ArtifactContent::FilesystemPath(path) => hashing::hash_file_sha256(path)?,
        ArtifactContent::Bytes(bytes) => hashing::hash_bytes_sha256(bytes),
    };

    Ok(ArtifactIdentity {
        file: input.file.clone(),
        source: input.source,
        sha256,
        script_kind: ScriptKind::from_extension(input.file.extension.as_deref()),
    })
}

pub(crate) fn prepare_artifact(
    input: &ArtifactRequest<'_>,
    identity: ArtifactIdentity,
) -> Result<PreparedArtifact> {
    let format_hints = detect_format_hints(&input.file.path, &input.content)?;
    let analysis_target = classify_analysis_target(&format_hints, identity.script_kind);
    let should_load_file_bytes = matches!(input.content, ArtifactContent::Bytes(_))
        || format_hints.archive_kind.is_some()
        || format_hints.has_elf_headers
        || format_hints.has_macho_headers
        || format_hints.has_pe_headers
        || identity.script_kind.is_some();

    let bytes = if should_load_file_bytes {
        Some(load_artifact_bytes(&input.content)?)
    } else {
        None
    };
    let file_bytes = bytes.as_deref();

    let elf_metadata = if format_hints.has_elf_headers {
        file_bytes.and_then(elf::parse_elf_metadata_bytes)
    } else {
        None
    };
    let macho_metadata = if format_hints.has_macho_headers {
        file_bytes.and_then(macho::parse_macho_metadata_bytes)
    } else {
        None
    };
    let pe_metadata = if format_hints.has_pe_headers {
        file_bytes.and_then(pe::parse_pe_metadata_bytes)
    } else {
        None
    };
    let script_text = if identity.script_kind.is_some() {
        file_bytes.map(script::decode_text_bytes)
    } else {
        None
    };
    let archive_metadata = match format_hints.archive_kind {
        Some(kind) => Some(build_archive_metadata(
            kind,
            &identity.file.path,
            file_bytes,
        )?),
        None => None,
    };

    debug!(
        path = %identity.file.path.display(),
        sha256 = %identity.sha256,
        source = ?identity.source,
        archive_metadata = ?archive_metadata,
        has_elf_headers = format_hints.has_elf_headers,
        has_macho_headers = format_hints.has_macho_headers,
        has_pe_headers = format_hints.has_pe_headers,
        analysis_target = ?analysis_target,
        loaded_file_bytes = bytes.is_some(),
        is_elf = elf_metadata.is_some(),
        is_macho = macho_metadata.is_some(),
        is_pe = pe_metadata.is_some(),
        script_kind = ?identity.script_kind,
        "prepared analysis artifact"
    );

    Ok(PreparedArtifact {
        file: identity.file,
        source: identity.source,
        sha256: identity.sha256,
        analysis_target,
        archive_metadata,
        script_kind: identity.script_kind,
        bytes,
        script_text,
        elf_metadata,
        macho_metadata,
        pe_metadata,
    })
}

fn load_artifact_bytes(content: &ArtifactContent<'_>) -> Result<LoadedFileBytes> {
    match content {
        ArtifactContent::FilesystemPath(path) => filesystem::read_file_bytes(path),
        ArtifactContent::Bytes(bytes) => Ok(LoadedFileBytes::Owned(bytes.to_vec())),
    }
}

fn classify_analysis_target(
    format_hints: &FormatHints,
    script_kind: Option<ScriptKind>,
) -> AnalysisTarget {
    if format_hints.archive_kind.is_some() {
        AnalysisTarget::archive()
    } else if format_hints.has_pe_headers {
        AnalysisTarget::portable_executable()
    } else if format_hints.has_elf_headers {
        AnalysisTarget::elf()
    } else if format_hints.has_macho_headers {
        AnalysisTarget::macho()
    } else if let Some(script_kind) = script_kind {
        AnalysisTarget::script(script_kind)
    } else {
        AnalysisTarget::default()
    }
}

fn detect_format_hints(
    path: &std::path::Path,
    content: &ArtifactContent<'_>,
) -> Result<FormatHints> {
    match content {
        ArtifactContent::FilesystemPath(path) => Ok(FormatHints {
            archive_kind: archive::detect_kind_from_path(path),
            has_elf_headers: elf::has_elf_headers(path)?,
            has_macho_headers: macho::has_macho_headers(path)?,
            has_pe_headers: pe::has_pe_headers(path)?,
        }),
        ArtifactContent::Bytes(bytes) => Ok(FormatHints {
            archive_kind: archive::detect_kind(path, bytes),
            has_elf_headers: has_elf_headers_bytes(bytes),
            has_macho_headers: has_macho_headers_bytes(bytes),
            has_pe_headers: has_pe_headers_bytes(bytes),
        }),
    }
}

fn map_archive_kind(kind: archive::ArchiveKind) -> ArchiveKind {
    match kind {
        archive::ArchiveKind::Zip => ArchiveKind::Zip,
    }
}

fn build_archive_metadata(
    archive_kind: archive::ArchiveKind,
    path: &std::path::Path,
    file_bytes: Option<&[u8]>,
) -> Result<ArchiveMetadata> {
    let bytes = file_bytes.expect("archive targets should load file bytes before parsing entries");
    let entries = archive::parse_entries(archive_kind, path, bytes)?;
    let encrypted_entry_count = entries
        .iter()
        .filter(|entry| {
            entry
                .skip_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("password-protected"))
        })
        .count();

    Ok(ArchiveMetadata::new(
        map_archive_kind(archive_kind),
        entries.len(),
        encrypted_entry_count,
    ))
}

fn has_elf_headers_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x7f, b'E', b'L', b'F'])
}

fn has_macho_headers_bytes(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..4) else {
        return false;
    };
    let magic = [header[0], header[1], header[2], header[3]];
    let big_endian = u32::from_be_bytes(magic);
    let little_endian = u32::from_le_bytes(magic);

    matches!(
        big_endian,
        0xfeedface | 0xfeedfacf | 0xcafebabe | 0xcafebabf
    ) || matches!(
        little_endian,
        0xfeedface | 0xfeedfacf | 0xcafebabe | 0xcafebabf
    )
}

fn has_pe_headers_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || !bytes.starts_with(b"MZ") {
        return false;
    }

    let Some(offset_bytes) = bytes.get(0x3c..0x40) else {
        return false;
    };
    let pe_offset = u32::from_le_bytes([
        offset_bytes[0],
        offset_bytes[1],
        offset_bytes[2],
        offset_bytes[3],
    ]) as usize;

    bytes.get(pe_offset..pe_offset + 4) == Some(&b"PE\0\0"[..])
}

struct FormatHints {
    archive_kind: Option<archive::ArchiveKind>,
    has_elf_headers: bool,
    has_macho_headers: bool,
    has_pe_headers: bool,
}
