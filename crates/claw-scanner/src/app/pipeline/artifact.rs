// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{
        AnalysisTarget, ArchiveMetadata, ElfMetadata, FileContext, MachoMetadata, PeMetadata,
        ScriptKind,
    },
    infra::filesystem::{self, LoadedFileBytes},
};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArtifactSource {
    Filesystem,
    ArchiveEntry,
}

pub(crate) enum ArtifactContent<'a> {
    FilesystemPath(&'a Path),
    Bytes(&'a [u8]),
}

pub(crate) struct ArtifactRequest<'a> {
    pub file: FileContext,
    pub source: ArtifactSource,
    pub content: ArtifactContent<'a>,
}

impl<'a> ArtifactRequest<'a> {
    pub(crate) fn filesystem_candidate(candidate: &'a filesystem::ScanCandidate) -> Self {
        Self {
            file: filesystem::build_file_context(&candidate.path, &candidate.metadata),
            source: ArtifactSource::Filesystem,
            content: ArtifactContent::FilesystemPath(&candidate.path),
        }
    }

    pub(crate) fn virtual_file(path: &'a Path, bytes: &'a [u8]) -> Self {
        Self {
            file: filesystem::build_virtual_file_context(path, bytes.len() as u64),
            source: ArtifactSource::ArchiveEntry,
            content: ArtifactContent::Bytes(bytes),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ArtifactIdentity {
    pub file: FileContext,
    pub source: ArtifactSource,
    pub sha256: String,
    pub script_kind: Option<ScriptKind>,
}

#[derive(Debug)]
pub(crate) struct PreparedArtifact {
    pub file: FileContext,
    pub source: ArtifactSource,
    pub sha256: String,
    pub analysis_target: AnalysisTarget,
    pub archive_metadata: Option<ArchiveMetadata>,
    pub script_kind: Option<ScriptKind>,
    pub bytes: Option<LoadedFileBytes>,
    pub script_text: Option<String>,
    pub elf_metadata: Option<ElfMetadata>,
    pub macho_metadata: Option<MachoMetadata>,
    pub pe_metadata: Option<PeMetadata>,
}
