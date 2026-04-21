// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn classifies_portable_executable_targets() {
    let artifact = prepare_virtual_artifact("payload.exe", &minimal_pe_sample());

    assert_eq!(
        artifact.analysis_target,
        AnalysisTarget::portable_executable()
    );
}

#[test]
fn classifies_archive_targets() {
    let artifact = prepare_virtual_artifact(
        "payload.zip",
        &build_test_zip_archive(&[TestZipEntry::stored("payload.txt", b"hello")]),
    );

    assert_eq!(artifact.analysis_target, AnalysisTarget::archive());
    let archive_metadata = artifact.archive_metadata.expect("archive metadata");

    assert_eq!(archive_metadata.kind, ArchiveKind::Zip);
    assert_eq!(archive_metadata.entry_count, 1);
    assert_eq!(archive_metadata.encrypted_entry_count, 0);
}

#[test]
fn classifies_elf_targets() {
    let artifact = prepare_virtual_artifact("payload.bin", &minimal_elf64_sample());

    assert_eq!(artifact.analysis_target, AnalysisTarget::elf());
}

#[test]
fn classifies_macho_targets() {
    let artifact = prepare_virtual_artifact("payload.bin", &minimal_macho_x86_64_sample());

    assert_eq!(artifact.analysis_target, AnalysisTarget::macho());
}

#[test]
fn classifies_script_targets_from_extension_when_no_native_binary_headers_exist() {
    let artifact = prepare_virtual_artifact("payload.ps1", b"Write-Host 'hello'");

    assert_eq!(
        artifact.analysis_target,
        AnalysisTarget::new(AnalysisTargetKind::Script, TargetPlatform::CrossPlatform)
    );
}

#[test]
fn prefers_binary_headers_over_script_extension_for_target_classification() {
    let artifact = prepare_virtual_artifact("payload.ps1", &minimal_pe_sample());

    assert_eq!(
        artifact.analysis_target,
        AnalysisTarget::portable_executable()
    );
}

#[test]
fn leaves_unknown_targets_unclassified_when_no_supported_hints_exist() {
    let artifact = prepare_virtual_artifact("payload.bin", b"plain text");

    assert_eq!(artifact.analysis_target, AnalysisTarget::default());
    assert_eq!(artifact.archive_metadata, None);
}
