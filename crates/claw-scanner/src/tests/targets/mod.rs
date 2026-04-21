// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod classification;
mod detector_registry;
mod routing;

use super::support::{
    elf_samples::minimal_elf64_sample,
    macho_samples::minimal_macho_x86_64_sample,
    pe_samples::minimal_pe_sample,
    zip_builder::{TestZipEntry, build_test_zip_archive},
};
use crate::{
    app::pipeline::{ArtifactRequest, PreparedArtifact, identify_artifact, prepare_artifact},
    domain::{AnalysisTarget, AnalysisTargetKind, ArchiveKind, TargetPlatform},
};
use std::path::Path;

fn prepare_virtual_artifact(path: &str, bytes: &[u8]) -> PreparedArtifact {
    let request = ArtifactRequest::virtual_file(Path::new(path), bytes);
    let identity = identify_artifact(&request).expect("artifact identity");

    prepare_artifact(&request, identity).expect("prepared artifact")
}
