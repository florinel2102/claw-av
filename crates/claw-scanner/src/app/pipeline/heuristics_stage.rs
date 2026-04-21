// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{PreparedArtifact, ScanResources, detection_context};
use crate::{Result, detectors::run_heuristic_detectors, domain::Finding};

pub(crate) fn run(
    artifact: &PreparedArtifact,
    resources: ScanResources<'_>,
) -> Result<Vec<Finding>> {
    let context = detection_context(artifact, resources);

    run_heuristic_detectors(&context)
}
