// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    BatchScanReport, DetectionFamily, Evidence, FileContext, Finding, FindingAttribution,
    ScanReport, ScanTargetReport, Severity,
};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

pub(crate) fn expect_directory_report(report: ScanTargetReport) -> BatchScanReport {
    match report {
        ScanTargetReport::Directory(batch) => batch,
        ScanTargetReport::SingleFile(_) => panic!("expected directory report"),
    }
}

pub(crate) fn report_with_score(score: u32) -> ScanReport {
    synthetic_report("/tmp/threshold.bin", score)
}

pub(crate) fn synthetic_batch_finding(score: u32) -> Finding {
    Finding::new(
        "synthetic_archive_finding",
        "Synthetic archive finding",
        Severity::Medium,
        "tests.archive",
        "Synthetic batch-level finding used to validate archive reporting.",
        score,
    )
    .with_attribution(FindingAttribution::heuristic_container(Some(
        DetectionFamily::Archive,
    )))
    .with_evidence(vec![
        Evidence::heuristic("Synthetic archive finding for terminal and summary coverage")
            .with_detail("scope", "archive"),
    ])
}

pub(crate) fn synthetic_report(path: &str, score: u32) -> ScanReport {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("synthetic.bin");
    let findings = if score == 0 {
        Vec::new()
    } else {
        vec![Finding::new(
            "threshold_test",
            "Threshold test",
            Severity::Medium,
            "tests.threshold",
            "Synthetic finding used to validate scoring thresholds.",
            score,
        )]
    };

    ScanReport::from_parts(
        FileContext {
            name: file_name.to_owned(),
            path: PathBuf::from(path),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("threshold"),
        findings,
    )
}

pub(crate) fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).expect("canonical path")
}

pub(crate) fn utf16le_with_bom(content: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in content.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }

    bytes
}

pub(crate) fn fixture_path(relative: &str) -> PathBuf {
    workspace_root().join("tests/fixtures").join(relative)
}

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}
