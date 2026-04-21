// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};
use chrono::Utc;

const MIN_REASONABLE_PE_TIMESTAMP: u32 = 788_918_400; // 1995-01-01 00:00:00 UTC
const FUTURE_SKEW_ALLOWANCE_SECS: u64 = 30 * 24 * 60 * 60;

pub(crate) struct SuspiciousPeCompileTimestampDetector;

impl Detector for SuspiciousPeCompileTimestampDetector {
    fn id(&self) -> &'static str {
        "pe.compile_timestamps"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let Some((reason, assessment)) = suspicious_timestamp_reason(metadata.timestamp) else {
            return Ok(Vec::new());
        };

        Ok(vec![
            Finding::new(
                "pe_suspicious_compile_timestamp",
                "Suspicious PE compile timestamp",
                Severity::Low,
                self.id(),
                reason,
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic(
                    "The PE COFF compile timestamp falls outside normal expectations",
                )
                .with_detail("timestamp_hex", format!("0x{:08x}", metadata.timestamp))
                .with_detail("timestamp_unix", metadata.timestamp.to_string())
                .with_detail("assessment", assessment),
            ]),
        ])
    }
}

fn suspicious_timestamp_reason(timestamp: u32) -> Option<(String, &'static str)> {
    if timestamp == 0 {
        return Some((
            String::from(
                "The PE COFF timestamp is 0x00000000, which is a common placeholder or stripped value rather than a realistic compile time.",
            ),
            "zero_placeholder",
        ));
    }

    if timestamp < MIN_REASONABLE_PE_TIMESTAMP {
        return Some((
            format!(
                "The PE COFF timestamp 0x{timestamp:08x} predates January 1, 1995, which is unusually old for typical PE samples and can indicate a forged or recycled timestamp."
            ),
            "unusually_old",
        ));
    }

    let now = current_unix_timestamp()?;
    if u64::from(timestamp) > now.saturating_add(FUTURE_SKEW_ALLOWANCE_SECS) {
        return Some((
            format!(
                "The PE COFF timestamp 0x{timestamp:08x} is more than 30 days ahead of the current scan time, which suggests a forged or corrupt timestamp."
            ),
            "future_skew",
        ));
    }

    None
}

fn current_unix_timestamp() -> Option<u64> {
    u64::try_from(Utc::now().timestamp()).ok()
}
