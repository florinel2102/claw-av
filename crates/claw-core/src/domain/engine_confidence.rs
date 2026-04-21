// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{DetectionEngine, DetectionFamily, Finding, FindingSemanticRole};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineConfidenceTopic {
    PackerLikeLayout,
    ScriptStager,
    ScriptDownloaderChain,
    ScriptExfiltration,
    SuspiciousLoaderBehavior,
    ArchiveAnalysisObstacle,
    ArchiveCoverageGap,
}

impl fmt::Display for EngineConfidenceTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::PackerLikeLayout => "PACKER-LIKE LAYOUT",
            Self::ScriptStager => "SCRIPT STAGER",
            Self::ScriptDownloaderChain => "SCRIPT DOWNLOADER CHAIN",
            Self::ScriptExfiltration => "SCRIPT EXFILTRATION",
            Self::SuspiciousLoaderBehavior => "SUSPICIOUS LOADER BEHAVIOR",
            Self::ArchiveAnalysisObstacle => "ARCHIVE ANALYSIS OBSTACLE",
            Self::ArchiveCoverageGap => "ARCHIVE COVERAGE GAP",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl fmt::Display for ConfidenceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineConfidence {
    pub engine: DetectionEngine,
    pub topic: EngineConfidenceTopic,
    pub family: DetectionFamily,
    pub confidence: ConfidenceLevel,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_findings: Vec<String>,
}

impl EngineConfidence {
    pub fn derive(findings: &[Finding]) -> Vec<Self> {
        let mut confidence = Vec::new();

        if let Some(entry) = derive_packer_confidence(findings, DetectionFamily::PortableExecutable)
        {
            confidence.push(entry);
        }
        if let Some(entry) = derive_packer_confidence(findings, DetectionFamily::Elf) {
            confidence.push(entry);
        }
        if let Some(entry) = derive_packer_confidence(findings, DetectionFamily::Macho) {
            confidence.push(entry);
        }
        let script_downloader = derive_script_downloader_confidence(findings);
        if let Some(entry) = &script_downloader {
            confidence.push(entry.clone());
        }
        if let Some(entry) = derive_script_stager_confidence(findings, script_downloader.is_some())
        {
            confidence.push(entry);
        }
        if let Some(entry) = derive_script_exfiltration_confidence(findings) {
            confidence.push(entry);
        }
        if let Some(entry) = derive_suspicious_loader_confidence(findings) {
            confidence.push(entry);
        }
        if let Some(entry) = derive_archive_analysis_obstacle_confidence(findings) {
            confidence.push(entry);
        }
        if let Some(entry) = derive_archive_coverage_gap_confidence(findings) {
            confidence.push(entry);
        }

        confidence
    }
}

fn derive_packer_confidence(
    findings: &[Finding],
    family: DetectionFamily,
) -> Option<EngineConfidence> {
    let signals = packer_signal_table(family);

    let mut matched_findings = Vec::new();
    let mut weighted_score = 0u32;

    for &(finding_id, weight) in signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
        }
    }

    let confidence = match weighted_score {
        0..=3 => return None,
        4..=5 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::High,
    };

    let family_label = match family {
        DetectionFamily::PortableExecutable => "PE",
        DetectionFamily::Elf => "ELF",
        DetectionFamily::Macho => "Mach-O",
        _ => return None,
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::PackerLikeLayout,
        family,
        confidence,
        reason: format!(
            "Heuristic findings indicate {confidence} confidence in a packer-like {family_label} layout based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn packer_signal_table(family: DetectionFamily) -> &'static [(&'static str, u32)] {
    match family {
        DetectionFamily::PortableExecutable => &[
            ("pe_abnormal_section_names", 3),
            ("pe_rwx_sections", 3),
            ("pe_high_entropy_sections", 2),
            ("pe_suspicious_entry_point_location", 2),
            ("pe_overlay_data", 1),
            ("pe_unusual_section_layouts", 1),
        ],
        DetectionFamily::Elf => &[
            ("elf_packer_like_layout", 4),
            ("elf_rwx_segments", 3),
            ("elf_suspicious_entry_point_location", 2),
            ("elf_missing_section_headers", 1),
        ],
        DetectionFamily::Macho => &[
            ("macho_packer_like_layout", 4),
            ("macho_rwx_segments", 3),
            ("macho_suspicious_entry_point_location", 2),
        ],
        _ => &[],
    }
}

fn derive_script_stager_confidence(
    findings: &[Finding],
    prefer_specific_downloader_summary: bool,
) -> Option<EngineConfidence> {
    if prefer_specific_downloader_summary {
        return None;
    }

    let primary_signals = script_stager_primary_signal_table();
    let supporting_signals = script_stager_supporting_signal_table();

    let mut matched_findings = Vec::new();
    let mut weighted_score = 0u32;
    let mut matched_primary = false;

    for &(finding_id, weight) in primary_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
            matched_primary = true;
        }
    }

    if !matched_primary {
        return None;
    }

    for &(finding_id, weight) in supporting_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
        }
    }

    let confidence = match weighted_score {
        0..=3 => return None,
        4..=6 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::High,
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::ScriptStager,
        family: DetectionFamily::Script,
        confidence,
        reason: format!(
            "Heuristic findings indicate {confidence} confidence in a staged script execution chain based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn derive_script_downloader_confidence(findings: &[Finding]) -> Option<EngineConfidence> {
    let primary_signals = script_downloader_primary_signal_table();
    let supporting_signals = script_downloader_supporting_signal_table();

    let mut matched_findings = Vec::new();
    let mut weighted_score = 0u32;
    let mut matched_primary = false;
    let mut matched_supporting = false;

    for &(finding_id, weight) in primary_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
            matched_primary = true;
        }
    }

    if !matched_primary {
        return None;
    }

    for &(finding_id, weight) in supporting_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
            matched_supporting = true;
        }
    }

    if !matched_supporting {
        return None;
    }

    let confidence = match weighted_score {
        0..=4 => return None,
        5..=6 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::High,
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::ScriptDownloaderChain,
        family: DetectionFamily::Script,
        confidence,
        reason: format!(
            "Heuristic findings indicate {confidence} confidence in a script downloader chain based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn derive_script_exfiltration_confidence(findings: &[Finding]) -> Option<EngineConfidence> {
    let signals = script_exfiltration_signal_table();

    let mut matched_findings = Vec::new();
    let mut weighted_score = 0u32;

    for &(finding_id, weight) in signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
        }
    }

    let confidence = match weighted_score {
        0..=3 => return None,
        4..=5 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::High,
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::ScriptExfiltration,
        family: DetectionFamily::Script,
        confidence,
        reason: format!(
            "Heuristic findings indicate {confidence} confidence in script-based data exfiltration behavior based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn derive_suspicious_loader_confidence(findings: &[Finding]) -> Option<EngineConfidence> {
    let primary_signals = script_loader_primary_signal_table();
    let supporting_signals = script_loader_supporting_signal_table();

    let mut matched_findings = Vec::new();
    let mut weighted_score = 0u32;
    let mut matched_primary = false;
    let mut matched_supporting = false;

    for &(finding_id, weight) in primary_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
            matched_primary = true;
        }
    }

    for &(finding_id, weight) in supporting_signals {
        if findings.iter().any(|finding| finding.id == finding_id) {
            matched_findings.push(String::from(finding_id));
            weighted_score += weight;
            matched_supporting = true;
        }
    }

    if !matched_primary || !matched_supporting {
        return None;
    }

    let confidence = match weighted_score {
        0..=5 => return None,
        6..=7 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::High,
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::SuspiciousLoaderBehavior,
        family: DetectionFamily::Script,
        confidence,
        reason: format!(
            "Heuristic findings indicate {confidence} confidence in suspicious script loader behavior based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn script_stager_primary_signal_table() -> &'static [(&'static str, u32)] {
    &[
        ("script_powershell_download_execute", 4),
        ("script_javascript_download_execute", 4),
        ("script_vbscript_download_execute", 4),
        ("script_shell_remote_pipe_execute", 4),
        ("script_shell_temp_executable_drop", 4),
    ]
}

fn script_stager_supporting_signal_table() -> &'static [(&'static str, u32)] {
    &[
        ("script_powershell_encoded_command", 2),
        ("script_powershell_lolbins", 2),
        ("script_powershell_obfuscation", 2),
        ("script_powershell_base64_blob", 1),
        ("script_javascript_wsh_automation", 2),
        ("script_vbscript_wsh_automation", 2),
        ("script_obfuscation_markers", 1),
    ]
}

fn script_exfiltration_signal_table() -> &'static [(&'static str, u32)] {
    &[
        ("script_nodejs_sensitive_data_exfiltration", 4),
        ("script_obfuscation_markers", 1),
    ]
}

fn script_downloader_primary_signal_table() -> &'static [(&'static str, u32)] {
    script_stager_primary_signal_table()
}

fn script_downloader_supporting_signal_table() -> &'static [(&'static str, u32)] {
    &[
        ("script_javascript_wsh_automation", 2),
        ("script_vbscript_wsh_automation", 2),
        ("script_powershell_lolbins", 2),
    ]
}

fn script_loader_primary_signal_table() -> &'static [(&'static str, u32)] {
    script_stager_primary_signal_table()
}

fn script_loader_supporting_signal_table() -> &'static [(&'static str, u32)] {
    &[
        ("script_powershell_encoded_command", 2),
        ("script_powershell_lolbins", 2),
        ("script_powershell_obfuscation", 2),
        ("script_powershell_base64_blob", 1),
        ("script_javascript_wsh_automation", 1),
        ("script_vbscript_wsh_automation", 1),
        ("script_obfuscation_markers", 1),
    ]
}

fn derive_archive_analysis_obstacle_confidence(findings: &[Finding]) -> Option<EngineConfidence> {
    let matched_findings =
        collect_archive_findings_by_role(findings, FindingSemanticRole::AnalysisObstacle);
    if matched_findings.is_empty() {
        return None;
    }

    let confidence = if matched_findings.len() >= 2 {
        ConfidenceLevel::High
    } else {
        ConfidenceLevel::Medium
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::ArchiveAnalysisObstacle,
        family: DetectionFamily::Archive,
        confidence,
        reason: format!(
            "Archive findings indicate {confidence} confidence in analysis obstacles, not direct malware evidence, based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn derive_archive_coverage_gap_confidence(findings: &[Finding]) -> Option<EngineConfidence> {
    let matched_findings =
        collect_archive_findings_by_role(findings, FindingSemanticRole::CoverageNote);
    if matched_findings.is_empty() {
        return None;
    }

    let confidence = if matched_findings.len() >= 2 {
        ConfidenceLevel::High
    } else {
        ConfidenceLevel::Medium
    };

    Some(EngineConfidence {
        engine: DetectionEngine::Heuristic,
        topic: EngineConfidenceTopic::ArchiveCoverageGap,
        family: DetectionFamily::Archive,
        confidence,
        reason: format!(
            "Archive findings indicate {confidence} confidence in reduced inspection coverage, not direct malware evidence, based on: {}.",
            matched_findings.join(", ")
        ),
        matched_findings,
    })
}

fn collect_archive_findings_by_role(
    findings: &[Finding],
    semantic_role: FindingSemanticRole,
) -> Vec<String> {
    findings
        .iter()
        .filter(|finding| finding.attribution.family == Some(DetectionFamily::Archive))
        .filter(|finding| finding.semantic_role == Some(semantic_role))
        .map(|finding| finding.id.clone())
        .collect()
}
