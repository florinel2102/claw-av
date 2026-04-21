// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod archive;
mod context;
mod detector;
mod elf;
mod empty_file;
mod ioc_hash;
mod macho;
mod parse_source;
mod pe;
pub(crate) mod script;
mod yara_matches;

use crate::{Result, domain::Finding};
use claw_core::api::ScanProfile;

use archive::{ArchiveEncryptedEntriesDetector, ArchiveHighEntryCountDetector};
pub(crate) use context::DetectionContext;
pub(crate) use detector::Detector;
use elf::{
    ElfHeadersDetector, ElfParseSourceDetector, MissingElfSectionHeadersDetector,
    PackerLikeElfLayoutDetector, RwxElfSegmentsDetector, SuspiciousElfEntryPointLocationDetector,
    SuspiciousElfNeededLibrariesDetector, UnusualElfInterpreterDetector,
};
use empty_file::EmptyFileDetector;
use ioc_hash::IocHashDetector;
use macho::{
    InconsistentMachoObjectLayoutDetector, MachoHeadersDetector, MachoParseSourceDetector,
    PackerLikeMachoLayoutDetector, RwxMachoSegmentsDetector,
    SuspiciousMachoEntryPointLocationDetector, UnusualMachoDylibsDetector,
};
use pe::{
    AbnormalPeSectionsDetector, HighEntropyPeSectionsDetector, MalformedPeHeadersDetector,
    PeHeadersDetector, PeImportByOrdinalDetector, PeOverlayDataDetector, PeParseSourceDetector,
    PeVersionInfoQualityDetector, RwxPeSectionsDetector, SuspiciousPeCompileTimestampDetector,
    SuspiciousPeEntryPointLocationDetector, SuspiciousPeImportsDetector,
    SuspiciousPeSectionPermissionsDetector, UnusualPeSectionLayoutsDetector,
};
use script::{
    ScriptFileTypeDetector, ScriptObfuscationDetector, SuspiciousJavaScriptDetector,
    SuspiciousNodeJsDetector, SuspiciousPowerShellDetector, SuspiciousShellDetector,
    SuspiciousVbScriptDetector,
};
use yara_matches::YaraMatchesDetector;

static ARCHIVE_ENCRYPTED_ENTRIES_DETECTOR: ArchiveEncryptedEntriesDetector =
    ArchiveEncryptedEntriesDetector;
static ARCHIVE_HIGH_ENTRY_COUNT_DETECTOR: ArchiveHighEntryCountDetector =
    ArchiveHighEntryCountDetector;
static EMPTY_FILE_DETECTOR: EmptyFileDetector = EmptyFileDetector;
static ELF_HEADERS_DETECTOR: ElfHeadersDetector = ElfHeadersDetector;
static ELF_INTERPRETER_UNUSUAL_DETECTOR: UnusualElfInterpreterDetector =
    UnusualElfInterpreterDetector;
static ELF_MISSING_SECTION_HEADERS_DETECTOR: MissingElfSectionHeadersDetector =
    MissingElfSectionHeadersDetector;
static ELF_PACKER_LIKE_LAYOUT_DETECTOR: PackerLikeElfLayoutDetector = PackerLikeElfLayoutDetector;
static ELF_PARSE_SOURCE_DETECTOR: ElfParseSourceDetector = ElfParseSourceDetector;
static ELF_RWX_SEGMENTS_DETECTOR: RwxElfSegmentsDetector = RwxElfSegmentsDetector;
static ELF_ENTRY_POINT_LOCATION_DETECTOR: SuspiciousElfEntryPointLocationDetector =
    SuspiciousElfEntryPointLocationDetector;
static ELF_SUSPICIOUS_NEEDED_LIBRARIES_DETECTOR: SuspiciousElfNeededLibrariesDetector =
    SuspiciousElfNeededLibrariesDetector;
static IOC_HASH_DETECTOR: IocHashDetector = IocHashDetector;
static MACHO_HEADERS_DETECTOR: MachoHeadersDetector = MachoHeadersDetector;
static MACHO_OBJECT_LAYOUT_INCONSISTENCY_DETECTOR: InconsistentMachoObjectLayoutDetector =
    InconsistentMachoObjectLayoutDetector;
static MACHO_PARSE_SOURCE_DETECTOR: MachoParseSourceDetector = MachoParseSourceDetector;
static MACHO_RWX_SEGMENTS_DETECTOR: RwxMachoSegmentsDetector = RwxMachoSegmentsDetector;
static MACHO_ENTRY_POINT_LOCATION_DETECTOR: SuspiciousMachoEntryPointLocationDetector =
    SuspiciousMachoEntryPointLocationDetector;
static MACHO_UNUSUAL_DYLIBS_DETECTOR: UnusualMachoDylibsDetector = UnusualMachoDylibsDetector;
static MACHO_PACKER_LIKE_LAYOUT_DETECTOR: PackerLikeMachoLayoutDetector =
    PackerLikeMachoLayoutDetector;
static PE_ABNORMAL_SECTIONS_DETECTOR: AbnormalPeSectionsDetector = AbnormalPeSectionsDetector;
static PE_COMPILE_TIMESTAMPS_DETECTOR: SuspiciousPeCompileTimestampDetector =
    SuspiciousPeCompileTimestampDetector;
static PE_ENTRY_POINT_LOCATION_DETECTOR: SuspiciousPeEntryPointLocationDetector =
    SuspiciousPeEntryPointLocationDetector;
static PE_HIGH_ENTROPY_SECTIONS_DETECTOR: HighEntropyPeSectionsDetector =
    HighEntropyPeSectionsDetector;
static PE_HEADERS_DETECTOR: PeHeadersDetector = PeHeadersDetector;
static PE_IMPORT_BY_ORDINAL_DETECTOR: PeImportByOrdinalDetector = PeImportByOrdinalDetector;
static PE_MALFORMED_HEADERS_DETECTOR: MalformedPeHeadersDetector = MalformedPeHeadersDetector;
static PE_OVERLAY_DATA_DETECTOR: PeOverlayDataDetector = PeOverlayDataDetector;
static PE_PARSE_SOURCE_DETECTOR: PeParseSourceDetector = PeParseSourceDetector;
static PE_RWX_SECTIONS_DETECTOR: RwxPeSectionsDetector = RwxPeSectionsDetector;
static PE_SECTION_PERMISSIONS_DETECTOR: SuspiciousPeSectionPermissionsDetector =
    SuspiciousPeSectionPermissionsDetector;
static PE_SUSPICIOUS_IMPORTS_DETECTOR: SuspiciousPeImportsDetector = SuspiciousPeImportsDetector;
static PE_UNUSUAL_LAYOUTS_DETECTOR: UnusualPeSectionLayoutsDetector =
    UnusualPeSectionLayoutsDetector;
static PE_VERSION_INFO_QUALITY_DETECTOR: PeVersionInfoQualityDetector =
    PeVersionInfoQualityDetector;
static SCRIPT_FILE_TYPES_DETECTOR: ScriptFileTypeDetector = ScriptFileTypeDetector;
static SUSPICIOUS_JAVASCRIPT_DETECTOR: SuspiciousJavaScriptDetector = SuspiciousJavaScriptDetector;
static SUSPICIOUS_NODEJS_DETECTOR: SuspiciousNodeJsDetector = SuspiciousNodeJsDetector;
static SCRIPT_OBFUSCATION_DETECTOR: ScriptObfuscationDetector = ScriptObfuscationDetector;
static SUSPICIOUS_POWERSHELL_DETECTOR: SuspiciousPowerShellDetector = SuspiciousPowerShellDetector;
static SUSPICIOUS_SHELL_DETECTOR: SuspiciousShellDetector = SuspiciousShellDetector;
static SUSPICIOUS_VBSCRIPT_DETECTOR: SuspiciousVbScriptDetector = SuspiciousVbScriptDetector;
static YARA_MATCHES_DETECTOR: YaraMatchesDetector = YaraMatchesDetector;

#[derive(Clone, Copy)]
struct DetectorRegistryEntry {
    detector_id: &'static str,
    detector: &'static dyn Detector,
    attribution: crate::domain::FindingAttribution,
    default_enabled: bool,
    minimum_profile: ScanProfile,
}

impl DetectorRegistryEntry {
    fn new(detector_id: &'static str, detector: &'static dyn Detector) -> Self {
        Self {
            detector_id,
            detector,
            attribution: detector.attribution(),
            default_enabled: true,
            minimum_profile: ScanProfile::Balanced,
        }
    }

    fn enabled_for(self, context: &DetectionContext<'_>) -> bool {
        self.enabled_for_config(context.config, effective_scan_profile(context))
    }

    fn enabled_for_config(
        self,
        config: &crate::app::config::AppConfig,
        profile: ScanProfile,
    ) -> bool {
        if scan_profile_rank(profile) < scan_profile_rank(self.minimum_profile) {
            return false;
        }

        config
            .detectors
            .is_detector_enabled(self.detector_id, profile, self.default_enabled)
    }
}

fn detector_entry(
    detector_id: &'static str,
    detector: &'static dyn Detector,
) -> DetectorRegistryEntry {
    DetectorRegistryEntry::new(detector_id, detector)
}

fn common_detector_registry() -> [DetectorRegistryEntry; 2] {
    [
        detector_entry("empty.file", &EMPTY_FILE_DETECTOR as &dyn Detector),
        detector_entry("ioc.sha256_match", &IOC_HASH_DETECTOR),
    ]
}

fn archive_detector_registry() -> [DetectorRegistryEntry; 2] {
    [
        detector_entry(
            "archive.high_entry_count",
            &ARCHIVE_HIGH_ENTRY_COUNT_DETECTOR as &dyn Detector,
        ),
        detector_entry(
            "archive.encrypted_entries",
            &ARCHIVE_ENCRYPTED_ENTRIES_DETECTOR,
        ),
    ]
}

fn pe_detector_registry() -> [DetectorRegistryEntry; 14] {
    [
        detector_entry("pe.headers", &PE_HEADERS_DETECTOR as &dyn Detector),
        detector_entry("pe.parse_source", &PE_PARSE_SOURCE_DETECTOR),
        detector_entry("pe.abnormal_sections", &PE_ABNORMAL_SECTIONS_DETECTOR),
        detector_entry("pe.compile_timestamps", &PE_COMPILE_TIMESTAMPS_DETECTOR),
        detector_entry("pe.unusual_layouts", &PE_UNUSUAL_LAYOUTS_DETECTOR),
        detector_entry("pe.overlay_data", &PE_OVERLAY_DATA_DETECTOR),
        detector_entry("pe.version_info_quality", &PE_VERSION_INFO_QUALITY_DETECTOR),
        detector_entry("pe.section_permissions", &PE_SECTION_PERMISSIONS_DETECTOR),
        detector_entry("pe.rwx_sections", &PE_RWX_SECTIONS_DETECTOR),
        detector_entry("pe.entry_point_location", &PE_ENTRY_POINT_LOCATION_DETECTOR),
        detector_entry(
            "pe.high_entropy_sections",
            &PE_HIGH_ENTROPY_SECTIONS_DETECTOR,
        ),
        detector_entry("pe.malformed_headers", &PE_MALFORMED_HEADERS_DETECTOR),
        detector_entry("pe.import_by_ordinal", &PE_IMPORT_BY_ORDINAL_DETECTOR),
        detector_entry("pe.suspicious_imports", &PE_SUSPICIOUS_IMPORTS_DETECTOR),
    ]
}

fn elf_detector_registry() -> [DetectorRegistryEntry; 8] {
    [
        detector_entry("elf.headers", &ELF_HEADERS_DETECTOR as &dyn Detector),
        detector_entry("elf.parse_source", &ELF_PARSE_SOURCE_DETECTOR),
        detector_entry("elf.interpreter_unusual", &ELF_INTERPRETER_UNUSUAL_DETECTOR),
        detector_entry(
            "elf.missing_section_headers",
            &ELF_MISSING_SECTION_HEADERS_DETECTOR,
        ),
        detector_entry("elf.packer_like_layout", &ELF_PACKER_LIKE_LAYOUT_DETECTOR),
        detector_entry(
            "elf.suspicious_needed_libraries",
            &ELF_SUSPICIOUS_NEEDED_LIBRARIES_DETECTOR,
        ),
        detector_entry("elf.rwx_segments", &ELF_RWX_SEGMENTS_DETECTOR),
        detector_entry(
            "elf.entry_point_location",
            &ELF_ENTRY_POINT_LOCATION_DETECTOR,
        ),
    ]
}

fn macho_detector_registry() -> [DetectorRegistryEntry; 7] {
    [
        detector_entry("macho.headers", &MACHO_HEADERS_DETECTOR as &dyn Detector),
        detector_entry(
            "macho.object_layout_inconsistency",
            &MACHO_OBJECT_LAYOUT_INCONSISTENCY_DETECTOR,
        ),
        detector_entry("macho.parse_source", &MACHO_PARSE_SOURCE_DETECTOR),
        detector_entry("macho.rwx_segments", &MACHO_RWX_SEGMENTS_DETECTOR),
        detector_entry(
            "macho.entry_point_location",
            &MACHO_ENTRY_POINT_LOCATION_DETECTOR,
        ),
        detector_entry("macho.unusual_dylibs", &MACHO_UNUSUAL_DYLIBS_DETECTOR),
        detector_entry(
            "macho.packer_like_layout",
            &MACHO_PACKER_LIKE_LAYOUT_DETECTOR,
        ),
    ]
}

fn script_file_type_detector_registry() -> [DetectorRegistryEntry; 1] {
    [detector_entry(
        "script.file_type",
        &SCRIPT_FILE_TYPES_DETECTOR as &dyn Detector,
    )]
}

fn script_detector_registry() -> [DetectorRegistryEntry; 6] {
    [
        detector_entry(
            "script.javascript",
            &SUSPICIOUS_JAVASCRIPT_DETECTOR as &dyn Detector,
        ),
        detector_entry("script.nodejs", &SUSPICIOUS_NODEJS_DETECTOR),
        detector_entry("script.obfuscation", &SCRIPT_OBFUSCATION_DETECTOR),
        detector_entry("script.powershell", &SUSPICIOUS_POWERSHELL_DETECTOR),
        detector_entry("script.shell", &SUSPICIOUS_SHELL_DETECTOR),
        detector_entry("script.vbscript", &SUSPICIOUS_VBSCRIPT_DETECTOR),
    ]
}

pub(crate) fn run_heuristic_detectors(context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
    let mut findings = Vec::with_capacity(64);

    findings.extend(run_detectors(context, &common_detector_registry())?);

    match context.analysis_target.kind {
        crate::domain::AnalysisTargetKind::Archive => {
            findings.extend(run_detectors(context, &archive_detector_registry())?)
        }
        crate::domain::AnalysisTargetKind::PortableExecutable => {
            findings.extend(run_detectors(context, &pe_detector_registry())?)
        }
        crate::domain::AnalysisTargetKind::Elf => {
            findings.extend(run_detectors(context, &elf_detector_registry())?)
        }
        crate::domain::AnalysisTargetKind::Macho => {
            findings.extend(run_detectors(context, &macho_detector_registry())?)
        }
        crate::domain::AnalysisTargetKind::Script => {
            findings.extend(run_script_detectors(context)?)
        }
        crate::domain::AnalysisTargetKind::Unknown => {}
    }

    Ok(findings)
}

fn run_script_detectors(context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();

    // Keep file-type recognition separate from the heavier per-family script analysis path.
    findings.extend(run_detectors(
        context,
        &script_file_type_detector_registry(),
    )?);
    findings.extend(run_detectors(context, &script_detector_registry())?);

    Ok(findings)
}

pub(crate) fn run_yara_detector(context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
    let mut findings = YARA_MATCHES_DETECTOR.scan(context)?;

    for finding in &mut findings {
        finding.attribution = YARA_MATCHES_DETECTOR.attribution();
    }

    Ok(findings)
}

fn run_detectors(
    context: &DetectionContext<'_>,
    detectors: &[DetectorRegistryEntry],
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();

    for entry in detectors {
        if !entry.enabled_for(context) {
            continue;
        }

        findings.extend(
            entry
                .detector
                .scan(context)?
                .into_iter()
                .map(|mut finding| {
                    finding.attribution = entry.attribution;

                    finding
                }),
        );
    }

    Ok(findings)
}

fn effective_scan_profile(context: &DetectionContext<'_>) -> ScanProfile {
    context.config.scan.profile.unwrap_or(ScanProfile::Balanced)
}

fn scan_profile_rank(profile: ScanProfile) -> u8 {
    match profile {
        ScanProfile::Balanced => 0,
        ScanProfile::Strict => 1,
        ScanProfile::Paranoid => 2,
    }
}

#[cfg(test)]
pub(crate) fn heuristic_detector_ids_for_target(
    kind: crate::domain::AnalysisTargetKind,
    config: &crate::app::config::AppConfig,
) -> Vec<&'static str> {
    let profile = config.scan.profile.unwrap_or(ScanProfile::Balanced);
    let mut detectors = common_detector_registry()
        .into_iter()
        .filter(|entry| entry.enabled_for_config(config, profile))
        .map(|entry| entry.detector_id)
        .collect::<Vec<_>>();

    let target_detectors = match kind {
        crate::domain::AnalysisTargetKind::Archive => archive_detector_registry().to_vec(),
        crate::domain::AnalysisTargetKind::PortableExecutable => pe_detector_registry().to_vec(),
        crate::domain::AnalysisTargetKind::Elf => elf_detector_registry().to_vec(),
        crate::domain::AnalysisTargetKind::Macho => macho_detector_registry().to_vec(),
        crate::domain::AnalysisTargetKind::Script => {
            let mut script_detectors = script_file_type_detector_registry().to_vec();
            script_detectors.extend(script_detector_registry());
            script_detectors
        }
        crate::domain::AnalysisTargetKind::Unknown => Vec::new(),
    };

    detectors.extend(
        target_detectors
            .into_iter()
            .filter(|entry| entry.enabled_for_config(config, profile))
            .map(|entry| entry.detector_id),
    );

    detectors
}
