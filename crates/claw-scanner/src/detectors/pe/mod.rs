// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod abnormal_sections;
mod compile_timestamps;
mod entry_point_location;
mod headers;
mod high_entropy_sections;
mod import_by_ordinal;
mod malformed_headers;
mod overlay_data;
mod parse_source;
mod rwx_sections;
mod section_permissions;
mod suspicious_imports;
mod unusual_layouts;
mod version_info_quality;

pub(crate) use abnormal_sections::AbnormalPeSectionsDetector;
pub(crate) use compile_timestamps::SuspiciousPeCompileTimestampDetector;
pub(crate) use entry_point_location::SuspiciousPeEntryPointLocationDetector;
pub(crate) use headers::PeHeadersDetector;
pub(crate) use high_entropy_sections::HighEntropyPeSectionsDetector;
pub(crate) use import_by_ordinal::PeImportByOrdinalDetector;
pub(crate) use malformed_headers::MalformedPeHeadersDetector;
pub(crate) use overlay_data::PeOverlayDataDetector;
pub(crate) use parse_source::PeParseSourceDetector;
pub(crate) use rwx_sections::RwxPeSectionsDetector;
pub(crate) use section_permissions::SuspiciousPeSectionPermissionsDetector;
pub(crate) use suspicious_imports::SuspiciousPeImportsDetector;
pub(crate) use unusual_layouts::UnusualPeSectionLayoutsDetector;
pub(crate) use version_info_quality::PeVersionInfoQualityDetector;
