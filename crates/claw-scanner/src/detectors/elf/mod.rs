// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod entry_point_location;
mod headers;
mod interpreter_unusual;
mod missing_section_headers;
mod packer_like_layout;
mod parse_source;
mod rwx_segments;
mod suspicious_needed_libraries;

pub(crate) use entry_point_location::SuspiciousElfEntryPointLocationDetector;
pub(crate) use headers::ElfHeadersDetector;
pub(crate) use interpreter_unusual::UnusualElfInterpreterDetector;
pub(crate) use missing_section_headers::MissingElfSectionHeadersDetector;
pub(crate) use packer_like_layout::PackerLikeElfLayoutDetector;
pub(crate) use parse_source::ElfParseSourceDetector;
pub(crate) use rwx_segments::RwxElfSegmentsDetector;
pub(crate) use suspicious_needed_libraries::SuspiciousElfNeededLibrariesDetector;
