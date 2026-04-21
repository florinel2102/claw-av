// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod entry_point_location;
mod headers;
mod object_layout_inconsistency;
mod packer_like_layout;
mod parse_source;
mod rwx_segments;
mod unusual_dylibs;

pub(crate) use entry_point_location::SuspiciousMachoEntryPointLocationDetector;
pub(crate) use headers::MachoHeadersDetector;
pub(crate) use object_layout_inconsistency::InconsistentMachoObjectLayoutDetector;
pub(crate) use packer_like_layout::PackerLikeMachoLayoutDetector;
pub(crate) use parse_source::MachoParseSourceDetector;
pub(crate) use rwx_segments::RwxMachoSegmentsDetector;
pub(crate) use unusual_dylibs::UnusualMachoDylibsDetector;
