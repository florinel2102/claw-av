// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::MachoSegment;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoSlice {
    pub architecture: String,
    pub endianness: String,
    pub file_type: String,
    pub is_64: bool,
    pub file_offset: u64,
    pub file_size: u64,
    pub entry_point: u64,
    pub has_main_entry_command: bool,
    pub old_style_entry: bool,
    pub has_code_signature: bool,
    pub dylibs: Vec<String>,
    pub segments: Vec<MachoSegment>,
}

impl MachoSlice {
    pub fn object_layout_issues(&self) -> Vec<String> {
        if self.file_type != "object" {
            return Vec::new();
        }

        let mut issues = Vec::new();

        if self.has_main_entry_command {
            issues.push(String::from("object file unexpectedly contains LC_MAIN"));
        }
        if self.old_style_entry {
            issues.push(String::from(
                "object file unexpectedly contains LC_UNIXTHREAD",
            ));
        }
        if self.entry_point != 0 {
            issues.push(format!(
                "object file exposes an entry point at 0x{:x}",
                self.entry_point
            ));
        }
        if self
            .segments
            .iter()
            .any(|segment| segment.name == "__PAGEZERO")
        {
            issues.push(String::from("object file contains a __PAGEZERO segment"));
        }
        if self.segments.len() > 1 {
            issues.push(format!(
                "object file contains {} segment commands",
                self.segments.len()
            ));
        }
        if self
            .segments
            .iter()
            .any(|segment| !segment.name.is_empty() && segment.name != "unknown")
        {
            issues.push(String::from("object file contains named segment commands"));
        }

        issues
    }
}
