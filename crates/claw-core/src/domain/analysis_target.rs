// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::ScriptKind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisTargetKind {
    Archive,
    PortableExecutable,
    Elf,
    Macho,
    Script,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Windows,
    Linux,
    Macos,
    Posix,
    CrossPlatform,
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnalysisTarget {
    pub kind: AnalysisTargetKind,
    pub platform: TargetPlatform,
}

impl AnalysisTarget {
    pub const fn new(kind: AnalysisTargetKind, platform: TargetPlatform) -> Self {
        Self { kind, platform }
    }

    pub const fn portable_executable() -> Self {
        Self::new(
            AnalysisTargetKind::PortableExecutable,
            TargetPlatform::Windows,
        )
    }

    pub const fn archive() -> Self {
        Self::new(AnalysisTargetKind::Archive, TargetPlatform::Unknown)
    }

    pub const fn elf() -> Self {
        Self::new(AnalysisTargetKind::Elf, TargetPlatform::Linux)
    }

    pub const fn macho() -> Self {
        Self::new(AnalysisTargetKind::Macho, TargetPlatform::Macos)
    }

    pub fn script(script_kind: ScriptKind) -> Self {
        let platform = match script_kind {
            ScriptKind::Batch | ScriptKind::Command | ScriptKind::VBScript => {
                TargetPlatform::Windows
            }
            ScriptKind::Shell => TargetPlatform::Posix,
            ScriptKind::PowerShell | ScriptKind::JavaScript => TargetPlatform::CrossPlatform,
        };

        Self::new(AnalysisTargetKind::Script, platform)
    }
}

impl Default for AnalysisTargetKind {
    fn default() -> Self {
        Self::Unknown
    }
}

impl Default for TargetPlatform {
    fn default() -> Self {
        Self::Unknown
    }
}
