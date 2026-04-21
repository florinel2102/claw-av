// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    PowerShell,
    JavaScript,
    VBScript,
    Batch,
    Command,
    Shell,
}

impl ScriptKind {
    pub fn from_extension(extension: Option<&str>) -> Option<Self> {
        match extension {
            Some("ps1") => Some(Self::PowerShell),
            Some("js") => Some(Self::JavaScript),
            Some("vbs") => Some(Self::VBScript),
            Some("bat") => Some(Self::Batch),
            Some("cmd") => Some(Self::Command),
            Some("sh") => Some(Self::Shell),
            _ => None,
        }
    }

    pub fn finding_suffix(self) -> &'static str {
        match self {
            Self::PowerShell => "powershell",
            Self::JavaScript => "javascript",
            Self::VBScript => "vbscript",
            Self::Batch => "batch",
            Self::Command => "command",
            Self::Shell => "shell",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PowerShell => "PowerShell script",
            Self::JavaScript => "JavaScript script",
            Self::VBScript => "VBScript file",
            Self::Batch => "Batch script",
            Self::Command => "Command script",
            Self::Shell => "Shell script",
        }
    }
}
