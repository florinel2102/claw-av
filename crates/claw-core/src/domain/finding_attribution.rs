// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetectionEngine {
    Heuristic,
    Signature,
    Yara,
}

impl fmt::Display for DetectionEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Heuristic => "HEURISTIC",
            Self::Signature => "SIGNATURE",
            Self::Yara => "YARA",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DetectionFamily {
    Generic,
    Script,
    Elf,
    Macho,
    PortableExecutable,
    Archive,
}

impl fmt::Display for DetectionFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Generic => "GENERIC",
            Self::Script => "SCRIPT",
            Self::Elf => "ELF",
            Self::Macho => "MACHO",
            Self::PortableExecutable => "PORTABLE_EXECUTABLE",
            Self::Archive => "ARCHIVE",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingScope {
    Payload,
    Container,
}

impl fmt::Display for FindingScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Payload => "PAYLOAD",
            Self::Container => "CONTAINER",
        };

        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingAttribution {
    pub engine: DetectionEngine,
    #[serde(default)]
    pub scope: FindingScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<DetectionFamily>,
}

impl FindingAttribution {
    pub const fn heuristic(family: Option<DetectionFamily>) -> Self {
        Self {
            engine: DetectionEngine::Heuristic,
            scope: FindingScope::Payload,
            family,
        }
    }

    pub const fn heuristic_container(family: Option<DetectionFamily>) -> Self {
        Self {
            engine: DetectionEngine::Heuristic,
            scope: FindingScope::Container,
            family,
        }
    }

    pub const fn signature() -> Self {
        Self {
            engine: DetectionEngine::Signature,
            scope: FindingScope::Payload,
            family: None,
        }
    }

    pub const fn yara() -> Self {
        Self {
            engine: DetectionEngine::Yara,
            scope: FindingScope::Payload,
            family: None,
        }
    }
}

impl Default for FindingScope {
    fn default() -> Self {
        Self::Payload
    }
}

impl Default for FindingAttribution {
    fn default() -> Self {
        Self::heuristic(None)
    }
}
