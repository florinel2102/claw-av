// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParseSourceStrategy {
    Strict,
    Tolerant,
    Mixed,
}

impl ParseSourceStrategy {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Tolerant => "tolerant",
            Self::Mixed => "mixed",
        }
    }
}

pub trait ParseSourceTagged: Copy {
    fn parse_source_strategy(self) -> ParseSourceStrategy;

    fn label(self) -> &'static str {
        self.parse_source_strategy().label()
    }
}
