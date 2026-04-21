// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{ParseSourceStrategy, ParseSourceTagged};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PeSource {
    Strict,
    Tolerant,
    Mixed,
}

impl PeSource {
    pub fn label(self) -> &'static str {
        ParseSourceTagged::label(self)
    }
}

impl ParseSourceTagged for PeSource {
    fn parse_source_strategy(self) -> ParseSourceStrategy {
        match self {
            Self::Strict => ParseSourceStrategy::Strict,
            Self::Tolerant => ParseSourceStrategy::Tolerant,
            Self::Mixed => ParseSourceStrategy::Mixed,
        }
    }
}
