// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{MachoSlice, MachoSource};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoMetadata {
    pub source: MachoSource,
    pub is_universal: bool,
    pub slices: Vec<MachoSlice>,
}
