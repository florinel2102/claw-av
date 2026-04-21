// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileContext {
    pub name: String,
    pub path: PathBuf,
    pub extension: Option<String>,
    pub size: u64,
}
