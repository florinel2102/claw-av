// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeResource {
    pub type_id: Option<u32>,
    pub type_name: String,
    pub name_id: Option<u32>,
    pub name: String,
    pub language_id: Option<u32>,
    pub language: String,
    pub rva: u32,
    pub size: u32,
    pub code_page: u32,
}
