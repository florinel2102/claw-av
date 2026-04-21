// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod analysis;
mod file_types;
mod javascript;
mod nodejs;
mod obfuscation;
mod powershell;
mod shell;
mod vbscript;

use super::support::common::{fixture_path, utf16le_with_bom};
use crate::{
    app::{config::AppConfig, scan_service::scan_file_with_iocs_and_config},
    domain::{Severity, Verdict},
};
use std::fs;
use tempfile::tempdir;
