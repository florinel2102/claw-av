// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub(crate) mod analysis;
mod common;
mod file_types;
mod javascript;
mod nodejs;
mod obfuscation;
mod powershell;
mod shell;
mod vbscript;

pub(crate) use file_types::ScriptFileTypeDetector;
pub(crate) use javascript::SuspiciousJavaScriptDetector;
pub(crate) use nodejs::SuspiciousNodeJsDetector;
pub(crate) use obfuscation::ScriptObfuscationDetector;
pub(crate) use powershell::SuspiciousPowerShellDetector;
pub(crate) use shell::SuspiciousShellDetector;
pub(crate) use vbscript::SuspiciousVbScriptDetector;
