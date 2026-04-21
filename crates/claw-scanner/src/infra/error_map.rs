// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::ClawError;
use claw_formats::ClawError as FormatsError;
use claw_yara::ClawError as YaraError;

pub(crate) fn map_formats_error(error: FormatsError) -> ClawError {
    match error {
        FormatsError::Io { path, source } => ClawError::Io { path, source },
        FormatsError::ArchiveParse { path, message } => ClawError::ArchiveParse { path, message },
    }
}

pub(crate) fn map_yara_error(error: YaraError) -> ClawError {
    match error {
        YaraError::PathNotFound(path) => ClawError::PathNotFound(path),
        YaraError::NotADirectory(path) => ClawError::NotADirectory(path),
        YaraError::RuleValidationFailed { errors } => ClawError::RuleValidationFailed { errors },
        YaraError::YaraCompile { path, message } => ClawError::YaraCompile { path, message },
        YaraError::YaraScan { path, message } => ClawError::YaraScan { path, message },
        YaraError::Io { path, source } => ClawError::Io { path, source },
    }
}
