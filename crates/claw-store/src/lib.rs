// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub mod api;
mod app;
pub mod domain {
    pub use claw_core::domain::*;
}
pub mod error {
    pub use claw_core::{ClawError, Result};
}
mod infra;
pub mod sqlite;

pub use claw_core::{ClawError, Result};
pub use infra::fs::validate_secure_directory;

#[cfg(test)]
mod tests;
