// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub mod api;
mod app;
mod detectors;
pub mod domain {
    pub use claw_core::domain::*;
}
pub mod error {
    pub use claw_core::{ClawError, Result};
}
mod infra;
pub mod runtime;

pub use app::scan_service::{DirectoryScanProgress, DirectoryScanProgressPhase};
pub use claw_core::{ClawError, Result};

#[cfg(test)]
mod tests;
