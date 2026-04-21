// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub mod api;
mod app;
pub mod domain;
mod error;
pub mod infra;

pub use error::{ClawError, Result};
