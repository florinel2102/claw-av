// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub mod archive;
pub mod domain;
pub mod elf;
pub mod macho;
pub mod pe;
pub mod script;

mod error;

pub use domain::*;
pub use error::{ClawError, Result};
