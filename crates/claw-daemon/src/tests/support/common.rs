// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};

pub(crate) fn fixture_path(relative: &str) -> PathBuf {
    workspace_root().join("tests/fixtures").join(relative)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}
