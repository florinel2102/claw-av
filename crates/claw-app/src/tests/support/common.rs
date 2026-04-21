// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

pub(crate) fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).expect("canonical path")
}

pub(crate) fn fixture_path(relative: &str) -> PathBuf {
    workspace_root().join("tests/fixtures").join(relative)
}

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}

pub(crate) fn quarantine_env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}
