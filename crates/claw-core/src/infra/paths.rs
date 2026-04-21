// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::{env, path::PathBuf};

pub(crate) fn default_history_path() -> PathBuf {
    default_data_root().join("history")
}

pub(crate) fn default_quarantine_path() -> PathBuf {
    default_data_root().join("quarantine")
}

pub(crate) fn default_runtime_dir() -> PathBuf {
    default_runtime_root().join("run")
}

fn default_data_root() -> PathBuf {
    platform_data_root().unwrap_or_else(fallback_data_root)
}

fn default_runtime_root() -> PathBuf {
    platform_runtime_root().unwrap_or_else(|| fallback_data_root().join("state"))
}

#[cfg(windows)]
fn platform_data_root() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(|value| PathBuf::from(value).join("Claw"))
}

#[cfg(windows)]
fn platform_runtime_root() -> Option<PathBuf> {
    platform_data_root()
}

#[cfg(target_os = "macos")]
fn platform_data_root() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from).map(|home| {
        home.join("Library")
            .join("Application Support")
            .join("Claw")
    })
}

#[cfg(target_os = "macos")]
fn platform_runtime_root() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join("Library").join("Caches").join("Claw"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_data_root() -> Option<PathBuf> {
    env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .map(|root| root.join("claw"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_runtime_root() -> Option<PathBuf> {
    env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|root| root.join("claw"))
}

fn fallback_data_root() -> PathBuf {
    env::current_dir()
        .map(|cwd| cwd.join(".claw"))
        .unwrap_or_else(|_| PathBuf::from(".claw"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_paths_are_absolute_or_fallback_to_workspace_relative() {
        let history = default_history_path();
        let quarantine = default_quarantine_path();
        let runtime = default_runtime_dir();

        assert!(history.ends_with("history"));
        assert!(quarantine.ends_with("quarantine"));
        assert!(runtime.ends_with("run"));
        assert!(
            history.is_absolute() || history.starts_with(".claw"),
            "unexpected history path: {}",
            history.display()
        );
        assert!(
            quarantine.is_absolute() || quarantine.starts_with(".claw"),
            "unexpected quarantine path: {}",
            quarantine.display()
        );
        assert!(
            runtime.is_absolute() || runtime.starts_with(".claw"),
            "unexpected runtime path: {}",
            runtime.display()
        );
    }
}
