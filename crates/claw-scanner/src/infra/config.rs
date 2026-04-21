// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result, app::config::AppConfig};
use std::{env, fs, path::Path, path::PathBuf};
use tracing::debug;

const DEFAULT_CONFIG_NAMES: &[&str] = &["claw.toml", "claw.yaml", "claw.yml", "claw.json"];

pub(crate) fn load_app_config(path: Option<&Path>) -> Result<AppConfig> {
    match path {
        Some(path) => load_config_from_path(path),
        None => load_default_config(),
    }
}

fn load_default_config() -> Result<AppConfig> {
    let current_dir = env::current_dir().map_err(|source| ClawError::Io {
        path: PathBuf::from("."),
        source,
    })?;
    debug!(cwd = %current_dir.display(), "searching for default config files");

    for file_name in DEFAULT_CONFIG_NAMES {
        let candidate = current_dir.join(file_name);
        if candidate.is_file() {
            debug!(path = %candidate.display(), "loading discovered default config file");
            return load_config_from_path(&candidate);
        }
    }

    debug!("no config file found, using built-in defaults");
    Ok(AppConfig::default())
}

pub(crate) fn load_config_from_path(path: &Path) -> Result<AppConfig> {
    let bytes = fs::read(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    debug!(path = %path.display(), extension = ?extension, "loading config file");

    match extension.as_deref() {
        Some("toml") => {
            toml::from_str::<AppConfig>(&String::from_utf8_lossy(&bytes)).map_err(|error| {
                ClawError::ConfigParse {
                    path: path.to_path_buf(),
                    message: error.to_string(),
                }
            })
        }
        Some("yaml") | Some("yml") => {
            serde_yaml::from_slice::<AppConfig>(&bytes).map_err(|error| ClawError::ConfigParse {
                path: path.to_path_buf(),
                message: error.to_string(),
            })
        }
        Some("json") => {
            serde_json::from_slice::<AppConfig>(&bytes).map_err(|error| ClawError::ConfigParse {
                path: path.to_path_buf(),
                message: error.to_string(),
            })
        }
        _ => Err(ClawError::ConfigParse {
            path: path.to_path_buf(),
            message: String::from("unsupported config format; use .toml, .yaml, .yml, or .json"),
        }),
    }
}
