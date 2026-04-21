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
    validate_secure_config_path(path)?;
    let bytes = fs::read(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    debug!(path = %path.display(), extension = ?extension, "loading config file");

    let config = match extension.as_deref() {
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
    }?;

    validate_app_config(path, config)
}

pub(crate) fn save_config_to_path(path: &Path, config: &AppConfig) -> Result<()> {
    if path.exists() {
        validate_secure_config_path(path)?;
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ClawError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        super::fs::validate_secure_directory(parent)?;
    }

    let rendered = toml::to_string_pretty(config).map_err(|source| ClawError::ConfigWrite {
        path: path.to_path_buf(),
        message: source.to_string(),
    })?;

    fs::write(path, rendered).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(())
}

fn validate_app_config(path: &Path, config: AppConfig) -> Result<AppConfig> {
    let weights = config.decision.engine_weights;
    validate_weight(path, "decision.engine_weights.heuristic", weights.heuristic)?;
    validate_weight(path, "decision.engine_weights.signature", weights.signature)?;
    validate_weight(path, "decision.engine_weights.yara", weights.yara)?;
    Ok(config)
}

fn validate_secure_config_path(path: &Path) -> Result<()> {
    super::fs::validate_secure_file(path)
}

fn validate_weight(path: &Path, field: &str, value: f64) -> Result<()> {
    if !value.is_finite() {
        return Err(config_parse_error(
            path,
            format!(
                "invalid value for {field}: expected a finite non-negative number, got {value}"
            ),
        ));
    }

    if value < 0.0 {
        return Err(config_parse_error(
            path,
            format!(
                "invalid value for {field}: expected a finite non-negative number, got {value}"
            ),
        ));
    }

    Ok(())
}

fn config_parse_error(path: &Path, message: String) -> ClawError {
    ClawError::ConfigParse {
        path: path.to_path_buf(),
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn loads_secure_toml_config() {
        let temp_dir = tempdir().expect("tempdir");
        let config_path = temp_dir.path().join("claw.toml");
        fs::write(
            &config_path,
            "[decision]\n[decision.engine_weights]\nheuristic = 1.0\nsignature = 1.0\nyara = 1.0\n",
        )
        .expect("write config");

        let config = load_config_from_path(&config_path).expect("load config");
        assert_eq!(config.decision.engine_weights.heuristic, 1.0);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_config_file() {
        let temp_dir = tempdir().expect("tempdir");
        let target = temp_dir.path().join("claw.toml");
        let link = temp_dir.path().join("link.toml");
        fs::write(
            &target,
            "decision = {}\n[decision.engine_weights]\nheuristic = 1.0\nsignature = 1.0\nyara = 1.0\n",
        )
        .expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let error = load_config_from_path(&link).expect_err("symlink should fail");
        let message = error.to_string();
        assert!(message.contains("symlink"), "unexpected error: {message}");
    }

    #[test]
    fn saves_and_loads_config_roundtrip() {
        let temp_dir = tempdir().expect("tempdir");
        let config_path = temp_dir.path().join("claw.toml");
        let config = AppConfig::default();

        save_config_to_path(&config_path, &config).expect("save config");
        let loaded = load_config_from_path(&config_path).expect("load config");

        assert_eq!(loaded, config);
    }
}
