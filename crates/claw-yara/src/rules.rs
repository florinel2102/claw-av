// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    domain::{RulesValidationIssue, RulesValidationLevel, RulesValidationReport},
    error::{ClawError, Result},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
};
use walkdir::WalkDir;
use yara_x::{Compiler, SourceCode};

const RULE_EXTENSIONS: &[&str] = &["yar", "yara"];

pub fn validate_rules(path: &Path) -> Result<RulesValidationReport> {
    let root_path = normalize_rules_path(path)?;
    let mut files_checked = 0;
    let mut namespaces = BTreeSet::new();
    let mut issues = Vec::new();
    let mut rule_sources = Vec::new();

    for entry in WalkDir::new(&root_path)
        .follow_links(false)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }

        let file_path = entry.into_path();
        let Some(extension) = file_path
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase())
        else {
            issues.push(issue(
                RulesValidationLevel::Warning,
                &file_path,
                "skipping file without a .yar or .yara extension",
            ));
            continue;
        };

        if !RULE_EXTENSIONS.contains(&extension.as_str()) {
            issues.push(issue(
                RulesValidationLevel::Warning,
                &file_path,
                "skipping file with unsupported extension",
            ));
            continue;
        }

        files_checked += 1;
        let namespace = namespace_for_file(&root_path, &file_path);
        namespaces.insert(namespace.clone());

        if namespace == "default" {
            issues.push(issue(
                RulesValidationLevel::Warning,
                &file_path,
                "rule file is not inside a namespace directory",
            ));
        }

        let contents = fs::read_to_string(&file_path).map_err(|source| ClawError::Io {
            path: file_path.clone(),
            source,
        })?;
        rule_sources.push(RuleSource {
            namespace,
            path: file_path,
            contents,
        });
    }

    if files_checked == 0 {
        issues.push(issue(
            RulesValidationLevel::Error,
            &root_path,
            "no rule files found under the configured rules path",
        ));
    }

    let rules_found = validate_rule_sources(&root_path, &rule_sources, &mut issues);

    Ok(RulesValidationReport {
        root_path: root_path.display().to_string(),
        files_checked,
        rules_found,
        namespaces: namespaces.into_iter().collect(),
        issues,
    })
}

pub fn rule_files(path: &Path) -> Result<Vec<(String, PathBuf)>> {
    let root_path = normalize_rules_path(path)?;
    let mut files = Vec::new();

    for entry in WalkDir::new(&root_path)
        .follow_links(false)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }

        let file_path = entry.into_path();
        let extension = file_path
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase());
        if !matches!(extension.as_deref(), Some("yar" | "yara")) {
            continue;
        }

        let namespace = namespace_for_file(&root_path, &file_path);
        files.push((namespace, file_path));
    }

    files.sort_by(|left, right| left.1.cmp(&right.1));
    Ok(files)
}

fn normalize_rules_path(path: &Path) -> Result<PathBuf> {
    let metadata = fs::metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            ClawError::PathNotFound(path.to_path_buf())
        } else {
            ClawError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;

    if !metadata.is_dir() {
        return Err(ClawError::NotADirectory(path.to_path_buf()));
    }

    fs::canonicalize(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn namespace_for_file(root_path: &Path, file_path: &Path) -> String {
    let Ok(relative_path) = file_path.strip_prefix(root_path) else {
        return String::from("default");
    };

    match relative_path.components().next() {
        Some(Component::Normal(value)) => value.to_string_lossy().to_string(),
        _ => String::from("default"),
    }
}

fn validate_rule_sources(
    root_path: &Path,
    rule_sources: &[RuleSource],
    issues: &mut Vec<RulesValidationIssue>,
) -> usize {
    let mut valid_sources = Vec::new();

    for source in rule_sources {
        let mut compiler = Compiler::new();
        compiler.new_namespace(&source.namespace);
        let origin = source.path.display().to_string();
        let add_error = compiler
            .add_source(SourceCode::from(source.contents.as_str()).with_origin(origin.as_str()))
            .err()
            .map(|error| error.to_string());

        if compiler.errors().is_empty() && add_error.is_none() {
            valid_sources.push(source);
        } else {
            push_yara_errors(issues, &source.path, &compiler, add_error);
        }

        push_yara_warnings(issues, &source.path, &compiler);
    }

    let mut compiler = Compiler::new();
    for source in &valid_sources {
        compiler.new_namespace(&source.namespace);
        let origin = source.path.display().to_string();
        let _ = compiler
            .add_source(SourceCode::from(source.contents.as_str()).with_origin(origin.as_str()));
    }

    push_yara_errors(issues, root_path, &compiler, None);

    compiler.build().iter().count()
}

fn push_yara_errors(
    issues: &mut Vec<RulesValidationIssue>,
    default_path: &Path,
    compiler: &Compiler<'_>,
    immediate_error: Option<String>,
) {
    if compiler.errors().is_empty() {
        if let Some(error) = immediate_error {
            issues.push(issue(RulesValidationLevel::Error, default_path, &error));
        }
        return;
    }

    for error in compiler.errors() {
        issues.push(issue(
            RulesValidationLevel::Error,
            default_path,
            &error.to_string(),
        ));
    }
}

fn push_yara_warnings(
    issues: &mut Vec<RulesValidationIssue>,
    default_path: &Path,
    compiler: &Compiler<'_>,
) {
    for warning in compiler.warnings() {
        issues.push(issue(
            RulesValidationLevel::Warning,
            default_path,
            &warning.to_string(),
        ));
    }
}

struct RuleSource {
    namespace: String,
    path: PathBuf,
    contents: String,
}

fn issue(level: RulesValidationLevel, path: &Path, message: &str) -> RulesValidationIssue {
    RulesValidationIssue {
        level,
        path: path.display().to_string(),
        message: message.to_owned(),
    }
}
