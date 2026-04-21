// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{detectors::script::analysis::ScriptAnalysis, domain::Evidence};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScriptSignalCategory {
    Environment,
    Download,
    Write,
    Execution,
    Target,
    Exfiltration,
    Obfuscation,
    Entropy,
}

impl ScriptSignalCategory {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Environment => "environment",
            Self::Download => "download",
            Self::Write => "write",
            Self::Execution => "execution",
            Self::Target => "target",
            Self::Exfiltration => "exfiltration",
            Self::Obfuscation => "obfuscation",
            Self::Entropy => "entropy",
        }
    }

    fn counts_as_primary(self) -> bool {
        !matches!(self, Self::Obfuscation | Self::Entropy)
    }
}

pub(super) fn collect_present_script_categories(
    categories: &[(bool, ScriptSignalCategory)],
) -> Vec<ScriptSignalCategory> {
    let mut present = Vec::new();

    for (is_present, category) in categories {
        if *is_present && !present.contains(category) {
            present.push(*category);
        }
    }

    present
}

pub(super) fn primary_script_category_overlap(categories: &[ScriptSignalCategory]) -> usize {
    categories
        .iter()
        .filter(|category| category.counts_as_primary())
        .count()
}

pub(super) fn format_script_categories(categories: &[ScriptSignalCategory]) -> String {
    if categories.is_empty() {
        return String::from("none");
    }

    categories
        .iter()
        .map(|category| category.label())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn with_common_script_evidence(
    mut evidence: Evidence,
    analysis: &ScriptAnalysis,
    signal_categories: Option<&[ScriptSignalCategory]>,
) -> Evidence {
    evidence = evidence.with_detail("script_type", analysis.kind.label());

    if let Some(categories) = signal_categories.filter(|categories| !categories.is_empty()) {
        evidence = evidence.with_detail("signal_categories", format_script_categories(categories));
    }

    if let Some(javascript) = &analysis.javascript {
        evidence = evidence.with_detail("analysis_mode", javascript.analysis_mode.label());

        if !javascript.derived_literals.is_empty() {
            evidence = evidence.with_detail(
                "derived_literals",
                summarize_script_values(&javascript.derived_literals, 5),
            );
        }
        if !javascript.decoded_literals.is_empty() {
            evidence = evidence.with_detail(
                "decoded_segments",
                summarize_script_values(&javascript.decoded_literals, 3),
            );
        }
        if !javascript.deobfuscation_markers.is_empty() {
            evidence = evidence.with_detail(
                "deobfuscation_markers",
                javascript.deobfuscation_markers.join(", "),
            );
        }
    }

    if !analysis.entropy.summaries.is_empty() {
        evidence = evidence.with_detail(
            "high_entropy_literals",
            analysis.entropy.summaries.join(", "),
        );
    }

    evidence
}

fn summarize_script_values(values: &[String], limit: usize) -> String {
    values
        .iter()
        .take(limit)
        .map(|value| truncate_script_value(value, 80))
        .collect::<Vec<_>>()
        .join(" | ")
}

fn truncate_script_value(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }

    value.chars().take(max_chars).collect::<String>() + "..."
}

/// Checks if a given `token` exists in `text` as a standalone word or command.
///
/// This function iterates through the `text` to find occurrences of the `token`.
/// For each occurrence, it verifies that the characters immediately before and after
/// the token are considered "boundaries" (whitespace, punctuation, or string start/end).
pub(super) fn contains_token(text: &str, token: &str) -> bool {
    let mut search_start = 0usize;

    while let Some(relative_index) = text[search_start..].find(token) {
        let index = search_start + relative_index;
        let before = text[..index].chars().next_back();
        let after = text[index + token.len()..].chars().next();

        // Treat only standalone command/script tokens as matches so short strings like
        // "iex" do not trigger inside longer identifiers or unrelated text fragments.
        if is_boundary(before) && is_boundary(after) {
            return true;
        }

        search_start = index + token.len();
    }

    false
}

/// Collects indicators that may appear either in the normalized source text or in
/// previously folded string literals derived from the script.
pub(super) fn collect_source_or_literal_indicators(
    source: &str,
    literals: &[String],
    indicators: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    indicators
        .iter()
        .filter_map(|(label, pattern)| {
            (source.contains(pattern) || literals.iter().any(|value| value.contains(pattern)))
                .then_some(*label)
        })
        .collect()
}

/// Deduplicates indicator labels while preserving their first-seen order.
pub(super) fn dedup_labels(indicators: Vec<&'static str>) -> Vec<&'static str> {
    let mut seen = Vec::new();

    indicators
        .into_iter()
        .filter(|indicator| {
            if seen.contains(indicator) {
                false
            } else {
                seen.push(*indicator);
                true
            }
        })
        .collect()
}

pub(super) type WeightedIndicator = (&'static str, usize, &'static str);
pub(super) type WeightedHit = (&'static str, usize);

pub(super) fn collect_contains_labels(
    source: &str,
    indicators: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    indicators
        .iter()
        .filter_map(|(label, pattern)| source.contains(pattern).then_some(*label))
        .collect()
}

pub(super) fn collect_token_labels(
    source: &str,
    indicators: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    indicators
        .iter()
        .filter_map(|(label, pattern)| contains_token(source, pattern).then_some(*label))
        .collect()
}

pub(super) fn match_weighted_contains(
    source: &str,
    table: &[WeightedIndicator],
) -> Vec<WeightedHit> {
    dedup_weighted_hits(
        table
            .iter()
            .filter(|(pattern, ..)| source.contains(pattern))
            .map(|(_, weight, label)| (*label, *weight))
            .collect(),
    )
}

pub(super) fn match_weighted_literals(
    literals: &[String],
    table: &[WeightedIndicator],
) -> Vec<WeightedHit> {
    dedup_weighted_hits(
        table
            .iter()
            .filter(|(pattern, ..)| literals.iter().any(|value| value.contains(pattern)))
            .map(|(_, weight, label)| (*label, *weight))
            .collect(),
    )
}

pub(super) fn dedup_weighted_hits(hits: Vec<WeightedHit>) -> Vec<WeightedHit> {
    let mut seen: Vec<&'static str> = Vec::new();

    hits.into_iter()
        .filter(|(label, _)| {
            if seen.contains(label) {
                false
            } else {
                seen.push(label);
                true
            }
        })
        .collect()
}

pub(super) fn score_weighted_hits(hits: &[WeightedHit]) -> usize {
    hits.iter().map(|(_, weight)| weight).sum()
}

pub(super) fn format_weighted_hit_labels(hits: &[WeightedHit]) -> String {
    if hits.is_empty() {
        return String::from("none");
    }

    hits.iter()
        .map(|(label, _)| *label)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) struct WshDownloadExecuteChainIndicators {
    pub download_indicators: Vec<&'static str>,
    pub write_indicators: Vec<&'static str>,
    pub execution_indicators: Vec<&'static str>,
    pub categories: Vec<ScriptSignalCategory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScriptPatternMatcher {
    Contains(&'static str),
    Token(&'static str),
}

impl ScriptPatternMatcher {
    fn matches(self, source: &str) -> bool {
        match self {
            Self::Contains(pattern) => source.contains(pattern),
            Self::Token(pattern) => contains_token(source, pattern),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WshAutomationRuleConfig {
    pub object_indicators: &'static [(&'static str, &'static str)],
    pub activation_patterns: &'static [ScriptPatternMatcher],
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WshDownloadExecuteRuleConfig {
    pub download_object_indicators: &'static [(&'static str, &'static str)],
    pub write_object_indicators: &'static [(&'static str, &'static str)],
    pub execution_object_indicators: &'static [(&'static str, &'static str)],
    pub download_supplemental_indicators: &'static [(&'static str, &'static str)],
    pub write_supplemental_indicators: &'static [(&'static str, &'static str)],
    pub execution_supplemental_indicators: &'static [(&'static str, &'static str)],
}

pub(super) fn detect_wsh_automation(
    source: &str,
    literals: &[String],
    config: WshAutomationRuleConfig,
) -> Option<Vec<&'static str>> {
    let objects = collect_source_or_literal_indicators(source, literals, config.object_indicators);
    let uses_activation = config
        .activation_patterns
        .iter()
        .copied()
        .any(|matcher| matcher.matches(source));

    if objects.is_empty() || !uses_activation {
        return None;
    }

    Some(objects)
}

pub(super) fn detect_wsh_download_execute_chain(
    source: &str,
    literals: &[String],
    config: WshDownloadExecuteRuleConfig,
) -> Option<WshDownloadExecuteChainIndicators> {
    let mut download_indicators =
        collect_source_or_literal_indicators(source, literals, config.download_object_indicators);
    let mut write_indicators =
        collect_source_or_literal_indicators(source, literals, config.write_object_indicators);
    let mut execution_indicators =
        collect_source_or_literal_indicators(source, literals, config.execution_object_indicators);

    download_indicators.extend(collect_source_indicators(
        source,
        config.download_supplemental_indicators,
    ));
    write_indicators.extend(collect_source_indicators(
        source,
        config.write_supplemental_indicators,
    ));
    execution_indicators.extend(collect_source_indicators(
        source,
        config.execution_supplemental_indicators,
    ));

    let download_indicators = dedup_labels(download_indicators);
    let write_indicators = dedup_labels(write_indicators);
    let execution_indicators = dedup_labels(execution_indicators);
    let categories = collect_present_script_categories(&[
        (
            !download_indicators.is_empty(),
            ScriptSignalCategory::Download,
        ),
        (!write_indicators.is_empty(), ScriptSignalCategory::Write),
        (
            !execution_indicators.is_empty(),
            ScriptSignalCategory::Execution,
        ),
    ]);

    if primary_script_category_overlap(&categories) < 3 {
        return None;
    }

    Some(WshDownloadExecuteChainIndicators {
        download_indicators,
        write_indicators,
        execution_indicators,
        categories,
    })
}

pub(super) const WSH_COMMON_OBJECTS: &[(&str, &str)] = &[
    ("WScript.Shell", "wscript.shell"),
    ("Shell.Application", "shell.application"),
    ("Scripting.FileSystemObject", "scripting.filesystemobject"),
];

pub(super) const WSH_COMMON_DOWNLOAD_OBJECTS: &[(&str, &str)] = &[
    ("MSXML2.XMLHTTP", "msxml2.xmlhttp"),
    ("Microsoft.XMLHTTP", "microsoft.xmlhttp"),
    ("WinHttpRequest", "winhttprequest.5.1"),
];

pub(super) const WSH_COMMON_WRITE_OBJECTS: &[(&str, &str)] = &[("ADODB.Stream", "adodb.stream")];

pub(super) const WSH_COMMON_EXECUTION_OBJECTS: &[(&str, &str)] =
    &[("WScript.Shell", "wscript.shell")];

fn collect_source_indicators(
    source: &str,
    indicators: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    indicators
        .iter()
        .filter_map(|(label, pattern)| source.contains(pattern).then_some(*label))
        .collect()
}

/// Finds the longest sequence of characters that resembles a Base64 encoded blob
/// within the given `script_text`.
///
/// This function uses heuristics to identify potential Base64 strings.
pub(super) fn longest_base64_blob(script_text: &str) -> Option<&str> {
    let mut blob_start = None;
    let mut longest = None;

    for (index, character) in script_text.char_indices() {
        if is_base64_character(character) {
            if blob_start.is_none() {
                blob_start = Some(index);
            }
            continue;
        }

        if let Some(start) = blob_start.take() {
            longest = pick_longer_base64_candidate(longest, &script_text[start..index]);
        }
    }

    if let Some(start) = blob_start {
        longest = pick_longer_base64_candidate(longest, &script_text[start..]);
    }

    longest
}

/// Determines if a given character acts as a word boundary in script contexts.
///
/// Boundaries include whitespace, string delimiters, and common punctuation
/// used to separate commands or expressions.
fn is_boundary(character: Option<char>) -> bool {
    character.is_none_or(|value| {
        value.is_whitespace()
            || matches!(
                value,
                '"' | '\''
                    | '`'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | ';'
                    | ':'
                    | '.'
                    | '|'
                    | '&'
                    | '='
            )
    })
}

/// Compares a new `candidate` Base64-like string with the `current` longest one.
///
/// If the `candidate` is a valid Base64-like blob and is longer than the `current` one,
/// it replaces the `current` longest. Otherwise, the `current` longest is retained.
fn pick_longer_base64_candidate<'a>(
    current: Option<&'a str>,
    candidate: &'a str,
) -> Option<&'a str> {
    // This is intentionally heuristic-only: we do not try to decode the content here, we
    // only keep long tokens that strongly resemble embedded Base64 payload material.
    if !looks_like_base64_blob(candidate) {
        return current;
    }

    match current {
        Some(existing) if existing.len() >= candidate.len() => Some(existing),
        _ => Some(candidate),
    }
}

/// Heuristically checks if a given string `candidate` looks like a Base64 encoded blob.
///
/// Criteria include a minimum length (80 characters), length being a multiple of 4,
/// and containing both uppercase and lowercase ASCII letters.
fn looks_like_base64_blob(candidate: &str) -> bool {
    candidate.len() >= 80
        && candidate.len() % 4 == 0
        && candidate
            .chars()
            .any(|character| character.is_ascii_uppercase())
        && candidate
            .chars()
            .any(|character| character.is_ascii_lowercase())
}

/// Checks if a character is a valid Base64 character.
///
/// This includes alphanumeric characters, '+', '/', and '=' (for padding).
fn is_base64_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '=')
}
