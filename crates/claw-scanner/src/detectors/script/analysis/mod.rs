// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod javascript;
mod model;
mod strings;

use crate::domain::ScriptKind;
use crate::infra::entropy;

use super::common::longest_base64_blob;

#[allow(unused_imports)]
pub(crate) use model::{
    JavaScriptAnalysisMode, ScriptAnalysis, ScriptEntropyAssessment, ScriptObfuscationSignal,
    ScriptStringLiteral, ScriptStringQuote,
};
use strings::extract_string_literals;

// This is the shared text-first script analysis used to migrate detectors onto a common
// feature model before introducing parser-backed extraction in v1.3.
pub(crate) fn analyze_script_text(kind: ScriptKind, script_text: &str) -> ScriptAnalysis {
    let normalized_text = script_text.to_ascii_lowercase();
    let string_literals = extract_string_literals(kind, script_text);
    let longest_line_len = script_text
        .lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0);
    let longest_base64_blob_len = longest_base64_blob(script_text).map(str::len);
    let javascript = matches!(kind, ScriptKind::JavaScript)
        .then(|| javascript::extract_javascript_analysis(script_text));

    let mut obfuscation_signals = Vec::new();
    if longest_line_len >= 160 {
        obfuscation_signals.push(ScriptObfuscationSignal::LongLine);
    }
    if longest_base64_blob_len.is_some() {
        obfuscation_signals.push(ScriptObfuscationSignal::LongBase64Blob);
    }

    match kind {
        ScriptKind::JavaScript => {
            if normalized_text.contains("string.fromcharcode") {
                obfuscation_signals.push(ScriptObfuscationSignal::JavaScriptStringFromCharCode);
            }
            if normalized_text.contains("atob(") {
                obfuscation_signals.push(ScriptObfuscationSignal::JavaScriptAtobDecoding);
            }
            if script_text.matches("\\x").count() >= 4 {
                obfuscation_signals.push(ScriptObfuscationSignal::JavaScriptHexEscapeSequences);
            }
        }
        ScriptKind::VBScript => {
            if normalized_text.matches("chr(").count() >= 4 {
                obfuscation_signals.push(ScriptObfuscationSignal::VbScriptChrAssembly);
            }
            if normalized_text.contains("executeglobal") || normalized_text.contains("execute(") {
                obfuscation_signals
                    .push(ScriptObfuscationSignal::VbScriptDynamicExecutionPrimitive);
            }
        }
        ScriptKind::Batch | ScriptKind::Command => {
            if normalized_text.contains(":~") && normalized_text.matches('%').count() >= 8 {
                obfuscation_signals.push(ScriptObfuscationSignal::CommandVariableSlicing);
            }
            if script_text.matches('^').count() >= 6 {
                obfuscation_signals.push(ScriptObfuscationSignal::CommandCaretEscaping);
            }
        }
        ScriptKind::Shell => {
            if normalized_text.contains("base64 -d") || normalized_text.contains("base64 --decode")
            {
                obfuscation_signals.push(ScriptObfuscationSignal::ShellBase64DecodePipeline);
            }
            if normalized_text.contains("printf") && script_text.matches("\\x").count() >= 4 {
                obfuscation_signals.push(ScriptObfuscationSignal::ShellPrintfHexAssembly);
            }
        }
        ScriptKind::PowerShell => {}
    }

    ScriptAnalysis {
        kind,
        normalized_text,
        string_literals: string_literals.clone(),
        longest_line_len,
        longest_base64_blob_len,
        entropy: assess_entropy_literals(&string_literals),
        obfuscation_signals,
        javascript,
    }
}

fn assess_entropy_literals(string_literals: &[ScriptStringLiteral]) -> ScriptEntropyAssessment {
    let mut high_entropy: Vec<(usize, f64)> = string_literals
        .iter()
        .map(|literal| literal.value.as_str())
        .filter(|value| value.len() > 32)
        .filter_map(|value| {
            let value_entropy = entropy::shannon_entropy(value.as_bytes());
            (value_entropy > 4.5).then_some((value.len(), value_entropy))
        })
        .collect();

    high_entropy.sort_by(|left, right| right.1.total_cmp(&left.1));
    let bonus = match high_entropy.len() {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    let summaries = high_entropy
        .into_iter()
        .take(3)
        .map(|(length, value_entropy)| format!("{length} chars ({value_entropy:.2})"))
        .collect();

    ScriptEntropyAssessment { bonus, summaries }
}
