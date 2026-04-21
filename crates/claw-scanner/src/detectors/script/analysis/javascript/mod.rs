// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod ast;
mod shared;
mod text_first;

use super::model::JavaScriptAnalysis;

pub(super) fn extract_javascript_analysis(script: &str) -> JavaScriptAnalysis {
    // Use the real parser whenever possible and keep the legacy text-first path
    // only as resilience for syntactically broken or heavily truncated samples.
    ast::extract_javascript_analysis_ast(script)
        .unwrap_or_else(|| text_first::extract_javascript_analysis_text_first(script))
}
