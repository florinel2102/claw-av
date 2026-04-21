// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::ScriptKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScriptAnalysis {
    pub(crate) kind: ScriptKind,
    pub(crate) normalized_text: String,
    pub(crate) string_literals: Vec<ScriptStringLiteral>,
    pub(crate) longest_line_len: usize,
    pub(crate) longest_base64_blob_len: Option<usize>,
    pub(crate) entropy: ScriptEntropyAssessment,
    pub(crate) obfuscation_signals: Vec<ScriptObfuscationSignal>,
    pub(crate) javascript: Option<JavaScriptAnalysis>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JavaScriptAnalysis {
    pub(crate) analysis_mode: JavaScriptAnalysisMode,
    pub(crate) folded_literals: Vec<String>,
    pub(crate) derived_literals: Vec<String>,
    pub(crate) decoded_literals: Vec<String>,
    pub(crate) module_specifiers: Vec<String>,
    pub(crate) deobfuscation_markers: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JavaScriptAnalysisMode {
    Ast,
    TextFirstFallback,
}

impl JavaScriptAnalysisMode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ast => "ast",
            Self::TextFirstFallback => "text_first_fallback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScriptStringLiteral {
    pub(crate) value: String,
    pub(crate) quote: ScriptStringQuote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScriptEntropyAssessment {
    pub(crate) bonus: usize,
    pub(crate) summaries: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptStringQuote {
    Single,
    Double,
    Backtick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptObfuscationSignal {
    LongLine,
    LongBase64Blob,
    JavaScriptStringFromCharCode,
    JavaScriptAtobDecoding,
    JavaScriptHexEscapeSequences,
    VbScriptChrAssembly,
    VbScriptDynamicExecutionPrimitive,
    CommandVariableSlicing,
    CommandCaretEscaping,
    ShellBase64DecodePipeline,
    ShellPrintfHexAssembly,
}

impl ScriptObfuscationSignal {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LongLine => "long line",
            Self::LongBase64Blob => "long Base64 blob",
            Self::JavaScriptStringFromCharCode => "String.fromCharCode usage",
            Self::JavaScriptAtobDecoding => "atob decoding",
            Self::JavaScriptHexEscapeSequences => "hex escape sequences",
            Self::VbScriptChrAssembly => "Chr() string assembly",
            Self::VbScriptDynamicExecutionPrimitive => "dynamic execution primitive",
            Self::CommandVariableSlicing => "variable slicing",
            Self::CommandCaretEscaping => "caret escaping",
            Self::ShellBase64DecodePipeline => "base64 decode pipeline",
            Self::ShellPrintfHexAssembly => "printf hex assembly",
        }
    }
}
