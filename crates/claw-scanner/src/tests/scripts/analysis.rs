// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    detectors::script::analysis::{
        JavaScriptAnalysisMode, ScriptObfuscationSignal, ScriptStringQuote, analyze_script_text,
    },
    domain::ScriptKind,
};

#[test]
fn script_analysis_extracts_common_structure_signals() {
    let base64_blob = "QUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVm";
    let script_text = format!("var payload=\"{base64_blob}\";{}\n", "a".repeat(170));

    let analysis = analyze_script_text(ScriptKind::JavaScript, &script_text);

    assert!(analysis.longest_line_len >= 170);
    assert_eq!(analysis.longest_base64_blob_len, Some(base64_blob.len()));
    assert!(
        analysis
            .obfuscation_signals
            .contains(&ScriptObfuscationSignal::LongLine)
    );
    assert!(
        analysis
            .obfuscation_signals
            .contains(&ScriptObfuscationSignal::LongBase64Blob)
    );
    assert!(analysis.normalized_text.contains("var payload=\"qujdzgvm"));
}

#[test]
fn script_analysis_extracts_string_literals_and_family_specific_signals() {
    let script_text = r#"var stage="hello";var shell='world';var payload=`tick`;String.fromCharCode(101,118,97,108);eval(atob(stage));"#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);

    assert_eq!(analysis.string_literals.len(), 3);
    assert_eq!(analysis.string_literals[0].value, "hello");
    assert_eq!(analysis.string_literals[0].quote, ScriptStringQuote::Double);
    assert_eq!(analysis.string_literals[1].value, "world");
    assert_eq!(analysis.string_literals[1].quote, ScriptStringQuote::Single);
    assert_eq!(analysis.string_literals[2].value, "tick");
    assert_eq!(
        analysis.string_literals[2].quote,
        ScriptStringQuote::Backtick
    );
    assert!(
        analysis
            .obfuscation_signals
            .contains(&ScriptObfuscationSignal::JavaScriptStringFromCharCode)
    );
    assert!(
        analysis
            .obfuscation_signals
            .contains(&ScriptObfuscationSignal::JavaScriptAtobDecoding)
    );
}

#[test]
fn script_analysis_extracts_nodejs_search_surfaces_for_javascript() {
    let script_text = r#"
        const storage = require(`${'f'}s`);
        const transport = require(['h', 't', 't', 'p', 's'].join(''));
        const wallet = "meta" + "mask";
        const root = Buffer.from("TG9jYWwgRXh0ZW5zaW9uIFNldHRpbmdz", "base64").toString("utf8");
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .module_specifiers
            .iter()
            .any(|value| value == "fs")
    );
    assert!(
        javascript
            .module_specifiers
            .iter()
            .any(|value| value == "https")
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("metamask"))
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("local extension settings"))
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"literal concatenation folding")
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"Buffer.from base64 decode")
    );
}

#[test]
fn script_analysis_extracts_ast_module_specifiers_for_javascript_exports() {
    let script_text = r#"
        export { default as client } from "axios";
        export * from "node:fs";
        const fragment = `Local Extension Settings/${profile}`;
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .module_specifiers
            .iter()
            .any(|value| value == "axios")
    );
    assert!(
        javascript
            .module_specifiers
            .iter()
            .any(|value| value == "node:fs")
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("local extension settings"))
    );
    assert_eq!(javascript.analysis_mode, JavaScriptAnalysisMode::Ast);
}

#[test]
fn script_analysis_falls_back_to_text_first_when_ast_parse_fails() {
    let script_text = r#"
        const wallet = "meta" + "mask";
        function (
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("metamask"))
    );
    assert_eq!(
        javascript.analysis_mode,
        JavaScriptAnalysisMode::TextFirstFallback
    );
}

#[test]
fn script_analysis_uses_ast_literal_folding_for_commented_javascript_expressions() {
    let script_text = r#"
        const target = ("meta" /* keep */ + "mask");
        const transport = ["h", /* gap */ "t", "t", "p", "s"].join("");
        const decoded = atob(
            "TG9jYWwgRXh0ZW5zaW9uIFNldHRpbmdz"
        );
        const fromChars = String.fromCharCode(
            101, 120, 111, 100, 117, 115
        );
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("metamask"))
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value == "https")
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("local extension settings"))
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("exodus"))
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"literal concatenation folding")
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"array join folding")
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"atob literal decode")
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"String.fromCharCode folding")
    );
}

#[test]
fn script_analysis_uses_javascript_join_default_comma_separator() {
    let script_text = r#"
        const target = ["meta", "mask"].join();
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value == "meta,mask")
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"array join folding")
    );
}

#[test]
fn script_analysis_prefers_ast_on_valid_javascript_when_text_first_would_miss_features() {
    let script_text = r#"
        export { default as client } from "axios";
        const target = ("meta" /* keep */ + "mask");
    "#;

    let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
    let javascript = analysis.javascript.as_ref().expect("javascript analysis");

    assert!(
        javascript
            .module_specifiers
            .iter()
            .any(|value| value == "axios")
    );
    assert!(
        javascript
            .folded_literals
            .iter()
            .any(|value| value.contains("metamask"))
    );
    assert!(
        javascript
            .deobfuscation_markers
            .contains(&"literal concatenation folding")
    );
}

#[test]
fn script_analysis_treats_powershell_backtick_as_escape_not_template_delimiter() {
    let script_text = r#"$a = "he`"llo"; $b = 'it''s'; $c = `"$d"#;

    let analysis = analyze_script_text(ScriptKind::PowerShell, script_text);

    assert_eq!(analysis.string_literals.len(), 2);
    assert_eq!(analysis.string_literals[0].value, "he\"llo");
    assert_eq!(analysis.string_literals[0].quote, ScriptStringQuote::Double);
    assert_eq!(analysis.string_literals[1].value, "it's");
    assert_eq!(analysis.string_literals[1].quote, ScriptStringQuote::Single);
}

#[test]
fn script_analysis_does_not_treat_backslash_as_vbscript_escape() {
    let script_text = r#"msg = "hello\"world""#;

    let analysis = analyze_script_text(ScriptKind::VBScript, script_text);

    assert_eq!(analysis.string_literals.len(), 1);
    assert_eq!(analysis.string_literals[0].value, r#"hello\"#);
    assert_eq!(analysis.string_literals[0].quote, ScriptStringQuote::Double);
}
