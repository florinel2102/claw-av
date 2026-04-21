// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::shared::{decode_base64, normalize_template_fragment, push_unique, push_unique_marker};
use crate::detectors::script::analysis::model::{JavaScriptAnalysis, JavaScriptAnalysisMode};

pub(super) fn extract_javascript_analysis_text_first(script: &str) -> JavaScriptAnalysis {
    // This path intentionally mirrors only the highest-value literal folding so
    // invalid JavaScript still exposes useful search surfaces to detectors.
    let mut modules = Vec::new();
    let mut literals = Vec::new();
    let mut derived_literals = Vec::new();
    let mut decoded_literals = Vec::new();
    let mut markers = Vec::new();

    collect_folded_expressions(
        script,
        &mut modules,
        &mut literals,
        &mut derived_literals,
        &mut decoded_literals,
        &mut markers,
    );
    collect_template_literal_static_fragments(script, &mut literals, &mut derived_literals);
    collect_static_imports(script, &mut modules, &mut markers);
    collect_atob_decodes(
        script,
        &mut modules,
        &mut literals,
        &mut derived_literals,
        &mut decoded_literals,
        &mut markers,
    );
    collect_buffer_from_decodes(
        script,
        &mut modules,
        &mut literals,
        &mut derived_literals,
        &mut decoded_literals,
        &mut markers,
    );

    JavaScriptAnalysis {
        analysis_mode: JavaScriptAnalysisMode::TextFirstFallback,
        folded_literals: literals,
        derived_literals,
        decoded_literals,
        module_specifiers: modules,
        deobfuscation_markers: markers,
    }
}

struct TextExpr {
    value: String,
    end: usize,
    markers: Vec<&'static str>,
}

struct TemplateFragments {
    fragments: Vec<String>,
    end: usize,
}

fn collect_template_literal_static_fragments(
    script: &str,
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
) {
    let mut i = 0;
    while i < script.len() {
        let Some(template) = parse_template_static_fragments_at(script, i) else {
            i = next_char_boundary(script, i);
            continue;
        };

        for fragment in template.fragments {
            let cleaned = normalize_template_fragment(&fragment);
            if !cleaned.is_empty() {
                push_unique(literals, cleaned.clone());
                push_unique(derived_literals, cleaned);
            }
        }

        i = template.end;
    }
}

fn collect_folded_expressions(
    script: &str,
    modules: &mut Vec<String>,
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
    decoded_literals: &mut Vec<String>,
    markers: &mut Vec<&'static str>,
) {
    let mut i = 0;
    while i < script.len() {
        // Scan the raw text left-to-right because the fallback has no parser to
        // delimit expressions for us after the source is already malformed.
        if let Some(expr) = parse_string_expression_at(script, i) {
            let lowered = expr.value.to_ascii_lowercase();
            let prefix = script[..i].trim_end();
            if prefix.ends_with("require(") || prefix.ends_with("import(") {
                push_unique(modules, lowered.clone());
            }
            push_unique(literals, lowered.clone());
            if expr.markers.iter().any(|marker| {
                matches!(*marker, "atob literal decode" | "Buffer.from base64 decode")
            }) {
                push_unique(decoded_literals, lowered);
            } else if !expr.markers.is_empty() {
                push_unique(derived_literals, lowered);
            }

            for marker in expr.markers {
                push_unique_marker(markers, marker);
            }
            i = expr.end;
            continue;
        }
        i = next_char_boundary(script, i);
    }
}

fn merge_decoded_surface(
    decoded: &str,
    marker: &'static str,
    modules: &mut Vec<String>,
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
    decoded_literals: &mut Vec<String>,
    markers: &mut Vec<&'static str>,
) {
    let lowered = decoded.to_ascii_lowercase();
    push_unique(literals, lowered.clone());
    push_unique(decoded_literals, lowered);
    push_unique_marker(markers, marker);
    collect_folded_expressions(
        decoded,
        modules,
        literals,
        derived_literals,
        decoded_literals,
        markers,
    );
    collect_static_imports(decoded, modules, markers);
}

fn collect_atob_decodes(
    script: &str,
    modules: &mut Vec<String>,
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
    decoded_literals: &mut Vec<String>,
    markers: &mut Vec<&'static str>,
) {
    let mut search = 0;
    while let Some(relative) = script[search..].find("atob") {
        let start = search + relative;
        let end = start + "atob".len();
        if is_ident_char(prev_char(script, start)) {
            search = end;
            continue;
        }
        let open = skip_ws(script, end);
        if char_at(script, open) != Some('(') {
            search = end;
            continue;
        }
        let Some(close) = find_matching(script, open, '(', ')') else {
            search = end;
            continue;
        };
        let Some(encoded) = evaluate_expr(&script[open + 1..close]) else {
            search = close + 1;
            continue;
        };
        if let Some(decoded) = decode_base64(&encoded) {
            merge_decoded_surface(
                &decoded,
                "atob literal decode",
                modules,
                literals,
                derived_literals,
                decoded_literals,
                markers,
            );
        }
        search = close + 1;
    }
}

fn collect_buffer_from_decodes(
    script: &str,
    modules: &mut Vec<String>,
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
    decoded_literals: &mut Vec<String>,
    markers: &mut Vec<&'static str>,
) {
    let mut search = 0;
    while let Some(relative) = script[search..].find("Buffer.from") {
        let start = search + relative;
        let end = start + "Buffer.from".len();
        if is_ident_char(prev_char(script, start)) {
            search = end;
            continue;
        }
        let open = skip_ws(script, end);
        if char_at(script, open) != Some('(') {
            search = end;
            continue;
        }
        let Some(close) = find_matching(script, open, '(', ')') else {
            search = end;
            continue;
        };
        let Some(args) = split_top_level(&script[open + 1..close], ',') else {
            search = close + 1;
            continue;
        };
        if args.len() < 2 {
            search = close + 1;
            continue;
        }
        let Some(encoded) = evaluate_expr(args[0]) else {
            search = close + 1;
            continue;
        };
        let Some(encoding) = evaluate_expr(args[1]) else {
            search = close + 1;
            continue;
        };
        if !encoding.eq_ignore_ascii_case("base64") {
            search = close + 1;
            continue;
        }

        let after_call = skip_ws(script, close + 1);
        if char_at(script, after_call) != Some('.')
            || !script[after_call + 1..].starts_with("toString")
        {
            search = close + 1;
            continue;
        }
        let to_string_open = skip_ws(script, after_call + 1 + "toString".len());
        if char_at(script, to_string_open) != Some('(') {
            search = close + 1;
            continue;
        }
        let Some(to_string_close) = find_matching(script, to_string_open, '(', ')') else {
            search = close + 1;
            continue;
        };

        if let Some(decoded) = decode_base64(&encoded) {
            merge_decoded_surface(
                &decoded,
                "Buffer.from base64 decode",
                modules,
                literals,
                derived_literals,
                decoded_literals,
                markers,
            );
        }
        search = to_string_close + 1;
    }
}

fn collect_static_imports(
    script: &str,
    modules: &mut Vec<String>,
    markers: &mut Vec<&'static str>,
) {
    let mut search = 0;
    while let Some(relative) = script[search..].find("import") {
        let start = search + relative;
        let after_kw = start + "import".len();
        let before = prev_char(script, start);
        let after = char_at(script, after_kw);
        if is_ident_char(before) || matches!(after, Some('(') | Some('.')) {
            search = after_kw;
            continue;
        }
        let statement_end = find_statement_end(script, start);
        let statement = &script[start..statement_end];
        if let Some(from_pos) = find_from_token(statement) {
            let arg = statement[from_pos..].trim_start();
            let arg = if arg.starts_with("from") {
                arg["from".len()..].trim_start()
            } else {
                arg
            };
            if let Some(expr) = parse_string_expression_at(arg, 0) {
                push_unique(modules, expr.value.to_ascii_lowercase());
                for marker in expr.markers {
                    push_unique_marker(markers, marker);
                }
            }
        }
        search = statement_end;
    }
}

fn parse_string_expression_at(src: &str, start: usize) -> Option<TextExpr> {
    parse_concat_at(src, start)
        .or_else(|| parse_array_join_at(src, start))
        .or_else(|| parse_from_char_code_at(src, start))
        .or_else(|| parse_string_literal_at(src, start))
}

fn parse_concat_at(src: &str, start: usize) -> Option<TextExpr> {
    let first = parse_concat_term_at(src, start)?;
    let op = skip_ws(src, first.end);
    if char_at(src, op) != Some('+') {
        return None;
    }

    let mut result = first.value;
    let mut end = op + 1;
    let mut markers = first.markers;
    push_unique_marker(&mut markers, "literal concatenation folding");

    loop {
        let term_start = skip_ws(src, end);
        let term = parse_concat_term_at(src, term_start)?;
        result.push_str(&term.value);
        end = term.end;
        for marker in term.markers {
            push_unique_marker(&mut markers, marker);
        }
        let next_op = skip_ws(src, end);
        if char_at(src, next_op) != Some('+') {
            break;
        }
        end = next_op + 1;
    }

    Some(TextExpr {
        value: result,
        end,
        markers,
    })
}

fn parse_concat_term_at(src: &str, start: usize) -> Option<TextExpr> {
    let s = skip_ws(src, start);
    if char_at(src, s) == Some('(') {
        let close = find_matching(src, s, '(', ')')?;
        let inner = evaluate_expr(&src[s + 1..close])?;
        return Some(TextExpr {
            value: inner,
            end: close + 1,
            markers: Vec::new(),
        });
    }
    parse_array_join_at(src, s)
        .or_else(|| parse_from_char_code_at(src, s))
        .or_else(|| parse_string_literal_at(src, s))
}

fn parse_array_join_at(src: &str, start: usize) -> Option<TextExpr> {
    let s = skip_ws(src, start);
    if char_at(src, s) != Some('[') {
        return None;
    }
    let close_bracket = find_matching(src, s, '[', ']')?;
    let parts = split_top_level(&src[s + 1..close_bracket], ',')?;
    let items: Option<Vec<_>> = parts
        .iter()
        .filter(|part| !part.trim().is_empty())
        .map(|part| evaluate_expr(part))
        .collect();
    let dot = skip_ws(src, close_bracket + 1);
    if char_at(src, dot) != Some('.') {
        return None;
    }
    if !src[dot + 1..].starts_with("join") {
        return None;
    }
    let open_paren = skip_ws(src, dot + 1 + "join".len());
    if char_at(src, open_paren) != Some('(') {
        return None;
    }
    let close_paren = find_matching(src, open_paren, '(', ')')?;
    let separator_expr = &src[open_paren + 1..close_paren];
    let separator = if separator_expr.trim().is_empty() {
        String::from(",")
    } else {
        evaluate_expr(separator_expr)?
    };
    Some(TextExpr {
        value: items?.join(&separator),
        end: close_paren + 1,
        markers: vec!["array join folding"],
    })
}

fn parse_from_char_code_at(src: &str, start: usize) -> Option<TextExpr> {
    let s = skip_ws(src, start);
    let needle = "String.fromCharCode";
    if !src[s..].starts_with(needle) {
        return None;
    }
    let open = skip_ws(src, s + needle.len());
    if char_at(src, open) != Some('(') {
        return None;
    }
    let close = find_matching(src, open, '(', ')')?;
    let args = split_top_level(&src[open + 1..close], ',')?;
    let mut value = String::new();
    for arg in &args {
        let number = parse_number_literal(arg.trim())?;
        value.push(char::from_u32(number)?);
    }
    Some(TextExpr {
        value,
        end: close + 1,
        markers: vec!["String.fromCharCode folding"],
    })
}

fn parse_string_literal_at(src: &str, start: usize) -> Option<TextExpr> {
    let s = skip_ws(src, start);
    let quote = char_at(src, s)?;
    if !matches!(quote, '\'' | '"' | '`') {
        return None;
    }

    let mut i = s + quote.len_utf8();
    let mut value = String::new();
    let mut markers = Vec::new();
    let mut has_interpolation = false;

    while i < src.len() {
        let ch = char_at(src, i)?;
        if ch == '\\' {
            let (escaped, next) = parse_escape(src, i)?;
            value.push(escaped);
            i = next;
            continue;
        }
        if quote == '`' && ch == '$' && src[i..].starts_with("${") {
            let open = i + 1;
            let close = find_matching(src, open, '{', '}')?;
            value.push_str(&evaluate_expr(&src[open + 1..close])?);
            i = close + 1;
            has_interpolation = true;
            continue;
        }
        if ch == quote {
            if has_interpolation {
                push_unique_marker(&mut markers, "template literal folding");
            }
            return Some(TextExpr {
                value,
                end: i + quote.len_utf8(),
                markers,
            });
        }
        if quote != '`' && matches!(ch, '\n' | '\r') {
            return None;
        }
        value.push(ch);
        i = next_char_boundary(src, i);
    }
    None
}

fn parse_template_static_fragments_at(src: &str, start: usize) -> Option<TemplateFragments> {
    let s = skip_ws(src, start);
    if char_at(src, s) != Some('`') {
        return None;
    }

    let mut i = s + '`'.len_utf8();
    let mut current = String::new();
    let mut fragments = Vec::new();
    let mut has_interpolation = false;

    while i < src.len() {
        let ch = char_at(src, i)?;
        if ch == '\\' {
            let (escaped, next) = parse_escape(src, i)?;
            current.push(escaped);
            i = next;
            continue;
        }
        if ch == '$' && src[i..].starts_with("${") {
            if !current.trim().is_empty() {
                fragments.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
            let open = i + 1;
            let close = find_matching(src, open, '{', '}')?;
            i = close + 1;
            has_interpolation = true;
            continue;
        }
        if ch == '`' {
            if !current.trim().is_empty() {
                fragments.push(current);
            }
            return has_interpolation.then_some(TemplateFragments {
                fragments,
                end: i + '`'.len_utf8(),
            });
        }

        current.push(ch);
        i = next_char_boundary(src, i);
    }

    None
}

fn evaluate_expr(expr: &str) -> Option<String> {
    let expr = expr.trim();
    if expr.starts_with('(') && expr.ends_with(')') {
        if let Some(close) = find_matching(expr, 0, '(', ')') {
            if close + 1 == expr.len() {
                return evaluate_expr(&expr[1..close]);
            }
        }
    }
    let e = parse_string_expression_at(expr, 0)?;
    (skip_ws(expr, e.end) == expr.len()).then_some(e.value)
}

fn find_matching(text: &str, open_idx: usize, open: char, close: char) -> Option<usize> {
    if char_at(text, open_idx) != Some(open) {
        return None;
    }
    let mut depth = 1usize;
    let mut i = next_char_boundary(text, open_idx);
    while i < text.len() {
        match char_at(text, i)? {
            q @ ('\'' | '"' | '`') => {
                i = skip_string(text, i, q)?;
                continue;
            }
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i = next_char_boundary(text, i);
    }
    None
}

fn skip_string(text: &str, start: usize, quote: char) -> Option<usize> {
    let mut i = next_char_boundary(text, start);
    while i < text.len() {
        let ch = char_at(text, i)?;
        if ch == '\\' {
            i = next_char_boundary(text, next_char_boundary(text, i));
            continue;
        }
        if quote == '`' && ch == '$' && text[i..].starts_with("${") {
            let open = i + 1;
            let close = find_matching(text, open, '{', '}')?;
            i = next_char_boundary(text, close);
            continue;
        }
        i = next_char_boundary(text, i);
        if ch == quote {
            return Some(i);
        }
    }
    None
}

fn split_top_level<'a>(text: &'a str, delimiter: char) -> Option<Vec<&'a str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    let mut depth = (0usize, 0usize, 0usize);
    while i < text.len() {
        match char_at(text, i)? {
            q @ ('\'' | '"' | '`') => {
                i = skip_string(text, i, q)?;
                continue;
            }
            '(' => depth.0 += 1,
            ')' => depth.0 = depth.0.saturating_sub(1),
            '[' => depth.1 += 1,
            ']' => depth.1 = depth.1.saturating_sub(1),
            '{' => depth.2 += 1,
            '}' => depth.2 = depth.2.saturating_sub(1),
            c if c == delimiter && depth == (0, 0, 0) => {
                parts.push(&text[start..i]);
                start = next_char_boundary(text, i);
            }
            _ => {}
        }
        i = next_char_boundary(text, i);
    }
    parts.push(&text[start..]);
    Some(parts)
}

fn parse_escape(src: &str, backslash: usize) -> Option<(char, usize)> {
    let escape_index = next_char_boundary(src, backslash);
    let escaped = char_at(src, escape_index)?;
    let next = next_char_boundary(src, escape_index);
    match escaped {
        'n' => Some(('\n', next)),
        'r' => Some(('\r', next)),
        't' => Some(('\t', next)),
        '\\' | '\'' | '"' | '`' => Some((escaped, next)),
        'x' => {
            let end = next_char_boundary(src, next_char_boundary(src, escape_index));
            let hex = src.get(next..end)?;
            Some((char::from(u8::from_str_radix(hex, 16).ok()?), end))
        }
        _ => Some((escaped, next)),
    }
}

fn parse_number_literal(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(binary) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        u32::from_str_radix(binary, 2).ok()
    } else {
        s.parse().ok()
    }
}

fn find_statement_end(script: &str, start: usize) -> usize {
    let mut i = start;
    while i < script.len() {
        match char_at(script, i) {
            Some(q @ ('\'' | '"' | '`')) => {
                i = skip_string(script, i, q).unwrap_or(script.len());
                continue;
            }
            Some(';') | Some('\n') => return i,
            Some(_) => i = next_char_boundary(script, i),
            None => break,
        }
    }
    script.len()
}

fn find_from_token(statement: &str) -> Option<usize> {
    let mut search = 0;
    while let Some(relative) = statement[search..].find("from") {
        let index = search + relative;
        let before = prev_char(statement, index);
        let after = char_at(statement, index + "from".len());
        if !is_ident_char(before) && !is_ident_char(after) {
            return Some(index);
        }
        search = index + "from".len();
    }
    None
}

fn skip_ws(text: &str, mut index: usize) -> usize {
    while let Some(ch) = char_at(text, index) {
        if !ch.is_whitespace() {
            break;
        }
        index = next_char_boundary(text, index);
    }
    index
}

fn next_char_boundary(text: &str, index: usize) -> usize {
    text[index..]
        .char_indices()
        .nth(1)
        .map_or(text.len(), |(offset, _)| index + offset)
}

fn char_at(text: &str, index: usize) -> Option<char> {
    text.get(index..)?.chars().next()
}

fn prev_char(text: &str, index: usize) -> Option<char> {
    text.get(..index)?.chars().next_back()
}

fn is_ident_char(ch: Option<char>) -> bool {
    ch.is_some_and(|c| c == '_' || c == '$' || c.is_ascii_alphanumeric())
}
