// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::ScriptKind;

use super::model::{ScriptStringLiteral, ScriptStringQuote};

// Keep literal extraction deliberately lightweight for the first slice: we only need
// stable quoted fragments that future detectors can score or derive from.
pub(super) fn extract_string_literals(
    kind: ScriptKind,
    script_text: &str,
) -> Vec<ScriptStringLiteral> {
    let mut literals = Vec::new();
    let mut chars = script_text.chars().peekable();

    while let Some(character) = chars.next() {
        let Some((quote, quote_kind)) = string_quote(kind, character) else {
            continue;
        };

        let mut value = String::new();
        let mut escaped = false;

        while let Some(next_character) = chars.next() {
            if is_escape_character(kind, quote_kind, next_character, escaped) {
                escaped = true;
                continue;
            }

            if escaped {
                value.push(next_character);
                escaped = false;
                continue;
            }

            if next_character == quote {
                if is_doubled_quote_escape(kind, quote_kind, &mut chars) {
                    value.push(next_character);
                    continue;
                }

                literals.push(ScriptStringLiteral {
                    value,
                    quote: quote_kind,
                });
                break;
            }

            value.push(next_character);
        }
    }

    literals
}

fn string_quote(kind: ScriptKind, character: char) -> Option<(char, ScriptStringQuote)> {
    match (kind, character) {
        (_, '\'') => Some(('\'', ScriptStringQuote::Single)),
        (_, '"') => Some(('"', ScriptStringQuote::Double)),
        (ScriptKind::JavaScript, '`') => Some(('`', ScriptStringQuote::Backtick)),
        _ => None,
    }
}

fn is_escape_character(
    kind: ScriptKind,
    quote_kind: ScriptStringQuote,
    character: char,
    escaped: bool,
) -> bool {
    if escaped {
        return false;
    }

    match (kind, quote_kind, character) {
        (ScriptKind::PowerShell, ScriptStringQuote::Double, '`') => true,
        (ScriptKind::JavaScript, _, '\\') => true,
        (ScriptKind::VBScript, _, _) => false,
        (ScriptKind::Batch | ScriptKind::Command | ScriptKind::Shell, _, '\\') => true,
        _ => false,
    }
}

fn is_doubled_quote_escape(
    kind: ScriptKind,
    quote_kind: ScriptStringQuote,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> bool {
    matches!(
        (kind, quote_kind),
        (ScriptKind::PowerShell, ScriptStringQuote::Single)
    ) && matches!(chars.peek(), Some('\''))
        && chars.next().is_some()
}
