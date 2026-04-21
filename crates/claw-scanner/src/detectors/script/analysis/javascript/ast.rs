// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::shared::{decode_base64, normalize_template_fragment, push_unique, push_unique_marker};
use crate::detectors::script::analysis::model::{JavaScriptAnalysis, JavaScriptAnalysisMode};
use swc_common::{FileName, SourceMap, sync::Lrc};
use swc_ecma_ast::{
    ArrayLit, BinExpr, BinaryOp, CallExpr, Callee, ExportAll, Expr, ExprOrSpread, ImportDecl, Lit,
    MemberExpr, MemberProp, NamedExport, Program, Tpl, TplElement,
};
use swc_ecma_parser::{EsSyntax, Parser, StringInput, Syntax, lexer::Lexer};
use swc_ecma_visit::{Visit, VisitWith};

pub(super) fn extract_javascript_analysis_ast(script: &str) -> Option<JavaScriptAnalysis> {
    let program = parse_javascript_program(script)?;
    let mut collector = AstSearchSurfaceCollector::default();
    program.visit_with(&mut collector);

    Some(JavaScriptAnalysis {
        analysis_mode: JavaScriptAnalysisMode::Ast,
        folded_literals: collector.literals,
        derived_literals: collector.derived_literals,
        decoded_literals: collector.decoded_literals,
        module_specifiers: collector.modules,
        deobfuscation_markers: collector.markers,
    })
}

fn parse_javascript_program(script: &str) -> Option<Program> {
    let source_map: Lrc<SourceMap> = Default::default();
    let source_file = source_map.new_source_file(
        FileName::Custom("script-analysis.js".into()).into(),
        script.to_string(),
    );
    let lexer = Lexer::new(
        Syntax::Es(EsSyntax {
            jsx: true,
            ..Default::default()
        }),
        Default::default(),
        StringInput::from(&*source_file),
        None,
    );
    let mut parser = Parser::new_from(lexer);

    parser.parse_program().ok()
}

struct AstExpr {
    value: String,
    origin: AstLiteralOrigin,
    markers: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AstLiteralOrigin {
    Raw,
    Derived,
    Decoded,
}

#[derive(Default)]
struct AstSearchSurfaceCollector {
    modules: Vec<String>,
    literals: Vec<String>,
    derived_literals: Vec<String>,
    decoded_literals: Vec<String>,
    markers: Vec<&'static str>,
}

impl Visit for AstSearchSurfaceCollector {
    fn visit_import_decl(&mut self, node: &ImportDecl) {
        push_unique(
            &mut self.modules,
            node.src.value.to_string_lossy().to_ascii_lowercase(),
        );
        node.visit_children_with(self);
    }

    fn visit_call_expr(&mut self, node: &CallExpr) {
        if let Some(module) = extract_module_specifier_from_call(node) {
            push_unique(&mut self.modules, module);
        }
        node.visit_children_with(self);
    }

    fn visit_named_export(&mut self, node: &NamedExport) {
        if let Some(source) = &node.src {
            push_unique(
                &mut self.modules,
                source.value.to_string_lossy().to_ascii_lowercase(),
            );
        }
        node.visit_children_with(self);
    }

    fn visit_export_all(&mut self, node: &ExportAll) {
        push_unique(
            &mut self.modules,
            node.src.value.to_string_lossy().to_ascii_lowercase(),
        );
        node.visit_children_with(self);
    }

    fn visit_expr(&mut self, node: &Expr) {
        // Keep the AST pass intentionally local: we only fold literals that are
        // statically recoverable without control-flow or symbol resolution.
        if let Expr::Tpl(template) = node {
            collect_template_fragments(&mut self.literals, &mut self.derived_literals, template);
        }

        if let Some(evaluated) = evaluate_ast_expr(node) {
            let normalized = evaluated.value.to_ascii_lowercase();
            push_unique(&mut self.literals, normalized.clone());
            match evaluated.origin {
                AstLiteralOrigin::Raw => {}
                AstLiteralOrigin::Derived => {
                    push_unique(&mut self.derived_literals, normalized.clone());
                }
                AstLiteralOrigin::Decoded => {
                    push_unique(&mut self.decoded_literals, normalized.clone());
                }
            }
            for marker in evaluated.markers {
                push_unique_marker(&mut self.markers, marker);
            }
        }

        node.visit_children_with(self);
    }
}

fn extract_module_specifier_from_call(node: &CallExpr) -> Option<String> {
    let is_module_call = match &node.callee {
        Callee::Import(_) => true,
        Callee::Expr(expr) => matches!(&**expr, Expr::Ident(ident) if ident.sym == "require"),
        _ => false,
    };

    if !is_module_call {
        return None;
    }

    let argument = node.args.first()?;
    static_expr_value(&argument.expr).map(|value| value.to_ascii_lowercase())
}

fn evaluate_ast_expr(expr: &Expr) -> Option<AstExpr> {
    match expr {
        Expr::Lit(Lit::Str(value)) => Some(AstExpr {
            value: value.value.to_string_lossy().into_owned(),
            origin: AstLiteralOrigin::Raw,
            markers: Vec::new(),
        }),
        Expr::Tpl(template) => {
            let (value, has_interpolation) = evaluate_ast_template(template)?;
            let mut markers = Vec::new();
            if has_interpolation {
                markers.push("template literal folding");
            }
            Some(AstExpr {
                value,
                origin: if has_interpolation {
                    AstLiteralOrigin::Derived
                } else {
                    AstLiteralOrigin::Raw
                },
                markers,
            })
        }
        Expr::Paren(paren) => evaluate_ast_expr(&paren.expr),
        Expr::Bin(bin) => evaluate_ast_concat(bin),
        Expr::Call(call) => evaluate_ast_call(call),
        _ => None,
    }
}

fn static_expr_value(expr: &Expr) -> Option<String> {
    evaluate_ast_expr(expr).map(|expr| expr.value)
}

fn evaluate_ast_template(template: &Tpl) -> Option<(String, bool)> {
    let mut value = String::new();
    let mut has_interpolation = false;

    for (index, quasi) in template.quasis.iter().enumerate() {
        value.push_str(&template_element_text(quasi));
        if let Some(expr) = template.exprs.get(index) {
            value.push_str(&evaluate_ast_expr(expr)?.value);
            has_interpolation = true;
        }
    }

    Some((value, has_interpolation))
}

fn collect_template_fragments(
    literals: &mut Vec<String>,
    derived_literals: &mut Vec<String>,
    template: &Tpl,
) {
    if template.exprs.is_empty() {
        return;
    }

    for quasi in &template.quasis {
        let fragment = template_element_text(quasi);
        let cleaned = normalize_template_fragment(&fragment);
        if !cleaned.is_empty() {
            push_unique(literals, cleaned.clone());
            push_unique(derived_literals, cleaned);
        }
    }
}

fn template_element_text(element: &TplElement) -> String {
    element
        .cooked
        .as_ref()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| element.raw.to_string())
}

fn evaluate_ast_concat(bin: &BinExpr) -> Option<AstExpr> {
    if bin.op != BinaryOp::Add {
        return None;
    }

    let left = evaluate_ast_expr(&bin.left)?;
    let right = evaluate_ast_expr(&bin.right)?;
    let mut markers = left.markers;
    markers.extend(right.markers);
    push_unique_marker(&mut markers, "literal concatenation folding");

    Some(AstExpr {
        value: format!("{}{}", left.value, right.value),
        origin: AstLiteralOrigin::Derived,
        markers,
    })
}

fn evaluate_ast_call(call: &CallExpr) -> Option<AstExpr> {
    // The ordering matters only for readability; each evaluator is mutually
    // exclusive and returns a single folded literal when it can prove it safely.
    evaluate_ast_array_join(call)
        .or_else(|| evaluate_ast_string_from_char_code(call))
        .or_else(|| evaluate_ast_atob(call))
        .or_else(|| evaluate_ast_buffer_to_string(call))
}

fn evaluate_ast_array_join(call: &CallExpr) -> Option<AstExpr> {
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    let Expr::Member(MemberExpr { obj, prop, .. }) = &**callee else {
        return None;
    };
    if !matches!(prop, MemberProp::Ident(ident) if ident.sym == "join") {
        return None;
    }
    let Expr::Array(ArrayLit { elems, .. }) = &**obj else {
        return None;
    };

    let mut parts = Vec::new();
    for element in elems {
        let element = element.as_ref()?;
        if element.spread.is_some() {
            return None;
        }
        parts.push(evaluate_ast_expr(&element.expr)?.value);
    }

    let separator = if let Some(argument) = call.args.first() {
        if argument.spread.is_some() {
            return None;
        }
        evaluate_ast_expr(&argument.expr)?.value
    } else {
        String::from(",")
    };

    Some(AstExpr {
        value: parts.join(&separator),
        origin: AstLiteralOrigin::Derived,
        markers: vec!["array join folding"],
    })
}

fn evaluate_ast_string_from_char_code(call: &CallExpr) -> Option<AstExpr> {
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    let Expr::Member(MemberExpr { obj, prop, .. }) = &**callee else {
        return None;
    };
    if !matches!(prop, MemberProp::Ident(ident) if ident.sym == "fromCharCode") {
        return None;
    }
    if !matches!(&**obj, Expr::Ident(ident) if ident.sym == "String") {
        return None;
    }

    let mut value = String::new();
    for argument in &call.args {
        if argument.spread.is_some() {
            return None;
        }
        let number = parse_ast_number_literal(&argument.expr)?;
        value.push(char::from_u32(number)?);
    }

    Some(AstExpr {
        value,
        origin: AstLiteralOrigin::Derived,
        markers: vec!["String.fromCharCode folding"],
    })
}

fn evaluate_ast_atob(call: &CallExpr) -> Option<AstExpr> {
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    if !matches!(&**callee, Expr::Ident(ident) if ident.sym == "atob") {
        return None;
    }
    let encoded = evaluate_ast_expr(first_non_spread_arg(call.args.as_slice())?)?.value;
    let decoded = decode_base64(&encoded)?;

    Some(AstExpr {
        value: decoded,
        origin: AstLiteralOrigin::Decoded,
        markers: vec!["atob literal decode"],
    })
}

fn evaluate_ast_buffer_to_string(call: &CallExpr) -> Option<AstExpr> {
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    let Expr::Member(MemberExpr { obj, prop, .. }) = &**callee else {
        return None;
    };
    if !matches!(prop, MemberProp::Ident(ident) if ident.sym == "toString") {
        return None;
    }
    let Expr::Call(buffer_call) = &**obj else {
        return None;
    };
    if !is_buffer_from_call(buffer_call) {
        return None;
    }

    let encoded = evaluate_ast_expr(first_non_spread_arg(buffer_call.args.as_slice())?)?.value;
    let encoding = evaluate_ast_expr(second_non_spread_arg(buffer_call.args.as_slice())?)?.value;
    if !encoding.eq_ignore_ascii_case("base64") {
        return None;
    }

    Some(AstExpr {
        value: decode_base64(&encoded)?,
        origin: AstLiteralOrigin::Decoded,
        markers: vec!["Buffer.from base64 decode"],
    })
}

fn is_buffer_from_call(call: &CallExpr) -> bool {
    let Callee::Expr(callee) = &call.callee else {
        return false;
    };
    let Expr::Member(MemberExpr { obj, prop, .. }) = &**callee else {
        return false;
    };

    matches!(&**obj, Expr::Ident(ident) if ident.sym == "Buffer")
        && matches!(prop, MemberProp::Ident(ident) if ident.sym == "from")
}

fn first_non_spread_arg(args: &[ExprOrSpread]) -> Option<&Expr> {
    let argument = args.first()?;
    argument.spread.is_none().then_some(&argument.expr)
}

fn second_non_spread_arg(args: &[ExprOrSpread]) -> Option<&Expr> {
    let argument = args.get(1)?;
    argument.spread.is_none().then_some(&argument.expr)
}

fn parse_ast_number_literal(expr: &Expr) -> Option<u32> {
    match expr {
        Expr::Lit(Lit::Num(number)) => {
            let value = number.value;
            (value.fract() == 0.0 && value >= 0.0 && value <= u32::MAX as f64)
                .then_some(value as u32)
        }
        Expr::Paren(paren) => parse_ast_number_literal(&paren.expr),
        _ => None,
    }
}
