// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, ScriptKind, Severity},
};

use super::{
    analysis::analyze_script_text,
    common::{
        ScriptSignalCategory, WeightedIndicator, collect_present_script_categories,
        dedup_weighted_hits, format_script_categories, format_weighted_hit_labels,
        match_weighted_contains, match_weighted_literals, primary_script_category_overlap,
        score_weighted_hits, with_common_script_evidence,
    },
};

pub(crate) struct SuspiciousNodeJsDetector;

const NODE_INDICATORS: &[WeightedIndicator] = &[
    ("readfilesync(", 2, "readFileSync()"),
    ("createreadstream(", 2, "createReadStream()"),
    ("process.env.appdata", 1, "env profile lookup"),
    ("process.env.home", 1, "env profile lookup"),
    ("os.homedir(", 1, "os.homedir()"),
    ("child_process", 1, "child_process"),
];

const TARGET_INDICATORS: &[WeightedIndicator] = &[
    ("metamask", 3, "MetaMask"),
    ("phantom", 3, "Phantom"),
    ("exodus", 3, "Exodus"),
    ("atomic wallet", 3, "Atomic Wallet"),
    ("wallet.dat", 3, "wallet.dat"),
    ("local extension settings", 3, "Local Extension Settings"),
    ("login data", 2, "Login Data"),
    ("leveldb", 1, "LevelDB"),
    ("cookies", 1, "Cookies"),
];

const EXFIL_INDICATORS: &[WeightedIndicator] = &[
    ("https.request", 2, "https.request"),
    ("http.request", 2, "http.request"),
    ("axios.post", 2, "axios.post"),
    ("discord.com/api/webhooks", 2, "Discord webhook"),
    ("api.telegram.org", 2, "Telegram API"),
    ("fetch(", 1, "fetch()"),
    ("formdata", 1, "FormData"),
    ("multipart/form-data", 1, "multipart upload"),
];

const OBFUSCATION_INDICATORS: &[WeightedIndicator] = &[
    ("eval(", 2, "eval()"),
    ("new function(", 2, "new Function()"),
    ("vm.runinthiscontext(", 2, "vm.runInThisContext()"),
    ("string.fromcharcode", 2, "String.fromCharCode"),
    ("[\"constructor\"]", 2, "[\"constructor\"]"),
    ("atob(", 1, "atob()"),
    ("unescape(", 1, "unescape()"),
];

const FS_MODULES: &[&str] = &["fs", "node:fs"];

const THRESHOLD: usize = 8;
const THRESHOLD_WITH_OBFUSCATION: usize = 7;
const MIN_NODE_SCORE: usize = 2;
const MIN_TARGET_SCORE: usize = 4;
const MIN_EXFIL_SCORE: usize = 2;

impl Detector for SuspiciousNodeJsDetector {
    fn id(&self) -> &'static str {
        "script.nodejs"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Script))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(ScriptKind::JavaScript) = context.script_kind else {
            return Ok(Vec::new());
        };
        let Some(script_text) = context.script_text else {
            return Ok(Vec::new());
        };

        let analysis = analyze_script_text(ScriptKind::JavaScript, script_text);
        let javascript = analysis
            .javascript
            .as_ref()
            .expect("javascript analysis should exist for JavaScript scripts");
        let source = &analysis.normalized_text;
        let modules = &javascript.module_specifiers;
        let literals = &javascript.folded_literals;

        let node_hits = {
            let mut hits = match_weighted_contains(source, NODE_INDICATORS);
            if FS_MODULES
                .iter()
                .any(|module| modules.iter().any(|value| value == *module))
            {
                hits.push(("fs module", 1));
            }
            hits
        };

        let target_hits = match_weighted_literals(literals, TARGET_INDICATORS);
        let exfil_hits = {
            let mut hits = match_weighted_contains(source, EXFIL_INDICATORS);
            hits.extend(match_weighted_literals(literals, EXFIL_INDICATORS));
            dedup_weighted_hits(hits)
        };
        let obfusc_hits = match_weighted_contains(source, OBFUSCATION_INDICATORS);

        let node_score = score_weighted_hits(&node_hits);
        let target_score = score_weighted_hits(&target_hits);
        let exfil_score = score_weighted_hits(&exfil_hits);
        let categories = collect_present_script_categories(&[
            (
                node_score >= MIN_NODE_SCORE,
                ScriptSignalCategory::Environment,
            ),
            (
                target_score >= MIN_TARGET_SCORE,
                ScriptSignalCategory::Target,
            ),
            (
                exfil_score >= MIN_EXFIL_SCORE,
                ScriptSignalCategory::Exfiltration,
            ),
            (!obfusc_hits.is_empty(), ScriptSignalCategory::Obfuscation),
            (
                !analysis.entropy.summaries.is_empty(),
                ScriptSignalCategory::Entropy,
            ),
        ]);
        if primary_script_category_overlap(&categories) < 3 {
            return Ok(Vec::new());
        }

        let obfusc_score = score_weighted_hits(&obfusc_hits).min(4);
        let obfuscated_flag = !javascript.deobfuscation_markers.is_empty();
        let threshold = if obfuscated_flag {
            THRESHOLD_WITH_OBFUSCATION
        } else {
            THRESHOLD
        };
        let weighted_score =
            node_score + target_score + exfil_score + obfusc_score + analysis.entropy.bonus;

        if weighted_score < threshold {
            return Ok(Vec::new());
        }

        let reason = format!(
            "The script reached a weighted Node.js stealer score {}/{} with primary category overlap [{}]: node=[{}] targets=[{}] exfil=[{}] obfuscation=[{}]{}{}.",
            weighted_score,
            threshold,
            format_script_categories(&categories),
            format_weighted_hit_labels(&node_hits),
            format_weighted_hit_labels(&target_hits),
            format_weighted_hit_labels(&exfil_hits),
            format_weighted_hit_labels(&obfusc_hits),
            if obfuscated_flag {
                format!(
                    " deobfuscated=[{}]",
                    javascript.deobfuscation_markers.join(", ")
                )
            } else {
                String::new()
            },
            if analysis.entropy.summaries.is_empty() {
                String::new()
            } else {
                format!(
                    " high_entropy_literals=[{}]",
                    analysis.entropy.summaries.join(", ")
                )
            },
        );

        let evidence = with_common_script_evidence(
            Evidence::heuristic(
                "Node.js script combines sensitive-data collection with outbound exfiltration",
            )
            .with_detail("node_indicators", format_weighted_hit_labels(&node_hits))
            .with_detail(
                "target_indicators",
                format_weighted_hit_labels(&target_hits),
            )
            .with_detail("exfil_indicators", format_weighted_hit_labels(&exfil_hits))
            .with_detail(
                "obfuscation_indicators",
                format_weighted_hit_labels(&obfusc_hits),
            )
            .with_detail("weighted_score", weighted_score.to_string())
            .with_detail("threshold", threshold.to_string()),
            &analysis,
            Some(&categories),
        );

        Ok(vec![
            Finding::new(
                "script_nodejs_sensitive_data_exfiltration",
                "Node.js sensitive data collection and exfiltration",
                Severity::High,
                self.id(),
                reason,
                30,
            )
            .with_evidence(vec![evidence]),
        ])
    }
}
