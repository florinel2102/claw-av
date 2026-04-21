// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::quarantine_service;
use claw_scanner::{
    api::AppConfig,
    domain::{QuarantineEntry, ScanReport, ScanTargetReport, Verdict},
};
use std::path::PathBuf;
use tracing::{debug, info};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlannedActionKind {
    Quarantine,
    Alert,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedAction {
    pub kind: PlannedActionKind,
    pub path: PathBuf,
    pub verdict: Verdict,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ActionPlan {
    pub actions: Vec<PlannedAction>,
}

pub(crate) trait ActionDispatcher {
    fn dispatch(
        &self,
        report: &ScanTargetReport,
        plan: &ActionPlan,
        config: &AppConfig,
    ) -> crate::Result<ActionDispatchOutcome>;
}

#[derive(Debug, Default)]
pub(crate) struct NoopActionDispatcher;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct QuarantineActionDispatcher;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ActionDispatchOutcome {
    pub quarantined_entries: Vec<QuarantineEntry>,
    pub alerts_emitted: usize,
}

impl ActionDispatcher for NoopActionDispatcher {
    fn dispatch(
        &self,
        _report: &ScanTargetReport,
        plan: &ActionPlan,
        _config: &AppConfig,
    ) -> crate::Result<ActionDispatchOutcome> {
        if plan.actions.is_empty() {
            debug!("action dispatcher found no actionable scan results");
            return Ok(ActionDispatchOutcome::default());
        }

        let dry_run = plan.actions.first().is_some_and(|action| action.dry_run);
        info!(
            dry_run,
            planned_actions = plan.actions.len(),
            "action dispatcher evaluated actionable scan results"
        );
        for action in &plan.actions {
            if action.kind == PlannedActionKind::Alert {
                info!(
                    path = %action.path.display(),
                    verdict = %action.verdict,
                    "would alert for actionable scan result"
                );
            }
            debug!(
                action = %action_kind_label(action.kind),
                path = %action.path.display(),
                verdict = %action.verdict,
                dry_run = action.dry_run,
                "planned post-scan action"
            );
        }

        Ok(ActionDispatchOutcome::default())
    }
}

impl ActionDispatcher for QuarantineActionDispatcher {
    fn dispatch(
        &self,
        report: &ScanTargetReport,
        plan: &ActionPlan,
        config: &AppConfig,
    ) -> crate::Result<ActionDispatchOutcome> {
        let planned_quarantine_actions = plan
            .actions
            .iter()
            .filter(|action| action.kind == PlannedActionKind::Quarantine)
            .count();
        let planned_alert_actions = plan
            .actions
            .iter()
            .filter(|action| action.kind == PlannedActionKind::Alert)
            .count();

        if planned_quarantine_actions == 0 && planned_alert_actions == 0 {
            debug!("action dispatcher found no executable actions");
            return Ok(ActionDispatchOutcome {
                quarantined_entries: Vec::new(),
                alerts_emitted: 0,
            });
        }

        let quarantined_entries = if planned_quarantine_actions == 0 {
            Vec::new()
        } else {
            let entries =
                quarantine_service::quarantine_scan_target_report_with_config(report, config)?;
            info!(
                planned_quarantine_actions,
                quarantined_entries = entries.len(),
                "action dispatcher executed quarantine actions"
            );
            entries
        };

        if planned_alert_actions > 0 {
            for action in plan
                .actions
                .iter()
                .filter(|action| action.kind == PlannedActionKind::Alert)
            {
                info!(
                    path = %action.path.display(),
                    verdict = %action.verdict,
                    "alert emitted for actionable scan result"
                );
            }
        }

        Ok(ActionDispatchOutcome {
            quarantined_entries,
            alerts_emitted: planned_alert_actions,
        })
    }
}

pub(crate) fn dispatch_scan_target_report(
    report: &ScanTargetReport,
    config: &AppConfig,
) -> crate::Result<(ActionPlan, ActionDispatchOutcome)> {
    let plan = plan_actions(
        report,
        config.actions.dry_run,
        config.actions.quarantine_min_verdict,
        config.actions.alert_min_verdict,
    );

    if config.actions.dry_run {
        let dispatcher = NoopActionDispatcher;
        let outcome = dispatcher.dispatch(report, &plan, config)?;
        return Ok((plan, outcome));
    }

    let dispatcher = QuarantineActionDispatcher;
    let outcome = dispatcher.dispatch(report, &plan, config)?;
    Ok((plan, outcome))
}

fn plan_actions(
    report: &ScanTargetReport,
    dry_run: bool,
    quarantine_min_verdict: Verdict,
    alert_min_verdict: Verdict,
) -> ActionPlan {
    let mut actions = Vec::new();

    match report {
        ScanTargetReport::SingleFile(file_report) => {
            append_quarantine_action(&mut actions, file_report, dry_run, quarantine_min_verdict);
            append_alert_action(&mut actions, file_report, dry_run, alert_min_verdict);
        }
        ScanTargetReport::Directory(batch_report) => {
            for file_report in &batch_report.files {
                append_quarantine_action(
                    &mut actions,
                    file_report,
                    dry_run,
                    quarantine_min_verdict,
                );
                append_alert_action(&mut actions, file_report, dry_run, alert_min_verdict);
            }
        }
    }

    ActionPlan { actions }
}

fn append_quarantine_action(
    actions: &mut Vec<PlannedAction>,
    report: &ScanReport,
    dry_run: bool,
    min_verdict: Verdict,
) {
    if !meets_minimum_verdict(report.verdict, min_verdict) {
        return;
    }

    actions.push(PlannedAction {
        kind: PlannedActionKind::Quarantine,
        path: report.file.path.clone(),
        verdict: report.verdict,
        dry_run,
    });
}

fn append_alert_action(
    actions: &mut Vec<PlannedAction>,
    report: &ScanReport,
    dry_run: bool,
    min_verdict: Verdict,
) {
    if !meets_minimum_verdict(report.verdict, min_verdict) {
        return;
    }

    actions.push(PlannedAction {
        kind: PlannedActionKind::Alert,
        path: report.file.path.clone(),
        verdict: report.verdict,
        dry_run,
    });
}

fn meets_minimum_verdict(observed: Verdict, minimum: Verdict) -> bool {
    verdict_rank(observed) >= verdict_rank(minimum)
}

fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clean => 0,
        Verdict::LowRisk => 1,
        Verdict::Suspicious => 2,
        Verdict::Malicious => 3,
    }
}

fn action_kind_label(kind: PlannedActionKind) -> &'static str {
    match kind {
        PlannedActionKind::Quarantine => "quarantine",
        PlannedActionKind::Alert => "alert",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use claw_scanner::domain::{BatchScanReport, FileContext, Finding, ScanReport};
    use std::path::{Path, PathBuf};

    #[test]
    fn planner_marks_actions_as_dry_run_when_enabled() {
        let mut config = AppConfig::default();
        config.actions.dry_run = true;

        let report = ScanTargetReport::SingleFile(file_report_with_score(
            Path::new("/tmp/suspicious.bin"),
            40,
        ));
        let (plan, outcome) =
            dispatch_scan_target_report(&report, &config).expect("dispatch action plan");

        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.actions[0].kind, PlannedActionKind::Quarantine);
        assert_eq!(plan.actions[0].path, PathBuf::from("/tmp/suspicious.bin"));
        assert_eq!(plan.actions[0].verdict, Verdict::Suspicious);
        assert!(plan.actions[0].dry_run);
        assert_eq!(plan.actions[1].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[1].path, PathBuf::from("/tmp/suspicious.bin"));
        assert_eq!(plan.actions[1].verdict, Verdict::Suspicious);
        assert!(plan.actions[1].dry_run);
        assert_eq!(outcome.quarantined_entries.len(), 0);
        assert_eq!(outcome.alerts_emitted, 0);
    }

    #[test]
    fn planner_targets_only_suspicious_and_malicious_reports() {
        let report = ScanTargetReport::Directory(BatchScanReport::from_parts(
            PathBuf::from("/tmp"),
            true,
            vec![
                file_report_with_score(Path::new("/tmp/clean.bin"), 0),
                file_report_with_score(Path::new("/tmp/low-risk.bin"), 20),
                file_report_with_score(Path::new("/tmp/suspicious.bin"), 40),
                file_report_with_score(Path::new("/tmp/malicious.bin"), 70),
            ],
            Vec::new(),
        ));

        let plan = plan_actions(&report, false, Verdict::Suspicious, Verdict::Suspicious);

        assert_eq!(plan.actions.len(), 4);
        assert_eq!(plan.actions[0].path, PathBuf::from("/tmp/suspicious.bin"));
        assert_eq!(plan.actions[0].verdict, Verdict::Suspicious);
        assert_eq!(plan.actions[1].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[1].path, PathBuf::from("/tmp/suspicious.bin"));
        assert_eq!(plan.actions[2].path, PathBuf::from("/tmp/malicious.bin"));
        assert_eq!(plan.actions[2].verdict, Verdict::Malicious);
        assert_eq!(plan.actions[3].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[3].path, PathBuf::from("/tmp/malicious.bin"));
        assert!(!plan.actions[0].dry_run);
        assert!(!plan.actions[1].dry_run);
        assert!(!plan.actions[2].dry_run);
        assert!(!plan.actions[3].dry_run);
    }

    #[test]
    fn planner_respects_configured_action_thresholds() {
        let report = ScanTargetReport::Directory(BatchScanReport::from_parts(
            PathBuf::from("/tmp"),
            true,
            vec![
                file_report_with_score(Path::new("/tmp/low-risk.bin"), 20),
                file_report_with_score(Path::new("/tmp/suspicious.bin"), 40),
                file_report_with_score(Path::new("/tmp/malicious.bin"), 70),
            ],
            Vec::new(),
        ));

        let plan = plan_actions(&report, false, Verdict::Malicious, Verdict::LowRisk);

        assert_eq!(plan.actions.len(), 4);
        assert_eq!(plan.actions[0].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[0].path, PathBuf::from("/tmp/low-risk.bin"));
        assert_eq!(plan.actions[1].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[1].path, PathBuf::from("/tmp/suspicious.bin"));
        assert_eq!(plan.actions[2].kind, PlannedActionKind::Quarantine);
        assert_eq!(plan.actions[2].path, PathBuf::from("/tmp/malicious.bin"));
        assert_eq!(plan.actions[3].kind, PlannedActionKind::Alert);
        assert_eq!(plan.actions[3].path, PathBuf::from("/tmp/malicious.bin"));
    }

    fn file_report_with_score(path: &Path, score: u32) -> ScanReport {
        let findings = if score == 0 {
            Vec::new()
        } else {
            vec![Finding::new(
                "action_dispatcher_test",
                "Action Dispatcher Test",
                claw_scanner::domain::Severity::Medium,
                "tests.action_dispatcher",
                "Synthetic score for action dispatcher planning tests.",
                score,
            )]
        };

        ScanReport::from_parts(
            FileContext {
                name: path
                    .file_name()
                    .expect("file name")
                    .to_string_lossy()
                    .into_owned(),
                path: path.to_path_buf(),
                extension: path
                    .extension()
                    .map(|extension| extension.to_string_lossy().into_owned()),
                size: 1,
            },
            String::from("aabbcc"),
            findings,
        )
    }
}
