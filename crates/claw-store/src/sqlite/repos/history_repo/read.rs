// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{SqliteHistoryRepository, shared::load_artifact_inner};
use crate::{
    Result,
    domain::{
        DashboardFamilySummary, DashboardSummary, DashboardTodaySummary,
        DashboardVerdictTrendPoint, DetectionFamily, EngineConfidence, Finding, FindingAttribution,
        FindingDrillDown, SandboxTraceRecord, ScanHistoryEvent, ScanHistoryIndex,
        ScanHistorySearchQuery, UtcTimestamp,
    },
    sqlite::models::{
        DbSandboxTraceRow, DbScanFileRecord, DbScanFileRow, DbScanFindingRow, DbScanIssueRow,
        DbScanRecord, DbScanRow, timestamp_from_millis, timestamp_to_millis, verdict_to_sql,
    },
};
use chrono::{DateTime, Days, NaiveDate, Utc};
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value};
use std::{
    collections::{BTreeMap, HashMap},
    convert::TryFrom,
    path::Path,
};

impl SqliteHistoryRepository {
    /// Loads the aggregated dashboard summary used by UI cards.
    pub fn load_dashboard_summary(&self, window_days: usize) -> Result<DashboardSummary> {
        let window_days = window_days.clamp(1, 30);
        let now = Utc::now();
        let today = now.date_naive();
        let today_start = date_to_utc_start(today);
        let tomorrow_start =
            date_to_utc_start(today.checked_add_days(Days::new(1)).unwrap_or(today));
        let window_start = date_to_utc_start(
            today
                .checked_sub_days(Days::new((window_days - 1) as u64))
                .unwrap_or(today),
        );

        let today = self.load_dashboard_today_summary(today_start, tomorrow_start)?;
        let findings_by_family =
            self.load_dashboard_findings_by_family(window_start, tomorrow_start)?;
        let verdict_trend =
            self.load_dashboard_verdict_trend(window_start, tomorrow_start, window_days)?;

        Ok(DashboardSummary {
            generated_at: UtcTimestamp::now(),
            window_days,
            today,
            findings_by_family,
            verdict_trend,
        })
    }

    /// Loads the aggregate history index used by summary views and stats.
    pub fn load_index(&self) -> Result<ScanHistoryIndex> {
        let scan_count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) AS scan_count FROM scans", [], |row| {
                row.get("scan_count")
            })
            .map_err(|error| self.database_error(error))?;

        let unique_hash_count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) AS unique_hash_count FROM artifacts",
                [],
                |row| row.get("unique_hash_count"),
            )
            .map_err(|error| self.database_error(error))?;

        let last_scan_row: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT scan_id, scanned_at_ms
                 FROM scans
                 ORDER BY scanned_at_ms DESC, scan_id DESC
                 LIMIT 1",
                [],
                |row| Ok((row.get("scan_id")?, row.get("scanned_at_ms")?)),
            )
            .optional()
            .map_err(|error| self.database_error(error))?;

        Ok(ScanHistoryIndex {
            version: 1,
            scan_count: u64::try_from(scan_count).unwrap_or_default(),
            unique_hash_count: u64::try_from(unique_hash_count).unwrap_or_default(),
            last_scan_id: last_scan_row.as_ref().map(|row| row.0.clone()),
            last_scanned_at: last_scan_row
                .map(|(_, scanned_at_ms)| timestamp_from_millis(scanned_at_ms))
                .transpose()
                .map_err(|error| self.model_error(error))?,
        })
    }

    /// Loads the latest aggregate history for one SHA-256, if it exists.
    pub fn load_hash_entry(
        &self,
        sha256: &str,
    ) -> Result<Option<crate::domain::ScanHistoryHashEntry>> {
        load_artifact_inner(&self.connection, sha256, &self.db_path)
    }

    /// Loads a single finding together with the file-level context and derived confidence.
    pub fn load_finding_drill_down(
        &self,
        scan_id: &str,
        file_path: &Path,
        finding_id: &str,
    ) -> Result<Option<FindingDrillDown>> {
        let Some(scan) = self.load_scan_event(scan_id)? else {
            return Ok(None);
        };

        let Some(file_record) = self
            .load_scan_files(scan_id)?
            .into_iter()
            .find(|file| Path::new(file.file.path.as_str()) == file_path)
        else {
            return Ok(None);
        };

        let Some(finding_row) = file_record
            .findings
            .iter()
            .find(|finding| finding.finding_id == finding_id)
            .cloned()
        else {
            return Ok(None);
        };

        let file = file_record
            .clone()
            .try_into_domain()
            .map_err(|error| self.model_error(error))?;
        let findings: Vec<Finding> = file_record
            .findings
            .into_iter()
            .map(Finding::try_from)
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| self.model_error(error))?;

        Ok(Some(FindingDrillDown {
            scan_id: scan.scan_id,
            scanned_at: scan.scanned_at,
            target_path: scan.target_path,
            report_type: scan.report_type,
            file,
            finding: Finding::try_from(finding_row).map_err(|error| self.model_error(error))?,
            engine_confidence: EngineConfidence::derive(&findings),
        }))
    }

    /// Searches stored scan history using structured filters and returns full history events.
    pub fn search_history_events(
        &self,
        query: &ScanHistorySearchQuery,
    ) -> Result<Vec<ScanHistoryEvent>> {
        let limit = query.limit.clamp(1, 100);
        let mut sql = String::from("SELECT scan_id FROM scans");
        let mut clauses = Vec::new();
        let mut values = Vec::new();

        if let Some(path) = &query.path {
            clauses.push(
                "(scans.target_path = ? OR EXISTS (SELECT 1 FROM scan_files \
                 WHERE scan_files.scan_id = scans.scan_id AND scan_files.path = ?))"
                    .to_string(),
            );
            let path = path.to_string_lossy().into_owned();
            values.push(Value::Text(path.clone()));
            values.push(Value::Text(path));
        }

        let mut file_filters = Vec::new();
        if let Some(sha256) = &query.sha256 {
            file_filters.push("scan_files.sha256 = ?");
            values.push(Value::Text(sha256.clone()));
        }
        if let Some(verdict) = query.verdict {
            file_filters.push("scan_files.verdict = ?");
            values.push(Value::Text(verdict_to_sql(verdict).to_string()));
        }
        if !file_filters.is_empty() {
            clauses.push(format!(
                "EXISTS (SELECT 1 FROM scan_files WHERE scan_files.scan_id = scans.scan_id \
                     AND {})",
                file_filters.join(" AND ")
            ));
        }

        if let Some(scanned_from) = &query.scanned_from {
            clauses.push("scans.scanned_at_ms >= ?".to_string());
            values.push(Value::Integer(
                timestamp_to_millis(scanned_from).map_err(|error| self.model_error(error))?,
            ));
        }
        if let Some(scanned_to) = &query.scanned_to {
            clauses.push("scans.scanned_at_ms <= ?".to_string());
            values.push(Value::Integer(
                timestamp_to_millis(scanned_to).map_err(|error| self.model_error(error))?,
            ));
        }

        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY scans.scanned_at_ms DESC, scans.scan_id DESC LIMIT ?");
        values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));

        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| self.database_error(error))?;
        let rows = statement
            .query_map(params_from_iter(values), |row| row.get::<_, String>(0))
            .map_err(|error| self.database_error(error))?;

        let mut events = Vec::new();
        for row in rows {
            let scan_id = row.map_err(|error| self.database_error(error))?;
            if let Some(event) = self.load_scan_event(&scan_id)? {
                events.push(event);
            }
        }

        Ok(events)
    }

    /// Rebuilds a stored scan event together with its files, findings and issues.
    ///
    /// Flow:
    /// 1. Load the parent scan row from `scans`.
    /// 2. Return early if the scan id does not exist.
    /// 3. Load child file rows from `scan_files`.
    /// 4. For each file row, load its ordered findings from `scan_findings`.
    /// 5. Load directory-level issues from `scan_issues`.
    /// 6. Map the full row graph back into the domain `ScanHistoryEvent`.
    pub fn load_scan_event(&self, scan_id: &str) -> Result<Option<ScanHistoryEvent>> {
        let scan = self
            .connection
            .query_row(
                "SELECT scan_id, scanned_at_ms, target_path, recursive, report_type,
                        total_files, files_with_findings, batch_findings,
                        total_score, highest_score, skipped, errors
                 FROM scans
                 WHERE scan_id = ?1",
                params![scan_id],
                |row| {
                    Ok(DbScanRow {
                        scan_id: row.get("scan_id")?,
                        scanned_at_ms: row.get("scanned_at_ms")?,
                        target_path: row.get("target_path")?,
                        recursive: row.get::<_, i64>("recursive")? != 0,
                        report_type: row.get("report_type")?,
                        total_files: row.get("total_files")?,
                        files_with_findings: row.get("files_with_findings")?,
                        batch_findings: row.get("batch_findings")?,
                        total_score: row.get("total_score")?,
                        highest_score: row.get("highest_score")?,
                        skipped: row.get("skipped")?,
                        errors: row.get("errors")?,
                    })
                },
            )
            .optional()
            .map_err(|error| self.database_error(error))?;

        // Step 1-2: the scan row is the parent anchor; missing row means no event.
        let Some(scan) = scan else {
            return Ok(None);
        };

        // Step 3-5: rebuild the full child graph before mapping to the domain type. left joins
        let files = self.load_scan_files(scan_id)?;
        let issues = self.load_scan_issues(scan_id)?;

        // Step 6: convert the persisted row graph into the public history event model.
        DbScanRecord {
            scan,
            files,
            issues,
        }
        .try_into_domain()
        .map(Some)
        .map_err(|error| self.model_error(error))
    }

    pub fn list_sandbox_traces_for_scan(&self, scan_id: &str) -> Result<Vec<SandboxTraceRecord>> {
        self.list_sandbox_traces_for_scan_with_limit(scan_id, None)
    }

    pub fn list_sandbox_traces_for_scan_with_limit(
        &self,
        scan_id: &str,
        limit: Option<usize>,
    ) -> Result<Vec<SandboxTraceRecord>> {
        let mut sql = String::from(
            "SELECT id, scan_id, scan_file_id, sha256, recorded_at_ms, stop_reason,
                    elapsed_ms, event_limit, dropped_event_count, events_json
             FROM sandbox_traces
             WHERE scan_id = ?1
             ORDER BY recorded_at_ms DESC, id DESC",
        );
        if limit.is_some() {
            sql.push_str(" LIMIT ?2");
        }

        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| self.database_error(error))?;

        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(DbSandboxTraceRow {
                id: row.get("id")?,
                scan_id: row.get("scan_id")?,
                scan_file_id: row.get("scan_file_id")?,
                sha256: row.get("sha256")?,
                recorded_at_ms: row.get("recorded_at_ms")?,
                stop_reason: row.get("stop_reason")?,
                elapsed_ms: row.get("elapsed_ms")?,
                event_limit: row.get("event_limit")?,
                dropped_event_count: row.get("dropped_event_count")?,
                events_json: row.get("events_json")?,
            })
        };

        let rows = match limit {
            Some(limit) => statement
                .query_map(
                    params![scan_id, i64::try_from(limit).unwrap_or(i64::MAX)],
                    map_row,
                )
                .map_err(|error| self.database_error(error))?,
            None => statement
                .query_map(params![scan_id], map_row)
                .map_err(|error| self.database_error(error))?,
        };

        rows.map(|row| {
            row.map_err(|error| self.database_error(error))
                .and_then(|row| {
                    SandboxTraceRecord::try_from(row).map_err(|error| self.model_error(error))
                })
        })
        .collect()
    }

    pub fn list_sandbox_traces_for_hash(
        &self,
        sha256: &str,
        limit: usize,
    ) -> Result<Vec<SandboxTraceRecord>> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, scan_id, scan_file_id, sha256, recorded_at_ms, stop_reason,
                        elapsed_ms, event_limit, dropped_event_count, events_json
                 FROM sandbox_traces
                 WHERE sha256 = ?1
                 ORDER BY recorded_at_ms DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(params![sha256, limit], |row| {
                Ok(DbSandboxTraceRow {
                    id: row.get("id")?,
                    scan_id: row.get("scan_id")?,
                    scan_file_id: row.get("scan_file_id")?,
                    sha256: row.get("sha256")?,
                    recorded_at_ms: row.get("recorded_at_ms")?,
                    stop_reason: row.get("stop_reason")?,
                    elapsed_ms: row.get("elapsed_ms")?,
                    event_limit: row.get("event_limit")?,
                    dropped_event_count: row.get("dropped_event_count")?,
                    events_json: row.get("events_json")?,
                })
            })
            .map_err(|error| self.database_error(error))?;

        rows.map(|row| {
            row.map_err(|error| self.database_error(error))
                .and_then(|row| {
                    SandboxTraceRecord::try_from(row).map_err(|error| self.model_error(error))
                })
        })
        .collect()
    }

    fn load_scan_files(&self, scan_id: &str) -> Result<Vec<DbScanFileRecord>> {
        // Files are loaded first, then each file gets its ordered findings attached.
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, scan_id, sha256, path, size_bytes, verdict, total_score
                 FROM scan_files
                 WHERE scan_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(params![scan_id], |row| {
                Ok(DbScanFileRow {
                    id: row.get("id")?,
                    scan_id: row.get("scan_id")?,
                    sha256: row.get("sha256")?,
                    path: row.get("path")?,
                    size_bytes: row.get("size_bytes")?,
                    verdict: row.get("verdict")?,
                    total_score: row.get("total_score")?,
                })
            })
            .map_err(|error| self.database_error(error))?;

        // let mut filess = Vec::new();
        // for row in rows {
        //     let file = row.map_err(|error| self.database_error(error))?;
        //     let findings = self.load_scan_findings(file.id)?;
        //     filess.push(DbScanFileRecord { file, findings });
        // }

        let files: Vec<DbScanFileRecord> = rows
            .map(|row| {
                let file = row.map_err(|e| self.database_error(e))?;
                let findings = self.load_scan_findings(file.id)?;

                Ok(DbScanFileRecord { file, findings })
            })
            .collect::<Result<_>>()?;

        Ok(files)
    }

    fn load_scan_findings(&self, scan_file_id: i64) -> Result<Vec<DbScanFindingRow>> {
        // Stable ordering keeps the reconstructed report deterministic.
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, scan_file_id, finding_order, finding_id, title, severity,
                        detector, reason, score, evidence_json, attribution_json
                 FROM scan_findings
                 WHERE scan_file_id = ?1
                 ORDER BY finding_order ASC, id ASC",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(params![scan_file_id], |row| {
                Ok(DbScanFindingRow {
                    id: row.get("id")?,
                    scan_file_id: row.get("scan_file_id")?,
                    finding_order: row.get("finding_order")?,
                    finding_id: row.get("finding_id")?,
                    title: row.get("title")?,
                    severity: row.get("severity")?,
                    detector: row.get("detector")?,
                    reason: row.get("reason")?,
                    score: row.get("score")?,
                    evidence_json: row.get("evidence_json")?,
                    attribution_json: row.get("attribution_json")?,
                })
            })
            .map_err(|error| self.database_error(error))?;

        // let mut findings = Vec::new();
        // for row in rows {
        //     findings.push(row.map_err(|error| self.database_error(error))?);
        // }

        let findings = rows
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error: rusqlite::Error| self.database_error(error))?;

        Ok(findings)
    }

    fn load_scan_issues(&self, scan_id: &str) -> Result<Vec<DbScanIssueRow>> {
        // Directory-level skipped/error records are stored separately from file findings.
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, scan_id, path, kind, message
                 FROM scan_issues
                 WHERE scan_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(params![scan_id], |row| {
                Ok(DbScanIssueRow {
                    id: row.get("id")?,
                    scan_id: row.get("scan_id")?,
                    path: row.get("path")?,
                    kind: row.get("kind")?,
                    message: row.get("message")?,
                })
            })
            .map_err(|error| self.database_error(error))?;

        let issues: Vec<DbScanIssueRow> = rows
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error: rusqlite::Error| self.database_error(error))?;

        Ok(issues)
    }

    fn load_dashboard_today_summary(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<DashboardTodaySummary> {
        let start_ms = start.timestamp_millis();
        let end_ms = end.timestamp_millis();

        let row = self
            .connection
            .query_row(
                "SELECT COUNT(*) AS scan_count,
                        COALESCE(SUM(total_files), 0) AS file_count,
                        COALESCE(SUM(files_with_findings), 0) AS files_with_findings,
                        COALESCE(SUM(total_score), 0) AS total_score,
                        MAX(scanned_at_ms) AS latest_scan_at_ms
                 FROM scans
                 WHERE scanned_at_ms >= ?1 AND scanned_at_ms < ?2",
                params![start_ms, end_ms],
                |row| {
                    Ok((
                        row.get::<_, i64>("scan_count")?,
                        row.get::<_, i64>("file_count")?,
                        row.get::<_, i64>("files_with_findings")?,
                        row.get::<_, i64>("total_score")?,
                        row.get::<_, Option<i64>>("latest_scan_at_ms")?,
                    ))
                },
            )
            .map_err(|error| self.database_error(error))?;

        let finding_count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) AS finding_count
                 FROM scan_findings
                 INNER JOIN scan_files ON scan_files.id = scan_findings.scan_file_id
                 INNER JOIN scans ON scans.scan_id = scan_files.scan_id
                 WHERE scans.scanned_at_ms >= ?1 AND scans.scanned_at_ms < ?2",
                params![start_ms, end_ms],
                |row| row.get("finding_count"),
            )
            .map_err(|error| self.database_error(error))?;

        Ok(DashboardTodaySummary {
            scan_count: u64::try_from(row.0).unwrap_or_default(),
            file_count: u64::try_from(row.1).unwrap_or_default(),
            files_with_findings: u64::try_from(row.2).unwrap_or_default(),
            finding_count: u64::try_from(finding_count).unwrap_or_default(),
            total_score: u64::try_from(row.3).unwrap_or_default(),
            latest_scan_at: row
                .4
                .map(timestamp_from_millis)
                .transpose()
                .map_err(|error| self.model_error(error))?,
        })
    }

    fn load_dashboard_findings_by_family(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<DashboardFamilySummary>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT scan_findings.attribution_json AS attribution_json
                 FROM scan_findings
                 INNER JOIN scan_files ON scan_files.id = scan_findings.scan_file_id
                 INNER JOIN scans ON scans.scan_id = scan_files.scan_id
                 WHERE scans.scanned_at_ms >= ?1 AND scans.scanned_at_ms < ?2",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(
                params![start.timestamp_millis(), end.timestamp_millis()],
                |row| row.get::<_, String>("attribution_json"),
            )
            .map_err(|error| self.database_error(error))?;

        let mut families: HashMap<DetectionFamily, u64> = HashMap::new();
        for row in rows {
            let attribution_json = row.map_err(|error| self.database_error(error))?;
            let attribution: FindingAttribution =
                serde_json::from_str(&attribution_json).map_err(|error| {
                    self.model_error(format!("invalid finding attribution JSON: {error}"))
                })?;
            let family = attribution.family.unwrap_or(DetectionFamily::Generic);
            *families.entry(family).or_default() += 1;
        }

        let mut summaries: Vec<DashboardFamilySummary> = families
            .into_iter()
            .map(|(family, finding_count)| DashboardFamilySummary {
                family,
                finding_count,
            })
            .collect();

        summaries.sort_by(|left, right| {
            right
                .finding_count
                .cmp(&left.finding_count)
                .then_with(|| left.family.to_string().cmp(&right.family.to_string()))
        });

        Ok(summaries)
    }

    fn load_dashboard_verdict_trend(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        window_days: usize,
    ) -> Result<Vec<DashboardVerdictTrendPoint>> {
        let start_date = start.date_naive();
        let mut trend: BTreeMap<String, DashboardVerdictTrendPoint> = BTreeMap::new();
        for offset in 0..window_days {
            let day = start_date
                .checked_add_days(Days::new(offset as u64))
                .unwrap_or(start_date);
            trend.insert(
                day.format("%Y-%m-%d").to_string(),
                DashboardVerdictTrendPoint {
                    date: day.format("%Y-%m-%d").to_string(),
                    clean: 0,
                    low_risk: 0,
                    suspicious: 0,
                    malicious: 0,
                },
            );
        }

        let mut statement = self
            .connection
            .prepare(
                "SELECT scans.scanned_at_ms AS scanned_at_ms,
                        scan_files.verdict AS verdict
                 FROM scan_files
                 INNER JOIN scans ON scans.scan_id = scan_files.scan_id
                 WHERE scans.scanned_at_ms >= ?1 AND scans.scanned_at_ms < ?2
                 ORDER BY scans.scanned_at_ms ASC, scan_files.id ASC",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(
                params![start.timestamp_millis(), end.timestamp_millis()],
                |row| {
                    Ok((
                        row.get::<_, i64>("scanned_at_ms")?,
                        row.get::<_, String>("verdict")?,
                    ))
                },
            )
            .map_err(|error| self.database_error(error))?;

        for row in rows {
            let (scanned_at_ms, verdict) = row.map_err(|error| self.database_error(error))?;
            let date = timestamp_millis_to_date(scanned_at_ms);
            let key = date.format("%Y-%m-%d").to_string();
            if let Some(point) = trend.get_mut(&key) {
                increment_verdict_point(point, &verdict);
            }
        }

        Ok(trend.into_values().collect())
    }
}

fn date_to_utc_start(date: NaiveDate) -> DateTime<Utc> {
    DateTime::<Utc>::from_naive_utc_and_offset(
        date.and_hms_opt(0, 0, 0).expect("valid UTC day start"),
        Utc,
    )
}

fn timestamp_millis_to_date(value: i64) -> NaiveDate {
    chrono::DateTime::<Utc>::from_timestamp_millis(value)
        .map(|value| value.date_naive())
        .expect("valid timestamp millis")
}

fn increment_verdict_point(point: &mut DashboardVerdictTrendPoint, verdict: &str) {
    match verdict {
        "clean" => point.clean += 1,
        "low_risk" => point.low_risk += 1,
        "suspicious" => point.suspicious += 1,
        "malicious" => point.malicious += 1,
        _ => {}
    }
}
