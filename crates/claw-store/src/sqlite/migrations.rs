// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub const INITIAL_SCHEMA_VERSION: i64 = 1;
pub const SIGNATURE_STORE_SCHEMA_VERSION: i64 = 2;
pub const FINDING_ATTRIBUTION_SCHEMA_VERSION: i64 = 3;
pub const DAEMON_SCHEMA_VERSION: i64 = 4;
pub const SANDBOX_TRACE_SCHEMA_VERSION: i64 = 5;
pub const QUARANTINE_AUDIT_SCHEMA_VERSION: i64 = 6;
pub const LATEST_SCHEMA_VERSION: i64 = QUARANTINE_AUDIT_SCHEMA_VERSION;

pub fn initial_schema_sql() -> &'static str {
    include_str!("../../migrations/0001_initial.sql")
}

pub fn signature_store_schema_sql() -> &'static str {
    include_str!("../../migrations/0002_signature_store.sql")
}

pub fn finding_attribution_schema_sql() -> &'static str {
    include_str!("../../migrations/0003_finding_attribution.sql")
}

pub fn daemon_events_schema_sql() -> &'static str {
    include_str!("../../migrations/0004_daemon_events.sql")
}

pub fn sandbox_trace_schema_sql() -> &'static str {
    include_str!("../../migrations/0005_sandbox_traces.sql")
}

pub fn quarantine_audit_schema_sql() -> &'static str {
    include_str!("../../migrations/0006_quarantine_audit.sql")
}

pub fn daemon_jobs_backfill_sql() -> &'static str {
    include_str!("../../migrations/0004_daemon_jobs_backfill.sql")
}

pub fn ordered_migrations() -> [(i64, &'static str); 6] {
    [
        (INITIAL_SCHEMA_VERSION, initial_schema_sql()),
        (SIGNATURE_STORE_SCHEMA_VERSION, signature_store_schema_sql()),
        (
            FINDING_ATTRIBUTION_SCHEMA_VERSION,
            finding_attribution_schema_sql(),
        ),
        (DAEMON_SCHEMA_VERSION, daemon_events_schema_sql()),
        (SANDBOX_TRACE_SCHEMA_VERSION, sandbox_trace_schema_sql()),
        (
            QUARANTINE_AUDIT_SCHEMA_VERSION,
            quarantine_audit_schema_sql(),
        ),
    ]
}
