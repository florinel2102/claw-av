CREATE TABLE quarantine_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL,
    action TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    detail TEXT
);

CREATE INDEX idx_quarantine_audit_observed_at
ON quarantine_audit_log (observed_at_ms DESC, id DESC);

CREATE INDEX idx_quarantine_audit_artifact_id
ON quarantine_audit_log (artifact_id, observed_at_ms DESC, id DESC);
