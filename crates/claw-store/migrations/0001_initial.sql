CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);

CREATE TABLE scans (
    scan_id TEXT PRIMARY KEY,
    scanned_at_ms INTEGER NOT NULL,
    target_path TEXT NOT NULL,
    recursive INTEGER NOT NULL CHECK (recursive IN (0, 1)),
    report_type TEXT NOT NULL CHECK (report_type IN ('single_file', 'directory')),
    total_files INTEGER NOT NULL,
    files_with_findings INTEGER NOT NULL,
    batch_findings INTEGER NOT NULL,
    total_score INTEGER NOT NULL,
    highest_score INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    errors INTEGER NOT NULL
);

CREATE TABLE scan_files (
    id INTEGER PRIMARY KEY,
    scan_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('clean', 'low_risk', 'suspicious', 'malicious')),
    total_score INTEGER NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE scan_findings (
    id INTEGER PRIMARY KEY,
    scan_file_id INTEGER NOT NULL,
    finding_order INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    detector TEXT NOT NULL,
    reason TEXT NOT NULL,
    score INTEGER NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (scan_file_id) REFERENCES scan_files(id) ON DELETE CASCADE
);

CREATE TABLE scan_issues (
    id INTEGER PRIMARY KEY,
    scan_id TEXT NOT NULL,
    path TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('error', 'skipped')),
    message TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE artifacts (
    sha256 TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    observation_count INTEGER NOT NULL,
    latest_verdict TEXT NOT NULL CHECK (latest_verdict IN ('clean', 'low_risk', 'suspicious', 'malicious')),
    latest_score INTEGER NOT NULL,
    latest_size_bytes INTEGER NOT NULL,
    last_scan_id TEXT NOT NULL,
    latest_detector_ids_json TEXT NOT NULL DEFAULT '[]',
    latest_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (last_scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE artifact_paths (
    sha256 TEXT NOT NULL,
    path TEXT NOT NULL,
    is_virtual INTEGER NOT NULL CHECK (is_virtual IN (0, 1)),
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    observations INTEGER NOT NULL,
    PRIMARY KEY (sha256, path),
    FOREIGN KEY (sha256) REFERENCES artifacts(sha256) ON DELETE CASCADE
);

CREATE TABLE quarantine_entries (
    artifact_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('active', 'restored', 'deleted')),
    original_path TEXT NOT NULL,
    original_name TEXT NOT NULL,
    original_extension TEXT,
    original_size_bytes INTEGER NOT NULL,
    quarantined_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    stored_at_ms INTEGER NOT NULL,
    restored_at_ms INTEGER,
    deleted_at_ms INTEGER,
    total_score INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('clean', 'low_risk', 'suspicious', 'malicious')),
    detector_snapshot_json TEXT NOT NULL,
    last_rescan_json TEXT
);

CREATE TABLE quarantine_findings (
    id INTEGER PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    finding_order INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    detector TEXT NOT NULL,
    reason TEXT NOT NULL,
    score INTEGER NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (artifact_id) REFERENCES quarantine_entries(artifact_id) ON DELETE CASCADE
);

CREATE INDEX idx_scans_scanned_at ON scans(scanned_at_ms DESC);
CREATE INDEX idx_scan_files_scan_id ON scan_files(scan_id);
CREATE INDEX idx_scan_files_sha256 ON scan_files(sha256);
CREATE INDEX idx_scan_files_path ON scan_files(path);
CREATE INDEX idx_artifacts_last_seen ON artifacts(last_seen_ms DESC);
CREATE INDEX idx_artifact_paths_path ON artifact_paths(path);
CREATE INDEX idx_quarantine_status_stored ON quarantine_entries(status, stored_at_ms DESC);
CREATE INDEX idx_quarantine_sha256 ON quarantine_entries(sha256);
