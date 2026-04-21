CREATE TABLE IF NOT EXISTS sandbox_traces (
    id INTEGER PRIMARY KEY,
    scan_id TEXT NOT NULL,
    scan_file_id INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    stop_reason TEXT NOT NULL CHECK (
        stop_reason IN (
            'completed',
            'budget_timeout',
            'budget_step_limit',
            'budget_memory_limit',
            'event_limit_reached',
            'engine_error'
        )
    ),
    elapsed_ms INTEGER NOT NULL,
    event_limit INTEGER NOT NULL,
    dropped_event_count INTEGER NOT NULL,
    events_json TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE,
    FOREIGN KEY (scan_file_id) REFERENCES scan_files(id) ON DELETE CASCADE
);

CREATE INDEX idx_sandbox_traces_scan_id ON sandbox_traces(scan_id, recorded_at_ms DESC);
CREATE INDEX idx_sandbox_traces_sha256 ON sandbox_traces(sha256, recorded_at_ms DESC);
