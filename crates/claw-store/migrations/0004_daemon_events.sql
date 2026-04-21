CREATE TABLE daemon_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    job_id INTEGER,
    source TEXT,
    request_json TEXT,
    detail TEXT
);

CREATE INDEX idx_daemon_events_observed_at
ON daemon_events (observed_at_ms DESC, id DESC);

CREATE TABLE daemon_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    job_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    source TEXT,
    request_json TEXT,
    submitted_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    detail TEXT,
    UNIQUE(session_id, job_id)
);

CREATE INDEX idx_daemon_jobs_updated_at
ON daemon_jobs (updated_at_ms DESC, id DESC);
