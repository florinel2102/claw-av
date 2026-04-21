CREATE TABLE IF NOT EXISTS daemon_jobs (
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

CREATE INDEX IF NOT EXISTS idx_daemon_jobs_updated_at
ON daemon_jobs (updated_at_ms DESC, id DESC);
