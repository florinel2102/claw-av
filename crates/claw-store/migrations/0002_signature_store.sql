CREATE TABLE signature_sha256_entries (
    source_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_line INTEGER NOT NULL,
    PRIMARY KEY (source_path, sha256)
);

CREATE INDEX idx_signature_sha256_entries_sha256
    ON signature_sha256_entries(sha256);
