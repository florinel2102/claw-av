INSERT INTO scans (
    scan_id, scanned_at_ms, target_path, recursive, report_type,
    total_files, files_with_findings, batch_findings, total_score,
    highest_score, skipped, errors
) VALUES
    ('scan-threshold-1', 1700000000000, '/tmp/a.bin', 0, 'single_file', 1, 1, 0, 20, 20, 0, 0),
    ('scan-threshold-2', 1700000001000, '/tmp/archive.zip::b.bin', 0, 'single_file', 1, 1, 0, 30, 30, 0, 0),
    ('scan-same-hash', 1700000002000, '/tmp/original.bin', 0, 'single_file', 1, 1, 0, 20, 20, 0, 0);

INSERT INTO scan_files (
    id, scan_id, sha256, path, size_bytes, verdict, total_score
) VALUES
    (1, 'scan-threshold-1', 'threshold', '/tmp/a.bin', 1, 'low_risk', 20),
    (2, 'scan-threshold-2', 'threshold', '/tmp/archive.zip::b.bin', 1, 'low_risk', 30),
    (3, 'scan-same-hash', 'same-hash', '/tmp/original.bin', 1, 'low_risk', 20);

INSERT INTO scan_findings (
    id, scan_file_id, finding_order, finding_id, title, severity,
    detector, reason, score, evidence_json
) VALUES
    (1, 1, 0, 'synthetic_finding', 'synthetic_finding title', 'medium', 'tests.fixture', 'synthetic_finding reason', 20, '[]'),
    (2, 2, 0, 'synthetic_finding', 'synthetic_finding title', 'medium', 'tests.fixture', 'synthetic_finding reason', 30, '[]'),
    (3, 3, 0, 'old_finding', 'old_finding title', 'medium', 'tests.fixture', 'old_finding reason', 20, '[]');

INSERT INTO artifacts (
    sha256, first_seen_ms, last_seen_ms, observation_count,
    latest_verdict, latest_score, latest_size_bytes, last_scan_id,
    latest_detector_ids_json, latest_finding_ids_json
) VALUES
    ('threshold', 1700000000000, 1700000001000, 2, 'low_risk', 30, 1, 'scan-threshold-2', '["tests.fixture"]', '["synthetic_finding"]'),
    ('same-hash', 1700000002000, 1700000002000, 1, 'low_risk', 20, 1, 'scan-same-hash', '["tests.fixture"]', '["old_finding"]');

INSERT INTO artifact_paths (
    sha256, path, is_virtual, first_seen_ms, last_seen_ms, observations
) VALUES
    ('threshold', '/tmp/a.bin', 0, 1700000000000, 1700000000000, 1),
    ('threshold', '/tmp/archive.zip::b.bin', 1, 1700000001000, 1700000001000, 1),
    ('same-hash', '/tmp/original.bin', 0, 1700000002000, 1700000002000, 1);
