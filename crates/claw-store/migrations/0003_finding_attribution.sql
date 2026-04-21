ALTER TABLE scan_findings
    ADD COLUMN attribution_json TEXT NOT NULL DEFAULT '{"engine":"heuristic","scope":"payload"}';

ALTER TABLE quarantine_findings
    ADD COLUMN attribution_json TEXT NOT NULL DEFAULT '{"engine":"heuristic","scope":"payload"}';
