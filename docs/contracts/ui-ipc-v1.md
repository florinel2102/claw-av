# Claw UI IPC Contract v1

This document is the UI-facing contract draft for the UI integration contract.
It describes the JSON-line protocol that the daemon exposes today and the
payload shapes that the future desktop UI should rely on.

## Scope

- transport: newline-delimited JSON over stdio, Unix socket, or Windows named pipe
- envelope model: request/response pairs are tagged and carry a numeric command id
- compatibility goal: add fields in a backward-compatible way; do not rename or remove existing fields without a version bump

## Envelope Shapes

Request envelope:

```json
{
  "protocol_version": 1,
  "id": 1,
  "command": {
    "type": "submit"
  }
}
```

Response envelope:

```json
{
  "protocol_version": 1,
  "command_id": 1,
  "kind": {
    "status": "completed",
    "event": {
      "type": "submitted"
    }
  }
}
```

Failed response envelope:

```json
{
  "protocol_version": 1,
  "command_id": 1,
  "kind": {
    "status": "failed",
    "message": "daemon command channel is closed"
  }
}
```

## Stable Field Rules

- `id` and `command_id` are always unsigned integers.
- `protocol_version` is a stable numeric protocol discriminator and currently starts at `1`.
- `request_type`, `type`, and `status` are snake_case discriminants.
- `submitted_at`, `observed_at`, `stored_at`, `restored_at`, `deleted_at`, and similar timestamps are RFC3339 strings with millisecond precision.
- `config` is a serialized `AppConfig` snapshot. An empty object is valid input because the config type uses serde defaults.
- `load_app_config` returns an `AppConfig` snapshot for either a specific file
  path or the daemon's current runtime config when `path` is omitted.
- `save_app_config` persists an `AppConfig` snapshot to a secure path and
  returns a confirmation event with the written path.
- `result` in `QueryResult` is a serialized `JobResult` value with the `result_type` / `result` tag structure.
- lookup commands return `null` for missing records, including `QueryStatus`, `QueryResult`, and `QueryFailure`.
- history and quarantine commands return the public domain shapes directly from `claw-core`.
- dashboard summary commands return `DashboardSummary` directly from `claw-core`.
- `load_bootstrap_state` returns `IpcBootstrapState`, which bundles the initial dashboard, history, quarantine, and runtime-health snapshot for the UI.
- history search commands accept `ScanHistorySearchQuery` filters and return matching `ScanHistoryEvent` entries.
- finding drill-down commands return `FindingDrillDown` with file context, the exact `Finding`, and derived confidence entries.
- quarantine audit commands return the public `QuarantineAuditEntry` shape directly from `claw-core`.
- sandbox trace payloads use IPC-specific DTOs with `timestamp_ms` and `elapsed_ms` encoded as decimal strings so the wire stays JSON-safe.
- list endpoints accept optional `limit` and filter fields and omit them when they are `null`.
- `list_sandbox_traces_for_scan` accepts an optional `limit`; `list_quarantine_entries` accepts optional `limit` and `status`.
- `list_quarantine_audit_entries` accepts optional `artifact_id` and `limit`.
- `search_history` accepts optional `path`, `sha256`, `verdict`, `scanned_from`, `scanned_to`, and `limit` fields.
- `load_finding_drill_down` accepts `scan_id`, `file_path`, and `finding_id`.
- `load_bootstrap_state` is the first UI bootstrap call after connect and returns the current capability list plus initial state.
- optional fields are omitted when they are `null` or empty in the wire format.

## Current Daemon Commands

These commands are already implemented in the daemon protocol:

- `submit`
- `cancel`
- `tick`
- `run_until_idle`
- `drain_finished`
- `query_pending_len`
- `query_capacity`
- `list_pending`
- `list_recent`
- `load_dashboard_summary`
- `search_history`
- `load_finding_drill_down`
- `list_events`
- `reload_config`
- `query_status`
- `query_result`
- `query_failure`
- `query_yara_status`
- `query_runtime_health`
- `load_bootstrap_state`
- `load_app_config`
- `save_app_config`
- `load_policy_settings`
- `save_policy_settings`
- `import_signature_database`
- `validate_rules`
- `inspect_yara_engine_cache`
- `refresh_yara_engine_cache`
- `load_history_index`
- `load_history_event`
- `load_history_hash_entry`
- `list_sandbox_traces_for_scan`
- `list_sandbox_traces_for_hash`
- `list_quarantine_entries`
- `list_quarantine_audit_entries`
- `load_quarantine_entry`
- `restore_quarantine_entry`
- `export_quarantine_entry`
- `delete_quarantine_entry`
- `rescan_quarantine_entry`

## Canonical Examples

### Load the UI bootstrap snapshot

This is the first authoritative UI payload after connect. It gives the client
the current capability list plus the initial state it needs to render the shell
and hydrate view models.

```json
{
  "protocol_version": 1,
  "id": 100,
  "command": {
    "type": "load_bootstrap_state"
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 100,
  "kind": {
    "status": "completed",
    "event": {
      "type": "bootstrap_state",
      "state": {
        "captured_at": "2026-04-19T10:15:30.123Z",
        "capabilities": [
          "first_run_setup",
          "policy_settings",
          "runtime_health",
          "dashboard_summary",
          "history_search",
          "finding_drill_down",
          "quarantine_review",
          "event_stream"
        ],
        "runtime_health": {
          "pending_jobs": 0,
          "max_queue_depth": 64,
          "remaining_capacity": 64,
          "yara_status": {
            "enabled": true,
            "rules_path": "/tmp/rules",
            "state": "loaded",
            "compile_attempts": 1,
            "files_tracked": 2,
            "last_error": null
          }
        },
        "dashboard_summary": {
          "generated_at": "2026-04-19T10:15:30.123Z",
          "window_days": 7,
          "today": {
            "scan_count": 0,
            "file_count": 0,
            "files_with_findings": 0,
            "finding_count": 0,
            "total_score": 0,
            "latest_scan_at": null
          },
          "findings_by_family": [],
          "verdict_trend": []
        },
        "history_index": {
          "version": 1,
          "scan_count": 0,
          "unique_hash_count": 0,
          "last_scan_id": null,
          "last_scanned_at": null
        },
        "recent_jobs": [],
        "quarantine_counts": {
          "active": 0,
          "restored": 0,
          "deleted": 0,
          "total": 0
        }
      }
    }
  }
}
```

### Submit a file scan

`config: {}` is accepted here because the runtime config type is serde-defaulted.

```json
{
  "protocol_version": 1,
  "id": 1,
  "command": {
    "type": "submit",
    "request": {
      "request_type": "file",
      "path": "/tmp/sample.bin"
    },
    "source": "cli",
    "config": {},
    "ioc_path": null
  }
}
```

### Submit acknowledged by the daemon

```json
{
  "protocol_version": 1,
  "command_id": 1,
  "kind": {
    "status": "completed",
    "event": {
      "type": "submitted",
      "job_id": 42
    }
  }
}
```

### Query a scan result

The `result` payload below is a minimal `JobResult::File` shape. The `ScanReport`
structure is still the engine report, so the UI should treat it as the source of
truth rather than reformatting it into another domain model.

```json
{
  "protocol_version": 1,
  "command_id": 2,
  "kind": {
    "status": "completed",
    "event": {
      "type": "result",
      "job_id": 42,
      "result": {
        "result_type": "file",
        "result": {
          "file": {
            "name": "sample.bin",
            "path": "/tmp/sample.bin",
            "extension": "bin",
            "size": 12345
          },
          "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
          "findings": [],
          "total_score": 0,
          "verdict": "clean"
        }
      }
    }
  }
}
```

### Query recent jobs

```json
{
  "protocol_version": 1,
  "command_id": 3,
  "kind": {
    "status": "completed",
    "event": {
      "type": "recent_jobs",
      "jobs": [
        {
          "cursor_id": 100,
          "job_id": 42,
          "status": "finished",
          "request": {
            "request_type": "file",
            "path": "/tmp/sample.bin"
          },
          "source": "cli",
          "submitted_at": "2026-04-17T10:15:30.123Z"
        }
      ]
    }
  }
}
```

### Load a dashboard summary

The `window_days` field controls the aggregation window for verdict trends and
family breakdowns. When omitted, the daemon uses the default 7-day window.

```json
{
  "protocol_version": 1,
  "id": 4,
  "command": {
    "type": "load_dashboard_summary",
    "window_days": 7
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 4,
  "kind": {
    "status": "completed",
      "event": {
      "type": "dashboard_summary",
      "summary": {
        "generated_at": "2026-04-17T10:15:30.123Z",
        "window_days": 7,
        "today": {
          "scan_count": 2,
          "file_count": 12,
          "files_with_findings": 3,
          "finding_count": 5,
          "total_score": 47,
          "latest_scan_at": "2026-04-17T10:15:30.123Z"
        },
        "findings_by_family": [
          {
            "family": "script",
            "finding_count": 3
          },
          {
            "family": "archive",
            "finding_count": 1
          }
        ],
        "verdict_trend": [
          {
            "date": "2026-04-11",
            "clean": 4,
            "low_risk": 1,
            "suspicious": 1,
            "malicious": 0
          },
          {
            "date": "2026-04-12",
            "clean": 5,
            "low_risk": 0,
            "suspicious": 0,
            "malicious": 1
          }
        ]
      }
    }
  }
}
```

### Search history entries

Searches match scans by target path or file path, plus optional `sha256`,
`verdict`, and `scanned_from` / `scanned_to` window filters. The daemon returns
full `ScanHistoryEvent` payloads for matched scans, ordered by scan time
descending.

```json
{
  "protocol_version": 1,
  "id": 5,
  "command": {
    "type": "search_history",
    "query": {
      "path": "/tmp/archive.zip::b.bin",
      "sha256": "threshold",
      "verdict": "low_risk",
      "scanned_from": "2026-04-01T00:00:00.000Z",
      "scanned_to": "2026-04-02T00:00:00.000Z",
      "limit": 20
    }
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 5,
  "kind": {
    "status": "completed",
    "event": {
      "type": "history_search_results",
      "events": [
        {
          "scan_id": "scan-1",
          "scanned_at": "2026-04-01T00:00:00.000Z",
          "target_path": "/tmp/archive.zip::b.bin",
          "recursive": false,
          "report_type": "single_file",
          "files": [],
          "issues": [],
          "summary": {
            "total_files": 1,
            "files_with_findings": 1,
            "batch_findings": 0,
            "total_score": 42,
            "highest_score": 42,
            "skipped": 0,
            "errors": 0
          }
        }
      ]
    }
  }
}
```

### Load a finding drill-down

This endpoint returns the file-level context for one finding, plus the exact
`Finding` payload and derived engine confidence entries that explain it.

```json
{
  "protocol_version": 1,
  "id": 6,
  "command": {
    "type": "load_finding_drill_down",
    "scan_id": "scan-1",
    "file_path": "/tmp/sample.bin",
    "finding_id": "finding-1"
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 6,
  "kind": {
    "status": "completed",
    "event": {
      "type": "finding_drill_down",
      "drill_down": {
        "scan_id": "scan-1",
        "scanned_at": "2026-04-18T10:15:30.123Z",
        "target_path": "/tmp/sample.bin",
        "report_type": "single_file",
        "file": {
          "sha256": "abc123",
          "path": "/tmp/sample.bin",
          "size": 1024,
          "verdict": "suspicious",
          "total_score": 44,
          "detector_ids": ["heuristic.tests"],
          "finding_ids": ["finding-1"]
        },
        "finding": {
          "id": "finding-1",
          "title": "suspicious sample",
          "severity": "high",
          "detector": "heuristic.tests",
          "reason": "matches heuristic",
          "attribution": {
            "engine": "heuristic",
            "scope": "payload",
            "family": "generic"
          },
          "evidence": [
            {
              "kind": "heuristic",
              "summary": "process launch",
              "details": [
                {
                  "key": "command",
                  "value": "powershell -enc ..."
                }
              ]
            }
          ],
          "score": 44
        },
        "engine_confidence": [
          {
            "engine": "heuristic",
            "topic": "script_downloader_chain",
            "family": "generic",
            "confidence": "medium",
            "reason": "heuristic signals line up",
            "matched_findings": ["finding-1"]
          }
        ]
      }
    }
  }
}
```

### Load an app config snapshot

When `path` is omitted, the daemon returns the current runtime snapshot. When a
path is supplied, it loads that config file through the same secure-path rules
as startup.

```json
{
  "protocol_version": 1,
  "command_id": 5,
  "kind": {
    "status": "completed",
    "event": {
      "type": "app_config_loaded",
      "path": "/etc/claw/claw.toml",
      "config": {
        "history": {
          "path": "/var/lib/claw/history"
        },
        "quarantine": {
          "path": "/var/lib/claw/quarantine"
        },
        "daemon": {
          "runtime_dir": "/var/lib/claw/run"
        }
      }
    }
  }
}
```

### Save an app config snapshot

```json
{
  "protocol_version": 1,
  "id": 6,
  "command": {
    "type": "save_app_config",
    "path": "/etc/claw/claw.toml",
    "config": {
      "watch": {
        "enabled": true,
        "paths": [
          "/home/user/Downloads"
        ]
      },
      "rules": {
        "path": "/home/user/.local/share/claw/rules"
      },
      "yara": {
        "enabled": true
      }
    }
  }
}
```

### Load policy settings

The policy snapshot focuses on allowlist edits and action thresholds while
leaving the rest of the config untouched.

```json
{
  "protocol_version": 1,
  "id": 7,
  "command": {
    "type": "load_policy_settings",
    "path": "/etc/claw/claw.toml"
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 7,
  "kind": {
    "status": "completed",
    "event": {
      "type": "policy_settings_loaded",
      "path": "/etc/claw/claw.toml",
      "settings": {
        "allowlist_hashes": [],
        "allowlist_paths": [],
        "dry_run": false,
        "quarantine_min_verdict": "suspicious",
        "alert_min_verdict": "suspicious"
      }
    }
  }
}
```

### Save policy settings

```json
{
  "protocol_version": 1,
  "id": 8,
  "command": {
    "type": "save_policy_settings",
    "path": "/etc/claw/claw.toml",
    "settings": {
      "allowlist_hashes": [
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      ],
      "allowlist_paths": [
        "/home/user/allowlisted.bin"
      ],
      "dry_run": true,
      "quarantine_min_verdict": "suspicious",
      "alert_min_verdict": "low_risk"
    }
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 8,
  "kind": {
    "status": "completed",
    "event": {
      "type": "policy_settings_saved",
      "path": "/etc/claw/claw.toml"
    }
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 6,
  "kind": {
    "status": "completed",
    "event": {
      "type": "app_config_saved",
      "path": "/etc/claw/claw.toml"
    }
  }
}
```

### Query YARA runtime status

```json
{
  "protocol_version": 1,
  "command_id": 4,
  "kind": {
    "status": "completed",
    "event": {
      "type": "yara_status",
      "status": {
        "enabled": true,
        "rules_path": "/opt/claw/rules",
        "state": "loaded",
        "compile_attempts": 3,
        "files_tracked": 12,
        "last_error": null
      }
    }
  }
}
```

### Import a signature database

```json
{
  "protocol_version": 1,
  "id": 5,
  "command": {
    "type": "import_signature_database",
    "path": "/opt/claw/iocs/known_bad_sha256.txt"
  }
}
```

### Validate the rules directory

```json
{
  "protocol_version": 1,
  "id": 6,
  "command": {
    "type": "validate_rules"
  }
}
```

### Inspect the YARA engine cache

```json
{
  "protocol_version": 1,
  "id": 7,
  "command": {
    "type": "inspect_yara_engine_cache"
  }
}
```

### Refresh the YARA engine cache

```json
{
  "protocol_version": 1,
  "id": 8,
  "command": {
    "type": "refresh_yara_engine_cache"
  }
}
```

### Signature import response

```json
{
  "protocol_version": 1,
  "command_id": 5,
  "kind": {
    "status": "completed",
    "event": {
      "type": "signature_database_imported",
      "result": {
        "source_path": "/opt/claw/iocs/known_bad_sha256.txt",
        "imported_sha256_count": 1,
        "replaced_sha256_count": 0
      }
    }
  }
}
```

### Rules validation response

```json
{
  "protocol_version": 1,
  "command_id": 6,
  "kind": {
    "status": "completed",
    "event": {
      "type": "rules_validated",
      "report": {
        "root_path": "/opt/claw/rules",
        "files_checked": 2,
        "rules_found": 1,
        "namespaces": ["generic"],
        "issues": []
      }
    }
  }
}
```

### YARA cache inspection response

```json
{
  "protocol_version": 1,
  "command_id": 7,
  "kind": {
    "status": "completed",
    "event": {
      "type": "yara_engine_cache_inspected",
      "status": {
        "rules_path": "/opt/claw/rules",
        "state": "loaded",
        "compile_attempts": 3,
        "files_tracked": 12,
        "last_error": null
      }
    }
  }
}
```

### YARA cache refresh response

```json
{
  "protocol_version": 1,
  "command_id": 8,
  "kind": {
    "status": "completed",
    "event": {
      "type": "yara_engine_cache_refreshed",
      "status": {
        "rules_path": "/opt/claw/rules",
        "state": "loaded",
        "compile_attempts": 3,
        "files_tracked": 12,
        "last_error": null
      }
    }
  }
}
```

### Load the history index

```json
{
  "protocol_version": 1,
  "command_id": 9,
  "kind": {
    "status": "completed",
    "event": {
      "type": "history_index",
      "index": {
        "version": 1,
        "scan_count": 12,
        "unique_hash_count": 10,
        "last_scan_id": "scan-0009",
        "last_scanned_at": "2026-04-17T10:15:30.123Z"
      }
    }
  }
}
```

### Load a history event

```json
{
  "protocol_version": 1,
  "command_id": 10,
  "kind": {
    "status": "completed",
    "event": {
      "type": "history_event",
      "scan_id": "scan-0009",
      "event": null
    }
  }
}
```

### List sandbox traces for one scan

```json
{
  "protocol_version": 1,
  "command_id": 11,
  "kind": {
    "status": "completed",
    "event": {
      "type": "sandbox_traces_for_scan",
      "scan_id": "scan-0009",
      "traces": []
    }
  }
}
```

### List quarantine entries

```json
{
  "protocol_version": 1,
  "command_id": 12,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_entries",
      "entries": []
    }
  }
}
```

### List quarantine audit entries

```json
{
  "protocol_version": 1,
  "id": 13,
  "command": {
    "type": "list_quarantine_audit_entries",
    "artifact_id": "q-001",
    "limit": 50
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 13,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_audit_entries",
      "artifact_id": "q-001",
      "entries": []
    }
  }
}
```

### Load a quarantine entry

```json
{
  "protocol_version": 1,
  "command_id": 14,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_loaded",
      "artifact_id": "q-001",
      "entry": null
    }
  }
}
```

### Restore a quarantine entry

```json
{
  "protocol_version": 1,
  "command_id": 15,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_restored",
      "artifact_id": "q-001",
      "path": "/tmp/restored/sample.bin"
    }
  }
}
```

### Export a quarantine entry

`QuarantineExportResult` is now returned as a wire-safe public domain type.

```json
{
  "protocol_version": 1,
  "command_id": 16,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_exported",
      "artifact_id": "q-001",
      "result": {
        "artifact_id": "q-001",
        "export_directory": "/tmp/export",
        "artifact_path": "/tmp/export/q-001.bin",
        "manifest_path": "/tmp/export/q-001.json"
      }
    }
  }
}
```

### Delete a quarantine entry

```json
{
  "protocol_version": 1,
  "command_id": 17,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_deleted",
      "artifact_id": "q-001",
      "entry": null
    }
  }
}
```

### Rescan a quarantine entry

```json
{
  "protocol_version": 1,
  "command_id": 18,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_rescanned",
      "artifact_id": "q-001",
      "report": {
        "report_type": "single_file",
        "report": {
          "file": {
            "name": "sample.bin",
            "path": "/tmp/sample.bin",
            "extension": "bin",
            "size": 12345
          },
          "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
          "findings": [],
          "total_score": 0,
          "verdict": "clean"
        }
      }
    }
  }
}
```

### List quarantine entries with filtering

```json
{
  "protocol_version": 1,
  "id": 19,
  "command": {
    "type": "list_quarantine_entries",
    "limit": 25,
    "status": "active"
  }
}
```

```json
{
  "protocol_version": 1,
  "command_id": 19,
  "kind": {
    "status": "completed",
    "event": {
      "type": "quarantine_entries",
      "entries": []
    }
  }
}
```

## Notes For The UI Bridge

- the UI should keep command ids opaque and only correlate responses by id
- the UI should not parse daemon stderr for workflow state
- the UI should surface the raw `message` field from failed envelopes
- the UI should treat `config` as a runtime snapshot, not as a long-lived user profile
- once the dedicated SDK lands, it should map directly onto these JSON shapes
