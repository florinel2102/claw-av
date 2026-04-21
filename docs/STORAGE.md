# Storage Model

Claw uses SQLite for local persistent state and the filesystem for quarantine artifacts.

## What is stored where

SQLite (`store.db`) stores:

- scan history events
- per-hash observation history
- quarantine entry metadata and lifecycle state
- schema version information

Filesystem storage stores:

- encrypted quarantine artifact copies
- preserved manifest/export payloads for interchange

JSON is no longer used as the primary local persistence backend. It remains useful only for export and interchange workflows.

## Store location

`claw-store` resolves the database path from the configured storage roots:

- `CLAW_STORE_DIR` forces a shared storage root and places the database under that root
- otherwise the store tries to locate a common parent for the history and quarantine roots

The database filename is `store.db`.

## Schema versioning

Schema version state is tracked in the `schema_migrations` table.

- the initial SQLite schema lives in `crates/claw-store/migrations/0001_initial.sql`
- migration bootstrap logic lives in `crates/claw-store/src/sqlite/connection.rs`
- embedded migration access lives in `crates/claw-store/src/sqlite/migrations.rs`

On open, the store ensures the migration table exists and applies missing schema versions transactionally.

## Migration from JSON-backed storage

The old JSON-backed local history/quarantine index has been replaced by SQLite-backed storage.

The migration goals were:

- preserve existing quarantine manifests
- keep exported/interchange JSON intact where it adds value
- move queryable local state into SQLite

Quarantine manifests are still preserved during migration and export flows so artifact bundles remain inspectable outside the local DB.

## Reliability model

The local store currently relies on:

- SQLite `WAL` mode
- `busy_timeout` for transient lock contention
- transactional DB updates
- filesystem rollback around restore/delete lifecycle transitions
- corruption detection via `PRAGMA quick_check(1)` for existing databases
- automatic archival and recreation when `store.db` is corrupt or not a database

Corrupt databases are moved aside into a timestamped `store.db.corrupt-*` directory together with any `-wal` and `-shm` sidecar files before a clean database is recreated.

## Quarantine artifact model

Quarantine state is split between DB metadata and filesystem payloads:

- SQLite tracks status such as `active`, `restored`, and `deleted`
- the encrypted artifact copy remains on disk until delete is finalized
- restore/export materialize a decrypted copy only for the target operation

Restore and delete flows are hardened so filesystem effects are rolled back if the corresponding DB state transition fails.

## Regression fixtures

Workspace fixtures for storage regression tests live under `tests/fixtures/store/`.

They cover:

- SQLite seed data for history regression scenarios
- filesystem payloads for quarantine lifecycle tests
