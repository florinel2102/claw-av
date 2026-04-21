# Migration Notes: v1.6 API Surface Cleanup

This note covers API entry-point changes made during the v1.6 simplification work.

## Summary

- `claw-core` is now the single config-loader source.
- `claw-scanner` removed redundant pass-through scan APIs.
- CLI and daemon app-facing flows are routed through `claw-app::api`.
- `claw-app::api` now exposes YARA cache helpers used by daemon runtime.

## Entry Point Changes

### Config Loading

- Preferred app-facing loader:
  - `claw_app::api::load_app_config`
- Scanner still re-exports:
  - `claw_scanner::api::load_app_config`
  but internally this resolves through `claw-core`.

### Scanner Scan API

Removed from `claw_scanner::api`:

- `scan_target_without_history(...)`
- `scan_file_without_history(...)`

Use instead:

- `scan_target(...)`
- `scan_file(...)`

Behavior is unchanged for scanner-level execution (still no history side effects at scanner layer).

### App Boundary Guidance

For CLI/daemon integrations, prefer `claw_app::api` for app-facing workflows:

- config + IOC loading
- scan orchestration
- history attachment/recording
- quarantine lifecycle

Avoid coupling app-facing entry points directly to `claw-scanner::api` unless you intentionally need scanner-internal boundaries.

### YARA Runtime Helpers

`claw_app::api` now exposes:

- `inspect_yara_engine_cache(...)`
- `refresh_yara_engine_cache(...)`
- `YaraEngineCacheState`
- `YaraEngineCacheStatus`

This allows daemon runtime code to consume YARA cache status through app boundary APIs.

## Dependency Cleanup Impact

- `claw-cli` no longer depends on:
  - `claw-scanner`
  - `claw-core`

Reporter and daemon-result decoding in CLI now consume `claw-app` exports.
