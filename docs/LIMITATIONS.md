# Claw Limitations

This document describes the current functional and operational limits of `claw`.

## Scope

- `claw` is a static scanner. It does not execute samples, emulate behavior, or inspect runtime activity.
- The current analysis pipeline is still strongest on Windows Portable Executable (PE) files.
- Linux `ELF` and macOS `Mach-O` parsing and heuristics exist, but their coverage is still shallower than the PE path.
- Script and archive analysis are implemented, but the richest heuristics are still concentrated in PE and archive-container workflows.

## Detection Model

- Heuristic detections can produce false positives.
- Static analysis can miss malware that requires runtime unpacking, process injection, or environment-specific triggers.
- SHA-256 IOC matching only detects byte-for-byte identical files.
- YARA coverage depends entirely on the loaded ruleset and rule quality.

## File Format Coverage

- PE parsing is intentionally partial. The project extracts enough metadata for current heuristics, but it is not a complete PE analysis framework.
- ELF and Mach-O parsing are also intentionally partial; the current metadata model is detector-oriented, not a full reverse-engineering representation.
- Archive scanning expands supported containers and reports findings both for payload entries and for the archive container itself.
- Archive container findings are now split into security signals vs analysis obstacles / coverage notes.
  Only security-oriented container findings affect score directly; obstacle and coverage findings
  are explainability signals and can appear with score `0`.
- Non-native or unsupported formats still fall back to generic detectors, IOC matching, and YARA rules.

## Quarantine

- Quarantine is a local file copy workflow, not an OS-isolated sandbox.
- Quarantined files are stored on disk with metadata; they are not encrypted or protected from direct filesystem access.
- Restore operations copy files back to disk and do not verify that the target environment is safe.

## Dynamic Sandbox Containment

- Dynamic sandboxing is optional and disabled by default (`sandbox.enabled = false`).
- The current `claw-sandbox` runtime is a foundation layer for trace contracts and scoring integration, not a hardened containment boundary.
- The `unicorn` path is still adapter-only and returns controlled engine-error traces; it does not execute real emulation yet.
- Runtime budgets (`max_duration_ms`, `max_steps`, `max_memory_bytes`) and event caps are best-effort limits for analysis cost control, not security isolation guarantees.
- Trace data is forensic context only; it must not be interpreted as proof that sample side effects were fully prevented.

## Batch Scanning

- Large directory scans are not optimized yet.
- Parallel scanning is intentionally postponed to a later version.
- Files may be reported as `skipped` when blocked by policy, such as the configured max file size.
- Permission problems and filesystem-specific failures are reported, but handling is still pragmatic rather than exhaustive.
- Archive traversal is bounded by recursion depth, entry-count, and unpacked-size limits, so deep or expansive containers may be only partially inspected.
- Archive-focused `engine_confidence` entries such as `archive_analysis_obstacle` and
  `archive_coverage_gap` indicate inspection constraints; they should not be interpreted as
  direct malware verdict signals.

## Cross-Platform Status

- The codebase is written in portable Rust, but full validation across Windows, Linux, and macOS is still pending.
- Path handling is expected to work in normal cases, but platform-specific edge cases are not fully audited yet.

## Release Readiness

- `claw` is an educational and early-stage security tool.
- It should not be treated as a complete replacement for a production antivirus or EDR platform.
- Before wider public release, the project still needs broader platform validation, more fixtures, and release-process documentation.
