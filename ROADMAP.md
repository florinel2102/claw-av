## Project Roadmap — Claw (Static Malware Scanner)

A cross-platform static malware scanner written in Rust.

Core features:

* rule-based detection
* entropy analysis
* YARA integration
* PE static analysis
* IOC scanning
* explainable risk scoring
* quarantine system

---

# v0.1 — Core Scan Foundation

## Goal

Create a working CLI that scans a single file and produces a basic report.

### Project Setup

* [x] Initialize Rust project
* [x] Configure `Cargo.toml`
* [x] Create project structure
* [x] Add `.gitignore`
* [x] Add `README.md`
* [x] Add open-source license

### CLI

* [x] Implement CLI with `clap`
* [x] Add command: `Claw scan <file>`
* [x] Validate input path
* [x] Handle missing file errors
* [x] Display basic output

### File Processing

* [x] Implement file loader
* [x] Extract file metadata

  * [x] file name
  * [x] path
  * [x] extension
  * [x] file size
* [x] Create `FileContext` structure

### Hashing

* [x] Implement SHA-256 hashing
* [x] Include hash in scan report

### Entropy Analysis

* [ ] Implement Shannon entropy calculation
* [ ] Detect high entropy files
* [ ] Generate entropy findings

### Types / Models

* [x] Define core types:

  * [x] `FileContext`
  * [x] `Finding`
  * [x] `Severity`
  * [x] `Verdict`
  * [x] `ScanReport`

### Reporting

* [x] Implement terminal report
* [x] Implement JSON output
* [x] Add CLI flag `--json`

### Engine

* [x] Create scan orchestration pipeline
* [x] Run detectors sequentially
* [x] Aggregate findings
* [x] Generate final verdict

### Tests

* [x] Test SHA-256 hashing
* [ ] Test entropy calculation
* [x] Test file scan
* [x] Test invalid file input

---

# v0.2 — Directory Scanning + IOC + Scoring

## Goal

Enable scanning directories and introduce IOC matching with risk scoring.

### Directory Scanning

* [x] Add recursive scanning using `walkdir`
* [x] Add CLI flag `--recursive`
* [ ] Handle large directory trees
* [x] Skip unreadable files gracefully

### Batch Reports

* [x] Implement multi-file scan report
* [x] Add final summary:

  * [x] total files
  * [x] clean
  * [x] low risk
  * [x] suspicious
  * [x] malicious
  * [x] errors

### IOC System

* [x] Implement IOC loader
* [x] Support hash-based IOC detection
* [x] Define IOC file format
* [x] Normalize hash input
* [x] Create IOC detector

### Risk Scoring

* [x] Implement scoring engine
* [x] Allow detectors to contribute scores
* [x] Calculate total score
* [x] Map score to verdict

Example:

```
0–19 clean
20–39 low risk
40–69 suspicious
70+ malicious
```

### Explainability

* [x] Add reason field to findings
* [x] Include detector source
* [x] Include score contribution

### CLI Improvements

* [x] Add `--iocs <path>`
* [x] Improve directory scan output

### Tests

* [x] Directory scan test
* [x] IOC hash match test
* [x] Scoring threshold tests
* [ ] Permission error handling

---

# v0.3 — PE Static Analysis + Quarantine

## Goal

Add real static binary analysis and quarantine functionality.

### PE Detection

* [x] Detect PE files
* [x] Parse PE headers
* [x] Extract:

  * [x] architecture
  * [x] entry point
  * [x] timestamp
  * [x] sections
  * [x] imports

### Suspicious PE Heuristics

* [x] Detect suspicious imports

  * [x] `VirtualAlloc`
  * [x] `WriteProcessMemory`
  * [x] `CreateRemoteThread`
  * [x] `LoadLibrary`
* [x] Detect abnormal section names
* [x] Detect high entropy sections
* [x] Detect malformed headers

### PE Findings

* [x] Add PE findings to scan report
* [x] Add severity classification

### Quarantine System

* [x] Create quarantine directory
* [x] Generate unique artifact ID
* [x] Move or copy files to quarantine
* [x] Rename file based on hash

### Quarantine Manifest

* [x] Create JSON metadata file
* [x] Store:

  * [x] original path
  * [x] SHA256
  * [x] scan timestamp
  * [x] verdict
  * [x] findings

### Restore System

* [x] Implement `claw restore <id>`
* [x] Restore to original path
* [x] Allow alternate restore path

### Quarantine CLI

* [x] `claw quarantine list`
* [x] `claw restore`
* [ ] Optional: auto quarantine on high score

### Tests

* [x] PE parsing tests
* [x] Non-PE file handling
* [x] Quarantine creation test
* [x] Restore test

---

# v0.4 — YARA + Configuration + Rules

## Goal

Add extensibility via YARA rules and configuration files.

### YARA Integration

* [x] Integrate YARA engine bindings
* [x] Add feature flag `yara`
* [x] Compile rules at startup
* [x] Run YARA scan on files
* [x] Convert matches to findings

### Rules System

* [x] Create rules directory structure

```
rules/
  generic/
  packers/
  suspicious/
  iocs/
```

* [x] Add example rules
* [x] Support rule namespaces

### Config File

* [x] Add config file support
* [x] Support TOML / YAML / JSON
* [x] Load configuration at startup

Configurable parameters:

* entropy thresholds
* scoring thresholds
* quarantine path
* rules path
* suspicious imports list

### Detector Configuration

* [x] Load settings per detector
* [x] Fallback to defaults if missing

### CLI Improvements

* [x] `--config <path>`
* [x] `--rules <path>`
* [x] `--no-yara`

### Rules Validation

* [x] Add `claw rules validate`

### Documentation

* [x] Document rule format
* [x] Document custom rule workflow

### Tests

* [x] Config loading
* [x] Invalid config handling
* [x] Rule compilation tests
* [x] YARA match test

---


# v0.5 — Stability, Performance, Release

## Goal

Prepare the project for public open-source release.

### Cross-Platform Support

* [ ] Test on Windows
* [ ] Test on Linux
* [ ] Test on macOS
* [ ] Fix OS-specific path handling

### Performance

* [ ] Implement parallel scanning (`rayon`) - postponed for future versions
* [x] Optimize large directory scans
* [x] Add max file size limit option

### CLI Output Improvements

* [x] Add verbosity levels
* [x] Improve terminal formatting
* [x] Improve batch summaries

### Logging

* [x] Add logging with `tracing`
* [x] Add debug mode

### Sample Corpus

* [x] Add safe test files
* [x] Add suspicious test samples
* [x] Create deterministic test fixtures

### Quality

* [x] `cargo fmt`
* [x] `cargo clippy`
* [x] `cargo test`
* [x] Improve error handling

### Documentation

* [x] Add `CONTRIBUTING.md`
* [x] Add `CODE_OF_CONDUCT.md`
* [x] Add issue templates
* [x] Document limitations

### Release

* [ ] Tag `v0.5`
* [ ] Publish binaries
* [ ] Add release notes
* [ ] Publish roadmap

---

# v0.6 — Deeper Static Analysis + Script Scanning

## Goal

Expand analysis beyond PE executables and improve explainability.

### Script Scanning

* [x] Detect script file types:

  * [x] `ps1`
  * [x] `js`
  * [x] `vbs`
  * [x] `bat`
  * [x] `cmd`
  * [x] `sh`
* [x] Add suspicious PowerShell patterns
* [x] Detect encoded PowerShell usage
* [x] Detect download-and-execute patterns
* [x] Detect LOLBins usage inside scripts
* [x] Detect suspicious Base64 blobs
* [x] Detect common obfuscation markers
* [x] Add script-specific findings and scoring
* [x] Add YARA support for script content
* [x] Move YARA rule validation to the `yara-x` compiler

### PE Analysis

* [x] Detect PE overlay data
* [x] Detect suspicious section permissions
* [x] Detect executable + writable sections
* [x] Detect suspicious entry point location
* [x] Detect unusual section layouts
* [x] Parse PE resources
* [x] Parse version info
* [x] Detect missing or suspicious version info
* [x] Detect suspicious compile timestamps
* [x] Detect import-by-ordinal usage
* [x] Add layered PE parsing (`strict` + `tolerant`) with `PeSource`

### Explainability

* [x] Add structured `Evidence` model for findings
* [x] Include detector-specific evidence in JSON output
* [x] Improve human-readable reasons in terminal output
* [x] Distinguish heuristic, signature, and YARA evidence

### Tests

* [x] Add PE samples for overlay / RWX / unusual layouts
* [x] Add script fixtures
* [x] Add evidence serialization tests

---

# v0.7 — Archive Scanning + Core / CLI Split

## Goal

Support nested content and create a cleaner architecture boundary.

### Archive Scanning

* [x] Detect supported archive types
* [x] Add `.zip` scanning
* [x] Migrate ZIP parsing to the `zip` crate
* [x] Scan files inside archives
* [x] Support `stored` and `deflate` ZIP entries
* [x] Represent nested paths like `archive.zip::payload.exe`
* [x] Add archive recursion depth limits
* [x] Add total unpacked size limits
* [x] Detect oversized or suspicious archives
* [x] Handle password-protected archives as skipped with clear reason
* [x] Add archive-specific findings

### Workspace Split

* [x] Convert repo to Cargo workspace
* [x] Create `crates/claw-core`
* [x] Create `crates/claw-cli`
* [x] Move scan engine into `claw-core`
* [x] Keep `clap` and terminal output in `claw-cli`
* [x] Define stable API between CLI and core
* [x] Split tests.rs

### Multi-Format Foundations

* [x] Detect ELF files
* [x] Detect Mach-O files
* [x] Extract minimal ELF metadata
* [x] Extract minimal Mach-O metadata

### Tests

* [x] Add archive fixtures
* [x] Replace manual ZIP test builder with `ZipWriter`-based fixtures
* [x] Add nested path rendering tests
* [x] Add workspace integration tests

---

# v0.8 — Professional Quarantine + Workflow State

## Goal

Make quarantine and repeated scans feel like a real product.

### Quarantine Storage

* [x] Add quarantine index
* [x] Add richer manifest schema
* [x] Store original metadata
* [x] Store detector snapshot at quarantine time
* [x] Add quarantine entry status:

  * [x] active
  * [x] restored
  * [x] deleted
* [x] Add quarantine integrity verification
* [x] Use atomic writes for manifest and artifact storage
* [x] Apply restrictive file permissions where possible
* [x] Add quarantine cleanup / delete
* [x] Add quarantine export

### Scan History

* [x] Store local scan history
* [x] Deduplicate by SHA-256
* [x] Track first seen / last seen
* [x] Track path history for identical hashes
* [x] Rescan quarantine entries
* [x] Compare current scan vs previous scan

### Policy

* [x] Add allowlist by hash
* [x] Add allowlist by path
* [x] Add scan profiles:

  * [x] `balanced`
  * [x] `strict`
  * [x] `paranoid`

### Tests

* [x] Add quarantine index tests
* [x] Add history persistence tests
* [x] Add restore / delete lifecycle tests

---

# v0.9 — Performance + Storage Foundation

## Goal

Fix the most obvious technical debt before adding more product surface.

### Performance

* [x] Introduce `memmap2` for read-only file analysis paths
* [x] Keep safe fallback to buffered I/O for unsupported or risky cases
* [x] Reduce unnecessary heap allocation for full-file reads
* [x] Reuse parsing buffers where possible
* [x] Add basic allocation / throughput benchmarks

### Storage

* [x] Replace JSON-backed scan history with a local database
* [x] Replace JSON-backed quarantine index with a local database
* [x] Keep JSON only for export / interchange where it adds value
* [x] Define storage schema versioning and migrations
* [x] Preserve existing quarantine manifests during migration

### Reliability

* [x] Add crash-safe write path for local DB operations
* [x] Harden filesystem edge cases
* [x] Add corruption detection and recovery strategy
* [x] Add fixture-driven regression suite for history / quarantine

### Documentation

* [x] Document current architecture after the crate split
* [x] Document storage model and migration plan

---

# v1.0 — Scanner Runtime Foundation

## Goal

Turn the current CLI scanner into a reusable local scanning engine with a real runtime model.

### Pipeline

* [x] Refactor `scan_service` into clearer pipeline stages
* [x] Separate format detection, metadata extraction, YARA, and heuristics as explicit stages
* [x] Introduce a normalized analysis artifact/context model independent of config loaders
* [x] Make detector registration more modular

### Runtime

* [x] Introduce `claw-daemon`
* [x] Add `tokio` runtime for queued scan jobs
* [x] Define internal scan job model and result channel
* [x] Add basic local IPC contract between CLI and daemon

### Interfaces

* [x] Keep CLI as a thin client over scanner APIs
* [x] Define stable internal APIs between `claw-scanner`, `claw-store`, and future daemon/input crates
* [x] Add smoke tests for CLI-to-engine workflows

### Quality

* [ ] Add cross-platform CI on Linux / macOS / Windows
* [ ] Add benchmark suite for file, directory, and archive scans

---

# v1.1 — Input Layer + Realtime Scanning

## Goal

Add the input layer from the intended architecture instead of relying only on manual CLI scans.

### Watchers

* [x] Add filesystem watcher abstraction
* [ ] Validate native watcher backend on Linux - to be validated
* [x] Validate native watcher backend on macOS
* [ ] Validate native watcher backend on Windows - unsupported
* [x] Add `PollWatcher` fallback for unsupported / degraded environments
* [x] Gate watcher behavior and tests by host OS
* [x] Add debounce and deduplication logic for noisy file events
* [x] Add watcher cooldown per filepath

### Queueing

* [x] Add async scan queue
* [x] Add backpressure and max queue depth
* [x] Add retry policy for transient scan failures
* [x] Separate watch events from scan jobs

### UX

* [x] Add daemon status command
* [x] Add command to inspect queued / recent jobs

---

# v1.15 — Cross-Platform Daemon Transport

## Goal

Close the transport gap between Unix and Windows so persistent daemon workflows are portable.

### Transport

* [x] Introduce platform-agnostic daemon endpoint abstraction
* [x] Add Windows named-pipe transport backend
* [x] Preserve the same JSON IPC protocol across Unix sockets and named pipes
* [x] Replace the current non-Unix unsupported transport stub with a functional Windows backend
* [x] Extract shared transport broker / framing layer

### Daemon UX

* [x] Support `claw daemon start`
* [x] Support `claw daemon status`
* [x] Support `claw daemon jobs`
* [x] Support `claw scan --daemon`

### Validation

* [ ] Add Windows smoke tests for persistent daemon workflows
* [ ] Validate native watcher backend on Linux - not yet
* [ ] Validate native watcher backend on Windows - not yet

---

# v1.2 — Detection Engine Expansion

## Goal

Move from “single scanner with many heuristics” to clearer detection engines.

### Signature Engine

* [x] Replace ad-hoc hash IOC loader with real signature DB
* [ ] Add bloom-filter assisted SHA-256 lookup - not yet , just active cache
* [x] Add local DB-backed signature storage
* [x] Add signature update/import workflow

### Heuristic Engine

* [x] Introduce explicit target platform classification in the analysis context
* [x] Gate detector execution by artifact platform instead of host OS
* [x] Split heuristics into explicit rule families
* [x] Add cross-format packer confidence aggregation without duplicating detector findings
* [x] Add richer text-first `JavaScript / Node.js` heuristics beyond PowerShell
* [x] Add dedicated text-first `Shell` heuristics
* [x] Add dedicated text-first `VBScript` heuristics

### Archive Heuristics

* [x] Model archive containers as explicit analysis targets
* [x] Route selected archive container findings through the heuristic detector pipeline
* [x] Split archive scan flow into dedicated modules (`mod`, `bootstrap`, `container`, `entries`, `types`)

### YARA Engine

* [x] Add refreshable YARA runtime status in daemon mode
* [x] Track rule compilation cache and reload failures
* [x] Improve namespace-level reporting

### Explainability

* [x] Add engine-level attribution in reports
* [x] Add finding scope attribution for payload vs container findings
* [x] Distinguish detector score from engine confidence
* [x] Use engine confidence to summarize multi-signal packer-like layouts across `PE / ELF / Mach-O`
* [x] Use engine confidence to summarize multi-signal script stager findings without changing verdict scoring

---

# v1.3 — Parser-Backed Script Analysis

## Goal

Move script detection from per-detector text matching toward a shared parser-backed script analysis layer while keeping literal-only evaluation and the current scoring model.

### Script Analysis Core

* [x] Introduce a shared `ScriptAnalysis` / `ScriptFeatures` layer for string literals, template literals, derived literals, decoded payloads, entropy, and JavaScript-specific search surfaces
* [x] Keep a literal-only evaluator layered on top of the AST for concat, `Array.join`, `String.fromCharCode`, `atob`, and `Buffer.from(...).toString()`
* [x] Preserve a fallback text-first extraction path when parsing fails or is unsupported
* [x] Define a common evidence model for `environment / behavior / obfuscation / entropy / derived literals`

### JavaScript / Node.js Migration

* [x] Add parser-backed AST extraction for imports, string literals, and template literals, with literal-only folding for derived search surfaces
* [x] Replace the current ad-hoc Node.js search-surface extraction with the shared analysis layer
* [x] Migrate `script.javascript` to the shared analysis layer instead of direct substring matching
* [x] Extract static template segments from `TemplateLiteral` nodes and route them into target / exfil / downloader matching

### Script Detector Migration

* [x] Migrate `script.obfuscation` to consume shared script features instead of raw per-family text checks
* [x] Migrate `script.powershell` to the shared analysis layer where it improves signal quality without losing family-specific rules
* [x] Keep `script.file_type` as a lightweight detector outside the heavier analysis path
* [x] Add shared co-occurrence guardrails so script findings require stronger category overlap and produce fewer false positives

### Script Explainability And Performance

* [x] Report derived literals and decoded segments in evidence so AST-assisted findings stay explainable
* [x] Preserve the current `node / target / exfil / obfuscation / entropy` scoring model across the AST-backed path
* [x] Benchmark parser overhead and formalize parsing-failure fallback behavior
* [x] Extend `engine_confidence` with additional malware-like multi-signal summaries (for example `script_downloader_chain`, `script_exfiltration`, and `suspicious_loader_behavior`) without changing verdict scoring

---

# v1.3.5 — Archive Signal Reclassification

## Goal

Separate archive-malice signals from archive-analysis obstacles so container complexity does not look like a malware verdict by itself.

### Archive Semantics

* [x] Classify archive findings into malware-oriented signals vs analysis obstacles / coverage notes
* [x] Revisit scoring for `archive_high_entry_count`, `archive_nested_archives`, and `archive_oversized_content`
* [x] Keep `archive_suspicious_entry_paths` as a stronger security-oriented signal unless evidence suggests otherwise
* [x] Decide whether encrypted or partially inspected archive content should affect verdicts directly or only explain reduced coverage

### Archive Reporting

* [x] Reflect archive obstacle / coverage semantics explicitly in reports
* [x] Keep payload findings and container findings distinct in user-facing output
* [x] Document the revised archive signal model in README, architecture, and limitations docs
* [x] Add archive-focused `engine_confidence` summaries for coverage / obstacle themes (for example `archive_analysis_obstacle` or `archive_coverage_gap`) without treating them as direct malware verdict signals

---

# v1.5 — Local Security Service

## Goal

Reach the point where Claw behaves like a usable local security service, not just a scanner command.

### Service Model

* [x] Run as long-lived background daemon
* [x] Persist job history, detections, and quarantine state in local DB
* [x] Add structured event log for scans and actions
* [x] Add config reload without restart

### Decision Engine

* [x] Separate finding generation from verdict decision
* [x] Introduce weighted voting / confidence model (advisory weighted decision)
* [x] Add policy-driven action thresholds
* [x] Add per-engine contribution summaries

### Optional ML Engine (Postponed)

* [ ] Prototype an optional PE-focused ML engine integration
* [ ] Keep ML output separate from raw heuristic findings and map it into engine-level confidence
* [ ] Support opt-in enable / disable through config
* [ ] Evaluate external process integration first before considering a native Rust port

### Action Dispatcher

* [x] Add action dispatcher abstraction
* [x] Support quarantine action
* [x] Support alert / log action
* [x] Support dry-run mode for all actions

### Platform

* [x] Validate daemon workflows on Linux / macOS / Windows
* [x] Define supported OS matrix for service mode

---

# v1.6 — Core Simplification + Contract Consolidation

## Goal

Reduce internal duplication and stabilize core contracts so the codebase is easier to evolve before the larger v2 UI and SDK milestones.

### Domain Unification

* [x] Unify PE/ELF/Mach-O metadata models between `claw-formats` and `claw-core`
* [x] Remove scanner-side format-to-domain mapping layers that duplicate struct fields
* [x] Keep serialization traits on shared domain types used by reporting and transport
* [x] Add parity tests to confirm metadata equivalence after model unification

### Config / Error Consolidation

* [x] Keep a single config loader implementation in `claw-core` and remove duplicate loaders
* [x] Consolidate repeated `claw-formats` to scanner error-mapping adapters
* [x] Trim duplicate config/parser dependencies from crates that no longer need them
* [x] Add migration notes for moved or removed API entry points

### API Surface Cleanup

* [x] Reduce pass-through APIs across `claw-scanner`, `claw-app`, and `claw-store`
* [x] Define one primary app-facing service boundary for scan/history/quarantine workflows
* [x] Keep CLI coupled to the app-level API only, not low-level scanner transport models
* [x] Add integration tests for the reduced API surface and common workflow paths

### IPC Contract Consolidation

* [x] Reduce duplicated `Ipc*` command/event DTO definitions where runtime models already match
* [x] Standardize request/response envelope helpers and failure encoding in one module
* [x] Add roundtrip compatibility tests for each daemon command family
* [x] Document the consolidated IPC contract in architecture docs with canonical examples

---

# v1.7 — Detector Platform + Parser Strategy Cleanup

## Goal

Increase detector iteration speed and reduce parser maintenance overhead without changing explainability guarantees.

### Detector Registry

* [x] Replace hardcoded detector arrays with a declarative registry table or macro
* [x] Support per-detector feature flags and profile-based enable/disable behavior
* [x] Keep detector attribution and scoring metadata colocated with registry entries
* [x] Add tests that guarantee deterministic detector ordering per analysis target kind

### Script Rule Reuse

* [x] Extract shared WSH downloader-chain logic used by JavaScript/VBScript into common rules
* [x] Move indicator definitions to table-driven configs for easier updates
* [x] Preserve family-specific behavior for PowerShell and Node.js without duplicating the full flow
* [x] Add fixture-driven regression coverage for each shared script rule family

### Parser Strategy Consolidation

* [x] Define a common strict/tolerant parse strategy interface for PE/ELF/Mach-O
* [x] Normalize fallback semantics and source tagging (`strict`, `tolerant`, `mixed`) across formats
* [x] Remove duplicated label and enum translation logic between strict and tolerant parser paths
* [x] Add benchmarks to validate parser latency budgets after consolidation

### Runtime Efficiency

* [x] Reuse loaded scan resources (for example YARA engines) across compatible scan workloads
* [x] Add profiler-guided allocation targets for archive and script-heavy scans
* [x] Track end-to-end scan latency budgets in CI benchmarks
* [x] Keep report output semantics stable while optimizing internal pipeline paths

---

# v2.0 — Dynamic Analysis Foundations

## Goal

Add the first controlled dynamic-analysis capabilities without pretending to be a full EDR.

### Sandbox / Emulation

* [x] Add `claw-sandbox`
* [x] Evaluate `unicorn-engine` integration
* [x] Define bounded emulation budget and timeouts
* [x] Add syscall / API observation hooks where feasible

### Workflow

* [x] Escalate only selected suspicious files into dynamic analysis
* [x] Store sandbox traces in local DB
* [x] Merge dynamic findings back into the decision engine

### Safety

* [x] Keep sandboxing optional and disabled by default
* [x] Document containment limitations clearly

---

# v2.1 — UI Integration Contract

## Goal

Expose a stable daemon-facing contract so a desktop UI can consume scanner, history, and quarantine workflows without coupling to CLI formatting.

### IPC Surface

* [x] Add daemon IPC commands for quarantine lifecycle (`list`, `load`, `restore`, `export`, `delete`, `rescan`)
* [x] Add daemon IPC commands for history queries (index, event-by-id, hash timeline)
* [x] Add daemon IPC commands for signatures/rules operations needed by UI workflows
* [x] Add pagination and filtering for history and quarantine lists

### DTO Stability

* [x] Introduce explicit IPC DTO versioning and backward-compatibility policy
* [x] Split internal runtime structs from transport DTOs
* [x] Publish canonical JSON examples for each request/response pair

### Validation

* [x] Add IPC roundtrip tests for all new commands
* [x] Add daemon integration tests that exercise store-backed history/quarantine responses

---

# v2.2 — Desktop Client SDK + Eventing

## Goal

Make frontend integration straightforward by shipping typed clients and async event channels instead of raw line-based IPC only.

### Client SDK

* [x] Add a dedicated `claw-client` crate with typed request/response APIs
* [x] Add reconnect, timeout, and cancellation support
* [x] Add structured error categories for user-facing UI states

### Eventing

* [x] Add subscription-based daemon event stream for job lifecycle updates
* [x] Add scan progress events for long directory/archive scans
* [x] Add periodic runtime health events (queue pressure, YARA runtime status)

### Avalonia Integration Path

* [x] Add a documented .NET interop strategy (`cdylib` bridge or JSON-RPC sidecar)
* [x] Add compatibility tests for the selected integration path on Windows/macOS/Linux

The Avalonia-side reference client will live in the future UI repo, not in this engine roadmap.

---

# v2.3 — Service Lifecycle + OS Integration

## Goal

Run Claw as a reliable desktop backend service with predictable startup, recovery, and upgrade behavior across supported OSes.

### Service Management

* [x] Add first-class service units (`Windows Service`, `launchd`, `systemd --user`)
* [x] Add health-check endpoints
* [x] Add supervised restart behavior
* [x] Add daemon `status` semantics with machine-readable status codes
* [x] Add daemon `start/stop/restart` semantics

### Security / Permissions

* [x] Define least-privilege runtime model per OS
  * [x] Linux: `systemd --user`, user-owned runtime/store/quarantine dirs, no world-writable paths
  * [x] macOS: `launchd` user domain, private `Library` paths, no shared writable service state
  * [x] Windows: least-privilege service account, explicit ACLs, no reparse-point/runtime hijack paths
  * [x] Cross-platform: fail fast on insecure config/runtime/storage paths
* [x] Harden runtime dir ownership/ACL checks for socket/pipe/store paths
* [x] Add safe config/store migration guards during upgrades

### Packaging

* [x] Define canonical install layout and local smoke harness
* [x] Produce installable artifacts per OS with versioned migration notes
* [x] Add installer smoke tests (install, start, scan, upgrade, uninstall)
* [x] Add signing/notarization checklist for release artifacts

---

# v2.4 — UI Workflow Completeness

## Goal

Cover end-to-end AV desktop workflows so the future UI can operate without shelling out to CLI text paths.

### Product Flows

* [x] Add first-run setup flow support (watch paths, profile, rules, YARA toggle)
* [x] Add policy APIs for allowlist edits and action thresholds
* [x] Add complete quarantine review workflow contracts (restore/export/delete/rescan + audit trail)

### Dashboard / Reporting Data

* [x] Add summary endpoints for dashboard cards (today scans, findings by family, verdict trend)
* [x] Add searchable history APIs (path/hash/verdict/date-range)
* [x] Add finding drill-down payloads that bundle evidence, attribution, and confidence

### End-to-End Quality

* [x] Add scenario tests aligned with primary UI journeys
* [x] Add query latency budgets for dashboard/history endpoints
* [x] Add minor-version compatibility tests between UI client and daemon

---

# v2.5 — Avalonia Handoff / UI Bootstrap

## Goal

Make the engine easy for Avalonia to attach to, restore, and render initial
state without falling back to CLI-only flows.

### Protocol Bootstrap

* [x] Add a UI bootstrap handshake that returns protocol version and capabilities
* [x] Define daemon launch/attach policy for Avalonia clients
* [x] Add explicit failure modes for daemon unavailable, incompatible, or stale connections

### Session Resilience

* [x] Add reconnect and session restore semantics for the event stream
* [x] Add an initial state snapshot for dashboard, history, quarantine, and runtime health
* [x] Add a bootstrap path that can rebuild UI state after daemon restart

### Compatibility

* [x] Add engine-side compatibility tests for handshake, reconnect, and snapshot replay
* [x] Document the Avalonia startup contract and fallback behavior

---

# v2.6 — Contract Release Automation + Compatibility Gate

## Goal

Make IPC contract changes visible, versioned, and machine-checkable so the desktop client can detect breaking changes before release.

### Contract Artifact

* [ ] Generate a machine-readable contract manifest from `claw-ipc`
* [ ] Include protocol version, commands, events, payload shapes, and capability metadata in the manifest
* [ ] Publish canonical samples or snapshots for public request, response, and stream envelopes

### Compatibility Checks

* [ ] Add snapshot tests for contract shapes and envelope fields
* [ ] Add a compatibility diff that classifies additive, breaking, and deprecated changes
* [ ] Fail the build on breaking contract changes unless the protocol version and compatibility notes are updated

### GitHub Actions

* [ ] Add a workflow that generates the contract artifact on every PR
* [ ] Compare the generated artifact against the main branch or last release baseline
* [ ] Publish a human-readable change summary as a workflow artifact or PR comment

### Release Notes

* [ ] Add a short contract changelog entry for each published protocol bump
* [ ] Document the upgrade expectations for desktop clients that pin the contract package

---

# v3.0 — Extensible Endpoint Analysis Platform

## Goal

Reach the architecture originally envisioned: modular engines, daemon runtime, realtime input layer, and policy-driven actions.

### Architecture

* [ ] Fully separate input, scanner, engines, decision, store, and action layers
* [ ] Stabilize plugin/strategy model for detection engines
* [ ] Stabilize local DB schema and migration story

### Engines

* [ ] Signature DB engine
* [ ] YARA engine
* [ ] Heuristic engine
* [ ] Sandbox / emulator engine
* [ ] Optional ML engine behind feature flag

### Product Surface

* [ ] Realtime watch mode
* [ ] Daemon + IPC workflows
* [ ] Policy-based actions
* [ ] Stable export formats for reports and artifacts

### Release Readiness

* [ ] Finalize compatibility guarantees
* [ ] Finalize installation and upgrade docs
* [ ] Tag first release that is actually worthy of “stable”

---

## Milestones Summary

| Version | Focus                                  |
| ------- | -------------------------------------- |
| v0.1    | basic scanner                          |
| v0.2    | directories + IOC + scoring            |
| v0.3    | PE analysis + quarantine               |
| v0.4    | YARA + configuration                   |
| v0.5    | stability + open source release        |
| v0.6    | deeper analysis + script scanning      |
| v0.7    | archive scanning + core / CLI split    |
| v0.8    | professional quarantine + scan history |
| v0.9    | performance + storage foundation       |
| v1.0    | scanner runtime foundation             |
| v1.1    | input layer + realtime scanning        |
| v1.15   | cross-platform daemon transport        |
| v1.2    | detection engine expansion             |
| v1.3    | parser-backed script analysis          |
| v1.5    | local security service                 |
| v1.6    | core simplification + contract cleanup |
| v1.7    | detector + parser platform cleanup     |
| v2.0    | dynamic analysis foundations           |
| v2.1    | ui integration contract                |
| v2.2    | desktop client sdk + eventing          |
| v2.3    | service lifecycle + os integration     |
| v2.4    | ui workflow completeness               |
| v2.5    | avalonia handoff / ui bootstrap        |
| v2.6    | contract release automation            |
| v3.0    | extensible endpoint analysis platform  |
