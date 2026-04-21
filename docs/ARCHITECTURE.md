# Architecture

Claw is split into focused crates so scanning, storage, and CLI concerns can evolve separately.

## Crate layout

- `crates/claw-cli`
  Thin command-line interface. It parses flags, loads config, and uses `claw-app::api` for embedded scan workflows or `claw-client` for persistent daemon mode.
- `crates/claw-client`
  Reusable client SDK for CLI and future desktop shells. It owns the bootstrap/session flow, reconnect behavior, startup policy, and typed access to the daemon contract.
- `crates/claw-daemon`
  Local runtime process for queued scan jobs. It exposes the daemon contract, owns the in-memory job queue, publishes bootstrap/runtime health snapshots, and accepts client connections over the local transport.
- `crates/claw-ipc`
  Shared wire DTOs and JSON-line envelopes for the daemon contract. This crate is the transport-safe boundary between engine internals and external clients.
- `crates/claw-scanner`
  The local analysis engine. It resolves targets, loads rules/IOCs, scans files and archives, and builds reports.
- `crates/claw-store`
  Local persistence and quarantine storage. It owns scan history, quarantine state, SQLite schema/migrations, and artifact lifecycle operations.
- `crates/claw-formats`
  Format parsing helpers for PE, ELF, Mach-O, scripts, and archives.
- `crates/claw-yara`
  YARA compilation and scanning adapter.
- `crates/claw-core`
  Shared domain models, API config types, and common error types.

## Runtime flow

For a direct `claw scan` call:

1. `claw-cli` loads config and command arguments.
2. `claw-app::api::scan_target` resolves signature fallback, executes the scanner engine, and orchestrates history hooks.
3. `claw-scanner` prepares a normalized analysis artifact that includes file metadata, hashes, optional file bytes, decoded script text, parsed format metadata, and an explicit `AnalysisTarget`.
4. `claw-scanner` builds a `DetectionContext` from that prepared artifact and routes detector families according to `AnalysisTargetKind`.
5. Detector modules run over that context and produce scored findings with explicit attribution (`engine`, `family`, and `scope`).
6. `claw-scanner` derives the default primary decision (`total_score` + `verdict`) from findings and optionally computes `weighted_decision` when `decision.engine_weights` differs from defaults.
   When `decision.use_weighted_as_primary = true`, the weighted score/verdict become the primary decision for the report.
7. `claw-app` attaches history comparison and records the scan through `claw-store`.
8. If quarantine is requested, `claw-store` persists the quarantine entry and encrypted artifact copy.

For `claw scan --daemon`:

1. `claw-cli` loads config and command arguments.
2. `claw-cli` connects to the local daemon transport through `claw-client`. If the daemon is not running yet, the CLI starts `claw-daemon serve` and retries until the endpoint becomes ready.
3. `claw-cli` sends a `Submit` IPC command containing the scan request, the request source, the effective `AppConfig` snapshot for that scan, and the optional IOC path.
4. `claw-daemon` enqueues the submission as a job and returns a `job_id`.
5. `claw-cli` sends `RunUntilIdle` so the daemon executes queued jobs.
6. `claw-daemon` loads any per-job IOC database, runs the scan through `claw-app::api::scan_request`, and stores the result in the in-memory runtime state.
7. The same app-layer flow applies in daemon mode: signature fallback, history comparison attachment, and scan history recording.
8. `claw-cli` sends `QueryResult { job_id }` and renders the returned scan report.

The important detail is that daemon submissions carry the effective config of the CLI command. The daemon is persistent, but individual jobs are self-contained so per-command overrides such as scan profile, file-size cap, or IOC file still behave correctly.

## Primary app-facing boundary

`claw-app::api` is the primary app-facing service boundary for:

- scan orchestration (`scan_target`, `scan_request`, post-scan actions)
- history attachment and recording side effects
- quarantine lifecycle workflows
- configuration and IOC loading entry points used by CLI/daemon

`claw-scanner` remains the engine/runtime layer and is not the preferred integration boundary for CLI/daemon-facing product workflows.

## Daemon IPC model

`claw-daemon` is intentionally split into three layers:

- protocol
  Defined in `crates/claw-daemon/src/runtime/ipc.rs`. This layer describes the messages exchanged between CLI or desktop clients and daemon, such as `Submit`, `Cancel`, `RunUntilIdle`, `QueryResult`, `QueryRuntimeHealth`, `LoadBootstrapState`, `SubscribeEvents`, `LoadDashboardSummary`, `SearchHistory`, and quarantine/history queries.
  The canonical UI-facing contract draft lives in [docs/contracts/ui-ipc-v1.md](contracts/ui-ipc-v1.md).
- transport
  Defined under `crates/claw-daemon/src/transport/`. The transport layer is split again into:
  - `shared.rs`, which owns the JSON line framing, request-response roundtrip helper, and the broker that routes CLI requests or watcher submissions into the daemon runtime.
  - `unix.rs`, which binds a Unix domain socket under `AppConfig.daemon.runtime_dir` and hands each accepted `UnixStream` to the shared connection loop.
  - `windows.rs`, which binds a Windows named pipe and rotates pipe instances as clients connect, then hands each connected pipe to the same shared connection loop.
  - `unsupported.rs`, which keeps the API surface explicit on hosts where neither backend exists yet.
  The transport only moves bytes and does not implement scan logic.
- runtime
  Defined under `crates/claw-daemon/src/runtime/`. This layer owns the job queue, recent job state, status tracking, and execution through `claw-app` orchestration APIs.

This split matters because the protocol and broker are reusable across multiple transports. Unix and Windows differ mostly in how they accept a client connection:

- Unix keeps one listener and calls `accept()` for each client.
- Windows named pipes accept one client per pipe instance, so the server rotates to a fresh instance before handing the connected one to the shared loop.

The job model and IPC messages stay the same across both backends.

The Avalonia-facing integration path is documented separately in [docs/avalonia-integration.md](avalonia-integration.md). It treats the daemon contract as a JSON-line sidecar API, with `claw-client` and the bootstrap/session flow acting as the handoff point so a future .NET client can stay decoupled from engine internals.

First-class service unit templates are documented in [docs/service-units.md](service-units.md).

### Canonical JSON-line envelopes

Daemon IPC uses newline-delimited JSON for both requests and responses. The envelope shape is shared across stdio, unix socket, and windows pipe transports.

Request envelope:

```json
{"id":1,"command":{"type":"submit","request":{"request_type":"file","path":"/tmp/sample.bin"},"source":"cli","config":{"version":1},"ioc_path":null}}
```

Completed response envelope:

```json
{"command_id":1,"kind":{"status":"completed","event":{"type":"submitted","job_id":42}}}
```

Failed response envelope:

```json
{"command_id":1,"kind":{"status":"failed","message":"daemon command channel is closed"}}
```

Failure envelopes are encoded through the shared `IpcEventEnvelope::failed(...)` helper so transport/runtime failure paths stay consistent.

## Job model

The daemon runtime does not execute scans from global process state alone. Each queued job is a `ScanJobSubmission` that includes:

- the scan target request
- the source of the request, such as CLI or watcher
- the effective `AppConfig` for that submission
- the optional IOC path for that submission

That design keeps the daemon persistent while preserving the semantics of individual CLI commands. The runtime can queue and inspect jobs without assuming that every scan uses the same profile or IOC set.

## Watch service

The first watch-layer foundation now lives in `crates/claw-daemon/src/watch/`.

- `NotifyWatchBackend`
  Converts host filesystem notifications into normalized `FileWatchEvent` values.
- `WatchCoordinator`
  Applies debounce and per-path deduplication before a scan is scheduled.
- `ScanTrigger`
  Represents a debounced scan-worthy path and converts into `ScanJobSubmission` with `JobSource::Watcher`.

The important architectural detail is that watcher activity does not bypass the daemon queue. Watch-triggered scans become the same `ScanJobSubmission` values used by other producers, so queue limits, recent-job tracking, and future retry/backpressure logic remain centralized in the daemon runtime.

## Scanner boundaries

`claw-scanner` is intentionally split into:

- `app/`
  Orchestration services such as `scan_service`, `rules_service`, `history_service`, and scanner-side quarantine actions.
- `infra/`
  Input/output helpers: filesystem access, hashing, archive parsing, YARA engine loading, config parsing, and format adapters.
- `detectors/`
  Scoring logic that consumes normalized analysis context.

This keeps detector code mostly ignorant of CLI concerns and storage internals.

## Unicorn integration status

Dynamic analysis integration currently exposes a compile-time `unicorn` path as a skeleton adapter only.

- `claw-sandbox` contains a `UnicornSandboxEngine` skeleton behind feature `unicorn`.
- the skeleton returns controlled error traces and does not execute real emulation yet.
- `claw-scanner` can compile with `--features sandbox,unicorn` to validate wiring.

Design notes and next implementation steps are captured in [docs/UNICORN_EVALUATION.md](UNICORN_EVALUATION.md).

## Prepared artifact model

The scanner no longer treats every file as a flat blob with optional heuristics layered on top.
The preparation stage classifies each input into an `AnalysisTarget` before heuristic routing:

- `PortableExecutable`
- `Elf`
- `Macho`
- `Script`
- `Archive`
- `Unknown`

That classification is stored alongside parsed metadata in the prepared artifact and then exposed
through `DetectionContext`. This matters because detector execution is now gated by the target
artifact, not by assumptions about the host OS or by detector-local path checks.

In practice:

- PE, ELF, Mach-O, and script detectors only run for matching artifact kinds
- generic and signature detectors still run across all artifact kinds
- archive containers can now be treated as explicit analysis targets instead of only as a special pipeline branch

This model keeps detection routing simple while still allowing detectors to consume richer
metadata when it exists.

## Detection attribution model

Each finding carries explicit attribution data:

- `engine`
  The broad engine responsible for the finding, such as heuristic, signature, or YARA.
- `family`
  The detector family within that engine, such as PE, ELF, script, generic, or archive.
- `scope`
  Whether the finding applies to the scanned payload itself or to a container around that payload.

The `scope` distinction matters most for archive scanning, where the report can include both:

- payload findings for entries like `archive.zip::payload.ps1`
- container findings for the archive object itself, such as suspicious entry layout or oversized declared content

This keeps explainability aligned with the actual pipeline structure instead of collapsing
everything into a single undifferentiated finding stream.

Archive container findings also carry a `semantic_role` to separate security signals from
inspection constraints:

- `security_signal`
  Security-oriented container behavior (for example suspicious entry paths) that can still
  contribute to verdict score.
- `analysis_obstacle`
  Container complexity signals (for example very high entry count, nested archives,
  oversized declared unpacked content) that explain scan friction and do not increase score.
- `coverage_note`
  Reduced-coverage notes (for example encrypted entries) that describe what could not be
  inspected and do not increase score.

Batch reporting keeps these groups distinct in both machine-readable summaries and terminal
output so payload risk and container/coverage context are not conflated.

## Decision model

Claw separates detection findings from final decision mapping:

- findings remain the source of truth for explainability and scoring attribution
- the default primary decision (`total_score` + `verdict`) uses unweighted score thresholds
- an optional `weighted_decision` (`weighted_score` + `weighted_verdict`) is derived only when
  `decision.engine_weights` is explicitly customized
- `decision.use_weighted_as_primary` controls whether weighted decision stays advisory (`false`)
  or becomes the primary report/action decision (`true`)

## Archive scanning model

Archive scanning now uses a two-tier model with explicit container vs payload handling:

- top-level archives are opened from path and traversed entry-by-entry
- nested archives are scanned from in-memory entry bytes

That split keeps the hot path for normal ZIP scans from loading the whole container into memory,
while keeping nested archive recursion simple.

Within `claw-scanner`, the archive pipeline is further separated into focused modules:

- `archive/mod.rs`
  High-level orchestration for archive targets.
- `archive/bootstrap.rs`
  Shared setup and short-circuit helpers for archive scans.
- `archive/container.rs`
  Archive-level aggregate stats and container findings.
- `archive/entries.rs`
  Entry traversal, recursion, unpacked-size accounting, and nested payload dispatch.
- `archive/types.rs`
  Local archive pipeline types.

Selected archive container findings already flow through the standard heuristic detector
pipeline by treating the archive itself as an `AnalysisTargetKind::Archive`. Other findings still
remain in the archive pipeline when they depend on traversal-time aggregate state that is not yet
promoted into archive metadata.

The archive pipeline now also emits archive-focused `engine_confidence` summaries:

- `archive_analysis_obstacle`
- `archive_coverage_gap`

These summaries are intentionally explainability-only and do not alter scoring or verdict
threshold behavior.

## Storage boundaries

`claw-scanner` does not own long-lived local state. Persistent state is delegated to `claw-store`:

- scan history index and hash observations
- quarantine entry state
- quarantine artifact encryption/export/restore/delete
- SQLite schema versioning and recovery

This boundary is the current foundation for the future daemon/runtime work in `v1.0+`.
