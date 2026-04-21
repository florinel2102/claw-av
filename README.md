# Claw

Claw is a static malware scanner written in Rust. The current foundation scans a single
file or a directory, extracts basic metadata, computes SHA-256 digests, and emits a
terminal or JSON report.

## Current capabilities

- Scanner: single-file and recursive directory scans, IOC matching, input validation, file metadata, SHA-256 hashing, PE/ELF/Mach-O parsing, PE import heuristics, ELF/Mach-O structural heuristics, script-family detection, archive analysis, YARA scanning, quarantine capture, explainable verdict thresholds, and terminal/JSON reporting.
- Analysis quality: abnormal PE section-name heuristics, high-entropy PE section heuristics, malformed PE header heuristics, archive security/coverage notes, and weighted decision output (`weighted_decision`) driven by per-engine weights.
- Configuration: TOML/YAML/JSON config loading, configurable scoring thresholds, file-size caps, quarantine path, PE detector settings, rules-directory validation, and scan profile presets.
- Daemon workflows: persistent queued scans (`claw scan --daemon`), daemon observability (`status`, `health`, `jobs`, `events`), lifecycle control (`start`, `stop`, `restart`, `reload`), and JSON status/health output for machine use.
- Desktop-client bridge: versioned UI IPC, bootstrap snapshot support, reconnect/session restore, startup policy classification, dashboard/history/quarantine APIs, and the Avalonia handoff contract documented in `docs/contracts/ui-ipc-v1.md` and `docs/avalonia-integration.md`.
- Quarantine workflows: list, restore, export, delete, and rescan operations backed by local manifest metadata and audit trail support.
- Support data: deterministic fixture corpus under `tests/fixtures/` for safe and suspicious samples, plus local rules validation and signature import flows.

## Service Mode Platform Matrix

| OS      | Daemon scan/status/health/jobs/events/reload/stop/restart | Watcher native backend |
|---------|-----------------------------------------------------------|------------------------|
| Linux   | Supported                                                 | Supported              |
| macOS   | Supported                                                 | Supported              |
| Windows | Supported                                                 | Not in `watcher-native` CI matrix |

Service-mode daemon workflows are validated in CI by:
- `.github/workflows/daemon-platform.yml` (Linux, macOS, Windows)
- `.github/workflows/watcher-native.yml` (Linux, macOS)

Service unit templates live in [docs/service-units.md](docs/service-units.md).
Release packaging layout and the local smoke workflow live in [docs/release-packaging.md](docs/release-packaging.md).
Current versioned packaging migration notes live in [docs/releases/v2.3-packaging.md](docs/releases/v2.3-packaging.md).
Release signing and notarization guidance lives in [docs/release-signing.md](docs/release-signing.md).
The least-privilege runtime checklist lives in [docs/least-privilege-runtime.md](docs/least-privilege-runtime.md).

## Usage

The examples below assume `cargo run --bin claw --`. Global flags such as `--config`,
`--rules`, `--no-yara`, and `--debug` can be applied to any command.

### Scan

```bash
cargo run --bin claw -- scan /path/to/sample.exe
```

```bash
cargo run --bin claw -- scan /path/to/sample.exe --json
```

```bash
cargo run --bin claw -- scan /path/to/sample.exe --daemon
```

```bash
cargo run --bin claw -- scan /path/to/sample.exe --recursive
```

```bash
cargo run --bin claw -- scan /path/to/sample.exe --quarantine
```

```bash
cargo run --bin claw -- scan /path/to/downloads --recursive --max-file-size 10
```

```bash
cargo run --bin claw -- scan /path/to/sample.exe --profile strict
```

### Daemon

```bash
cargo run --bin claw -- daemon start
```

```bash
cargo run --bin claw -- daemon status
```

```bash
cargo run --bin claw -- daemon status --json
```

```bash
cargo run --bin claw -- daemon health
```

```bash
cargo run --bin claw -- daemon health --json
```

```bash
cargo run --bin claw -- daemon jobs
```

```bash
cargo run --bin claw -- daemon events --limit 20
```

```bash
cargo run --bin claw -- daemon reload
```

```bash
cargo run --bin claw -- daemon stop
```

```bash
cargo run --bin claw -- daemon restart
```

### Quarantine

```bash
cargo run --bin claw -- quarantine list
```

```bash
cargo run --bin claw -- quarantine restore <artifact-id>
```

```bash
cargo run --bin claw -- quarantine restore <artifact-id> --output /tmp/recovered/injector.exe
```

```bash
cargo run --bin claw -- quarantine export <artifact-id> --output /tmp/export
```

```bash
cargo run --bin claw -- quarantine delete <artifact-id>
```

```bash
cargo run --bin claw -- quarantine rescan <artifact-id> --json
```

### Rules and signatures

```bash
cargo run --bin claw -- rules validate
```

```bash
cargo run --bin claw -- signatures import ./known_bad_sha256.txt
```

### Explicit config

```bash
cargo run --bin claw --config ./claw.toml -- scan /path/to/sample.exe
```

```bash
cargo run --bin claw --config ./claw.yaml --rules ./rules --no-yara -- scan /path/to/sample.exe
```

```bash
cargo run --bin claw --debug -- scan /path/to/sample.exe
```

## IOC File Format

Use a plain text file with one SHA-256 hash per line. Blank lines and lines starting with
`#` are ignored. Hashes are normalized to lowercase during load.

```text
# Known malicious SHA-256 hashes
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

## Scoring Model

Each detector contributes a score to the final report. The total score maps to the final
verdict using these thresholds:

```text
0-19   clean
20-39  low risk
40-69  suspicious
70+    malicious
```

By default, the primary verdict comes from this unweighted score model (`total_score` +
`verdict`). If you configure per-engine decision weights, Claw also emits
`weighted_decision` (`weighted_score` + `weighted_verdict`) in JSON reports and terminal
single-file output.

`decision.use_weighted_as_primary` controls behavior:
- `false` (default): weighted decision is advisory-only
- `true`: weighted score/verdict become the primary `total_score` + `verdict` used by
  action-policy thresholds, quarantine/history persistence, and daemon/API responses

Each finding now includes:
- the detector id
- the reason for the finding
- the score contribution

Archive-specific scoring semantics:
- `archive_suspicious_entry_paths` remains a security-oriented signal and contributes to score
- archive analysis obstacles and coverage notes (for example high entry count, nested archives,
  oversized declared content, encrypted entries) are reported for explainability but do not
  increase verdict score
- archive-focused `engine_confidence` summaries (`archive_analysis_obstacle`,
  `archive_coverage_gap`) describe inspection constraints and do not represent direct malware
  verdict signals

## Config File

Claw now supports `.toml`, `.yaml` / `.yml`, and `.json` config files. If you pass
`--config`, that file is loaded explicitly. Without it, Claw looks for `claw.toml`,
`claw.yaml`, `claw.yml`, or `claw.json` in the current working directory and falls back to
built-in defaults if none exist.

`--debug` enables `tracing` logs to `stderr` for config loading, scan orchestration, YARA
compilation/scanning, and quarantine operations. Normal report output still goes to `stdout`.
`--max-file-size <MB>` overrides the configured file-size cap for the current `scan` command.
`--quiet` and `--verbose` control terminal detail for `scan` output. `JSON` output is unchanged.
Directory scans now distinguish `skipped` files from real `errors`; for example, files rejected
by the max-size policy are reported as skipped instead of fatal scan errors.
In daemon mode, config updates can be applied without restart through `claw daemon reload`.
`daemon_events_max_records` controls local event retention, while `daemon_events_prune_interval`
controls how often old rows are pruned during inserts.

Example `claw.toml`:

```toml
[scoring]
clean_max = 19
low_risk_max = 39
suspicious_max = 69

[decision]
use_weighted_as_primary = false

[decision.engine_weights]
heuristic = 1.0
signature = 1.25
yara = 1.0

[scan]
max_file_size_mb = 10

[daemon]
max_queue_depth = 128
recent_jobs_limit = 256
daemon_events_max_records = 50000
daemon_events_prune_interval = 64
runtime_dir = ".claw/run"

[quarantine]
path = ".claw/quarantine"

[rules]
path = "rules"

[yara]
enabled = true

[detectors.pe]
high_entropy_threshold = 7.2
min_entropy_section_size = 256
```

When custom `decision.engine_weights` are configured, JSON report payloads include:

```json
"weighted_decision": {
  "weighted_score": 65,
  "weighted_verdict": "suspicious"
}
```

## Rules Layout

Claw now ships with a namespace-oriented `rules/` tree:

```text
rules/
  generic/
  packers/
  suspicious/
  iocs/
```

Each namespace contains `.yar` or `.yara` files. `claw rules validate` is still a lightweight
validator: it checks directory structure, namespaces, file extensions, duplicate rule names per
namespace, and the presence of basic YARA-style `rule` and `condition:` blocks. The same rules
tree is also used by the YARA scanning pipeline.

Example rule:

```yara
rule Suspicious_ProcessInjection_Combo
{
    meta:
        author = "claw"
        category = "suspicious"
        severity = "high"
        score = "40"

    strings:
        $a = "WriteProcessMemory" ascii wide
        $b = "CreateRemoteThread" ascii wide
        $c = "OpenProcess" ascii wide

    condition:
        2 of them
}
```

Custom rule workflow:
- add your rule file under the right namespace directory
- keep filenames on `.yar` or `.yara`
- run `cargo run --bin claw -- rules validate`
- scan with `cargo run --bin claw -- scan /path/to/sample --rules ./rules`

## Test Fixtures

The repo now includes a deterministic fixture corpus in `tests/fixtures/`:
- `safe/` for benign fixed inputs like `abc.bin` and `hello.txt`
- `suspicious/` for controlled non-malicious samples that trigger detections
- `iocs/` for repeatable IOC parser and matching tests

## Benchmarks

Basic `v0.9` scan metrics can be collected with:

```bash
cargo bench -p claw-scanner --bench scan_metrics
```

CI and local budget checks for end-to-end scan latency plus archive/script allocation targets:

```bash
./tools/check_scan_budgets.sh
```

The custom bench target prints:
- elapsed time
- throughput in MiB/s
- allocation count
- allocated bytes

It currently covers:
- single-file scan
- recursive directory scan
- top-level archive scan

## Docs

- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- UI IPC contract: [docs/contracts/ui-ipc-v1.md](docs/contracts/ui-ipc-v1.md)
- Avalonia integration path: [docs/avalonia-integration.md](docs/avalonia-integration.md)
- Roadmap: [ROADMAP.md](ROADMAP.md)
- v1.6 migration notes: [docs/MIGRATION_V1_6.md](docs/MIGRATION_V1_6.md)
- Storage model: [docs/STORAGE.md](docs/STORAGE.md)
- Unicorn evaluation: [docs/UNICORN_EVALUATION.md](docs/UNICORN_EVALUATION.md)
- Limitations: [docs/LIMITATIONS.md](docs/LIMITATIONS.md)

## Limitations

Current functional and platform limitations are documented in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
That document also defines the current dynamic sandbox containment boundaries and non-goals.

## Community

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Issue templates: [.github/ISSUE_TEMPLATE](.github/ISSUE_TEMPLATE)

## Roadmap Snapshot

Recent completed engine slices:

- `v2.1`: UI integration contract
- `v2.2`: desktop client SDK + eventing
- `v2.3`: service lifecycle + OS integration
- `v2.4`: UI workflow completeness
- `v2.5`: Avalonia handoff / UI bootstrap

The current major roadmap slice is `v3.0`: extensible endpoint analysis platform.
The full milestone state lives in [ROADMAP.md](ROADMAP.md).
