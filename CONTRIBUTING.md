# Contributing to Claw

Thank you for contributing to `claw`.

## Before You Start

- Read [README.md](/Users/florinpricopie/Documents/claw-core/README.md) for the current feature set.
- Read [docs/LIMITATIONS.md](/Users/florinpricopie/Documents/claw-core/docs/LIMITATIONS.md) before proposing larger changes.
- Keep the current project scope in mind: this is an early-stage static scanner focused mainly on PE analysis, YARA, and local quarantine workflows.

## Development Setup

Requirements:
- Rust stable toolchain
- `cargo`

Common commands:

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Useful local runs:

```bash
cargo run -- scan /path/to/sample.exe
cargo run -- rules validate
cargo run --debug -- scan /path/to/sample.exe --verbose
```

## Contribution Guidelines

- Prefer small, reviewable pull requests.
- Keep changes aligned with the current roadmap and project scope.
- Add or update tests when behavior changes.
- If you add a detection rule or heuristic, document the rationale and expected false-positive tradeoffs.
- If you add config or CLI options, update the README.
- If you change user-visible scan behavior, update roadmap status when appropriate.

## Code Quality

Before opening a pull request:

- Run `cargo fmt`
- Run `cargo clippy --all-targets --all-features -- -D warnings`
- Run `cargo test`

Do not merge code that depends on ignored warnings or broken tests.

## Fixtures and Samples

- Prefer deterministic synthetic fixtures over real malware samples.
- Keep test fixtures safe and non-malicious.
- Place reusable fixture files under `tests/fixtures/`.
- Clearly separate benign test data from suspicious-but-safe heuristic triggers.

## Rules and Detection Changes

For detector, IOC, YARA, or scoring changes:

- explain what signal is being added
- explain why the score/severity is appropriate
- describe expected false positives and false negatives
- add a focused test whenever possible

## Security

- Do not open a public issue for a sensitive security problem.
- For potentially dangerous bugs or release-blocking security issues, contact the project maintainers privately through the platform where the repository is hosted.

## Pull Request Checklist

- the change has a clear scope
- tests cover the new behavior
- docs were updated if needed
- fixture/sample additions are safe
- `fmt`, `clippy`, and `test` all pass
