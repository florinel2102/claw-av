<!-- Copyright 2026 Florin Pricopie -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Release Packaging

This document captures the packaging contract for the current engine tree. It is
the bridge between the runtime contracts already stabilized in v2.1-v2.3 and
the future platform-specific installers.

## Canonical Install Layout

The engine assumes the following layout when packaged for an installed user:

- `bin/`
  - `claw`
  - `claw-daemon`
- `etc/claw/`
  - `claw.toml`
- `var/lib/claw/`
  - `history/`
  - `quarantine/`
  - `run/`
  - `store.db`
- `share/claw/`
  - service templates
  - release notes and migration notes

The exact directory names may vary per OS package manager, but the same logical
roles must remain stable.

## Migration Notes

Release notes should call out changes that affect packaged installs:

- config file path changes
- runtime directory layout changes
- store schema migrations
- quarantine artifact layout changes
- daemon service-unit changes

The current versioned migration note is
[docs/releases/v2.3-packaging.md](releases/v2.3-packaging.md).
Future release notes should follow the same pattern.

The store already records schema versions in `schema_migrations`, so release
notes should only explain what users need to know when moving between package
revisions.

## Smoke Workflow

The packaging smoke workflow should validate the installed layout end to end:

1. Install the binaries into a staging prefix.
2. Write a packaged config under `etc/claw/claw.toml` that points at the staged
   runtime, history, quarantine, and store locations.
3. Start the daemon through the staged `bin/claw` wrapper and wait until the
   service reports ready.
4. Run a scan against a known fixture through the staged CLI and daemon binary.
5. Verify the persistent store appears under `var/lib/claw/store.db`.
6. Replace the staged binaries with an upgraded payload.
7. Restart the daemon and re-run the scan checks against the upgraded payload.
8. Stop the daemon and remove the staged prefix to confirm uninstall cleanup
   succeeds.

This is a local contract test, not a real installer implementation. It keeps the
engine honest while the platform-specific packaging work is still pending.

The current smoke harness is implemented in
[crates/claw-cli/tests/packaging_smoke.rs](../crates/claw-cli/tests/packaging_smoke.rs).

## Signing and Notarization

The artifact-level checklist lives in [docs/release-signing.md](release-signing.md).
Use it alongside this layout document when preparing a tagged release.
