# Avalonia Integration Path

This document describes the engine-side integration strategy for a future
Avalonia desktop client.

## Recommendation

Use the existing daemon contract as a **JSON-line sidecar** from .NET.

That means:

- Avalonia owns the UI and local view state.
- `claw-daemon` remains the engine-facing backend process.
- The .NET client speaks the `claw-ipc` request/response/event envelopes directly.
- Progress and health updates flow over the subscription stream added in v2.2.

This is the primary path because it preserves the current daemon/runtime split,
keeps the contract testable, and avoids binding the UI process to engine internals.

## Why Not `cdylib` First

A native bridge is still possible later, but it should not be the first choice.

Reasons:

- the daemon contract already exists and is versioned
- request/response plus events are enough for the main product flows
- a sidecar model works the same on Windows, macOS, and Linux
- debugging failures is easier when the engine and UI are separate processes

If the sidecar path later becomes a blocker, a `cdylib` bridge can be evaluated
with the same DTOs and event shapes.

## Process Model

Recommended runtime shape:

1. Avalonia resolves startup with `BootstrapSession::connect_with_policy`.
2. If the policy allows it, Avalonia launches `claw-daemon` when the engine reports an unavailable socket or pipe.
3. After connect, Avalonia first requests `LoadBootstrapState` and uses that snapshot to draw the initial shell.
4. One request client handles submit/status/result/history/quarantine commands.
5. A second connection subscribes to daemon events for lifecycle, progress, and health.
6. The UI listens to the event stream and updates view models from those envelopes.

Keeping the event stream on a dedicated connection keeps the request API simple
and avoids having to multiplex commands and live events on one socket.

Use `DaemonStartupPolicy::AttachOnly` when a supervisor manages the daemon and
use `DaemonStartupPolicy::LaunchIfUnavailable` when Avalonia owns startup.
The helper reports `Attached`, `LaunchRequired`, or `FailFast` so the UI can
render a precise fallback instead of guessing at the failure mode.

## Startup Contract And Fallback Behavior

The Avalonia host should treat the startup helper as the only decision point:

- `Attached`: continue booting with the returned `BootstrapSession`.
- `LaunchRequired`: start the daemon, then retry the helper until it attaches.
- `FailFast`: show the failure to the user and stop startup for the current session.

`LaunchRequired` is only expected when the daemon endpoint is unavailable.
`FailFast` covers protocol mismatch, stale transport state, and other startup
failures that should not be retried blindly.

## Protocol Rules

- Keep the wire format in the existing `claw-ipc` contract.
- Preserve `protocol_version` on both request/response envelopes.
- Use snake_case JSON field names.
- Treat `LoadBootstrapState` as the first authoritative UI snapshot after connect.
- Treat response envelopes as the source of truth for error handling.
- Treat stream envelopes as append-only, live UI state updates.

## .NET Mapping Notes

The .NET client should map the contract into its own DTO layer:

- request envelopes
- response envelopes
- stream envelopes
- job lifecycle payloads
- progress payloads
- runtime health payloads

The mapping should stay boring. The UI should not know about internal Rust
runtime structs.

## Engine-Side Artifacts

The engine repository now contains:

- the UI IPC contract in `docs/contracts/ui-ipc-v1.md`
- this integration strategy document
- the bootstrap snapshot endpoint and initial state contract in v2.5
- the `BootstrapSession` client helper for reconnect and session restore

The C# reference client should live with the Avalonia application once that
repo exists. The engine repo only needs to stay compatible with that contract.

## Open Follow-Ups

- evaluate whether the UI needs an offline fallback mode for queue/result inspection
