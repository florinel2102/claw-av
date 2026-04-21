# Unicorn Integration Evaluation (v2.0)

## Scope

This document captures the current feasibility assessment for integrating Unicorn-based emulation into `claw-sandbox`.

## Current status

- `claw-sandbox` exposes a `unicorn` feature flag.
- The current `UnicornSandboxEngine` is a skeleton adapter only.
- The adapter returns a controlled `engine_error` trace and does not run real emulation yet.
- `claw-scanner` exposes a matching `unicorn` feature (`sandbox` + `claw-sandbox/unicorn`) so the integration path compiles end-to-end.

This means the integration path is now evaluated and wired, but intentionally not activated as a production execution engine.

## Why skeleton-first

- keeps the default build/runtime behavior unchanged
- avoids introducing unstable emulation behavior into scoring decisions prematurely
- allows API/trace contracts to stabilize before deeper emulator coupling

## Risks and constraints identified

- Emulation coverage is architecture-dependent and requires explicit CPU/memory mapping strategy.
- Syscall/API visibility depends on hook design and host abstraction; naive hooks can produce noisy or misleading signals.
- Strict runtime budgets (time, steps, memory) are mandatory to avoid runaway analysis.
- Deterministic replay and fixture-driven testing are required before relying on emulator output for security decisions.

## Recommended next implementation slice

1. Add minimal executable format-to-emulator memory loader for one architecture path.
2. Add bounded instruction-step loop with hard timeout enforcement.
3. Add a narrow set of high-signal hooks (first syscall/API surface), with redacted arguments in traces.
4. Keep decision impact capped and disabled by default until stability/false-positive rates are validated.
