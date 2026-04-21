<!-- Copyright 2026 Florin Pricopie -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Least-Privilege Runtime Model

This checklist defines the runtime security model Claw expects once the daemon
is deployed as a persistent backend service. The goal is to keep daemon,
store, quarantine, and IPC endpoints private to the owning user or service
account on each platform.

## Implemented In Engine

- Default history, quarantine, and runtime paths resolve to user-private roots
  per platform instead of cwd-relative `.claw/*` paths.
- Startup still fails fast when config, runtime, or storage paths are unsafe.
- On Windows, runtime and storage paths now reject unsafe ACLs, null DACLs, and
  broad write access for public principals.
- The remaining service-account and ACL policy decisions stay with the
  packaging/install layer.

## Shared Requirements

- [ ] The daemon must not require admin/root privileges for normal operation.
- [ ] Runtime, store, quarantine, and IPC paths must not be public or shared.
- [ ] Path-based startup must fail fast if a config, runtime, or storage path is
      a symlink, reparse point, or otherwise unsafe.
- [ ] The daemon must only accept layouts that are private to the current user
      or service account.
- [ ] Service startup must stop before any writable public location is used.

## Linux

- [ ] Prefer `systemd --user` for the default service model.
- [ ] Run under the owning user account, not a shared system account.
- [ ] Keep runtime data under the user-private service directory.
- [ ] Keep the socket under the private runtime directory only.
- [ ] Keep `history`, `quarantine`, and `store.db` under user-private storage.
- [ ] Reject runtime or storage paths that are world-writable or not owned by
      the current user.

## macOS

- [ ] Prefer `launchd` in the user domain for the default service model.
- [ ] Run under the logged-in user account unless a packaging decision says
      otherwise.
- [ ] Keep runtime and persistence data under user-private `Library` or an
      equivalent private app-data location.
- [ ] Keep the socket/pipe endpoint in the private runtime directory only.
- [ ] Reject shared locations such as group-writable folders or broad
      `/Users/Shared` layouts for daemon state.
- [ ] Validate that config and storage paths are private to the current user.

## Windows

- [x] Prefer a service account with least privilege, not local admin.
- [x] Use a service-specific account or virtual account only if the installer
      configures the ACLs explicitly.
- [ ] Keep the named pipe, runtime directory, and store under a private
      per-user or service-owned location.
- [x] Reject reparse points, junctions, or public writable locations for
      runtime and storage paths.
- [x] Verify ACLs on runtime/store/quarantine paths before startup.
- [ ] Ensure the installer or wrapper does not widen permissions during setup.

## Enforcement Order

- [ ] Validate config file location before loading it.
- [ ] Validate runtime directory before creating IPC endpoints.
- [ ] Validate storage roots before opening SQLite or quarantine data.
- [ ] Abort startup on any insecure path instead of attempting repair.
