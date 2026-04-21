<!-- Copyright 2026 Florin Pricopie -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Release Signing and Notarization Checklist

This checklist covers the release-artifact hygiene expected for Claw when
packaged for end users. It is intentionally operational: each item is meant to
be checked before publishing an OS package or a signed release bundle.

## Preflight

- [ ] Verify the release source tree is clean and matches the intended tag.
- [ ] Record the exact build commit in the release notes.
- [ ] Confirm the packaging smoke workflow passes on the target branch.
- [ ] Confirm versioned migration notes are present for any config or storage
      change. The current note lives in
      [docs/releases/v2.3-packaging.md](releases/v2.3-packaging.md).
- [ ] Confirm artifacts are built from the release pipeline, not from a local
      ad hoc build.

## Linux

- [ ] Sign release archives or packages with the project release key if the
      distribution format supports it.
- [ ] Publish checksums alongside the artifacts.
- [ ] Verify the installed binaries and service units match the packaged layout.
- [ ] Document any package-manager-specific migration notes.

## macOS

- [ ] Code-sign the daemon and CLI binaries with the release identity.
- [ ] Notarize the distributable bundle or package.
- [ ] Verify the notarization ticket is accepted on a clean system.
- [ ] Confirm the installed service template or launchd plist matches the
      packaged layout.
- [ ] Document any gatekeeper-related install caveats.

## Windows

- [ ] Sign the binaries and installer with the release certificate.
- [ ] Verify signature trust on a clean machine.
- [ ] Confirm the service wrapper or installer registers the daemon correctly.
- [ ] Verify the installed layout matches the package contract.
- [ ] Document any SmartScreen or certificate-chain considerations.

## Post-Release

- [ ] Publish release notes with the build commit, package version, and known
      migration notes.
- [ ] Keep a record of the signing identity and artifact checksums used for the
      release.
- [ ] Archive the smoke-test output for the release candidate.
