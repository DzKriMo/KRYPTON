# 0013: Releases, signatures and updates

Status: Accepted

## Context

People need installers rather than a Rust toolchain, a way to check that
what they downloaded is what this repository built, and a way to update.
A security tool that updates itself is also an attractive target, so the
update path has to be at least as trustworthy as the download page.

## Decision

1. **Tags build releases.** Pushing `vX.Y.Z` builds CLI archives and
   desktop installers for Linux, macOS and Windows on GitHub Actions. The
   tag must match the crate and desktop versions or the run stops.
2. **Releases start as drafts.** A person reads the draft and publishes
   it; nothing reaches users automatically.
3. **Every file is checksummed and attested.** `SHA256SUMS` covers every
   file, and GitHub build provenance attestations (Sigstore, keyless)
   tie each file to the workflow run and commit that built it. This needs
   no long-lived signing key in the repository.
4. **Platform signing is added when certificates exist.** Apple Developer
   ID signing with notarization, and Windows Authenticode, switch on when
   their secrets are present. Those certificates cost money and belong to
   a person or company, so the workflow works without them.
5. **Updates are signed, explicit and optional.** The desktop app uses the
   Tauri updater with a minisign key kept as a repository secret. A build
   only contains the updater when the key exists; it checks for updates
   only when the person asks, shows the version, and installs only a
   bundle whose signature matches the key compiled into the app. Updates
   come from `latest.json` on the latest published release.
6. **The CLI does not update itself.** It is installed from archives or
   package managers, which already have their own update paths.

## Consequences

- A first release can be made without any certificates; macOS and Windows
  will show their usual warnings for unsigned software until they exist.
- Losing the updater private key means installed copies can no longer be
  updated through the app; a new key needs a manual reinstall.
