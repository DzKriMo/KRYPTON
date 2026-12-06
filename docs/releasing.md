# Releasing KRYPTON

Releases are built by `.github/workflows/release.yml` (ADR 0013).

## Cutting a release

1. Set the new version in `Cargo.toml` (`[workspace.package]`),
   `apps/desktop/Cargo.toml` and `apps/desktop/tauri.conf.json`, and move
   the `Unreleased` section of `CHANGELOG.md` under that version.
2. Commit, then tag and push:

   ```sh
   git tag v0.2.0
   git push origin v0.2.0
   ```

3. The workflow checks that the tag and the three versions agree, builds
   everything, and creates a **draft** release with:

   - CLI archives for Linux (x86_64), macOS (Apple silicon and Intel) and
     Windows (x86_64);
   - desktop installers: AppImage and deb, a universal DMG, MSI and an
     NSIS setup program;
   - `SHA256SUMS` for every file;
   - a GitHub build provenance attestation for every file;
   - `latest.json` for the desktop updater, when update signing is set up.

4. Read the draft, then publish it. Until then nobody can download it and
   installed apps do not see it.

Running the workflow by hand (Actions, Release, Run workflow) builds the
same files as workflow artifacts without creating a release, which is a
good way to check a release before tagging it.

## Verifying a download

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify krypton-0.2.0-x86_64-unknown-linux-gnu.tar.gz --repo DzKriMo/KRYPTON
```

The attestation proves the file was built by this repository's release
workflow from the tagged commit.

## Optional signing

Each of these switches on by itself once its secrets exist in the
repository settings. Without them the workflow still produces working,
attested installers.

### Desktop updates

The app only offers updates when it was built with an updater key, and it
installs an update only if its signature matches that key.

1. Generate a key pair once, on your own machine:

   ```sh
   npx --prefix frontend tauri signer generate -w ~/.tauri/krypton.key
   ```

2. Add the private key as the secret `TAURI_SIGNING_PRIVATE_KEY` (and its
   password, if you set one, as `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`).
3. Add the public key as the repository **variable**
   `TAURI_UPDATER_PUBKEY`.

Keep the private key safe: anyone holding it can publish updates that
installed copies will accept.

### macOS

Apple Developer ID signing and notarization use the Tauri variables
`APPLE_CERTIFICATE` (base64 of the .p12), `APPLE_CERTIFICATE_PASSWORD`,
`APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD` (an app-specific
password) and `APPLE_TEAM_ID`. Without them, macOS asks people to allow
the app the first time they open it.

### Windows

Authenticode signing uses `WINDOWS_CERTIFICATE` (base64 of the .pfx) and
`WINDOWS_CERTIFICATE_PASSWORD`. The installers are signed during the
build, before update signatures are made. Without them, SmartScreen warns
people the first time they run the installer.
