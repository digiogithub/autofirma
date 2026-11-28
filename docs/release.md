# Release pipeline

`.github/workflows/release.yml` builds and publishes a release when a `v*` tag is pushed (or
on demand with `workflow_dispatch` and an existing `tag`). It follows the Digio signing scheme
shared with Pando, Bitácora and other projects (`digiogithub/ci-actions@v1`, Azure Artifact
Signing).

| Job | Runner | Output | Signing |
|---|---|---|---|
| `meta` | ubuntu | version, pre-release flag | checks that the tag matches `Cargo.toml` and `tauri.conf.json` |
| `linux` | ubuntu-22.04 | `autofirma-<v>-x86_64-unknown-linux-gnu.tar.gz` (CLI + server + config), desktop `.deb` and AppImage | none |
| `macos` | macos-latest | `autofirma-<v>-universal-apple-darwin.tar.gz`, universal desktop `.dmg` | Developer ID: `.app` signed by the Tauri bundler (hardened runtime), `.dmg` notarized and stapled, CLI/server codesigned and notarized (submit-only) |
| `windows` | windows-latest, environment `release` | `autofirma-<v>-x86_64-pc-windows-msvc.zip`, NSIS `.exe`, MSI | Authenticode (Azure Artifact Signing): executables signed before bundling, then the installers |
| `docker` | ubuntu | `ghcr.io/<owner>/autofirma-server:<v>`, `ghcr.io/<owner>/autofirma-cli:<v>` (`:latest` for final releases) | none |
| `release` | ubuntu | GitHub release (draft when new; assets replaced when it exists) + `SHA256SUMS` | — |

Invariants (from the Digio scheme):

- Only artifacts named `dist-*` reach the release job; unsigned intermediates never do.
- Windows: `.exe` files are signed **before** `cargo tauri bundle` packages them, then the
  installers are signed; `Get-AuthenticodeSignature` must report `Valid` for every file.
- Pre-release tags (`v1.2.3-rc.1`) ship NSIS only (WiX needs numeric versions) and do not
  move the Docker `:latest` tags.
- macOS: `APPLE_ID` stays unset so the Tauri bundler does not notarize; the
  `macos-notarize` action does it and the `.dmg` is validated with `xcrun stapler validate`.
- A tag-triggered run uses the workflow of the tagged commit.

## One-time repository setup (needs José's approval)

The pipeline needs, in `digiogithub/autofirma`:

- environment `release`;
- variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`,
  `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_SIGNING_CERT_PROFILE`;
- two federated credentials on the shared Entra app (`repo:digiogithub/autofirma:environment:release`
  and its immutable-ID form);
- secret `MACOS_SIGNING_BUNDLE`.

All of it is done by the shared script (dry run first):

```sh
~/.claude/skills/digio-release-signing/scripts/setup-repo.sh digiogithub/autofirma
~/.claude/skills/digio-release-signing/scripts/setup-repo.sh digiogithub/autofirma --apply --secret
```

GitHub Actions must be enabled for the account (billing / spending limit) or the repository
must be public; otherwise jobs are not started (the repository is public since 2026-11-28).

Notes from the first run (v0.2.1, 2026-11-28):

- GitHub presents the immutable-ID subject (`repo:digiogithub@8157515/autofirma@1475883780:environment:release`);
  only that federated credential exists for this repo. The shared Entra app is at its limit of
  20 federated credentials.
- The GHCR packages were first pushed by hand, so the repository was granted `Write` in each
  package's "Manage Actions access" settings; without it the `docker` job gets `write_package` denied.
- Jobs stage their files in `out/` (not `dist/`, which is the desktop frontend).

## Cutting a release

1. Bump `version` in `Cargo.toml` (`[workspace.package]`) and `src-tauri/tauri.conf.json`.
2. Commit, then `git tag -a vX.Y.Z -m "..." && git push origin main vX.Y.Z`.
3. Check the run, then publish the draft release.
4. Re-run for an existing tag: `gh workflow run release.yml -f tag=vX.Y.Z`.

Verification after a run: the `Verify the signatures` (Windows), `Verify the app signature`
and `stapler validate` (macOS) steps must pass.

## Manual (local) release

When Actions is unavailable, Linux packages and Docker images can be produced locally
(this is how `v0.2.0` was published):

```sh
cargo build --release --locked -p afirma-cli -p afirma-server
(cd src-tauri && cargo tauri build --bundles deb,appimage)
docker build -f docker/Dockerfile --target server -t ghcr.io/digiogithub/autofirma-server:X.Y.Z .
docker build -f docker/Dockerfile --target cli -t ghcr.io/digiogithub/autofirma-cli:X.Y.Z .
gh auth token | docker login ghcr.io -u digiogithub --password-stdin   # then docker push, docker logout
gh release create vX.Y.Z <tarball> <deb> <AppImage> SHA256SUMS
```

Local binaries need at least the glibc of the build machine; CI builds on ubuntu-22.04.

## Platform status

- Linux: complete (protocol, NSS/PKCS#11/PKCS#12 stores, installer).
- Windows / macOS: the packages build, register `afirma://` (NSIS/MSI registry keys, `Info.plist`)
  and `--install` trusts the local CA in the OS store (the NSIS installer runs it). The native
  certificate stores (Windows CAPI/CNG, macOS Keychain) are not implemented yet: use PKCS#12
  or PKCS#11 (smart cards) there. First signed builds: v0.2.1.
