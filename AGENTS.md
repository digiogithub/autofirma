# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

Rust reimplementation of AutoFirma (Spanish government e-signature client) that must be
**wire-compatible** with the original Java client and server. Compatibility requirements and
their priority are in `docs/compatibility.md`; design in `docs/architecture.md`; detailed notes
on the original (with source file references) in `docs/reference/`.

## Layout

- `crates/afirma-core`: shared types, errors and error codes, extraParams, Base64 variants, filters, `SignerKey`.
- `crates/afirma-keystore`: PKCS#12, PKCS#11, OS stores.
- `crates/afirma-signers`: CAdES, PAdES, XAdES, FacturaE, ASiC-S, PKCS#1; pre/post split.
- `crates/afirma-protocol`: `afirma://` parsing, ciphers, responses, wss server, dispatcher.
- `crates/afirma-batch`: batch model, client, server engine, document managers, triphase data.
- `crates/afirma-server`: `autofirma-server` binary (axum).
- `crates/afirma-cli`: `autofirma` binary.
- `src-tauri/`, `dist/`: desktop app (Tauri 2) and its frontend.
- `docker/`: Dockerfiles.
- `tests/interop/`: cross-validation against the official Java jar.

## Commands

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all
tests/interop/run.sh        # needs java + official jar (AFIRMA_JAR)
```

The desktop crate needs Tauri system libraries; it is excluded from `default-members` so the
commands above work on headless machines.

## Conventions

- Everything in the repository is in English (code, comments, docs, commits).
- Exact strings that cross the wire (error messages, parameter names, response tokens) are
  copied from the original, including typos (e.g. `includeOnlySignningCertificate`,
  `No se pude contestar a la peticion`). Do not "fix" them.
- Every deliberate deviation from the original is listed in `docs/compatibility.md`.
- Signing never needs raw key material: go through `SignerKey`.
- New formats implement pre/post (triphase) first; one-shot signing composes them.
- Tests use generated certificates only. Never commit or use real personal certificates.
- Local commits only. Do not push, create remotes, tags or releases.

## Do not touch

- `/www/autofirma/clienteafirma`, `/www/autofirma/clienteafirma-docs`,
  `/www/autofirma/clienteafirma-external`: official reference clones, read-only
  (only `git fetch` / fast-forward).
- `/www/autofirma/reference-bin`: official binary and generated test certificates used by
  interop tests.
