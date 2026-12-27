# cmlk

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

The mail keys and certificates family, deployed through nixmail. The program is in Rust (`src/`); the Python original (`tools/`, `packages.<system>.cmlk`) stays until the deployment has switched.

## `cmlk-certs-apply`

Declares the internal certificate object of a Stalwart 1.0 server (it keeps certificates in its database, registry type `x:Certificate`). The program looks only for the object whose certificate file is `/tls-internal/tls.crt`, creates it when missing (key `/tls-internal/tls.key`). ReloadSettings and ReloadTlsCertificates follow a create or other names than declared, and only then: on a reload the server drops a certificate it serves when the file under it is broken, expired or gone. A renewed certificate file is read when the server restarts, so the deployment has to restart it after a renewal, and also when a reload was refused after a create. The job reads no certificate file and needs no mount of one. A public certificate object is never touched. Prints `certs: unchanged`, `certs: created` or `certs: reloaded`, never a secret; exit 1 on any error.

| Variable | Meaning |
|---|---|
| `STALWART_URL` | base URL of the server, no default (the program appends `/jmap/`) |
| `STALWART_CA` | CA file to trust, default `/ca/ca.crt` |
| `STALWART_RECOVERY_ADMIN` | admin credential `user:password` |
| `CERT_SANS` | comma separated DNS names the internal certificate must carry, no default |

The Rust program signs in at `/.well-known/jmap` of `STALWART_URL` and keeps every request on that address, whatever public name the session states. An empty `STALWART_CA` means the system's certificate authorities. Plain `http` is accepted only for a loopback address. The wording of connection and TLS errors differs from the Python program's tracebacks.

## Build, test, release

`cargo test` (the decisions against a stub), `cargo clippy --all-targets -- -D warnings`. A release (dispatched on main) publishes one static binary per program and `SHA256SUMS`; the version is the one in `Cargo.toml`.

Until the Python program leaves: `tests/certs-apply.test.py` (flake check `tool-tests`), `equivalence/run.py` (both programs against a local fake server; needs python3, openssl, bwrap, `cargo build`) and `equivalence/real.py` (the same against a throwaway Stalwart, see its first lines).

## License

`LGPL-3.0-only WITH LGPL-3.0-linking-exception`; see `LICENSE`.
