# cmlk

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

The mail keys and certificates family. Stdlib-only Python 3, deployed through nixmail (`packages.<system>.cmlk`).

## `cmlk-certs-apply`

Declares the internal certificate object of a Stalwart 1.0 server (it keeps certificates in its database, registry type `x:Certificate`). The program looks only for the object whose certificate file is `/tls-internal/tls.crt`, creates it when missing (key `/tls-internal/tls.key`), and runs ReloadSettings and ReloadTlsCertificates after a change; a certificate file renewed in the last 30 minutes (`/tls-internal/tls.crt`, `/tls-imap/tls.crt` mounted into the job) also triggers a TLS reload. A public certificate object is never touched. Prints `certs: unchanged`, `certs: created` or `certs: reloaded`, never a secret; exit 1 on any error.

| Variable | Meaning |
|---|---|
| `STALWART_URL` | base URL of the server, no default (the program appends `/jmap/`) |
| `STALWART_CA` | CA file to trust, default `/ca/ca.crt` |
| `STALWART_RECOVERY_ADMIN` | admin credential `user:password` |
| `CERT_SANS` | comma separated DNS names the internal certificate must carry, no default |

## Tests

`tests/certs-apply.test.py`, offline, with a stub of the server; flake check `tool-tests`.

## License

LGPL-3.0-or-later (`COPYING.LESSER`, `COPYING`).
