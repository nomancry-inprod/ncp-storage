# Security policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.2.0` | Current (`nc.toml`) |

## Reporting a vulnerability

Report vulnerabilities privately to the `nomancry-inprod` maintainers through GitHub private vulnerability reporting. Do not publish exploit details, passphrases, or tokens in public issues.

## Security properties and limits

- Capability policy (`nc.toml`): permits `IO`, `FS.Read`, `FS.Write`, `Clock`, `CLI`, and `Net.Listen` on `127.0.0.1` and `localhost`; denies `Proc`, `Net.Http`, `Net.Https`, and `FFI`.
- Always pass an explicit `--master-pass` and `--auth-token` outside local development.
- `stash_aead_seal` derives deterministic nonces from `STASH1N|<content_hash>` to support deduplication.
- `DELETE /buckets/<bucket>/<key>` appends a tombstone frame; it does not erase prior encrypted blobs from `wal.stash`.
- `stash_serve` binds plain HTTP on `127.0.0.1` with no built-in TLS. Headers are capped at `65536` bytes and bodies at `16777216`; a request must arrive within 5 seconds.
- Request bodies are text: a body containing NUL bytes is refused with `400`. Encode binary data (for example as base64) before upload.
- `serve` refuses to start when `--master-pass` cannot open the data already in the store.
- Only the last process to run `serve` on a directory can write to it; an earlier one gets errors on `PUT` and `DELETE`. This guards against mistakes and is not a lock: do not run two servers on one directory.
- `serve` drops an incomplete last WAL frame left by a crash and prints a warning. Any other WAL damage stops startup.
