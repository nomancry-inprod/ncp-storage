# Agents guide

`stash` (`0.2.0`) is an encrypted, content-addressed object store written in pure NC (`.nc`).

## Repository layout

- `nc.toml`: package manifest (`version = "0.2.0"`, `entry = "src/main.nc"`) and capability policy.
- `src/main.nc`: CLI entry point and 7 tests.
- `src/types.nc`: `linear struct UploadLease`, `StashStats`, `VerifyResult`, `GetObjectOutcome`, `StashStore`.
- `src/merkle.nc`: BLAKE2b-256 frame hashing (`STASH1|...`) and WAL codec.
- `src/crypto_blob.nc`: pure (`uses []`) key derivation, AEAD sealing/opening (`SENC1:...`), and presigned URL MAC verification.
- `src/engine.nc`: WAL replay/verification (`<dir>/wal.stash`), writer ownership (`<dir>/owner.stash`), content deduplication, linear upload commit/abort, get/delete, and Prometheus metrics output.
- `src/server.nc`: whole-request reader, HTTP dispatcher, path check (`..` and `\`), presigned GET auth, and TCP listener (`127.0.0.1:7437`).

## Commands

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./stash serve --dir ./stash_data --port 7437 --auth-token "$STASH_TOKEN" --master-pass "$STASH_PASS"
```

## Constraints

- Keep `nc.toml` policy intact: do not add `Proc`, `Net.Http`, `Net.Https`, or `FFI`.
- Keep `src/crypto_blob.nc` pure (`uses []`).
- Open with `stash_open` only to write: it takes ownership and repairs a torn WAL tail. Use `stash_load` to read.
- Validate everything that goes into a WAL frame before `fs_append`; a malformed frame makes the store unopenable.
- Consume every `UploadLease` through `stash_upload_commit` or `stash_upload_abort`.
