<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/y2k-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/y2k-light.png">
    <img src="assets/brand/y2k-light.png" width="280" alt="ncp-storage logo">
  </picture>
</p>

# nomancry-inprod/ncp-storage

Encrypted Content-Addressed Object & Blob Store (S3-style) in pure **NC (`.nc`)**. Default port `:7437`.

![Architecture](assets/architecture.svg)

## Key Capabilities

| Feature | Implementation |
|---|---|
| Compile-time Upload Safety | `linear struct UploadLease`: must commit via `stash_upload_commit` or abort via `stash_upload_abort` |
| Content Addressing & Dedup | BLAKE2b-256 content hashes with automatic deduplication & read-time integrity check |
| Pure Crypto Core (`uses []`) | `XChaCha20-Poly1305` AEAD + Keyed BLAKE2b-256 MAC + `ct_eq` presigned URL verification |
| S3-Style HTTP API | `PUT / GET / DELETE /buckets/<bucket>/<key>`, `/metrics`, `/health` |

## Quickstart

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./stash serve --dir ./stash_data --port 7437 --auth-token "$STASH_TOKEN"
```

`PUT` needs a `Content-Length` header and accepts text bodies up to 16 MiB. Bodies with NUL bytes, and bucket or key names containing `|`, are refused with `400`. See [SECURITY.md](SECURITY.md) for the other limits.
