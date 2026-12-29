# Contributing

Contributions follow the Apache License, Version 2.0 (`LICENSE`).

## Local verification

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
```

## Code rules

- Respect the capability policy in `nc.toml`.
- Keep `src/crypto_blob.nc` pure (`uses []`).
- Consume every `UploadLease` through `stash_upload_commit` or `stash_upload_abort`.
