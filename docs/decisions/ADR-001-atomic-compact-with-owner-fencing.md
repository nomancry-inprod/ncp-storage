# ADR-001: Content-Addressed Blob Storage and Atomic Compaction with Owner Fencing

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** `ncp-storage` (`:7437`, `v0.2.0`)

## Context

Overwriting or deleting objects leaves unreferenced encrypted blobs on disk. Naive garbage collection risks deleting live blobs or corrupting index metadata during concurrent writes or sudden process crashes.

## Decision

Maintain accurate reference counts across PUT/overwrite/DELETE operations, enforce `pre`/`post` contracts on Content-Length parsing, AEAD sealing, and presigned tokens, and perform garbage collection via **atomic `POST /compact`** guarded by `owner.stash` fencing and `defer tcp_close` socket cleanup.

## Alternatives Considered

| Option | Pros | Cons | Reason Rejected |
| :--- | :--- | :--- | :--- |
| In-place blob deletion during PUT/DELETE | Immediate space reclamation | Races with readers and breaks crash recovery | Unsafe without atomic fencing. |
| External object lock service | Decouples lock management | Violates self-contained pure-`.nc` daemon architecture | Adds unnecessary failure domain. |

## Consequences

- **Positive:** Crash-safe space reclamation, accurate `object_count`/`blob_refs` tracking on overwrites, and verified `provide { FakeClock }` presign tests.
- **Negative / Trade-offs:** Reclaiming deleted-object space requires invoking compaction (or scheduling it) rather than freeing bytes inline.
- **Follow-up / Verification:** Verified on `nc v0.0.41` via `nc check`, `nc test`, and `nc build --release`.
