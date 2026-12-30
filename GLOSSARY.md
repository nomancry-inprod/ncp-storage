# GLOSSARY.md — Domain Vocabulary for `ncp-storage`

Pure domain definitions for `ncp-storage` (`:7437`, `v0.2.0`).

| Term | Domain Definition | Invariants & Edge Cases | Not to Be Confused With |
| :--- | :--- | :--- | :--- |
| **Content-Addressed Blob** | Encrypted binary payload stored and deduplicated by its cryptographic digest. | Reference-counted accurately across object overwrites and deletes. | Mutable filesystem paths. |
| **Owner Fencing** | Mutual-exclusion ownership token preventing concurrent compaction runs from corrupting index state. | Fails fast when another owner holds the compaction lock. | Advisory best-effort lockfiles. |
| **Presigned Token** | Time-bounded, cryptographically verified capability token granting scoped object access. | Validated via `pre`/`post` contracts and deterministic clock tests. | Permanent static bearer keys. |
| **Atomic Compaction** | Rebuilding index and reclaiming unreferenced blobs into a clean state swapped atomically. | Triggered via `POST /compact`; crash-safe on failure. | Destructive partial pruning. |
