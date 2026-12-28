mod types

// Compile-time linear upload lease: every started object upload MUST be
// finalized via `stash_upload_commit` or discarded via `stash_upload_abort`.
pub linear struct UploadLease {
    token: str,
}

pub struct StashStats {
    seq: i64,
    object_count: i64,
    unique_blobs: i64,
    dedup_hits: i64,
    merkle_root: str,
}

pub struct VerifyResult {
    ok: bool,
    checked_frames: i64,
    merkle_root: str,
    err: str,
}

pub struct GetObjectOutcome {
    ok: bool,
    data: str,
    content_hash: str,
    err: str,
}

pub struct StashStore {
    dir: str,
    wal_path: str,
    seq: i64,
    last_hash: str,
    objects: map[str, str],
    blobs: map[str, str],
    blob_refs: map[str, i64],
    object_count: i64,
    unique_blobs: i64,
    dedup_hits: i64,
}
