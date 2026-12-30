mod types

// Compile-time linear upload lease: every started object upload MUST be
// finalized via `stash_upload_commit` or discarded via `stash_upload_abort`.
// Compile-time Validated Type (Nomancry v4.1+) for TCP listen ports (0 = ephemeral, 1..=65535 = explicit).
pub type ListenPort = i64 where self >= 0 && self <= 65535

pub fn parse_listen_port(raw: str) -> res[ListenPort, str] {
    return ListenPort.parse(untrusted(raw))
}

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
    owner_path: str,
    // Fencing token written by `stash_open`; empty for a read-only `stash_load`.
    owner: str,
    // Bytes after the last complete WAL frame (an interrupted, unacknowledged append).
    torn_bytes: i64,
    // Content hash of the first stored blob; used to check the master key.
    first_blob: str,
    seq: i64,
    last_hash: str,
    objects: map[str, str],
    object_keys: vec[str],
    blobs: map[str, str],
    blob_refs: map[str, i64],
    object_count: i64,
    unique_blobs: i64,
    dedup_hits: i64,
}
