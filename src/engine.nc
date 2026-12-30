mod engine

import types
import merkle
import crypto_blob

pub fn stash_empty(dir: str) -> StashStore {
    let o: map[str, str] = map[str, str]()
    let ok_list: vec[str] = vec[str]()
    let b: map[str, str] = map[str, str]()
    let r: map[str, i64] = map[str, i64]()
    return StashStore {
        dir: dir,
        wal_path: str_concat(dir, "/wal.stash"),
        owner_path: str_concat(dir, "/owner.stash"),
        owner: "",
        torn_bytes: 0,
        first_blob: "",
        seq: 0,
        last_hash: stash_zero_hash(),
        objects: o,
        object_keys: ok_list,
        blobs: b,
        blob_refs: r,
        object_count: 0,
        unique_blobs: 0,
        dedup_hits: 0,
    }
}

// Bucket and key are written verbatim into a "|"-separated, newline-terminated WAL frame.
pub fn stash_valid_name(name: str) -> bool {
    if str_len(name) == 0 { return false }
    return !str_contains(name, "|") && !str_contains(name, "\n") && !str_contains(name, "\r")
}

pub fn stash_apply_wal(s_in: StashStore, line: str) -> res[StashStore, str] {
    let t: str = str_trim(line)
    if str_len(t) == 0 { return Ok(s_in) }
    // seq | ts_ms | op | obj_key | prev | hash | val
    let parts: vec[str] = str_split(t, "|")
    if parts.len() != 7 { return Err("corrupt stash WAL") }
    let seq: i64 = parse_i64(parts[0])
    let ts_ms: i64 = parse_i64(parts[1])
    let op: str = parts[2]
    let obj_key: str = parts[3]
    let prev: str = parts[4]
    let h: str = parts[5]
    let val: str = parts[6]

    if seq != s_in.seq + 1 { return Err("stash WAL seq mismatch") }
    if !ct_eq(prev, s_in.last_hash) { return Err("stash WAL prev_hash mismatch") }
    if !ct_eq(h, stash_frame_hash(seq, ts_ms, op, obj_key, val, prev)) { return Err("stash WAL tamper detected") }

    let mut s: StashStore = s_in
    s.seq = seq
    s.last_hash = h
    if str_eq(op, "PUT") {
        let sealed: vec[str] = str_split(val, "@")
        if sealed.len() == 2 && str_len(sealed[0]) > 0 {
            let chash: str = sealed[0]
            let env: str = sealed[1]
            if str_len(s.first_blob) == 0 { s.first_blob = chash }
            if s.objects.get(obj_key).is_none() { s.object_keys.push(obj_key) }
            let prev_ch: str = s.objects.get(obj_key).unwrap_or("")
            if str_len(prev_ch) == 0 {
                s.object_count = s.object_count + 1
            } else {
                let prc: i64 = s.blob_refs.get(prev_ch).unwrap_or(0)
                if prc > 0 { s.blob_refs.set(prev_ch, prc - 1) }
            }
            s.objects.set(obj_key, chash)
            if s.blobs.get(chash).is_none() {
                s.blobs.set(chash, env)
                s.unique_blobs = s.unique_blobs + 1
            } else {
                s.dedup_hits = s.dedup_hits + 1
            }
            s.blob_refs.set(chash, s.blob_refs.get(chash).unwrap_or(0) + 1)
        }
    }
    if str_eq(op, "DEL") {
        let prev_h: str = s.objects.get(obj_key).unwrap_or("")
        if str_len(prev_h) > 0 {
            s.objects.set(obj_key, "")
            if s.object_count > 0 { s.object_count = s.object_count - 1 }
            let rc: i64 = s.blob_refs.get(prev_h).unwrap_or(0)
            if rc > 0 { s.blob_refs.set(prev_h, rc - 1) }
        }
    }
    return Ok(s)
}

// Replays the WAL without modifying the store directory.
pub fn stash_load(dir: str) -> res[StashStore, str]
    uses [FS.Read]
{
    let mut s: StashStore = stash_empty(dir)
    if !fs_exists(s.wal_path) { return Ok(s) }
    let raw_r: res[str, str] = fs_read(s.wal_path)
    match raw_r {
        Err(e) => return Err(e),
        Ok(buf) => {
            let lines: vec[str] = str_split(buf, "\n")
            // A frame is acknowledged only after its trailing newline is synced, so
            // whatever follows the last newline is an interrupted append.
            let last: i64 = lines.len() - 1
            s.torn_bytes = str_len(lines[last])
            let mut i: i64 = 0
            while i < last {
                let ar: res[StashStore, str] = stash_apply_wal(s, lines[i])
                match ar { Ok(ns) => { s = ns } Err(e) => return Err(e), }
                i = i + 1
            }
        }
    }
    return Ok(s)
}

pub fn stash_ensure_dir(dir: str) -> res[i64, str]
    uses [FS.Read, FS.Write]
{
    if fs_exists(dir) { return Ok(0) }
    return fs_mkdir(dir)
}

fn stash_drop_torn_tail(s: StashStore) -> res[i64, str]
    uses [FS.Read, FS.Write]
{
    let raw_r: res[str, str] = fs_read(s.wal_path)
    match raw_r {
        Err(e) => return Err(e),
        Ok(buf) => return fs_write_atomic(s.wal_path, str_slice(buf, 0, str_len(buf) - s.torn_bytes)),
    }
}

// Opens the store for writing. Takes ownership of the directory first, so a
// writer that already had it open is fenced off before the WAL is replayed.
pub fn stash_open(dir: str) -> res[StashStore, str]
    uses [FS.Read, FS.Write, Clock]
{
    let mk: res[i64, str] = stash_ensure_dir(dir)
    match mk { Ok(_) => {} Err(e) => return Err(e), }
    let owner: str = i64_to_str(clock_now_ns())
    let claimed: res[i64, str] = fs_write_atomic(str_concat(dir, "/owner.stash"), owner)
    match claimed { Ok(_) => {} Err(e) => return Err(str_concat("cannot take store ownership: ", e)), }
    let loaded: res[StashStore, str] = stash_load(dir)
    match loaded {
        Err(e) => return Err(e),
        Ok(ls) => {
            let mut s: StashStore = ls
            s.owner = owner
            if s.torn_bytes > 0 {
                let cut: res[i64, str] = stash_drop_torn_tail(s)
                match cut { Ok(_) => {} Err(e) => return Err(str_concat("cannot repair torn WAL tail: ", e)), }
            }
            return Ok(s)
        }
    }
}

// Rejects a master key that cannot open the data already in the store.
pub fn stash_check_key(s: StashStore, key: secret[bytes[32]]) -> res[i64, str] {
    if str_len(s.first_blob) == 0 { return Ok(0) }
    let pt_r: res[str, str] = stash_aead_open(key, s.first_blob, s.blobs.get(s.first_blob).unwrap_or(""))
    match pt_r {
        Err(_) => return Err("master passphrase does not match this store"),
        Ok(_) => return Ok(0),
    }
}

pub fn stash_append(s_in: StashStore, op: str, obj_key: str, val: str) -> res[StashStore, str]
    uses [FS.Read, FS.Write, Clock]
{
    // Validate before writing: a malformed frame on disk makes the store unopenable.
    if !stash_valid_name(obj_key) { return Err("invalid bucket or key") }
    if str_len(s_in.owner) == 0 || !str_eq(fs_read(s_in.owner_path).unwrap_or(""), s_in.owner) {
        return Err("store is not owned by this process; restart to write")
    }
    let line: str = stash_encode_wal_line(s_in.seq + 1, clock_now_ms(), op, obj_key, val, s_in.last_hash)
    let ap: res[i64, str] = fs_append(s_in.wal_path, line)
    match ap {
        Err(e) => {
            // The WAL may now end in a partial frame. Give up ownership so nothing is
            // appended after it; the next stash_open repairs the tail.
            let released: res[i64, str] = fs_remove(s_in.owner_path)
            if released.is_err() { return Err(str_concat("WAL append failed and store could not be fenced: ", e)) }
            return Err(str_concat("WAL append failed: ", e))
        }
        Ok(_) => return stash_apply_wal(s_in, line),
    }
}

pub fn stash_upload_begin(bucket: str, key: str) -> UploadLease {
    return UploadLease { token: str_concat(bucket, str_concat("/", key)) }
}

// Consumes linear UploadLease — content-addresses via BLAKE2b-256 & AEAD seals.
pub fn stash_upload_commit(s_in: StashStore, lease: UploadLease, data: str, key: secret[bytes[32]]) -> res[StashStore, str]
    uses [FS.Read, FS.Write, Clock]
{
    let obj_key: str = lease.token
    let chash: str = stash_blake2b_hex(data)
    let env: str = stash_aead_seal(key, chash, data)
    return stash_append(s_in, "PUT", obj_key, str_concat(chash, str_concat("@", env)))
}

pub fn stash_upload_abort(s_in: StashStore, lease: UploadLease) -> StashStore {
    let _tok: str = lease.token
    return s_in
}

pub fn stash_get_object(s: StashStore, bucket: str, key: str, enc_key: secret[bytes[32]]) -> GetObjectOutcome {
    let obj_key: str = str_concat(bucket, str_concat("/", key))
    let chash: str = s.objects.get(obj_key).unwrap_or("")
    if str_len(chash) == 0 {
        return GetObjectOutcome { ok: false, data: "", content_hash: "", err: "object not found" }
    }
    let env: str = s.blobs.get(chash).unwrap_or("")
    let pt_r: res[str, str] = stash_aead_open(enc_key, chash, env)
    match pt_r {
        Err(e) => return GetObjectOutcome { ok: false, data: "", content_hash: chash, err: e },
        Ok(pt) => return GetObjectOutcome { ok: true, data: pt, content_hash: chash, err: "" },
    }
}

pub fn stash_delete_object(s_in: StashStore, bucket: str, key: str) -> res[StashStore, str]
    uses [FS.Read, FS.Write, Clock]
{
    return stash_append(s_in, "DEL", str_concat(bucket, str_concat("/", key)), "deleted")
}
// Rewrites wal.stash atomically with only live objects and a fresh Merkle chain,
// reclaiming dead AEAD blobs and DEL tombstones while preserving deduplication.
pub fn stash_compact(s_in: StashStore) -> res[StashStore, str]
    uses [FS.Read, FS.Write, Clock]
{
    if str_len(s_in.owner) == 0 || !str_eq(fs_read(s_in.owner_path).unwrap_or(""), s_in.owner) {
        return Err("store is not owned by this process; restart to write")
    }
    let now_ms: i64 = clock_now_ms()
    let mut ns: StashStore = stash_empty(s_in.dir)
    ns.owner = s_in.owner
    let mut out_wal: str = ""
    let mut i: i64 = 0
    while i < s_in.object_keys.len() {
        let obj_key: str = s_in.object_keys[i]
        let chash: str = s_in.objects.get(obj_key).unwrap_or("")
        if str_len(chash) > 0 {
            let env: str = s_in.blobs.get(chash).unwrap_or("")
            if str_len(env) > 0 {
                let val: str = str_concat(chash, str_concat("@", env))
                let line: str = stash_encode_wal_line(ns.seq + 1, now_ms, "PUT", obj_key, val, ns.last_hash)
                let ar: res[StashStore, str] = stash_apply_wal(ns, line)
                match ar {
                    Err(e) => return Err(e),
                    Ok(next_s) => {
                        ns = next_s
                        out_wal = str_concat(out_wal, line)
                    }
                }
            }
        }
        i = i + 1
    }
    let wr: res[i64, str] = fs_write_atomic(s_in.wal_path, out_wal)
    match wr {
        Err(e) => return Err(str_concat("WAL compact failed: ", e)),
        Ok(_) => return Ok(ns),
    }
}


pub fn stash_stats(s: StashStore) -> StashStats {
    return StashStats {
        seq: s.seq,
        object_count: s.object_count,
        unique_blobs: s.unique_blobs,
        dedup_hits: s.dedup_hits,
        merkle_root: s.last_hash,
    }
}

pub fn stash_verify_on_disk(s: StashStore) -> VerifyResult
    uses [FS.Read]
{
    let re: res[StashStore, str] = stash_load(s.dir)
    match re {
        Err(e) => return VerifyResult { ok: false, checked_frames: 0, merkle_root: "", err: e },
        Ok(rs) => return VerifyResult { ok: true, checked_frames: rs.seq, merkle_root: rs.last_hash, err: "" },
    }
}

pub fn stash_verify_object_aead(s: StashStore, bucket: str, key: str, enc_key: secret[bytes[32]]) -> VerifyResult
    uses [FS.Read]
{
    let vr: VerifyResult = stash_verify_on_disk(s)
    if !vr.ok { return vr }
    let go: GetObjectOutcome = stash_get_object(s, bucket, key, enc_key)
    if !go.ok {
        return VerifyResult { ok: false, checked_frames: vr.checked_frames, merkle_root: vr.merkle_root, err: go.err }
    }
    return vr
}

pub fn stash_metrics_prom(s: StashStore) -> str {
    let mut out: str = "# TYPE stash_objects_total gauge\nstash_objects_total "
    out = str_concat(out, i64_to_str(s.object_count))
    out = str_concat(out, "\n# TYPE stash_unique_blobs gauge\nstash_unique_blobs ")
    out = str_concat(out, i64_to_str(s.unique_blobs))
    out = str_concat(out, "\n# TYPE stash_dedup_hits_total counter\nstash_dedup_hits_total ")
    out = str_concat(out, i64_to_str(s.dedup_hits))
    return str_concat(out, "\n")
}
