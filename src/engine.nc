mod engine

import types
import merkle
import crypto_blob

pub fn stash_empty(dir: str) -> StashStore {
    let o: map[str, str] = map[str, str]()
    let b: map[str, str] = map[str, str]()
    let r: map[str, i64] = map[str, i64]()
    return StashStore {
        dir: dir,
        wal_path: str_concat(dir, "/wal.stash"),
        seq: 0,
        last_hash: stash_zero_hash(),
        objects: o,
        blobs: b,
        blob_refs: r,
        object_count: 0,
        unique_blobs: 0,
        dedup_hits: 0,
    }
}

pub fn stash_apply_wal(s_in: StashStore, line: str) -> res[StashStore, str] {
    let t: str = str_trim(line)
    if str_len(t) == 0 { return Ok(s_in) }
    let p1: i64 = find_char(t, "|", 0)
    let p2: i64 = find_char(t, "|", p1 + 1)
    let p3: i64 = find_char(t, "|", p2 + 1)
    let p4: i64 = find_char(t, "|", p3 + 1)
    let p5: i64 = find_char(t, "|", p4 + 1)
    let p6: i64 = find_char(t, "|", p5 + 1)
    if p1 < 0 || p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0 || p6 < 0 { return Err("corrupt stash WAL") }
    let seq: i64 = parse_i64(str_slice(t, 0, p1))
    let ts_ms: i64 = parse_i64(str_slice(t, p1 + 1, p2))
    let op: str = str_slice(t, p2 + 1, p3)
    let obj_key: str = str_slice(t, p3 + 1, p4)
    let prev: str = str_slice(t, p4 + 1, p5)
    let h: str = str_slice(t, p5 + 1, p6)
    let val: str = str_slice(t, p6 + 1, str_len(t))

    if seq != s_in.seq + 1 { return Err("stash WAL seq mismatch") }
    if !ct_eq(prev, s_in.last_hash) { return Err("stash WAL prev_hash mismatch") }
    if !ct_eq(h, stash_frame_hash(seq, ts_ms, op, obj_key, val, prev)) { return Err("stash WAL tamper detected") }

    let mut s: StashStore = s_in
    s.seq = seq
    s.last_hash = h
    if str_eq(op, "PUT") {
        let sep: i64 = find_char(val, "@", 0)
        if sep > 0 {
            let chash: str = str_slice(val, 0, sep)
            let env: str = str_slice(val, sep + 1, str_len(val))
            if s.objects.get(obj_key).is_none() { s.object_count = s.object_count + 1 }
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

pub fn stash_open(dir: str) -> res[StashStore, str]
    uses [FS.Read, FS.Write]
{
    if !fs_exists(dir) {
        let mk: res[i64, str] = fs_mkdir(dir)
        match mk { Ok(_) => {} Err(e) => return Err(e), }
    }
    let mut s: StashStore = stash_empty(dir)
    if fs_exists(s.wal_path) {
        let raw_r: res[str, str] = fs_read(s.wal_path)
        match raw_r {
            Err(e) => return Err(e),
            Ok(buf) => {
                let mut pos: i64 = 0
                let total: i64 = str_len(buf)
                while pos < total {
                    let nl: i64 = find_char(buf, "\n", pos)
                    let mut end: i64 = total
                    if nl >= 0 { end = nl }
                    let ar: res[StashStore, str] = stash_apply_wal(s, str_slice(buf, pos, end))
                    match ar { Ok(ns) => { s = ns } Err(e) => return Err(e), }
                    if nl < 0 { pos = total } else { pos = nl + 1 }
                }
            }
        }
    }
    return Ok(s)
}

pub fn stash_append(s_in: StashStore, op: str, obj_key: str, val: str) -> res[StashStore, str]
    uses [FS.Write, Clock]
{
    let line: str = stash_encode_wal_line(s_in.seq + 1, clock_now_ms(), op, obj_key, val, s_in.last_hash)
    let ap: res[i64, str] = fs_append(s_in.wal_path, line)
    match ap {
        Err(e) => return Err(e),
        Ok(_) => return stash_apply_wal(s_in, line),
    }
}

pub fn stash_upload_begin(bucket: str, key: str) -> UploadLease {
    return UploadLease { token: str_concat(bucket, str_concat("/", key)) }
}

// Consumes linear UploadLease — content-addresses via BLAKE2b-256 & AEAD seals.
pub fn stash_upload_commit(s_in: StashStore, lease: UploadLease, data: str, key: secret[bytes[32]]) -> res[StashStore, str]
    uses [FS.Write, Clock]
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
    uses [FS.Write, Clock]
{
    return stash_append(s_in, "DEL", str_concat(bucket, str_concat("/", key)), "deleted")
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
    uses [FS.Read, FS.Write]
{
    let re: res[StashStore, str] = stash_open(s.dir)
    match re {
        Err(e) => return VerifyResult { ok: false, checked_frames: 0, merkle_root: "", err: e },
        Ok(rs) => return VerifyResult { ok: true, checked_frames: rs.seq, merkle_root: rs.last_hash, err: "" },
    }
}

pub fn stash_verify_object_aead(s: StashStore, bucket: str, key: str, enc_key: secret[bytes[32]]) -> VerifyResult
    uses [FS.Read, FS.Write]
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
