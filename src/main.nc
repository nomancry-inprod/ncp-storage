mod main

import types
import merkle
import crypto_blob
import engine
import server

pub fn print_usage() uses [IO] {
    print("Stash v0.2.0 — Encrypted Content-Addressed Object Store (Pure NC)")
    print("Commands: init | stats | verify | metrics | serve --dir <path> [--port 7437] [--auth-token <tok>]")
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./stash_data")
    let pass: str = cli_flag("--master-pass").unwrap_or("stash-dev-passphrase")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port: i64 = parse_i64(cli_flag("--port").unwrap_or("7437"))
    let enc_key: secret[bytes[32]] = stash_derive_key(secret(pass), "stash-root")

    let opened: res[StashStore, str] = stash_open(dir)
    match opened {
        Err(e) => { print(str_concat("error: ", e)) return 1 }
        Ok(s) => {
            if str_eq(cmd, "init") || str_eq(cmd, "stats") {
                let st: StashStats = stash_stats(s)
                print(str_concat("{\"ok\":true,\"objects\":", str_concat(i64_to_str(st.object_count), str_concat(",\"unique_blobs\":", str_concat(i64_to_str(st.unique_blobs), "}")))))
                return 0
            }
            if str_eq(cmd, "verify") {
                let vr: VerifyResult = stash_verify_on_disk(s)
                print(str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), "}")))))
                if vr.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "metrics") { print(stash_metrics_prom(s)) return 0 }
            if str_eq(cmd, "serve") {
                let sr: res[i64, str] = stash_serve(s, "127.0.0.1", port, 0, 5000, auth, enc_key)
                match sr { Ok(_) => return 0, Err(e) => { print(e) return 1 }, }
            }
        }
    }
    print_usage()
    return 0
}

pub fn test_stash_linear_upload_dedup_and_aead()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t1_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = stash_derive_key(secret("stash-key-1"), "prod")
    let k2: secret[bytes[32]] = stash_derive_key(secret("wrong-key"), "prod")
    let mut s: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))

    let l1: UploadLease = stash_upload_begin("backups", "strata-snap-1.bin")
    s = stash_upload_commit(s, l1, "identical-snapshot-bytes", k1).unwrap_or(s)

    let l2: UploadLease = stash_upload_begin("backups", "strata-snap-2.bin")
    s = stash_upload_commit(s, l2, "identical-snapshot-bytes", k1).unwrap_or(s)

    assert(s.object_count == 2)
    assert(s.unique_blobs == 1)
    assert(s.dedup_hits == 1)

    let g1: GetObjectOutcome = stash_get_object(s, "backups", "strata-snap-1.bin", k1)
    assert(g1.ok)
    assert(str_eq(g1.data, "identical-snapshot-bytes"))

    let bad: GetObjectOutcome = stash_get_object(s, "backups", "strata-snap-1.bin", k2)
    assert(!bad.ok)

    let l3: UploadLease = stash_upload_begin("backups", "aborted.bin")
    s = stash_upload_abort(s, l3)
    assert(stash_verify_on_disk(s).ok)
}

pub fn test_stash_presign_and_http_s3_routes()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t2_", i64_to_str(clock_now_ns()))
    let k1: secret[bytes[32]] = stash_derive_key(secret("stash-key-2"), "http")
    let mut s: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))

    let now: i64 = clock_now_ms()
    let sig: str = stash_presign_token(k1, "bkt", "file.txt", now + 60000)
    assert(stash_verify_presign(k1, "bkt", "file.txt", now + 60000, now, sig))
    assert(!stash_verify_presign(k1, "bkt", "file.txt", now + 60000, now + 90000, sig))

    let put: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/bkt/hello.txt HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\nhello-stash", "stok", k1)
    s = put.store
    assert(str_contains(put.response, "200 OK"))

    let get: HttpDispatchResult = stash_http_dispatch(s, "GET /buckets/bkt/hello.txt HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k1)
    assert(str_contains(get.response, "hello-stash"))

    let ps_exp: i64 = clock_now_ms() + 60000
    let ps_sig: str = stash_presign_token(k1, "bkt", "hello.txt", ps_exp)
    let ps_req: str = str_concat("GET /buckets/bkt/hello.txt?exp=", str_concat(i64_to_str(ps_exp), str_concat("&sig=", str_concat(ps_sig, " HTTP/1.1\r\n\r\n"))))
    let ps_get: HttpDispatchResult = stash_http_dispatch(s, ps_req, "stok", k1)
    assert(str_contains(ps_get.response, "200 OK"))
    assert(str_contains(ps_get.response, "hello-stash"))

    let trav: HttpDispatchResult = stash_http_dispatch(s, "GET /buckets/bkt/../../secret HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k1)
    assert(str_contains(trav.response, "400 Bad Request"))
}
