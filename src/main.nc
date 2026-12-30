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

fn run_serve(dir: str, port: i64, auth: str, enc_key: secret[bytes[32]]) -> i64
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let opened: res[StashStore, str] = stash_open(dir)
    match opened {
        Err(e) => { print(str_concat("error: ", e)) return 1 }
        Ok(s) => {
            let kr: res[i64, str] = stash_check_key(s, enc_key)
            match kr { Ok(_) => {} Err(e) => { print(str_concat("error: ", e)) return 1 } }
            if s.torn_bytes > 0 {
                print(str_concat("warning: dropped an interrupted write at the end of the WAL, bytes: ", i64_to_str(s.torn_bytes)))
            }
            let sr: res[i64, str] = stash_serve(s, "127.0.0.1", port, 0, 5000, auth, enc_key)
            match sr { Ok(_) => return 0, Err(e) => { print(e) return 1 }, }
        }
    }
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./stash_data")
    let pass: str = cli_flag("--master-pass").unwrap_or("stash-dev-passphrase")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port_res: res[ListenPort, str] = parse_listen_port(cli_flag("--port").unwrap_or("7437"))
    let mut port: i64 = 7437
    match port_res {
        Ok(p) => { port = p.raw() }
        Err(e) => { print(str_concat("error: invalid --port: ", e)) return 1 }
    }
    let enc_key: secret[bytes[32]] = stash_derive_key(secret(pass), "stash-root")

    if str_eq(cmd, "serve") { return run_serve(dir, port, auth, enc_key) }

    // Every other command only reads, so it is safe next to a running server.
    let made: res[i64, str] = stash_ensure_dir(dir)
    match made { Ok(_) => {} Err(e) => { print(str_concat("error: ", e)) return 1 } }
    let opened: res[StashStore, str] = stash_load(dir)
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

    let l1: UploadLease = stash_upload_begin("backups", "ncp-db-snap-1.bin")
    s = stash_upload_commit(s, l1, "identical-snapshot-bytes", k1).unwrap_or(s)

    let l2: UploadLease = stash_upload_begin("backups", "ncp-db-snap-2.bin")
    s = stash_upload_commit(s, l2, "identical-snapshot-bytes", k1).unwrap_or(s)

    assert(s.object_count == 2)
    assert(s.unique_blobs == 1)
    assert(s.dedup_hits == 1)

    let g1: GetObjectOutcome = stash_get_object(s, "backups", "ncp-db-snap-1.bin", k1)
    assert(g1.ok)
    assert(str_eq(g1.data, "identical-snapshot-bytes"))

    let bad: GetObjectOutcome = stash_get_object(s, "backups", "ncp-db-snap-1.bin", k2)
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

pub fn test_stash_rejects_names_that_break_the_wal()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t3_", i64_to_str(clock_now_ns()))
    let k: secret[bytes[32]] = stash_derive_key(secret("stash-key-3"), "wal")
    let s: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))

    let bad: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/x|y HTTP/1.1\r\n\r\nz", "", k)
    assert(str_contains(bad.response, "400 Bad Request"))
    let l: UploadLease = stash_upload_begin("b", "x\ny")
    assert(stash_upload_commit(bad.store, l, "z", k).is_err())
    assert(stash_delete_object(bad.store, "b", "x|y").is_err())

    let good: HttpDispatchResult = stash_http_dispatch(bad.store, "PUT /buckets/b/ok HTTP/1.1\r\n\r\nz", "", k)
    assert(str_contains(good.response, "200 OK"))
    let again: res[StashStore, str] = stash_open(dir)
    assert(!again.is_err())
    assert(again.unwrap_or(stash_empty(dir)).seq == 1)
}

pub fn test_stash_recovers_torn_tail_but_not_tampering()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t4_", i64_to_str(clock_now_ns()))
    let k: secret[bytes[32]] = stash_derive_key(secret("stash-key-4"), "wal")
    let mut s: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))
    let l1: UploadLease = stash_upload_begin("b", "one")
    s = stash_upload_commit(s, l1, "first", k).unwrap_or(s)
    let intact: str = fs_read(s.wal_path).unwrap_or("")
    let l2: UploadLease = stash_upload_begin("b", "two")
    s = stash_upload_commit(s, l2, "second", k).unwrap_or(s)
    let full: str = fs_read(s.wal_path).unwrap_or("")

    // Only the newline missing still counts as unacknowledged.
    assert(!fs_write(s.wal_path, str_slice(full, 0, str_len(full) - 1)).is_err())
    assert(stash_load(dir).unwrap_or(stash_empty(dir)).torn_bytes > 0)
    assert(!str_eq(fs_read(s.wal_path).unwrap_or(""), intact))
    s = stash_open(dir).unwrap_or(stash_empty(dir))
    assert(s.seq == 1)
    assert(str_eq(fs_read(s.wal_path).unwrap_or(""), intact))

    let l3: UploadLease = stash_upload_begin("b", "three")
    s = stash_upload_commit(s, l3, "third", k).unwrap_or(s)
    s = stash_open(dir).unwrap_or(stash_empty(dir))
    assert(s.seq == 2)
    assert(str_eq(stash_get_object(s, "b", "three", k).data, "third"))

    let wal: str = fs_read(s.wal_path).unwrap_or("")
    assert(!fs_write(s.wal_path, str_replace(wal, "|b/one|", "|b/0ne|")).is_err())
    assert(stash_open(dir).is_err())
}

pub fn test_stash_fences_second_writer_and_checks_key()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t5_", i64_to_str(clock_now_ns()))
    let k: secret[bytes[32]] = stash_derive_key(secret("stash-key-5"), "own")
    let wrong: secret[bytes[32]] = stash_derive_key(secret("other"), "own")
    let mut old: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))
    assert(!stash_check_key(old, wrong).is_err())
    let l1: UploadLease = stash_upload_begin("b", "one")
    old = stash_upload_commit(old, l1, "first", k).unwrap_or(old)
    assert(!stash_check_key(old, k).is_err())
    assert(stash_check_key(old, wrong).is_err())

    // Reading does not take ownership; opening for write does.
    assert(stash_verify_on_disk(old).ok)
    let l2: UploadLease = stash_upload_begin("b", "two")
    old = stash_upload_commit(old, l2, "second", k).unwrap_or(old)
    assert(old.seq == 2)

    let mut new: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))
    let l3: UploadLease = stash_upload_begin("b", "stale")
    assert(stash_upload_commit(old, l3, "lost", k).is_err())
    let l4: UploadLease = stash_upload_begin("b", "three")
    new = stash_upload_commit(new, l4, "third", k).unwrap_or(new)
    assert(new.seq == 3)
    assert(stash_verify_on_disk(new).ok)
}

pub fn test_stash_http_header_parsing() {
    let head: str = "PUT /buckets/b/k HTTP/1.1\r\nauthorization: Bearer stok\r\ncontent-length: 12"
    assert(http_verify_bearer(head, "stok"))
    assert(http_content_length(head) == 12)
    assert(http_content_length("PUT / HTTP/1.1") == 0)
    assert(http_content_length("PUT / HTTP/1.1\r\nContent-Length: -5") == -1)
    assert(http_content_length("PUT / HTTP/1.1\r\nContent-Length: 12x") == -1)
    assert(str_eq(http_extract_body(str_concat(head, "\r\n\r\na\r\n\r\nb")), "a\r\n\r\nb"))
}

// Sends `head` and `body` as separate writes, as real clients do, and returns the reply.
fn test_client(port: i64, head: str, body: str) -> str
    uses [Net.Listen, Clock]
{
    let fd: i64 = tcp_connect_timeout("127.0.0.1", port, 3000)
    if fd < 0 { return "connect failed" }
    let _h: res[i64, str] = tcp_write_all_timeout(fd, head, 3000)
    sleep_ms(50)
    let _b: res[i64, str] = tcp_write_all_timeout(fd, body, 3000)
    let _rc: i64 = http_set_sock_timeouts(fd, 5000, 5000)
    let reply: str = reactor_recv_nb(fd, 65536)
    tcp_close(fd)
    return reply
}

pub fn test_stash_reads_whole_request_from_socket()
    uses [Net.Listen, Clock]
{
    let listen_fd: i64 = tcp_listen_addr("127.0.0.1", 0)
    assert(listen_fd >= 0)
    let port: i64 = tcp_listen_port(listen_fd)
    let mut body: str = "0123456789abcdef"
    let mut i: i64 = 0
    while i < 14 { body = str_concat(body, body) i = i + 1 }

    let head: str = str_concat("PUT /buckets/b/big HTTP/1.1\r\nContent-Length: ", str_concat(i64_to_str(str_len(body)), "\r\n\r\n"))
    let t1 = spawn test_client(port, head, body)
    let c1: i64 = tcp_accept_timeout(listen_fd, 3000)
    let _r1: i64 = http_set_sock_timeouts(c1, 3000, 3000)
    let whole: HttpReadResult = http_read_request(c1, 3000)
    tcp_close(c1)
    let _a1: str = await t1
    assert(str_eq(whole.error_response, ""))
    assert(str_eq(http_extract_body(whole.raw_req), body))

    // A body shorter than Content-Length is refused, never stored truncated.
    let t2 = spawn test_client(port, "PUT /buckets/b/s HTTP/1.1\r\nContent-Length: 10\r\n\r\n", "short")
    let c2: i64 = tcp_accept_timeout(listen_fd, 3000)
    let _r2: i64 = http_set_sock_timeouts(c2, 300, 300)
    let cut: HttpReadResult = http_read_request(c2, 300)
    tcp_close(c2)
    let _a2: str = await t2
    tcp_close(listen_fd)
    assert(str_eq(cut.raw_req, ""))
    assert(str_contains(cut.error_response, "400 Bad Request"))
}

pub fn test_stash_validated_port_boundaries() {
    let fixed: ListenPort = ListenPort(7437)
    assert_eq(fixed.raw(), 7437)
    match parse_listen_port("0") {
        Ok(p) => assert_eq(p.raw(), 0),
        Err(_) => assert(false),
    }
    match parse_listen_port("65535") {
        Ok(p) => assert_eq(p.raw(), 65535),
        Err(_) => assert(false),
    }
    match parse_listen_port("-1") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("65536") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("+7437") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port(" 7437") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("secret-bad-port-sentinel") {
        Ok(_) => assert(false),
        Err(msg) => assert(!str_contains(msg, "secret-bad-port-sentinel")),
    }
}

pub fn test_stash_compact_reclaims_wal_and_survives_reopen()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/stash_t6_", i64_to_str(clock_now_ns()))
    let k: secret[bytes[32]] = stash_derive_key(secret("stash-key-6"), "compact")
    let mut s: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))

    let r1: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/k1 HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\npayload-v1-old-bytes", "stok", k)
    s = r1.store
    let r2: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/k1 HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\npayload-v2-live", "stok", k)
    s = r2.store
    let r3: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/k2 HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\nshared-dedup-blob", "stok", k)
    s = r3.store
    let r4: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/k3 HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\nshared-dedup-blob", "stok", k)
    s = r4.store
    let r5: HttpDispatchResult = stash_http_dispatch(s, "PUT /buckets/b/dead HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\ntemporary-dead-payload", "stok", k)
    s = r5.store
    let d1: HttpDispatchResult = stash_http_dispatch(s, "DELETE /buckets/b/dead HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k)
    s = d1.store
    let d2: HttpDispatchResult = stash_http_dispatch(s, "DELETE /buckets/b/k2 HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k)
    s = d2.store
    assert(s.seq == 7)
    assert(s.object_count == 2)

    let wal_before: str = fs_read(s.wal_path).unwrap_or("")

    // Negative: unauthorized POST /compact and GET /compact must not mutate WAL
    let unauth: HttpDispatchResult = stash_http_dispatch(s, "POST /compact HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n", "stok", k)
    assert(str_contains(unauth.response, "401 Unauthorized"))
    assert(str_eq(fs_read(s.wal_path).unwrap_or(""), wal_before))

    let get_c: HttpDispatchResult = stash_http_dispatch(s, "GET /compact HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k)
    assert(str_contains(get_c.response, "404 Not Found"))
    assert(str_eq(fs_read(s.wal_path).unwrap_or(""), wal_before))

    // Positive: authorized POST /compact shrinks WAL and preserves live objects
    let cmp: HttpDispatchResult = stash_http_dispatch(s, "POST /compact HTTP/1.1\r\nAuthorization: Bearer stok\r\n\r\n", "stok", k)
    assert(str_contains(cmp.response, "200 OK"))
    assert(str_contains(cmp.response, "\"compacted_seq\":2"))
    assert(str_contains(cmp.response, "\"live_objects\":2"))
    s = cmp.store

    let wal_after: str = fs_read(s.wal_path).unwrap_or("")
    assert(str_len(wal_after) < str_len(wal_before))
    assert(stash_verify_on_disk(s).ok)

    // Restart/replay integrity check
    let reopened: StashStore = stash_open(dir).unwrap_or(stash_empty(dir))
    assert(reopened.seq == 2)
    assert(reopened.object_count == 2)
    assert(stash_check_key(reopened, k).is_ok())
    assert(str_eq(stash_get_object(reopened, "b", "k1", k).data, "payload-v2-live"))
    assert(str_eq(stash_get_object(reopened, "b", "k3", k).data, "shared-dedup-blob"))
    assert(!stash_get_object(reopened, "b", "dead", k).ok)
    assert(!stash_get_object(reopened, "b", "k2", k).ok)
}

pub fn test_stash_presign_deterministic_with_fake_clock()
    uses [Clock]
{
    let k: secret[bytes[32]] = stash_derive_key(secret("stash-key-clock"), "clock")
    provide { FakeClock } {
        let now: i64 = clock_now_ms()
        assert_eq(now, 1700000000000)
        let sig: str = stash_presign_token(k, "bkt", "doc.txt", now + 60000)
        assert_eq(str_len(sig), 32)
        assert(stash_verify_presign(k, "bkt", "doc.txt", now + 60000, now, sig))
        assert(!stash_verify_presign(k, "bkt", "doc.txt", now + 60000, now + 60001, sig))
    }
}
