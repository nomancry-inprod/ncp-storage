mod server

import types
import merkle
import crypto_blob
import engine

pub struct HttpDispatchResult {
    store: StashStore,
    response: str,
}

pub fn http_extract_body(raw_req: str) -> str {
    let n: i64 = str_len(raw_req)
    let mut i: i64 = 0
    while i + 3 < n {
        if str_eq(str_slice(raw_req, i, i + 4), "\r\n\r\n") { return str_slice(raw_req, i + 4, n) }
        i = i + 1
    }
    return ""
}

pub fn http_resp(status: i64, content_type: str, body: str) -> str {
    let reason: str = http_status_reason(status)
    let mut r: str = "HTTP/1.1 "
    r = str_concat(r, i64_to_str(status))
    r = str_concat(r, " ")
    r = str_concat(r, reason)
    r = str_concat(r, "\r\nContent-Type: ")
    r = str_concat(r, content_type)
    r = str_concat(r, "\r\nContent-Length: ")
    r = str_concat(r, i64_to_str(str_len(body)))
    r = str_concat(r, "\r\nConnection: close\r\n\r\n")
    return str_concat(r, body)
}

pub fn http_parse_target(raw_req: str) -> str {
    let sp1: i64 = find_char(raw_req, " ", 0)
    if sp1 < 0 { return "" }
    let start: i64 = sp1 + 1
    let sp2: i64 = find_char(raw_req, " ", start)
    let eol: i64 = find_char(raw_req, "\r", start)
    let mut end: i64 = str_len(raw_req)
    if sp2 >= 0 && sp2 < end { end = sp2 }
    if eol >= 0 && eol < end { end = eol }
    return str_slice(raw_req, start, end)
}

pub fn strip_query(path: str) -> str {
    let q: i64 = find_char(path, "?", 0)
    if q < 0 { return path }
    return str_slice(path, 0, q)
}

pub fn extract_qparam(raw_path: str, key: str, fallback: str) -> str {
    let q: i64 = find_char(raw_path, "?", 0)
    if q < 0 { return fallback }
    let qs: str = str_slice(raw_path, q + 1, str_len(raw_path))
    let prefix: str = str_concat(key, "=")
    let mut pos: i64 = 0
    let total: i64 = str_len(qs)
    while pos < total {
        let amp: i64 = find_char(qs, "&", pos)
        let mut end: i64 = total
        if amp >= 0 { end = amp }
        let pair: str = str_slice(qs, pos, end)
        if str_starts_with(pair, prefix) { return str_slice(pair, str_len(prefix), str_len(pair)) }
        if amp < 0 { return fallback }
        pos = amp + 1
    }
    return fallback
}

pub fn http_extract_header(raw_req: str, header_name: str) -> str {
    let prefix: str = str_concat(header_name, ":")
    let plen: i64 = str_len(prefix)
    let n: i64 = str_len(raw_req)
    let mut pos: i64 = 0
    while pos < n {
        let eol: i64 = find_char(raw_req, "\n", pos)
        let mut end: i64 = n
        if eol >= 0 { end = eol }
        let line: str = str_trim(str_slice(raw_req, pos, end))
        if str_len(line) == 0 { return "" }
        if str_len(line) >= plen && str_eq(str_slice(line, 0, plen), prefix) {
            return str_trim(str_slice(line, plen, str_len(line)))
        }
        if eol < 0 { return "" }
        pos = eol + 1
    }
    return ""
}

pub fn http_verify_bearer(raw_req: str, expected_token: str) -> bool {
    if str_len(expected_token) == 0 { return true }
    let auth: str = http_extract_header(raw_req, "Authorization")
    if !str_starts_with(auth, "Bearer ") { return false }
    return ct_eq(str_slice(auth, 7, str_len(auth)), expected_token)
}

pub fn stash_http_dispatch(s_in: StashStore, raw_req: str, auth_token: str, enc_key: secret[bytes[32]]) -> HttpDispatchResult
    uses [FS.Read, FS.Write, Clock]
{
    let method: str = http_parse_method(raw_req)
    let raw_path: str = http_parse_target(raw_req)
    if str_contains(raw_path, "..") || str_contains(raw_path, "\\") {
        return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", "{\"ok\":false,\"error\":\"invalid path\"}") }
    }
    let path: str = strip_query(raw_path)
    let body: str = http_extract_body(raw_req)

    if str_eq(path, "/health") {
        return HttpDispatchResult { store: s_in, response: http_resp(200, "application/json", "{\"ok\":true,\"engine\":\"stash\",\"version\":\"0.2.0\"}") }
    }

    // Allow presigned GET /buckets/<b/k>?exp=<ms>&sig=<hex> without Bearer token
    let sig: str = extract_qparam(raw_path, "sig", "")
    let exp_s: str = extract_qparam(raw_path, "exp", "0")
    let mut authed: bool = http_verify_bearer(raw_req, auth_token)
    if !authed && str_eq(method, "GET") && str_starts_with(path, "/buckets/") && str_len(sig) > 0 {
        let rest_p: str = str_slice(path, 9, str_len(path))
        let sl_p: i64 = find_char(rest_p, "/", 0)
        if sl_p > 0 {
            let b_p: str = str_slice(rest_p, 0, sl_p)
            let k_p: str = str_slice(rest_p, sl_p + 1, str_len(rest_p))
            authed = stash_verify_presign(enc_key, b_p, k_p, parse_i64(exp_s), clock_now_ms(), sig)
        }
    }
    if !authed {
        return HttpDispatchResult { store: s_in, response: http_resp(401, "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}") }
    }
    if str_eq(path, "/metrics") {
        return HttpDispatchResult { store: s_in, response: http_resp(200, "text/plain; version=0.0.4", stash_metrics_prom(s_in)) }
    }
    if str_eq(path, "/verify") {
        let vr: VerifyResult = stash_verify_on_disk(s_in)
        return HttpDispatchResult { store: s_in, response: http_resp(200, "application/json", str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), "}"))))) }
    }
    if str_starts_with(path, "/presign/") && str_eq(method, "POST") {
        let rest: str = str_slice(path, 9, str_len(path))
        let sl: i64 = find_char(rest, "/", 0)
        if sl <= 0 { return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", "{\"ok\":false,\"error\":\"missing bucket/key\"}") } }
        let b: str = str_slice(rest, 0, sl)
        let k: str = str_slice(rest, sl + 1, str_len(rest))
        let ttl: i64 = parse_i64(extract_qparam(raw_path, "ttl_ms", "60000"))
        if ttl <= 0 || ttl > 86400000 {
            return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", "{\"ok\":false,\"error\":\"invalid ttl_ms\"}") }
        }
        let exp: i64 = clock_now_ms() + ttl
        let tok: str = stash_presign_token(enc_key, b, k, exp)
        let url: str = str_concat("/buckets/", str_concat(b, str_concat("/", str_concat(k, str_concat("?exp=", str_concat(i64_to_str(exp), str_concat("&sig=", tok)))))))
        return HttpDispatchResult { store: s_in, response: http_resp(200, "application/json", str_concat("{\"ok\":true,\"url\":", str_concat(json_quote(url), "}"))) }
    }
    if str_starts_with(path, "/buckets/") {
        let rest: str = str_slice(path, 9, str_len(path))
        let slash: i64 = find_char(rest, "/", 0)
        if slash <= 0 { return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", "{\"ok\":false,\"error\":\"missing bucket/key\"}") } }
        let bucket: str = str_slice(rest, 0, slash)
        let key: str = str_slice(rest, slash + 1, str_len(rest))
        if str_eq(method, "PUT") {
            let lease: UploadLease = stash_upload_begin(bucket, key)
            let cr: res[StashStore, str] = stash_upload_commit(s_in, lease, body, enc_key)
            match cr {
                Ok(ns) => return HttpDispatchResult { store: ns, response: http_resp(200, "application/json", "{\"ok\":true,\"stored\":true}") },
                Err(e) => return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
            }
        }
        if str_eq(method, "GET") {
            let go: GetObjectOutcome = stash_get_object(s_in, bucket, key, enc_key)
            if !go.ok { return HttpDispatchResult { store: s_in, response: http_resp(404, "application/json", str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(go.err), "}"))) } }
            return HttpDispatchResult { store: s_in, response: http_resp(200, "application/octet-stream", go.data) }
        }
        if str_eq(method, "DELETE") {
            let dr: res[StashStore, str] = stash_delete_object(s_in, bucket, key)
            match dr {
                Ok(ns) => return HttpDispatchResult { store: ns, response: http_resp(200, "application/json", "{\"ok\":true,\"deleted\":true}") },
                Err(e) => return HttpDispatchResult { store: s_in, response: http_resp(400, "application/json", str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
            }
        }
    }
    return HttpDispatchResult { store: s_in, response: http_resp(404, "application/json", "{\"ok\":false,\"error\":\"route not found\"}") }
}

pub fn stash_serve(s_in: StashStore, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str, enc_key: secret[bytes[32]]) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut s: StashStore = s_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 { return Err("failed to bind TCP listener") }
    let bound: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Stash Object Store v0.2.0 listening on http://", host), str_concat(":", i64_to_str(bound))))
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            let _rc: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let raw_req: str = reactor_recv_nb(cli_fd, 65536)
            if str_len(raw_req) > 0 {
                let disp: HttpDispatchResult = stash_http_dispatch(s, raw_req, auth_token, enc_key)
                s = disp.store
                let _wr: res[i64, str] = tcp_write_all_timeout(cli_fd, disp.response, timeout_ms)
                served = served + 1
            }
            tcp_close(cli_fd)
        }
        if max_reqs > 0 && served >= max_reqs { running = false }
    }
    tcp_close(listen_fd)
    return Ok(served)
}
