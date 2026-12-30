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
    let head_len: i64 = str_len(http_head(raw_req))
    return str_slice(raw_req, head_len + 4, str_len(raw_req))
}

// Request line and headers, without the blank line that ends them.
pub fn http_head(raw_req: str) -> str {
    let parts: vec[str] = str_split(raw_req, "\r\n\r\n")
    return parts[0]
}

fn http_reason(status: i64) -> str {
    if status == 408 { return "Request Timeout" }
    if status == 411 { return "Length Required" }
    if status == 413 { return "Content Too Large" }
    if status == 431 { return "Request Header Fields Too Large" }
    return http_status_reason(status)
}

pub fn http_resp(status: i64, content_type: str, body: str) -> str {
    let reason: str = http_reason(status)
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

pub fn http_error(status: i64, err: str) -> str {
    return http_resp(status, "application/json", str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(err), "}")))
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

// Header names are case-insensitive (RFC 9110); a missing header reads as "".
pub fn http_extract_header(head: str, header_name: str) -> str {
    return str_trim(http_parse_header(str_concat(head, "\r\n\r\n"), header_name).unwrap_or(""))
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
    let head: str = http_head(raw_req)
    let raw_path: str = http_parse_target(head)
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
    let mut authed: bool = http_verify_bearer(head, auth_token)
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
    if str_eq(path, "/compact") && str_eq(method, "POST") {
        let cr: res[StashStore, str] = stash_compact(s_in)
        match cr {
            Ok(ns) => {
                let mut j: str = "{\"ok\":true,\"compacted_seq\":"
                j = str_concat(j, i64_to_str(ns.seq))
                j = str_concat(j, ",\"live_objects\":")
                j = str_concat(j, i64_to_str(ns.object_count))
                j = str_concat(j, ",\"unique_blobs\":")
                j = str_concat(j, i64_to_str(ns.unique_blobs))
                j = str_concat(j, ",\"merkle_root\":")
                j = str_concat(j, json_quote(ns.last_hash))
                j = str_concat(j, "}")
                return HttpDispatchResult { store: ns, response: http_resp(200, "application/json", j) }
            }
            Err(e) => return HttpDispatchResult { store: s_in, response: http_error(500, e) },
        }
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
        if !stash_valid_name(bucket) || !stash_valid_name(key) {
            return HttpDispatchResult { store: s_in, response: http_error(400, "invalid bucket or key") }
        }
        if str_eq(method, "PUT") {
            let lease: UploadLease = stash_upload_begin(bucket, key)
            let cr: res[StashStore, str] = stash_upload_commit(s_in, lease, body, enc_key)
            match cr {
                Ok(ns) => return HttpDispatchResult { store: ns, response: http_resp(200, "application/json", "{\"ok\":true,\"stored\":true}") },
                Err(e) => return HttpDispatchResult { store: s_in, response: http_error(500, e) },
            }
        }
        if str_eq(method, "GET") {
            let go: GetObjectOutcome = stash_get_object(s_in, bucket, key, enc_key)
            if !go.ok {
                let mut status: i64 = 404
                if str_len(go.content_hash) > 0 { status = 500 }
                return HttpDispatchResult { store: s_in, response: http_error(status, go.err) }
            }
            return HttpDispatchResult { store: s_in, response: http_resp(200, "application/octet-stream", go.data) }
        }
        if str_eq(method, "DELETE") {
            let dr: res[StashStore, str] = stash_delete_object(s_in, bucket, key)
            match dr {
                Ok(ns) => return HttpDispatchResult { store: ns, response: http_resp(200, "application/json", "{\"ok\":true,\"deleted\":true}") },
                Err(e) => return HttpDispatchResult { store: s_in, response: http_error(500, e) },
            }
        }
    }
    return HttpDispatchResult { store: s_in, response: http_resp(404, "application/json", "{\"ok\":false,\"error\":\"route not found\"}") }
}

pub struct HttpReadResult {
    raw_req: str,
    error_response: str,
}

fn http_read_fail(status: i64, err: str) -> HttpReadResult {
    return HttpReadResult { raw_req: "", error_response: http_error(status, err) }
}

// Declared body length, 0 when there is no body, or -1 when it is not a plain decimal.
pub fn http_content_length(head: str) -> i64
    post (out) => out >= -1
{
    let v: str = http_extract_header(head, "Content-Length")
    if str_len(v) == 0 { return 0 }
    if str_len(v) > 12 { return -1 }
    let mut i: i64 = 0
    while i < str_len(v) {
        if !str_contains("0123456789", str_slice(v, i, i + 1)) { return -1 }
        i = i + 1
    }
    return parse_i64(v)
}

// Reads one whole request. NC strings end at NUL, so a body containing NUL bytes
// always counts short of Content-Length and is refused rather than stored truncated.
pub fn http_read_request(cli_fd: i64, timeout_ms: i64) -> HttpReadResult
    uses [Net.Listen, Clock]
{
    let max_head: i64 = 65536
    let max_body: i64 = 16777216
    let deadline: i64 = clock_now_ms() + timeout_ms
    let mut buf: str = ""
    while !str_contains(buf, "\r\n\r\n") {
        if str_len(buf) > max_head { return http_read_fail(431, "request headers too large") }
        let chunk: str = reactor_recv_nb(cli_fd, 65536)
        if str_len(chunk) == 0 || clock_now_ms() > deadline {
            if str_len(buf) == 0 { return HttpReadResult { raw_req: "", error_response: "" } }
            return http_read_fail(408, "incomplete request headers")
        }
        buf = str_concat(buf, chunk)
    }
    let head: str = http_head(buf)
    if str_len(http_extract_header(head, "Transfer-Encoding")) > 0 {
        return http_read_fail(411, "Transfer-Encoding is not supported; send Content-Length")
    }
    if str_eq(http_parse_method(head), "PUT") && str_len(http_extract_header(head, "Content-Length")) == 0 {
        return http_read_fail(411, "PUT requires Content-Length")
    }
    let body_len: i64 = http_content_length(head)
    if body_len < 0 { return http_read_fail(400, "invalid Content-Length") }
    if body_len > max_body { return http_read_fail(413, "object exceeds 16777216 bytes") }
    let want: i64 = str_len(head) + 4 + body_len
    if str_len(buf) < want && str_len(http_extract_header(head, "Expect")) > 0 {
        let _c: res[i64, str] = tcp_write_all_timeout(cli_fd, "HTTP/1.1 100 Continue\r\n\r\n", timeout_ms)
    }
    while str_len(buf) < want {
        let chunk: str = reactor_recv_nb(cli_fd, 1048576)
        if str_len(chunk) == 0 || clock_now_ms() > deadline {
            return http_read_fail(400, "body does not match Content-Length (NUL bytes are not supported)")
        }
        buf = str_concat(buf, chunk)
    }
    return HttpReadResult { raw_req: str_slice(buf, 0, want), error_response: "" }
}

// Closing a socket with unread input resets it and can discard the error response,
// so give the client up to a second to finish sending.
fn http_drain(cli_fd: i64)
    uses [Net.Listen, Clock]
{
    let _rc: i64 = http_set_sock_timeouts(cli_fd, 1000, 1000)
    let deadline: i64 = clock_now_ms() + 1000
    let mut open: bool = true
    while open && clock_now_ms() < deadline {
        let _d: str = reactor_recv_nb_status(cli_fd, 1048576)
        open = reactor_recv_last_status() > 0
    }
}

pub fn stash_serve(s_in: StashStore, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str, enc_key: secret[bytes[32]]) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut s: StashStore = s_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 { return Err("failed to bind TCP listener") }
    defer tcp_close(listen_fd)
    let bound: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Stash Object Store v0.2.0 listening on http://", host), str_concat(":", i64_to_str(bound))))
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            defer tcp_close(cli_fd)
            let _rc: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let rr: HttpReadResult = http_read_request(cli_fd, timeout_ms)
            if str_len(rr.error_response) > 0 {
                let _we: res[i64, str] = tcp_write_all_timeout(cli_fd, rr.error_response, timeout_ms)
                http_drain(cli_fd)
                served = served + 1
            }
            if str_len(rr.raw_req) > 0 {
                let disp: HttpDispatchResult = stash_http_dispatch(s, rr.raw_req, auth_token, enc_key)
                s = disp.store
                let _wr: res[i64, str] = tcp_write_all_timeout(cli_fd, disp.response, timeout_ms)
                served = served + 1
            }
        }
        if max_reqs > 0 && served >= max_reqs { running = false }
    }
    return Ok(served)
}
