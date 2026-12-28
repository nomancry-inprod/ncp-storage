mod merkle

pub fn stash_zero_hash() -> str {
    return "0000000000000000000000000000000000000000000000000000000000000000"
}

pub fn stash_blake2b_hex(data: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(data))
}

pub fn find_char(s: str, ch: str, start: i64) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = start
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ch) { return i }
        i = i + 1
    }
    return -1
}

pub fn parse_i64(s: str) -> i64 {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    if n == 0 { return 0 }
    let mut i: i64 = 0
    let mut neg: bool = false
    if str_eq(str_slice(trimmed, 0, 1), "-") { neg = true i = 1 }
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(trimmed, i, i + 1)
        let mut d: i64 = -1
        if str_eq(ch, "0") { d = 0 }
        if str_eq(ch, "1") { d = 1 }
        if str_eq(ch, "2") { d = 2 }
        if str_eq(ch, "3") { d = 3 }
        if str_eq(ch, "4") { d = 4 }
        if str_eq(ch, "5") { d = 5 }
        if str_eq(ch, "6") { d = 6 }
        if str_eq(ch, "7") { d = 7 }
        if str_eq(ch, "8") { d = 8 }
        if str_eq(ch, "9") { d = 9 }
        if d < 0 {
            if neg { return -acc }
            return acc
        }
        acc = acc * 10 + d
        i = i + 1
    }
    if neg { return -acc }
    return acc
}

pub fn stash_frame_hash(seq: i64, ts_ms: i64, op: str, obj_key: str, hash_ref: str, prev: str) -> str {
    let mut m: str = "STASH1|"
    m = str_concat(m, i64_to_str(seq))
    m = str_concat(m, "|")
    m = str_concat(m, i64_to_str(ts_ms))
    m = str_concat(m, "|")
    m = str_concat(m, op)
    m = str_concat(m, "|")
    m = str_concat(m, obj_key)
    m = str_concat(m, "|")
    m = str_concat(m, hash_ref)
    m = str_concat(m, "|")
    m = str_concat(m, prev)
    return stash_blake2b_hex(m)
}

pub fn stash_encode_wal_line(seq: i64, ts_ms: i64, op: str, obj_key: str, hash_ref: str, prev: str) -> str {
    let h: str = stash_frame_hash(seq, ts_ms, op, obj_key, hash_ref, prev)
    let mut l: str = i64_to_str(seq)
    l = str_concat(l, "|")
    l = str_concat(l, i64_to_str(ts_ms))
    l = str_concat(l, "|")
    l = str_concat(l, op)
    l = str_concat(l, "|")
    l = str_concat(l, obj_key)
    l = str_concat(l, "|")
    l = str_concat(l, prev)
    l = str_concat(l, "|")
    l = str_concat(l, h)
    l = str_concat(l, "|")
    l = str_concat(l, hash_ref)
    return str_concat(l, "\n")
}
