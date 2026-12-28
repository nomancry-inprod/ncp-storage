mod crypto_blob

import merkle

// Pure Content-Addressed AEAD & Presigned URL Engine (uses []).

pub fn hex_nibble(ch: str) -> u8 {
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return 0
}

pub fn hex_to_bytes16(hex_s: str) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    let mut i: i64 = 0
    while i < 16 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            out.set(i, hex_nibble(str_slice(hex_s, pos, pos + 1)) * 16 + hex_nibble(str_slice(hex_s, pos + 1, pos + 2)))
        }
        i = i + 1
    }
    return out
}

pub fn hex_to_bytes24(hex_s: str) -> bytes[24] {
    let mut out: bytes[24] = bytes_zero()
    let mut i: i64 = 0
    while i < 24 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            out.set(i, hex_nibble(str_slice(hex_s, pos, pos + 1)) * 16 + hex_nibble(str_slice(hex_s, pos + 1, pos + 2)))
        }
        i = i + 1
    }
    return out
}

pub fn stash_derive_key(passphrase: secret[str], label: str) -> secret[bytes[32]] {
    let salt_hex: str = stash_blake2b_hex(str_concat("STASH1KDF|", label))
    let salt: bytes[16] = hex_to_bytes16(str_slice(salt_hex, 0, 32))
    let rounds: u32 = 32
    return crypto_kdf(passphrase, salt, rounds)
}

pub fn stash_aead_seal(key: secret[bytes[32]], content_hash: str, plaintext: str) -> str {
    let nonce_hex: str = str_slice(stash_blake2b_hex(str_concat("STASH1N|", content_hash)), 0, 48)
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    let ct_hex: str = crypto_aead_encrypt(key, nonce, plaintext)
    let mac: str = str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(key, str_concat("STASH1M|", str_concat(content_hash, str_concat("|", ct_hex))))), 0, 32)
    return str_concat("SENC1:", str_concat(nonce_hex, str_concat(":", str_concat(ct_hex, str_concat(":", mac)))))
}

pub fn stash_aead_open(key: secret[bytes[32]], content_hash: str, stored: str) -> res[str, str] {
    if !str_starts_with(stored, "SENC1:") { return Err("invalid stash envelope") }
    let p1: i64 = find_char(stored, ":", 6)
    let p2: i64 = find_char(stored, ":", p1 + 1)
    if p1 < 0 || p2 < 0 { return Err("corrupt stash envelope") }
    let nonce_hex: str = str_slice(stored, 6, p1)
    let ct_hex: str = str_slice(stored, p1 + 1, p2)
    let mac_hex: str = str_slice(stored, p2 + 1, str_len(stored))
    let expected: str = str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(key, str_concat("STASH1M|", str_concat(content_hash, str_concat("|", ct_hex))))), 0, 32)
    if !ct_eq(mac_hex, expected) { return Err("stash AEAD authentication failed") }
    let pt_r: res[str, str] = crypto_aead_decrypt(key, hex_to_bytes24(nonce_hex), ct_hex)
    match pt_r {
        Err(e) => return Err(e),
        Ok(pt) => {
            if !ct_eq(stash_blake2b_hex(pt), content_hash) { return Err("content-address hash mismatch") }
            return Ok(pt)
        }
    }
}

pub fn stash_presign_token(key: secret[bytes[32]], bucket: str, obj_key: str, exp_ms: i64) -> str {
    let msg: str = str_concat("PRESIGN1|", str_concat(bucket, str_concat("/", str_concat(obj_key, str_concat("|", i64_to_str(exp_ms))))))
    return str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(key, msg)), 0, 32)
}

pub fn stash_verify_presign(key: secret[bytes[32]], bucket: str, obj_key: str, exp_ms: i64, now_ms: i64, sig: str) -> bool {
    if now_ms > exp_ms { return false }
    return ct_eq(sig, stash_presign_token(key, bucket, obj_key, exp_ms))
}
