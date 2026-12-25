//! Pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and host signing key management
//! (zero external crate dependencies).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Use the system implementation for executable measurements, logs and
/// snapshots on macOS. Other hosts use the portable implementation below.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "macos")]
    if let Ok(len) = u32::try_from(data.len()) {
        unsafe extern "C" {
            fn CC_SHA256(data: *const u8, len: u32, digest: *mut u8) -> *mut u8;
        }
        let mut result = [0u8; 32];
        // SAFETY: data covers len bytes. CommonCrypto writes 32 bytes to result.
        if !unsafe { CC_SHA256(data.as_ptr(), len, result.as_mut_ptr()) }.is_null() {
            return result;
        }
    }
    portable_sha256(data)
}

fn portable_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let bytes = sha256_bytes(data);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Pure-Rust RFC 2104 HMAC-SHA256 hex MAC for cryptographic audit & `$host:*` anti-forgery.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let h = sha256_bytes(key);
        block_key[..32].copy_from_slice(&h);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_hex(&outer)
}

/// Constant-time ASCII hex comparison to prevent timing side channels during MAC verification.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Default host-managed signing key path (`~/.agent-guard/signing.key`, mode `0600`).
pub fn default_signing_key_path() -> PathBuf {
    crate::daemon::runtime_base_dir().join("signing.key")
}

/// Generates a 256-bit cryptographically random HMAC-SHA256 signing key from `/dev/urandom`,
/// writes it with owner-only `0600` permissions, and returns `(path, key_fingerprint_hex_16)`.
pub fn generate_signing_key_file(
    explicit_out: Option<&Path>,
    force: bool,
) -> Result<(PathBuf, String), String> {
    let target = explicit_out
        .map(Path::to_path_buf)
        .unwrap_or_else(default_signing_key_path);
    if target.exists() && !force {
        return Err(format!(
            "signing key '{}' already exists (pass --force to rotate/overwrite)",
            target.display()
        ));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating '{}': {e}", parent.display()))?;
    }
    let mut rng = File::open("/dev/urandom")
        .map_err(|e| format!("failed opening /dev/urandom for keygen: {e}"))?;
    let mut raw_bytes = [0u8; 32];
    rng.read_exact(&mut raw_bytes)
        .map_err(|e| format!("failed reading 32 random bytes from /dev/urandom: {e}"))?;
    let mut hex_key = String::with_capacity(64);
    for b in raw_bytes {
        hex_key.push_str(&format!("{b:02x}"));
    }
    let fingerprint = sha256_hex(hex_key.as_bytes())[..16].to_string();

    if target.is_symlink() {
        return Err("Signing key target is a symlink".into());
    }
    let mut f = OpenOptions::new()
        .mode(0o600)
        .create_new(!force)
        .create(force)
        .truncate(force)
        .write(true)
        .open(&target)
        .map_err(|e| format!("failed creating signing key '{}': {e}", target.display()))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    f.write_all(format!("{hex_key}\n").as_bytes())
        .map_err(|e| format!("failed writing signing key: {e}"))?;
    f.sync_data()
        .map_err(|e| format!("failed syncing signing key: {e}"))?;

    Ok((target, fingerprint))
}

/// Resolves an optional out-of-band HMAC-SHA256 signing key from `--signing-key-file`,
/// `AGENT_GUARD_SIGNING_KEY_FILE`, `AGENT_GUARD_SIGNING_KEY`, or auto-discovered
/// `~/.agent-guard/signing.key` (set `AGENT_GUARD_SIGNING_KEY=off` to opt out).
pub fn load_signing_key(explicit_file: Option<&Path>) -> Result<Option<Vec<u8>>, String> {
    if let Some(p) = explicit_file {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| format!("failed reading signing key file '{}': {e}", p.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("signing key file '{}' is empty", p.display()));
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    if let Ok(path_str) = std::env::var("AGENT_GUARD_SIGNING_KEY_FILE") {
        let trimmed_p = path_str.trim();
        if !trimmed_p.is_empty() {
            let raw = std::fs::read_to_string(trimmed_p).map_err(|e| {
                format!("failed reading AGENT_GUARD_SIGNING_KEY_FILE '{trimmed_p}': {e}")
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "AGENT_GUARD_SIGNING_KEY_FILE '{trimmed_p}' is empty"
                ));
            }
            return Ok(Some(trimmed.as_bytes().to_vec()));
        }
    }
    if let Ok(env_k) = std::env::var("AGENT_GUARD_SIGNING_KEY") {
        let trimmed = env_k.trim();
        if matches!(trimmed, "off" | "none" | "OFF" | "NONE") {
            return Ok(None);
        }
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.as_bytes().to_vec()));
        }
    }
    let default_p = default_signing_key_path();
    if default_p.exists() {
        let raw = std::fs::read_to_string(&default_p).map_err(|e| {
            format!(
                "failed reading default signing key '{}': {e}",
                default_p.display()
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Empty default signing key".into());
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_portable_digests_agree() {
        for size in [0, 1, 55, 56, 63, 64, 65, 10000, 3000000] {
            let data = vec![0x51; size];
            assert_eq!(sha256_bytes(&data), portable_sha256(&data));
        }
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_hmac_sha256_rfc4231_vectors() {
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&k1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let k6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &k6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn test_keygen_creates_600_key_and_loads() {
        let p = std::env::temp_dir().join(format!("ag-keygen-test-{}.key", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let (path, fp) = generate_signing_key_file(Some(&p), false).unwrap();
        assert_eq!(path, p);
        assert_eq!(fp.len(), 16);
        assert!(generate_signing_key_file(Some(&p), false).is_err());
        let loaded = load_signing_key(Some(&p)).unwrap().unwrap();
        assert_eq!(loaded.len(), 64);
        let _ = std::fs::remove_file(&p);
    }
}
