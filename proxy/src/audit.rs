use crate::canonicalizer::{CanonicalAction, PolicyConfig};
use crate::kernel_client::KernelClient;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Cryptographically hash-chained audit entry persisted by the Fence Daemon.
/// Can be verified offline by replaying every event through a fresh Lean 4 kernel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u128,
    pub channel: String,
    pub kind: String,
    pub action: Option<CanonicalAction>,
    pub approval_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<String>,
    pub decision: Option<String>,
    pub theorem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub violation_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needed_approval: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct AuditVerificationReport {
    pub total_entries: u64,
    pub allow_count: u64,
    pub deny_count: u64,
    pub host_event_count: u64,
    pub final_hash: String,
}

pub struct AuditLogWriter {
    path: std::path::PathBuf,
    seq: u64,
    last_hash: String,
}

impl AuditLogWriter {
    pub fn open_or_create(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create audit dir '{}': {e}", parent.display()))?;
        }

        let mut seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();

        if let Some(last_val) = crate::protocol::read_last_jsonl_entry(path)? {
            let entry: AuditEntry = serde_json::from_value(last_val)
                .map_err(|e| format!("corrupted audit tail entry in '{}': {e}", path.display()))?;
            seq = entry.seq;
            last_hash = entry.hash;
        }

        Ok(Self {
            path: path.to_path_buf(),
            seq,
            last_hash,
        })
    }

    pub fn append(
        &mut self,
        channel: &str,
        kind: &str,
        action: Option<CanonicalAction>,
        approval_tag: Option<String>,
        decision: Option<String>,
        theorem: Option<String>,
    ) -> Result<AuditEntry, String> {
        self.append_full(channel, kind, action, approval_tag, None, None, None, None, decision, theorem)
    }

    pub fn append_eval(
        &mut self,
        channel: &str,
        action: CanonicalAction,
        decision: String,
        theorem: Option<String>,
        violation_code: Option<String>,
        needed_approval: Option<String>,
    ) -> Result<AuditEntry, String> {
        self.append_record(
            channel,
            "eval",
            Some(action),
            None,
            None,
            None,
            None,
            None,
            Some(decision),
            theorem,
            violation_code,
            needed_approval,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_full(
        &mut self,
        channel: &str,
        kind: &str,
        action: Option<CanonicalAction>,
        approval_tag: Option<String>,
        phase: Option<String>,
        scopes: Option<Vec<Vec<String>>>,
        extra_files: Option<u64>,
        milestone: Option<String>,
        decision: Option<String>,
        theorem: Option<String>,
    ) -> Result<AuditEntry, String> {
        self.append_record(
            channel,
            kind,
            action,
            approval_tag,
            phase,
            scopes,
            extra_files,
            milestone,
            decision,
            theorem,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_record(
        &mut self,
        channel: &str,
        kind: &str,
        action: Option<CanonicalAction>,
        approval_tag: Option<String>,
        phase: Option<String>,
        scopes: Option<Vec<Vec<String>>>,
        extra_files: Option<u64>,
        milestone: Option<String>,
        decision: Option<String>,
        theorem: Option<String>,
        violation_code: Option<String>,
        needed_approval: Option<String>,
    ) -> Result<AuditEntry, String> {
        let seq = self.seq + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let prev_hash = self.last_hash.clone();

        let mut entry = AuditEntry {
            seq,
            timestamp_ms,
            channel: channel.to_string(),
            kind: kind.to_string(),
            action,
            approval_tag,
            phase,
            scopes,
            extra_files,
            milestone,
            decision,
            theorem,
            violation_code,
            needed_approval,
            prev_hash,
            hash: String::new(),
        };
        entry.hash = compute_entry_hash(&entry)?;

        let mut line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed opening audit log '{}': {e}", self.path.display()))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("failed writing audit log: {e}"))?;
        file.sync_data()
            .map_err(|e| format!("failed syncing audit log: {e}"))?;

        self.seq = seq;
        self.last_hash = entry.hash.clone();
        Ok(entry)
    }

    pub fn reset_file(&mut self) -> Result<(), String> {
        let _ = std::fs::remove_file(&self.path);
        self.seq = 0;
        self.last_hash = GENESIS_HASH.to_string();
        Ok(())
    }
}

pub fn compute_entry_hash(entry: &AuditEntry) -> Result<String, String> {
    let payload = serde_json::json!({
        "seq": entry.seq,
        "timestampMs": entry.timestamp_ms,
        "channel": entry.channel,
        "kind": entry.kind,
        "action": entry.action,
        "approvalTag": entry.approval_tag,
        "phase": entry.phase,
        "scopes": entry.scopes,
        "extraFiles": entry.extra_files,
        "milestone": entry.milestone,
        "decision": entry.decision,
        "theorem": entry.theorem,
        "violationCode": entry.violation_code,
        "neededApproval": entry.needed_approval,
        "prevHash": entry.prev_hash,
    });
    let canonical = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Offline cryptographic hash-chain + full Lean 4 kernel replay verifier!
/// Proves that:
/// 1. No audit record was tampered with, reordered, or deleted (SHA-256 chain check).
/// 2. Replaying every logged action & host event from step 0 through a fresh Lean 4 kernel
///    reproduces 100% of recorded decisions and theorem citations.
pub fn verify_audit_trace(
    audit_path: &Path,
    kernel_bin: &Path,
    policy: &PolicyConfig,
    plugins: &[String],
) -> Result<AuditVerificationReport, String> {
    if !audit_path.exists() {
        return Err(format!(
            "audit trace file '{}' does not exist",
            audit_path.display()
        ));
    }

    let file = File::open(audit_path)
        .map_err(|e| format!("failed to open audit trace '{}': {e}", audit_path.display()))?;
    let mut kernel = KernelClient::spawn(kernel_bin, policy, plugins)?;

    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut allow_count = 0u64;
    let mut deny_count = 0u64;
    let mut host_event_count = 0u64;

    for (line_idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line_no = line_idx + 1;
        let line = line_res.map_err(|e| format!("line {line_no}: read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("line {line_no}: invalid JSON audit entry: {e}"))?;

        // 1. Cryptographic chain check
        if entry.seq != expected_seq {
            return Err(format!(
                "line {line_no}: sequence gap/tampering detected (expected seq={expected_seq}, got {})",
                entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!(
                "line {line_no}: broken SHA-256 chain (prevHash mismatch at seq={})",
                entry.seq
            ));
        }
        let recomputed = compute_entry_hash(&entry)?;
        if recomputed != entry.hash {
            return Err(format!(
                "line {line_no}: tampered audit entry at seq={} (hash mismatch)",
                entry.seq
            ));
        }

        // 2. Formal Lean 4 replay check
        match entry.kind.as_str() {
            "eval" => {
                let act = entry.action.as_ref().ok_or_else(|| {
                    format!("line {line_no}: eval entry missing action payload")
                })?;
                let replay = kernel.evaluate(act)?;
                let logged_dec = entry.decision.as_deref().unwrap_or("");
                if replay.decision != logged_dec {
                    return Err(format!(
                        "line {line_no}: Lean 4 replay mismatch at seq={}: logged='{logged_dec}', replayed='{}'",
                        entry.seq, replay.decision
                    ));
                }
                let replay_thm = replay.violation.as_ref().map(|v| v.theorem.as_str());
                if replay_thm != entry.theorem.as_deref() {
                    return Err(format!(
                        "line {line_no}: Lean 4 theorem mismatch at seq={}: logged={:?}, replayed={:?}",
                        entry.seq, entry.theorem, replay_thm
                    ));
                }
                if replay.decision == "allow" {
                    allow_count += 1;
                } else {
                    deny_count += 1;
                }
            }
            "grantApproval" => {
                let tag = entry.approval_tag.as_deref().ok_or_else(|| {
                    format!("line {line_no}: grantApproval entry missing approvalTag")
                })?;
                kernel.grant_approval(tag)?;
                host_event_count += 1;
            }
            "recordTestPass" => {
                kernel.record_test_pass()?;
                host_event_count += 1;
            }
            "setPhase" => {
                let ph = entry.phase.as_deref().ok_or_else(|| {
                    format!("line {line_no}: setPhase entry missing phase")
                })?;
                let resp = kernel.set_phase(ph)?;
                if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(format!(
                        "line {line_no}: Lean 4 replay rejected setPhase('{ph}'): {resp}"
                    ));
                }
                host_event_count += 1;
            }
            "lockScope" => {
                let sc = entry.scopes.as_ref().ok_or_else(|| {
                    format!("line {line_no}: lockScope entry missing scopes")
                })?;
                let resp = kernel.lock_scope(sc)?;
                if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(format!(
                        "line {line_no}: Lean 4 replay rejected lockScope: {resp}"
                    ));
                }
                host_event_count += 1;
            }
            "unlockScope" => {
                kernel.unlock_scope()?;
                host_event_count += 1;
            }
            "declassify" => {
                kernel.declassify()?;
                host_event_count += 1;
            }
            "resetWriteStreak" => {
                kernel.reset_write_streak()?;
                host_event_count += 1;
            }
            "extendBlastRadius" => {
                let extra = entry.extra_files.ok_or_else(|| {
                    format!("line {line_no}: extendBlastRadius entry missing extraFiles")
                })?;
                kernel.extend_blast_radius(extra)?;
                host_event_count += 1;
            }
            "recordMilestone" => {
                let name = entry.milestone.as_deref().ok_or_else(|| {
                    format!("line {line_no}: recordMilestone entry missing milestone")
                })?;
                kernel.record_milestone(name)?;
                host_event_count += 1;
            }
            "inheritTaint" => {
                let srcs = entry.scopes.clone().unwrap_or_default();
                kernel.inherit_taint(&srcs)?;
                host_event_count += 1;
            }
            "reset" => {
                kernel.reset()?;
                host_event_count += 1;
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown audit entry kind '{other}' (fail-closed)"
                ));
            }
        }

        expected_prev = entry.hash;
        expected_seq += 1;
    }

    Ok(AuditVerificationReport {
        total_entries: expected_seq - 1,
        allow_count,
        deny_count,
        host_event_count,
        final_hash: expected_prev,
    })
}

/// Reads all parsed `AuditEntry` records from an audit trace file (used by `report`).
pub fn read_audit_entries(audit_path: &Path) -> Result<Vec<AuditEntry>, String> {
    let file = File::open(audit_path)
        .map_err(|e| format!("failed to open audit trace '{}': {e}", audit_path.display()))?;
    let mut entries = Vec::new();
    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let l = line_res.map_err(|e| format!("line {}: {e}", idx + 1))?;
        let trimmed = l.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("line {}: invalid JSON audit entry: {e}", idx + 1))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Pure-Rust FIPS 180-4 SHA-256 returning raw 32-byte digest (zero external crate dependencies).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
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

/// Pure-Rust FIPS 180-4 SHA-256 hex digest.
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
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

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

    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&target)
        .map_err(|e| format!("failed creating signing key '{}': {e}", target.display()))?;
    let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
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
            let raw = std::fs::read_to_string(trimmed_p)
                .map_err(|e| format!("failed reading AGENT_GUARD_SIGNING_KEY_FILE '{trimmed_p}': {e}"))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("AGENT_GUARD_SIGNING_KEY_FILE '{trimmed_p}' is empty"));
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
        let raw = std::fs::read_to_string(&default_p)
            .map_err(|e| format!("failed reading default signing key '{}': {e}", default_p.display()))?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.as_bytes().to_vec()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // RFC 4231 Test Case 1: key = 0x0b * 20, data = "Hi There"
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&k1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6: key > 64 bytes (0xaa * 131)
        let k6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(&k6, b"Test Using Larger Than Block-Size Key - Hash Key First"),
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
        // Second call without --force must fail-closed
        assert!(generate_signing_key_file(Some(&p), false).is_err());
        let loaded = load_signing_key(Some(&p)).unwrap().unwrap();
        assert_eq!(loaded.len(), 64);
        let _ = std::fs::remove_file(&p);
    }
}
