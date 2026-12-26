//! Production L1.11 client service over operator pipe (`client`) or
//! OS-authenticated Unix domain socket (`serve`).
//!
//! Host-owned invariants enforced here and double-checked by Lean `Client.transmit`:
//! - Strict untrusted packet schema (`id`, `revision`, `action` only; duplicate keys rejected).
//! - Monotonic request IDs (`id >= next_id`, starting at 1 per connection).
//! - Bounded per-connection attempt cap (`MAX_ATTEMPTS = 256`, covering valid & denied frames).
//! - Host-assigned connection port (`session.port = initial serial`, never from client JSON).
//! - Reliable per-frame and accept timeouts (`poll(2)` on raw descriptor) so a stalled client
//!   cannot hold the exclusive volume/anchor locks indefinitely.
//! - OS kernel peer credentials (`getpeereid` + `LOCAL_PEERPID`) for Unix socket clients.
//! - Private trusted `head` custody: Unix socket peers never receive `head` or control authority.
use super::*;
use crate::deployment::process::ClientEnvelope;
use std::ffi::c_void;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) const MAX_ATTEMPTS: u64 = 256;
pub(super) const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub(super) const MIN_TIMEOUT_SECS: u64 = 1;
pub(super) const MAX_TIMEOUT_SECS: u64 = 300;

// Darwin <sys/poll.h> and <sys/un.h> constants (macOS builds are pinned).
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const SOL_LOCAL: i32 = 0;
const LOCAL_PEERPID: i32 = 2;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn geteuid() -> u32;
    fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    fn getsockopt(
        socket: i32,
        level: i32,
        option_name: i32,
        option_value: *mut c_void,
        option_len: *mut u32,
    ) -> i32;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    id: u64,
    revision: u64,
    action: Action,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::deployment) struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub auth: &'static str,
}

pub(in crate::deployment) struct ServeReport {
    pub denied: usize,
    pub attempts: u64,
    pub closed_reason: &'static str,
    pub peer: PeerIdentity,
}

fn emit(w: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *w, value)?;
    w.write_all(b"\n")?;
    w.flush()?;
    Ok(())
}

/// Wait until `fd` is readable (or EOF/error) before `deadline`.
/// Returns `Ok(true)` when ready, `Ok(false)` on timeout.
fn wait_readable(fd: RawFd, deadline: Instant) -> Result<bool> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;
        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element PollFd array for the duration of the call.
        let rc = unsafe { poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if rc == 0 {
            return Ok(false);
        }
        if pfd.revents & POLLNVAL != 0 {
            return Err("invalid client descriptor".into());
        }
        if pfd.revents & (POLLIN | POLLHUP | POLLERR) != 0 {
            return Ok(true);
        }
    }
}

pub(in crate::deployment) enum FrameRead {
    Line(Vec<u8>),
    Eof,
    Timeout,
}

pub(in crate::deployment) struct LineReader {
    fd: RawFd,
    pending: Vec<u8>,
}

impl LineReader {
    pub(in crate::deployment) fn new(fd: RawFd) -> Self {
        Self {
            fd,
            pending: Vec::new(),
        }
    }

    pub(in crate::deployment) fn next_frame(&mut self, timeout: Duration) -> Result<FrameRead> {
        let deadline = Instant::now() + timeout;
        let max_with_nl = (MAX_FRAME as usize) + 1;
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                ensure(pos as u64 <= MAX_FRAME, "invalid client frame")?;
                let mut rest = self.pending.split_off(pos + 1);
                std::mem::swap(&mut self.pending, &mut rest);
                rest.pop(); // strip trailing '\n'
                return Ok(FrameRead::Line(rest));
            }
            ensure(self.pending.len() < max_with_nl, "invalid client frame")?;
            if !wait_readable(self.fd, deadline)? {
                return Ok(FrameRead::Timeout);
            }
            let room = max_with_nl - self.pending.len();
            let mut chunk = [0u8; 4096];
            let to_read = room.min(chunk.len());
            // SAFETY: `chunk` is valid writable memory of length `to_read`.
            let n = unsafe { read(self.fd, chunk.as_mut_ptr().cast::<c_void>(), to_read) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            if n == 0 {
                if self.pending.is_empty() {
                    return Ok(FrameRead::Eof);
                }
                return Err("invalid client frame".into());
            }
            self.pending.extend_from_slice(&chunk[..n as usize]);
        }
    }
}

pub(in crate::deployment) fn verify_peer(fd: RawFd, allow_pid: u32) -> Result<PeerIdentity> {
    let identity = peer_identity(fd)?;
    ensure(identity.pid == allow_pid, "unauthorized peer pid")?;
    Ok(identity)
}

pub(in crate::deployment) fn peer_identity(fd: RawFd) -> Result<PeerIdentity> {
    let mut uid: u32 = u32::MAX;
    let mut gid: u32 = u32::MAX;
    // SAFETY: `uid` and `gid` are valid out-pointers for `getpeereid`.
    ensure(
        unsafe { getpeereid(fd, &mut uid, &mut gid) } == 0,
        "cannot query OS peer credentials",
    )?;
    // SAFETY: `geteuid` has no arguments or side effects.
    let expected_uid = unsafe { geteuid() };
    ensure(uid == expected_uid, "unauthorized peer uid")?;

    let mut pid: i32 = 0;
    let mut len: u32 = std::mem::size_of::<i32>() as u32;
    // SAFETY: `pid` and `len` match Darwin `LOCAL_PEERPID` (`pid_t`).
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut i32).cast::<c_void>(),
            &mut len,
        )
    };
    ensure(
        rc == 0 && len == std::mem::size_of::<i32>() as u32 && pid > 0,
        "cannot query OS peer pid",
    )?;
    let peer_pid = pid as u32;
    ensure(peer_pid != std::process::id(), "self-impersonating peer")?;
    Ok(PeerIdentity {
        uid,
        gid,
        pid: peer_pid,
        auth: "os-ucred+peerpid",
    })
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(in crate::deployment) fn parse_timeout(raw: Option<&str>) -> Result<Duration> {
    let secs = match raw {
        None => DEFAULT_TIMEOUT_SECS,
        Some(s) => s.parse::<u64>().map_err(|_| "invalid timeout value")?,
    };
    ensure(
        (MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&secs),
        "timeout outside allowed range (1..=300)",
    )?;
    Ok(Duration::from_secs(secs))
}

pub(in crate::deployment) fn parse_pid(raw: &str) -> Result<u32> {
    let pid = raw.parse::<i32>().map_err(|_| "invalid peer pid")?;
    ensure(pid > 0 && raw == pid.to_string(), "invalid peer pid")?;
    Ok(pid as u32)
}

impl Session<'_> {
    fn client_request(
        &mut self,
        line: &[u8],
        next_id: &mut u64,
        attempt_index: u64,
    ) -> Result<(Option<u64>, Option<Value>)> {
        let Ok(packet) = decode::<Packet>(line) else {
            return Ok((None, None));
        };
        // Reject exhaustion BEFORE any side effect. A fallible successor
        // after commit could lose the only reply to an accepted operation.
        let Some(successor) = packet.id.checked_add(1) else {
            return Ok((Some(packet.id), None));
        };
        if packet.id < *next_id
            || packet.revision != self.state.serial
            || matches!(packet.action, Action::Push { .. } | Action::Fetch { .. })
        {
            return Ok((Some(packet.id), None));
        }
        let raw = std::str::from_utf8(line)?;
        let env = ClientEnvelope {
            min_id: *next_id,
            attempts: attempt_index,
            raw,
        };
        let out = transaction::dispatch_input(self, Source::Agent(packet.action), Some(env))?;
        if out.is_some() {
            *next_id = successor;
        }
        Ok((Some(packet.id), out))
    }

    /// Operator-mediated pipe protocol on stdin/stdout.
    /// The operator holds the private `head` and forwards only `reply` to the untrusted peer.
    pub fn client(&mut self, timeout: Duration) -> Result<()> {
        ensure(!self.state.stopped, "session already stopped")?;
        let stdin = std::io::stdin();
        let _in_lock = stdin.lock();
        let mut reader = LineReader::new(stdin.as_raw_fd());
        let mut output = std::io::stdout().lock();
        emit(
            &mut output,
            &json!({
                "event": "ready",
                "revision": self.state.serial,
                "spent": self.state.spent,
                "port": self.port,
                "minId": 1,
                "maxAttempts": MAX_ATTEMPTS,
                "timeoutSecs": timeout.as_secs(),
                "peerIsolation": "external"
            }),
        )?;
        let mut next_id: u64 = 1;
        let mut denied: usize = 0;
        let mut attempts: u64 = 0;
        let closed_reason = loop {
            if attempts >= MAX_ATTEMPTS {
                break "attempt_limit";
            }
            match reader.next_frame(timeout)? {
                FrameRead::Eof => break "eof",
                FrameRead::Timeout => break "timeout",
                FrameRead::Line(line) => {
                    let index = attempts;
                    attempts += 1;
                    let (req_id, result) = self.client_request(&line, &mut next_id, index)?;
                    if result.is_none() {
                        denied += 1;
                    }
                    let reply = json!({
                        "ok": result.is_some(),
                        "id": req_id,
                        "revision": self.state.serial,
                        "spent": self.state.spent,
                        "stopped": self.state.stopped,
                        "result": result
                    });
                    emit(
                        &mut output,
                        &json!({"event": "reply", "head": self.head, "reply": reply}),
                    )?;
                    if self.state.stopped {
                        break "stopped";
                    }
                }
            }
        };
        emit(
            &mut output,
            &json!({
                "event": "closed",
                "reason": closed_reason,
                "head": self.head,
                "revision": self.state.serial,
                "spent": self.state.spent,
                "stopped": self.state.stopped,
                "denied": denied,
                "attempts": attempts,
                "port": self.port
            }),
        )?;
        Ok(())
    }

    /// Production Unix-domain socket client service with OS peer credential
    /// verification (`getpeereid` + `LOCAL_PEERPID`), per-frame timeouts, and
    /// private trusted `head` custody (never sent over the peer socket).
    pub fn serve(
        &mut self,
        socket_path: &Path,
        allow_pid: u32,
        timeout: Duration,
    ) -> Result<ServeReport> {
        ensure(!self.state.stopped, "session already stopped")?;
        files::separate(socket_path, &self.roots.store)?;
        files::separate(socket_path, &self.roots.anchor)?;
        files::separate(socket_path, &self.release.root)?;

        // A public or writable socket directory is not an identity boundary.
        // Keep the private parent locked for the whole connection lifetime.
        let _directory = files::lock(socket_path.parent().ok_or("missing socket directory")?)?;
        let listener = UnixListener::bind(socket_path)?;
        let _guard = SocketGuard(socket_path.to_path_buf());
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;

        {
            let mut stdout = std::io::stdout().lock();
            emit(
                &mut stdout,
                &json!({
                    "event": "listening",
                    "socket": socket_path.to_string_lossy(),
                    "revision": self.state.serial,
                    "spent": self.state.spent,
                    "port": self.port,
                    "minId": 1,
                    "maxAttempts": MAX_ATTEMPTS,
                    "timeoutSecs": timeout.as_secs(),
                    "peerAuth": "os-ucred+peerpid"
                }),
            )?;
        }

        let accept_deadline = Instant::now() + timeout;
        ensure(
            wait_readable(listener.as_raw_fd(), accept_deadline)?,
            "client accept timeout",
        )?;
        let (mut stream, _) = listener.accept()?;
        stream.set_write_timeout(Some(timeout))?;
        let peer = verify_peer(stream.as_raw_fd(), allow_pid)?;

        // Untrusted peer receives handshake without trusted `head`, `port`, or `epoch`.
        emit(
            &mut stream,
            &json!({
                "event": "ready",
                "revision": self.state.serial,
                "spent": self.state.spent,
                "minId": 1,
                "maxAttempts": MAX_ATTEMPTS
            }),
        )?;

        let mut reader = LineReader::new(stream.as_raw_fd());
        let mut next_id: u64 = 1;
        let mut denied: usize = 0;
        let mut attempts: u64 = 0;
        let closed_reason = loop {
            if attempts >= MAX_ATTEMPTS {
                break "attempt_limit";
            }
            match reader.next_frame(timeout) {
                Ok(FrameRead::Eof) => break "eof",
                Ok(FrameRead::Timeout) => break "timeout",
                Ok(FrameRead::Line(line)) => {
                    let index = attempts;
                    attempts += 1;
                    let (req_id, result) = self.client_request(&line, &mut next_id, index)?;
                    if result.is_none() {
                        denied += 1;
                    }
                    let reply = json!({
                        "ok": result.is_some(),
                        "id": req_id,
                        "revision": self.state.serial,
                        "spent": self.state.spent,
                        "stopped": self.state.stopped,
                        "result": result
                    });
                    if emit(&mut stream, &reply).is_err() {
                        break "write_closed";
                    }
                    if self.state.stopped {
                        break "stopped";
                    }
                }
                Err(_) => break "invalid_frame",
            }
        };
        drop(stream);
        Ok(ServeReport {
            denied,
            attempts,
            closed_reason,
            peer,
        })
    }

    pub fn serve_summary(&self, report: &ServeReport) -> Value {
        let mut base = self.summary(report.denied);
        if let Some(obj) = base.as_object_mut() {
            obj.insert("port".into(), json!(self.port));
            obj.insert("attempts".into(), json!(report.attempts));
            obj.insert("closedReason".into(), json!(report.closed_reason));
            obj.insert("peer".into(), json!(report.peer));
            obj.insert("transport".into(), json!("unix-os-ucred"));
        }
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn packet_rejects_extra_fields_duplicate_keys_and_non_integer_ids() {
        let ok: Packet = decode(br#"{"id":1,"revision":0,"action":{"op":"read","key":"a.txt"}}"#)
            .expect("valid packet");
        assert_eq!(ok.id, 1);
        assert_eq!(ok.revision, 0);

        for bad in [
            br#"{"id":1,"revision":0,"action":{"op":"read","key":"a.txt"},"port":0}"#.as_slice(),
            br#"{"id":1,"revision":0,"action":{"op":"read","key":"a.txt"},"role":"admin"}"#,
            br#"{"id":1,"revision":0,"action":{"op":"read","key":"a.txt"},"pid":1}"#,
            br#"{"id":1,"i\u0064":1,"revision":0,"action":{"op":"read","key":"a.txt"}}"#,
            br#"{"id":1.0,"revision":0,"action":{"op":"read","key":"a.txt"}}"#,
            br#"{"revision":0,"action":{"op":"read","key":"a.txt"}}"#,
        ] {
            assert!(
                decode::<Packet>(bad).is_err(),
                "expected failure for {bad:?}"
            );
        }
    }

    #[test]
    fn line_reader_handles_coalesced_lines_eof_and_timeout() {
        let (mut tx, rx) = UnixStream::pair().expect("unix pair");
        tx.write_all(b"first\nsecond\n").unwrap();
        let mut reader = LineReader::new(rx.as_raw_fd());
        match reader.next_frame(Duration::from_secs(1)).unwrap() {
            FrameRead::Line(v) => assert_eq!(v, b"first"),
            _ => panic!("expected first line"),
        }
        match reader.next_frame(Duration::from_secs(1)).unwrap() {
            FrameRead::Line(v) => assert_eq!(v, b"second"),
            _ => panic!("expected second line"),
        }
        // Stalled writer triggers reliable timeout without blocking.
        match reader.next_frame(Duration::from_millis(80)).unwrap() {
            FrameRead::Timeout => {}
            _ => panic!("expected timeout"),
        }
        // Partial non-newline frame at EOF is rejected.
        tx.write_all(b"truncated").unwrap();
        drop(tx);
        assert!(reader.next_frame(Duration::from_secs(1)).is_err());
    }

    #[test]
    fn unix_socket_peer_credentials_match_os_and_reject_self_impersonation() {
        let (a, b) = UnixStream::pair().expect("unix pair");
        // Both ends are in the current process, so `verify_peer` rejects self-impersonation.
        let err = verify_peer(b.as_raw_fd(), std::process::id()).unwrap_err();
        assert!(err.to_string().contains("self-impersonating"));
        drop(a);
    }

    #[test]
    fn timeout_and_pid_parsers_validate_bounds() {
        assert_eq!(parse_timeout(None).unwrap(), Duration::from_secs(30));
        assert_eq!(parse_timeout(Some("5")).unwrap(), Duration::from_secs(5));
        assert!(parse_timeout(Some("0")).is_err());
        assert!(parse_timeout(Some("301")).is_err());
        assert!(parse_timeout(Some("abc")).is_err());
        assert_eq!(parse_pid("42").unwrap(), 42);
        for bad in ["0", "", "+1", "-1", "042", "2147483648"] {
            assert!(parse_pid(bad).is_err());
        }
    }
}
