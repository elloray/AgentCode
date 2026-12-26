//! Fixed helper launcher. It never parses a guest frame, file, proposed
//! path, option or project name. Darwin does not support recursively
//! applying these application sandboxes. Start this small, trusted role
//! while bootstrapping, then sandbox the request-taking owner permanently.
//!
//! The control pipe accepts ONE BYTE at a time. Request and response data
//! flow over a different, fresh OS-authenticated stream. The launcher
//! never reads or writes that stream. No descriptor passing is involved.
use super::super::ledger::client::{FrameRead, LineReader, verify_peer};
use super::*;
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const KERNEL: &str = include_str!("../../../../scripts/l1_managed/owner-kernel.sb");
const WAIT: Duration = Duration::from_secs(10);

include!("tool_ops.rs");

impl Tool {
    fn command(self, inst: &Install<'_>, scratch: &Path) -> Result<Command> {
        match self {
            Self::Python => trials::python_command(inst),
            Self::Diagnostics => trials::clang_command(inst, scratch),
            Self::Plan | Self::Check => {
                let image = inst.release.image(false)?;
                let mut cmd = Command::new("/usr/bin/sandbox-exec");
                cmd.env_clear()
                    .current_dir("/")
                    .arg("-D")
                    .arg(format!("KERNEL={}", image.path().display()))
                    .arg("-p")
                    .arg(KERNEL)
                    .arg(image.path())
                    .arg(if self == Self::Plan {
                        "--l1-managed"
                    } else {
                        "--l1-owner"
                    });
                Ok(cmd)
            }
        }
    }
}

struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        // Only the empty private directories and the socket we created.
        let _ = std::fs::remove_file(self.0.join("s"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn base(nonce: &str) -> Result<PathBuf> {
    ensure(valid_hash(nonce), "unknown launcher endpoint")?;
    Ok(PathBuf::from(format!("/private/tmp/l1-t-{nonce}")))
}

struct Helper(Child);
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn completion(child: &mut Child) -> Result<bool> {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn accept(server: &UnixListener, parent: u32) -> Result<UnixStream> {
    let until = Instant::now() + WAIT;
    loop {
        match server.accept() {
            Ok((socket, _)) => {
                verify_peer(socket.as_raw_fd(), parent)?;
                ensure(platform::parent()? == parent, "changed launcher parent")?;
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Separate native entry point, with no workspace, witness or client
/// arguments. The trusted launcher alone decides the child command.
pub(super) fn listen(inst: &Install<'_>) -> Result<()> {
    let parent = platform::parent()?;
    let nonce = files::nonce()?;
    let root = base(&nonce)?;
    files::create_dir(&root)?;
    let dir = Workspace(root);
    let server = UnixListener::bind(dir.0.join("s"))?;
    server.set_nonblocking(true)?;
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    writeln!(output, "{nonce}")?;
    output.flush()?;
    for index in 1..=32768 {
        let mut op = [0];
        if input.read(&mut op)? == 0 {
            return Ok(());
        }
        let tool = Tool::parse(op[0])?;
        let data = accept(&server, parent)?;
        let scratch = dir.0.join(index.to_string());
        if tool == Tool::Diagnostics {
            files::create_dir(&scratch)?;
        }
        let mut child = Helper(
            tool.command(inst, &scratch)?
                .stdin(Stdio::from(OwnedFd::from(data.try_clone()?)))
                .stdout(Stdio::from(OwnedFd::from(data)))
                .stderr(Stdio::null())
                .spawn()?,
        );
        writeln!(output, "{}", child.0.id())?;
        output.flush()?;
        // Completion and abort have a single representation. Only a
        // normally exited child can report success.
        input.read_exact(&mut op)?;
        ensure(op == [FINISHED], "invalid launcher transition")?;
        let ok = completion(&mut child.0)?;
        drop(child);
        if tool == Tool::Diagnostics {
            std::fs::remove_dir(&scratch)?;
        }
        writeln!(output, "{}", if ok { "done" } else { "failed" })?;
        output.flush()?;
    }
    Err("launcher limit".into())
}

struct Control {
    process: Child,
    replies: LineReader,
    issued: usize,
    trace: Vec<u8>,
    idle: bool,
}

impl Control {
    fn reply(&mut self) -> Result<String> {
        let FrameRead::Line(text) = self.replies.next_frame(WAIT)? else {
            return Err("unavailable helper launcher".into());
        };
        Ok(String::from_utf8(text)?)
    }

    fn send(&mut self, n: u8) -> Result<()> {
        self.process
            .stdin
            .as_mut()
            .ok_or("lost launcher control")?
            .write_all(&[n])?;
        Ok(())
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let _ = self.process.wait();
    }
}

pub(super) struct Launcher {
    root: PathBuf,
    control: RefCell<Control>,
}

impl Launcher {
    pub fn start(inst: &Install<'_>) -> Result<Self> {
        let image = crate::engine::Image::open(&inst.release.root.join("agents-lean"))?;
        let proc = Command::new(image.path())
            .env_clear()
            .current_dir("/")
            .args([
                "l1",
                "owner-tools",
                "--expect-build",
                &inst.release.pin,
                "--expect-install",
                &inst.pin,
                "--domain",
                &inst.domain,
                "--measurements",
                &serde_json::to_string(&inst.manifest["pins"])?,
                "--installation",
            ])
            .arg(&inst.directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let fd = proc
            .stdout
            .as_ref()
            .ok_or("missing launcher channel")?
            .as_raw_fd();
        let mut control = Control {
            process: proc,
            replies: LineReader::new(fd),
            issued: 0,
            trace: Vec::new(),
            idle: true,
        };
        let root = base(&control.reply()?)?;
        let child = control.process.id();
        platform::child(child, std::process::id())?;
        let measured = image.bind(child)?;
        ensure(
            measured.proxy_sha256 == measured.kernel_sha256
                && inst.release.approved["supervisor"] == measured.kernel_sha256,
            "unmeasured launcher",
        )?;
        Ok(Self {
            root,
            control: RefCell::new(control),
        })
    }

    pub fn socket(&self) -> PathBuf {
        self.root.join("s")
    }

    pub fn transcript(&self) -> Result<Vec<u8>> {
        let c = self.control.borrow();
        ensure(
            c.idle && c.trace.len() == 2 * c.issued && c.issued > 0,
            "incomplete launcher transcript",
        )?;
        Ok(c.trace.clone())
    }

    /// Keep a private stream per invocation. A failed transfer poisons
    /// the pair. There is no local spawn or fallback path after surrender.
    pub fn with_tool<T>(
        &self,
        tool: Tool,
        f: impl FnOnce(u32, UnixStream, &Path) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.control.try_borrow_mut()?;
        ensure(state.idle, "failed tool channel")?;
        state.idle = false;
        state.issued += 1;
        state.send(tool as u8)?;
        state.trace.push(tool as u8);
        let data = UnixStream::connect(self.socket())?;
        let parent = state.process.id();
        verify_peer(data.as_raw_fd(), parent)?;
        let pid: u32 = state.reply()?.parse()?;
        ensure(pid > 1, "invalid helper")?;
        platform::child(pid, parent)?;
        data.set_read_timeout(Some(WAIT))?;
        data.set_write_timeout(Some(WAIT))?;
        let out = f(pid, data, &self.root.join(state.issued.to_string()));
        state.send(FINISHED)?;
        state.trace.push(FINISHED);
        let status = state.reply()?;
        state.idle = status == "done" || status == "failed";
        ensure(status == "done", "unsuccessful helper")?;
        out
    }

    pub fn kernel(&self, release: &Release, tool: Tool, input: &Value) -> Result<Value> {
        ensure(
            matches!(tool, Tool::Plan | Tool::Check),
            "incorrect worker type",
        )?;
        let encoded = serde_json::to_vec(input)?;
        ensure(encoded.len() < MAX_WIRE as usize, "oversized kernel input")?;
        self.with_tool(tool, |pid, mut stream, _| {
            let image = release.image(false)?;
            platform::confined_image(pid, image.path(), false, &[])?;
            release.running(&image, pid, false)?;
            stream.write_all(&encoded)?;
            stream.write_all(b"\n")?;
            stream.shutdown(Shutdown::Write)?;
            let mut answer = Vec::new();
            BufReader::new(stream.take(MAX_WIRE + 1)).read_until(b'\n', &mut answer)?;
            ensure(
                answer.len() as u64 <= MAX_WIRE && answer.pop() == Some(b'\n'),
                "truncated reply",
            )?;
            let result: Value = decode(&answer)?;
            if tool == Tool::Check {
                ensure(
                    serde_json::to_vec(&result)? == answer,
                    "noncanonical instruction",
                )?;
            }
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_task_observation_is_not_a_passing_exit() {
        for (command, ok) in [("/usr/bin/true", true), ("/usr/bin/false", false)] {
            let mut child = Helper(Command::new(command).spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(3);
            // Do not reap yet. Let the OS remove the task, even if it is
            // faster than our first resource sample.
            while platform::limit_resident(child.0.id(), 256)
                .unwrap()
                .is_some()
            {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(completion(&mut child.0).unwrap(), ok);
        }
        assert!(platform::limit_resident(std::process::id(), 0).is_err());
    }

    #[test]
    fn only_four_bytes_can_start_a_tool() {
        let mut allowed = Vec::new();
        for n in u8::MIN..=u8::MAX {
            if let Ok(role) = Tool::parse(n) {
                allowed.push((n, role));
                assert_eq!(n, role as u8);
            }
        }
        assert_eq!(
            allowed,
            vec![
                (1, Tool::Plan),
                (2, Tool::Check),
                (3, Tool::Python),
                (4, Tool::Diagnostics)
            ]
        );
        assert!(Tool::parse(FINISHED).is_err());
    }
}
