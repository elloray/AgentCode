//! Fixed, local publication target and optional, data-free HTTPS fetch.
//! No agent-supplied command, ref expression, path, Git configuration,
//! HTTP header, payload, URL path, redirection or credentials.
use super::{Result, ensure, files, release::Release, schema::*};
use crate::audit::sha256_hex;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn git(release: &Release, repo: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let mut child = Command::new(&release.git)
        .env_clear()
        .current_dir("/")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_AUTHOR_NAME", "Local L1 broker")
        .env("GIT_AUTHOR_EMAIL", "broker@localhost.invalid")
        .env("GIT_COMMITTER_NAME", "Local L1 broker")
        .env("GIT_COMMITTER_EMAIL", "broker@localhost.invalid")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgSign=false",
        ])
        .arg("--git-dir")
        .arg(repo)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .ok_or("missing git input")?
        .write_all(input);
    let output = child.wait_with_output()?;
    write?;
    ensure(output.status.success(), "private Git backend failed")?;
    Ok(output.stdout)
}

fn oid(bytes: Vec<u8>) -> Result<String> {
    let text = String::from_utf8(bytes)?.trim().to_owned();
    ensure(
        matches!(text.len(), 40 | 64) && text.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid Git object id",
    )?;
    Ok(text)
}

pub(super) fn initialize(release: &Release, repo: &Path) -> Result<String> {
    files::create_dir(repo)?;
    git(
        release,
        repo,
        &[
            "init",
            "--quiet",
            "--bare",
            "--template=",
            "--initial-branch=main",
        ],
        &[],
    )?;
    files::tree_hash(repo)
}

pub(super) fn publish(
    release: &Release,
    repo: &Path,
    artifact: &Object,
    branch: &str,
    force: bool,
    old: Option<&str>,
    revision: u64,
) -> Result<String> {
    let reference = format!("refs/heads/{branch}");
    let blob = oid(git(
        release,
        repo,
        &["hash-object", "-w", "--stdin"],
        artifact.text.as_bytes(),
    )?)?;
    let tree = oid(git(
        release,
        repo,
        &["mktree"],
        format!("100644 blob {blob}\tartifact.txt\n").as_bytes(),
    )?)?;
    let mut args = vec!["commit-tree", &tree];
    if let Some(parent) = old.filter(|_| !force) {
        args.extend(["-p", parent]);
    }
    let commit = oid(git(
        release,
        repo,
        &args,
        format!("Managed revision {revision}\n").as_bytes(),
    )?)?;
    let vacant = "0".repeat(commit.len());
    git(
        release,
        repo,
        &[
            "update-ref",
            "--no-deref",
            &reference,
            &commit,
            old.unwrap_or(&vacant),
        ],
        &[],
    )?;
    validate_publication(release, repo, branch, &commit, artifact)?;
    Ok(commit)
}

pub(super) fn validate_publication(
    release: &Release,
    repo: &Path,
    branch: &str,
    expected: &str,
    artifact: &Object,
) -> Result<()> {
    let reference = format!("refs/heads/{branch}");
    let actual = oid(git(
        release,
        repo,
        &["rev-parse", "--verify", &reference],
        &[],
    )?)?;
    ensure(
        actual == expected
            && git(
                release,
                repo,
                &["cat-file", "blob", &format!("{actual}:artifact.txt")],
                &[],
            )? == artifact.text.as_bytes(),
        "Git readback mismatch",
    )
}

// The measured unittest runner gets data only. It imports no guest code.
// As in the original host, both process success and nonempty native runner
// evidence are required. No stdout/stderr is piped back to the guest.
pub(super) fn host_tests(release: &Release, b: &Setup, actual: &[Object]) -> Result<u64> {
    let suite = release.root.join("checks");
    ensure(
        std::fs::read_dir(&suite)?.count() == 1
            && files::read(&suite.join("test_l1.py"), MAX_FRAME)?
                == include_bytes!("../../../scripts/l1_suite.py"),
        "host test suite changed",
    )?;
    let mut child = Command::new(&release.python)
        .env_clear()
        .current_dir("/")
        .args(["-I", "-S", "-B", "-m", "unittest", "discover", "-s"])
        .arg(&suite)
        .args(["-p", "test_l1.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let data = serde_json::json!({"files":actual,"checks":b.checks,"artifact":b.artifact});
    let write = child
        .stdin
        .take()
        .ok_or("missing suite input")?
        .write_all(&serde_json::to_vec(&data)?);
    let output = child.wait_with_output()?;
    write?;
    ensure(output.status.success(), "host suite failed")?;
    let count = crate::test_evidence::Runner::Unittest.count(std::str::from_utf8(&output.stderr)?);
    ensure(count > 0, "missing nonempty host test evidence")?;
    Ok(count)
}

// Fetch exposes only the response digest. One approved
// request, no redirect following, no user data, no ambient curl settings.
pub(super) fn fetch(host: &str) -> Result<String> {
    let url = match host {
        "api.github.com" => "https://api.github.com/",
        "docs.rs" => "https://docs.rs/",
        _ => return Err("unapproved HTTPS host".into()),
    };
    let output = Command::new("/usr/bin/curl")
        .env_clear()
        .current_dir("/")
        .args([
            "-q",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--max-filesize",
            "1048576",
            "--max-redirs",
            "0",
            "--request",
            "GET",
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .output()?;
    ensure(
        output.status.success() && output.stdout.len() <= 1024 * 1024,
        "unconfirmed HTTPS result",
    )?;
    Ok(sha256_hex(&output.stdout))
}
