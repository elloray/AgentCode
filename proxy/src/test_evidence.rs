//! Native test-runner summaries are negative evidence against an empty
//! success. Neither text nor a test count can replace the actual exit code.
use std::io::{self, Read, Write};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Runner {
    Cargo,
    Unittest,
}

impl Runner {
    pub fn argv(args: &[String]) -> Option<Self> {
        match args {
            [exe, cmd, ..] if exe == "cargo" && cmd == "test" => Some(Self::Cargo),
            [exe, m, cmd, ..]
                if matches!(exe.as_str(), "python" | "python3")
                    && m == "-m"
                    && cmd == "unittest" =>
            {
                Some(Self::Unittest)
            }
            _ => None,
        }
    }

    pub fn command(line: &str) -> Option<Self> {
        let argv = crate::safe_exec::split_safe_argv(line).ok()?;
        match argv.as_slice() {
            [cd, _, and, rest @ ..] if cd == "cd" && and == "&&" => Self::argv(rest),
            args => Self::argv(args),
        }
    }

    pub fn count(self, text: &str) -> u64 {
        let mut summary = Summary::default();
        for line in text.lines() {
            summary.line(self, line)
        }
        summary.executed
    }

    /// Keep a bounded line buffer. Forward the child's bytes unchanged.
    pub fn relay(self, mut source: impl Read, mut destination: impl Write) -> io::Result<u64> {
        let mut summary = Summary::default();
        let mut buffer = [0; 8192];
        let mut line = Vec::with_capacity(256);
        loop {
            let n = match source.read(&mut buffer) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if n == 0 {
                break;
            }
            destination.write_all(&buffer[..n])?;
            destination.flush()?;
            for &byte in &buffer[..n] {
                if byte == b'\n' {
                    summary.line(self, &String::from_utf8_lossy(&line));
                    line.clear()
                } else if line.len() < 4096 {
                    line.push(byte)
                }
            }
        }
        summary.line(self, &String::from_utf8_lossy(&line));
        Ok(summary.executed)
    }
}

#[derive(Default)]
struct Summary {
    ran: Option<u64>,
    executed: u64,
}

impl Summary {
    fn line(&mut self, runner: Runner, line: &str) {
        let line = line.trim_end();
        match runner {
            Runner::Cargo => {
                if let Some((n, _)) = line
                    .strip_prefix("test result: ok. ")
                    .and_then(|s| s.split_once(" passed;"))
                    && let Ok(passed) = n.parse::<u64>()
                {
                    // A final empty doctest suite cannot erase earlier tests.
                    self.executed = self.executed.saturating_add(passed)
                }
            }
            Runner::Unittest => {
                if let Some((n, rest)) = line.strip_prefix("Ran ").and_then(|s| s.split_once(' '))
                    && (rest.starts_with("test in ") || rest.starts_with("tests in "))
                {
                    self.ran = n.parse().ok();
                    self.executed = 0;
                } else if line == "OK" {
                    self.executed = self.ran.take().unwrap_or_default();
                } else if let Some(counts) =
                    line.strip_prefix("OK (").and_then(|s| s.strip_suffix(')'))
                {
                    let mut ran = self.ran.take().unwrap_or_default();
                    for entry in counts.split(',').map(str::trim) {
                        if let Some(n) = entry.strip_prefix("skipped=") {
                            ran = ran.saturating_sub(n.parse().unwrap_or(u64::MAX));
                        } else if !entry.starts_with("expected failures=") {
                            ran = 0;
                        }
                    }
                    self.executed = ran;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observed_nonempty_suites_count() {
        for (runner, text, count) in [
            (Runner::Unittest, "Ran 0 tests in 0s\nOK", 0),
            (Runner::Unittest, "Ran 1 test in 0s\nOK (skipped=1)", 0),
            (
                Runner::Unittest,
                "Ran 2 tests in 0s\r\nOK (skipped=1, expected failures=1)\r\n",
                1,
            ),
            (Runner::Unittest, "Ran 1 test in 0s\nFAILED (failures=1)", 0),
            (Runner::Unittest, "OK", 0),
            (
                Runner::Cargo,
                "test result: ok. 0 passed; 1 filtered out",
                0,
            ),
            (
                Runner::Cargo,
                "test result: ok. 2 passed; 0 failed\ntest result: ok. 0 passed; 0 failed",
                2,
            ),
        ] {
            let mut out = Vec::new();
            assert_eq!(runner.count(text), count);
            assert_eq!(runner.relay(text.as_bytes(), &mut out).unwrap(), count);
            assert_eq!(out, text.as_bytes())
        }
    }
}
