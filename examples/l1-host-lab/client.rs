//! Experimental stdin belongs to the single-session host adapter, not to
//! an operator shell. Never share one process between client principals.
use super::*;
use std::io::{BufRead, Read, Write};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    revision: u64,
    action: Action,
}

fn emit(w: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *w, value)?;
    w.write_all(b"\n")?;
    w.flush()?;
    Ok(())
}

impl Session<'_> {
    fn request(&mut self, line: &[u8]) -> Result<Option<Value>> {
        let Ok(packet) = decode::<Packet>(line) else {
            return Ok(None);
        };
        if packet.revision != self.state.serial
            || matches!(packet.action, Action::Push { .. } | Action::Fetch { .. })
        {
            return Ok(None);
        }
        let raw = std::str::from_utf8(line)?;
        transaction::dispatch_input(self, Source::Agent(packet.action), Some(raw))
    }

    pub fn client(&mut self) -> Result<()> {
        ensure(!self.state.stopped, "session already stopped")?;
        let mut input = std::io::stdin().lock();
        let mut output = std::io::stdout().lock();
        emit(
            &mut output,
            &json!({"event":"ready","revision":self.state.serial,"peerIsolation":"external"}),
        )?;
        for _ in 0..256 {
            let mut line = Vec::new();
            let n = Read::by_ref(&mut input)
                .take(MAX_FRAME + 1)
                .read_until(b'\n', &mut line)?;
            if n == 0 {
                return Ok(());
            }
            ensure(
                n as u64 <= MAX_FRAME && line.pop() == Some(b'\n'),
                "invalid client frame",
            )?;
            let result = self.request(&line)?;
            // The operator records the new head privately. Only the small
            // reply is forwarded to the unprivileged peer after commit.
            let reply = json!({"ok":result.is_some(),"revision":self.state.serial,
                "stopped":self.state.stopped,"result":result});
            emit(
                &mut output,
                &json!({"event":"reply","head":self.head,"reply":reply}),
            )?;
            if self.state.stopped {
                return Ok(());
            }
        }
        Err("client attempt limit reached".into())
    }
}
