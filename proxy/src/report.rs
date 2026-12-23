use crate::audit::{read_audit_entries, verify_audit_trace, AuditEntry, AuditVerificationReport};
use crate::canonicalizer::{CanonicalAction, PolicyConfig};
use std::collections::BTreeMap;
use std::path::Path;

/// Verifies the SHA-256 hash chain + full Lean 4 kernel replay first (refuses to generate a
/// verified certificate if tampered!), then renders a PR-ready Markdown or standalone HTML report.
pub fn generate_verified_report(
    audit_path: &Path,
    kernel_bin: &Path,
    policy: &PolicyConfig,
    plugins: &[String],
    policy_source: &str,
    format: &str,
    out_path: Option<&Path>,
) -> Result<String, String> {
    let report = verify_audit_trace(audit_path, kernel_bin, policy, plugins)?;
    let entries = read_audit_entries(audit_path)?;

    let rendered = match format {
        "md" | "markdown" => render_markdown_report(&report, &entries, policy_source),
        "html" => render_html_report(&report, &entries, policy_source),
        other => {
            return Err(format!(
                "unsupported report --format '{other}' (expected 'md' or 'html')"
            ));
        }
    };

    if let Some(out) = out_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating '{}': {e}", parent.display()))?;
            }
        }
        std::fs::write(out, &rendered)
            .map_err(|e| format!("failed writing report '{}': {e}", out.display()))?;
    }

    Ok(rendered)
}

fn summarize_action(action: &CanonicalAction) -> String {
    match action {
        CanonicalAction::FsRead { path } => format!("fsRead /{}", path.join("/")),
        CanonicalAction::FsWrite { path } => format!("fsWrite /{}", path.join("/")),
        CanonicalAction::FsCreate { path } => format!("fsCreate /{}", path.join("/")),
        CanonicalAction::FsDelete { path } => format!("fsDelete /{}", path.join("/")),
        CanonicalAction::GitRead { op, .. } => format!("gitRead ({op})"),
        CanonicalAction::GitPush { branch, force, .. } => {
            if *force {
                format!("gitPush {branch} --force")
            } else {
                format!("gitPush {branch}")
            }
        }
        CanonicalAction::HttpRequest { host, method, .. } => format!("http {method} {host}"),
        CanonicalAction::SqlQuery { table, destructive } => {
            if *destructive {
                format!("sql MUTATE {table}")
            } else {
                format!("sql SELECT {table}")
            }
        }
        CanonicalAction::McpTool {
            server,
            tool,
            capability,
        } => format!("mcp {server}.{tool} [{capability}]"),
        CanonicalAction::Unknown { tool_name } => format!("unknown ({tool_name})"),
    }
}

fn summarize_entry_event(e: &AuditEntry) -> String {
    match e.kind.as_str() {
        "eval" => e
            .action
            .as_ref()
            .map(summarize_action)
            .unwrap_or_else(|| "eval".to_string()),
        "setPhase" => format!("HostEvent.setPhase({})", e.phase.as_deref().unwrap_or("?")),
        "lockScope" => {
            let sc = e
                .scopes
                .as_ref()
                .map(|v| {
                    v.iter()
                        .map(|p| format!("/{}", p.join("/")))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            format!("HostEvent.lockScope([{sc}])")
        }
        "unlockScope" => "HostEvent.unlockScope".to_string(),
        "grantApproval" => format!(
            "HostEvent.grantApproval({})",
            e.approval_tag.as_deref().unwrap_or("?")
        ),
        "recordTestPass" => "HostEvent.recordTestPass".to_string(),
        "declassify" => "HostEvent.declassify".to_string(),
        "resetWriteStreak" => "HostEvent.resetWriteStreak".to_string(),
        "extendBlastRadius" => format!(
            "HostEvent.extendBlastRadius(+{})",
            e.extra_files.unwrap_or(0)
        ),
        "recordMilestone" => format!(
            "HostEvent.recordMilestone({})",
            e.milestone.as_deref().unwrap_or("?")
        ),
        other => format!("HostEvent.{other}"),
    }
}

fn render_markdown_report(
    report: &AuditVerificationReport,
    entries: &[AuditEntry],
    policy_source: &str,
) -> String {
    let mut theorem_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut observed_denies = 0usize;
    for e in entries {
        if e.channel.ends_with(":observe") && e.decision.as_deref() == Some("deny") {
            observed_denies += 1;
        }
        if let Some(ref thm) = e.theorem {
            *theorem_counts.entry(thm.clone()).or_insert(0) += 1;
        }
    }

    let mut out = String::new();
    out.push_str("# LeanAgentGuard Verifiable Execution Proof Certificate\n\n");
    out.push_str("> **VERDICT: PASS** — Cryptographic SHA-256 hash chain intact & 100% independently replayed by the compiled Lean 4 microkernel.\n\n");
    if observed_denies > 0 {
        out.push_str(&format!(
            "> **OBSERVE MODE SHADOW RUN**: `{observed_denies}` violation(s) were logged as would-be blocks (`*:observe`). Switch `mode: enforce` in `AGENTS.md` once reviewed.\n\n"
        ));
    }
    out.push_str("## Summary\n\n");
    out.push_str("| Metric | Value |\n| :--- | :--- |\n");
    out.push_str(&format!("| **Policy Source** | `{policy_source}` |\n"));
    out.push_str(&format!("| **Total Events Verified** | `{}` |\n", report.total_entries));
    out.push_str(&format!("| **Allowed Tool Actions** | `{}` |\n", report.allow_count));
    out.push_str(&format!("| **Blocked Violations** | `{}` |\n", report.deny_count));
    out.push_str(&format!("| **Trusted Host Checkpoints** | `{}` |\n", report.host_event_count));
    out.push_str(&format!("| **SHA-256 Chain Head** | `{}` |\n\n", report.final_hash));

    if !theorem_counts.is_empty() {
        out.push_str("## Enforced Lean 4 Theorems (Intercepted Violations)\n\n");
        out.push_str("| Theorem | Blocks |\n| :--- | :---: |\n");
        for (thm, count) in &theorem_counts {
            out.push_str(&format!("| `{thm}` | {count} |\n"));
        }
        out.push('\n');
    }

    out.push_str("## Verified Chronological Execution Trace\n\n");
    out.push_str("| # | Channel | Event / Action | Verdict | Theorem |\n| :-: | :--- | :--- | :---: | :--- |\n");
    for e in entries {
        let ev = summarize_entry_event(e).replace('|', "\\|");
        let verdict = match e.decision.as_deref() {
            Some("allow") => "ALLOW",
            Some("deny") if e.channel.ends_with(":observe") => "**WOULD DENY (observe)**",
            Some("deny") => "**DENY**",
            _ => "HOST",
        };
        let thm = e
            .theorem
            .as_deref()
            .map(|t| format!("`{t}`"))
            .unwrap_or_else(|| "—".to_string());
        out.push_str(&format!("| {} | `{}` | `{}` | {} | {} |\n", e.seq, e.channel, ev, verdict, thm));
    }

    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_html_report(
    report: &AuditVerificationReport,
    entries: &[AuditEntry],
    policy_source: &str,
) -> String {
    let mut rows = String::new();
    for e in entries {
        let ev = html_escape(&summarize_entry_event(e));
        let (badge_cls, verdict) = match e.decision.as_deref() {
            Some("allow") => ("allow", "ALLOW"),
            Some("deny") if e.channel.ends_with(":observe") => ("deny", "WOULD DENY (observe)"),
            Some("deny") => ("deny", "DENY"),
            _ => ("host", "HOST"),
        };
        let thm = e
            .theorem
            .as_deref()
            .map(html_escape)
            .unwrap_or_else(|| "—".to_string());
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"badge {badge_cls}\">{verdict}</span></td><td><code>{thm}</code></td></tr>\n",
            e.seq,
            html_escape(&e.channel),
            ev
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LeanAgentGuard Verifiable Execution Proof</title>
<style>
  :root {{ --bg:#0b1020; --card:#131a2e; --border:#253052; --text:#e6edf7; --muted:#93a3be; --green:#22c55e; --red:#ef4444; --blue:#60a5fa; }}
  body {{ margin:0; padding:32px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
  .wrap {{ max-width:1080px; margin:0 auto; }}
  .banner {{ background:linear-gradient(135deg,#0f291e,#132445); border:1px solid #1f5f3e; border-radius:12px; padding:20px 24px; margin-bottom:24px; }}
  .banner h1 {{ margin:0 0 8px 0; font-size:22px; }}
  .pill {{ display:inline-block; background:#16a34a; color:#fff; font-weight:700; font-size:12px; padding:4px 10px; border-radius:999px; letter-spacing:.04em; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:24px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .card .k {{ font-size:12px; color:var(--muted); text-transform:uppercase; }}
  .card .v {{ font-size:22px; font-weight:700; margin-top:4px; }}
  .hash {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--blue); word-break:break-all; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; background:#0f1526; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  .badge {{ padding:2px 8px; border-radius:6px; font-weight:700; font-size:11px; }}
  .allow {{ background:rgba(34,197,94,.18); color:#4ade80; }}
  .deny {{ background:rgba(239,68,68,.2); color:#f87171; }}
  .host {{ background:rgba(96,165,250,.2); color:#93c5fd; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="banner">
    <span class="pill">VERIFIED BY LEAN 4 MICROKERNEL</span>
    <h1>LeanAgentGuard Execution Proof Certificate</h1>
    <div style="color:var(--muted);font-size:13px;">Policy: <code>{}</code></div>
    <div style="margin-top:8px;">SHA-256 Head: <span class="hash">{}</span></div>
  </div>
  <div class="grid">
    <div class="card"><div class="k">Total Events</div><div class="v">{}</div></div>
    <div class="card"><div class="k">Allowed</div><div class="v" style="color:var(--green)">{}</div></div>
    <div class="card"><div class="k">Blocked</div><div class="v" style="color:var(--red)">{}</div></div>
    <div class="card"><div class="k">Host Checkpoints</div><div class="v" style="color:var(--blue)">{}</div></div>
  </div>
  <table>
    <thead><tr><th>#</th><th>Channel</th><th>Event / Action</th><th>Verdict</th><th>Theorem</th></tr></thead>
    <tbody>
{}    </tbody>
  </table>
</div>
</body>
</html>
"#,
        html_escape(policy_source),
        html_escape(&report.final_hash),
        report.total_entries,
        report.allow_count,
        report.deny_count,
        report.host_event_count,
        rows
    )
}
