mod adapters;
mod audit;
mod canonicalizer;
mod cli_ux;
mod daemon;
mod hook;
mod http_mcp;
mod kernel_client;
mod mcp;
mod nl_draft;
mod os_sandbox;
mod policy_diff;
mod protocol;
mod safe_exec;
mod sim;
mod tool_discovery;
mod watch;

use daemon::resolve_kernel_binary;
use kernel_client::KernelClient;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

fn usage() -> &'static str {
    "Usage (agents-lean — Universal Lean 4 Runtime Protocol for Any Agent):

  1-Command Setup & Rules:
    agents-lean setup         [--workspace <DIR>] [--profile <coding|browser|work|minimal>] [--write] [--portable] [--user]
    agents-lean init          [--workspace <DIR>] [--profile <coding|browser|work|minimal>] [--out <FILE>] [--append]
    agents-lean inspect-tools [--workspace <DIR>] [--url <HTTP(S)_URL>] [--header <K:V>] [-- <STDIO_MCP_CMD...>]
    agents-lean wrap-mcp      [--workspace <DIR>] [--write] [--portable] [--user]
    agents-lean draft         [--workspace <DIR>] [--llm] [--provider <ollama|openai|gemini|anthropic>] [--model <M>] [--from-file <FILE>] [--out <FILE>] [--append] [\"<RULES_TEXT>\"]
    agents-lean check         [--workspace <DIR>] [--agents-md <FILE>] [--kernel <BIN>]
    agents-lean presets       [--kernel <BIN>]
    agents-lean setup-claude | setup-codex | setup-cursor | setup-gemini  [--workspace <DIR>] [--write] [--portable]
    agents-lean doctor        [--workspace <DIR>] [--agents-md <FILE>]
    agents-lean syntax

  Runtime Enforcement:
    agents-lean proxy         [--workspace <DIR>] [--session <ID>] [--agent <ID>] [--wait-approval <SECS>] [--os-sandbox] [--observe] [--upstream-url <HTTP(S)_URL> [--header <K:V>]] [-- <MCP_CMD...>]
    agents-lean proxy-http    --listen <HOST:PORT> --upstream <HTTP(S)_URL> [--header <K:V>] [--workspace <DIR>] [--session <ID>] [--agent <ID>] [--wait-approval <SECS>] [--observe]
    agents-lean exec          [--workspace <DIR>] [--session <ID>] [--agent <ID>] [--os-sandbox] [--observe] -- <CMD...>
    agents-lean protocol-serve [--workspace <DIR>] [--agents-md <FILE>] [--kernel <BIN>]
    agents-lean hook | post-hook | stop-hook | session-anchor | codex-hook | cursor-hook | gemini-hook

  Operations, Audit & Verification:
    agents-lean status        [--workspace <DIR>] [--session <ID>] [--json]
    agents-lean sessions      [--workspace <DIR>]
    agents-lean watch         [--workspace <DIR>] [--session <ID>] [--once]
    agents-lean signal        [--workspace <DIR>] [--session <ID>] <SIGNAL> [key=val ...]
    agents-lean spawn         [--workspace <DIR>] [--parent <ID>] --child <ID>
    agents-lean run-test      [--workspace <DIR>] [--session <ID>] -- <TEST_CMD...>
    agents-lean reset         [--workspace <DIR>] [--session <ID>]
    agents-lean verify        [--workspace <DIR>] [--session <ID>] [--all-sessions] [--require-sig] [--signing-key-file <FILE>]
    agents-lean report        [--workspace <DIR>] [--session <ID>] [--all-sessions] [--format <md|html>] [--out <FILE>] [--require-sig]
    agents-lean keygen        [--out <KEY_FILE>] [--force]
    agents-lean simulate      [--workspace <DIR>] [--agents-md <FILE>] --trace <SCENARIO.json>
    agents-lean repl          [--workspace <DIR>] [--agents-md <FILE>]
    agents-lean policy-diff   [--workspace <DIR>] --base <OLD.md> --head <NEW.md>
    agents-lean suggest-rules [--workspace <DIR>] [--session <ID>]
    agents-lean anchor-git    [--workspace <DIR>] [--session <ID>] [--verify-trailer <TEXT>] [--require-sig]
    agents-lean sandbox-profile [--workspace <DIR>] [--session <ID>]"
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", usage());
        std::process::exit(2);
    }

    match args[0].as_str() {
        "hook" => {
            let f = parse_or_exit(&args[1..], "hook");
            std::process::exit(hook::run_pre_tool_use_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                &[],
                None,
                None,
                f.session.as_deref(),
                f.agent_id.as_deref(),
                f.wait_approval_secs,
                f.observe,
                f.exit_code_on_deny,
            ));
        }
        "post-hook" => {
            let f = parse_or_exit(&args[1..], "post-hook");
            std::process::exit(hook::run_post_tool_use_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                &[],
                None,
                f.session.as_deref(),
                f.agent_id.as_deref(),
            ));
        }
        "stop-hook" => {
            let f = parse_or_exit(&args[1..], "stop-hook");
            std::process::exit(hook::run_stop_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                f.session.as_deref(),
                f.agent_id.as_deref(),
                f.observe,
                f.exit_code_on_deny,
            ));
        }
        "session-anchor" => {
            let f = parse_or_exit(&args[1..], "session-anchor");
            std::process::exit(hook::run_session_anchor_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                f.session.as_deref(),
            ));
        }
        "codex-hook" => {
            let f = parse_or_exit(&args[1..], "codex-hook");
            std::process::exit(hook::run_codex_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                &[],
                None,
                f.session.as_deref(),
                f.agent_id.as_deref(),
                f.wait_approval_secs,
                f.observe,
                f.exit_code_on_deny,
            ));
        }
        "cursor-hook" => {
            let f = parse_or_exit(&args[1..], "cursor-hook");
            std::process::exit(hook::run_cursor_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                &[],
                None,
                f.session.as_deref(),
                f.agent_id.as_deref(),
                f.wait_approval_secs,
                f.observe,
                f.exit_code_on_deny,
            ));
        }
        "gemini-hook" => {
            let f = parse_or_exit(&args[1..], "gemini-hook");
            std::process::exit(hook::run_gemini_hook(
                f.explicit_workspace.as_deref(),
                f.kernel.as_deref(),
                f.agents_md.as_deref(),
                &[],
                None,
                f.session.as_deref(),
                f.agent_id.as_deref(),
                f.wait_approval_secs,
                f.observe,
                f.exit_code_on_deny,
            ));
        }
        "exec" => std::process::exit(cmd_exec(&args[1..])),
        _ => {}
    }

    let result = match args[0].as_str() {
        "setup" => cmd_setup(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "inspect-tools" => cmd_inspect_tools(&args[1..]),
        "wrap-mcp" => cmd_wrap_mcp(&args[1..]),
        "draft" => cmd_draft(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "presets" => cmd_presets(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "syntax" => {
            cli_ux::print_syntax_cheatsheet();
            Ok(())
        }
        "setup-claude" => cmd_setup_claude(&args[1..]),
        "setup-codex" => cmd_setup_codex(&args[1..]),
        "setup-cursor" => cmd_setup_cursor(&args[1..]),
        "setup-gemini" => cmd_setup_gemini(&args[1..]),
        "proxy" => cmd_proxy(&args[1..]),
        "proxy-http" => cmd_proxy_http(&args[1..]),
        "protocol-serve" => cmd_protocol_serve(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "sessions" => cmd_sessions(&args[1..]),
        "watch" => cmd_watch(&args[1..]),
        "signal" => cmd_signal(&args[1..]),
        "spawn" => cmd_spawn(&args[1..]),
        "run-test" => cmd_run_test(&args[1..]),
        "reset" => cmd_reset(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "report" => cmd_report(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "simulate" => cmd_simulate(&args[1..]),
        "repl" => cmd_repl(&args[1..]),
        "policy-diff" => cmd_policy_diff(&args[1..]),
        "suggest-rules" => cmd_suggest_rules(&args[1..]),
        "anchor-git" => cmd_anchor_git(&args[1..]),
        "sandbox-profile" => cmd_sandbox_profile(&args[1..]),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage())),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn parse_or_exit(args: &[String], name: &str) -> CommonFlags {
    match parse_common_flags(args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{name} flag error: {e}");
            std::process::exit(2);
        }
    }
}

struct CommonFlags {
    workspace: PathBuf,
    explicit_workspace: Option<PathBuf>,
    kernel: Option<PathBuf>,
    agents_md: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    profile: String,
    out_file: Option<PathBuf>,
    from_file: Option<PathBuf>,
    text_arg: Option<String>,
    session: Option<String>,
    agent_id: Option<String>,
    wait_approval_secs: Option<u64>,
    verify_trailer: Option<String>,
    parent_session: Option<String>,
    child_session: Option<String>,
    trace_file: Option<PathBuf>,
    base_file: Option<PathBuf>,
    head_file: Option<PathBuf>,
    format: String,
    exit_code_on_deny: bool,
    write: bool,
    append: bool,
    llm: bool,
    llm_prompt: bool,
    provider: Option<String>,
    model: Option<String>,
    url: Option<String>,
    os_sandbox: bool,
    observe: bool,
    once: bool,
    portable: bool,
    user_scope: bool,
    any_policy: bool,
    all_sessions: bool,
    force: bool,
    require_sig: bool,
    json_output: bool,
    signing_key_file: Option<PathBuf>,
    listen_addr: Option<String>,
    upstream_url: Option<String>,
    headers: Vec<(String, String)>,
    positional: Vec<String>,
    upstream: Vec<String>,
}

fn parse_common_flags(args: &[String]) -> Result<CommonFlags, String> {
    let mut explicit_workspace: Option<PathBuf> = None;
    let mut kernel: Option<PathBuf> = None;
    let mut agents_md: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut profile = "coding".to_string();
    let mut out_file: Option<PathBuf> = None;
    let mut from_file: Option<PathBuf> = None;
    let mut text_arg: Option<String> = None;
    let mut session: Option<String> = None;
    let mut agent_id: Option<String> = None;
    let mut wait_approval_secs: Option<u64> = None;
    let mut verify_trailer: Option<String> = None;
    let mut parent_session: Option<String> = None;
    let mut child_session: Option<String> = None;
    let mut trace_file: Option<PathBuf> = None;
    let mut base_file: Option<PathBuf> = None;
    let mut head_file: Option<PathBuf> = None;
    let mut format = "md".to_string();
    let mut exit_code_on_deny = false;
    let mut write = false;
    let mut append = false;
    let mut llm = false;
    let mut llm_prompt = false;
    let mut provider: Option<String> = None;
    let mut model: Option<String> = None;
    let mut url: Option<String> = None;
    let mut os_sandbox = false;
    let mut observe = false;
    let mut once = false;
    let mut portable = false;
    let mut user_scope = false;
    let mut any_policy = false;
    let mut all_sessions = false;
    let mut force = false;
    let mut require_sig = false;
    let mut json_output = false;
    let mut signing_key_file: Option<PathBuf> = None;
    let mut listen_addr: Option<String> = None;
    let mut upstream_url: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut upstream: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                i += 1;
                explicit_workspace = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --workspace")?,
                ));
            }
            "--kernel" => {
                i += 1;
                kernel = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --kernel")?,
                ));
            }
            "--agents-md" => {
                i += 1;
                agents_md = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --agents-md")?,
                ));
            }
            "--log" | "--audit" => {
                i += 1;
                audit_log = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --log")?,
                ));
            }
            "--profile" => {
                i += 1;
                profile = args.get(i).ok_or("missing value for --profile")?.clone();
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --out")?,
                ));
            }
            "--from-file" => {
                i += 1;
                from_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --from-file")?,
                ));
            }
            "--text" => {
                i += 1;
                text_arg = Some(args.get(i).ok_or("missing value for --text")?.clone());
            }
            "--session" => {
                i += 1;
                session = Some(args.get(i).ok_or("missing value for --session")?.clone());
            }
            "--agent" => {
                i += 1;
                agent_id = Some(args.get(i).ok_or("missing value for --agent")?.clone());
            }
            "--wait-approval" => {
                i += 1;
                let v = args.get(i).ok_or("missing integer for --wait-approval")?;
                wait_approval_secs = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid integer '{v}' for --wait-approval"))?,
                );
            }
            "--verify-trailer" => {
                i += 1;
                verify_trailer = Some(
                    args.get(i)
                        .ok_or("missing text for --verify-trailer")?
                        .clone(),
                );
            }
            "--parent" => {
                i += 1;
                parent_session = Some(args.get(i).ok_or("missing value for --parent")?.clone());
            }
            "--child" => {
                i += 1;
                child_session = Some(args.get(i).ok_or("missing value for --child")?.clone());
            }
            "--trace" => {
                i += 1;
                trace_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --trace")?,
                ));
            }
            "--base" => {
                i += 1;
                base_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --base")?,
                ));
            }
            "--head" => {
                i += 1;
                head_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --head")?,
                ));
            }
            "--format" => {
                i += 1;
                format = args.get(i).ok_or("missing value for --format")?.clone();
            }
            "--provider" => {
                i += 1;
                provider = Some(args.get(i).ok_or("missing value for --provider")?.clone());
            }
            "--model" => {
                i += 1;
                model = Some(args.get(i).ok_or("missing value for --model")?.clone());
            }
            "--url" => {
                i += 1;
                url = Some(args.get(i).ok_or("missing value for --url")?.clone());
            }
            "--signing-key-file" => {
                i += 1;
                signing_key_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --signing-key-file")?,
                ));
            }
            "--listen" => {
                i += 1;
                listen_addr = Some(args.get(i).ok_or("missing value for --listen")?.clone());
            }
            "--upstream" | "--upstream-url" => {
                i += 1;
                upstream_url = Some(args.get(i).ok_or("missing value for --upstream-url")?.clone());
            }
            "--header" => {
                i += 1;
                let raw = args.get(i).ok_or("missing 'Key: Value' for --header")?;
                let (k, v) = raw
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --header '{raw}' (expected 'Key: Value')"))?;
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            "--exit-code-on-deny" => exit_code_on_deny = true,
            "--write" => write = true,
            "--append" => append = true,
            "--llm" => llm = true,
            "--llm-prompt" => llm_prompt = true,
            "--os-sandbox" => os_sandbox = true,
            "--observe" => observe = true,
            "--once" => once = true,
            "--portable" => portable = true,
            "--user" => user_scope = true,
            "--any-policy" => any_policy = true,
            "--all-sessions" => all_sessions = true,
            "--force" => force = true,
            "--require-sig" => require_sig = true,
            "--json" => json_output = true,
            "--" => {
                upstream = args[i + 1..].to_vec();
                break;
            }
            other if other.starts_with('-') => return Err(format!("unknown flag '{other}'")),
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    let workspace = explicit_workspace
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    Ok(CommonFlags {
        workspace,
        explicit_workspace,
        kernel,
        agents_md,
        audit_log,
        profile,
        out_file,
        from_file,
        text_arg,
        session,
        agent_id,
        wait_approval_secs,
        verify_trailer,
        parent_session,
        child_session,
        trace_file,
        base_file,
        head_file,
        format,
        exit_code_on_deny,
        write,
        append,
        llm,
        llm_prompt,
        provider,
        model,
        url,
        os_sandbox,
        observe,
        once,
        portable,
        user_scope,
        any_policy,
        all_sessions,
        force,
        require_sig,
        json_output,
        signing_key_file,
        listen_addr,
        upstream_url,
        headers,
        positional,
        upstream,
    })
}

fn cmd_setup(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kernel_bin = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    cli_ux::run_one_command_setup(
        &flags.workspace,
        &kernel_bin,
        flags.agents_md.as_deref(),
        &flags.profile,
        flags.write,
        flags.portable,
        flags.user_scope,
    )
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    cli_ux::run_init(
        &flags.workspace,
        &flags.profile,
        flags.out_file.as_deref(),
        flags.append,
    )
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    cli_ux::run_doctor(
        &flags.workspace,
        flags.kernel.as_deref(),
        flags.agents_md.as_deref(),
    )
}

fn cmd_setup_claude(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    if flags.write {
        cli_ux::write_claude_settings(&flags.workspace, &kb, flags.portable)
    } else {
        hook::print_claude_setup(&flags.workspace, &kb, flags.portable)
    }
}

fn cmd_setup_codex(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    if flags.write {
        cli_ux::write_codex_settings(&flags.workspace, &kb, flags.portable)
    } else {
        cli_ux::print_codex_setup(&flags.workspace, &kb, flags.portable)
    }
}

fn cmd_setup_cursor(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    if flags.write {
        cli_ux::write_cursor_settings(&flags.workspace, &kb, flags.portable)
    } else {
        cli_ux::print_cursor_setup(&flags.workspace, &kb, flags.portable)
    }
}

fn cmd_setup_gemini(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    if flags.write {
        cli_ux::write_gemini_settings(&flags.workspace, &kb, flags.portable)
    } else {
        cli_ux::print_gemini_setup(&flags.workspace, &kb, flags.portable)
    }
}

fn cmd_draft(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let input_text = if let Some(fpath) = &flags.from_file {
        let target = if fpath.is_absolute() {
            fpath.clone()
        } else {
            flags.workspace.join(fpath)
        };
        std::fs::read_to_string(&target)
            .map_err(|e| format!("failed reading --from-file '{}': {e}", target.display()))?
    } else if let Some(t) = &flags.text_arg {
        t.clone()
    } else if !flags.positional.is_empty() {
        flags.positional.join(" ")
    } else {
        return Err(
            "provide natural-language rules as an argument, via --text, or via --from-file <FILE>."
                .to_string(),
        );
    };

    if flags.llm_prompt {
        protocol::print_protocol_llm_prompt(&input_text);
        let cat = tool_discovery::load_catalog(&flags.workspace);
        if !cat.tools.is_empty() {
            println!("\n{}", tool_discovery::format_catalog_for_prompt(&cat));
        }
        return Ok(());
    }

    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    if flags.llm {
        nl_draft::run_llm_protocol_draft_and_verify(
            &input_text,
            &flags.workspace,
            &kb,
            flags.provider.as_deref(),
            flags.model.as_deref(),
            flags.out_file.as_deref(),
            flags.append,
        )
    } else {
        nl_draft::run_protocol_draft_and_verify(
            &input_text,
            &flags.workspace,
            &kb,
            flags.out_file.as_deref(),
            flags.append,
        )
    }
}

fn cmd_inspect_tools(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let discovered = if let Some(url) = &flags.url {
        let tools = tool_discovery::inspect_http_mcp_tools(&flags.workspace, url, &flags.headers)?;
        println!("=== agents.lean Discovered Real Tools (HTTP MCP: {url}) ===");
        tools
    } else if !flags.upstream.is_empty() {
        let tools = tool_discovery::inspect_stdio_mcp_tools(&flags.workspace, &flags.upstream)?;
        println!(
            "=== agents.lean Discovered Real Tools (stdio MCP: {}) ===",
            flags.upstream.join(" ")
        );
        tools
    } else {
        let (sources, _fresh, errors) =
            tool_discovery::inspect_all_workspace_mcp_configs(&flags.workspace, true);
        if !sources.is_empty() {
            println!(
                "=== agents.lean Auto-Scanned Workspace MCP Configs ({}) ===",
                flags.workspace.display()
            );
            for s in &sources {
                println!("  [SCAN] {s}");
            }
        } else {
            println!(
                "=== agents.lean Cached Real Agent Tools ({}) ===",
                flags.workspace.display()
            );
        }
        for e in &errors {
            eprintln!("  [WARN] {e}");
        }
        tool_discovery::load_catalog(&flags.workspace)
            .tools
            .into_values()
            .collect()
    };

    if discovered.is_empty() {
        println!("No tools discovered/cached yet.");
        return Ok(());
    }

    for t in &discovered {
        let args_str = if t.arg_keys.is_empty() {
            "()".to_string()
        } else {
            format!("({})", t.arg_keys.join(", "))
        };
        if t.description.is_empty() {
            println!("  - {}{args_str}", t.name);
        } else {
            println!("  - {}{args_str}  -- {}", t.name, t.description);
        }
    }
    println!("\nCached {} tool(s) for workspace '{}'.", discovered.len(), flags.workspace.display());

    if let Ok(kb) = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace) {
        let cat = tool_discovery::load_catalog(&flags.workspace);
        let warns = tool_discovery::check_rules_against_catalog(
            &flags.workspace,
            &kb,
            flags.agents_md.as_deref(),
            &cat,
        );
        if warns.is_empty() {
            println!("[OK  ] AGENTS.md rule check: 0 tool-name mismatches against discovered tools.");
        } else {
            println!("\n[WARN] AGENTS.md tool-name mismatch(es) detected:");
            for w in warns {
                println!("  - {w}");
            }
        }
    }
    Ok(())
}

fn cmd_wrap_mcp(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let rep = tool_discovery::wrap_workspace_mcp_configs(
        &flags.workspace,
        &kb,
        flags.portable,
        flags.write,
        flags.user_scope,
    )?;
    println!("=== agents.lean MCP Auto-Wrapper ===");
    println!("Workspace : {}", flags.workspace.display());
    println!("Mode      : {}\n", if flags.write { "WRITE" } else { "DRY-RUN (pass --write to apply)" });
    for s in &rep.wrapped {
        println!("  [WRAP   ] {s}");
    }
    for s in &rep.already_wrapped {
        println!("  [GUARDED] {s} (already wrapped)");
    }
    for s in &rep.skipped_http {
        println!("  [INFO   ] {s}");
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let resp = protocol::audit_spec(&flags.workspace, &kb, flags.agents_md.as_deref())?;
    let ok = resp["ok"].as_bool().unwrap_or(false);
    let rule_count = resp["rules"].as_array().map(|a| a.len()).unwrap_or(0);
    println!("=== agents.lean Protocol Audit ===");
    println!("Source        : {}", resp["source"].as_str().unwrap_or("?"));
    println!("Policy Hash   : {}", resp["policyHash"].as_str().unwrap_or("?"));
    println!("Expanded Rules: {rule_count}");
    println!("Context Anchor: {}", resp["contextAnchor"].as_bool().unwrap_or(false));
    if let Some(findings) = resp["findings"].as_array() {
        if findings.is_empty() {
            println!("Audit Findings: 0 warnings, 0 errors.");
        } else {
            for f in findings {
                println!(
                    "  [{}] ({}) {}: {}",
                    f["severity"].as_str().unwrap_or("?").to_uppercase(),
                    f["code"].as_str().unwrap_or("?"),
                    f["ruleId"].as_str().unwrap_or(""),
                    f["message"].as_str().unwrap_or("")
                );
            }
        }
    }
    if !ok {
        return Err(format!(
            "protocol rules failed Lean 4 static audit: {}",
            resp["error"].as_str().unwrap_or("see findings above")
        ));
    }

    let cat = tool_discovery::load_catalog(&flags.workspace);
    if !cat.tools.is_empty() {
        let warns = tool_discovery::check_rules_against_catalog(
            &flags.workspace,
            &kb,
            flags.agents_md.as_deref(),
            &cat,
        );
        if warns.is_empty() {
            println!("Tool Match    : OK ({} discovered real agent tool(s))", cat.tools.len());
        } else {
            println!("Tool Match    : WARNING ({} mismatch(es)):", warns.len());
            for w in warns {
                println!("  [WARN] {w}");
            }
        }
    }
    println!("VERDICT       : PASS (all rules verified & ready for O(1) FastState execution)\n");

    let prev = protocol::preview_protocol(&flags.workspace, &kb, flags.agents_md.as_deref())?;
    println!("=== Live Counterexample Preview ===");
    if let Some(previews) = prev["previews"].as_array() {
        for p in previews {
            println!(
                "Rule `{}` [{}]{}",
                p["id"].as_str().unwrap_or("?"),
                p["kind"].as_str().unwrap_or("?"),
                p["message"].as_str().map(|m| format!(" — {m}")).unwrap_or_default()
            );
            if let Some(cases) = p["cases"].as_array() {
                for c in cases {
                    let verdict = if c["verifiedAllow"] == true { "WILL ALLOW" } else { "WILL BLOCK" };
                    println!("  [{verdict}] {}", c["scenario"].as_str().unwrap_or(""));
                }
            }
            println!();
        }
    }
    Ok(())
}

fn cmd_presets(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let mut kernel = KernelClient::spawn_raw(&kb)?;
    let resp = kernel.protocol_presets()?;
    println!("=== agents.lean Presets (`presets:` in ```agent-protocol) ===");
    if let Some(arr) = resp["presets"].as_array() {
        for p in arr {
            println!(
                "  {:<28} -- {}",
                p["id"].as_str().unwrap_or("?"),
                p["summary"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

fn cmd_proxy(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let proto_spec = protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?;
    let eff_observe =
        flags.observe || proto_spec.as_ref().map(|s| s.observe_mode).unwrap_or(false);
    let eff_mode = if eff_observe { "observe" } else { "enforce" };
    let src = proto_spec
        .as_ref()
        .map(|s| s.source.display().to_string())
        .unwrap_or_else(|| "(no ```agent-protocol block)".to_string());
    let proto_ctx = mcp::ProtocolMcpContext {
        workspace: flags.workspace.clone(),
        kernel_bin: kb,
        agents_md: flags.agents_md.clone(),
        session: flags.session.clone(),
        observe: eff_observe,
        agent_id: flags.agent_id.clone(),
        wait_approval_secs: flags.wait_approval_secs,
        os_sandbox: flags.os_sandbox,
    };
    if let Some(url) = flags.upstream_url {
        eprintln!(
            "[agents.lean] Warm HTTP->stdio MCP proxy (mode={eff_mode}) -> {url} | policy={src}"
        );
        mcp::run_stdio_to_http_mcp_proxy(&url, &flags.headers, proto_ctx)
    } else {
        eprintln!("[agents.lean] Warm MCP proxy (mode={eff_mode}) | policy={src}");
        mcp::run_mcp_proxy(&flags.workspace, &flags.upstream, proto_ctx)
    }
}

fn cmd_proxy_http(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let listen_addr = flags
        .listen_addr
        .unwrap_or_else(|| "127.0.0.1:8787".to_string());
    let upstream_url = flags
        .upstream_url
        .ok_or("missing required '--upstream <http://...|https://...>' URL for proxy-http")?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let proto_spec = protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?;
    let eff_observe =
        flags.observe || proto_spec.as_ref().map(|s| s.observe_mode).unwrap_or(false);
    http_mcp::run_http_mcp_proxy(http_mcp::HttpMcpConfig {
        listen_addr,
        upstream_url,
        extra_headers: flags.headers,
        proto_ctx: mcp::ProtocolMcpContext {
            workspace: flags.workspace.clone(),
            kernel_bin: kb,
            agents_md: flags.agents_md.clone(),
            session: flags.session.clone(),
            observe: eff_observe,
            agent_id: flags.agent_id.clone(),
            wait_approval_secs: flags.wait_approval_secs,
            os_sandbox: false,
        },
    })
}

fn cmd_protocol_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    protocol::run_protocol_serve(&flags.workspace, &kb, flags.agents_md.as_deref())
}

fn cmd_exec(args: &[String]) -> i32 {
    let flags = match parse_common_flags(args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("exec flag error: {e}");
            return 2;
        }
    };
    if flags.upstream.is_empty() {
        eprintln!("usage: agents-lean exec [--workspace <DIR>] [--session <ID>] [--os-sandbox] [--observe] -- <CMD...>");
        return 2;
    }

    let joined_cmd = flags
        .upstream
        .iter()
        .map(|arg| {
            if arg.chars().any(char::is_whitespace) {
                if !arg.contains('"') {
                    format!("\"{arg}\"")
                } else if !arg.contains('\'') {
                    format!("'{arg}'")
                } else {
                    arg.clone()
                }
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let kb_opt = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace).ok();
    let proto_spec = match protocol::load_spec(&flags.workspace, flags.agents_md.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[BLOCKED by agents.lean | fail-closed] {e}");
            return 126;
        }
    };
    let is_observe = flags.observe || proto_spec.as_ref().map(|s| s.observe_mode).unwrap_or(false);
    let exec_input = json!({ "command": joined_cmd });
    let exec_id = format!("exec-{}", std::process::id());
    let mut proto_active = false;
    let mut commit_tool = "Bash".to_string();
    let mut commit_input = exec_input.clone();

    if let (Some(kb), Some(spec)) = (&kb_opt, &proto_spec) {
        let safe_cmds = spec.effective_safe_commands();
        let enforce_shell = !spec.allow_raw_shell;
        let (pt, pi) = match hook::classify_shell_for_protocol(
            &joined_cmd,
            &flags.workspace,
            &flags.workspace,
            &safe_cmds,
            enforce_shell,
        ) {
            Ok(pair) => pair,
            Err(reason) if !is_observe => {
                eprintln!("[BLOCKED by agents.lean | safeExecBlocked]\nReason: {reason}");
                return 126;
            }
            Err(reason) => {
                eprintln!("[agents.lean OBSERVE - WOULD BLOCK] {reason}");
                ("Bash".to_string(), exec_input.clone())
            }
        };
        commit_tool = pt.clone();
        commit_input = pi.clone();
        match protocol::pre_check_ex(
            &flags.workspace,
            kb,
            flags.agents_md.as_deref(),
            flags.session.as_deref(),
            &pt,
            &pi,
            protocol::CallContext {
                tool_use_id: Some(&exec_id),
                cwd: None,
                agent_id: flags.agent_id.as_deref(),
                wait_approval_secs: flags.wait_approval_secs,
                now_ts: None,
                observe_mode: is_observe,
            },
        ) {
            Ok(Some(dec)) => {
                proto_active = true;
                if !dec.allow && (dec.hard_deny || !is_observe) {
                    let ids: Vec<&str> = dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                    let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                    eprintln!(
                        "[BLOCKED by agents.lean | checkFast_eq_allowed]\nReason: Protocol rule(s) [{}] not satisfied.\nRepair Hint: {}",
                        ids.join(", "),
                        hints.join("\n")
                    );
                    return 126;
                }
            }
            Ok(None) => {}
            Err(e) if !is_observe => {
                eprintln!("[BLOCKED by agents.lean | fail-closed] {e}");
                return 126;
            }
            Err(_) => {}
        }
    }

    let status = if flags.os_sandbox {
        let protected_paths = proto_spec
            .as_ref()
            .map(protocol::extract_denied_write_paths)
            .unwrap_or_default();
        let proto_st = kb_opt.as_ref().and_then(|kb| {
            protocol::status_summary(
                &flags.workspace,
                kb,
                flags.agents_md.as_deref(),
                flags.session.as_deref(),
            )
            .ok()
        });
        let sb_pol = os_sandbox::derive_policy_from_lean_state(
            &flags.workspace,
            proto_st.as_ref(),
            &protected_paths,
        );
        eprintln!(
            "[agents.lean OS-Sandbox] backend={} | {} | denied_writes={} | network={}",
            os_sandbox::backend_name(),
            sb_pol.reason_summary,
            sb_pol.denied_write_paths.len(),
            if sb_pol.allow_network { "allow" } else { "BLOCKED" }
        );
        match os_sandbox::run_command_sandboxed(&flags.upstream, &flags.workspace, &sb_pol) {
            Ok(st) => st,
            Err(e) => {
                eprintln!("[BLOCKED by agents.lean OS-Sandbox | fail-closed] {e}");
                return 126;
            }
        }
    } else {
        match Command::new(&flags.upstream[0])
            .args(&flags.upstream[1..])
            .current_dir(&flags.workspace)
            .status()
        {
            Ok(st) => st,
            Err(e) => {
                eprintln!("failed to launch '{}': {e}", flags.upstream[0]);
                return 127;
            }
        }
    };

    let code = status.code().unwrap_or(1);
    if proto_active {
        if let Some(kb) = &kb_opt {
            let _ = protocol::post_commit_ex(
                &flags.workspace,
                kb,
                flags.agents_md.as_deref(),
                flags.session.as_deref(),
                &commit_tool,
                &commit_input,
                Some(&json!({"exit_code": code})),
                protocol::CallContext {
                    tool_use_id: Some(&exec_id),
                    cwd: None,
                    agent_id: flags.agent_id.as_deref(),
                    wait_approval_secs: None,
                    now_ts: None,
                    observe_mode: false,
                },
            );
        }
    }
    if code == 0 {
        if let (Some(kb), Some(spec)) = (&kb_opt, &proto_spec) {
            if let Some(matched) =
                protocol::match_verified_protocol_test_command(spec, &joined_cmd, &flags.workspace)
            {
                let _ = protocol::record_host_signal(
                    &flags.workspace,
                    kb,
                    flags.agents_md.as_deref(),
                    flags.session.as_deref(),
                    "test_pass",
                    json!({"command": matched}),
                );
            }
        }
    }
    code
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let resp = protocol::status_summary(
        &flags.workspace,
        &kb,
        flags.agents_md.as_deref(),
        flags.session.as_deref(),
    )?;
    if flags.json_output {
        println!("{}", serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?);
        return Ok(());
    }
    if resp["active"] != true {
        println!("agents.lean status: inactive ({})", resp["message"].as_str().unwrap_or("no ```agent-protocol block"));
        return Ok(());
    }
    let pol_hash = resp["policyHash"].as_str().unwrap_or("?");
    let short_hash = &pol_hash[..12.min(pol_hash.len())];
    let tracked = resp["trackedFiles"].as_array().map(|a| a.len()).unwrap_or(0);
    println!("agents.lean status");
    println!(
        "  Policy  : {} (mode={}, {} rule(s), hash={short_hash})",
        resp["source"].as_str().unwrap_or("?"),
        resp["mode"].as_str().unwrap_or("enforce"),
        resp["ruleCount"].as_u64().unwrap_or(0),
    );
    println!(
        "  Session : {} (seq=#{}, pending={}, tracked_files={tracked})",
        flags.session.as_deref().unwrap_or("default"),
        resp["seq"].as_u64().unwrap_or(0),
        resp["pendingChecks"].as_u64().unwrap_or(0),
    );
    println!("  Log     : {}", resp["log"].as_str().unwrap_or("?"));
    if let Some(arr) = resp["stateSummary"].as_array() {
        if arr.is_empty() {
            println!("  State   : clean (no active obligations, taints, or limits hit)");
        } else {
            println!("  State   :");
            for item in arr {
                if let Some(s) = item.as_str() {
                    println!("    - {s}");
                }
            }
        }
    }
    println!("  (Pass --json for machine-readable output)");
    Ok(())
}

fn cmd_sessions(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let proto_logs = protocol::list_workspace_protocol_logs(&flags.workspace)?;
    let items: Vec<Value> = proto_logs
        .into_iter()
        .map(|(sid, path)| {
            let entries = protocol::read_protocol_entries(&path).map(|v| v.len()).unwrap_or(0);
            json!({
                "session": sid,
                "entries": entries,
                "log": path.display().to_string(),
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "workspace": flags.workspace.display().to_string(),
            "sessions": items,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_watch(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    watch::run_watch_cockpit(
        &flags.workspace,
        &kb,
        flags.agents_md.as_deref(),
        flags.session.as_deref(),
        flags.once,
    )
}

fn cmd_signal(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let sig = flags
        .positional
        .first()
        .ok_or("missing <SIGNAL> name, e.g. 'agents-lean signal test_pass'")?;
    let mut arg_map = serde_json::Map::new();
    for kv in flags.positional.iter().skip(1) {
        if let Some((k, v)) = kv.split_once('=') {
            let val = if v == "true" {
                json!(true)
            } else if v == "false" {
                json!(false)
            } else if let Ok(n) = v.parse::<i64>() {
                json!(n)
            } else {
                json!(v)
            };
            arg_map.insert(k.to_string(), val);
        }
    }
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    match protocol::record_host_signal_ex(
        &flags.workspace,
        &kb,
        flags.agents_md.as_deref(),
        flags.session.as_deref(),
        sig,
        Value::Object(arg_map),
        flags.agent_id.as_deref(),
    )? {
        Some(outcome) => {
            println!("Recorded trusted host signal '$host:{sig}' (seq=#{}).", outcome.seq);
            if let Some(anchor) = outcome.context_anchor {
                println!("{anchor}");
            }
            Ok(())
        }
        None => Err("no ```agent-protocol block found in AGENTS.md".to_string()),
    }
}

fn cmd_spawn(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let parent = flags.parent_session.as_deref().unwrap_or("default");
    let child = flags
        .child_session
        .as_deref()
        .ok_or("missing required '--child <CHILD_ID>'")?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let resp = protocol::spawn_subsession(
        &flags.workspace,
        &kb,
        flags.agents_md.as_deref(),
        parent,
        child,
    )?;
    println!("{}", serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_run_test(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    if flags.upstream.is_empty() {
        return Err("missing test command after '--', e.g. 'agents-lean run-test -- cargo test'".to_string());
    }
    let status = Command::new(&flags.upstream[0])
        .args(&flags.upstream[1..])
        .current_dir(&flags.workspace)
        .status()
        .map_err(|e| format!("failed to launch '{}': {e}", flags.upstream[0]))?;
    if !status.success() {
        return Err(format!("test command failed with status {status}; $host:test_pass NOT recorded"));
    }
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let out = protocol::record_host_signal(
        &flags.workspace,
        &kb,
        flags.agents_md.as_deref(),
        flags.session.as_deref(),
        "test_pass",
        json!({"command": flags.upstream.join(" ")}),
    )?
    .ok_or("no active ```agent-protocol``` spec found")?;
    println!(
        "Recorded trusted '$host:test_pass' (seq=#{}).",
        out.seq
    );
    Ok(())
}

fn cmd_reset(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let res = protocol::reset_session(&flags.workspace, flags.session.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let expected_hash = if flags.any_policy {
        None
    } else {
        protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?.map(|s| s.hash)
    };
    let sig_key = audit::load_signing_key(flags.signing_key_file.as_deref())?;
    if flags.all_sessions {
        let mr = protocol::verify_all_sessions(
            &flags.workspace,
            &kb,
            expected_hash.as_deref(),
            sig_key.as_deref(),
            flags.require_sig,
        )?;
        println!("=== agents.lean Multi-Agent Cross-Session Replay ===");
        println!("Workspace      : {}", flags.workspace.display());
        println!("Sessions       : {} verified", mr.sessions.len());
        println!("Total checks   : {} (allowed {}, blocked {})", mr.total_checks, mr.total_allowed, mr.total_blocked);
        if mr.total_observed_would_block > 0 {
            println!(
                "Observe mode   : switching to 'mode: enforce' would block {} action(s)",
                mr.total_observed_would_block
            );
        }
        println!("VERDICT        : PASS (all sessions reproduced by Lean 4)");
        return Ok(());
    }
    let log = match &flags.audit_log {
        Some(p) => p.clone(),
        None => protocol::log_path(&flags.workspace, flags.session.as_deref())?,
    };
    let r = protocol::verify_log_full(
        &log,
        &kb,
        expected_hash.as_deref(),
        sig_key.as_deref(),
        flags.require_sig,
    )?;
    println!("=== agents.lean Protocol Replay ===");
    println!("Log            : {}", log.display());
    println!("Entries        : {}", r.entries);
    println!("Checks         : {} (allowed {}, blocked {})", r.checks, r.allowed, r.blocked);
    if r.observed_would_block > 0 {
        println!(
            "Observe mode   : switching to 'mode: enforce' would block {} action(s)",
            r.observed_would_block
        );
    }
    println!("Committed calls: {} ({} failed)", r.commits, r.failed_commits);
    println!("Host signals   : {}", r.signals);
    for (id, n) in &r.blocks_per_rule {
        println!("  rule {id:<28} blocked {n}x");
    }
    println!("SHA-256 head   : {}", r.final_hash);
    if !r.timeline.is_empty() {
        println!("\nTimeline:");
        for line in &r.timeline {
            println!("  {line}");
        }
    }
    println!("\nVERDICT        : PASS (hash chain intact; every decision reproduced by Lean 4)");
    Ok(())
}

fn cmd_report(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let out_resolved = flags.out_file.as_ref().map(|p| {
        if p.is_absolute() {
            p.clone()
        } else {
            flags.workspace.join(p)
        }
    });
    let rendered = if flags.all_sessions {
        let expected_hash = if flags.any_policy {
            None
        } else {
            protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?.map(|s| s.hash)
        };
        let sig_key = audit::load_signing_key(flags.signing_key_file.as_deref())?;
        protocol::generate_all_sessions_report(
            &flags.workspace,
            &kb,
            expected_hash.as_deref(),
            sig_key.as_deref(),
            flags.require_sig,
            &flags.format,
            out_resolved.as_deref(),
        )?
    } else {
        let log = match &flags.audit_log {
            Some(p) => p.clone(),
            None => protocol::log_path(&flags.workspace, flags.session.as_deref())?,
        };
        protocol::generate_report(&log, &kb, &flags.format, out_resolved.as_deref())?
    };
    if let Some(p) = &out_resolved {
        println!(
            "Generated Lean-4 verified Compliance Certificate ({}) -> {}",
            flags.format,
            p.display()
        );
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let (path, fp) = audit::generate_signing_key_file(flags.out_file.as_deref(), flags.force)?;
    println!("Generated host signing key: {} (mode 0600, sha256:{fp})", path.display());
    Ok(())
}

fn cmd_simulate(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let trace_raw = flags
        .trace_file
        .as_ref()
        .ok_or("missing required '--trace <SCENARIO.json>'")?;
    let trace_path = if trace_raw.is_absolute() {
        trace_raw.clone()
    } else {
        flags.workspace.join(trace_raw)
    };
    let spec = protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?
        .ok_or("no ```agent-protocol block found in AGENTS.md")?;
    sim::run_protocol_simulate(&trace_path, &flags.workspace, &kb, &spec)
}

fn cmd_repl(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let spec = protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?
        .ok_or("no ```agent-protocol block found in AGENTS.md")?;
    sim::run_protocol_repl(&flags.workspace, &kb, &spec)
}

fn cmd_policy_diff(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let base = flags.base_file.as_ref().ok_or("missing required '--base <OLD.md>'")?;
    let head = flags.head_file.as_ref().ok_or("missing required '--head <NEW.md>'")?;
    let diff = policy_diff::run_policy_diff(&flags.workspace, &kb, base, head)?;
    println!("=== agents.lean Monotonic Policy Regression Check ===");
    for h in &diff.hardenings {
        println!("[HARDENED  ] ({}) {}", h.category, h.detail);
    }
    for r in &diff.regressions {
        println!("[REGRESSION] ({}) {}", r.category, r.detail);
    }
    if diff.regressions.is_empty() {
        println!("\nVERDICT: PASS (0 regressions, {} hardening(s))", diff.hardenings.len());
        Ok(())
    } else {
        Err(format!("policy-diff FAILED: {} regression(s)", diff.regressions.len()))
    }
}

fn cmd_suggest_rules(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let log = match &flags.audit_log {
        Some(p) => p.clone(),
        None => protocol::log_path(&flags.workspace, flags.session.as_deref())?,
    };
    let resp = protocol::suggest_rules(&log)?;
    println!("{}", resp["snippet"].as_str().unwrap_or(""));
    Ok(())
}

fn cmd_anchor_git(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let kb = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)?;
    let log = match &flags.audit_log {
        Some(p) => p.clone(),
        None => protocol::log_path(&flags.workspace, flags.session.as_deref())?,
    };
    let sig_key = audit::load_signing_key(flags.signing_key_file.as_deref())?;
    let resp = protocol::anchor_git_full(
        &log,
        &kb,
        flags.verify_trailer.as_deref(),
        sig_key.as_deref(),
        flags.require_sig,
    )?;
    if flags.verify_trailer.is_some() {
        println!("VERDICT: PASS (chainHead={})", resp["chainHead"].as_str().unwrap_or("?"));
    } else {
        println!("{}", resp["trailers"].as_str().unwrap_or(""));
    }
    Ok(())
}

fn cmd_sandbox_profile(args: &[String]) -> Result<(), String> {
    let flags = parse_common_flags(args)?;
    let proto_spec = protocol::load_spec(&flags.workspace, flags.agents_md.as_deref())?;
    let protected_paths = proto_spec
        .as_ref()
        .map(protocol::extract_denied_write_paths)
        .unwrap_or_default();
    let proto_st = resolve_kernel_binary(flags.kernel.as_deref(), &flags.workspace)
        .ok()
        .and_then(|kb| {
            protocol::status_summary(
                &flags.workspace,
                &kb,
                flags.agents_md.as_deref(),
                flags.session.as_deref(),
            )
            .ok()
        });
    let pol = os_sandbox::derive_policy_from_lean_state(
        &flags.workspace,
        proto_st.as_ref(),
        &protected_paths,
    );
    println!("=== agents.lean Live OS Sandbox Profile ===");
    println!("Backend         : {}", os_sandbox::backend_name());
    println!("Workspace Root  : {}", pol.workspace_root.display());
    println!("Derived State   : {}", pol.reason_summary);
    println!("Denied Writes   : {} protected path(s)", pol.denied_write_paths.len());
    println!("Outbound Network: {}", if pol.allow_network { "ALLOW" } else { "DENY (secret-tainted)" });
    println!("\n--- Seatbelt SBPL Profile ---\n{}", os_sandbox::render_macos_sbpl(&pol)?);
    Ok(())
}
