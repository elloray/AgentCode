//! Policy strings from office routing, dependency review and file checks.
use crate::protocol::compile_protocol_md;
use serde_json::{Value, json};
use std::path::Path;

fn predicate(text: &str) -> Result<Value, String> {
    let source = format!("```agent-protocol\n- id: route\n  deny: submit\n  when: {text}\n```\n");
    let ws = std::env::current_dir().unwrap();
    let policy = compile_protocol_md(&source, &ws, Path::new("AGENT-PROTOCOL.md"))?.unwrap();
    Ok(policy.raw_rules[0]["target"]["pred"].clone())
}

#[test]
fn list_entries_preserve_commas_and_quotes() {
    let p = predicate(
        r#"arg.unit in ["华南, 亚太","Sales in China", "R&D \"A\" #1", "O'Brien", 7, false]"#,
    )
    .unwrap();
    assert_eq!(
        p["atom"]["vals"],
        json!([
            "华南, 亚太",
            "Sales in China",
            "R&D \"A\" #1",
            "O'Brien",
            7,
            false
        ])
    );
}

#[test]
fn operator_text_is_data() {
    let p = predicate(r#"arg.title == "One in Two contains three" and arg.rev == 2"#).unwrap();
    assert_eq!(p["kind"], "and");
    assert_eq!(p["a"]["atom"]["field"]["key"], "title");
    assert_eq!(p["a"]["atom"]["op"], "eq");
    assert_eq!(p["a"]["atom"]["val"], "One in Two contains three");
    let q = predicate(r#"arg.title == "R&D \"A and B\" or C" # comment"#).unwrap();
    assert_eq!(q["atom"]["val"], "R&D \"A and B\" or C");
    assert_eq!(
        predicate("arg.title == 'A and B'").unwrap()["atom"]["val"],
        "A and B"
    );
}

#[test]
fn malformed_predicates_cannot_become_ineffective_literals() {
    for s in [
        r#"arg.unit in ["a",, "b"]"#,
        "arg.unit in []",
        "arg.unit in [x,]",
        "arg.unit in [x",
        "arg.unit in x]",
        "arg.unit in [1,[2]]",
        "arg.unit == \"unclosed",
        "arg.unit == 'unclosed",
        "arg.unit == value)",
        r#"arg.unit == "x" junk"#,
        "arg.tenant..key == 1",
        "arg.unit == x == y",
        "arg.unit != ]",
        "arg.unit == 18446744073709551616",
    ] {
        assert!(predicate(s).is_err(), "unexpectedly accepted {s}");
    }
}
