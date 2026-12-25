//! Guard the raw JSON → Lean scalar boundary even for open tool inventories.
//! Keep omitted fields distinct from supplied values that have no scalar
//! representation. Check only fields used for this tool by the policy.
use super::{Map, ProtocolSpec, Value};
use std::collections::BTreeMap;

fn glob(pattern: &str, name: &str) -> bool {
    let Some((first, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(mut tail) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts = rest.split('*').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return tail.ends_with(part);
        }
        let Some((_, next)) = tail.split_once(part) else {
            return false;
        };
        tail = next;
    }
    true
}

fn applies(pattern: &Value, name: &str) -> bool {
    pattern
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| {
            tools.is_empty()
                || tools
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| glob(p, name))
        })
}

fn patterns<'a>(node: &'a Value, tool: &str, visit: &mut impl FnMut(&'a Value)) {
    match node {
        Value::Object(m) if m.contains_key("tools") => {
            if applies(node, tool) {
                visit(&node["pred"])
            }
        }
        Value::Object(m) => m.values().for_each(|v| patterns(v, tool, visit)),
        Value::Array(a) => a.iter().for_each(|v| patterns(v, tool, visit)),
        _ => {}
    }
}

pub(super) fn covers_read(rule: &Value) -> bool {
    covers(rule, "Read")
}

pub(super) fn covers(rule: &Value, tool: &str) -> bool {
    let mut found = false;
    patterns(rule, tool, &mut |_| found = true);
    found
}

// Collect the union of possible scalar kinds, e.g. for an explicitly
// mixed integer/string ID. A bare existence or binding test is untyped.
const NUMBER: u8 = 1;
const TEXT: u8 = 2;
const BOOLEAN: u8 = 4;
fn kind(v: &Value) -> u8 {
    if v.is_i64() || v.is_u64() {
        NUMBER
    } else if v.is_string() {
        TEXT
    } else if v.is_boolean() {
        BOOLEAN
    } else {
        0
    }
}
type Fields<'a> = BTreeMap<&'a str, u8>;

fn collect<'a>(field: &'a Value, from: &str, types: u8, out: &mut Fields<'a>) {
    if field["from"] == from
        && let Some(key) = field["key"].as_str()
    {
        *out.entry(key).or_default() |= types;
    } else if let Some(fields) = field["fields"].as_array() {
        for f in fields {
            collect(f, from, types, out);
        }
    }
}

fn predicate<'a>(p: &'a Value, from: &str, out: &mut Fields<'a>) {
    if let Some(atom) = p.get("atom") {
        let mut types = kind(&atom["val"]);
        if let Some(values) = atom["vals"].as_array() {
            for value in values {
                types |= kind(value)
            }
        }
        collect(&atom["field"], from, types, out);
    }
    for k in ["a", "b"] {
        if let Some(v) = p.get(k) {
            predicate(v, from, out);
        }
    }
}

fn fields<'a>(rules: &'a [Value], tool: &str, from: &str) -> Fields<'a> {
    let mut out = Fields::new();
    for r in rules {
        patterns(r, tool, &mut |p| predicate(p, from, &mut out));
        let b = &r["bind"];
        if applies(&r["need"], tool) || applies(&r["trigger"], tool) {
            collect(&b["earlierField"], from, 0, &mut out);
        }
        if ["invalidatedBy", "clearedBy", "fulfill"]
            .iter()
            .any(|key| applies(&r[*key], tool))
        {
            collect(&b["invalidateField"], from, 0, &mut out);
        }
        if from == "arg" && (applies(&r["target"], tool) || applies(&r["forbidden"], tool)) {
            for k in [
                &b["targetArg"],
                &r["limitMode"]["argKey"],
                &r["limitMode"]["scopeKey"],
            ] {
                if let Some(key) = k.as_str() {
                    out.entry(key).or_default();
                }
            }
            if let Some(keys) = b["targetFields"].as_array() {
                for key in keys.iter().filter_map(Value::as_str) {
                    out.entry(key).or_default();
                }
            }
        }
    }
    out
}

/// Non-object prefixes, literal dotted names and non-scalar leaves must
/// never turn into absent policy fields.
fn supplied<'a>(mut value: &'a Value, mut path: &str) -> Result<Option<&'a Value>, ()> {
    loop {
        let map = value.as_object().ok_or(())?;
        if path.contains('.')
            && map.keys().any(|k| {
                k.contains('.')
                    && (k == path
                        || path
                            .strip_prefix(k)
                            .is_some_and(|suffix| suffix.starts_with('.')))
            })
        {
            return Err(());
        }
        let (part, rest) = path.split_once('.').unwrap_or((path, ""));
        let Some(v) = map.get(part) else {
            return Ok(None);
        };
        if rest.is_empty() {
            return if kind(v) == 0 { Err(()) } else { Ok(Some(v)) };
        }
        value = v;
        path = rest;
    }
}

pub(super) fn error(
    spec: &ProtocolSpec,
    tool: &str,
    from: &str,
    raw: &Value,
    projected: &Map<String, Value>,
) -> Option<String> {
    let output = from == "out";
    for (key, types) in fields(&spec.raw_rules, tool, from) {
        let actual = projected.get(key);
        let reason = || {
            format!(
                "Unrepresentable, conflicting or wrong-type policy field {from}.{key} for {tool}"
            )
        };
        if actual.is_some_and(|a| kind(a) == 0 || (types != 0 && types & kind(a) == 0)) {
            return Some(reason());
        }
        let mut direct = false;
        for body in std::iter::once(raw).chain(raw.get("structuredContent").filter(|_| output)) {
            if !body.is_object() {
                continue;
            }
            match supplied(body, key) {
                Err(()) => return Some(reason()),
                Ok(Some(v)) if actual.is_none() || (output && actual != Some(v)) => {
                    return Some(reason());
                }
                Ok(Some(_)) => direct = true,
                Ok(None) => {}
            }
        }
        // Narrative JSON is not an implicit business receipt. Explicit
        // extractors remain available for trusted, text-only adapters.
        if output
            && !direct
            && actual.is_some()
            && raw.get("content").is_some()
            && !matches!(
                (tool, key),
                ("Read", "metadata_only") | ("new_page" | "browser_new_tab", "pageId")
            )
            && !spec
                .adapter
                .effective_extractors()
                .iter()
                .any(|e| (e.tool == tool || e.tool == "*") && e.out == key)
        {
            return Some(reason());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_of_multi_star_patterns() {
        for (pat, expected) in [
            ("*", true),
            ("R*d", true),
            ("*e*a*", true),
            ("R**a*d", true),
            ("Re*ead", false),
            ("R*a*e*d", false),
            ("Edit", false),
        ] {
            assert_eq!(glob(pat, "Read"), expected, "{pat}");
        }
    }
}
