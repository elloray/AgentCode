//! Page IDs returned by Chrome are stable. Playwright's tab indices can move.
//! Store observations on commits so rebuilding and offline replay use the same transitions.
use super::Channel;
use crate::kernel_client::KernelClient;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Family {
    Chrome,
    Playwright,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Observation {
    pages: Option<Vec<u64>>,
    selected: Option<u64>,
    claimed: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Ledger {
    family: Option<Family>,
    live: BTreeSet<u64>,
    owned: BTreeSet<u64>,
    // A Chrome ID that disappeared is never evidence for a new tab.
    retired: BTreeSet<u64>,
    focus: Option<u64>,
}

fn lifecycle(name: &str) -> Option<Family> {
    match name {
        "new_page" | "list_pages" | "close_page" | "select_page" => Some(Family::Chrome),
        "browser_tabs" | "browser_new_tab" | "browser_close_tab" | "browser_select_tab" => {
            Some(Family::Playwright)
        }
        _ => None,
    }
}

fn list_name(family: Family) -> &'static str {
    match family {
        Family::Chrome => "list_pages",
        Family::Playwright => "browser_tabs(action=list)",
    }
}

fn id(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| "an unsigned numeric pageId".to_owned())
}

impl Observation {
    fn insert_pages(&mut self, mut ids: Vec<u64>, selected: Option<u64>) -> Result<(), String> {
        ids.sort_unstable();
        if ids.windows(2).any(|p| p[0] == p[1])
            || self.pages.as_ref().is_some_and(|p| p != &ids)
            || selected
                .is_some_and(|n| !ids.contains(&n) || self.selected.is_some_and(|old| n != old))
        {
            return Err("unambiguous page inventory".into());
        }
        self.pages = Some(ids);
        self.selected = selected.or(self.selected);
        Ok(())
    }

    fn parse(family: Family, raw: &Value) -> Result<Self, String> {
        let v = raw.get("result").unwrap_or(raw);
        let mut obs = Self::default();
        for body in [v, &v["structuredContent"]] {
            if let Some(value) = body.get("pageId") {
                let claimed = id(value)?;
                if obs
                    .claimed
                    .replace(claimed)
                    .is_some_and(|old| old != claimed)
                {
                    return Err("consistent pageId".into());
                }
            }
            for pages in [body.get("pages"), body.get("tabs")].into_iter().flatten() {
                let mut ids = Vec::new();
                let mut selected = None;
                for page in pages.as_array().ok_or("page array")? {
                    if ["selected", "current"]
                        .iter()
                        .any(|k| page.get(*k).is_some_and(|v| !v.is_boolean()))
                        || page
                            .get("current")
                            .zip(page.get("selected"))
                            .is_some_and(|(a, b)| a != b)
                    {
                        return Err("unambiguous boolean tab selection".into());
                    }
                    let n = match family {
                        Family::Chrome => id(&page["id"])?,
                        Family::Playwright => id(page.get("index").unwrap_or(&page["id"]))?,
                    };
                    if (page["selected"] == true || page["current"] == true)
                        && selected.replace(n).is_some()
                    {
                        return Err("one selected tab".into());
                    }
                    ids.push(n);
                }
                obs.insert_pages(ids, selected)?;
            }
        }
        if let Some(chunks) = v.get("content").unwrap_or(v).as_array() {
            for text in chunks.iter().filter_map(|chunk| chunk["text"].as_str()) {
                let header = if family == Family::Chrome {
                    "## Pages"
                } else {
                    "### Open tabs"
                };
                let mut lines = text.lines();
                if !lines.any(|s| s.trim() == header) {
                    continue;
                }
                let mut selected = None;
                let mut ids = Vec::new();
                for line in lines
                    .take_while(|l| !l.starts_with("##"))
                    .filter(|l| !l.trim().is_empty())
                {
                    let row = line.trim();
                    let row = if family == Family::Chrome {
                        row
                    } else {
                        row.strip_prefix("- ").ok_or("Playwright tab row")?
                    };
                    let (key, details) = row.split_once(": ").ok_or("page inventory row")?;
                    let n = key.parse().map_err(|_| "numeric page ID")?;
                    let active = if family == Family::Chrome {
                        details.ends_with("[selected]")
                    } else {
                        details.starts_with("(current)")
                    };
                    if active && selected.replace(n).is_some() {
                        return Err("one selected tab".into());
                    }
                    ids.push(n);
                }
                obs.insert_pages(ids, selected)?;
            }
        }
        Ok(obs)
    }
}

impl Ledger {
    pub(super) fn has_owned_tabs(&self) -> bool {
        !self.owned.is_empty()
    }

    pub(super) fn denial<'a>(
        &self,
        call: &Value,
        mut pending: impl Iterator<Item = &'a Value>,
        strict: bool,
    ) -> Option<String> {
        let tool = call["tool"].as_str()?;
        let args = &call["args"];
        let family = lifecycle(tool);
        let browser_action = family.is_some()
            || tool.starts_with("browser_")
            || args.get("pageId").is_some()
            || matches!(
                tool,
                "navigate_page"
                    | "take_snapshot"
                    | "take_screenshot"
                    | "click"
                    | "fill"
                    | "press_key"
                    | "evaluate_script"
            );
        if !browser_action {
            return None;
        }
        if pending.any(|p| lifecycle(p["tool"].as_str().unwrap_or("")).is_some()) {
            return Some("Wait for the pending page inventory operation".into());
        }
        let inferred = family.or_else(|| {
            if tool.starts_with("browser_") {
                Some(Family::Playwright)
            } else if matches!(
                tool,
                "navigate_page"
                    | "take_snapshot"
                    | "take_screenshot"
                    | "click"
                    | "fill"
                    | "press_key"
                    | "evaluate_script"
            ) {
                Some(Family::Chrome)
            } else {
                None
            }
        });
        if self
            .family
            .zip(inferred)
            .is_some_and(|(prev, requested)| prev != requested)
        {
            return Some("Use a separate session for each browser adapter".into());
        }
        if let Some(f) = family {
            if !matches!(tool, "list_pages" | "browser_tabs") && self.family.is_none() {
                return Some(format!(
                    "Run {} before {tool} to establish page ownership",
                    list_name(f)
                ));
            }
            if matches!(tool, "new_page" | "browser_new_tab") && args.get("pageId").is_some() {
                return Some("Only the browser may assign a new tab ID".into());
            }
            if matches!(
                tool,
                "select_page" | "close_page" | "browser_close_tab" | "browser_select_tab"
            ) {
                let Some(n) = args["pageId"].as_u64().filter(|n| self.owned.contains(n)) else {
                    return Some("Select or close an open tab owned by this session".into());
                };
                if tool == "browser_close_tab" && self.live.last() != Some(&n) {
                    return Some(
                        "Close Playwright tabs newest first to avoid shifting live indices".into(),
                    );
                }
            }
        } else if self.family.is_some() && strict {
            if let Some(page) = args.get("pageId") {
                if !page.as_u64().is_some_and(|n| self.owned.contains(&n)) {
                    return Some("Target an open tab owned by this session".into());
                }
            } else if !self.focus.is_some_and(|n| self.owned.contains(&n)) {
                return Some("Select your own active tab first".into());
            }
        }
        None
    }

    /// The caller applies the next ledger only after the receipt succeeds.
    pub(super) fn prepare(
        &self,
        kernel: &mut KernelClient,
        call: &Value,
        channel: Channel,
        response: Option<&Value>,
        out: &mut Map<String, Value>,
    ) -> Result<Option<(Self, Observation)>, String> {
        let name = call["tool"].as_str().unwrap_or("");
        let Some(family) = lifecycle(name) else {
            return Ok(None);
        };
        let obs = Observation::parse(family, response.ok_or("browser response")?)?;
        let mut next = self.clone();
        if let Some(n) = next.apply(kernel, call, channel, &obs)? {
            out.insert("pageId".into(), json!(n));
        }
        Ok(Some((next, obs)))
    }

    fn apply(
        &mut self,
        kernel: &mut KernelClient,
        call: &Value,
        channel: Channel,
        obs: &Observation,
    ) -> Result<Option<u64>, String> {
        let tool = call["tool"].as_str().ok_or("tool")?;
        let family = lifecycle(tool).ok_or("unexpected page observation")?;
        let listed = obs
            .pages
            .as_ref()
            .map(|pages| pages.iter().copied().collect::<BTreeSet<_>>());
        if listed.as_ref().is_some_and(|ids| {
            ids.len() != obs.pages.as_ref().map_or(0, Vec::len)
                || obs.selected.is_some_and(|n| !ids.contains(&n))
                || (family == Family::Playwright && !ids.iter().copied().eq(0..ids.len() as u64))
        }) {
            return Err("distinct page IDs or contiguous Playwright indices".into());
        }
        if self.family.is_some_and(|f| f != family) {
            return Err("same browser adapter".into());
        }
        if matches!(tool, "list_pages" | "browser_tabs") {
            let ids = listed.ok_or("complete browser inventory")?;
            if !self.owned.is_subset(&ids)
                || (family == Family::Playwright && !self.owned.is_empty() && ids != self.live)
            {
                return Err("consistent list of previously owned tabs".into());
            }
            if family == Family::Chrome {
                self.retired.extend(self.live.difference(&ids).copied());
            }
            self.live = ids;
            self.family = Some(family);
            self.focus = obs.selected;
            return Ok(None);
        }
        if self.family.is_none() {
            return Err(format!("initial {}", list_name(family)));
        }
        // SDK adapters can return an authoritative stable ID. A tab index or
        // text scraped from a response is never accepted as a standalone ID.
        let stable_delta =
            family == Family::Chrome && matches!(channel, Channel::Sdk | Channel::Direct);
        match tool {
            "new_page" | "browser_new_tab" => {
                let new_id = if let Some(ids) = listed {
                    if !self.live.is_subset(&ids) || ids.len() != self.live.len() + 1 {
                        return Err("one new pageId without removals".into());
                    }
                    *ids.difference(&self.live).next().ok_or("new pageId")?
                } else if stable_delta {
                    obs.claimed.ok_or("pageId")?
                } else {
                    return Err(format!(
                        "complete {} after opening a tab",
                        list_name(family)
                    ));
                };
                if self.live.contains(&new_id)
                    || self.retired.contains(&new_id)
                    || obs.claimed.is_some_and(|n| n != new_id)
                {
                    return Err("fresh, matching pageId".into());
                }
                let foreground = call["args"]["background"] != true;
                if foreground && obs.selected.is_some_and(|n| n != new_id) {
                    return Err("new page selected in foreground".into());
                }
                kernel.confirm_page_open(&json!({
                    "cmd":"protocolPageOpen", "initialized": self.family.is_some(),
                    "stableDelta":stable_delta, "live":self.live, "retired":self.retired,
                    "listed":obs.pages, "claimed":obs.claimed, "page":new_id
                }))?;
                self.live.insert(new_id);
                self.owned.insert(new_id);
                if foreground {
                    self.focus = Some(new_id)
                } else if obs.selected.is_some() {
                    self.focus = obs.selected
                }
                Ok(Some(new_id))
            }
            "close_page" | "browser_close_tab" | "select_page" | "browser_select_tab" => {
                let n = id(&call["args"]["pageId"])?;
                if !self.owned.contains(&n) || obs.claimed.is_some_and(|p| p != n) {
                    return Err("matching owned pageId".into());
                }
                if matches!(tool, "close_page" | "browser_close_tab") {
                    if family == Family::Playwright && self.live.last() != Some(&n) {
                        return Err("stable remaining indices".into());
                    }
                    self.live.remove(&n);
                    self.owned.remove(&n);
                    if family == Family::Chrome {
                        self.retired.insert(n);
                    }
                    self.focus = obs.selected;
                    if listed.is_none() && !stable_delta {
                        return Err("page closure inventory".into());
                    }
                } else {
                    if obs.selected.is_some_and(|p| p != n) {
                        return Err("selected pageId".into());
                    }
                    self.focus = Some(n);
                }
                if listed.is_some_and(|ids| ids != self.live) {
                    return Err("expected remaining inventory".into());
                }
                Ok(None)
            }
            _ => Err("unknown page operation".into()),
        }
    }

    pub(super) fn replay(
        &mut self,
        kernel: &mut KernelClient,
        entry: &Value,
        channel: Channel,
    ) -> Result<(), String> {
        let event = &entry["event"];
        let call = &event["call"];
        if event["ok"] == true && lifecycle(call["tool"].as_str().unwrap_or("")).is_some() {
            let obs: Observation = serde_json::from_value(entry["pageObservation"].clone())
                .map_err(|_| "Missing page observation")?;
            if self
                .apply(kernel, call, channel, &obs)?
                .is_some_and(|n| event["out"]["pageId"] != n)
            {
                return Err("Page ownership disagrees with receipt".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn chrome_inventory(response: &Value) -> Option<Vec<u64>> {
    Observation::parse(Family::Chrome, response).ok()?.pages
}
