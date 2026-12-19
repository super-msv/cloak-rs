//! A page as the model reads it: its accessibility tree (what a screen
//! reader would announce), one line per thing, indented by nesting.
//! Things that can be clicked or typed into get a reference (`e7`) that
//! `browser_click` and `browser_type` take.

use std::collections::HashMap;

use serde_json::Value;

/// Roles that can be clicked or typed into: they get a reference.
const ACTIONABLE: &[&str] = &[
    "button",
    "link",
    "textbox",
    "searchbox",
    "checkbox",
    "radio",
    "combobox",
    "listbox",
    "option",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "tab",
    "switch",
    "slider",
    "spinbutton",
    "treeitem",
];

/// Roles that only hold others: left out, their children moved up.
const TRANSPARENT: &[&str] = &[
    "generic",
    "none",
    "presentation",
    "group",
    "LineBreak",
    "InlineTextBox",
    "RootWebArea",
    "WebArea",
    "section",
    "Section",
    "paragraph",
    "div",
];

/// The snapshot: its text, and what each reference points at (the
/// node's backend id in the page).
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    /// One line per node.
    pub text: String,
    /// `e7` -> backend node id.
    pub refs: HashMap<String, i64>,
    /// Lines left out past the limit.
    pub cut: usize,
}

fn value_str(node: &Value, field: &str) -> String {
    match node.get(field).and_then(|v| v.get("value")) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Collapses runs of white space, and cuts to `n` characters.
fn tidy(s: &str, n: usize) -> String {
    let mut out = String::new();
    for w in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    if out.chars().count() > n {
        out = out.chars().take(n).collect::<String>() + "…";
    }
    out
}

/// Builds the snapshot from `Accessibility.getFullAXTree`'s `nodes`, at
/// most `max_lines` lines.
pub fn build(nodes: &[Value], max_lines: usize) -> Snapshot {
    let by_id: HashMap<&str, &Value> = nodes
        .iter()
        .filter_map(|n| Some((n.get("nodeId")?.as_str()?, n)))
        .collect();
    let Some(root) = nodes.iter().find(|n| n.get("parentId").is_none()) else {
        return Snapshot::default();
    };
    let mut snap = Snapshot::default();
    let mut lines = Vec::new();
    // Depth-first, children in order; (node, depth).
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    let mut seen = 0usize;
    while let Some((node, depth)) = stack.pop() {
        seen += 1;
        if seen > 200_000 {
            break;
        }
        let ignored = node
            .get("ignored")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let role = value_str(node, "role");
        let name = tidy(&value_str(node, "name"), 160);
        let mut child_depth = depth;
        let shown = !ignored
            && !(TRANSPARENT.contains(&role.as_str()) && name.is_empty())
            && !(role == "StaticText" && name.is_empty());
        if shown && role != "RootWebArea" {
            if lines.len() >= max_lines {
                snap.cut += 1;
            } else {
                lines.push(line(node, &role, &name, depth, &mut snap));
            }
            child_depth = depth + 1;
        }
        // StaticText's children (InlineTextBox) repeat it.
        if role == "StaticText" {
            continue;
        }
        let kids: Vec<&Value> = node
            .get("childIds")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|id| by_id.get(id).copied())
                    .collect()
            })
            .unwrap_or_default();
        for k in kids.into_iter().rev() {
            stack.push((k, child_depth));
        }
    }
    snap.text = lines.join("\n");
    if snap.cut > 0 {
        snap.text
            .push_str(&format!("\n[... {} more lines not shown ...]", snap.cut));
    }
    snap
}

fn line(node: &Value, role: &str, name: &str, depth: usize, snap: &mut Snapshot) -> String {
    let indent = "  ".repeat(depth.min(12));
    if role == "StaticText" {
        return format!("{indent}- text: {name}");
    }
    let mut s = format!("{indent}- {role}");
    if !name.is_empty() {
        s.push_str(&format!(" \"{}\"", name.replace('"', "'")));
    }
    let value = tidy(&value_str(node, "value"), 120);
    if !value.is_empty() && value != name {
        s.push_str(&format!(" value=\"{}\"", value.replace('"', "'")));
    }
    for p in node
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let pname = p.get("name").and_then(Value::as_str).unwrap_or("");
        let pv = p.get("value").and_then(|v| v.get("value"));
        match (pname, pv) {
            ("level", Some(v)) => s.push_str(&format!(" [level={v}]")),
            ("checked", Some(Value::String(v))) if v != "false" => s.push_str(" [checked]"),
            ("checked", Some(Value::Bool(true))) => s.push_str(" [checked]"),
            ("disabled", Some(Value::Bool(true))) => s.push_str(" [disabled]"),
            ("expanded", Some(Value::Bool(b))) => {
                s.push_str(if *b { " [expanded]" } else { " [collapsed]" })
            }
            _ => {}
        }
    }
    if ACTIONABLE.contains(&role)
        && let Some(id) = node.get("backendDOMNodeId").and_then(Value::as_i64)
    {
        let r = format!("e{}", snap.refs.len() + 1);
        s.push_str(&format!(" [ref={r}]"));
        snap.refs.insert(r, id);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(id: &str, parent: Option<&str>, role: &str, name: &str, kids: &[&str]) -> Value {
        let mut n = json!({
            "nodeId": id,
            "ignored": false,
            "role": {"type": "role", "value": role},
            "name": {"type": "computedString", "value": name},
            "childIds": kids,
            "backendDOMNodeId": id.parse::<i64>().unwrap() + 100,
        });
        if let Some(p) = parent {
            n["parentId"] = json!(p);
        }
        n
    }

    #[test]
    fn tree_with_refs() {
        let mut heading = node("2", Some("1"), "heading", "Welcome", &[]);
        heading["properties"] =
            json!([{"name": "level", "value": {"type": "integer", "value": 1}}]);
        let mut input = node("5", Some("3"), "textbox", "Search", &[]);
        input["value"] = json!({"type": "string", "value": "rust"});
        let nodes = vec![
            node("1", None, "RootWebArea", "Page", &["2", "3", "6"]),
            heading,
            node("3", Some("1"), "generic", "", &["4", "5"]),
            node("4", Some("3"), "link", "Docs  \n here", &[]),
            input,
            node("6", Some("1"), "StaticText", "Plain words", &["7"]),
            node("7", Some("6"), "InlineTextBox", "Plain words", &[]),
        ];
        let s = build(&nodes, 100);
        assert_eq!(
            s.text,
            "- heading \"Welcome\" [level=1]\n\
             - link \"Docs here\" [ref=e1]\n\
             - textbox \"Search\" value=\"rust\" [ref=e2]\n\
             - text: Plain words"
        );
        assert_eq!(s.refs["e1"], 104);
        assert_eq!(s.refs["e2"], 105);
    }

    #[test]
    fn long_pages_are_cut() {
        let ids: Vec<String> = (2..60).map(|i| i.to_string()).collect();
        let kid_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let mut nodes = vec![node("1", None, "RootWebArea", "", &kid_refs)];
        for id in &ids {
            nodes.push(node(id, Some("1"), "button", &format!("b{id}"), &[]));
        }
        let s = build(&nodes, 10);
        assert_eq!(s.cut, 48);
        assert!(s.text.ends_with("[... 48 more lines not shown ...]"));
        assert_eq!(s.refs.len(), 10);
    }
}
