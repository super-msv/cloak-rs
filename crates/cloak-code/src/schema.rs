//! Structured output for `-p --json-schema`: finding the JSON in an
//! answer, and checking it against a JSON Schema.
//!
//! The checker covers what structured output needs: `type` (one or a
//! list), `enum`, `const`, `properties`, `required`,
//! `additionalProperties`, `items` (one schema, or a list for tuples),
//! `prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `minLength`,
//! `maxLength`, `pattern`, `minimum`, `maximum`, `exclusiveMinimum`,
//! `exclusiveMaximum`, `multipleOf`, `minProperties`, `maxProperties`,
//! `allOf`, `anyOf`, `oneOf`, `not`, and `$ref` within the document
//! (`#/$defs/...`, `#/definitions/...`). Other keywords (`format`,
//! `title`, `description`...) are accepted and not checked.

use serde_json::Value;

/// The JSON value in a model's answer: the whole answer, a fenced code
/// block in it, or the outermost `{...}` or `[...]`.
pub fn extract(answer: &str) -> Option<Value> {
    let t = answer.trim();
    if let Ok(v) = serde_json::from_str(t) {
        return Some(v);
    }
    // A fenced block.
    if let Some(start) = t.find("```") {
        let after = &t[start + 3..];
        let body = after.split_once('\n').map_or(after, |(_, b)| b);
        if let Some(end) = body.find("```")
            && let Ok(v) = serde_json::from_str(body[..end].trim())
        {
            return Some(v);
        }
    }
    for (open, close) in [('{', '}'), ('[', ']')] {
        if let (Some(a), Some(b)) = (t.find(open), t.rfind(close))
            && a < b
            && let Ok(v) = serde_json::from_str(&t[a..=b])
        {
            return Some(v);
        }
    }
    None
}

/// Checks `value` against `schema`: every problem, with where it is
/// (`$.items[2].name: ...`). Empty: it matches.
pub fn validate(schema: &Value, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    check(schema, schema, value, "$", &mut errors, 0);
    errors
}

/// Whether `schema` is one this checker can use (an object or a bool,
/// its `$ref`s found, its patterns valid).
pub fn usable(schema: &Value) -> Result<(), String> {
    if !(schema.is_object() || schema.is_boolean()) {
        return Err("a JSON Schema is an object".into());
    }
    let mut problems = Vec::new();
    lint(schema, schema, &mut problems, 0);
    match problems.into_iter().next() {
        Some(p) => Err(p),
        None => Ok(()),
    }
}

const DEPTH: usize = 64;

fn lint(root: &Value, s: &Value, problems: &mut Vec<String>, depth: usize) {
    if depth > DEPTH {
        return;
    }
    let Some(o) = s.as_object() else { return };
    if let Some(r) = o.get("$ref").and_then(Value::as_str)
        && resolve(root, r).is_none()
    {
        problems.push(format!("`$ref` {r} isn't in the schema"));
    }
    if let Some(p) = o.get("pattern").and_then(Value::as_str)
        && let Err(e) = regex::Regex::new(p)
    {
        problems.push(format!("`pattern` {p}: {e}"));
    }
    for v in o.values() {
        match v {
            Value::Object(_) => lint(root, v, problems, depth + 1),
            Value::Array(a) => a.iter().for_each(|x| lint(root, x, problems, depth + 1)),
            _ => {}
        }
    }
}

fn resolve<'a>(root: &'a Value, r: &str) -> Option<&'a Value> {
    let path = r.strip_prefix('#')?;
    if path.is_empty() {
        return Some(root);
    }
    root.pointer(path)
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(n) if n.as_f64().is_some_and(|f| f.fract() == 0.0) => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_type(v: &Value, t: &str) -> bool {
    let actual = type_of(v);
    actual == t || (t == "number" && actual == "integer")
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 60 {
        format!("{}…", s.chars().take(60).collect::<String>())
    } else {
        s
    }
}

fn check(
    root: &Value,
    schema: &Value,
    v: &Value,
    at: &str,
    errors: &mut Vec<String>,
    depth: usize,
) {
    if depth > DEPTH {
        errors.push(format!("{at}: the schema nests too deep"));
        return;
    }
    let s = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            errors.push(format!("{at}: nothing is allowed here"));
            return;
        }
        Value::Object(o) => o,
        _ => return,
    };
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        match resolve(root, r) {
            Some(target) => check(root, target, v, at, errors, depth + 1),
            None => errors.push(format!("{at}: `$ref` {r} isn't in the schema")),
        }
    }
    if let Some(t) = s.get("type") {
        let types: Vec<&str> = match t {
            Value::String(x) => vec![x.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        if !types.is_empty() && !types.iter().any(|t| is_type(v, t)) {
            errors.push(format!(
                "{at}: expected {}, found {}",
                types.join(" or "),
                type_of(v)
            ));
            return;
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        errors.push(format!(
            "{at}: {} isn't one of {}",
            short(v),
            short(&Value::Array(e.clone()))
        ));
    }
    if let Some(c) = s.get("const")
        && c != v
    {
        errors.push(format!("{at}: expected {}", short(c)));
    }
    let num = |k: &str| s.get(k).and_then(Value::as_f64);
    let count = |k: &str| s.get(k).and_then(Value::as_u64);
    match v {
        Value::Number(n) => {
            let x = n.as_f64().unwrap_or(0.0);
            if let Some(m) = num("minimum")
                && x < m
            {
                errors.push(format!("{at}: {x} is less than {m}"));
            }
            if let Some(m) = num("maximum")
                && x > m
            {
                errors.push(format!("{at}: {x} is more than {m}"));
            }
            if let Some(m) = num("exclusiveMinimum")
                && x <= m
            {
                errors.push(format!("{at}: {x} isn't more than {m}"));
            }
            if let Some(m) = num("exclusiveMaximum")
                && x >= m
            {
                errors.push(format!("{at}: {x} isn't less than {m}"));
            }
            if let Some(m) = num("multipleOf")
                && m > 0.0
                && ((x / m).round() * m - x).abs() > 1e-9
            {
                errors.push(format!("{at}: {x} isn't a multiple of {m}"));
            }
        }
        Value::String(text) => {
            let n = text.chars().count() as u64;
            if let Some(m) = count("minLength")
                && n < m
            {
                errors.push(format!("{at}: shorter than {m} characters"));
            }
            if let Some(m) = count("maxLength")
                && n > m
            {
                errors.push(format!("{at}: longer than {m} characters"));
            }
            if let Some(p) = s.get("pattern").and_then(Value::as_str)
                && let Ok(re) = regex::Regex::new(p)
                && !re.is_match(text)
            {
                errors.push(format!("{at}: doesn't match the pattern {p}"));
            }
        }
        Value::Array(items) => {
            let n = items.len() as u64;
            if let Some(m) = count("minItems")
                && n < m
            {
                errors.push(format!("{at}: fewer than {m} items"));
            }
            if let Some(m) = count("maxItems")
                && n > m
            {
                errors.push(format!("{at}: more than {m} items"));
            }
            if s.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for (i, x) in items.iter().enumerate() {
                    if items[..i].contains(x) {
                        errors.push(format!("{at}[{i}]: a repeat"));
                    }
                }
            }
            // Tuples: `prefixItems` (or `items` as a list), then `items`.
            let prefix = s
                .get("prefixItems")
                .or_else(|| s.get("items").filter(|i| i.is_array()))
                .and_then(Value::as_array);
            let rest = s
                .get("items")
                .filter(|i| !i.is_array())
                .or_else(|| s.get("additionalItems").filter(|_| prefix.is_some()));
            for (i, x) in items.iter().enumerate() {
                let sub = match prefix.and_then(|p| p.get(i)) {
                    Some(p) => Some(p),
                    None => rest,
                };
                if let Some(sub) = sub {
                    check(root, sub, x, &format!("{at}[{i}]"), errors, depth + 1);
                }
            }
        }
        Value::Object(map) => {
            let n = map.len() as u64;
            if let Some(m) = count("minProperties")
                && n < m
            {
                errors.push(format!("{at}: fewer than {m} properties"));
            }
            if let Some(m) = count("maxProperties")
                && n > m
            {
                errors.push(format!("{at}: more than {m} properties"));
            }
            if let Some(req) = s.get("required").and_then(Value::as_array) {
                for k in req.iter().filter_map(Value::as_str) {
                    if !map.contains_key(k) {
                        errors.push(format!("{at}: `{k}` is missing"));
                    }
                }
            }
            let props = s.get("properties").and_then(Value::as_object);
            for (k, x) in map {
                let here = format!("{at}.{k}");
                match props.and_then(|p| p.get(k)) {
                    Some(sub) => check(root, sub, x, &here, errors, depth + 1),
                    None => match s.get("additionalProperties") {
                        Some(Value::Bool(false)) => {
                            errors.push(format!("{at}: `{k}` isn't allowed"))
                        }
                        Some(sub @ Value::Object(_)) => {
                            check(root, sub, x, &here, errors, depth + 1)
                        }
                        _ => {}
                    },
                }
            }
        }
        _ => {}
    }
    if let Some(all) = s.get("allOf").and_then(Value::as_array) {
        for sub in all {
            check(root, sub, v, at, errors, depth + 1);
        }
    }
    let passes = |sub: &Value| {
        let mut e = Vec::new();
        check(root, sub, v, at, &mut e, depth + 1);
        e.is_empty()
    };
    if let Some(any) = s.get("anyOf").and_then(Value::as_array)
        && !any.iter().any(passes)
    {
        errors.push(format!("{at}: matches none of the `anyOf` choices"));
    }
    if let Some(one) = s.get("oneOf").and_then(Value::as_array) {
        let n = one.iter().filter(|x| passes(x)).count();
        if n != 1 {
            errors.push(format!(
                "{at}: matches {n} of the `oneOf` choices (exactly one should)"
            ));
        }
    }
    if let Some(not) = s.get("not")
        && passes(not)
    {
        errors.push(format!("{at}: matches what `not` rules out"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_the_json() {
        assert_eq!(extract("{\"a\": 1}"), Some(json!({"a": 1})));
        assert_eq!(
            extract("Here:\n```json\n{\"a\": 2}\n```\nDone."),
            Some(json!({"a": 2}))
        );
        assert_eq!(extract("So [1, 2] it is."), Some(json!([1, 2])));
        assert_eq!(extract("no json here"), None);
    }

    #[test]
    fn checks_objects() {
        let s = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                "level": {"enum": ["low", "high"]},
                "n": {"type": "integer", "minimum": 0},
                "child": {"$ref": "#/$defs/child"}
            },
            "required": ["name"],
            "additionalProperties": false,
            "$defs": {"child": {"type": "object", "required": ["id"]}}
        });
        assert!(usable(&s).is_ok());
        assert!(validate(&s, &json!({"name": "x", "tags": ["a"], "n": 3})).is_empty());
        let e = validate(
            &s,
            &json!({"tags": ["a", 1, "c"], "level": "mid", "n": -1, "extra": 1, "child": {}}),
        );
        let all = e.join("\n");
        for want in [
            "$: `name` is missing",
            "$.tags: more than 2 items",
            "$.tags[1]: expected string, found integer",
            "$.level: \"mid\" isn't one of",
            "$.n: -1 is less than 0",
            "$: `extra` isn't allowed",
            "$.child: `id` is missing",
        ] {
            assert!(all.contains(want), "{want} not in:\n{all}");
        }
    }

    #[test]
    fn combinators_and_numbers() {
        let s = json!({"anyOf": [{"type": "string"}, {"type": "number", "multipleOf": 0.5}]});
        assert!(validate(&s, &json!("x")).is_empty());
        assert!(validate(&s, &json!(1.5)).is_empty());
        assert!(!validate(&s, &json!(1.2)).is_empty());
        let one = json!({"oneOf": [{"type": "integer"}, {"type": "number"}]});
        // 3 is both: not exactly one.
        assert!(!validate(&one, &json!(3)).is_empty());
        assert!(validate(&one, &json!(3.5)).is_empty());
        assert!(usable(&json!({"$ref": "#/$defs/nope"})).is_err());
        assert!(usable(&json!({"pattern": "("})).is_err());
        assert!(usable(&json!(3)).is_err());
    }
}
