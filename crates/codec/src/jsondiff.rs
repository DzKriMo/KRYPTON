//! Structural comparison of two JSON documents for the Comparer
//! (ADR 0010).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most differences reported.
const MAX_DIFFERENCES: usize = 5000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonChange {
    /// Only on the right.
    Added,
    /// Only on the left.
    Removed,
    /// Present on both sides with different types.
    TypeChanged,
    /// Same type, different value.
    ValueChanged,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonDifference {
    /// Such as `$.user.roles[0]`.
    pub path: String,
    pub change: JsonChange,
    pub left: Option<Value>,
    pub right: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct JsonOptions {
    /// Compare only the shape: keys, array lengths and value types.
    pub ignore_values: bool,
    /// Paths to skip, with `*` for any one key or index, such as
    /// `$.meta`, `$.items[*].updated_at` or `$.*.id`. A path also skips
    /// everything below it.
    pub ignore_paths: Vec<String>,
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Splits `$.a[0].b` into `["$", "a", "[0]", "b"]`.
fn segments(path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, c) in path.char_indices() {
        match c {
            '.' => {
                if i > start {
                    out.push(&path[start..i]);
                }
                start = i + 1;
            }
            '[' => {
                if i > start {
                    out.push(&path[start..i]);
                }
                start = i;
            }
            _ => {}
        }
    }
    if start < path.len() {
        out.push(&path[start..]);
    }
    out
}

/// True if `pattern` names `path` or one of its ancestors.
fn ignored(path: &str, patterns: &[String]) -> bool {
    let path = segments(path);
    patterns.iter().any(|pattern| {
        let pattern = segments(pattern);
        pattern.len() <= path.len()
            && pattern
                .iter()
                .zip(&path)
                .all(|(p, s)| *p == *s || *p == "*" || (*p == "[*]" && s.starts_with('[')))
    })
}

/// Lists how `right` differs from `left`.
pub fn compare(left: &Value, right: &Value, options: &JsonOptions) -> Vec<JsonDifference> {
    let mut out = Vec::new();
    walk("$", Some(left), Some(right), options, &mut out);
    out
}

fn walk(
    path: &str,
    left: Option<&Value>,
    right: Option<&Value>,
    options: &JsonOptions,
    out: &mut Vec<JsonDifference>,
) {
    if out.len() >= MAX_DIFFERENCES || ignored(path, &options.ignore_paths) {
        return;
    }
    let mut push = |change, l: Option<&Value>, r: Option<&Value>| {
        out.push(JsonDifference {
            path: path.to_string(),
            change,
            left: l.cloned(),
            right: r.cloned(),
        });
    };
    let (l, r) = match (left, right) {
        (Some(l), Some(r)) => (l, r),
        (None, Some(r)) => return push(JsonChange::Added, None, Some(r)),
        (Some(l), None) => return push(JsonChange::Removed, Some(l), None),
        (None, None) => return,
    };
    match (l, r) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let child =
                    if key.chars().all(|c| c.is_alphanumeric() || c == '_') && !key.is_empty() {
                        format!("{path}.{key}")
                    } else {
                        format!("{path}[{}]", Value::String(key.clone()))
                    };
                walk(&child, a.get(key), b.get(key), options, out);
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                walk(&format!("{path}[{i}]"), a.get(i), b.get(i), options, out);
            }
        }
        _ if type_name(l) != type_name(r) => push(JsonChange::TypeChanged, Some(l), Some(r)),
        _ if !options.ignore_values && l != r => push(JsonChange::ValueChanged, Some(l), Some(r)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn changes(left: Value, right: Value, options: &JsonOptions) -> Vec<(String, JsonChange)> {
        compare(&left, &right, options)
            .into_iter()
            .map(|d| (d.path, d.change))
            .collect()
    }

    #[test]
    fn differences_are_listed_by_path() {
        let left =
            json!({"user": {"id": 1, "role": "user", "tags": ["a"]}, "ok": true, "odd key": 1});
        let right = json!({"user": {"id": "1", "role": "admin", "tags": ["a", "b"]}, "new": null, "odd key": 2});
        use JsonChange::*;
        assert_eq!(
            changes(left, right, &JsonOptions::default()),
            [
                ("$.new".to_string(), Added),
                ("$[\"odd key\"]".to_string(), ValueChanged),
                ("$.ok".to_string(), Removed),
                ("$.user.id".to_string(), TypeChanged),
                ("$.user.role".to_string(), ValueChanged),
                ("$.user.tags[1]".to_string(), Added),
            ]
        );
    }

    #[test]
    fn values_and_paths_can_be_ignored() {
        let left = json!({"items": [{"id": 1, "at": "x"}, {"id": 2, "at": "y"}], "meta": {"t": 1}});
        let right =
            json!({"items": [{"id": 3, "at": "z"}, {"id": 2, "at": "w"}], "meta": {"t": 2}});
        let shape = JsonOptions {
            ignore_values: true,
            ..Default::default()
        };
        assert!(changes(left.clone(), right.clone(), &shape).is_empty());
        let paths = JsonOptions {
            ignore_values: false,
            ignore_paths: vec!["$.meta".into(), "$.items[*].at".into()],
        };
        assert_eq!(
            changes(left, right, &paths),
            [("$.items[0].id".to_string(), JsonChange::ValueChanged)]
        );
    }

    #[test]
    fn identical_documents_have_no_differences() {
        let v = json!({"a": [1, {"b": null}]});
        assert!(compare(&v, &v, &JsonOptions::default()).is_empty());
        assert!(ignored("$.a.b", &["$.*".into()]));
        assert!(!ignored("$.a", &["$.a.b".into()]));
    }
}
