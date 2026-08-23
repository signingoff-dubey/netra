//! Minimal JSON writing. The sensor emits one fixed shape, so a full
//! serialiser would be more dependency than the contract is worth.

/// Escape a string into a JSON string literal, quotes included.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render a float with a fractional part. `reported_at` is a wall-clock
/// timestamp the orchestrator stamps latency against, so it must never
/// serialise as a bare integer.
pub fn seconds(value: f64) -> String {
    format!("{:.6}", value)
}

/// Render `{"k": "v", ...}` from string pairs.
pub fn string_map<'a, I>(entries: I) -> String
where
    I: IntoIterator<Item = (&'a String, &'a String)>,
{
    let body: Vec<String> = entries
        .into_iter()
        .map(|(k, v)| format!("{}: {}", quote(k), quote(v)))
        .collect();
    format!("{{{}}}", body.join(", "))
}

/// Render `[ ... ]` from already-encoded members.
pub fn array(members: &[String]) -> String {
    format!("[{}]", members.join(", "))
}

/// Render an optional string as a JSON string or null.
pub fn optional(value: &Option<String>) -> String {
    match value {
        Some(v) => quote(v),
        None => "null".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_characters_and_quotes() {
        assert_eq!(quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(quote("\u{1}"), "\"\\u0001\"");
    }

    #[test]
    fn timestamps_keep_a_fraction() {
        assert!(seconds(1_700_000_000.0).contains('.'));
    }

    #[test]
    fn optional_renders_null() {
        assert_eq!(optional(&None), "null");
        assert_eq!(optional(&Some("kabir".to_string())), "\"kabir\"");
    }
}
