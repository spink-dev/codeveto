//! Parsing of `key=value` configuration lines.

use std::collections::BTreeMap;
use std::fmt;

/// A parse failure with its 1-based line number.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub reason: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.reason)
    }
}

impl std::error::Error for ParseError {}

/// Parses `key = value` lines; `#` starts a comment.
pub fn parse(input: &str) -> Result<BTreeMap<String, String>, ParseError> {
    let mut entries = BTreeMap::new();
    for (index, raw) in input.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(ParseError { line: index + 1, reason: "expected key = value" });
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(ParseError { line: index + 1, reason: "empty key" });
        }
        entries.insert(key.to_owned(), value.trim().to_owned());
    }
    Ok(entries)
}

/// Looks a value up, falling back to `default`.
pub fn get_or<'a>(entries: &'a BTreeMap<String, String>, key: &str, default: &'a str) -> &'a str {
    entries.get(key).map(String::as_str).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entries_and_comments() {
        let entries = parse("name = demo # app\n\nport=8080\n").unwrap();
        assert_eq!(get_or(&entries, "name", "?"), "demo");
        assert_eq!(get_or(&entries, "port", "80"), "8080");
    }

    #[test]
    fn reports_line_numbers() {
        let err = parse("ok = 1\nbroken\n").unwrap_err();
        assert_eq!(err, ParseError { line: 2, reason: "expected key = value" });
    }
}
