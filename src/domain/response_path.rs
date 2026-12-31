//! # A path into an API's response
//!
//! A workflow's extractor and a field the explorer is asked for are JSONPath
//! texts. [`refusal`] holds one to a length and a shape before `jsonpath_lib`
//! reads it. A condition compares one field of each entry with a fixed value
//! (`[?(@.id==1)]`), or asks whether a value is there (`[?(@.owner.id)]`), and
//! lists pick only so many values. So reading a response takes time that grows
//! with its length.

use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::Value;

/// The most bytes of a path.
pub const MAX_PATH_BYTES: usize = 256;

/// How many brackets, square or round, may stand inside each other.
pub const MAX_BRACKETS_WITHIN: usize = 8;

/// How many values all lists of a path (`[0,1]`, `['a','b']`) may pick
/// together, the numbers of their picks multiplied.
pub const MAX_PICKS: usize = 16;

/// What ends a name without quotes, beside a space, as `jsonpath_lib` 0.3.0
/// reads one.
const ENDS_A_NAME: &[u8] = b"$.*[]()@?,:<>=&|!";

/// Why `path` is not taken, as a sentence for its author; `None` for one that
/// is. A bracket in a quoted name counts like any other.
pub fn refusal(path: &str) -> Option<String> {
    if path.len() > MAX_PATH_BYTES {
        return Some(format!("the path is longer than {MAX_PATH_BYTES} bytes"));
    }
    // Each `..` searches every level below what the one before it found.
    if path.matches("..").count() > 1 {
        return Some("the path has `..` more than once".to_string());
    }
    let mut depth = 0_usize;
    for byte in path.bytes() {
        match byte {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth > MAX_BRACKETS_WITHIN {
            return Some(format!(
                "the path has more than {MAX_BRACKETS_WITHIN} brackets inside each other"
            ));
        }
    }
    // Without them a quoted text ends at the next quote like its first.
    if path.contains(|c: char| c == '\\' || (c.is_whitespace() && c != ' ')) {
        return Some(
            "the path has a backslash, or a space of another kind than ` `; a name with a quote in \
             it goes into the other quotes"
                .to_string(),
        );
    }
    reading_refusal(path.as_bytes())
}

/// What a condition asks, as far as it is read.
#[derive(Default)]
struct Condition {
    /// The round brackets open in it.
    open: usize,
    /// How many values of the entry it names.
    values: usize,
    /// How many names deep that value lies, and whether its path still goes on.
    names: usize,
    in_path: bool,
    /// Whether it compares.
    compares: bool,
}

/// Why what `path` picks and asks is not taken; `None` when all of it is.
fn reading_refusal(path: &[u8]) -> Option<String> {
    let mut condition: Option<Condition> = None;
    // What the list that is read picks, and all lists before it together.
    let mut picks = 1_usize;
    let mut all_picks = 1_usize;
    let mut at = 0;
    while let Some(&byte) = path.get(at) {
        let name = name_length(&path[at..]);
        if name > 0 {
            at += name;
            continue;
        }
        at += 1;
        if matches!(byte, b'"' | b'\'') {
            let end = path[at..].iter().position(|b| *b == byte);
            at = end.map_or(path.len(), |n| at + n + 1);
            continue;
        }
        if byte == b',' {
            picks += 1;
        } else if byte == b']' {
            all_picks = all_picks.saturating_mul(picks);
            picks = 1;
            if all_picks > MAX_PICKS {
                return Some(format!(
                    "the lists of the path pick more than {MAX_PICKS} values together"
                ));
            }
        }
        let Some(asked) = condition.as_mut() else {
            if byte == b'?' {
                condition = Some(Condition::default());
            }
            continue;
        };
        let refused = match byte {
            b'&' | b'|' => "the path joins conditions with `&&` or `||`; ask for one",
            b'?' => "the path has a condition inside another",
            b'*' => "the path has `*` inside a condition",
            b'.' if path.get(at) == Some(&b'.') => "the path has `..` inside a condition",
            b'$' => "the path has `$` inside a condition; ask about the entry, `@`",
            b'@' if asked.values > 0 => {
                "the path compares two values of the response; compare one with a fixed value"
            }
            b')' if asked.open <= 1 => {
                if asked.compares && asked.names > 1 {
                    "the path compares a value more than one name deep; compare a field of the \
                     entry itself (`@.id`)"
                } else {
                    condition = None;
                    continue;
                }
            }
            _ => {
                asked.take(byte);
                continue;
            }
        };
        return Some(refused.to_string());
    }
    None
}

impl Condition {
    /// Take in the next sign that is neither refused nor ends the condition.
    fn take(&mut self, byte: u8) {
        match byte {
            b'@' => {
                self.values += 1;
                self.in_path = true;
            }
            b'.' | b'[' if self.in_path => self.names += 1,
            b'(' => self.open += 1,
            b')' => {
                self.open -= 1;
                self.in_path = false;
            }
            b' ' => self.in_path = false,
            b'=' | b'!' | b'<' | b'>' => {
                self.compares = true;
                self.in_path = false;
            }
            _ => {}
        }
    }
}

/// How long the name without quotes is that `text` begins with; 0 where none
/// does. It may begin with `$`, and a quote within it belongs to it.
fn name_length(text: &[u8]) -> usize {
    let dollar = usize::from(text.starts_with(b"$"));
    if dollar == 0 && matches!(text.first(), Some(b'"' | b'\'')) {
        return 0;
    }
    let rest = &text[dollar..];
    let end = rest
        .iter()
        .position(|byte| *byte == b' ' || ENDS_A_NAME.contains(byte));
    match end.unwrap_or(rest.len()) {
        0 => 0,
        more => dollar + more,
    }
}

/// The values of `response` at `path`, or why there are none to give. A path
/// `jsonpath_lib` cannot read or does not support is refused.
pub fn select<'a>(response: &'a Value, path: &str) -> Result<Vec<&'a Value>, String> {
    if let Some(why) = refusal(path) {
        return Err(why);
    }
    catch_unwind(AssertUnwindSafe(|| jsonpath_lib::select(response, path)))
        .map_err(|_| "the path uses a form that is not supported".to_string())?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "response_path_tests.rs"]
mod tests;
