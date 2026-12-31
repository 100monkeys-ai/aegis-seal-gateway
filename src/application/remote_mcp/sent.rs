//! What one call sent as a credential, and its replacement in what the server
//! answers (AEGIS ADR-132 G1).
//!
//! A server may repeat in its answer what it was sent. Each value sent on the
//! call is replaced by [`MASK`] before the answer leaves this source: as it
//! was sent, without its header's scheme, and in the encodings a header, a
//! URL or a JSON text gives it. In a result only a value whose name says it is
//! a credential is replaced ([`names_a_secret`]): a fixed text beside it, such
//! as a workspace's id, is data the agent works with.
//!
//! The answer is already whole when it is searched, so how the server split
//! its stream does not matter. A value the server itself changed or divided
//! between two strings is not recognised.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::Value;

use crate::domain::{CredentialHeader, RemoteMcpServer, SensitiveString};

const MASK: &str = "[redacted]";

/// How a word in the name of a header or a query parameter ends when its
/// value is a credential.
const SECRET_WORD_ENDINGS: [&str; 13] = [
    "auth",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "jwt",
    "key",
    "passwd",
    "password",
    "secret",
    "sig",
    "signature",
    "token",
];

/// The values one call sent. It lives as long as that call, and has no
/// `Debug`, so that it cannot be printed.
pub(crate) struct SentValues {
    /// Every form of every [`distinctive`] value named as a credential.
    in_results: Texts,
    /// The same for the headers of any other name, and each of these values
    /// as it was sent, however short.
    in_errors: Texts,
}

impl SentValues {
    pub(super) fn of(
        server: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
    ) -> Self {
        let mut named = vec![credential.expose().to_string()];
        let mut others = Vec::new();
        for header in headers {
            if names_a_secret(&header.name) {
                named.extend(values_in(header));
            } else {
                others.extend(values_in(header));
            }
        }
        // The orchestrator places a credential in the address too.
        named.extend(
            server
                .url
                .query_pairs()
                .filter(|(name, _)| names_a_secret(name))
                .map(|(_, value)| value.into_owned()),
        );
        Self::from_values(named, others)
    }

    /// The same for a REST API's call, whose headers are all its credential's.
    pub(crate) fn of_headers(headers: &[(String, SensitiveString)]) -> Self {
        let named = headers
            .iter()
            .flat_map(|(name, value)| {
                values_in(&CredentialHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
            })
            .collect();
        Self::from_values(named, Vec::new())
    }

    fn from_values(named: Vec<String>, others: Vec<String>) -> Self {
        let in_results = distinctive_forms(&named);
        let mut in_errors = in_results.clone();
        in_errors.extend(distinctive_forms(&others));
        in_errors.extend(named);
        in_errors.extend(others);
        Self {
            in_results: Texts::new(in_results),
            in_errors: Texts::new(in_errors),
        }
    }

    /// Replace the values in every string of a server's result, its object
    /// keys included. Everything else is left as it is.
    pub(crate) fn mask_result(&self, result: &mut Value) {
        self.in_results.mask_json(result);
    }

    /// Replace the values in a server's error text. Here a short value is
    /// replaced too: the text is a sentence for a person, not data.
    pub(crate) fn mask_error(&self, text: &str) -> String {
        self.in_errors
            .masked(text)
            .unwrap_or_else(|| text.to_string())
    }

    /// The same for an error the server answered as JSON.
    pub(super) fn mask_json_error(&self, body: &mut Value) {
        self.in_errors.mask_json(body);
    }
}

/// Texts to replace, found in one pass over the text as it came: what a
/// replacement wrote is never searched. Where two begin at the same place the
/// longer one counts. `None` when they cannot be searched for.
struct Texts(Option<AhoCorasick>);

impl Texts {
    fn new(mut texts: Vec<String>) -> Self {
        // An empty text would be found between every two characters.
        texts.retain(|text| !text.is_empty());
        texts.sort();
        texts.dedup();
        Self(
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                // Built for every call. The library's own choice for a few
                // texts takes hundreds of bytes for each of their characters.
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .build(&texts)
                .ok(),
        )
    }

    /// `text` with every occurrence replaced, or `None` when it holds none.
    /// What cannot be searched is replaced whole.
    fn masked(&self, text: &str) -> Option<String> {
        let Some(texts) = &self.0 else {
            return Some(MASK.to_string());
        };
        if !texts.is_match(text) {
            return None;
        }
        let mut masked = String::with_capacity(text.len());
        texts.replace_all_with(text, &mut masked, |_, _, masked| {
            masked.push_str(MASK);
            true
        });
        Some(masked)
    }

    fn mask_json(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                if let Some(masked) = self.masked(text) {
                    *text = masked;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.mask_json(item)),
            Value::Object(fields) => {
                fields.values_mut().for_each(|field| self.mask_json(field));
                if fields.keys().any(|key| self.masked(key).is_some()) {
                    *fields = std::mem::take(fields)
                        .into_iter()
                        .map(|(key, field)| (self.masked(&key).unwrap_or(key), field))
                        .collect();
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn distinctive_forms(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|value| distinctive(value))
        .flat_map(|value| forms_of(value))
        .collect()
}

/// Whether a value cannot be taken for an ordinary word, date or number, so
/// that replacing it in a result spoils nothing else: 16 bytes or more, or 8
/// or more with a letter among them.
fn distinctive(value: &str) -> bool {
    value.len() >= 16 || (value.len() >= 8 && value.chars().any(char::is_alphabetic))
}

/// Whether a header or a query parameter of this name carries a credential:
/// `X-Api-Key`, `access_token` and `clientSecret` do, `X-Workspace-Id`,
/// `author` and `keyword` do not.
fn names_a_secret(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            SECRET_WORD_ENDINGS
                .iter()
                .any(|ending| word.ends_with(ending))
        })
}

/// A header's value whole, and the values it is made of: what stands behind
/// a scheme (`Bearer <value>`), for `Basic` also the pair it encodes and the
/// password in it, and the value of each cookie.
fn values_in(header: &CredentialHeader) -> Vec<String> {
    let whole = header.value.expose();
    let mut values = vec![whole.to_string()];
    if header.name.eq_ignore_ascii_case("cookie") {
        values.extend(
            whole
                .split(';')
                .filter_map(|cookie| cookie.split_once('='))
                .map(|(_, value)| value.trim().to_string()),
        );
        return values;
    }
    let Some((scheme, rest)) = whole.split_once(' ') else {
        return values;
    };
    let rest = rest.trim();
    values.push(rest.to_string());
    if scheme.eq_ignore_ascii_case("basic") {
        let pair = STANDARD
            .decode(rest)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        if let Some(pair) = pair {
            if let Some((_, password)) = pair.split_once(':') {
                values.push(password.to_string());
            }
            values.push(pair);
        }
    }
    values
}

/// `value` as it is, escaped in a JSON text ([`json_escaped`]),
/// percent-encoded for a URL or a form, and in base64 of either alphabet:
/// alone, and inside a longer text that was encoded as a whole.
fn forms_of(value: &str) -> Vec<String> {
    let mut forms = vec![
        value.to_string(),
        percent_encoded(value, |byte| format!("%{byte:02X}")),
        percent_encoded(value, |byte| format!("%{byte:02x}")),
        // As a script's `encodeURIComponent` does.
        percent_encoded(value, |byte| match byte {
            b'!' | b'\'' | b'(' | b')' | b'*' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        }),
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect(),
    ];
    forms.extend(json_escaped(value));
    for alphabet in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        forms.push(alphabet.encode(value));
        // Base64 writes 3 bytes as 4 characters, so what stands before the
        // value shifts it in one of three ways. The characters that also
        // hold bits of a neighbour are left out.
        for before in 0..3usize {
            let mut bytes = vec![0u8; before];
            bytes.extend_from_slice(value.as_bytes());
            let encoded = alphabet.encode(&bytes);
            let from = (before * 8).div_ceil(6);
            let to = bytes.len() * 8 / 6;
            forms.push(encoded[from..to].to_string());
        }
    }
    forms
}

fn percent_encoded(value: &str, escape: impl Fn(u8) -> String) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                char::from(byte).to_string()
            } else {
                escape(byte)
            }
        })
        .collect()
}

/// `value` inside a JSON string, as the common writers escape it: only what
/// JSON asks for; `/` too, as PHP does; `&`, `<` and `>` as Go does; and those
/// with the quotes, `+` and the backtick as .NET does.
fn json_escaped(value: &str) -> [String; 4] {
    let quoted = Value::from(value).to_string();
    let plain = quoted[1..quoted.len() - 1].to_string();
    let by_go = plain
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e");
    let by_net = value
        .chars()
        .map(|c| match c {
            '"' | '&' | '\'' | '+' | '<' | '>' | '`' => format!("\\u{:04X}", u32::from(c)),
            '\\' => "\\\\".to_string(),
            c => c.to_string(),
        })
        .collect();
    [plain.replace('/', "\\/"), by_go, by_net, plain]
}
