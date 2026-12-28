//! Secret and PII redaction engine shared by `tachyk doctor` and `tachyk support-bundle`.
//!
//! Redaction is always enabled unless the caller explicitly opts out with
//! `--no-redact`. Private key material is removed unconditionally, even when
//! redaction is disabled, because diagnostic bundles must never carry private keys.

use serde_json::Value;

/// Replacement marker for redacted secret values.
pub const REDACTED: &str = "[REDACTED]";

/// Replacement marker for removed private key blocks.
pub const REDACTED_PRIVATE_KEY: &str = "[REDACTED PRIVATE KEY]";

/// Options controlling the redaction engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedactionOptions {
    /// Disable textual secret redaction (private keys are still removed).
    pub no_redact: bool,
    /// Mask the last octet of every IPv4 address (`A.B.C.xxx`).
    pub mask_ips: bool,
}

/// Returns true when `name` is a private key file that must never be bundled.
pub fn is_private_key_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".key")
        || lower.ends_with(".key.pem")
        || lower.contains("private")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
}

/// Removes every PEM private key block (PKCS#1, PKCS#8, SEC1, OpenSSH, encrypted).
pub fn strip_private_keys(input: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(label_end) = after.find("-----") else {
            break;
        };
        let label = &after[..label_end];
        let is_private = label.contains("PRIVATE KEY") && !label.contains('\n');
        if !is_private {
            let keep = start + BEGIN.len();
            out.push_str(&rest[..keep]);
            rest = &rest[keep..];
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str(REDACTED_PRIVATE_KEY);
        let end_marker = format!("-----END {label}-----");
        let body_start = start + BEGIN.len() + label_end + 5;
        match rest[body_start..].find(&end_marker) {
            Some(rel) => rest = &rest[body_start + rel + end_marker.len()..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns true when a key or field name denotes secret material.
pub fn is_sensitive_key(key: &str) -> bool {
    let k = normalize_key(key);
    if k.is_empty() {
        return false;
    }
    const SUFFIX_OK: [&str; 6] = [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "credential",
    ];
    if SUFFIX_OK.iter().any(|s| k.ends_with(s)) {
        return true;
    }
    const CONTAINS: [&str; 12] = [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "credential",
        "hmac",
        "authorization",
        "passphrase",
        "encryptionkey",
    ];
    CONTAINS.iter().any(|needle| k.contains(needle))
}

fn redact_scalar_or_container(child: &mut Value) {
    match child {
        Value::Null | Value::Bool(_) => {}
        Value::Object(inner) => {
            for v in inner.values_mut() {
                redact_scalar_or_container(v);
            }
        }
        Value::Array(items) => {
            for v in items.iter_mut() {
                redact_scalar_or_container(v);
            }
        }
        _ => *child = Value::String(REDACTED.to_string()),
    }
}

fn redact_json_value(value: &mut Value, in_secret_list: bool) {
    match value {
        Value::Object(map) => {
            let kind = map.get("kind").and_then(Value::as_str).unwrap_or("");
            let is_secret = kind == "Secret";
            let list_ctx = kind == "SecretList" || (in_secret_list && kind.is_empty());
            let env_sensitive = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(is_sensitive_key)
                && map.contains_key("value");
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                if is_secret && (key == "data" || key == "stringData") {
                    redact_scalar_or_container(child);
                    continue;
                }
                if env_sensitive && key == "value" {
                    redact_scalar_or_container(child);
                    continue;
                }
                if is_sensitive_key(&key) && !(key == "secrets" && child.is_array()) {
                    // References such as secretKeyRef names are identifiers, not values,
                    // but redacting them is safe for diagnostics.
                    redact_scalar_or_container(child);
                    continue;
                }
                redact_json_value(child, list_ctx && key == "items");
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item, in_secret_list);
            }
        }
        _ => {}
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/' | '=' | '%')
}

/// Redacts credentials following an auth scheme keyword (`Bearer`, `Basic`).
fn redact_scheme_credentials(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut offset = 0usize;
    loop {
        let mut best: Option<(usize, usize)> = None;
        for scheme in ["bearer ", "basic "] {
            let mut from = offset;
            while let Some(pos) = lower[from..].find(scheme) {
                let at = from + pos;
                let boundary_ok = lower[..at]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                if boundary_ok {
                    if best.is_none_or(|(b, _)| at < b) {
                        best = Some((at, scheme.len()));
                    }
                    break;
                }
                from = at + scheme.len();
            }
        }
        let Some((at, scheme_len)) = best else {
            break;
        };
        let value_start = at + scheme_len;
        let value_len = input[value_start..]
            .chars()
            .take_while(|c| is_token_char(*c))
            .map(char::len_utf8)
            .sum::<usize>();
        out.push_str(&input[offset..value_start]);
        let value = &input[value_start..value_start + value_len];
        if value_len >= 4 && !value.starts_with("[REDACTED") {
            out.push_str(REDACTED);
        } else {
            out.push_str(value);
        }
        offset = value_start + value_len;
    }
    out.push_str(&input[offset..]);
    out
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Redacts `key=value`, `key: value`, and quoted JSON/YAML pairs with sensitive keys.
fn redact_key_value_pairs(input: &str) -> String {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let n = chars.len();
    let byte_at = |idx: usize| chars.get(idx).map_or(input.len(), |x| x.0);
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut copied_until = 0usize;
    while i < n {
        let c = chars[i].1;
        let prev_ok = i == 0 || !is_key_char(chars[i - 1].1);
        if !c.is_ascii_alphanumeric() || !prev_ok {
            i += 1;
            continue;
        }
        let key_start = i;
        let mut j = i;
        while j < n && is_key_char(chars[j].1) {
            j += 1;
        }
        let key = &input[byte_at(key_start)..byte_at(j)];
        let mut k = j;
        if k < n && (chars[k].1 == '"' || chars[k].1 == '\'') {
            k += 1;
        }
        while k < n && (chars[k].1 == ' ' || chars[k].1 == '\t') {
            k += 1;
        }
        if k >= n || (chars[k].1 != '=' && chars[k].1 != ':') {
            i = j;
            continue;
        }
        let sep = chars[k].1;
        k += 1;
        while k < n && (chars[k].1 == ' ' || chars[k].1 == '\t') {
            k += 1;
        }
        if !is_sensitive_key(key.trim_matches('.')) {
            i = j;
            continue;
        }
        let value_start = k;
        if k < n && (chars[k].1 == '"' || chars[k].1 == '\'') {
            let quote = chars[k].1;
            let mut m = k + 1;
            while m < n && chars[m].1 != quote && chars[m].1 != '\n' {
                if chars[m].1 == '\\' {
                    m += 1;
                }
                m += 1;
            }
            let end = m.min(n);
            if end > k + 1 {
                let sb = byte_at(k + 1);
                let eb = byte_at(end);
                if !input[sb..eb].starts_with("[REDACTED") {
                    out.push_str(&input[copied_until..sb]);
                    out.push_str(REDACTED);
                    copied_until = eb;
                }
            }
            i = (end + 1).max(j);
            continue;
        }
        let rest_lower = input[byte_at(value_start)..].to_ascii_lowercase();
        let auth_line = normalize_key(key).contains("authorization")
            || rest_lower.starts_with("bearer ")
            || rest_lower.starts_with("basic ");
        let mut end = value_start;
        while end < n {
            let ch = chars[end].1;
            if ch == '\n' || ch == '\r' {
                break;
            }
            if auth_line {
                if matches!(ch, '"' | ',' | '}') {
                    break;
                }
            } else if ch.is_whitespace()
                || matches!(ch, ',' | ';' | '&' | '"' | '\'' | '}' | ']' | ')')
            {
                break;
            }
            end += 1;
        }
        if end > value_start {
            let sb = byte_at(value_start);
            let eb = byte_at(end);
            let val = &input[sb..eb];
            let structural = matches!(val, "|" | ">" | "{" | "[");
            if !val.starts_with("[REDACTED") && !val.starts_with("${") && !structural {
                out.push_str(&input[copied_until..sb]);
                out.push_str(REDACTED);
                copied_until = eb;
            }
        }
        let _ = sep;
        i = end.max(j);
    }
    out.push_str(&input[copied_until..]);
    out
}

/// Masks the last octet of IPv4 addresses (`10.1.2.3` -> `10.1.2.xxx`).
pub fn mask_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    'outer: while i < bytes.len() {
        let prev_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'.'
                || bytes[i - 1] == b'-'
                || bytes[i - 1] == b':');
        if bytes[i].is_ascii_digit() && prev_ok {
            let mut j = i;
            let mut ok = true;
            for part in 0..4 {
                let s = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - s < 3 {
                    j += 1;
                }
                if j == s || input[s..j].parse::<u16>().map_or(true, |v| v > 255) {
                    ok = false;
                    break;
                }
                if part < 3 {
                    if j < bytes.len() && bytes[j] == b'.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            let end_ok = j >= bytes.len()
                || !(bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'-'
                    || (bytes[j] == b'.' && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit()));
            if ok && end_ok {
                let addr = &input[i..j];
                let last_dot = addr.rfind('.').unwrap_or(0);
                out.push_str(&addr[..=last_dot]);
                out.push_str("xxx");
                i = j;
                continue 'outer;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn looks_like_json_lines(text: &str) -> bool {
    let mut any = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let t = line.trim();
        if !(t.starts_with('{') && serde_json::from_str::<Value>(t).is_ok()) {
            return false;
        }
        any = true;
    }
    any
}

/// Applies the full redaction pipeline to arbitrary text.
pub fn redact_text(input: &str, opts: RedactionOptions) -> String {
    let mut text = strip_private_keys(input);
    if !opts.no_redact {
        if let Ok(mut json) = serde_json::from_str::<Value>(&text)
            && (json.is_object() || json.is_array())
        {
            redact_json_value(&mut json, false);
            text = serde_json::to_string_pretty(&json).unwrap_or(text);
        } else if looks_like_json_lines(&text) {
            let mut lines = Vec::new();
            for line in text.lines() {
                if let Ok(mut json) = serde_json::from_str::<Value>(line.trim()) {
                    redact_json_value(&mut json, false);
                    lines.push(serde_json::to_string(&json).unwrap_or_else(|_| line.to_string()));
                } else {
                    lines.push(line.to_string());
                }
            }
            text = lines.join("\n");
            if input.ends_with('\n') {
                text.push('\n');
            }
        }
        text = redact_yaml_secret_blocks(&text);
        text = redact_scheme_credentials(&text);
        text = redact_key_value_pairs(&text);
    }
    if opts.mask_ips {
        text = mask_ipv4(&text);
    }
    text
}

/// Redacts values inside YAML `data:` / `stringData:` blocks of Secret documents.
fn redact_yaml_secret_blocks(input: &str) -> String {
    if !input.contains("kind: Secret") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut in_secret_doc = false;
    let mut block_indent: Option<usize> = None;
    for doc_line in input.split_inclusive('\n') {
        let line = doc_line.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed == "---" {
            in_secret_doc = false;
            block_indent = None;
        }
        if trimmed == "kind: Secret" {
            in_secret_doc = true;
        }
        if let Some(bi) = block_indent {
            if trimmed.is_empty() || indent > bi || (indent == bi && trimmed.starts_with("- ")) {
                if let Some(colon) = line.find(':')
                    && !trimmed.starts_with('#')
                {
                    out.push_str(&line[..=colon]);
                    out.push(' ');
                    out.push_str(REDACTED);
                    if doc_line.ends_with('\n') {
                        out.push('\n');
                    }
                    continue;
                }
                out.push_str(doc_line);
                continue;
            }
            block_indent = None;
        }
        if in_secret_doc && (trimmed == "data:" || trimmed == "stringData:") {
            block_indent = Some(indent);
        }
        out.push_str(doc_line);
    }
    out
}

/// Redacts a JSON value in place and returns its pretty-printed, redacted text form.
pub fn redact_json_to_string(value: &Value, opts: RedactionOptions) -> String {
    let mut v = value.clone();
    if !opts.no_redact {
        redact_json_value(&mut v, false);
    }
    let text = serde_json::to_string_pretty(&v).unwrap_or_default();
    redact_text(&text, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_private_key_blocks_even_without_redaction() {
        // Assemble the PEM armor labels at runtime so the fixture is not committed key material.
        let dash = "-----";
        let pem = format!(
            "before\n{dash}BEGIN PRIVATE KEY{dash}\nAAAA\nBBBB\n{dash}END PRIVATE KEY{dash}\nafter\n{dash}BEGIN EC PRIVATE KEY{dash}\nCCCC\n{dash}END EC PRIVATE KEY{dash}\n"
        );
        let out = redact_text(
            &pem,
            RedactionOptions {
                no_redact: true,
                mask_ips: false,
            },
        );
        assert!(!out.contains("AAAA"), "{out}");
        assert!(!out.contains("CCCC"), "{out}");
        assert!(out.contains("before") && out.contains("after"), "{out}");
    }

    #[test]
    fn redacts_bearer_authorization_and_key_values() {
        let text = "Authorization: Bearer abc.def.ghi\npassword=hunter2 token: t0k3n-xyz\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG\nclient_secret=oidc-secret-1\n";
        let out = redact_text(text, RedactionOptions::default());
        for leak in [
            "abc.def.ghi",
            "hunter2",
            "t0k3n-xyz",
            "wJalrXUtnFEMI",
            "oidc-secret-1",
        ] {
            assert!(!out.contains(leak), "leaked {leak}: {out}");
        }
    }

    #[test]
    fn redacts_kubernetes_secret_payloads() {
        let v = json!({
            "kind": "SecretList",
            "items": [{
                "kind": "Secret",
                "metadata": {"name": "db"},
                "data": {"password": "aHVudGVyMg=="},
                "stringData": {"plain": "clear-text"}
            }]
        });
        let s = redact_json_to_string(&v, RedactionOptions::default());
        assert!(
            !s.contains("aHVudGVyMg==") && !s.contains("clear-text"),
            "{s}"
        );
        assert!(s.contains("\"db\""), "{s}");
    }

    #[test]
    fn redacts_yaml_secret_blocks() {
        let yaml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: aHVudGVyMg==\nstringData:\n  token: abc\ntype: Opaque\n";
        let out = redact_text(yaml, RedactionOptions::default());
        assert!(
            !out.contains("aHVudGVyMg==") && !out.contains("abc"),
            "{out}"
        );
        assert!(out.contains("type: Opaque"), "{out}");
    }

    #[test]
    fn masks_ipv4_last_octet_only_when_enabled() {
        let text = "peer 10.42.0.17 via 192.168.1.200 version 1.2.3 end";
        assert_eq!(
            mask_ipv4(text),
            "peer 10.42.0.xxx via 192.168.1.xxx version 1.2.3 end"
        );
        assert_eq!(redact_text(text, RedactionOptions::default()), text);
    }

    #[test]
    fn private_key_file_names_are_detected() {
        assert!(is_private_key_file("ca.key"));
        assert!(is_private_key_file("tls.KEY"));
        assert!(!is_private_key_file("ca.crt"));
    }
}
