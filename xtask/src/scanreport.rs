//! Report gates for external defensive scanners (Kubescape and kube-bench).
//!
//! The scanners write JSON reports; these gates parse them without extra
//! dependencies and fail closed when a report is missing, malformed, empty,
//! or shows a high or critical Kubescape control failure.

use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut m = BTreeMap::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err(format!("expected ':' at byte {}", self.i));
                    }
                    self.i += 1;
                    let v = self.value()?;
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(m));
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.i)),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(a));
                }
                loop {
                    a.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(a));
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.i)),
                    }
                }
            }
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'n') => self.lit("null", Json::Null),
            Some(_) => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                std::str::from_utf8(&self.b[start..self.i])
                    .ok()
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(Json::Num)
                    .ok_or_else(|| format!("invalid value at byte {start}"))
            }
            None => Err("unexpected end of JSON".into()),
        }
    }

    fn lit(&mut self, lit: &str, v: Json) -> Result<Json, String> {
        if self.b[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            Ok(v)
        } else {
            Err(format!("invalid literal at byte {}", self.i))
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err(format!("expected string at byte {}", self.i));
        }
        self.i += 1;
        let mut units: Vec<u16> = Vec::new();
        loop {
            let Some(&c) = self.b.get(self.i) else {
                return Err("unterminated string".into());
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.b.get(self.i) else {
                        return Err("unterminated escape".into());
                    };
                    self.i += 1;
                    match e {
                        b'"' => units.push(b'"' as u16),
                        b'\\' => units.push(b'\\' as u16),
                        b'/' => units.push(b'/' as u16),
                        b'b' => units.push(8),
                        b'f' => units.push(12),
                        b'n' => units.push(10),
                        b'r' => units.push(13),
                        b't' => units.push(9),
                        b'u' => {
                            let hex = self
                                .b
                                .get(self.i..self.i + 4)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u16::from_str_radix(h, 16).ok())
                                .ok_or("invalid unicode escape")?;
                            self.i += 4;
                            units.push(hex);
                        }
                        _ => return Err("invalid escape".into()),
                    }
                }
                _ => {
                    // Copy raw UTF-8 bytes through as Latin-1 units only for
                    // ASCII; multi-byte sequences are decoded below instead.
                    if c < 0x80 {
                        units.push(c as u16);
                    } else {
                        let start = self.i - 1;
                        let len = if c >= 0xf0 {
                            4
                        } else if c >= 0xe0 {
                            3
                        } else {
                            2
                        };
                        let s = self
                            .b
                            .get(start..start + len)
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .ok_or("invalid UTF-8 in string")?;
                        for u in s.encode_utf16() {
                            units.push(u);
                        }
                        self.i = start + len;
                    }
                }
            }
        }
        String::from_utf16(&units).map_err(|_| "invalid UTF-16 in string".into())
    }
}

fn parse(text: &str) -> Result<Json, String> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

fn load(path: &str) -> Result<Json, String> {
    let text = std::fs::read_to_string(Path::new(path))
        .map_err(|e| format!("cannot read report {path}: {e}"))?;
    parse(&text).map_err(|e| format!("cannot parse report {path}: {e}"))
}

/// Kubescape gate: the scan must have collected cluster resources and
/// evaluated controls, and no high or critical control may have failed.
pub fn kubescape(path: &str) -> bool {
    let report = match load(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan-report: {e}");
            return false;
        }
    };
    let resources = report
        .get("resources")
        .and_then(Json::as_array)
        .map_or(0, <[Json]>::len);
    let Some(Json::Obj(controls)) = report.get("summaryDetails").and_then(|s| s.get("controls"))
    else {
        eprintln!("scan-report: Kubescape report {path} has no summaryDetails.controls");
        return false;
    };
    let mut evaluated = 0usize;
    let mut failed = Vec::new();
    let mut severe = Vec::new();
    for (id, c) in controls {
        let status = c
            .get("statusInfo")
            .and_then(|s| s.get("status"))
            .and_then(Json::as_str)
            .or_else(|| c.get("status").and_then(Json::as_str))
            .unwrap_or("unknown");
        let severity = c
            .get("severity")
            .and_then(Json::as_str)
            .unwrap_or("Unknown");
        let name = c.get("name").and_then(Json::as_str).unwrap_or("");
        if status != "skipped" {
            evaluated += 1;
        }
        if status == "failed" {
            failed.push(format!("{id} {name} ({severity})"));
            if severity.eq_ignore_ascii_case("high") || severity.eq_ignore_ascii_case("critical") {
                severe.push(format!("{id} {name} ({severity})"));
            }
        }
    }
    println!(
        "scan-report: Kubescape {path}: {} resources, {} controls, {evaluated} evaluated, {} failed",
        resources,
        controls.len(),
        failed.len()
    );
    for f in &failed {
        println!("scan-report:   failed control: {f}");
    }
    let mut ok = true;
    if resources == 0 {
        eprintln!("scan-report: Kubescape collected no cluster resources");
        ok = false;
    }
    if evaluated == 0 {
        eprintln!("scan-report: Kubescape evaluated no controls");
        ok = false;
    }
    if !severe.is_empty() {
        eprintln!(
            "scan-report: Kubescape reported {} failed high/critical control(s): {}",
            severe.len(),
            severe.join(", ")
        );
        ok = false;
    }
    println!(
        "scan-report: Kubescape gate {}",
        if ok { "passed" } else { "FAILED" }
    );
    ok
}

/// kube-bench gate: the CIS benchmark run must have produced controls and
/// executed checks. kube-bench audits kubeadm-style node files and processes
/// that a tachyk control plane does not ship, so individual FAIL results are
/// reported for review rather than treated as regressions.
pub fn kube_bench(path: &str) -> bool {
    let report = match load(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan-report: {e}");
            return false;
        }
    };
    let controls = report
        .get("Controls")
        .and_then(Json::as_array)
        .map_or(0, <[Json]>::len);
    let totals = report.get("Totals");
    let count = |k: &str| {
        totals
            .and_then(|t| t.get(k))
            .and_then(Json::as_f64)
            .unwrap_or(0.0) as u64
    };
    let (pass, fail, warn, info) = (
        count("total_pass"),
        count("total_fail"),
        count("total_warn"),
        count("total_info"),
    );
    println!(
        "scan-report: kube-bench {path}: {controls} control groups, PASS {pass}, FAIL {fail}, WARN {warn}, INFO {info}"
    );
    let ok = controls > 0 && totals.is_some() && pass + fail + warn + info > 0;
    if !ok {
        eprintln!("scan-report: kube-bench report is empty or incomplete");
    }
    println!(
        "scan-report: kube-bench gate {}",
        if ok { "passed" } else { "FAILED" }
    );
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_json_and_escapes() {
        let v = parse(r#"{"a":[1,-2.5e1,true,null,"x\"y\u0041\n"],"b":{"c":{}}}"#).unwrap();
        assert_eq!(
            v.get("a").and_then(Json::as_array).unwrap()[4].as_str(),
            Some("x\"yA\n")
        );
        assert!(parse("{\"a\":1} x").is_err());
    }

    #[test]
    fn kubescape_gate_flags_high_failures_only() {
        let template = r###"{"resources":[{}],"summaryDetails":{"controls":{"C-1":{"name":"n","severity":"SEV","statusInfo":{"status":"failed"}},"C-2":{"name":"m","severity":"Low","statusInfo":{"status":"passed"}}}}}"###;
        let mk = |sev: &str| template.replace("SEV", sev);
        let dir = std::env::temp_dir();
        let medium = dir.join("xtask-ks-medium.json");
        let high = dir.join("xtask-ks-high.json");
        std::fs::write(&medium, mk("Medium")).unwrap();
        std::fs::write(&high, mk("High")).unwrap();
        assert!(kubescape(medium.to_str().unwrap()));
        assert!(!kubescape(high.to_str().unwrap()));
        assert!(!kubescape("/nonexistent/report.json"));
    }
}
