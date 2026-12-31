//! Maintenance windows with opt-in automatic upgrades (`tachyk maintenance`).
//!
//! Operators define a recurring weekly maintenance window in an IANA time zone
//! and an automatic upgrade policy (`none`, `patch`, or `minor`). The policy
//! defaults to `none`, so nothing is upgraded automatically unless an operator
//! opts in. The configuration and the last run result are persisted in the
//! cluster store.
//!
//! `tachyk maintenance controller` evaluates the window periodically. Inside the
//! window it looks up newer releases from the release source, verifies the
//! release checksum file and the downloaded archive, runs the existing upgrade
//! pre-flight through `execute_staged_upgrade`, and performs the existing
//! one-node-at-a-time rolling upgrade with automatic rollback. Every run is
//! recorded in the cluster store and as a Kubernetes Event.

use crate::upgrade::{
    StagedUpgradeConfig, SupplyChainCheck, UpgradePhase, compute_file_sha256,
    execute_staged_upgrade,
};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_api::{Client, Endpoint};
use tachyk_store::{Store, StoreConfig};

pub const CONFIG_KEY: &[u8] = b"tachyk/system/maintenance/config";
pub const STATUS_KEY: &[u8] = b"tachyk/system/maintenance/status";
const EVENT_PREFIX: &str = "k8s/v1/events/kube-system/";
const DEFAULT_RELEASE_SOURCE: &str = "https://github.com/tachyk/tachyk/releases";
const GITHUB_API_RELEASES: &str =
    "https://api.github.com/repos/tachyk/tachyk/releases?per_page=100";

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum AutoUpgrade {
    /// Never upgrade automatically (default).
    #[default]
    None,
    /// Apply newer patch releases of the current minor version.
    Patch,
    /// Apply newer patch and minor releases of the current major version.
    Minor,
}

impl AutoUpgrade {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoUpgrade::None => "none",
            AutoUpgrade::Patch => "patch",
            AutoUpgrade::Minor => "minor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Default)]
pub enum MaintenanceOutput {
    #[default]
    Text,
    Json,
}

/// Flags shared by controller and run-now that describe the local node.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct ExecutionArgs {
    /// Comma-separated control-plane endpoints used for pre-flight and the rolling upgrade (defaults to --addr).
    #[arg(long)]
    endpoints: Option<String>,
    /// Installed tachyk binary that the rolling upgrade replaces (default: the running executable).
    #[arg(long)]
    install_path: Option<PathBuf>,
    /// Command executed after each binary swap to restart or reload the target node (receives TACHYK_UPGRADE_TARGET).
    #[arg(long)]
    reload_cmd: Option<String>,
    /// Override the release source (directory, file:// directory, or HTTP base URL serving releases.json).
    #[arg(long, env = "TACHYK_RELEASE_SOURCE")]
    release_source: Option<String>,
    /// Health and quorum readiness timeout per node in seconds.
    #[arg(long, default_value_t = 30)]
    health_timeout_secs: u64,
    /// Worker pod drain timeout in seconds.
    #[arg(long, default_value_t = 30)]
    drain_timeout_secs: u64,
}

#[derive(Subcommand, Debug)]
pub enum MaintenanceCmd {
    /// Configure the maintenance window and automatic upgrade policy (stored in the cluster store).
    Set {
        /// Maintenance window, for example "Sun 02:00-04:00 Europe/Berlin" or "Daily 23:30-01:00 UTC".
        #[arg(long)]
        window: Option<String>,
        /// Automatic upgrade policy: none (default, opt-in), patch, or minor.
        #[arg(long, value_enum)]
        auto_upgrade: Option<AutoUpgrade>,
        /// Release channel to follow (only "stable" is supported).
        #[arg(long)]
        channel: Option<String>,
        /// Release source used to discover newer releases (default: GitHub Releases of tachyk/tachyk).
        #[arg(long)]
        release_source: Option<String>,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = MaintenanceOutput::Text)]
        output: MaintenanceOutput,
    },
    /// Show the maintenance window, next window start, last run result, and pending upgrade.
    Status {
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = MaintenanceOutput::Text)]
        output: MaintenanceOutput,
    },
    /// Run one maintenance pass now, ignoring the window but still honoring the automatic upgrade policy.
    RunNow {
        #[command(flatten)]
        exec: ExecutionArgs,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = MaintenanceOutput::Text)]
        output: MaintenanceOutput,
    },
    /// Run the maintenance controller loop that applies automatic upgrades inside the window.
    Controller {
        #[command(flatten)]
        exec: ExecutionArgs,
        /// Seconds between maintenance evaluations.
        #[arg(long, default_value_t = 30)]
        interval_secs: u64,
        /// Evaluate once and exit (useful for timers and tests).
        #[arg(long)]
        once: bool,
    },
}

// ---------------------------------------------------------------------------
// Persisted configuration and status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceConfig {
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub auto_upgrade: AutoUpgrade,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub release_source: Option<String>,
}

fn default_channel() -> String {
    "stable".to_string()
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            window: None,
            auto_upgrade: AutoUpgrade::None,
            channel: default_channel(),
            release_source: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LastRun {
    pub finished_unix_secs: u64,
    pub trigger: String,
    /// succeeded | rolled_back | failed | blocked | up_to_date | skipped
    pub result: String,
    pub from_version: Option<String>,
    pub target_version: Option<String>,
    pub message: String,
    /// Start of the window occurrence in which an automatic run happened.
    pub window_start_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MaintenanceRecord {
    #[serde(default)]
    pub last_run: Option<LastRun>,
    /// Target versions that failed or rolled back, keyed by version, never retried automatically.
    #[serde(default)]
    pub failed_versions: BTreeMap<String, String>,
    #[serde(default)]
    pub pending_upgrade: Option<String>,
    #[serde(default)]
    pub installed_version: Option<String>,
    /// SHA-256 of the installed binary after the last successful automatic upgrade.
    #[serde(default)]
    pub installed_sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// Time zones (TZif reader with POSIX TZ footer for dates beyond the table)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TtInfo {
    gmtoff: i64,
    isdst: bool,
}

#[derive(Debug, Clone)]
enum PosixRule {
    /// Month, week (5 = last), weekday (0 = Sunday).
    Mwd { month: u32, week: u32, day: u32 },
    /// Zero-based day of year, Feb 29 never counted.
    JulianNoLeap(u32),
    /// Zero-based day of year, Feb 29 counted.
    ZeroBased(u32),
}

#[derive(Debug, Clone)]
struct PosixTz {
    std_off: i64,
    dst_off: Option<i64>,
    start: Option<(PosixRule, i64)>,
    end: Option<(PosixRule, i64)>,
}

#[derive(Debug, Clone)]
pub struct TimeZone {
    name: String,
    transitions: Vec<i64>,
    indices: Vec<u8>,
    types: Vec<TtInfo>,
    footer: Option<PosixTz>,
}

fn be_u32(b: &[u8], pos: usize) -> Result<u32, String> {
    b.get(pos..pos + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| "truncated TZif data".to_string())
}

fn be_i32(b: &[u8], pos: usize) -> Result<i32, String> {
    be_u32(b, pos).map(|v| v as i32)
}

fn be_i64(b: &[u8], pos: usize) -> Result<i64, String> {
    b.get(pos..pos + 8)
        .map(|s| i64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or_else(|| "truncated TZif data".to_string())
}

struct Block {
    transitions: Vec<i64>,
    indices: Vec<u8>,
    types: Vec<TtInfo>,
    end: usize,
}

fn parse_block(b: &[u8], start: usize, wide: bool) -> Result<Block, String> {
    let h = start;
    if b.get(h..h + 4) != Some(b"TZif") {
        return Err("invalid TZif magic".to_string());
    }
    let isut = be_u32(b, h + 20)? as usize;
    let isstd = be_u32(b, h + 24)? as usize;
    let leap = be_u32(b, h + 28)? as usize;
    let timecnt = be_u32(b, h + 32)? as usize;
    let typecnt = be_u32(b, h + 36)? as usize;
    let charcnt = be_u32(b, h + 40)? as usize;
    let tsize = if wide { 8 } else { 4 };
    let mut pos = h + 44;
    let mut transitions = Vec::with_capacity(timecnt);
    for i in 0..timecnt {
        let t = if wide {
            be_i64(b, pos + i * 8)?
        } else {
            be_i32(b, pos + i * 4)? as i64
        };
        transitions.push(t);
    }
    pos += timecnt * tsize;
    let indices = b
        .get(pos..pos + timecnt)
        .ok_or("truncated TZif transition indices")?
        .to_vec();
    pos += timecnt;
    let mut types = Vec::with_capacity(typecnt);
    for i in 0..typecnt {
        let p = pos + i * 6;
        let gmtoff = be_i32(b, p)? as i64;
        let isdst = *b.get(p + 4).ok_or("truncated TZif type")? != 0;
        types.push(TtInfo { gmtoff, isdst });
    }
    pos += typecnt * 6;
    pos += charcnt;
    pos += leap * (tsize + 4);
    pos += isstd + isut;
    if pos > b.len() {
        return Err("truncated TZif block".to_string());
    }
    Ok(Block {
        transitions,
        indices,
        types,
        end: pos,
    })
}

fn parse_posix_offset(s: &str) -> Result<(i64, &str), String> {
    // Returns seconds east of UTC (POSIX sign is inverted) and the remainder.
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut sign = 1i64;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        if bytes[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let start = i;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b':') {
        i += 1;
    }
    if i == start {
        return Err(format!("invalid POSIX TZ offset in '{s}'"));
    }
    let mut parts = s[start..i].split(':');
    let hh: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| "bad hour")?;
    let mm: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| "bad minute")?;
    let ss: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| "bad second")?;
    // POSIX offsets are added to local time to get UTC, so east = -posix.
    Ok((-sign * (hh * 3600 + mm * 60 + ss), &s[i..]))
}

fn skip_abbrev(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('<') {
        return rest.split_once('>').map(|(_, r)| r).unwrap_or("");
    }
    s.trim_start_matches(|c: char| c.is_ascii_alphabetic())
}

fn parse_rule(s: &str) -> Result<(PosixRule, i64), String> {
    let (rule, time) = match s.split_once('/') {
        Some((r, t)) => (r, Some(t)),
        None => (s, None),
    };
    let rule = if let Some(m) = rule.strip_prefix('M') {
        let nums: Vec<u32> = m
            .split('.')
            .map(|n| n.parse::<u32>().map_err(|_| format!("invalid rule '{s}'")))
            .collect::<Result<_, _>>()?;
        if nums.len() != 3 {
            return Err(format!("invalid rule '{s}'"));
        }
        PosixRule::Mwd {
            month: nums[0],
            week: nums[1],
            day: nums[2],
        }
    } else if let Some(j) = rule.strip_prefix('J') {
        PosixRule::JulianNoLeap(j.parse::<u32>().map_err(|_| "invalid J rule")? - 1)
    } else {
        PosixRule::ZeroBased(
            rule.parse::<u32>()
                .map_err(|_| format!("invalid rule '{s}'"))?,
        )
    };
    let secs = match time {
        None => 7200,
        Some(t) => {
            let (east, _) = parse_posix_offset(t)?;
            // parse_posix_offset inverted the sign; undo it for wall-clock times.
            let neg = t.starts_with('-');
            let v = east.abs();
            if neg { -v } else { v }
        }
    };
    Ok((rule, secs))
}

fn parse_posix_tz(s: &str) -> Result<PosixTz, String> {
    let s = s.trim();
    let rest = skip_abbrev(s);
    let (std_off, rest) = parse_posix_offset(rest)?;
    if rest.is_empty() {
        return Ok(PosixTz {
            std_off,
            dst_off: None,
            start: None,
            end: None,
        });
    }
    let rest = skip_abbrev(rest);
    let (dst_off, rest) = if rest.is_empty() || rest.starts_with(',') {
        (std_off + 3600, rest)
    } else {
        let (o, r) = parse_posix_offset(rest)?;
        (o, r)
    };
    let rules = rest
        .strip_prefix(',')
        .ok_or_else(|| format!("invalid POSIX TZ '{s}'"))?;
    let (start_s, end_s) = rules
        .split_once(',')
        .ok_or_else(|| format!("POSIX TZ '{s}' lacks an end rule"))?;
    Ok(PosixTz {
        std_off,
        dst_off: Some(dst_off),
        start: Some(parse_rule(start_s)?),
        end: Some(parse_rule(end_s)?),
    })
}

fn bundled_zones() -> Result<&'static BTreeMap<String, Vec<u8>>, String> {
    static ZONES: std::sync::OnceLock<Result<BTreeMap<String, Vec<u8>>, String>> =
        std::sync::OnceLock::new();
    ZONES
        .get_or_init(|| {
            let compressed: &[u8] = include_bytes!("maintenance-zoneinfo.gz");
            let mut data = Vec::new();
            flate2::read::GzDecoder::new(compressed)
                .read_to_end(&mut data)
                .map_err(|e| format!("cannot read bundled time zones: {e}"))?;
            let bad = || "invalid bundled time zone data".to_string();
            let count = be_u32(&data, 0)? as usize;
            let mut pos = 4usize;
            let mut index = Vec::with_capacity(count);
            for _ in 0..count {
                let len = data.get(pos..pos + 2).ok_or_else(bad)?;
                let len = u16::from_be_bytes([len[0], len[1]]) as usize;
                pos += 2;
                let name = data.get(pos..pos + len).ok_or_else(bad)?;
                let name = std::str::from_utf8(name).map_err(|_| bad())?.to_string();
                pos += len;
                let offset = be_u32(&data, pos)? as usize;
                let size = be_u32(&data, pos + 4)? as usize;
                pos += 8;
                index.push((name, offset, size));
            }
            let mut zones = BTreeMap::new();
            for (name, offset, size) in index {
                let start = pos + offset;
                let zone = data.get(start..start + size).ok_or_else(bad)?;
                zones.insert(name, zone.to_vec());
            }
            Ok(zones)
        })
        .as_ref()
        .map_err(|e| e.clone())
}

impl TimeZone {
    pub fn load(name: &str) -> Result<TimeZone, String> {
        let name = name.trim();
        if name.is_empty()
            || name.starts_with('/')
            || name.contains("..")
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
        {
            return Err(format!("invalid time zone '{name}'"));
        }
        let candidates = [
            PathBuf::from("/usr/share/zoneinfo").join(name),
            PathBuf::from("/usr/share/lib/zoneinfo").join(name),
            PathBuf::from("/etc/zoneinfo").join(name),
        ];
        if let Some(path) = candidates.iter().find(|p| p.is_file()) {
            let bytes =
                fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            return Self::parse(name, &bytes);
        }
        Self::load_bundled(name)
    }

    /// Loads a time zone from the public-domain IANA database embedded in the binary.
    fn load_bundled(name: &str) -> Result<TimeZone, String> {
        let unknown = || format!("unknown time zone '{name}'");
        let bundle = bundled_zones()?;
        let bytes = bundle.get(name).ok_or_else(unknown)?;
        Self::parse(name, bytes)
    }

    pub fn parse(name: &str, b: &[u8]) -> Result<TimeZone, String> {
        let version = *b.get(4).ok_or("truncated TZif header")?;
        let (block, footer) = if version == b'2' || version == b'3' || version == b'4' {
            let v1 = parse_block(b, 0, false)?;
            let v2 = parse_block(b, v1.end, true)?;
            let tail = &b[v2.end..];
            let footer = if tail.first() == Some(&b'\n') {
                let rest = &tail[1..];
                let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
                let s = String::from_utf8_lossy(&rest[..end]).to_string();
                if s.trim().is_empty() {
                    None
                } else {
                    parse_posix_tz(&s).ok()
                }
            } else {
                None
            };
            (v2, footer)
        } else {
            (parse_block(b, 0, false)?, None)
        };
        if block.types.is_empty() {
            return Err(format!("time zone '{name}' has no offset records"));
        }
        Ok(TimeZone {
            name: name.to_string(),
            transitions: block.transitions,
            indices: block.indices,
            types: block.types,
            footer,
        })
    }

    fn type_before_first(&self) -> &TtInfo {
        self.types
            .iter()
            .find(|t| !t.isdst)
            .unwrap_or(&self.types[0])
    }

    /// UTC offset in seconds east of UTC and DST flag at a UTC instant.
    pub fn offset_at(&self, utc: i64) -> (i64, bool) {
        if let Some(last) = self.transitions.last()
            && utc >= *last
            && let Some(f) = &self.footer
            && (self.transitions.is_empty() || utc > *last)
        {
            return posix_offset_at(f, utc);
        }
        let idx = self.transitions.partition_point(|&t| t <= utc);
        if idx == 0 {
            let t = self.type_before_first();
            return (t.gmtoff, t.isdst);
        }
        let ti = self.indices[idx - 1] as usize;
        let t = &self.types[ti.min(self.types.len() - 1)];
        (t.gmtoff, t.isdst)
    }

    fn candidate_offsets(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self.types.iter().map(|t| t.gmtoff).collect();
        if let Some(f) = &self.footer {
            v.push(f.std_off);
            if let Some(d) = f.dst_off {
                v.push(d);
            }
        }
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Resolves a local wall-clock time (seconds since epoch interpreted as local)
    /// to all matching UTC instants: none in a spring-forward gap, two in a fall-back overlap.
    pub fn resolve_local(&self, local: i64) -> Vec<i64> {
        let mut out = Vec::new();
        for off in self.candidate_offsets() {
            let utc = local - off;
            if self.offset_at(utc).0 == off && !out.contains(&utc) {
                out.push(utc);
            }
        }
        out.sort_unstable();
        out
    }

    /// UTC instant of a local wall-clock time, choosing the earliest occurrence in an
    /// overlap and the transition instant when the time falls into a gap.
    pub fn local_to_utc_lenient(&self, local: i64) -> i64 {
        let r = self.resolve_local(local);
        if let Some(first) = r.first() {
            return *first;
        }
        // Gap: advance to the first valid local instant after the gap.
        for delta in 1..=4 * 3600 {
            let r = self.resolve_local(local + delta);
            if let Some(first) = r.first() {
                return *first;
            }
        }
        local
    }

    /// Latest UTC instant of a local wall-clock time (latest occurrence in an overlap).
    pub fn local_to_utc_latest(&self, local: i64) -> i64 {
        let r = self.resolve_local(local);
        if let Some(last) = r.last() {
            return *last;
        }
        self.local_to_utc_lenient(local)
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 0 = Sunday.
pub fn weekday_from_days(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn rule_day_of_year(rule: &PosixRule, year: i64) -> i64 {
    // Returns zero-based day of year (counting Feb 29).
    match *rule {
        PosixRule::Mwd { month, week, day } => {
            let first = days_from_civil(year, month, 1);
            let first_wd = weekday_from_days(first);
            let mut d = 1 + ((day + 7 - first_wd) % 7) as i64;
            d += 7 * (week as i64 - 1);
            let dim = days_in_month(year, month) as i64;
            while d > dim {
                d -= 7;
            }
            days_from_civil(year, month, d as u32) - days_from_civil(year, 1, 1)
        }
        PosixRule::JulianNoLeap(n) => {
            let leap_adjust = if is_leap(year) && n >= 59 { 1 } else { 0 };
            n as i64 + leap_adjust
        }
        PosixRule::ZeroBased(n) => n as i64,
    }
}

fn posix_offset_at(f: &PosixTz, utc: i64) -> (i64, bool) {
    let Some(dst_off) = f.dst_off else {
        return (f.std_off, false);
    };
    let (Some((start_rule, start_t)), Some((end_rule, end_t))) = (&f.start, &f.end) else {
        return (f.std_off, false);
    };
    // Determine local year using standard offset.
    let (year, _, _) = civil_from_days((utc + f.std_off).div_euclid(86400));
    let year_start = days_from_civil(year, 1, 1) * 86400;
    // Start rule time is wall clock in standard time; end rule time in DST.
    let start_utc = year_start + rule_day_of_year(start_rule, year) * 86400 + start_t - f.std_off;
    let end_utc = year_start + rule_day_of_year(end_rule, year) * 86400 + end_t - dst_off;
    let in_dst = if start_utc < end_utc {
        utc >= start_utc && utc < end_utc
    } else {
        utc >= start_utc || utc < end_utc
    };
    if in_dst {
        (dst_off, true)
    } else {
        (f.std_off, false)
    }
}

// ---------------------------------------------------------------------------
// Maintenance window
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub spec: String,
    /// None = every day.
    pub weekday: Option<u32>,
    pub start_secs: i64,
    pub end_secs: i64,
    pub tz_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurrence {
    pub start_utc: i64,
    pub end_utc: i64,
}

fn parse_hhmm(s: &str) -> Result<i64, String> {
    let (h, m) = s
        .split_once(':')
        .ok_or_else(|| format!("invalid time '{s}', expected HH:MM"))?;
    if h.len() != 2 || m.len() != 2 {
        return Err(format!("invalid time '{s}', expected HH:MM"));
    }
    let h: i64 = h.parse().map_err(|_| format!("invalid time '{s}'"))?;
    let m: i64 = m.parse().map_err(|_| format!("invalid time '{s}'"))?;
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return Err(format!("time '{s}' is out of range"));
    }
    Ok(h * 3600 + m * 60)
}

fn parse_weekday(s: &str) -> Result<Option<u32>, String> {
    let l = s.to_ascii_lowercase();
    let wd = match l.as_str() {
        "sun" | "sunday" => 0,
        "mon" | "monday" => 1,
        "tue" | "tues" | "tuesday" => 2,
        "wed" | "wednesday" => 3,
        "thu" | "thur" | "thurs" | "thursday" => 4,
        "fri" | "friday" => 5,
        "sat" | "saturday" => 6,
        "daily" | "*" => return Ok(None),
        _ => {
            return Err(format!("invalid weekday '{s}', expected Mon..Sun or Daily"));
        }
    };
    Ok(Some(wd))
}

impl Window {
    /// Parses "<Day> <HH:MM>-<HH:MM> <IANA time zone>". When the end time is not
    /// after the start time the window crosses midnight into the next day.
    pub fn parse(spec: &str) -> Result<(Window, TimeZone), String> {
        let parts: Vec<&str> = spec.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid maintenance window '{spec}', expected '<Day> <HH:MM>-<HH:MM> <TimeZone>'"
            ));
        }
        let weekday = parse_weekday(parts[0])?;
        let (s, e) = parts[1]
            .split_once('-')
            .ok_or_else(|| format!("invalid time range '{}', expected HH:MM-HH:MM", parts[1]))?;
        let start_secs = parse_hhmm(s)?;
        let end_secs = parse_hhmm(e)?;
        if start_secs == end_secs {
            return Err("maintenance window start and end must differ".to_string());
        }
        let tz = TimeZone::load(parts[2])?;
        Ok((
            Window {
                spec: spec.trim().to_string(),
                weekday,
                start_secs,
                end_secs,
                tz_name: parts[2].to_string(),
            },
            tz,
        ))
    }

    pub fn crosses_midnight(&self) -> bool {
        self.end_secs <= self.start_secs
    }

    fn occurrence_for_day(&self, tz: &TimeZone, day: i64) -> Occurrence {
        let start_local = day * 86400 + self.start_secs;
        let end_day = if self.crosses_midnight() {
            day + 1
        } else {
            day
        };
        let end_local = end_day * 86400 + self.end_secs;
        Occurrence {
            start_utc: tz.local_to_utc_lenient(start_local),
            end_utc: tz.local_to_utc_latest(end_local),
        }
    }

    /// Occurrences whose start day is within [now - 2 days, now + 8 days] in local time.
    fn nearby_occurrences(&self, tz: &TimeZone, now_utc: i64) -> Vec<Occurrence> {
        let (off, _) = tz.offset_at(now_utc);
        let today = (now_utc + off).div_euclid(86400);
        let mut out = Vec::new();
        for day in (today - 2)..=(today + 8) {
            if let Some(wd) = self.weekday
                && weekday_from_days(day) != wd
            {
                continue;
            }
            out.push(self.occurrence_for_day(tz, day));
        }
        out.sort_by_key(|o| o.start_utc);
        out
    }

    /// The occurrence containing `now_utc` (start inclusive, end exclusive).
    pub fn current_occurrence(&self, tz: &TimeZone, now_utc: i64) -> Option<Occurrence> {
        self.nearby_occurrences(tz, now_utc)
            .into_iter()
            .find(|o| o.start_utc <= now_utc && now_utc < o.end_utc)
    }

    /// Start of the next occurrence strictly after `now_utc`.
    pub fn next_start(&self, tz: &TimeZone, now_utc: i64) -> Option<i64> {
        self.nearby_occurrences(tz, now_utc)
            .into_iter()
            .map(|o| o.start_utc)
            .find(|&s| s > now_utc)
    }
}

pub fn format_utc(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn format_in_zone(tz: &TimeZone, ts: i64) -> String {
    let (off, _) = tz.offset_at(ts);
    let local = ts + off;
    let days = local.div_euclid(86400);
    let secs = local.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.abs();
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02} ({})",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        a / 3600,
        (a % 3600) / 60,
        tz.name
    )
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Versions and release selection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim().trim_start_matches('v');
        if s.contains('-') || s.contains('+') {
            return None;
        }
        let mut it = s.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        let patch = it.next()?.parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(Version {
            major,
            minor,
            patch,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Selects the newest release allowed by the policy. Major upgrades are never automatic.
pub fn select_target(
    current: Version,
    policy: AutoUpgrade,
    available: &[Version],
) -> Option<Version> {
    let mut best: Option<Version> = None;
    for &v in available {
        if v <= current || v.major != current.major {
            continue;
        }
        let allowed = match policy {
            AutoUpgrade::None => false,
            AutoUpgrade::Patch => v.minor == current.minor,
            AutoUpgrade::Minor => true,
        };
        if allowed && best.is_none_or(|b| v > b) {
            best = Some(v);
        }
    }
    best
}

/// Newest release newer than current, regardless of policy (reported as pending).
pub fn newest_available(current: Version, available: &[Version]) -> Option<Version> {
    available
        .iter()
        .copied()
        .filter(|v| *v > current && v.major == current.major)
        .max()
}

#[derive(Debug, Clone, Deserialize)]
struct ReleaseEntry {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub version: Version,
}

enum Source {
    Dir(PathBuf),
    Http(String),
    GitHub,
}

fn classify_source(src: &str) -> Source {
    if src == DEFAULT_RELEASE_SOURCE || src == "github" {
        Source::GitHub
    } else if let Some(p) = src.strip_prefix("file://") {
        Source::Dir(PathBuf::from(p))
    } else if src.starts_with("http://") || src.starts_with("https://") {
        Source::Http(src.trim_end_matches('/').to_string())
    } else {
        Source::Dir(PathBuf::from(src))
    }
}

async fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("tachyk/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let mut req = client.get(url);
    if url.starts_with("https://api.github.com/")
        && let Ok(tok) = std::env::var("GITHUB_TOKEN")
        && !tok.is_empty()
    {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: HTTP {}", resp.status()));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("GET {url}: {e}"))
}

async fn fetch_source_file(source: &str, rel: &str) -> Result<Vec<u8>, String> {
    match classify_source(source) {
        Source::Dir(d) => {
            let p = d.join(rel);
            fs::read(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))
        }
        Source::Http(base) => {
            if rel == "releases.json" {
                http_get(&format!("{base}/releases.json")).await
            } else {
                http_get(&format!("{base}/{rel}")).await
            }
        }
        Source::GitHub => {
            if rel == "releases.json" {
                http_get(GITHUB_API_RELEASES).await
            } else {
                http_get(&format!("{DEFAULT_RELEASE_SOURCE}/download/{rel}")).await
            }
        }
    }
}

pub async fn list_releases(source: &str, channel: &str) -> Result<Vec<Release>, String> {
    if channel != "stable" {
        return Err(format!(
            "unsupported release channel '{channel}' (only 'stable' is supported)"
        ));
    }
    let bytes = fetch_source_file(source, "releases.json").await?;
    let entries: Vec<ReleaseEntry> =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid release list: {e}"))?;
    Ok(entries
        .into_iter()
        .filter(|e| !e.draft && !e.prerelease)
        .filter_map(|e| {
            Version::parse(&e.tag_name).map(|version| Release {
                tag: if e.tag_name.starts_with('v') {
                    e.tag_name.clone()
                } else {
                    format!("v{}", e.tag_name)
                },
                version,
            })
        })
        .collect())
}

fn platform_asset(tag: &str) -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    format!("tachyk-{tag}-{os}-{arch}.tar.gz")
}

fn checksum_file_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "SHA256SUMS-darwin"
    } else {
        "SHA256SUMS"
    }
}

pub fn lookup_checksum(sums: &str, file: &str) -> Option<String> {
    for line in sums.lines() {
        let mut it = line.split_whitespace();
        let (Some(sum), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*').trim_start_matches("./");
        if name == file && sum.len() == 64 && sum.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(sum.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Downloads the release archive, verifies it against the release checksum file,
/// extracts the tachyk binary, and returns its path and SHA-256 digest.
pub async fn download_verified_release(
    source: &str,
    release: &Release,
    work_dir: &Path,
) -> Result<(PathBuf, String, String, String), String> {
    fs::create_dir_all(work_dir).map_err(|e| format!("create {}: {e}", work_dir.display()))?;
    let asset = platform_asset(&release.tag);
    let sums_name = checksum_file_name();
    let sums = fetch_source_file(source, &format!("{}/{sums_name}", release.tag)).await?;
    let sums_bundle = fetch_source_file(
        source,
        &format!("{}/{sums_name}.sigstore.json", release.tag),
    )
    .await
    .map_err(|e| format!("missing Cosign/Sigstore bundle for {sums_name}: {e}"))?;
    let sums_path = work_dir.join(sums_name);
    let sums_bundle_path = work_dir.join(format!("{sums_name}.sigstore.json"));
    fs::write(&sums_path, &sums).map_err(|e| format!("write {}: {e}", sums_path.display()))?;
    fs::write(&sums_bundle_path, &sums_bundle)
        .map_err(|e| format!("write {}: {e}", sums_bundle_path.display()))?;
    // Test-only override so maintenance integration tests can verify synthetic
    // Sigstore bundles. Release builds ignore the variable and always use the
    // embedded Sigstore public-good trust root.
    #[cfg(debug_assertions)]
    let trust_root_json = match std::env::var("TACHYK_TRUST_ROOT") {
        Ok(p) if !p.trim().is_empty() => {
            Some(fs::read_to_string(&p).map_err(|e| format!("read TACHYK_TRUST_ROOT {p}: {e}"))?)
        }
        _ => None,
    };
    #[cfg(not(debug_assertions))]
    let trust_root_json: Option<String> = None;
    let policy = tachyk_security::VerifyPolicy {
        trust_root_json,
        identity_regexp: tachyk_security::release_identity_regexp_for_tag(&release.tag),
        ..tachyk_security::VerifyPolicy::default()
    };
    let verified_sums =
        tachyk_security::verify_sigstore_bundle(&sums_path, &sums_bundle_path, &policy)
            .map_err(|e| format!("Sigstore verification failed for {sums_name}: {e}"))?;
    let sums_text = String::from_utf8_lossy(&sums).to_string();
    let expected = lookup_checksum(&sums_text, &asset)
        .ok_or_else(|| format!("{sums_name} of {} has no entry for {asset}", release.tag))?;
    let archive = fetch_source_file(source, &format!("{}/{asset}", release.tag)).await?;
    let actual = sha256_hex(&archive);
    if actual != expected {
        return Err(format!(
            "checksum verification failed for {asset}: expected {expected}, got {actual}"
        ));
    }
    let decoder = flate2::read::GzDecoder::new(archive.as_slice());
    let mut tar = tar::Archive::new(decoder);
    let bin_path = work_dir.join(format!("tachyk-{}", release.version));
    let mut found = false;
    for entry in tar
        .entries()
        .map_err(|e| format!("read archive {asset}: {e}"))?
    {
        let mut entry = entry.map_err(|e| format!("read archive {asset}: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("read archive entry: {e}"))?
            .into_owned();
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!("archive {asset} contains an unsafe path"));
        }
        if path.file_name().is_some_and(|n| n == "tachyk") && entry.header().entry_type().is_file()
        {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("extract tachyk from {asset}: {e}"))?;
            fs::write(&bin_path, &buf).map_err(|e| format!("write {}: {e}", bin_path.display()))?;
            found = true;
            break;
        }
    }
    if !found {
        return Err(format!("archive {asset} does not contain a tachyk binary"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", bin_path.display()))?;
    }
    let (_, bin_sha) = compute_file_sha256(&bin_path)?;
    Ok((bin_path, bin_sha, actual, verified_sums.identity))
}

// ---------------------------------------------------------------------------
// Cluster store access
// ---------------------------------------------------------------------------

enum StoreAccess {
    Remote(Box<Client>),
    Local(Box<Store>),
}

impl StoreAccess {
    async fn open(data_dir: &Path, addr: Option<&str>) -> Result<Self, String> {
        if let Some(a) = addr {
            let ep = Endpoint::parse(a).map_err(|e| format!("invalid --addr {a}: {e}"))?;
            let c = crate::upgrade::connect_upgrade_client(&ep)
                .await
                .map_err(|e| format!("connect {a}: {e}"))?;
            Ok(StoreAccess::Remote(Box::new(c)))
        } else {
            let s = Store::open(data_dir, StoreConfig::default())
                .map_err(|e| format!("open store {}: {e}", data_dir.display()))?;
            Ok(StoreAccess::Local(Box::new(s)))
        }
    }

    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        match self {
            StoreAccess::Remote(c) => c
                .get_consistent(key)
                .await
                .map(|o| o.map(|e| e.value.to_vec()))
                .map_err(|e| format!("store get: {e}")),
            StoreAccess::Local(s) => Ok(s.get(key).map(|e| e.value.to_vec())),
        }
    }

    async fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), String> {
        match self {
            StoreAccess::Remote(c) => c
                .put(key, value, true)
                .await
                .map(|_| ())
                .map_err(|e| format!("store put: {e}")),
            StoreAccess::Local(s) => {
                let r = s.put(key.to_vec(), value.to_vec());
                s.wait_durable_blocking(r.map_err(|e| format!("store put: {e}"))?.revision)
                    .map_err(|e| format!("store durability: {e}"))
            }
        }
    }
}

async fn load_config(st: &mut StoreAccess) -> Result<MaintenanceConfig, String> {
    match st.get(CONFIG_KEY).await? {
        Some(v) => {
            serde_json::from_slice(&v).map_err(|e| format!("invalid maintenance config: {e}"))
        }
        None => Ok(MaintenanceConfig::default()),
    }
}

async fn load_record(st: &mut StoreAccess) -> Result<MaintenanceRecord, String> {
    match st.get(STATUS_KEY).await? {
        Some(v) => {
            serde_json::from_slice(&v).map_err(|e| format!("invalid maintenance status: {e}"))
        }
        None => Ok(MaintenanceRecord::default()),
    }
}

async fn save_record(st: &mut StoreAccess, rec: &MaintenanceRecord) -> Result<(), String> {
    let v = serde_json::to_vec(rec).map_err(|e| e.to_string())?;
    st.put(STATUS_KEY, &v).await
}

async fn record_event(
    st: &mut StoreAccess,
    reason: &str,
    message: &str,
    event_type: &str,
    now: i64,
) -> Result<(), String> {
    let name = format!("tachyk-maintenance.{now:x}.{:x}", std::process::id());
    let ts = format_utc(now);
    let ev = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"name": name, "namespace": "kube-system", "creationTimestamp": ts},
        "involvedObject": {"apiVersion": "v1", "kind": "Namespace", "name": "kube-system"},
        "reason": reason,
        "message": message,
        "type": event_type,
        "source": {"component": "tachyk-maintenance"},
        "reportingComponent": "tachyk-maintenance",
        "firstTimestamp": ts,
        "lastTimestamp": ts,
        "count": 1,
    });
    let key = format!("{EVENT_PREFIX}{name}");
    st.put(key.as_bytes(), ev.to_string().as_bytes()).await
}

// ---------------------------------------------------------------------------
// Maintenance execution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ExecOptions {
    endpoints: Vec<String>,
    install_path: PathBuf,
    reload_cmd: Option<String>,
    release_source: Option<String>,
    health_timeout: Duration,
    drain_timeout: Duration,
    data_dir: PathBuf,
}

fn installed_version(install_path: &Path) -> String {
    let fallback = env!("CARGO_PKG_VERSION").to_string();
    if !install_path.exists() {
        return fallback;
    }
    match std::process::Command::new(install_path)
        .arg("--version")
        .output()
    {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout);
            s.split_whitespace()
                .find_map(|t| Version::parse(t).map(|v| v.to_string()))
                .unwrap_or(fallback)
        }
        _ => fallback,
    }
}

async fn run_reload_hook(cmd: &str, target: &str) -> Result<(), String> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(());
    }
    let out = tokio::process::Command::new(parts[0])
        .args(&parts[1..])
        .env("TACHYK_UPGRADE_TARGET", target)
        .output()
        .await
        .map_err(|e| format!("failed to spawn reload command '{}': {e}", parts[0]))?;
    if !out.status.success() {
        return Err(format!(
            "reload command '{}' exited with {}: {}",
            cmd,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    Window,
    RunNow,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Trigger::Window => "window",
            Trigger::RunNow => "run-now",
        }
    }
}

/// Evaluates maintenance once. Returns the recorded run, if a run happened.
async fn evaluate_once(
    st: &mut StoreAccess,
    opts: &ExecOptions,
    trigger: Trigger,
    now: i64,
) -> Result<Option<LastRun>, String> {
    let cfg = load_config(st).await?;
    let mut rec = load_record(st).await?;

    let mut window_start = None;
    if trigger == Trigger::Window {
        let Some(spec) = cfg.window.as_deref() else {
            return Ok(None);
        };
        let (window, tz) = Window::parse(spec)?;
        let Some(occ) = window.current_occurrence(&tz, now) else {
            return Ok(None);
        };
        window_start = Some(occ.start_utc);
    }

    let source = opts
        .release_source
        .clone()
        .or_else(|| cfg.release_source.clone())
        .unwrap_or_else(|| DEFAULT_RELEASE_SOURCE.to_string());
    let mut current_str = installed_version(&opts.install_path);
    // The recorded version wins when the installed binary is exactly the one a
    // previous successful run installed but reports an older version string.
    if let (Some(sha), Some(v)) = (&rec.installed_sha256, &rec.installed_version)
        && let Ok((_, cur_sha)) = compute_file_sha256(&opts.install_path)
        && &cur_sha == sha
        && let (Some(rv), Some(bv)) = (Version::parse(v), Version::parse(&current_str))
        && rv > bv
    {
        current_str = rv.to_string();
    }
    let current = Version::parse(&current_str)
        .ok_or_else(|| format!("cannot parse installed version '{current_str}'"))?;
    rec.installed_version = Some(current.to_string());

    let releases = match list_releases(&source, &cfg.channel).await {
        Ok(r) => r,
        Err(e) => {
            let run = LastRun {
                finished_unix_secs: now as u64,
                trigger: trigger.as_str().to_string(),
                result: "failed".to_string(),
                from_version: Some(current.to_string()),
                target_version: None,
                message: format!("release lookup failed: {e}"),
                window_start_unix_secs: window_start.map(|v| v as u64),
            };
            // Avoid recording repeated lookup failures on every tick inside a window.
            let repeat = rec.last_run.as_ref().is_some_and(|l| {
                l.result == "failed"
                    && l.message == run.message
                    && l.window_start_unix_secs == run.window_start_unix_secs
            });
            if !repeat {
                rec.last_run = Some(run.clone());
                save_record(st, &rec).await?;
                record_event(st, "MaintenanceFailed", &run.message, "Warning", now).await?;
            }
            return Ok(Some(run));
        }
    };
    let versions: Vec<Version> = releases.iter().map(|r| r.version).collect();
    rec.pending_upgrade = newest_available(current, &versions).map(|v| v.to_string());

    if cfg.auto_upgrade == AutoUpgrade::None {
        save_record(st, &rec).await?;
        if trigger == Trigger::RunNow {
            let run = LastRun {
                finished_unix_secs: now as u64,
                trigger: trigger.as_str().to_string(),
                result: "skipped".to_string(),
                from_version: Some(current.to_string()),
                target_version: None,
                message: "automatic upgrades are disabled (auto-upgrade none)".to_string(),
                window_start_unix_secs: None,
            };
            rec.last_run = Some(run.clone());
            save_record(st, &rec).await?;
            return Ok(Some(run));
        }
        return Ok(None);
    }

    let target = select_target(current, cfg.auto_upgrade, &versions);
    let Some(target) = target else {
        // Nothing to do. Record "up_to_date" once per window occurrence or run-now.
        let already = trigger == Trigger::Window
            && rec.last_run.as_ref().is_some_and(|l| {
                l.window_start_unix_secs == window_start.map(|v| v as u64)
                    && (l.from_version.as_deref() == Some(current.to_string().as_str())
                        || (l.result == "succeeded"
                            && l.target_version.as_deref() == Some(current.to_string().as_str())))
            });
        if already {
            save_record(st, &rec).await?;
            return Ok(None);
        }
        let run = LastRun {
            finished_unix_secs: now as u64,
            trigger: trigger.as_str().to_string(),
            result: "up_to_date".to_string(),
            from_version: Some(current.to_string()),
            target_version: None,
            message: match &rec.pending_upgrade {
                Some(p) => format!(
                    "no release allowed by auto-upgrade {} (pending {p} requires a broader policy or manual upgrade)",
                    cfg.auto_upgrade.as_str()
                ),
                None => format!("tachyk {current} is up to date"),
            },
            window_start_unix_secs: window_start.map(|v| v as u64),
        };
        rec.last_run = Some(run.clone());
        save_record(st, &rec).await?;
        return Ok(Some(run));
    };

    if trigger == Trigger::Window && rec.failed_versions.contains_key(&target.to_string()) {
        save_record(st, &rec).await?;
        return Ok(None);
    }

    let release = releases
        .iter()
        .find(|r| r.version == target)
        .cloned()
        .ok_or("selected release disappeared")?;

    // Re-check the window immediately before mutating anything.
    // An operator may have changed the policy or disabled automatic upgrades.
    if serde_json::to_value(load_config(st).await?).map_err(|e| e.to_string())?
        != serde_json::to_value(&cfg).map_err(|e| e.to_string())?
    {
        return Ok(None);
    }
    if trigger == Trigger::Window {
        let spec = cfg.window.as_deref().unwrap_or_default();
        let (window, tz) = Window::parse(spec)?;
        if window.current_occurrence(&tz, now_unix()).is_none() {
            return Ok(None);
        }
    }

    let work_dir = opts
        .data_dir
        .join("maintenance")
        .join(format!("download-{}", release.tag));
    let run = match download_verified_release(&source, &release, &work_dir).await {
        Err(e) => LastRun {
            finished_unix_secs: now_unix() as u64,
            trigger: trigger.as_str().to_string(),
            result: "failed".to_string(),
            from_version: Some(current.to_string()),
            target_version: Some(target.to_string()),
            message: format!("release verification failed: {e}"),
            window_start_unix_secs: window_start.map(|v| v as u64),
        },
        Ok((binary, bin_sha, archive_sha, verified_identity)) => {
            let upgrade_cfg = StagedUpgradeConfig {
                current_version: current.to_string(),
                target_version: target.to_string(),
                binary,
                expected_sha256: Some(bin_sha),
                supply_chain: SupplyChainCheck::VerifiedSignedArchive {
                    archive_sha256: archive_sha.clone(),
                    identity: verified_identity,
                },
                endpoints: opts.endpoints.clone(),
                install_path: opts.install_path.clone(),
                state_dir: opts.data_dir.join("upgrade"),
                data_dir: Some(opts.data_dir.clone()),
                health_timeout: opts.health_timeout,
                drain_timeout: opts.drain_timeout,
                auto_rollback: true,
                control_plane_only: false,
                workers_only: false,
                skip_preflight: false,
                force: false,
                exclude_cells: Vec::new(),
                suspend_cells: Vec::new(),
            };
            let reload = opts.reload_cmd.clone();
            let res = execute_staged_upgrade(&upgrade_cfg, |step, _rb| {
                let hook = reload.clone();
                let t = step.target.clone();
                async move {
                    match hook {
                        Some(cmd) => run_reload_hook(&cmd, &t).await,
                        None => Ok(()),
                    }
                }
            })
            .await;
            let finished = now_unix() as u64;
            match res {
                Ok(state) => LastRun {
                    finished_unix_secs: finished,
                    trigger: trigger.as_str().to_string(),
                    result: "succeeded".to_string(),
                    from_version: Some(current.to_string()),
                    target_version: Some(target.to_string()),
                    message: format!(
                        "upgraded {current} to {target} ({} steps, archive sha256={archive_sha})",
                        state.steps.len()
                    ),
                    window_start_unix_secs: window_start.map(|v| v as u64),
                },
                Err(boxed) => {
                    let (state, err) = *boxed;
                    let blocked = err.contains("pre-flight");
                    let result = if state.phase == UpgradePhase::RolledBack {
                        "rolled_back"
                    } else if blocked {
                        "blocked"
                    } else {
                        "failed"
                    };
                    LastRun {
                        finished_unix_secs: finished,
                        trigger: trigger.as_str().to_string(),
                        result: result.to_string(),
                        from_version: Some(current.to_string()),
                        target_version: Some(target.to_string()),
                        message: err,
                        window_start_unix_secs: window_start.map(|v| v as u64),
                    }
                }
            }
        }
    };

    if matches!(run.result.as_str(), "failed" | "rolled_back" | "blocked") {
        rec.failed_versions
            .insert(target.to_string(), run.message.clone());
    }
    if run.result == "succeeded" {
        rec.installed_version = Some(target.to_string());
        rec.installed_sha256 = compute_file_sha256(&opts.install_path).ok().map(|(_, s)| s);
        rec.pending_upgrade = newest_available(target, &versions).map(|v| v.to_string());
    }
    rec.last_run = Some(run.clone());
    save_record(st, &rec).await?;
    let (reason, ty) = match run.result.as_str() {
        "succeeded" => ("MaintenanceSucceeded", "Normal"),
        "rolled_back" => ("MaintenanceRolledBack", "Warning"),
        "blocked" => ("MaintenanceBlocked", "Warning"),
        _ => ("MaintenanceFailed", "Warning"),
    };
    record_event(st, reason, &run.message, ty, now_unix()).await?;
    let _ = fs::remove_dir_all(&work_dir);
    Ok(Some(run))
}

fn build_exec_options(
    data_dir: &Path,
    addr: Option<&str>,
    exec: &ExecutionArgs,
) -> Result<ExecOptions, String> {
    let raw = exec
        .endpoints
        .clone()
        .or_else(|| addr.map(str::to_string))
        .ok_or("--endpoints or --addr is required")?;
    let endpoints: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let install_path = match &exec.install_path {
        Some(p) => p.clone(),
        None => std::env::current_exe()
            .map_err(|e| format!("cannot determine current executable: {e}"))?,
    };
    Ok(ExecOptions {
        endpoints,
        install_path,
        reload_cmd: exec.reload_cmd.clone(),
        release_source: exec.release_source.clone(),
        health_timeout: Duration::from_secs(exec.health_timeout_secs),
        drain_timeout: Duration::from_secs(exec.drain_timeout_secs),
        data_dir: data_dir.to_path_buf(),
    })
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct MaintenanceStatus {
    pub window: Option<String>,
    pub auto_upgrade: String,
    pub channel: String,
    pub release_source: String,
    pub in_window: bool,
    pub next_window_start: Option<String>,
    pub next_window_start_utc: Option<String>,
    pub current_window_end_utc: Option<String>,
    pub installed_version: Option<String>,
    pub pending_upgrade: Option<String>,
    pub last_run: Option<LastRun>,
    pub condition: Condition,
}

#[derive(Debug, Serialize)]
pub struct Condition {
    #[serde(rename = "type")]
    pub type_: String,
    pub status: String,
    pub reason: String,
    pub message: String,
}

pub async fn run_maintenance_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    cmd: MaintenanceCmd,
) -> Result<(), Box<dyn Error>> {
    match cmd {
        MaintenanceCmd::Set {
            window,
            auto_upgrade,
            channel,
            release_source,
            output,
        } => {
            let mut st = StoreAccess::open(data_dir, addr).await?;
            let mut cfg = load_config(&mut st).await?;
            if let Some(w) = window {
                Window::parse(&w)?;
                cfg.window = Some(w.trim().to_string());
            }
            if let Some(a) = auto_upgrade {
                cfg.auto_upgrade = a;
            }
            if let Some(c) = channel {
                if c != "stable" {
                    return Err(format!(
                        "unsupported release channel '{c}' (only 'stable' is supported)"
                    )
                    .into());
                }
                cfg.channel = c;
            }
            if let Some(r) = release_source {
                cfg.release_source = Some(r);
            }
            if cfg.window.is_none() && cfg.auto_upgrade != AutoUpgrade::None {
                return Err(
                    "automatic upgrades require a maintenance window; pass --window".into(),
                );
            }
            let v = serde_json::to_vec(&cfg)?;
            st.put(CONFIG_KEY, &v).await?;
            match output {
                MaintenanceOutput::Json => println!("{}", serde_json::to_string_pretty(&cfg)?),
                MaintenanceOutput::Text => println!(
                    "maintenance configuration saved: window={} auto-upgrade={} channel={}",
                    cfg.window.as_deref().unwrap_or("none"),
                    cfg.auto_upgrade.as_str(),
                    cfg.channel
                ),
            }
        }
        MaintenanceCmd::Status { output } => {
            let mut st = StoreAccess::open(data_dir, addr).await?;
            let cfg = load_config(&mut st).await?;
            let rec = load_record(&mut st).await?;
            let now = now_unix();
            let mut in_window = false;
            let mut next = None;
            let mut next_utc = None;
            let mut end_utc = None;
            if let Some(spec) = cfg.window.as_deref() {
                let (w, tz) = Window::parse(spec)?;
                if let Some(o) = w.current_occurrence(&tz, now) {
                    in_window = true;
                    end_utc = Some(format_utc(o.end_utc));
                }
                if let Some(n) = w.next_start(&tz, now) {
                    next = Some(format_in_zone(&tz, n));
                    next_utc = Some(format_utc(n));
                }
            }
            let condition = match &rec.last_run {
                None => Condition {
                    type_: "MaintenanceCompleted".into(),
                    status: "Unknown".into(),
                    reason: "NoRun".into(),
                    message: "no maintenance run recorded".into(),
                },
                Some(l) => Condition {
                    type_: "MaintenanceCompleted".into(),
                    status: if l.result == "succeeded" || l.result == "up_to_date" {
                        "True".into()
                    } else {
                        "False".into()
                    },
                    reason: l.result.clone(),
                    message: l.message.clone(),
                },
            };
            let status = MaintenanceStatus {
                window: cfg.window.clone(),
                auto_upgrade: cfg.auto_upgrade.as_str().to_string(),
                channel: cfg.channel.clone(),
                release_source: cfg
                    .release_source
                    .clone()
                    .unwrap_or_else(|| DEFAULT_RELEASE_SOURCE.to_string()),
                in_window,
                next_window_start: next,
                next_window_start_utc: next_utc,
                current_window_end_utc: end_utc,
                installed_version: rec.installed_version.clone(),
                pending_upgrade: rec.pending_upgrade.clone(),
                last_run: rec.last_run.clone(),
                condition,
            };
            match output {
                MaintenanceOutput::Json => println!("{}", serde_json::to_string_pretty(&status)?),
                MaintenanceOutput::Text => {
                    println!("window: {}", status.window.as_deref().unwrap_or("none"));
                    println!("auto-upgrade: {}", status.auto_upgrade);
                    println!("channel: {}", status.channel);
                    println!("release source: {}", status.release_source);
                    println!("in window: {}", status.in_window);
                    println!(
                        "next window start: {}",
                        status.next_window_start.as_deref().unwrap_or("none")
                    );
                    println!(
                        "installed version: {}",
                        status.installed_version.as_deref().unwrap_or("unknown")
                    );
                    println!(
                        "pending upgrade: {}",
                        status.pending_upgrade.as_deref().unwrap_or("none")
                    );
                    match &status.last_run {
                        Some(l) => println!(
                            "last run: {} trigger={} finished={} {}",
                            l.result,
                            l.trigger,
                            format_utc(l.finished_unix_secs as i64),
                            l.message
                        ),
                        None => println!("last run: none"),
                    }
                    println!(
                        "condition: {}={} reason={}",
                        status.condition.type_, status.condition.status, status.condition.reason
                    );
                }
            }
        }
        MaintenanceCmd::RunNow { exec, output } => {
            let opts = build_exec_options(data_dir, addr, &exec)?;
            let mut st = StoreAccess::open(data_dir, addr).await?;
            let run = evaluate_once(&mut st, &opts, Trigger::RunNow, now_unix()).await?;
            match (output, run) {
                (MaintenanceOutput::Json, r) => println!("{}", serde_json::to_string_pretty(&r)?),
                (MaintenanceOutput::Text, Some(r)) => {
                    println!("maintenance run-now: {} {}", r.result, r.message)
                }
                (MaintenanceOutput::Text, None) => println!("maintenance run-now: nothing to do"),
            }
        }
        MaintenanceCmd::Controller {
            exec,
            interval_secs,
            once,
        } => {
            let opts = build_exec_options(data_dir, addr, &exec)?;
            loop {
                match StoreAccess::open(data_dir, addr).await {
                    Ok(mut st) => {
                        match evaluate_once(&mut st, &opts, Trigger::Window, now_unix()).await {
                            Ok(Some(r)) => {
                                println!("maintenance controller: {} {}", r.result, r.message)
                            }
                            Ok(None) => {}
                            Err(e) => eprintln!("maintenance controller: {e}"),
                        }
                    }
                    Err(e) => eprintln!("maintenance controller: {e}"),
                }
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(interval_secs.max(1))).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(y: i64, m: u32, d: u32, h: i64, mi: i64) -> i64 {
        days_from_civil(y, m, d) * 86400 + h * 3600 + mi * 60
    }

    #[test]
    fn civil_roundtrip() {
        for days in -20000..40000 {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(weekday_from_days(days_from_civil(2026, 3, 29)), 0);
        assert_eq!(weekday_from_days(days_from_civil(2026, 12, 29)), 2);
    }

    #[test]
    fn bundled_time_zones_cover_dst_and_aliases() {
        let zones = bundled_zones().unwrap();
        assert!(zones.len() > 500);
        for name in zones.keys() {
            TimeZone::load_bundled(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        let berlin = TimeZone::load_bundled("Europe/Berlin").unwrap();
        assert_eq!(berlin.offset_at(utc(2026, 3, 29, 0, 59)).0, 3600);
        assert_eq!(berlin.offset_at(utc(2026, 3, 29, 1, 0)).0, 7200);
        assert_eq!(berlin.offset_at(utc(2026, 10, 25, 1, 0)).0, 3600);
        assert_eq!(
            TimeZone::load_bundled("US/Pacific")
                .unwrap()
                .offset_at(utc(2026, 7, 1, 0, 0))
                .0,
            -7 * 3600
        );
        assert_eq!(TimeZone::load_bundled("UTC").unwrap().offset_at(0).0, 0);
        assert!(TimeZone::load_bundled("Mars/Base").is_err());
    }

    #[test]
    fn tzif_offsets_match_zdump_across_dst() {
        let tz = TimeZone::load("Europe/Berlin").unwrap();
        // 2026-03-29 01:00 UTC spring forward, 2026-10-25 01:00 UTC fall back.
        assert_eq!(tz.offset_at(utc(2026, 3, 29, 0, 59)).0, 3600);
        assert_eq!(tz.offset_at(utc(2026, 3, 29, 1, 0)).0, 7200);
        assert_eq!(tz.offset_at(utc(2026, 10, 25, 0, 59)).0, 7200);
        assert_eq!(tz.offset_at(utc(2026, 10, 25, 1, 0)).0, 3600);
        // Beyond the transition table the POSIX footer applies (year 2499).
        assert_eq!(tz.offset_at(utc(2499, 3, 29, 0, 59)).0, 3600);
        assert_eq!(tz.offset_at(utc(2499, 3, 29, 1, 0)).0, 7200);
        assert_eq!(tz.offset_at(utc(2499, 10, 25, 0, 59)).0, 7200);
        assert_eq!(tz.offset_at(utc(2499, 10, 25, 1, 0)).0, 3600);
        let ny = TimeZone::load("America/New_York").unwrap();
        assert_eq!(ny.offset_at(utc(2026, 7, 1, 12, 0)).0, -4 * 3600);
        assert_eq!(ny.offset_at(utc(2026, 1, 1, 12, 0)).0, -5 * 3600);
        assert_eq!(ny.offset_at(utc(2499, 7, 1, 12, 0)).0, -4 * 3600);
        let lh = TimeZone::load("Australia/Lord_Howe").unwrap();
        assert_eq!(lh.offset_at(utc(2499, 1, 15, 0, 0)).0, 11 * 3600);
        assert_eq!(lh.offset_at(utc(2499, 6, 15, 0, 0)).0, 10 * 3600 + 1800);
    }

    #[test]
    fn window_parsing_rejects_invalid_specs() {
        assert!(Window::parse("Sun 02:00-04:00 Europe/Berlin").is_ok());
        assert!(Window::parse("Daily 23:00-01:00 UTC").is_ok());
        assert!(Window::parse("Sun 02:00-04:00 Mars/Base").is_err());
        assert!(Window::parse("Funday 02:00-04:00 UTC").is_err());
        assert!(Window::parse("Sun 25:00-04:00 UTC").is_err());
        assert!(Window::parse("Sun 02:00-02:00 UTC").is_err());
        assert!(Window::parse("Sun 02:00-04:00").is_err());
        assert!(Window::parse("Sun 02:00-04:00 ../../etc/passwd").is_err());
    }

    #[test]
    fn weekly_window_membership_and_next_start() {
        let (w, tz) = Window::parse("Sun 02:00-04:00 Europe/Berlin").unwrap();
        // Sunday 2026-12-27 is CET (UTC+1): window 01:00Z-03:00Z.
        assert!(w.current_occurrence(&tz, utc(2026, 12, 27, 1, 0)).is_some());
        assert!(
            w.current_occurrence(&tz, utc(2026, 12, 27, 2, 59))
                .is_some()
        );
        assert!(w.current_occurrence(&tz, utc(2026, 12, 27, 3, 0)).is_none());
        assert!(
            w.current_occurrence(&tz, utc(2026, 12, 27, 0, 59))
                .is_none()
        );
        assert!(w.current_occurrence(&tz, utc(2026, 12, 28, 2, 0)).is_none());
        assert_eq!(
            w.next_start(&tz, utc(2026, 12, 29, 8, 0)),
            Some(utc(2027, 1, 3, 1, 0))
        );
        // Summer: CEST (UTC+2), Sunday 2026-07-05 window 00:00Z-02:00Z.
        assert!(w.current_occurrence(&tz, utc(2026, 7, 5, 0, 30)).is_some());
        assert!(w.current_occurrence(&tz, utc(2026, 7, 4, 23, 30)).is_none());
    }

    #[test]
    fn window_on_spring_forward_day() {
        // 2026-03-29 is a Sunday; 02:00-03:00 local does not exist.
        let (w, tz) = Window::parse("Sun 02:30-04:00 Europe/Berlin").unwrap();
        let occ = w.current_occurrence(&tz, utc(2026, 3, 29, 1, 30)).unwrap();
        // Start falls into the gap and moves to the transition instant 01:00Z (03:00 CEST).
        assert_eq!(occ.start_utc, utc(2026, 3, 29, 1, 0));
        assert_eq!(occ.end_utc, utc(2026, 3, 29, 2, 0));
        let (w2, _) = Window::parse("Sun 01:00-04:00 Europe/Berlin").unwrap();
        let occ2 = w2.current_occurrence(&tz, utc(2026, 3, 29, 0, 30)).unwrap();
        assert_eq!(occ2.start_utc, utc(2026, 3, 29, 0, 0));
        assert_eq!(occ2.end_utc, utc(2026, 3, 29, 2, 0));
        // Real duration is one hour shorter than the wall-clock span.
        assert_eq!(occ2.end_utc - occ2.start_utc, 2 * 3600);
    }

    #[test]
    fn window_on_fall_back_day() {
        // 2026-10-25 is a Sunday; 02:00-03:00 CEST repeats as 02:00-03:00 CET.
        let (w, tz) = Window::parse("Sun 02:00-04:00 Europe/Berlin").unwrap();
        let first = utc(2026, 10, 25, 0, 0); // 02:00 CEST
        let occ = w.current_occurrence(&tz, first).unwrap();
        assert_eq!(occ.start_utc, first);
        assert_eq!(occ.end_utc, utc(2026, 10, 25, 3, 0)); // 04:00 CET
        assert!(
            w.current_occurrence(&tz, utc(2026, 10, 25, 1, 30))
                .is_some()
        ); // second 02:30
        assert_eq!(occ.end_utc - occ.start_utc, 3 * 3600);
    }

    #[test]
    fn window_crossing_midnight() {
        let (w, tz) = Window::parse("Sat 23:00-01:30 Europe/Berlin").unwrap();
        assert!(w.crosses_midnight());
        // Saturday 2026-12-26 23:00 CET = 22:00Z, ends Sunday 01:30 CET = 00:30Z.
        let occ = w.current_occurrence(&tz, utc(2026, 12, 27, 0, 15)).unwrap();
        assert_eq!(occ.start_utc, utc(2026, 12, 26, 22, 0));
        assert_eq!(occ.end_utc, utc(2026, 12, 27, 0, 30));
        assert!(
            w.current_occurrence(&tz, utc(2026, 12, 27, 0, 30))
                .is_none()
        );
        assert!(
            w.current_occurrence(&tz, utc(2026, 12, 26, 21, 59))
                .is_none()
        );
        assert_eq!(
            w.next_start(&tz, utc(2026, 12, 27, 0, 15)),
            Some(utc(2027, 1, 2, 22, 0))
        );
    }

    #[test]
    fn daily_window_crossing_midnight_over_dst_change() {
        let (w, tz) = Window::parse("Daily 23:30-01:00 Europe/Berlin").unwrap();
        // Night of the spring change: Sat 2026-03-28 23:30 CET (22:30Z) to Sun 01:00 CET (00:00Z).
        let occ = w.current_occurrence(&tz, utc(2026, 3, 28, 23, 0)).unwrap();
        assert_eq!(occ.start_utc, utc(2026, 3, 28, 22, 30));
        assert_eq!(occ.end_utc, utc(2026, 3, 29, 0, 0));
        // Night after: Sun 23:30 CEST (21:30Z) to Mon 01:00 CEST (23:00Z).
        let occ2 = w.current_occurrence(&tz, utc(2026, 3, 29, 22, 0)).unwrap();
        assert_eq!(occ2.start_utc, utc(2026, 3, 29, 21, 30));
        assert_eq!(occ2.end_utc, utc(2026, 3, 29, 23, 0));
    }

    #[test]
    fn policy_never_upgrades_beyond_scope() {
        let v = |s: &str| Version::parse(s).unwrap();
        let avail = [v("0.5.1"), v("0.5.3"), v("0.6.0"), v("1.0.0"), v("0.4.9")];
        assert_eq!(select_target(v("0.5.0"), AutoUpgrade::None, &avail), None);
        assert_eq!(
            select_target(v("0.5.0"), AutoUpgrade::Patch, &avail),
            Some(v("0.5.3"))
        );
        assert_eq!(select_target(v("0.5.3"), AutoUpgrade::Patch, &avail), None);
        assert_eq!(
            select_target(v("0.5.0"), AutoUpgrade::Minor, &avail),
            Some(v("0.6.0"))
        );
        assert_eq!(select_target(v("0.6.0"), AutoUpgrade::Minor, &avail), None);
        assert_eq!(newest_available(v("0.5.3"), &avail), Some(v("0.6.0")));
        assert!(Version::parse("v0.6.0-rc1").is_none());
    }

    #[test]
    fn checksum_lookup() {
        let sums = "abc  other\n98018f283910c8ecd2ffd31d658c31247a9c0451d59ef918b22b30006e2c461a  ./tachyk-v0.5.0-linux-x86_64.tar.gz\n";
        assert_eq!(
            lookup_checksum(sums, "tachyk-v0.5.0-linux-x86_64.tar.gz").as_deref(),
            Some("98018f283910c8ecd2ffd31d658c31247a9c0451d59ef918b22b30006e2c461a")
        );
        assert!(lookup_checksum(sums, "missing").is_none());
    }

    #[test]
    fn default_config_is_opt_in_off() {
        let c = MaintenanceConfig::default();
        assert_eq!(c.auto_upgrade, AutoUpgrade::None);
        assert_eq!(c.channel, "stable");
    }
}
