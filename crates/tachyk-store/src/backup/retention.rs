//! Tiered (hourly / daily / weekly) backup retention policy.
//!
//! The policy is a union of independent rules. A backup survives when at least
//! one rule keeps it:
//!
//! - `keep_last`: the N newest backups, regardless of age.
//! - `keep_hourly`: the newest backup in each of the N most recent UTC hours
//!   that contain at least one backup.
//! - `keep_daily`: the newest backup in each of the N most recent UTC days
//!   that contain at least one backup.
//! - `keep_weekly`: the newest backup in each of the N most recent ISO weeks
//!   (Monday 00:00 UTC to Sunday 23:59:59 UTC) that contain at least one backup.
//!
//! Periods without backups are skipped, so an outage does not consume slots.
//! All buckets are computed in UTC, so daylight-saving transitions never split
//! or merge buckets.

use serde::Serialize;
use std::collections::BTreeSet;

use super::BackupError;
use super::s3::unix_secs_to_utc;

/// Tiered retention rules. `None` disables a rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RetentionPolicy {
    pub keep_last: Option<usize>,
    pub keep_hourly: Option<usize>,
    pub keep_daily: Option<usize>,
    pub keep_weekly: Option<usize>,
}

impl RetentionPolicy {
    /// Count-based policy keeping the `keep` newest backups (legacy `--keep`).
    pub fn count(keep: usize) -> Self {
        Self {
            keep_last: Some(keep),
            ..Self::default()
        }
    }

    /// True when no rule is configured.
    pub fn is_empty(&self) -> bool {
        self.keep_last.is_none()
            && self.keep_hourly.is_none()
            && self.keep_daily.is_none()
            && self.keep_weekly.is_none()
    }

    /// True when at least one calendar rule is configured.
    pub fn has_calendar_rules(&self) -> bool {
        self.keep_hourly.is_some() || self.keep_daily.is_some() || self.keep_weekly.is_some()
    }

    /// Rejects a policy without any rule, which would otherwise delete everything.
    pub fn validate(&self) -> Result<(), BackupError> {
        if self.is_empty() {
            return Err(BackupError::InvalidRetention(
                "specify at least one of --keep/--keep-last, --keep-hourly, --keep-daily, --keep-weekly"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Human-readable description, e.g. `keep-last=2 keep-hourly=24 keep-daily=7`.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(n) = self.keep_last {
            parts.push(format!("keep-last={n}"));
        }
        if let Some(n) = self.keep_hourly {
            parts.push(format!("keep-hourly={n}"));
        }
        if let Some(n) = self.keep_daily {
            parts.push(format!("keep-daily={n}"));
        }
        if let Some(n) = self.keep_weekly {
            parts.push(format!("keep-weekly={n}"));
        }
        parts.join(" ")
    }
}

/// A backup considered by the retention policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionCandidate {
    /// Stable identifier (object key, path, or PITR object key).
    pub id: String,
    /// Backup creation time in Unix seconds (UTC).
    pub timestamp_unix_secs: u64,
}

/// Why a backup is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeepReason {
    Last,
    Hourly,
    Daily,
    Weekly,
}

/// Decision for one backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetentionDecision {
    pub id: String,
    pub timestamp_unix_secs: u64,
    pub keep: bool,
    pub reasons: Vec<KeepReason>,
}

/// Days since 1970-01-01 for a civil UTC date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// UTC hour bucket index.
pub fn hour_bucket(ts: u64) -> i64 {
    (ts / 3_600) as i64
}

/// UTC day bucket index.
pub fn day_bucket(ts: u64) -> i64 {
    (ts / 86_400) as i64
}

/// ISO week bucket index (weeks start Monday 00:00 UTC).
pub fn week_bucket(ts: u64) -> i64 {
    let (y, m, d, ..) = unix_secs_to_utc(ts);
    let days = days_from_civil(y, m, d);
    // 1970-01-01 was a Thursday; shift so that Monday starts a new bucket.
    (days + 3).div_euclid(7)
}

/// Applies `policy` to `candidates` and returns one decision per candidate,
/// ordered newest first (ties broken by id, descending).
pub fn evaluate_retention(
    candidates: &[RetentionCandidate],
    policy: &RetentionPolicy,
) -> Vec<RetentionDecision> {
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by(|&a, &b| {
        candidates[b]
            .timestamp_unix_secs
            .cmp(&candidates[a].timestamp_unix_secs)
            .then_with(|| candidates[b].id.cmp(&candidates[a].id))
    });

    let mut reasons: Vec<BTreeSet<KeepReason>> = vec![BTreeSet::new(); candidates.len()];

    if let Some(n) = policy.keep_last {
        for &idx in order.iter().take(n) {
            reasons[idx].insert(KeepReason::Last);
        }
    }

    type Tier = (Option<usize>, KeepReason, fn(u64) -> i64);
    let tiers: [Tier; 3] = [
        (policy.keep_hourly, KeepReason::Hourly, hour_bucket),
        (policy.keep_daily, KeepReason::Daily, day_bucket),
        (policy.keep_weekly, KeepReason::Weekly, week_bucket),
    ];
    for (limit, reason, bucket_of) in tiers {
        let Some(limit) = limit else { continue };
        let mut seen: BTreeSet<i64> = BTreeSet::new();
        for &idx in &order {
            let bucket = bucket_of(candidates[idx].timestamp_unix_secs);
            if seen.contains(&bucket) {
                continue;
            }
            if seen.len() >= limit {
                break;
            }
            // First candidate in a new bucket is the newest one in that bucket.
            seen.insert(bucket);
            reasons[idx].insert(reason);
        }
    }

    order
        .into_iter()
        .map(|idx| RetentionDecision {
            id: candidates[idx].id.clone(),
            timestamp_unix_secs: candidates[idx].timestamp_unix_secs,
            keep: !reasons[idx].is_empty(),
            reasons: reasons[idx].iter().copied().collect(),
        })
        .collect()
}

/// Parses `YYYY-MM-DDTHH:MM:SS` (optionally followed by fractional seconds) with a
/// trailing `Z`, or the compact `YYYYMMDDTHHMMSSZ` form, into Unix seconds.
pub fn parse_utc_timestamp(s: &str) -> Option<u64> {
    let s = s.trim();
    let body = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let digits: String = body.chars().filter(|c| c.is_ascii_digit()).collect();
    let frac_ok = body
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | 'T' | '.'));
    if !frac_ok || digits.len() < 14 {
        return None;
    }
    let num = |a: usize, b: usize| digits[a..b].parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (hh, mm, ss) = (num(8, 10)?, num(10, 12)?, num(12, 14)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let days = days_from_civil(y, m as u32, d as u32);
    let secs = days * 86_400 + hh * 3_600 + mm * 60 + ss;
    u64::try_from(secs).ok()
}

/// Extracts the UTC timestamp embedded in a generated backup file name such as
/// `tachyk-backup-20261229T083900Z.tar.gz.enc`.
pub fn timestamp_from_backup_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("tachyk-backup-")?;
    let stamp = rest.get(..16)?;
    parse_utc_timestamp(stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> u64 {
        parse_utc_timestamp(s).unwrap_or_else(|| panic!("bad fixture timestamp {s}"))
    }

    fn cands(stamps: &[&str]) -> Vec<RetentionCandidate> {
        stamps
            .iter()
            .map(|s| RetentionCandidate {
                id: format!("b-{s}"),
                timestamp_unix_secs: ts(s),
            })
            .collect()
    }

    fn kept(decisions: &[RetentionDecision]) -> Vec<String> {
        decisions
            .iter()
            .filter(|d| d.keep)
            .map(|d| d.id.trim_start_matches("b-").to_string())
            .collect()
    }

    #[test]
    fn parses_compact_and_iso_timestamps() {
        assert_eq!(parse_utc_timestamp("19700101T000000Z"), Some(0));
        assert_eq!(
            parse_utc_timestamp("2026-12-29T08:39:00.270Z"),
            parse_utc_timestamp("20261229T083900Z")
        );
        assert_eq!(
            timestamp_from_backup_name("tachyk-backup-20261229T083900Z.tar.gz.enc"),
            parse_utc_timestamp("20261229T083900Z")
        );
        assert_eq!(timestamp_from_backup_name("custom-name.tar.gz"), None);
        assert_eq!(parse_utc_timestamp("garbage"), None);
    }

    #[test]
    fn week_buckets_start_on_monday_utc() {
        // 2026-12-28 is a Monday, 2026-12-27 a Sunday.
        assert_eq!(
            week_bucket(ts("2026-12-27T23:59:59Z")) + 1,
            week_bucket(ts("2026-12-28T00:00:00Z"))
        );
        assert_eq!(
            week_bucket(ts("2026-12-28T00:00:00Z")),
            week_bucket(ts("2027-01-03T23:59:59Z"))
        );
        // 1970-01-01 was a Thursday; 1970-01-05 is the next Monday.
        assert_eq!(week_bucket(0) + 1, week_bucket(ts("1970-01-05T00:00:00Z")));
    }

    #[test]
    fn keep_last_matches_count_based_prune() {
        let c = cands(&[
            "2026-12-29T10:00:00Z",
            "2026-12-29T09:00:00Z",
            "2026-12-29T08:00:00Z",
            "2026-12-28T08:00:00Z",
        ]);
        let d = evaluate_retention(&c, &RetentionPolicy::count(2));
        assert_eq!(
            kept(&d),
            vec!["2026-12-29T10:00:00Z", "2026-12-29T09:00:00Z"]
        );
    }

    #[test]
    fn hourly_keeps_newest_per_hour_bucket() {
        let c = cands(&[
            "2026-12-29T10:50:00Z",
            "2026-12-29T10:05:00Z",
            "2026-12-29T09:59:00Z",
            "2026-12-29T09:01:00Z",
            "2026-12-29T07:30:00Z",
            "2026-12-29T06:30:00Z",
        ]);
        let policy = RetentionPolicy {
            keep_hourly: Some(3),
            ..Default::default()
        };
        // Buckets 10h, 09h, 07h (08h has no backup and is skipped).
        assert_eq!(
            kept(&evaluate_retention(&c, &policy)),
            vec![
                "2026-12-29T10:50:00Z",
                "2026-12-29T09:59:00Z",
                "2026-12-29T07:30:00Z"
            ]
        );
    }

    #[test]
    fn tiers_union_across_dst_end_in_europe() {
        // Europe/Berlin falls back on 2026-10-25: 02:30 CEST == 00:30 UTC and
        // 02:30 CET == 01:30 UTC. In UTC these are distinct hour buckets.
        let c = cands(&[
            "2026-10-25T03:10:00Z",
            "2026-10-25T01:30:00Z",
            "2026-10-25T01:05:00Z",
            "2026-10-25T00:30:00Z",
            "2026-10-25T00:10:00Z",
            "2026-10-24T23:40:00Z",
            "2026-10-23T12:00:00Z",
            "2026-10-18T12:00:00Z",
            "2026-10-11T12:00:00Z",
        ]);
        let policy = RetentionPolicy {
            keep_hourly: Some(3),
            keep_daily: Some(2),
            keep_weekly: Some(3),
            ..Default::default()
        };
        let d = evaluate_retention(&c, &policy);
        assert_eq!(
            kept(&d),
            vec![
                "2026-10-25T03:10:00Z", // hourly + daily + weekly
                "2026-10-25T01:30:00Z", // hourly
                "2026-10-25T00:30:00Z", // hourly
                "2026-10-24T23:40:00Z", // daily
                "2026-10-18T12:00:00Z", // weekly
                "2026-10-11T12:00:00Z", // weekly
            ]
        );
        let newest = &d[0];
        assert_eq!(
            newest.reasons,
            vec![KeepReason::Hourly, KeepReason::Daily, KeepReason::Weekly]
        );
    }

    #[test]
    fn dst_start_does_not_merge_utc_hours() {
        // Europe/Berlin springs forward on 2026-03-29 01:00 UTC.
        let c = cands(&[
            "2026-03-29T01:30:00Z",
            "2026-03-29T00:30:00Z",
            "2026-03-28T23:30:00Z",
        ]);
        let policy = RetentionPolicy {
            keep_hourly: Some(2),
            ..Default::default()
        };
        assert_eq!(
            kept(&evaluate_retention(&c, &policy)),
            vec!["2026-03-29T01:30:00Z", "2026-03-29T00:30:00Z"]
        );
    }

    #[test]
    fn daily_and_weekly_across_month_and_year_boundaries() {
        let c = cands(&[
            "2027-01-01T00:30:00Z",
            "2026-12-31T23:30:00Z",
            "2026-12-31T01:00:00Z",
            "2026-12-30T05:00:00Z",
            "2026-11-30T05:00:00Z",
            "2026-11-29T05:00:00Z",
        ]);
        let daily = RetentionPolicy {
            keep_daily: Some(3),
            ..Default::default()
        };
        assert_eq!(
            kept(&evaluate_retention(&c, &daily)),
            vec![
                "2027-01-01T00:30:00Z",
                "2026-12-31T23:30:00Z",
                "2026-12-30T05:00:00Z"
            ]
        );
        // 2026-12-28..2027-01-03 is one ISO week; 2026-11-30 is a Monday.
        let weekly = RetentionPolicy {
            keep_weekly: Some(2),
            ..Default::default()
        };
        assert_eq!(
            kept(&evaluate_retention(&c, &weekly)),
            vec!["2027-01-01T00:30:00Z", "2026-11-30T05:00:00Z"]
        );
        let monthly_boundary_days = RetentionPolicy {
            keep_daily: Some(5),
            ..Default::default()
        };
        assert_eq!(
            evaluate_retention(&c, &monthly_boundary_days)
                .iter()
                .filter(|d| d.keep)
                .count(),
            5
        );
    }

    #[test]
    fn keep_last_is_a_floor_under_calendar_rules() {
        let c = cands(&[
            "2026-12-29T10:50:00Z",
            "2026-12-29T10:40:00Z",
            "2026-12-29T10:30:00Z",
            "2026-12-20T10:30:00Z",
        ]);
        let policy = RetentionPolicy {
            keep_last: Some(2),
            keep_daily: Some(1),
            ..Default::default()
        };
        assert_eq!(
            kept(&evaluate_retention(&c, &policy)),
            vec!["2026-12-29T10:50:00Z", "2026-12-29T10:40:00Z"]
        );
    }

    #[test]
    fn zero_limits_keep_nothing_and_empty_policy_is_invalid() {
        let c = cands(&["2026-12-29T10:50:00Z"]);
        assert!(kept(&evaluate_retention(&c, &RetentionPolicy::count(0))).is_empty());
        assert!(RetentionPolicy::default().validate().is_err());
        assert!(RetentionPolicy::count(0).validate().is_ok());
    }
}
