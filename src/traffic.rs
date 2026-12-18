//! Per-account traffic history: the actions of every account in every clock
//! hour (UTC), and the most actions in any one second of it.
//!
//! The plans are matched to it hour by hour (see [`crate::accounts::Limits`]):
//! - a trial's plan is the smallest whose hourly line covers the 95th
//!   percentile of the trial's hours ([`trial_match`]), so a one-off launch
//!   spike doesn't decide it;
//! - in Flex mode, an hour above the plan's line is an overflow hour
//!   ([`overflow_hours`]), and ten of them in a billing period move the
//!   account up a plan (see [`crate::billing`]).
//!
//! Actions are counted as the rate limits count them
//! ([`Usage::half_actions`]), in halves: a grant or a settings write is two, a
//! reserve one, and the commit or release that finishes it one, so a charge
//! is one action.
//!
//! Like [`UsageMeter`](crate::auth::UsageMeter) it counts in memory and is
//! flushed to `account_traffic_hourly` in batches, so the hot path never
//! writes a row. Only accepted requests are recorded. A second is added to
//! its hour once it is over (at the account's next request or the next
//! flush). Per process: with several API instances each records its own
//! share, and the stored peak is the largest of theirs.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, PoisonError},
};

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use crate::{
    accounts::{BILLED_PLANS, Plan, TRIAL_DAYS},
    auth::{Usage, hour_start},
};

/// How long hourly traffic is kept.
pub const RETENTION_DAYS: i32 = 35;

/// The hours a trial's plan is matched on: its first five days, the quote
/// frozen 48 hours before the first charge.
pub const TRIAL_QUOTE_HOURS: i64 = 120;

/// The percentile of an account's hours that a plan's hourly line must cover.
pub const MATCH_PERCENTILE: f64 = 0.95;

/// An account's traffic over one hour, or over several added up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Actions, in halves.
    pub half_actions: u64,
    /// The most actions in any one second, in halves.
    pub peak_half_actions: u64,
}

impl Traffic {
    pub fn actions(&self) -> f64 {
        self.half_actions as f64 / 2.0
    }

    pub fn peak_actions_per_sec(&self) -> f64 {
        self.peak_half_actions as f64 / 2.0
    }

    fn merge(&mut self, other: &Traffic) {
        self.half_actions += other.half_actions;
        self.peak_half_actions = self.peak_half_actions.max(other.peak_half_actions);
    }

    fn is_empty(&self) -> bool {
        self.half_actions == 0
    }
}

/// The `p` percentile (0 to 1) of `hours`, by nearest rank: the smallest
/// value at least that share of the hours are at or below. 0 for no hours.
pub fn percentile(hours: &[f64], p: f64) -> f64 {
    if hours.is_empty() {
        return 0.0;
    }
    let mut sorted = hours.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// The plan for these hourly action counts (every hour of the window, quiet
/// ones as 0): the smallest of [`BILLED_PLANS`] whose hourly line covers
/// their 95th percentile; Scale if none does. Never below Basic.
pub fn matched_plan(hours: &[f64]) -> Plan {
    let p95 = percentile(hours, MATCH_PERCENTILE);
    BILLED_PLANS
        .into_iter()
        .find(|plan| plan.limits().is_some_and(|l| p95 <= f64::from(l.hourly_line)))
        .unwrap_or(Plan::Scale)
}

/// A plan matched to an account's traffic, and the 95th percentile of its
/// hours it was matched on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Match {
    pub plan: Plan,
    pub p95: f64,
}

/// An account's actions in each clock hour from the one containing `from` up
/// to `to`, quiet hours as 0. At least one hour.
pub async fn hourly_actions(
    pool: &PgPool,
    account_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<f64>, sqlx::Error> {
    let first = hour_start(from);
    let count = ((to - first).num_seconds() as f64 / 3_600.0).ceil().max(1.0) as usize;
    let rows: Vec<(DateTime<Utc>, f64)> = sqlx::query_as(
        "SELECT hour_start, actions::float8 FROM account_traffic_hourly \
         WHERE account_id = $1 AND hour_start >= $2 AND hour_start < $3",
    )
    .bind(account_id)
    .bind(first)
    .bind(first + TimeDelta::hours(count as i64))
    .fetch_all(pool)
    .await?;
    let mut hours = vec![0.0; count];
    for (start, actions) in rows {
        let i = ((start - first).num_seconds() / 3_600) as usize;
        if let Some(hour) = hours.get_mut(i) {
            *hour += actions;
        }
    }
    Ok(hours)
}

/// [`matched_plan`] over the hours from `from` up to `to`.
pub async fn match_between(
    pool: &PgPool,
    account_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Match, sqlx::Error> {
    let hours = hourly_actions(pool, account_id, from, to).await?;
    Ok(Match { plan: matched_plan(&hours), p95: percentile(&hours, MATCH_PERCENTILE) })
}

/// The plan a trial that started at `starts` matches, on its hours up to
/// `upto` and at most its first [`TRIAL_QUOTE_HOURS`]. Every hour from the
/// start counts, quiet ones as 0, so a trial whose app went live late isn't
/// judged on its few busy hours alone.
pub async fn trial_match(
    pool: &PgPool,
    account_id: &str,
    starts: DateTime<Utc>,
    upto: DateTime<Utc>,
) -> Result<Match, sqlx::Error> {
    let to = upto.min(starts + TimeDelta::hours(TRIAL_QUOTE_HOURS)).max(starts + TimeDelta::hours(1));
    match_between(pool, account_id, starts, to).await
}

/// The plan for a free account that gives a card after its trial: matched on
/// its last [`TRIAL_DAYS`] days, quiet hours as 0.
pub async fn recent_match(pool: &PgPool, account_id: &str, now: DateTime<Utc>) -> Result<Match, sqlx::Error> {
    match_between(pool, account_id, now - TimeDelta::days(TRIAL_DAYS), now).await
}

/// The clock hours from the one containing `from` up to `to` in which the
/// account ran more than `line` actions.
pub async fn overflow_hours(
    pool: &PgPool,
    account_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    line: i32,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_traffic_hourly \
         WHERE account_id = $1 AND hour_start >= $2 AND hour_start < $3 AND actions > $4",
    )
    .bind(account_id)
    .bind(hour_start(from))
    .bind(to)
    .bind(f64::from(line))
    .fetch_one(pool)
    .await
}

/// One account: the second being counted, and the hour it belongs to.
struct Current {
    second: i64,
    /// Actions in `second` so far, in halves: those the limits may refuse,
    /// and finishes, which they never do.
    limited: u64,
    finishing: u64,
    hour: DateTime<Utc>,
    /// The hour's seconds before `second`, not yet flushed.
    hour_traffic: Traffic,
}

/// (account, hour start, traffic)
type Batch = Vec<(String, DateTime<Utc>, Traffic)>;

impl Current {
    fn new(second: i64, hour: DateTime<Utc>) -> Self {
        Self { second, limited: 0, finishing: 0, hour, hour_traffic: Traffic::default() }
    }

    fn is_counting(&self) -> bool {
        self.limited + self.finishing > 0
    }

    /// Add the second being counted to its hour, putting an hour that has
    /// ended into `ended`.
    fn fold(&mut self, account: &str, ended: &mut Batch) {
        if !self.is_counting() {
            return;
        }
        let hour = hour_start(DateTime::from_timestamp(self.second, 0).unwrap_or(self.hour));
        if hour > self.hour {
            if !self.hour_traffic.is_empty() {
                ended.push((account.to_owned(), self.hour, self.hour_traffic));
            }
            self.hour = hour;
            self.hour_traffic = Traffic::default();
        }
        let halves = self.limited + self.finishing;
        self.hour_traffic.merge(&Traffic { half_actions: halves, peak_half_actions: halves });
        self.limited = 0;
        self.finishing = 0;
    }
}

#[derive(Default)]
struct MeterState {
    accounts: HashMap<String, Current>,
    /// Unflushed traffic from hours that have ended (or a failed flush).
    ended: Batch,
}

#[derive(Default)]
pub struct TrafficMeter {
    state: Mutex<MeterState>,
}

impl TrafficMeter {
    /// Record an accepted request at `now`.
    pub fn record(&self, account_id: &str, usage: Usage, now: DateTime<Utc>) {
        let halves = usage.half_actions();
        if halves == 0 {
            return;
        }
        let second = now.timestamp();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let MeterState { accounts, ended } = &mut *guard;
        let current =
            accounts.entry(account_id.to_owned()).or_insert_with(|| Current::new(second, hour_start(now)));
        // A request that read the clock a moment before another counts in
        // the later second rather than reopening one that is over.
        if second > current.second {
            current.fold(account_id, ended);
            current.second = second;
        }
        if usage == Usage::Finish {
            current.finishing += halves;
        } else {
            current.limited += halves;
        }
    }

    /// Write the seconds that are over to `account_traffic_hourly`, in one
    /// statement. Returns the number of rows written.
    pub async fn flush(&self, pool: &PgPool) -> Result<usize, sqlx::Error> {
        self.flush_at(pool, Utc::now()).await
    }

    /// [`flush`](Self::flush), with `now` deciding which seconds are over.
    pub async fn flush_at(&self, pool: &PgPool, now: DateTime<Utc>) -> Result<usize, sqlx::Error> {
        let batch = self.take_batch(now);
        if batch.is_empty() {
            return Ok(0);
        }
        let result = sqlx::query(
            "INSERT INTO account_traffic_hourly (account_id, hour_start, actions, peak_actions_per_sec) \
             SELECT * FROM UNNEST($1::text[], $2::timestamptz[], $3::float8[], $4::float8[]) \
             ON CONFLICT (account_id, hour_start) DO UPDATE SET \
               actions = account_traffic_hourly.actions + EXCLUDED.actions, \
               peak_actions_per_sec = GREATEST(account_traffic_hourly.peak_actions_per_sec, EXCLUDED.peak_actions_per_sec)",
        )
        .bind(batch.iter().map(|b| b.0.clone()).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.1).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.2.actions()).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.2.peak_actions_per_sec()).collect::<Vec<_>>())
        .execute(pool)
        .await;
        match result {
            Ok(done) => Ok(done.rows_affected() as usize),
            Err(err) => {
                // Keep the traffic for the next flush.
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.ended.extend(batch);
                Err(err)
            }
        }
    }

    /// Everything not yet flushed whose seconds are over at `now`, one entry
    /// per (account, hour).
    fn take_batch(&self, now: DateTime<Utc>) -> Batch {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let MeterState { accounts, ended } = &mut *guard;
        let second = now.timestamp();
        let mut batch = std::mem::take(ended);
        accounts.retain(|account, current| {
            if current.second < second {
                current.fold(account, &mut batch);
            }
            if !current.hour_traffic.is_empty() {
                batch.push((account.clone(), current.hour, current.hour_traffic));
                current.hour_traffic = Traffic::default();
            }
            // Forget accounts that have been idle for an hour.
            current.is_counting() || current.second > second - 3_600
        });
        merge_batch(batch)
    }
}

/// One entry per (account, hour), sorted (which also keeps concurrent
/// flushes from several instances from deadlocking).
fn merge_batch(batch: Batch) -> Batch {
    let mut merged: BTreeMap<(String, DateTime<Utc>), Traffic> = BTreeMap::new();
    for (account, hour, traffic) in batch {
        merged.entry((account, hour)).or_default().merge(&traffic);
    }
    merged.into_iter().map(|((account, hour), traffic)| (account, hour, traffic)).collect()
}

/// An account's flushed traffic over the hours from the one containing
/// `from` up to `to`.
pub async fn summary(
    pool: &PgPool,
    account_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Traffic, sqlx::Error> {
    let (actions, peak): (f64, f64) = sqlx::query_as(
        "SELECT COALESCE(SUM(actions), 0)::float8, COALESCE(MAX(peak_actions_per_sec), 0)::float8 \
         FROM account_traffic_hourly WHERE account_id = $1 AND hour_start >= $2 AND hour_start < $3",
    )
    .bind(account_id)
    .bind(hour_start(from))
    .bind(to)
    .fetch_one(pool)
    .await?;
    let halves = |actions: f64| (actions * 2.0).round().max(0.0) as u64;
    Ok(Traffic { half_actions: halves(actions), peak_half_actions: halves(peak) })
}

/// Delete hourly traffic older than [`RETENTION_DAYS`].
pub async fn prune(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM account_traffic_hourly WHERE hour_start < NOW() - make_interval(days => $1)")
        .bind(RETENTION_DAYS)
        .execute(pool)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, TimeZone};

    use super::*;

    fn at(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 29, h, m, s).unwrap()
    }

    #[test]
    fn the_plan_is_matched_on_the_95th_percentile_hour() {
        // Quiet (or no) traffic: Basic, the floor.
        assert_eq!(matched_plan(&[]), Plan::Basic);
        assert_eq!(matched_plan(&[0.0; 120]), Plan::Basic);
        // Exactly on Basic's line still fits it.
        assert_eq!(matched_plan(&[3_600.0; 120]), Plan::Basic);
        assert_eq!(matched_plan(&[3_601.0; 120]), Plan::Startup);
        assert_eq!(matched_plan(&[18_001.0; 120]), Plan::Scale);
        assert_eq!(matched_plan(&[1e9; 120]), Plan::Scale, "nothing above Scale");

        // A launch spike: 5 hours at 50,000 in 120 is under 5%, so it doesn't
        // count; the other hours fit Basic.
        let mut spike = vec![1_000.0; 120];
        spike[..5].fill(50_000.0);
        assert_eq!(matched_plan(&spike), Plan::Basic);
        // Seven busy hours are over 5%: the 95th percentile hour is busy.
        spike[..7].fill(50_000.0);
        assert_eq!(matched_plan(&spike), Plan::Scale);
    }

    #[test]
    fn a_late_start_is_judged_on_every_hour_of_the_trial() {
        // The app went live on day 5: 4 busy hours, 116 quiet ones. Counted
        // over all 120 hours they are a one-off, so Basic; over the busy
        // hours alone it would have been Scale.
        let mut hours = vec![0.0; 120];
        hours[116..].fill(40_000.0);
        assert_eq!(matched_plan(&hours), Plan::Basic);
        assert_eq!(matched_plan(&hours[116..]), Plan::Scale);
    }

    #[test]
    fn percentile_is_by_nearest_rank() {
        let hours: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&hours, 0.95), 95.0);
        assert_eq!(percentile(&hours, 1.0), 100.0);
        assert_eq!(percentile(&[7.0], 0.95), 7.0);
        assert_eq!(percentile(&[], 0.95), 0.0);
    }

    #[test]
    fn a_charge_is_one_action() {
        let meter = TrafficMeter::default();
        for s in 0..30 {
            let now = at(10, 0, 0) + TimeDelta::seconds(s);
            for _ in 0..20 {
                meter.record("a", Usage::Reserve, now);
                meter.record("a", Usage::Finish, now);
            }
        }
        let t = meter.take_batch(at(11, 0, 0))[0].2;
        assert_eq!((t.actions(), t.peak_actions_per_sec()), (600.0, 20.0));
    }

    fn one(halves: u64) -> Traffic {
        Traffic { half_actions: halves, peak_half_actions: halves }
    }

    #[test]
    fn seconds_are_added_to_their_hour_once_over() {
        let meter = TrafficMeter::default();
        // 3 grants and a reserve in one second, then a commit in the next.
        for _ in 0..3 {
            meter.record("a", Usage::Grant, at(10, 59, 59));
        }
        meter.record("a", Usage::Reserve, at(10, 59, 59));
        meter.record("a", Usage::Finish, at(11, 0, 0));
        // A request that read the clock just before counts in the later second.
        meter.record("a", Usage::Grant, at(10, 59, 59));
        meter.record("b", Usage::Grant, at(11, 0, 0));
        // Reads and setup don't count.
        meter.record("a", Usage::Read, at(11, 0, 0));
        meter.record("c", Usage::Setup, at(11, 0, 0));

        let batch = meter.take_batch(at(11, 0, 0));
        assert_eq!(batch, vec![("a".into(), at(10, 0, 0), one(7))], "only the second that is over, in its hour");
        let batch = meter.take_batch(at(11, 0, 1));
        assert_eq!(batch, vec![("a".into(), at(11, 0, 0), one(3)), ("b".into(), at(11, 0, 0), one(2))]);
        assert!(meter.take_batch(at(11, 0, 2)).is_empty());
    }
}
