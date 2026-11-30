//! Per-account traffic history, from which [`fitting_plan`] picks the plan an
//! account moves to when its trial ends.
//!
//! For every account and clock hour (UTC) it records the actions, the most
//! actions in any one second, and, for each of [`BILLED_PLANS`], the actions
//! that plan's per-second limits would have held back. Those come from running
//! the plan's own buckets ([`auth::action_buckets`], as the limiter runs them)
//! over the account's traffic, second by second. So a plan fits exactly when
//! its limiter would have let all of the traffic through: no second above its
//! burst, and no stretch above its normal rate longer than its burst budget
//! allows.
//!
//! (Counting the seconds above the normal rate over the whole trial would not
//! do. The burst budget holds [`BURST_SECONDS`](auth::BURST_SECONDS) of
//! bursting and refills at the normal rate, so a 10-minute job at Starter's
//! burst is throttled after about 36 seconds, even if it runs only once a day
//! and so stays above the normal rate for well under 1% of the week.)
//!
//! Actions are counted as the per-second limits count them
//! ([`Usage::half_actions`]), in halves: a grant or a settings write is two, a
//! reserve one, and the commit or release that finishes it one. A finish is
//! never held back: it borrows from the buckets, as it does in the limiter.
//!
//! Like [`UsageMeter`](crate::auth::UsageMeter) it counts in memory and is
//! flushed to `account_traffic_hourly` in batches, so the hot path never
//! writes a row. Only accepted requests are recorded. A second is added to
//! its hour once it is over (at the account's next request or the next
//! flush). Per process, like the rate limiter: with several API instances
//! each records its own share, and the stored peak is the largest of theirs.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, PoisonError},
};

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::{
    accounts::{BILLED_PLANS, Plan},
    auth::{self, Bucket, Usage, hour_start},
};

/// How long hourly traffic is kept.
pub const RETENTION_DAYS: i32 = 35;

/// An account's traffic over one hour, or over several added up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Actions, in halves.
    pub half_actions: u64,
    /// The most actions in any one second, in halves.
    pub peak_half_actions: u64,
    /// Actions, in halves, that the per-second limits of each of
    /// [`BILLED_PLANS`] would have held back, in that order.
    pub held_back: [u64; 3],
}

impl Traffic {
    pub fn actions(&self) -> f64 {
        self.half_actions as f64 / 2.0
    }

    pub fn peak_actions_per_sec(&self) -> f64 {
        self.peak_half_actions as f64 / 2.0
    }

    /// Actions `plan`'s per-second limits would have held back; 0 for a plan
    /// that is not one of [`BILLED_PLANS`].
    pub fn held_back(&self, plan: Plan) -> f64 {
        BILLED_PLANS.iter().position(|p| *p == plan).map_or(0.0, |i| self.held_back[i] as f64 / 2.0)
    }

    fn merge(&mut self, other: &Traffic) {
        self.half_actions += other.half_actions;
        self.peak_half_actions = self.peak_half_actions.max(other.peak_half_actions);
        for (mine, theirs) in self.held_back.iter_mut().zip(other.held_back) {
            *mine += theirs;
        }
    }

    fn is_empty(&self) -> bool {
        self.half_actions == 0
    }
}

/// The plan for an account with this traffic: the smallest of
/// [`BILLED_PLANS`] whose per-second limits would have held none of it back.
/// Scale if none would.
pub fn fitting_plan(traffic: &Traffic) -> Plan {
    BILLED_PLANS
        .into_iter()
        .zip(traffic.held_back)
        .find(|(_, held_back)| *held_back == 0)
        .map_or(Plan::Scale, |(plan, _)| plan)
}

/// One plan's per-second limits, run over an account's traffic as the
/// limiter would have run them.
#[derive(Debug, Clone)]
struct Limits {
    buckets: Vec<Bucket>,
    /// Tokens in each bucket, in actions; below 0 after finishes borrowed.
    tokens: Vec<f64>,
}

impl Limits {
    /// Full buckets, as the limiter starts them.
    fn of(plan: Plan) -> Self {
        let buckets =
            plan.speed().map_or_else(Vec::new, |s| auth::action_buckets(s.actions_per_sec, Some(s.burst_per_sec)));
        let tokens = buckets.iter().map(|b| b.capacity).collect();
        Self { buckets, tokens }
    }

    /// One second, `elapsed` seconds after the previous one counted: refill,
    /// let through what fits of `limited` (halves the limits may refuse),
    /// then take `finishing` (halves that may borrow). Returns the halves
    /// held back.
    fn second(&mut self, elapsed: f64, limited: u64, finishing: u64) -> u64 {
        for (tokens, bucket) in self.tokens.iter_mut().zip(&self.buckets) {
            *tokens = (*tokens + elapsed * bucket.per_sec).min(bucket.capacity);
        }
        let room = self.tokens.iter().fold(f64::INFINITY, |room, tokens| room.min(tokens.max(0.0)));
        // A second's finishes come between its other requests, so those get
        // their share of the room (all of it without finishes). Whole halves
        // only; the small margin keeps 19.999… from losing one.
        let share = limited as f64 / (limited + finishing).max(1) as f64;
        let through =
            if room.is_finite() { limited.min((room * 2.0 * share + 1e-9).floor() as u64) } else { limited };
        let taken = (through + finishing) as f64 / 2.0;
        for (tokens, bucket) in self.tokens.iter_mut().zip(&self.buckets) {
            *tokens = (*tokens - taken).max(-bucket.capacity);
        }
        limited - through
    }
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
    /// The last second run through `limits`.
    last_counted: Option<i64>,
    /// The limits of each of [`BILLED_PLANS`], run over the seconds so far.
    /// An account idle for an hour is forgotten, and starts again with full
    /// buckets: every plan's buckets refill within minutes, so that loses
    /// nothing.
    limits: [Limits; 3],
}

/// (account, hour start, traffic)
type Batch = Vec<(String, DateTime<Utc>, Traffic)>;

impl Current {
    fn new(second: i64, hour: DateTime<Utc>) -> Self {
        Self {
            second,
            limited: 0,
            finishing: 0,
            hour,
            hour_traffic: Traffic::default(),
            last_counted: None,
            limits: BILLED_PLANS.map(Limits::of),
        }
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
        let elapsed = self.last_counted.map_or(0.0, |last| (self.second - last) as f64);
        let (limited, finishing) = (self.limited, self.finishing);
        let held_back = self.limits.each_mut().map(|limits| limits.second(elapsed, limited, finishing));
        let halves = limited + finishing;
        self.hour_traffic.merge(&Traffic { half_actions: halves, peak_half_actions: halves, held_back });
        self.last_counted = Some(self.second);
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
        let held_back = |i: usize| batch.iter().map(|b| b.2.held_back[i] as f64 / 2.0).collect::<Vec<_>>();
        let result = sqlx::query(
            "INSERT INTO account_traffic_hourly \
               (account_id, hour_start, actions, peak_actions_per_sec, held_back_starter, held_back_pro, held_back_scale) \
             SELECT * FROM UNNEST($1::text[], $2::timestamptz[], $3::float8[], $4::float8[], $5::float8[], $6::float8[], $7::float8[]) \
             ON CONFLICT (account_id, hour_start) DO UPDATE SET \
               actions = account_traffic_hourly.actions + EXCLUDED.actions, \
               peak_actions_per_sec = GREATEST(account_traffic_hourly.peak_actions_per_sec, EXCLUDED.peak_actions_per_sec), \
               held_back_starter = account_traffic_hourly.held_back_starter + EXCLUDED.held_back_starter, \
               held_back_pro = account_traffic_hourly.held_back_pro + EXCLUDED.held_back_pro, \
               held_back_scale = account_traffic_hourly.held_back_scale + EXCLUDED.held_back_scale",
        )
        .bind(batch.iter().map(|b| b.0.clone()).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.1).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.2.actions()).collect::<Vec<_>>())
        .bind(batch.iter().map(|b| b.2.peak_actions_per_sec()).collect::<Vec<_>>())
        .bind(held_back(0))
        .bind(held_back(1))
        .bind(held_back(2))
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
    let (actions, peak, starter, pro, scale): (f64, f64, f64, f64, f64) = sqlx::query_as(
        "SELECT COALESCE(SUM(actions), 0)::float8, COALESCE(MAX(peak_actions_per_sec), 0)::float8, \
                COALESCE(SUM(held_back_starter), 0)::float8, COALESCE(SUM(held_back_pro), 0)::float8, \
                COALESCE(SUM(held_back_scale), 0)::float8 \
         FROM account_traffic_hourly WHERE account_id = $1 AND hour_start >= $2 AND hour_start < $3",
    )
    .bind(account_id)
    .bind(hour_start(from))
    .bind(to)
    .fetch_one(pool)
    .await?;
    let halves = |actions: f64| (actions * 2.0).round().max(0.0) as u64;
    Ok(Traffic {
        half_actions: halves(actions),
        peak_half_actions: halves(peak),
        held_back: [halves(starter), halves(pro), halves(scale)],
    })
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

    /// Requests of `usage`, `per_sec` a second for `seconds` seconds from
    /// each start, run through a meter and added up.
    fn traffic(usage: Usage, per_sec: u64, seconds: i64, starts: &[DateTime<Utc>]) -> Traffic {
        let meter = TrafficMeter::default();
        let mut last = at(0, 0, 0);
        for start in starts {
            for s in 0..seconds {
                last = *start + TimeDelta::seconds(s);
                for _ in 0..per_sec {
                    meter.record("a", usage, last);
                }
            }
        }
        let mut total = Traffic::default();
        for (_, _, hour) in meter.take_batch(last + TimeDelta::seconds(1)) {
            total.merge(&hour);
        }
        total
    }

    fn days(n: i64) -> Vec<DateTime<Utc>> {
        (0..n).map(|d| at(9, 0, 0) + TimeDelta::days(d)).collect()
    }

    #[test]
    fn the_smallest_plan_whose_limits_hold_nothing_back_is_picked() {
        // A quiet trial (or none at all) fits Starter.
        assert_eq!(fitting_plan(&Traffic::default()), Plan::Starter);
        let steady = traffic(Usage::Grant, 2, 3 * 3_600, &days(1));
        assert_eq!((fitting_plan(&steady), steady.held_back(Plan::Starter)), (Plan::Starter, 0.0), "Starter's normal rate");

        // A short burst at Starter's burst fits its burst budget (36 s × 18).
        let short = traffic(Usage::Grant, 20, 30, &days(7));
        assert_eq!(fitting_plan(&short), Plan::Starter);

        // A 10-minute job at 20/s once a day is above Starter's normal rate
        // for 1% of the week, but its burst budget runs out after ~36 s of
        // each run, and the rest would be held back to 2/s.
        let job = traffic(Usage::Grant, 20, 600, &days(7));
        assert!(job.held_back(Plan::Starter) > 7.0 * 9_000.0, "{job:?}");
        assert_eq!((fitting_plan(&job), job.held_back(Plan::Pro)), (Plan::Pro, 0.0));

        // One second over Starter's burst of 20.
        let spike = traffic(Usage::Grant, 21, 1, &days(1));
        assert_eq!((spike.held_back(Plan::Starter), fitting_plan(&spike)), (1.0, Plan::Pro));
        let spike = traffic(Usage::Grant, 251, 1, &days(1));
        assert_eq!(fitting_plan(&spike), Plan::Scale, "over Pro's burst of 250");
        // Nothing fits: Scale, the largest.
        let flood = traffic(Usage::Grant, 1_001, 1, &days(1));
        assert_eq!((fitting_plan(&flood), flood.held_back(Plan::Scale)), (Plan::Scale, 1.0));
        assert_eq!(flood.peak_actions_per_sec(), 1_001.0);
    }

    #[test]
    fn a_charge_is_one_action_and_its_finish_is_never_held_back() {
        // 20 charges a second (a reserve and a commit each): Starter's burst,
        // which its burst budget allows for about 36 s.
        let charges = |seconds: i64| {
            let meter = TrafficMeter::default();
            for s in 0..seconds {
                let now = at(10, 0, 0) + TimeDelta::seconds(s);
                for _ in 0..20 {
                    meter.record("a", Usage::Reserve, now);
                    meter.record("a", Usage::Finish, now);
                }
            }
            meter.take_batch(at(11, 0, 0))[0].2
        };
        let short = charges(30);
        assert_eq!((short.actions(), short.held_back(Plan::Starter)), (600.0, 0.0), "{short:?}");
        let long = charges(60);
        assert!(long.held_back(Plan::Starter) > 0.0, "{long:?}");
        assert_eq!(long.held_back(Plan::Pro), 0.0);

        // Finishes alone are never held back, even far above the burst.
        let meter = TrafficMeter::default();
        for _ in 0..100 {
            meter.record("a", Usage::Finish, at(10, 0, 0));
        }
        let t = meter.take_batch(at(10, 0, 1))[0].2;
        assert_eq!((t.actions(), t.held_back(Plan::Starter)), (50.0, 0.0));
    }

    fn one(halves: u64) -> Traffic {
        Traffic { half_actions: halves, peak_half_actions: halves, held_back: [0; 3] }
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
