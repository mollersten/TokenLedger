//! API key authentication and plan enforcement for every `/v1` route.
//!
//! Per request, in order (none of these rejections are cached for idempotent
//! replay):
//!
//! 1. `Authorization: Bearer tl_live_…` must be present and well-formed (401).
//! 2. The key's SHA-256 hash must match an unrevoked key (401). Lookups are
//!    cached in memory for [`DEFAULT_AUTH_CACHE_TTL`], so revocations, status,
//!    plan and limit changes take effect within that window.
//! 3. The account must be active (403 `account_suspended`). A trial that has
//!    ended keeps its limits until [`crate::billing`] moves the account to
//!    its plan (within a minute or so).
//! 4. Per-second limits, shared by all of the account's keys (429
//!    `rate_limited`, with `Retry-After`), with separate budgets for writes
//!    and reads:
//!    - writes, in actions: a grant is one action, and a charge is one action
//!      split between its reserve (half) and its commit or release (half).
//!      An account may run at its normal rate (`rate_limit_per_sec`) all the
//!      time, and above it up to its burst (`burst_per_sec`, the most in any
//!      one second) for at most [`BURST_SHARE`] of the time: a second budget
//!      refills at the normal rate and holds [`BURST_SECONDS`] of bursting.
//!      Finishing a charge may borrow, so a charge that has started is not
//!      refused for want of budget, while made-up commits still run out;
//!    - reads (`read_rate_limit_per_sec`): wallet and settings reads.
//! 5. Hourly limit per account and clock hour, UTC (429
//!    `hourly_limit_exceeded`). The first action over `hourly_request_limit`
//!    starts the account's one-time grace period: for
//!    [`GRACE_PERIOD_HOURS`](crate::accounts::GRACE_PERIOD_HOURS) the limit is
//!    `grace_hourly_request_limit` instead. After that the plain limit applies
//!    until the account moves to a plan without one. Accounts with an hourly
//!    limit get `X-RateLimit-*` headers on every response (see
//!    [`HourlyQuota`]).
//! 6. Monthly quota (429 `monthly_quota_exceeded`).
//!
//! The hourly and monthly limits count **actions**, not requests (see
//! [`Usage`]): a grant or a reserve counts once, and so each charge counts
//! once. Finishing a charge (commit, release), reads and settings are limited
//! per second only, so a charge that has started can always be finished.
//! (The `*_request_limit` and `request_count` names in the database predate
//! this.)
//!
//! `/v1/import` (moving customers over from another system) is neither
//! limited nor counted here. It has its own daily safety caps, and the tenant
//! limit still applies. A tenant's balance can be imported only once, so later
//! top-ups must go through `grant`, which counts. A new tenant's first
//! balance, though, can come through an import without counting.
//!
//! Actions are counted in memory and flushed to `account_hourly_usage` and
//! `account_usage` in batches, so the hot path never writes a per-account
//! row. Only accepted actions are counted. Accepted requests are also
//! recorded per second in [`TrafficMeter`], from which the plan after a
//! trial is picked.
//!
//! Responses carry an upgrade notice ([`Prompt`]) when the account has
//! outgrown its plan, is on a trial, or has a payment due.
//!
//! The rate limiter and the unflushed part of each count are per process:
//! with N API instances, an account can burst up to N × its per-second rate,
//! and hourly and monthly checks can overshoot by at most one flush interval
//! of traffic.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, Utc};
use sqlx::PgPool;
use tokio::task::JoinHandle;

use crate::{
    AppState,
    accounts::{self, KEY_LEN, KEY_PREFIX, Plan, TEST_KEY_PREFIX, TRIAL_DAYS, hash_secret, price_list},
    billing::Billing,
    error::ApiError,
    traffic::{self, TrafficMeter},
};

pub const DEFAULT_AUTH_CACHE_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_USAGE_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CACHED_KEYS: usize = 10_000;

/// Who is calling, attached to the request by [`require_api_key`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthContext {
    pub account_id: String,
    pub key_id: String,
    pub plan: Plan,
    pub status: String,
    pub trial_started_at: Option<DateTime<Utc>>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub monthly_request_limit: Option<i64>,
    pub hourly_request_limit: Option<i32>,
    pub grace_hourly_request_limit: Option<i32>,
    pub grace_ends_at: Option<DateTime<Utc>>,
    pub max_tenants: Option<i32>,
    /// The normal rate of actions (writes) per second.
    pub rate_limit_per_sec: Option<i32>,
    /// The most actions in any one second.
    pub burst_per_sec: Option<i32>,
    /// Reads per second.
    pub read_rate_limit_per_sec: Option<i32>,
    /// The account's part of its card link (see [`Billing::card_url`]).
    pub card_token: String,
    /// Set while a charge has failed: a working card is needed by then.
    pub payment_due_by: Option<DateTime<Utc>>,
    /// A test account (reached with a `tl_test_` key): never billed, never
    /// prompted to upgrade.
    pub is_test: bool,
    /// A card is on file (see [`crate::billing`]). Every trial has one: it
    /// starts when the card is saved. A trial from before that rule has none,
    /// and moves to free when it ends.
    pub has_card: bool,
    /// On a trial: the plan its traffic so far fits, which it moves to when
    /// the trial ends (as of the lookup).
    #[sqlx(skip)]
    pub plan_after_trial: Option<Plan>,
    /// Start of the clock hour the hourly figure below belongs to.
    pub usage_hour: DateTime<Utc>,
    /// Requests recorded in `account_hourly_usage` for that hour at lookup time.
    pub hourly_usage_at_lookup: i64,
    /// Start of the calendar month the monthly figure below belongs to.
    pub usage_month: DateTime<Utc>,
    /// Requests recorded in `account_usage` for that month at lookup time.
    pub monthly_usage_at_lookup: i64,
}

/// Start (UTC) of the clock hour containing `now`.
pub fn hour_start(now: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(now.timestamp().div_euclid(3600) * 3600, 0).expect("valid time")
}

/// Start (UTC) of the calendar month containing `now`.
pub fn month_start(now: DateTime<Utc>) -> DateTime<Utc> {
    NaiveDate::from_ymd_opt(now.year(), now.month(), 1)
        .expect("valid date")
        .and_hms_opt(0, 0, 0)
        .expect("valid time")
        .and_utc()
}

fn next_month(start: DateTime<Utc>) -> DateTime<Utc> {
    month_start(start + TimeDelta::days(32))
}

// ---------------------------------------------------------------------------
// Key lookup cache
// ---------------------------------------------------------------------------

/// Key hash -> (lookup result, when it was fetched). `None` caches a miss.
type CacheEntries = HashMap<String, (Option<Arc<AuthContext>>, Instant)>;

/// Key lookups that may hit the database at once. A key that is not cached
/// (a new one, or a made-up one in a flood of bad keys) costs a query; this
/// keeps such lookups from taking the whole pool from everyone else.
const MAX_CONCURRENT_LOOKUPS: usize = 4;
const LOOKUP_WAIT: Duration = Duration::from_secs(2);

pub struct AuthCache {
    ttl: Duration,
    entries: Mutex<CacheEntries>,
    lookups: tokio::sync::Semaphore,
}

impl AuthCache {
    pub fn new(ttl: Duration) -> Self {
        Self { ttl, entries: Mutex::new(HashMap::new()), lookups: tokio::sync::Semaphore::new(MAX_CONCURRENT_LOOKUPS) }
    }

    fn cached(&self, hash: &str) -> Option<Option<Arc<AuthContext>>> {
        if self.ttl.is_zero() {
            return None;
        }
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(hash).filter(|(_, fetched)| fetched.elapsed() < self.ttl).map(|(ctx, _)| ctx.clone())
    }

    pub async fn resolve(&self, pool: &PgPool, secret: &str) -> Result<Option<Arc<AuthContext>>, ApiError> {
        let hash = hash_secret(secret);
        if let Some(ctx) = self.cached(&hash) {
            return Ok(ctx);
        }
        let _permit = tokio::time::timeout(LOOKUP_WAIT, self.lookups.acquire())
            .await
            .map_err(|_| ApiError::unavailable("service_busy", "the server is busy; retry shortly", 1))?
            .map_err(|_| ApiError::internal("auth lookup semaphore closed"))?;
        // Another request may have looked this key up while we waited.
        if let Some(ctx) = self.cached(&hash) {
            return Ok(ctx);
        }

        let now = Utc::now();
        let mut ctx = sqlx::query_as::<_, AuthContext>(
            "SELECT a.id AS account_id, k.id AS key_id, a.plan, \
                    CASE WHEN live.status = 'suspended' THEN live.status ELSE a.status END AS status, \
                    a.trial_started_at, a.trial_ends_at, \
                    a.monthly_request_limit, a.hourly_request_limit, a.grace_hourly_request_limit, \
                    a.grace_ends_at, a.max_tenants, a.rate_limit_per_sec, a.burst_per_sec, a.read_rate_limit_per_sec, \
                    a.card_token, b.payment_due_by, COALESCE(b.payment_method_id IS NOT NULL, FALSE) AS has_card, \
                    (a.live_account_id IS NOT NULL) AS is_test, \
                    $2::timestamptz AS usage_hour, COALESCE(h.request_count, 0) AS hourly_usage_at_lookup, \
                    $3::timestamptz AS usage_month, COALESCE(u.request_count, 0) AS monthly_usage_at_lookup \
             FROM api_keys k \
             JOIN accounts a ON a.id = k.account_id \
             LEFT JOIN accounts live ON live.id = a.live_account_id \
             LEFT JOIN account_billing b ON b.account_id = a.id \
             LEFT JOIN account_hourly_usage h ON h.account_id = a.id AND h.hour_start = $2 \
             LEFT JOIN account_usage u ON u.account_id = a.id \
                                      AND u.period_start = ($3::timestamptz AT TIME ZONE 'UTC')::date \
             WHERE k.key_hash = $1 AND k.revoked_at IS NULL",
        )
        .bind(&hash)
        .bind(hour_start(now))
        .bind(month_start(now))
        .fetch_optional(pool)
        .await?;
        if let Some(c) = ctx.as_mut()
            && c.plan == Plan::Trial
            && let Some(ends) = c.trial_ends_at
        {
            let starts = c.trial_started_at.unwrap_or(ends - TimeDelta::days(TRIAL_DAYS));
            let so_far = traffic::summary(pool, &c.account_id, starts, ends).await?;
            c.plan_after_trial = Some(traffic::fitting_plan(&so_far));
        }
        let ctx = ctx.map(Arc::new);

        if !self.ttl.is_zero() {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if entries.len() >= MAX_CACHED_KEYS {
                // Drop what is stale, then cached misses (a flood of bad keys
                // must not push out the real ones); only then everything.
                let ttl = self.ttl;
                entries.retain(|_, (_, fetched)| fetched.elapsed() < ttl);
                if entries.len() >= MAX_CACHED_KEYS {
                    entries.retain(|_, (ctx, _)| ctx.is_some());
                }
                if entries.len() >= MAX_CACHED_KEYS {
                    entries.clear();
                }
            }
            entries.insert(hash, (ctx.clone(), Instant::now()));
        }
        Ok(ctx)
    }

    /// Drop the account's cached keys, so its next request reads its plan
    /// and limits afresh (after [`crate::billing`] changed them).
    pub fn forget_account(&self, account_id: &str) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (ctx, _)| ctx.as_ref().is_none_or(|c| c.account_id != account_id));
    }

    /// Record the result of [`accounts::start_grace`] in every cached key of
    /// the account, so this process stops asking the database. Returns the
    /// caller's context with the change applied. `None` means the account
    /// has no grace limit (any more).
    fn record_grace(&self, ctx: &AuthContext, ends: Option<DateTime<Utc>>) -> Arc<AuthContext> {
        let apply = |c: &AuthContext| {
            let mut c = c.clone();
            c.grace_ends_at = ends;
            if ends.is_none() {
                c.grace_hourly_request_limit = None;
            }
            Arc::new(c)
        };
        for (entry, _) in self.entries.lock().unwrap_or_else(PoisonError::into_inner).values_mut() {
            if let Some(cached) = entry
                && cached.account_id == ctx.account_id
            {
                *cached = apply(cached);
            }
        }
        apply(ctx)
    }
}

// ---------------------------------------------------------------------------
// Per-account rate limiter (token bucket, burst = one second of traffic)
// ---------------------------------------------------------------------------

/// Running above the normal rate, up to the burst, is allowed this share of
/// the time.
pub const BURST_SHARE: f64 = 0.01;
/// [`BURST_SHARE`] of an hour: how long an account can burst before it is
/// back to its normal rate, with the budget refilling while it runs below.
pub const BURST_SECONDS: f64 = 3_600.0 * BURST_SHARE;

/// One token bucket: refills at `per_sec`, holds `capacity`.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    pub per_sec: f64,
    pub capacity: f64,
}

impl Bucket {
    /// One second's worth at `per_sec`.
    pub fn per_second(per_sec: i32) -> Self {
        let rate = f64::from(per_sec.max(1));
        Self { per_sec: rate, capacity: rate }
    }
}

/// Which of the buckets passed to [`RateLimiter::take_all`] was short, and
/// how many seconds until the request would fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short {
    pub bucket: usize,
    pub retry_after: u64,
}

#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<(String, usize), (f64, Instant)>>,
}

impl RateLimiter {
    /// Take one token from `account_id`'s one-second bucket at `per_sec`, or
    /// return how many seconds until one is available.
    pub fn check(&self, account_id: &str, per_sec: u32) -> Result<(), u64> {
        let bucket = Bucket::per_second(i32::try_from(per_sec).unwrap_or(i32::MAX));
        self.take_all(account_id, &[bucket], 1.0, false).map_err(|short| short.retry_after)
    }

    /// Set one of an account's buckets to `tokens`, as if it had been used:
    /// for tests that would otherwise run for minutes to spend a budget.
    #[doc(hidden)]
    pub fn set_tokens(&self, account_id: &str, bucket: usize, tokens: f64) {
        let mut state = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        state.insert((account_id.to_owned(), bucket), (tokens, Instant::now()));
    }

    /// Take `cost` from every one of `account_id`'s `buckets`, or from none
    /// if any is short. With `may_borrow` a bucket may go down to minus its
    /// capacity.
    pub fn take_all(&self, account_id: &str, buckets: &[Bucket], cost: f64, may_borrow: bool) -> Result<(), Short> {
        let now = Instant::now();
        let mut state = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let mut short: Option<Short> = None;
        for (i, bucket) in buckets.iter().enumerate() {
            let (tokens, updated) = state.entry((account_id.to_owned(), i)).or_insert((bucket.capacity, now));
            *tokens = (*tokens + now.duration_since(*updated).as_secs_f64() * bucket.per_sec).min(bucket.capacity);
            *updated = now;
            let floor = if may_borrow { -bucket.capacity } else { 0.0 };
            if *tokens - cost < floor {
                let retry_after = ((cost + floor - *tokens) / bucket.per_sec).ceil().max(1.0) as u64;
                if short.is_none_or(|s| retry_after > s.retry_after) {
                    short = Some(Short { bucket: i, retry_after });
                }
            }
        }
        if let Some(short) = short {
            return Err(short);
        }
        for i in 0..buckets.len() {
            if let Some((tokens, _)) = state.get_mut(&(account_id.to_owned(), i)) {
                *tokens -= cost;
            }
        }
        Ok(())
    }
}

/// The action budgets for an account with this normal rate and burst: the
/// burst (the most in any one second) and, when the burst is above the normal
/// rate, a budget that refills at the normal rate and holds
/// [`BURST_SECONDS`] of bursting. Empty when the account has neither.
pub fn action_buckets(normal_per_sec: Option<i32>, burst_per_sec: Option<i32>) -> Vec<Bucket> {
    match (normal_per_sec, burst_per_sec.or(normal_per_sec)) {
        (_, None) => Vec::new(),
        (None, Some(burst)) => vec![Bucket::per_second(burst)],
        (Some(normal), Some(burst)) if burst <= normal => vec![Bucket::per_second(normal)],
        (Some(normal), Some(burst)) => {
            let normal = f64::from(normal.max(1));
            vec![
                Bucket::per_second(burst),
                Bucket { per_sec: normal, capacity: BURST_SECONDS * (f64::from(burst) - normal) },
            ]
        }
    }
}

// ---------------------------------------------------------------------------
// Hourly and monthly usage meter
// ---------------------------------------------------------------------------

/// Where an account stands against its hourly limit, sent as headers:
///
/// - `X-RateLimit-Limit`: actions allowed this hour (the grace limit while
///   the grace period runs)
/// - `X-RateLimit-Remaining`: actions left this hour
/// - `X-RateLimit-Reset`: when the count resets (Unix seconds)
/// - `X-RateLimit-Grace-Ends`: when the grace period ends (Unix seconds);
///   only sent while it runs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HourlyQuota {
    pub limit: i64,
    pub remaining: i64,
    pub resets_at: DateTime<Utc>,
    pub grace_ends_at: Option<DateTime<Utc>>,
}

pub const HEADER_LIMIT: &str = "x-ratelimit-limit";
pub const HEADER_REMAINING: &str = "x-ratelimit-remaining";
pub const HEADER_RESET: &str = "x-ratelimit-reset";
pub const HEADER_GRACE_ENDS: &str = "x-ratelimit-grace-ends";

impl HourlyQuota {
    fn write_headers(&self, headers: &mut HeaderMap) {
        let mut set = |name: &'static str, value: i64| {
            headers.insert(HeaderName::from_static(name), HeaderValue::from(value));
        };
        set(HEADER_LIMIT, self.limit);
        set(HEADER_REMAINING, self.remaining);
        set(HEADER_RESET, self.resets_at.timestamp());
        if let Some(ends) = self.grace_ends_at {
            set(HEADER_GRACE_ENDS, ends.timestamp());
        }
    }
}

/// Why [`UsageMeter::try_count`] did not count a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The account just went over its hourly limit for the first time:
    /// start its grace period, then ask again.
    StartGrace,
    /// Over the hourly limit in force.
    Hourly(HourlyQuota),
    /// Over the monthly quota (the limit).
    Monthly(i64),
}

/// Requests counted in one window (a clock hour or a calendar month).
#[derive(Debug, Clone, Copy)]
struct Counter {
    start: DateTime<Utc>,
    /// Total in the database as of the last flush (or the auth lookup).
    base: i64,
    /// Being written by a flush that hasn't been answered yet. Still counted:
    /// `base` doesn't include it until the answer arrives.
    in_flight: i64,
    /// Counted here but not yet flushed.
    pending: i64,
}

impl Counter {
    fn starting(start: DateTime<Utc>, base: i64) -> Self {
        Self { start, base, in_flight: 0, pending: 0 }
    }

    fn used(&self) -> i64 {
        self.base + self.in_flight + self.pending
    }

    /// Move on to the window starting at `start` if it is later, returning
    /// the unflushed count of the window that ended. (A count in flight is
    /// already being written; [`UsageMeter::settle`] keeps it if that fails.)
    fn advance(&mut self, start: DateTime<Utc>) -> Option<(DateTime<Utc>, i64)> {
        if start <= self.start {
            return None;
        }
        let ended = (self.pending > 0).then_some((self.start, self.pending));
        *self = Self::starting(start, 0);
        ended
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    Hour,
    Month,
}

impl Window {
    const ALL: [Self; 2] = [Self::Hour, Self::Month];

    /// Adds counts to the window's table and returns the new totals.
    fn upsert_sql(self) -> &'static str {
        match self {
            Self::Hour => {
                "INSERT INTO account_hourly_usage (account_id, hour_start, request_count) \
                 SELECT * FROM UNNEST($1::text[], $2::timestamptz[], $3::int8[]) \
                 ON CONFLICT (account_id, hour_start) \
                 DO UPDATE SET request_count = account_hourly_usage.request_count + EXCLUDED.request_count \
                 RETURNING account_id, hour_start, request_count"
            }
            Self::Month => {
                "INSERT INTO account_usage (account_id, period_start, request_count) \
                 SELECT a, (s AT TIME ZONE 'UTC')::date, n \
                 FROM UNNEST($1::text[], $2::timestamptz[], $3::int8[]) AS t (a, s, n) \
                 ON CONFLICT (account_id, period_start) \
                 DO UPDATE SET request_count = account_usage.request_count + EXCLUDED.request_count \
                 RETURNING account_id, period_start::timestamp AT TIME ZONE 'UTC', request_count"
            }
        }
    }
}

struct AccountUsage {
    hour: Counter,
    month: Counter,
}

impl AccountUsage {
    fn counter(&mut self, window: Window) -> &mut Counter {
        match window {
            Window::Hour => &mut self.hour,
            Window::Month => &mut self.month,
        }
    }
}

/// (account, window start, count)
type Batch = Vec<(String, DateTime<Utc>, i64)>;

#[derive(Default)]
struct MeterState {
    accounts: HashMap<String, AccountUsage>,
    /// Unflushed counts from hours that have since ended.
    ended_hours: Batch,
    /// Unflushed counts from months that have since ended.
    ended_months: Batch,
}

impl MeterState {
    fn ended(&mut self, window: Window) -> &mut Batch {
        match window {
            Window::Hour => &mut self.ended_hours,
            Window::Month => &mut self.ended_months,
        }
    }
}

#[derive(Default)]
pub struct UsageMeter {
    state: Mutex<MeterState>,
}

impl UsageMeter {
    /// Count one action against the account's hourly and monthly limits.
    /// On success, returns where the account stands for the hour if it has
    /// an hourly limit.
    pub fn try_count(&self, ctx: &AuthContext, now: DateTime<Utc>) -> Result<Option<HourlyQuota>, Refusal> {
        self.check(ctx, now, true)
    }

    /// Where the account stands for the hour (if it has an hourly limit),
    /// without counting or refusing anything: for requests that are not
    /// actions, which still get the rate-limit headers.
    pub fn peek(&self, ctx: &AuthContext, now: DateTime<Utc>) -> Option<HourlyQuota> {
        self.check(ctx, now, false).ok().flatten()
    }

    fn check(&self, ctx: &AuthContext, now: DateTime<Utc>, count: bool) -> Result<Option<HourlyQuota>, Refusal> {
        let hour = hour_start(now);
        let month = month_start(now);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        if !state.accounts.contains_key(&ctx.account_id) {
            let at_lookup =
                |start, lookup_start, count| Counter::starting(start, if lookup_start == start { count } else { 0 });
            state.accounts.insert(
                ctx.account_id.clone(),
                AccountUsage {
                    hour: at_lookup(hour, ctx.usage_hour, ctx.hourly_usage_at_lookup),
                    month: at_lookup(month, ctx.usage_month, ctx.monthly_usage_at_lookup),
                },
            );
        }
        let usage = state.accounts.get_mut(&ctx.account_id).expect("inserted above");
        if let Some((start, count)) = usage.hour.advance(hour) {
            state.ended_hours.push((ctx.account_id.clone(), start, count));
        }
        if let Some((start, count)) = usage.month.advance(month) {
            state.ended_months.push((ctx.account_id.clone(), start, count));
        }

        let quota = match ctx.hourly_request_limit.map(i64::from) {
            None => None,
            Some(limit) => {
                let grace_limit = ctx.grace_hourly_request_limit.map(|g| i64::from(g).max(limit));
                let grace = match (grace_limit, ctx.grace_ends_at) {
                    (Some(grace_limit), Some(ends)) if now < ends => Some((grace_limit, ends)),
                    _ => None,
                };
                let in_force = grace.map_or(limit, |(grace_limit, _)| grace_limit);
                let used = usage.hour.used();
                let quota = HourlyQuota {
                    limit: in_force,
                    remaining: (in_force - used - i64::from(count)).max(0),
                    resets_at: hour + TimeDelta::hours(1),
                    grace_ends_at: grace.map(|(_, ends)| ends),
                };
                if count && used >= in_force {
                    if grace_limit.is_some() && ctx.grace_ends_at.is_none() {
                        return Err(Refusal::StartGrace);
                    }
                    return Err(Refusal::Hourly(HourlyQuota { remaining: 0, ..quota }));
                }
                Some(quota)
            }
        };
        if !count {
            return Ok(quota);
        }
        if let Some(limit) = ctx.monthly_request_limit
            && usage.month.used() >= limit
        {
            return Err(Refusal::Monthly(limit));
        }
        usage.hour.pending += 1;
        usage.month.pending += 1;
        Ok(quota)
    }

    /// Write pending counts to `account_hourly_usage` and `account_usage`,
    /// one statement per table. Returns the number of rows updated.
    pub async fn flush(&self, pool: &PgPool) -> Result<usize, sqlx::Error> {
        let mut updated = 0;
        let mut first_error = None;
        for window in Window::ALL {
            match self.flush_window(pool, window).await {
                Ok(rows) => updated += rows,
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }
        first_error.map_or(Ok(updated), Err)
    }

    async fn flush_window(&self, pool: &PgPool, window: Window) -> Result<usize, sqlx::Error> {
        let taken = self.take(window);
        if taken.ended.is_empty() && taken.current.is_empty() {
            return Ok(0);
        }
        // One row per (account, window): a failed flush that straddled a
        // window change can leave the same window in the batch twice, and
        // the upsert refuses to touch a row twice in one statement. Sorted
        // by key, which also keeps concurrent flushes from several instances
        // from deadlocking.
        let batch = merge_batch(taken.ended.iter().chain(&taken.current).cloned().collect());

        let result = sqlx::query_as::<_, (String, DateTime<Utc>, i64)>(window.upsert_sql())
            .bind(batch.iter().map(|b| b.0.clone()).collect::<Vec<_>>())
            .bind(batch.iter().map(|b| b.1).collect::<Vec<_>>())
            .bind(batch.iter().map(|b| b.2).collect::<Vec<_>>())
            .fetch_all(pool)
            .await;
        match result {
            Ok(totals) => {
                self.settle(window, taken, Some(&totals));
                Ok(totals.len())
            }
            Err(err) => {
                self.settle(window, taken, None);
                Err(err)
            }
        }
    }

    /// Take the counts a flush of `window` writes. The current windows'
    /// counts move to `in_flight`, so they keep counting against the limits
    /// while the write is under way.
    fn take(&self, window: Window) -> Taken {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        let ended = std::mem::take(state.ended(window));
        let mut current = Batch::new();
        for (account, usage) in state.accounts.iter_mut() {
            let counter = usage.counter(window);
            if counter.pending > 0 {
                current.push((account.clone(), counter.start, counter.pending));
                counter.in_flight += counter.pending;
                counter.pending = 0;
            }
        }
        Taken { ended, current }
    }

    /// Apply the answer to a flush: the database's new `totals`, or `None`
    /// if the write failed, in which case the counts go back to be retried.
    fn settle(&self, window: Window, taken: Taken, totals: Option<&[(String, DateTime<Utc>, i64)]>) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        let failed = totals.is_none();
        for (account, start, delta) in taken.current {
            match state.accounts.get_mut(&account).map(|u| u.counter(window)) {
                Some(counter) if counter.start == start => {
                    counter.in_flight = (counter.in_flight - delta).max(0);
                    if failed {
                        counter.pending += delta;
                    }
                }
                // The window ended during the write.
                _ if failed => state.ended(window).push((account, start, delta)),
                _ => {}
            }
        }
        match totals {
            // Totals only grow, and an answer to an earlier flush (on
            // shutdown, say) may arrive last: keep the largest.
            Some(totals) => {
                for (account, start, total) in totals {
                    if let Some(counter) = state.accounts.get_mut(account).map(|u| u.counter(window))
                        && counter.start == *start
                    {
                        counter.base = counter.base.max(*total);
                    }
                }
            }
            None => {
                for (account, start, delta) in taken.ended {
                    match state.accounts.get_mut(&account).map(|u| u.counter(window)) {
                        Some(counter) if counter.start == start => counter.pending += delta,
                        _ => state.ended(window).push((account, start, delta)),
                    }
                }
            }
        }
    }
}

/// The counts one flush writes.
struct Taken {
    /// From windows that have ended.
    ended: Batch,
    /// From the current windows, in flight until the write is answered.
    current: Batch,
}

/// Sum the counts of entries for the same (account, window start), sorted.
fn merge_batch(batch: Batch) -> Batch {
    let mut merged: std::collections::BTreeMap<(String, DateTime<Utc>), i64> = std::collections::BTreeMap::new();
    for (account, start, count) in batch {
        *merged.entry((account, start)).or_default() += count;
    }
    merged.into_iter().map(|((account, start), count)| (account, start, count)).collect()
}

/// Flush the usage counts and the traffic history every `interval`.
pub fn spawn_usage_flusher(
    pool: PgPool,
    meter: Arc<UsageMeter>,
    traffic: Arc<TrafficMeter>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = meter.flush(&pool).await {
                tracing::warn!(error = %err, "usage flush failed; will retry");
            }
            if let Err(err) = traffic.flush(&pool).await {
                tracing::warn!(error = %err, "traffic flush failed; will retry");
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

pub struct Admitted {
    pub ctx: Arc<AuthContext>,
    pub hourly: Option<HourlyQuota>,
    pub prompt: Option<Prompt>,
}

pub struct Rejected {
    pub error: ApiError,
    /// Sent as headers on hourly-limit rejections.
    pub hourly: Option<HourlyQuota>,
    /// Boxed: rejections are the rare path, and keep `Result` small.
    pub prompt: Option<Box<Prompt>>,
}

impl From<ApiError> for Rejected {
    fn from(error: ApiError) -> Self {
        Self { error, hourly: None, prompt: None }
    }
}

/// The plan an account should move to, sent as `X-Upgrade-To`:
///
/// - while its grace period runs, and whenever its plan's limits refuse a
///   request (with `X-RateLimit-Grace-Ends` during the grace period): the next
///   plan up. From free that is the trial, and with billing set up the
///   response also carries `X-Card-Url`, where the account's owner gives a
///   card to start it. A free account that has had its trial is pointed to
///   Starter instead: its card moves it to the plan its traffic fits;
/// - on a trial, always: the plan its traffic so far fits, which it moves to
///   when the trial ends (`X-Trial-Ends`). (A trial from before trials needed
///   a card has none, and says `free`: that's where it moves.)
/// - while a payment is due, always: the plan being paid for, with the card
///   link and `X-Payment-Due-By`.
pub const HEADER_UPGRADE_TO: &str = "x-upgrade-to";
/// Where the account's owner gives a card (see [`crate::billing`]).
pub const HEADER_CARD_URL: &str = "x-card-url";
/// When the trial ends, as Unix seconds.
pub const HEADER_TRIAL_ENDS: &str = "x-trial-ends";
/// When the account moves to free unless a working card is given, as Unix
/// seconds.
pub const HEADER_PAYMENT_DUE_BY: &str = "x-payment-due-by";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub upgrade_to: Plan,
    pub grace_ends_at: Option<DateTime<Utc>>,
    pub card_url: Option<String>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub payment_due_by: Option<DateTime<Utc>>,
}

impl Prompt {
    /// The prompt for `ctx` now: always while a payment is due, on a trial,
    /// and while its grace period runs; and on a refusal by its plan's limits
    /// when `refused`.
    pub fn for_account(ctx: &AuthContext, now: DateTime<Utc>, refused: bool, billing: Option<&Billing>) -> Option<Self> {
        // A test account has fixed limits and no plans to move to.
        if ctx.is_test {
            return None;
        }
        let card_url = || billing.map(|b| b.card_url(&ctx.card_token));
        let none = |upgrade_to| Self { upgrade_to, grace_ends_at: None, card_url: None, trial_ends_at: None, payment_due_by: None };
        if let Some(due) = ctx.payment_due_by {
            return Some(Self { card_url: card_url(), payment_due_by: Some(due), ..none(ctx.plan) });
        }
        if ctx.plan == Plan::Trial {
            let after = if ctx.has_card { ctx.plan_after_trial.unwrap_or(Plan::Starter) } else { Plan::Free };
            return Some(Self { trial_ends_at: ctx.trial_ends_at, ..none(after) });
        }
        let grace_ends_at = ctx.grace_ends_at.filter(|ends| now < *ends);
        if grace_ends_at.is_none() && !refused {
            return None;
        }
        let upgrade_to = match ctx.plan {
            Plan::Free if ctx.trial_started_at.is_some() => Plan::Starter,
            plan => plan.next()?,
        };
        let card_url = if ctx.plan == Plan::Free { card_url() } else { None };
        Some(Self { grace_ends_at, card_url, ..none(upgrade_to) })
    }

    fn write_headers(&self, headers: &mut HeaderMap) {
        headers.insert(HeaderName::from_static(HEADER_UPGRADE_TO), HeaderValue::from_static(self.upgrade_to.as_str()));
        if let Some(ends) = self.grace_ends_at
            && !headers.contains_key(HEADER_GRACE_ENDS)
        {
            headers.insert(HeaderName::from_static(HEADER_GRACE_ENDS), HeaderValue::from(ends.timestamp()));
        }
        if let Some(url) = &self.card_url
            && let Ok(value) = HeaderValue::from_str(url)
        {
            headers.insert(HeaderName::from_static(HEADER_CARD_URL), value);
        }
        if let Some(ends) = self.trial_ends_at {
            headers.insert(HeaderName::from_static(HEADER_TRIAL_ENDS), HeaderValue::from(ends.timestamp()));
        }
        if let Some(due) = self.payment_due_by {
            headers.insert(HeaderName::from_static(HEADER_PAYMENT_DUE_BY), HeaderValue::from(due.timestamp()));
        }
    }

    /// One sentence for error messages.
    pub fn sentence(&self) -> String {
        let plan = self.upgrade_to;
        let at_link = self.card_url.as_ref().map_or(String::new(), |url| format!(" at {url}"));
        if let Some(due) = self.payment_due_by {
            return format!(
                "the last payment for the {plan} plan failed: give a working card{at_link} by {} to keep it \
                 (after that the account moves to the free plan)",
                due.to_rfc3339()
            );
        }
        if let Some(ends) = self.trial_ends_at {
            let ends = ends.to_rfc3339();
            let price = plan.price_per_month().map_or(String::new(), |p| format!(" (${p} a month)"));
            return match plan {
                Plan::Free => format!(
                    "the free trial ends at {ends}; with no card on file, the account then moves to the free plan"
                ),
                _ => format!(
                    "the free trial ends at {ends}; at its traffic so far the account then moves to the {plan} \
                     plan{price}"
                ),
            };
        }
        let speed = plan.speed();
        match (plan, plan.price_per_month(), speed) {
            (Plan::Trial, _, _) if self.card_url.is_some() => format!(
                "give a card{at_link} to start the {TRIAL_DAYS}-day free trial of the Scale plan: nothing is charged \
                 for {TRIAL_DAYS} days, then the account moves to the plan its traffic fits ({})",
                price_list()
            ),
            (Plan::Trial, _, _) => format!("start the {TRIAL_DAYS}-day free trial of the Scale plan for more"),
            // From free, after its trial.
            (_, _, _) if self.card_url.is_some() => format!(
                "give a card{at_link} to move to the plan the account's last {TRIAL_DAYS} days of traffic fit, \
                 billed monthly ({})",
                price_list()
            ),
            (Plan::Paid, _, _) => "contact us about a custom plan for more".to_owned(),
            (_, Some(price), Some(speed)) => format!(
                "upgrade to {plan} (${price} a month: {} actions per second, bursts of up to {}) for more",
                speed.actions_per_sec.unwrap_or_default(),
                speed.burst_per_sec
            ),
            _ => format!("upgrade to {plan} for more"),
        }
    }
}

impl From<sqlx::Error> for Rejected {
    fn from(error: sqlx::Error) -> Self {
        ApiError::from(error).into()
    }
}

fn seconds_until(when: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    (when - now).num_seconds().max(1) as u64
}

fn hourly_limit_error(ctx: &AuthContext, quota: HourlyQuota, now: DateTime<Utc>) -> ApiError {
    let plan = &ctx.plan;
    let limit = quota.limit;
    let message = match (quota.grace_ends_at, ctx.grace_ends_at) {
        _ if ctx.is_test => format!(
            "test keys allow {limit} actions (grants and charges) per hour; the limit resets at the start of \
             the next hour"
        ),
        (Some(ends), _) => format!(
            "this account has used all {limit} actions (grants and charges) for this hour allowed during its \
             grace period, which ends at {}; upgrade the plan to remove the limit",
            ends.to_rfc3339()
        ),
        (None, Some(ended)) if ctx.grace_hourly_request_limit.is_some() => format!(
            "the {plan} plan allows {limit} actions (grants and charges) per hour and this account's grace \
             period ended at {}; upgrade the plan for more",
            ended.to_rfc3339()
        ),
        _ => format!("the {plan} plan allows {limit} actions (grants and charges) per hour"),
    };
    ApiError::too_many_requests("hourly_limit_exceeded", message, Some(seconds_until(quota.resets_at, now)))
}

/// How a request counts toward the account's limits.
///
/// | Kind | Per second | Hourly and monthly |
/// | --- | --- | --- |
/// | `Grant` | 1 action | 1 action |
/// | `Reserve` (starts a charge) | ½ action | 1 action |
/// | `Finish` (commit, release) | ½ action, may borrow | not counted |
/// | `Write` (settings, refunds) | 1 action | not counted |
/// | `Read` (wallet, settings) | 1 read | not counted |
/// | `Setup` (import) | not limited | not counted |
///
/// Requests that are not counted hourly are never refused by the hourly or
/// monthly limits, so a charge that has started can always be finished and a
/// balance can always be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    Setup,
    Grant,
    Reserve,
    Finish,
    Write,
    Read,
}

impl Usage {
    pub fn of(method: &Method, path: &str) -> Self {
        match (method, path) {
            (_, crate::import::ENDPOINT) => Self::Setup,
            (&Method::POST, "/v1/credits/grant") => Self::Grant,
            (&Method::POST, "/v1/credits/reserve") => Self::Reserve,
            (&Method::POST, "/v1/credits/commit" | "/v1/credits/release") => Self::Finish,
            (&Method::GET, _) => Self::Read,
            _ => Self::Write,
        }
    }

    /// Counted toward the hourly and monthly limits.
    pub fn is_action(self) -> bool {
        matches!(self, Self::Grant | Self::Reserve)
    }

    /// What the request costs against the per-second action limits, in
    /// halves of an action (0: not limited as an action).
    pub fn half_actions(self) -> u64 {
        match self {
            Self::Grant | Self::Write => 2,
            Self::Reserve | Self::Finish => 1,
            Self::Setup | Self::Read => 0,
        }
    }
}

/// Which per-second limit refused a request, and the seconds until it would
/// fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Throttle {
    /// More reads than the account's reads per second.
    Reads(u64),
    /// More actions than the burst within one second: wait a moment.
    Peak(u64),
    /// The burst budget is spent: the account has run above its normal rate
    /// for its share of the time. Starts the grace period if it has not run.
    BurstBudget(u64),
}

/// Apply the per-second limits `usage` is subject to (see [`Usage`]). During
/// the grace period the burst budget does not apply: only the burst does.
fn per_second(state: &AppState, ctx: &AuthContext, usage: Usage, in_grace: bool) -> Result<(), Throttle> {
    if usage == Usage::Read {
        let Some(reads) = ctx.read_rate_limit_per_sec else { return Ok(()) };
        return state
            .read_limiter
            .take_all(&ctx.account_id, &[Bucket::per_second(reads)], 1.0, false)
            .map_err(|short| Throttle::Reads(short.retry_after));
    }
    if usage.half_actions() == 0 {
        return Ok(());
    }
    let (cost, may_borrow) = (usage.half_actions() as f64 / 2.0, usage == Usage::Finish);
    let mut buckets = action_buckets(ctx.rate_limit_per_sec, ctx.burst_per_sec);
    if in_grace {
        buckets.truncate(1);
    }
    state.limiter.take_all(&ctx.account_id, &buckets, cost, may_borrow).map_err(|short| match short.bucket {
        0 => Throttle::Peak(short.retry_after),
        _ => Throttle::BurstBudget(short.retry_after),
    })
}

fn throttle_error(ctx: &AuthContext, throttle: Throttle, prompt: Option<&Prompt>) -> ApiError {
    let then = prompt.map_or(String::new(), |p| format!("; {}", p.sentence()));
    let burst = ctx.burst_per_sec.or(ctx.rate_limit_per_sec).unwrap_or_default();
    let (message, retry_after) = match throttle {
        Throttle::Reads(retry_after) => {
            let reads = ctx.read_rate_limit_per_sec.unwrap_or_default();
            (format!("this account is limited to {reads} reads per second"), retry_after)
        }
        Throttle::Peak(retry_after) => {
            (format!("this account is limited to {burst} actions in any one second{then}"), retry_after)
        }
        Throttle::BurstBudget(retry_after) => {
            let normal = ctx.rate_limit_per_sec.unwrap_or_default();
            (
                format!(
                    "this account has used its burst time and its one-time grace period: it may run above \
                     {normal} actions per second (up to {burst}) for {}% of the time, and is back to {normal} \
                     per second until that budget refills{then}",
                    (BURST_SHARE * 100.0).round()
                ),
                retry_after,
            )
        }
    };
    ApiError::too_many_requests("rate_limited", message, Some(retry_after))
}

/// Authenticate and check the account's status, then apply the limits that
/// `usage` is subject to, counting the request if it is an action.
pub async fn authorize(state: &AppState, headers: &HeaderMap, usage: Usage) -> Result<Admitted, Rejected> {
    let token = bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(
            "missing_api_key",
            "send your API key in the header 'Authorization: Bearer tl_live_…'",
        )
    })?;
    let invalid = || ApiError::unauthorized("invalid_api_key", "the API key is invalid or has been revoked");
    if token.len() != KEY_LEN || !(token.starts_with(KEY_PREFIX) || token.starts_with(TEST_KEY_PREFIX)) {
        return Err(invalid().into());
    }
    let mut ctx = state.auth.resolve(&state.pool, token).await?.ok_or_else(invalid)?;

    if ctx.status != "active" {
        return Err(ApiError::forbidden("account_suspended", "this account is suspended").into());
    }
    let now = Utc::now();
    let billing = state.billing.as_deref();
    if usage == Usage::Setup {
        return Ok(Admitted { ctx, hourly: None, prompt: None });
    }
    let in_grace = |ctx: &AuthContext| ctx.grace_ends_at.is_some_and(|ends| now < ends);
    let mut throttled = per_second(state, &ctx, usage, in_grace(&ctx));
    if let Err(Throttle::BurstBudget(_)) = throttled
        && ctx.grace_ends_at.is_none()
    {
        // The first time the burst budget runs out, the grace period starts
        // instead: for its length the account may run at its burst all the
        // time, and every response points it to the next plan.
        let ends = accounts::start_grace(&state.pool, &ctx.account_id).await?;
        if let Some(ends) = ends {
            tracing::info!(
                account = %ctx.account_id,
                plan = %ctx.plan,
                grace_ends_at = %ends.to_rfc3339(),
                "account used its burst budget; grace period running"
            );
        }
        ctx = state.auth.record_grace(&ctx, ends);
        throttled = per_second(state, &ctx, usage, in_grace(&ctx));
    }
    if let Err(throttle) = throttled {
        let prompt = Prompt::for_account(&ctx, now, !matches!(throttle, Throttle::Reads(_)), billing);
        let error = throttle_error(&ctx, throttle, prompt.as_ref());
        return Err(Rejected { error, hourly: None, prompt: prompt.map(Box::new) });
    }
    if !usage.is_action() {
        state.traffic.record(&ctx.account_id, usage, now);
        let hourly = state.usage.peek(&ctx, now);
        let prompt = Prompt::for_account(&ctx, now, false, billing);
        return Ok(Admitted { ctx, hourly, prompt });
    }

    let mut outcome = state.usage.try_count(&ctx, now);
    if outcome == Err(Refusal::StartGrace) {
        let ends = accounts::start_grace(&state.pool, &ctx.account_id).await?;
        if let Some(ends) = ends
            && now < ends
        {
            tracing::info!(
                account = %ctx.account_id,
                plan = %ctx.plan,
                grace_ends_at = %ends.to_rfc3339(),
                "account went over its hourly limit; grace period running"
            );
        }
        ctx = state.auth.record_grace(&ctx, ends);
        outcome = state.usage.try_count(&ctx, now);
    }

    match outcome {
        Ok(hourly) => {
            state.traffic.record(&ctx.account_id, usage, now);
            let prompt = Prompt::for_account(&ctx, now, false, billing);
            Ok(Admitted { ctx, hourly, prompt })
        }
        Err(Refusal::Hourly(quota)) => {
            let prompt = Prompt::for_account(&ctx, now, true, billing);
            let mut error = hourly_limit_error(&ctx, quota, now);
            if let (ApiError::TooManyRequests { message, .. }, Some(prompt)) = (&mut error, prompt.as_ref()) {
                message.push_str(&format!("; {}", prompt.sentence()));
            }
            Err(Rejected { error, hourly: Some(quota), prompt: prompt.map(Box::new) })
        }
        Err(Refusal::Monthly(limit)) => {
            let prompt = Prompt::for_account(&ctx, now, true, billing);
            let then = prompt.as_ref().map_or(String::new(), |p| format!("; {}", p.sentence()));
            let error = ApiError::too_many_requests(
                "monthly_quota_exceeded",
                format!("this account has used all {limit} actions (grants and charges) for this month{then}"),
                Some(seconds_until(next_month(month_start(now)), now)),
            );
            Err(Rejected { error, hourly: None, prompt: prompt.map(Box::new) })
        }
        // `record_grace` sets either an end time or no grace limit, so a
        // second request to start the grace period cannot happen.
        Err(Refusal::StartGrace) => Err(ApiError::internal("grace period did not start").into()),
    }
}

pub async fn require_api_key(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let usage = Usage::of(request.method(), request.uri().path());
    match authorize(&state, request.headers(), usage).await {
        Ok(Admitted { ctx, hourly, prompt }) => {
            request.extensions_mut().insert(ctx);
            let mut response = next.run(request).await;
            if let Some(quota) = hourly {
                quota.write_headers(response.headers_mut());
            }
            if let Some(prompt) = prompt {
                prompt.write_headers(response.headers_mut());
            }
            response
        }
        Err(Rejected { error, hourly, prompt }) => {
            let mut response = error.into_response();
            if let Some(quota) = hourly {
                quota.write_headers(response.headers_mut());
            }
            if let Some(prompt) = prompt {
                prompt.write_headers(response.headers_mut());
            }
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn a_batch_never_holds_the_same_window_twice() {
        let (h10, h11) = (at(10, 0), at(11, 0));
        let batch = vec![("b".into(), h10, 1), ("a".into(), h11, 4), ("a".into(), h10, 2), ("a".into(), h10, 5)];
        assert_eq!(merge_batch(batch), vec![("a".into(), h10, 7), ("a".into(), h11, 4), ("b".into(), h10, 1)]);
    }

    fn at(h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 16, h, m, 0).unwrap()
    }

    /// A free-plan account first seen at `now` with nothing recorded yet.
    fn free_ctx(now: DateTime<Utc>) -> AuthContext {
        AuthContext {
            account_id: "acct_test".into(),
            key_id: "key_test".into(),
            plan: Plan::Free,
            status: "active".into(),
            trial_started_at: None,
            trial_ends_at: None,
            monthly_request_limit: None,
            hourly_request_limit: Some(3),
            grace_hourly_request_limit: Some(5),
            grace_ends_at: None,
            max_tenants: None,
            rate_limit_per_sec: None,
            burst_per_sec: None,
            read_rate_limit_per_sec: None,
            card_token: "0123456789abcdef0123456789abcdef".into(),
            payment_due_by: None,
            is_test: false,
            has_card: false,
            plan_after_trial: None,
            usage_hour: hour_start(now),
            hourly_usage_at_lookup: 0,
            usage_month: month_start(now),
            monthly_usage_at_lookup: 0,
        }
    }

    fn admit(meter: &UsageMeter, ctx: &AuthContext, now: DateTime<Utc>, n: usize) -> Vec<Result<i64, Refusal>> {
        (0..n).map(|_| meter.try_count(ctx, now).map(|q| q.unwrap().remaining)).collect()
    }

    #[test]
    fn windows() {
        let t = Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 59).unwrap();
        assert_eq!(hour_start(t), Utc.with_ymd_and_hms(2026, 12, 31, 23, 0, 0).unwrap());
        assert_eq!(month_start(t), Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap());
        assert_eq!(next_month(month_start(t)), Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap());
        let feb = Utc.with_ymd_and_hms(2027, 1, 31, 0, 0, 0).unwrap();
        assert_eq!(next_month(month_start(feb)), Utc.with_ymd_and_hms(2027, 2, 1, 0, 0, 0).unwrap());
    }

    #[test]
    fn hourly_limit_grace_period_and_after() {
        let meter = UsageMeter::default();
        let mut ctx = free_ctx(at(10, 0));

        assert_eq!(admit(&meter, &ctx, at(10, 5), 3), vec![Ok(2), Ok(1), Ok(0)]);
        // The first request over the limit asks for the grace period.
        assert_eq!(meter.try_count(&ctx, at(10, 6)), Err(Refusal::StartGrace));

        ctx.grace_ends_at = Some(at(10, 6) + TimeDelta::hours(24));
        let quota = meter.try_count(&ctx, at(10, 6)).unwrap().unwrap();
        assert_eq!((quota.limit, quota.remaining), (5, 1));
        assert_eq!(quota.grace_ends_at, ctx.grace_ends_at);
        assert_eq!(quota.resets_at, at(11, 0));
        assert_eq!(meter.try_count(&ctx, at(10, 7)).unwrap().unwrap().remaining, 0);
        let Err(Refusal::Hourly(refused)) = meter.try_count(&ctx, at(10, 8)) else { panic!() };
        assert_eq!((refused.limit, refused.remaining), (5, 0));

        // A new hour starts from zero, still at the grace limit.
        assert_eq!(admit(&meter, &ctx, at(11, 0), 5), vec![Ok(4), Ok(3), Ok(2), Ok(1), Ok(0)]);

        // After the grace period the plain limit applies and is never
        // extended again.
        ctx.grace_ends_at = Some(at(11, 30));
        assert_eq!(
            meter.try_count(&ctx, at(11, 31)),
            Err(Refusal::Hourly(HourlyQuota { limit: 3, remaining: 0, resets_at: at(12, 0), grace_ends_at: None }))
        );
        assert_eq!(admit(&meter, &ctx, at(12, 0), 3), vec![Ok(2), Ok(1), Ok(0)]);
        assert!(matches!(meter.try_count(&ctx, at(12, 1)), Err(Refusal::Hourly(_))));
    }

    #[test]
    fn without_a_grace_limit_the_hourly_limit_is_hard() {
        let meter = UsageMeter::default();
        let mut ctx = free_ctx(at(10, 0));
        ctx.grace_hourly_request_limit = None;
        assert_eq!(admit(&meter, &ctx, at(10, 0), 3).len(), 3);
        assert!(matches!(meter.try_count(&ctx, at(10, 0)), Err(Refusal::Hourly(_))));
    }

    #[test]
    fn counts_recorded_elsewhere_are_included() {
        let meter = UsageMeter::default();
        let mut ctx = free_ctx(at(10, 0));
        ctx.hourly_usage_at_lookup = 2;
        assert_eq!(meter.try_count(&ctx, at(10, 1)).unwrap().unwrap().remaining, 0);
        assert_eq!(meter.try_count(&ctx, at(10, 1)), Err(Refusal::StartGrace));

        // A lookup from an earlier hour does not count against this one.
        let meter = UsageMeter::default();
        ctx.hourly_usage_at_lookup = 50;
        assert_eq!(meter.try_count(&ctx, at(11, 0)).unwrap().unwrap().remaining, 2);
    }

    #[test]
    fn accounts_without_an_hourly_limit_are_still_counted() {
        let meter = UsageMeter::default();
        let mut ctx = free_ctx(at(10, 0));
        ctx.hourly_request_limit = None;
        ctx.monthly_request_limit = Some(4);
        assert_eq!(meter.try_count(&ctx, at(10, 0)), Ok(None));
        let state = meter.state.lock().unwrap_or_else(PoisonError::into_inner);
        let usage = &state.accounts["acct_test"];
        assert_eq!((usage.hour.pending, usage.month.pending), (1, 1));
    }

    #[test]
    fn ended_windows_are_kept_for_the_next_flush() {
        let meter = UsageMeter::default();
        let mut ctx = free_ctx(at(10, 0));
        ctx.hourly_request_limit = None;
        admit_unlimited(&meter, &ctx, at(10, 59), 2);
        admit_unlimited(&meter, &ctx, at(11, 0), 1);
        // A request that read the clock just before the hour turned counts
        // in the new hour rather than reopening the old one.
        admit_unlimited(&meter, &ctx, at(10, 59), 1);
        let state = meter.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.ended_hours, vec![("acct_test".to_owned(), at(10, 0), 2)]);
        assert_eq!(state.accounts["acct_test"].hour.pending, 2);
        assert!(state.ended_months.is_empty());
        assert_eq!(state.accounts["acct_test"].month.pending, 4);
    }

    #[test]
    fn counts_being_flushed_still_count() {
        let meter = UsageMeter::default();
        let ctx = free_ctx(at(10, 0));
        assert_eq!(admit(&meter, &ctx, at(10, 1), 3), [Ok(2), Ok(1), Ok(0)]);
        let refused = Err(Refusal::StartGrace);
        assert_eq!(admit(&meter, &ctx, at(10, 1), 1), [refused]);

        // While the write is under way, the limit still holds.
        let taken = meter.take(Window::Hour);
        assert_eq!(taken.current, [("acct_test".to_owned(), at(10, 0), 3)]);
        assert_eq!(admit(&meter, &ctx, at(10, 2), 1), [refused]);
        // And after it, from the database's total.
        meter.settle(Window::Hour, taken, Some(&[("acct_test".to_owned(), at(10, 0), 3)]));
        assert_eq!(admit(&meter, &ctx, at(10, 2), 1), [refused]);
        let hour = |meter: &UsageMeter| {
            let state = meter.state.lock().unwrap_or_else(PoisonError::into_inner);
            let c = state.accounts["acct_test"].hour;
            (c.base, c.in_flight, c.pending)
        };
        assert_eq!(hour(&meter), (3, 0, 0));

        // A failed write puts the counts back, still counted.
        let meter = UsageMeter::default();
        assert_eq!(admit(&meter, &ctx, at(10, 1), 2), [Ok(2), Ok(1)]);
        let taken = meter.take(Window::Hour);
        meter.settle(Window::Hour, taken, None);
        assert_eq!(hour(&meter), (0, 0, 2));
        assert_eq!(admit(&meter, &ctx, at(10, 1), 2), [Ok(0), refused]);

        // An earlier flush answered last doesn't lower the total.
        let meter = UsageMeter::default();
        admit(&meter, &ctx, at(10, 1), 1);
        let first = meter.take(Window::Hour);
        admit(&meter, &ctx, at(10, 1), 1);
        let second = meter.take(Window::Hour);
        meter.settle(Window::Hour, second, Some(&[("acct_test".to_owned(), at(10, 0), 2)]));
        meter.settle(Window::Hour, first, Some(&[("acct_test".to_owned(), at(10, 0), 1)]));
        assert_eq!(hour(&meter), (2, 0, 0));

        // A write that fails after the hour ended is kept for that hour.
        let meter = UsageMeter::default();
        admit(&meter, &ctx, at(10, 59), 2);
        let taken = meter.take(Window::Hour);
        assert!(meter.try_count(&ctx, at(11, 0)).is_ok());
        meter.settle(Window::Hour, taken, None);
        let state = meter.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.ended_hours, [("acct_test".to_owned(), at(10, 0), 2)]);
        assert_eq!(state.accounts["acct_test"].hour.used(), 1, "the new hour has only its own action");
    }

    fn admit_unlimited(meter: &UsageMeter, ctx: &AuthContext, now: DateTime<Utc>, n: usize) {
        for _ in 0..n {
            assert_eq!(meter.try_count(ctx, now), Ok(None));
        }
    }

    #[test]
    fn token_bucket_allows_burst_then_limits() {
        let limiter = RateLimiter::default();
        let allowed = (0..10).filter(|_| limiter.check("acct", 5).is_ok()).count();
        assert_eq!(allowed, 5);
        assert_eq!(limiter.check("acct", 5), Err(1));
        assert!(limiter.check("other", 5).is_ok(), "buckets are per account");
    }

    fn billing() -> Billing {
        use crate::stripe::{Prices, StripeConfig};
        Billing::new(crate::billing::BillingConfig {
            public_url: "https://api.example.test/".into(),
            stripe: StripeConfig {
                api_base: "http://127.0.0.1:9".into(),
                secret_key: "sk_test_unit".into(),
                webhook_secret: "whsec_unit".into(),
                prices: Prices { starter: "price_a".into(), pro: "price_b".into(), scale: "price_c".into() },
            },
        })
    }

    #[test]
    fn upgrade_notices() {
        let now = at(10, 0);
        let billing = billing();
        let card = "https://api.example.test/billing/card/0123456789abcdef0123456789abcdef";
        let mut ctx = free_ctx(now);
        assert_eq!(Prompt::for_account(&ctx, now, false, Some(&billing)), None, "within the plan");

        // Free in its grace period: the trial, and where to give a card.
        ctx.grace_ends_at = Some(now + TimeDelta::hours(24));
        let p = Prompt::for_account(&ctx, now, false, Some(&billing)).unwrap();
        assert_eq!((p.upgrade_to, p.card_url.as_deref(), p.grace_ends_at), (Plan::Trial, Some(card), ctx.grace_ends_at));
        assert!(p.sentence().starts_with(&format!("give a card at {card} to start the 7-day free trial")));
        assert_eq!(Prompt::for_account(&ctx, now, false, None).unwrap().card_url, None, "no billing, no link");

        // Free after its trial: a card moves it to its plan.
        ctx.grace_ends_at = Some(now - TimeDelta::hours(1));
        ctx.trial_started_at = Some(now - TimeDelta::days(30));
        assert_eq!(Prompt::for_account(&ctx, now, false, Some(&billing)), None);
        let p = Prompt::for_account(&ctx, now, true, Some(&billing)).unwrap();
        assert_eq!((p.upgrade_to, p.card_url.as_deref()), (Plan::Starter, Some(card)));
        assert!(p.sentence().contains("last 7 days of traffic"), "{}", p.sentence());

        // On a trial, which always has a card: the plan it heads for and when.
        ctx.plan = Plan::Trial;
        ctx.has_card = true;
        ctx.trial_ends_at = Some(now + TimeDelta::days(3));
        ctx.plan_after_trial = Some(Plan::Pro);
        let p = Prompt::for_account(&ctx, now, false, Some(&billing)).unwrap();
        assert_eq!((p.upgrade_to, p.trial_ends_at, p.card_url.as_deref()), (Plan::Pro, ctx.trial_ends_at, None));
        assert!(p.sentence().contains("moves to the pro plan ($97 a month)"), "{}", p.sentence());

        // A trial from before trials needed a card: it heads for free.
        ctx.has_card = false;
        let p = Prompt::for_account(&ctx, now, false, Some(&billing)).unwrap();
        assert_eq!((p.upgrade_to, p.trial_ends_at, p.card_url.as_deref()), (Plan::Free, ctx.trial_ends_at, None));
        assert!(p.sentence().ends_with("with no card on file, the account then moves to the free plan"), "{}", p.sentence());

        // A payment due: always, with the link and the deadline.
        ctx.plan = Plan::Pro;
        ctx.payment_due_by = Some(now + TimeDelta::hours(48));
        let p = Prompt::for_account(&ctx, now, false, Some(&billing)).unwrap();
        assert_eq!((p.upgrade_to, p.payment_due_by, p.card_url.as_deref()), (Plan::Pro, ctx.payment_due_by, Some(card)));
        let mut headers = HeaderMap::new();
        p.write_headers(&mut headers);
        assert_eq!(headers[HEADER_CARD_URL], card);
        assert_eq!(headers[HEADER_PAYMENT_DUE_BY], (now + TimeDelta::hours(48)).timestamp().to_string().as_str());
    }

    #[test]
    fn bearer_parsing() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "bearer  abc ".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn bursts_are_capped_per_second_and_by_the_burst_budget() {
        // Normal rate 1/s, burst 10/s: at most 10 in a second, and a budget
        // that refills at 1/s and holds BURST_SECONDS of bursting.
        let buckets = action_buckets(Some(1), Some(10));
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[1].capacity, BURST_SECONDS * 9.0);
        let limiter = RateLimiter::default();
        let allowed = (0..15).filter(|_| limiter.take_all("acct", &buckets, 1.0, false).is_ok()).count();
        assert_eq!(allowed, 10, "at most the burst in any one second");
        assert_eq!(limiter.take_all("acct", &buckets, 1.0, false).unwrap_err().bucket, 0, "the burst refused it");

        // Once the burst budget is spent, that budget refuses, and finishing
        // a charge may borrow down to minus its size, and no further.
        let tight = [Bucket { per_sec: 1_000.0, capacity: 1_000.0 }, Bucket { per_sec: 0.001, capacity: 3.0 }];
        let limiter = RateLimiter::default();
        for _ in 0..3 {
            limiter.take_all("acct", &tight, 1.0, false).unwrap();
        }
        assert_eq!(limiter.take_all("acct", &tight, 1.0, false).unwrap_err().bucket, 1);
        for _ in 0..3 {
            limiter.take_all("acct", &tight, 1.0, true).expect("finishing may borrow");
        }
        assert!(limiter.take_all("acct", &tight, 1.0, true).is_err(), "but not past minus the capacity");

        // The free plan has a burst but no normal rate; a custom account may
        // have neither.
        assert_eq!(action_buckets(None, Some(5)).len(), 1);
        assert_eq!(action_buckets(Some(2), None)[0].capacity, 2.0);
        assert!(action_buckets(None, None).is_empty());
    }
}
