//! Account and API key provisioning, shared by the admin CLI
//! (`cargo run --bin admin`), the integration tests and the load generator.
//!
//! API keys look like `tl_live_<64 hex chars>`: 244 random bits from the OS
//! CSPRNG. Only their SHA-256 hash is stored, so a leaked database does not
//! leak usable keys; the plaintext is returned exactly once, at creation.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgExecutor, PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

pub const KEY_PREFIX: &str = "tl_live_";
/// The prefix of test keys, which belong to the account's test account (see
/// [`issue_test_key`]). The same length as [`KEY_PREFIX`].
pub const TEST_KEY_PREFIX: &str = "tl_test_";
/// `tl_live_` (or `tl_test_`) + two simple UUIDs.
pub const KEY_LEN: usize = KEY_PREFIX.len() + 64;
// Key checks and the stored key prefix assume both prefixes are as long.
const _: () = assert!(KEY_PREFIX.len() == TEST_KEY_PREFIX.len());

/// A test account's fixed limits: enough to develop and run CI against, small
/// enough that a runaway loop can't fill the database. No grace period: the
/// burst equals the normal rate and there is no grace limit.
pub const TEST_HOURLY_ACTIONS: i32 = 1_000;
pub const TEST_ACTIONS_PER_SEC: i32 = 10;
pub const TEST_READS_PER_SEC: i32 = 20;
pub const TEST_MAX_TENANTS: i32 = 1_000;

/// A trial runs on the largest plan's limits (Scale) for this long.
pub const TRIAL_DAYS: i64 = 7;

/// The plans an account is moved to automatically when its trial ends (see
/// [`crate::traffic::fitting_plan`]), smallest first.
pub const BILLED_PLANS: [Plan; 3] = [Plan::Starter, Plan::Pro, Plan::Scale];

pub const FREE_HOURLY_REQUESTS: i32 = 120;
pub const FREE_GRACE_HOURLY_REQUESTS: i32 = 600;

/// Per-second limits of one plan. Actions are writes, counted as in
/// [`crate::auth::Usage`]: a grant is one action, and a charge is one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Speed {
    /// The normal rate: actions per second, sustained. `None` on the free
    /// plan, whose hourly limit sets its pace.
    pub actions_per_sec: Option<i32>,
    /// The most actions in any one second. Running above the normal rate is
    /// allowed at most [`crate::auth::BURST_SHARE`] of the time.
    pub burst_per_sec: i32,
    pub reads_per_sec: i32,
}


/// How long the grace period lasts once an account first goes over its
/// hourly limit.
pub const GRACE_PERIOD_HOURS: i32 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Plan {
    /// No end date; 120 actions/hour (600 during the one-time grace
    /// period), bursts of up to 5 actions a second, 10 reads/second.
    Free,
    /// $19: 2 actions/second, bursts of up to 20, 50 reads/second.
    Starter,
    /// $97: 25 actions/second, bursts of up to 250, 250 reads/second.
    Pro,
    /// $247: 300 actions/second, bursts of up to 1 000, 1 000 reads/second.
    Scale,
    /// [`TRIAL_DAYS`] on Scale's limits.
    Trial,
    /// Custom: no limits unless set by hand.
    Paid,
}

impl Plan {
    pub const ALL: [Plan; 6] = [Plan::Free, Plan::Starter, Plan::Pro, Plan::Scale, Plan::Trial, Plan::Paid];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Starter => "starter",
            Self::Pro => "pro",
            Self::Scale => "scale",
            Self::Trial => "trial",
            Self::Paid => "paid",
        }
    }

    /// Where an account on this plan is pointed when it outgrows it: the
    /// trial from free, the next plan up from a paid one, the custom plan
    /// from Scale. `None` from a trial (which runs on Scale's limits) or the
    /// custom plan.
    pub fn next(self) -> Option<Plan> {
        match self {
            Self::Free => Some(Self::Trial),
            Self::Starter => Some(Self::Pro),
            Self::Pro => Some(Self::Scale),
            Self::Scale => Some(Self::Paid),
            Self::Trial | Self::Paid => None,
        }
    }

    /// The monthly price in US dollars; `None` for plans not sold at a list
    /// price (free, trial, custom).
    pub fn price_per_month(self) -> Option<u32> {
        match self {
            Self::Starter => Some(19),
            Self::Pro => Some(97),
            Self::Scale => Some(247),
            Self::Free | Self::Trial | Self::Paid => None,
        }
    }

    /// The plan's per-second limits; `None`: none (custom).
    pub fn speed(self) -> Option<Speed> {
        let speed = |actions_per_sec, burst_per_sec, reads_per_sec| Speed { actions_per_sec, burst_per_sec, reads_per_sec };
        match self {
            Self::Free => Some(speed(None, 5, 10)),
            Self::Starter => Some(speed(Some(2), 20, 50)),
            Self::Pro => Some(speed(Some(25), 250, 250)),
            Self::Scale | Self::Trial => Some(speed(Some(300), 1_000, 1_000)),
            Self::Paid => None,
        }
    }

    /// The plan's name in a sentence: "Starter", "Pro", "Scale", "Free",
    /// "Trial", "Custom".
    pub fn title(self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Starter => "Starter",
            Self::Pro => "Pro",
            Self::Scale => "Scale",
            Self::Trial => "Trial",
            Self::Paid => "Custom",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "free" => Some(Self::Free),
            "starter" => Some(Self::Starter),
            "pro" => Some(Self::Pro),
            "scale" => Some(Self::Scale),
            "trial" => Some(Self::Trial),
            "paid" => Some(Self::Paid),
            _ => None,
        }
    }

    /// The limits an account gets when it moves to this plan. Every field is
    /// set, so applying it replaces all of the account's limits.
    pub fn default_limits(self) -> LimitChange {
        let (hourly, grace_hourly) = match self {
            Self::Free => (Some(FREE_HOURLY_REQUESTS), Some(FREE_GRACE_HOURLY_REQUESTS)),
            Self::Starter | Self::Pro | Self::Scale | Self::Trial | Self::Paid => (None, None),
        };
        let speed = self.speed();
        LimitChange {
            monthly_request_limit: Some(None),
            hourly_request_limit: Some(hourly),
            grace_hourly_request_limit: Some(grace_hourly),
            max_tenants: Some(None),
            rate_limit_per_sec: Some(speed.and_then(|s| s.actions_per_sec)),
            burst_per_sec: Some(speed.map(|s| s.burst_per_sec)),
            read_rate_limit_per_sec: Some(speed.map(|s| s.reads_per_sec)),
        }
    }
}

/// The billed plans and their prices, for messages: "Starter $19, Pro $97 or
/// Scale $247 a month".
pub fn price_list() -> String {
    let priced: Vec<String> = BILLED_PLANS
        .iter()
        .map(|plan| format!("{} ${}", plan.title(), plan.price_per_month().unwrap_or_default()))
        .collect();
    match priced.split_last() {
        Some((last, [])) => format!("{last} a month"),
        Some((last, rest)) => format!("{} or {last} a month", rest.join(", ")),
        None => String::new(),
    }
}

impl std::fmt::Display for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

// Stored as TEXT (`accounts.plan`, checked by `accounts_plan_check`).
impl sqlx::Type<Postgres> for Plan {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <&str as sqlx::Type<Postgres>>::type_info()
    }

    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        <&str as sqlx::Type<Postgres>>::compatible(ty)
    }
}

impl<'r> sqlx::Decode<'r, Postgres> for Plan {
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let text = <&str as sqlx::Decode<Postgres>>::decode(value)?;
        Plan::parse(text).ok_or_else(|| format!("unknown plan {text:?}").into())
    }
}

/// Settings for a new account. `None` limits mean unlimited.
#[derive(Debug, Clone)]
pub struct NewAccount {
    pub name: String,
    pub plan: Plan,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub monthly_request_limit: Option<i64>,
    pub hourly_request_limit: Option<i32>,
    /// The hourly limit during the grace period. `None`: no grace period, so
    /// requests over `hourly_request_limit` are refused straight away.
    pub grace_hourly_request_limit: Option<i32>,
    pub max_tenants: Option<i32>,
    /// The normal rate of actions (writes) per second.
    pub rate_limit_per_sec: Option<i32>,
    /// The most actions in any one second.
    pub burst_per_sec: Option<i32>,
    /// Reads per second, a budget of their own.
    pub read_rate_limit_per_sec: Option<i32>,
}

impl NewAccount {
    /// An account on `plan` with that plan's default limits (and, for a
    /// trial, a trial window of [`TRIAL_DAYS`]). A trial always has a card,
    /// which a new account can't have yet: it starts in
    /// [`crate::billing`] when a card is saved, so the admin CLI refuses it.
    pub fn on_plan(name: impl Into<String>, plan: Plan) -> Self {
        let limits = plan.default_limits();
        Self {
            name: name.into(),
            plan,
            trial_ends_at: (plan == Plan::Trial).then(|| Utc::now() + Duration::days(TRIAL_DAYS)),
            monthly_request_limit: limits.monthly_request_limit.flatten(),
            hourly_request_limit: limits.hourly_request_limit.flatten(),
            grace_hourly_request_limit: limits.grace_hourly_request_limit.flatten(),
            max_tenants: limits.max_tenants.flatten(),
            rate_limit_per_sec: limits.rate_limit_per_sec.flatten(),
            burst_per_sec: limits.burst_per_sec.flatten(),
            read_rate_limit_per_sec: limits.read_rate_limit_per_sec.flatten(),
        }
    }

    /// The free plan: 120 actions/hour, 600 during the grace period, bursts of
    /// up to 5 actions/s, 10 reads/s.
    pub fn free(name: impl Into<String>) -> Self {
        Self::on_plan(name, Plan::Free)
    }

    /// A paid account without limits.
    pub fn unlimited(name: impl Into<String>) -> Self {
        Self::on_plan(name, Plan::Paid)
    }
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub plan: Plan,
    pub status: String,
    pub trial_started_at: Option<DateTime<Utc>>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub monthly_request_limit: Option<i64>,
    pub hourly_request_limit: Option<i32>,
    pub grace_hourly_request_limit: Option<i32>,
    /// When the grace period ends (or ended). `None`: it has not started.
    pub grace_ends_at: Option<DateTime<Utc>>,
    pub max_tenants: Option<i32>,
    /// The normal rate of actions (writes) per second.
    pub rate_limit_per_sec: Option<i32>,
    /// The most actions in any one second.
    pub burst_per_sec: Option<i32>,
    /// Reads per second.
    pub read_rate_limit_per_sec: Option<i32>,
    /// The account's part of its card link, `/billing/card/<card_token>`.
    pub card_token: String,
    /// Set on a test account: the real account it belongs to.
    pub live_account_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

const ACCOUNT_COLUMNS: &str = "id, name, plan, status, trial_started_at, trial_ends_at, monthly_request_limit, \
     hourly_request_limit, grace_hourly_request_limit, grace_ends_at, \
     max_tenants, rate_limit_per_sec, burst_per_sec, read_rate_limit_per_sec, card_token, live_account_id, created_at";

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AccountSummary {
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub account: Account,
    pub active_keys: i64,
    pub tenants: i64,
    pub requests_this_month: i64,
    pub requests_this_hour: i64,
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct KeySummary {
    pub id: String,
    pub key_prefix: String,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// A freshly issued key. `secret` is the only copy of the plaintext.
#[derive(Debug, Clone)]
pub struct IssuedKey {
    pub id: String,
    pub account_id: String,
    pub prefix: String,
    pub secret: String,
}

/// Limit changes: `Some(None)` clears a limit (unlimited), `None` keeps it.
#[derive(Debug, Clone, Default)]
pub struct LimitChange {
    pub monthly_request_limit: Option<Option<i64>>,
    pub hourly_request_limit: Option<Option<i32>>,
    pub grace_hourly_request_limit: Option<Option<i32>>,
    pub max_tenants: Option<Option<i32>>,
    pub rate_limit_per_sec: Option<Option<i32>>,
    pub burst_per_sec: Option<Option<i32>>,
    pub read_rate_limit_per_sec: Option<Option<i32>>,
}

pub fn generate_secret() -> String {
    secret_with_prefix(KEY_PREFIX)
}

fn secret_with_prefix(prefix: &str) -> String {
    format!("{prefix}{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn random_id(prefix: &str) -> String {
    format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..20])
}

pub async fn create_account(pool: &PgPool, new: &NewAccount) -> Result<Account, sqlx::Error> {
    sqlx::query_as::<_, Account>(&format!(
        "INSERT INTO accounts \
           (id, name, plan, trial_ends_at, monthly_request_limit, hourly_request_limit, \
            grace_hourly_request_limit, max_tenants, rate_limit_per_sec, burst_per_sec, read_rate_limit_per_sec, \
            trial_started_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CASE WHEN $3 = 'trial' THEN NOW() END) \
         RETURNING {ACCOUNT_COLUMNS}"
    ))
    .bind(random_id("acct"))
    .bind(&new.name)
    .bind(new.plan.as_str())
    .bind(new.trial_ends_at)
    .bind(new.monthly_request_limit)
    .bind(new.hourly_request_limit)
    .bind(new.grace_hourly_request_limit)
    .bind(new.max_tenants)
    .bind(new.rate_limit_per_sec)
    .bind(new.burst_per_sec)
    .bind(new.read_rate_limit_per_sec)
    .fetch_one(pool)
    .await
}

pub async fn get_account(pool: &PgPool, account_id: &str) -> Result<Option<Account>, sqlx::Error> {
    sqlx::query_as::<_, Account>(&format!("SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE id = $1"))
        .bind(account_id)
        .fetch_optional(pool)
        .await
}

pub async fn issue_key(
    pool: &PgPool,
    account_id: &str,
    label: Option<&str>,
) -> Result<IssuedKey, sqlx::Error> {
    // A live key always belongs to a real account: a test account's keys are
    // test keys (see `issue_test_key`).
    let is_test: Option<bool> = sqlx::query_scalar("SELECT live_account_id IS NOT NULL FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(pool)
        .await?;
    if is_test == Some(true) {
        return Err(sqlx::Error::Protocol(format!(
            "{account_id} is a test account: issue test keys for its live account instead"
        )));
    }
    insert_key(pool, account_id, label, generate_secret()).await
}

/// The test account of a real account, created on first use: same name with
/// " (test)", the custom (paid) plan with the fixed test limits, never billed.
/// `None` when `live_account_id` doesn't exist or is itself a test account.
pub async fn test_account(pool: &PgPool, live_account_id: &str) -> Result<Option<Account>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO accounts \
           (id, name, plan, hourly_request_limit, grace_hourly_request_limit, max_tenants, \
            rate_limit_per_sec, burst_per_sec, read_rate_limit_per_sec, live_account_id, item_retention_days) \
         SELECT $1, a.name || ' (test)', 'paid', $3, NULL, $4, $5, $5, $6, a.id, a.item_retention_days \
         FROM accounts a WHERE a.id = $2 AND a.live_account_id IS NULL \
         ON CONFLICT (live_account_id) DO NOTHING",
    )
    .bind(random_id("acct"))
    .bind(live_account_id)
    .bind(TEST_HOURLY_ACTIONS)
    .bind(TEST_MAX_TENANTS)
    .bind(TEST_ACTIONS_PER_SEC)
    .bind(TEST_READS_PER_SEC)
    .execute(pool)
    .await?;
    sqlx::query_as::<_, Account>(&format!("SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE live_account_id = $1"))
        .bind(live_account_id)
        .fetch_optional(pool)
        .await
}

/// Issue a test key (`tl_test_…`) for a real account. It belongs to the
/// account's test account (created if needed), so calls with it see only
/// test customers. `None` when the account doesn't exist or is a test account.
pub async fn issue_test_key(
    pool: &PgPool,
    live_account_id: &str,
    label: Option<&str>,
) -> Result<Option<IssuedKey>, sqlx::Error> {
    let Some(test) = test_account(pool, live_account_id).await? else {
        return Ok(None);
    };
    insert_key(pool, &test.id, label, secret_with_prefix(TEST_KEY_PREFIX)).await.map(Some)
}

async fn insert_key(
    pool: &PgPool,
    account_id: &str,
    label: Option<&str>,
    secret: String,
) -> Result<IssuedKey, sqlx::Error> {
    let prefix = format!("{}…", &secret[..KEY_PREFIX.len() + 8]);
    let id = random_id("key");
    sqlx::query(
        "INSERT INTO api_keys (id, account_id, key_prefix, key_hash, label) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(account_id)
    .bind(&prefix)
    .bind(hash_secret(&secret))
    .bind(label)
    .execute(pool)
    .await?;
    Ok(IssuedKey { id, account_id: account_id.to_owned(), prefix, secret })
}

/// Revoke a key. Running servers stop accepting it within their auth cache
/// TTL (30 s by default).
pub async fn revoke_key(pool: &PgPool, key_id: &str) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL")
        .bind(key_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn set_status(pool: &PgPool, account_id: &str, active: bool) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE accounts SET status = $2, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .bind(if active { "active" } else { "suspended" })
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Move an account to `plan`. Unless `keep_limits`, its limits are replaced
/// with the plan's defaults, so an upgrade to paid lifts every limit (the
/// hourly limit included) and a downgrade to free brings them back. Running
/// servers apply the change within their auth cache TTL.
pub async fn set_plan<'e>(
    executor: impl PgExecutor<'e>,
    account_id: &str,
    plan: Plan,
    keep_limits: bool,
) -> Result<bool, sqlx::Error> {
    let limits = if keep_limits { LimitChange::default() } else { plan.default_limits() };
    let mut qb = QueryBuilder::<Postgres>::new("UPDATE accounts SET updated_at = NOW(), plan = ");
    qb.push_bind(plan.as_str());
    push_limits(&mut qb, &limits);
    if plan == Plan::Trial {
        // A trial needs an end: give a fresh window unless one is still running.
        qb.push(
            ", trial_started_at = CASE WHEN trial_ends_at IS NULL OR trial_ends_at <= NOW() \
               THEN NOW() ELSE COALESCE(trial_started_at, NOW()) END, \
               trial_ends_at = CASE WHEN trial_ends_at IS NULL OR trial_ends_at <= NOW() \
               THEN NOW() + make_interval(days => ",
        );
        qb.push_bind(TRIAL_DAYS as i32).push(") ELSE trial_ends_at END");
    }
    qb.push(" WHERE id = ").push_bind(account_id);
    Ok(qb.build().execute(executor).await?.rows_affected() == 1)
}

/// Move an account to the trial plan (with its limits) for the window from
/// `started_at` to `ends_at`. A grace period still running ends: it was there
/// to give the time to start the trial.
pub async fn start_trial<'e>(
    executor: impl PgExecutor<'e>,
    account_id: &str,
    started_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let mut qb = QueryBuilder::<Postgres>::new("UPDATE accounts SET updated_at = NOW(), plan = 'trial'");
    push_limits(&mut qb, &Plan::Trial.default_limits());
    qb.push(", trial_started_at = ").push_bind(started_at);
    qb.push(", trial_ends_at = ").push_bind(ends_at);
    qb.push(", grace_ends_at = CASE WHEN grace_ends_at > NOW() THEN NOW() ELSE grace_ends_at END");
    qb.push(" WHERE id = ").push_bind(account_id);
    Ok(qb.build().execute(executor).await?.rows_affected() == 1)
}

/// Called on the first request over the hourly limit: starts the grace
/// period unless it has already started (on this or another server), and
/// returns when it ends. `None` if the account has no grace limit.
pub async fn start_grace(pool: &PgPool, account_id: &str) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    // The UPDATE sees the latest committed row even when another server
    // started the grace period a moment ago, so both get the same end time.
    sqlx::query_scalar(
        "UPDATE accounts \
         SET grace_ends_at = COALESCE(grace_ends_at, NOW() + make_interval(hours => $2)), \
             updated_at = CASE WHEN grace_ends_at IS NULL THEN NOW() ELSE updated_at END \
         WHERE id = $1 AND (grace_hourly_request_limit IS NOT NULL OR burst_per_sec > rate_limit_per_sec) \
         RETURNING grace_ends_at",
    )
    .bind(account_id)
    .bind(GRACE_PERIOD_HOURS)
    .fetch_optional(pool)
    .await
}

/// Give an account `hours` more grace: from the current end if it is still
/// running, otherwise from now (which also starts a grace period that has
/// not begun). Returns the new end.
pub async fn extend_grace(
    pool: &PgPool,
    account_id: &str,
    hours: i32,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE accounts \
         SET grace_ends_at = GREATEST(COALESCE(grace_ends_at, NOW()), NOW()) + make_interval(hours => $2), \
             updated_at = NOW() \
         WHERE id = $1 RETURNING grace_ends_at",
    )
    .bind(account_id)
    .bind(hours)
    .fetch_optional(pool)
    .await
}

/// Set (or clear) the grace period's end directly. Clearing it lets the
/// next request over the hourly limit start a fresh grace period.
pub async fn set_grace_end(
    pool: &PgPool,
    account_id: &str,
    ends_at: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE accounts SET grace_ends_at = $2, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .bind(ends_at)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Set the trial end to `days` from now (or from the current end, if later).
pub async fn extend_trial(
    pool: &PgPool,
    account_id: &str,
    days: i64,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE accounts \
         SET trial_ends_at = GREATEST(COALESCE(trial_ends_at, NOW()), NOW()) + make_interval(days => $2::int), \
             updated_at = NOW() \
         WHERE id = $1 RETURNING trial_ends_at",
    )
    .bind(account_id)
    .bind(days)
    .fetch_optional(pool)
    .await
}

/// End a trial now: within a minute the account moves to the plan its
/// traffic fits (see [`crate::billing`]). Returns false if it is not on one.
pub async fn end_trial(pool: &PgPool, account_id: &str) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE accounts SET trial_ends_at = LEAST(COALESCE(trial_ends_at, NOW()), NOW()), updated_at = NOW() \
         WHERE id = $1 AND plan = 'trial'",
    )
    .bind(account_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn set_trial_end(
    pool: &PgPool,
    account_id: &str,
    ends_at: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE accounts SET trial_ends_at = $2, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .bind(ends_at)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

fn push_limits(qb: &mut QueryBuilder<'_, Postgres>, change: &LimitChange) {
    if let Some(v) = change.monthly_request_limit {
        qb.push(", monthly_request_limit = ").push_bind(v);
    }
    if let Some(v) = change.hourly_request_limit {
        qb.push(", hourly_request_limit = ").push_bind(v);
    }
    if let Some(v) = change.grace_hourly_request_limit {
        qb.push(", grace_hourly_request_limit = ").push_bind(v);
    }
    if let Some(v) = change.max_tenants {
        qb.push(", max_tenants = ").push_bind(v);
    }
    if let Some(v) = change.rate_limit_per_sec {
        qb.push(", rate_limit_per_sec = ").push_bind(v);
    }
    if let Some(v) = change.burst_per_sec {
        qb.push(", burst_per_sec = ").push_bind(v);
    }
    if let Some(v) = change.read_rate_limit_per_sec {
        qb.push(", read_rate_limit_per_sec = ").push_bind(v);
    }
}

pub async fn set_limits(pool: &PgPool, account_id: &str, change: &LimitChange) -> Result<bool, sqlx::Error> {
    let mut qb = QueryBuilder::<Postgres>::new("UPDATE accounts SET updated_at = NOW()");
    push_limits(&mut qb, change);
    qb.push(" WHERE id = ").push_bind(account_id);
    Ok(qb.build().execute(pool).await?.rows_affected() == 1)
}

pub async fn list_accounts(pool: &PgPool) -> Result<Vec<AccountSummary>, sqlx::Error> {
    sqlx::query_as::<_, AccountSummary>(
        "SELECT a.id, a.name, a.plan, a.status, a.trial_started_at, a.trial_ends_at, a.monthly_request_limit, \
                a.hourly_request_limit, a.grace_hourly_request_limit, a.grace_ends_at, \
                a.max_tenants, a.rate_limit_per_sec, a.burst_per_sec, a.read_rate_limit_per_sec, a.card_token, \
                a.live_account_id, a.created_at, \
                (SELECT COUNT(*) FROM api_keys k WHERE k.account_id = a.id AND k.revoked_at IS NULL) AS active_keys, \
                (SELECT COUNT(*) FROM wallets w WHERE w.account_id = a.id) AS tenants, \
                COALESCE((SELECT u.request_count FROM account_usage u \
                          WHERE u.account_id = a.id \
                            AND u.period_start = date_trunc('month', NOW() AT TIME ZONE 'UTC')::date), 0) \
                  AS requests_this_month, \
                COALESCE((SELECT h.request_count FROM account_hourly_usage h \
                          WHERE h.account_id = a.id AND h.hour_start = date_trunc('hour', NOW(), 'UTC')), 0) \
                  AS requests_this_hour \
         FROM accounts a ORDER BY a.created_at",
    )
    .fetch_all(pool)
    .await
}

/// Every account's id and name, oldest first.
pub async fn list_account_names(pool: &PgPool) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, name FROM accounts ORDER BY created_at, id").fetch_all(pool).await
}

pub async fn list_keys(pool: &PgPool, account_id: &str) -> Result<Vec<KeySummary>, sqlx::Error> {
    sqlx::query_as::<_, KeySummary>(
        "SELECT id, key_prefix, label, created_at, revoked_at FROM api_keys \
         WHERE account_id = $1 ORDER BY created_at",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await
}

/// The longest an account can keep owned items before they expire.
pub const MAX_ITEM_RETENTION_DAYS: i32 = 36_500;

/// How many days owned items last for this account (`None`: forever).
pub async fn item_retention_days(pool: &PgPool, account_id: &str) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar("SELECT item_retention_days FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_one(pool)
        .await
}

pub async fn set_item_retention_days(pool: &PgPool, account_id: &str, days: Option<i32>) -> Result<(), sqlx::Error> {
    // A live account's setting carries over to its test account, so test and
    // live `chargeOnce` behave the same; a test account's own change stays its own.
    sqlx::query(
        "UPDATE accounts SET item_retention_days = $2, updated_at = NOW() WHERE id = $1 OR live_account_id = $1",
    )
        .bind(account_id)
        .bind(days)
        .execute(pool)
        .await?;
    Ok(())
}
