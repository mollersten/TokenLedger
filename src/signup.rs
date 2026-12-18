//! Self-serve sign-up, from the website's "get API keys" form.
//!
//! 1. `POST /signup {email}` emails a confirmation link to the address.
//!    Only the SHA-256 of the link's token is stored. An address that
//!    already has an account gets a short note instead (and no link), and
//!    the answer is the same either way, so the form can't be used to find
//!    out who has an account.
//! 2. The link opens `{SITE_URL}/verify#token` (after `#`, so the token
//!    never reaches a server log or a `Referer`). That page calls
//!    `POST /signup/verify {token}`, which creates a free account owned by
//!    the address and emails its live key, sandbox key and the docs with
//!    [`email::email_new_keys`]: the keys are never stored either.
//!
//! Neither endpoint takes an API key. Limits keep the form from being used
//! to flood an inbox or use up the Resend quota the billing emails share:
//! sign-ups per network an hour (an IPv4 address, or an IPv6 /64), emails
//! per address a day (over it, the request is quietly accepted and nothing
//! is sent), and sign-ups an hour and a day in all. The website calls these
//! endpoints from another origin, so they answer CORS for
//! [`SignupConfig::allowed_origins`], and refuse other sites' pages.

use std::{net::IpAddr, time::Duration};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use chrono::TimeDelta;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::{
    AppState,
    accounts::{self, NewAccount},
    email::{self, Paragraph},
    error::ApiError,
};

pub const DEFAULT_SITE_URL: &str = "https://strictledger.com";
/// Resend's free plan sends 100 emails a day; a sign-up sends up to two.
pub const DEFAULT_PER_DAY_IN_ALL: i64 = 40;
pub const DEFAULT_PER_HOUR_IN_ALL: i64 = 20;
/// How long a confirmation link works.
pub const LINK_LIFETIME: TimeDelta = TimeDelta::hours(24);
/// How long a confirmation may take to email the keys before another click
/// may try again.
const SENDING_LEASE: TimeDelta = TimeDelta::minutes(2);
const MAX_EMAIL_LEN: usize = 254;
/// The token in a confirmation link: 64 hex characters.
const TOKEN_LEN: usize = 64;
/// Sign-ups are kept this long (for the limits), then deleted.
const KEEP_FOR: TimeDelta = TimeDelta::days(30);
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
/// Sign-up transactions at a time in this process. They wait on a lock
/// that serialises every sign-up, and they use the ledger's connection
/// pool: past this many, a flood would park connections the API needs, so
/// the rest are turned away at once.
pub const MAX_CONCURRENT: usize = 3;

/// Where the website is, who may call the sign-up endpoints from a browser,
/// and the sign-up limits.
#[derive(Debug, Clone)]
pub struct SignupConfig {
    /// The website, for the confirmation link: `{site_url}/verify#token`.
    pub site_url: String,
    /// Origins (`https://strictledger.com`) allowed to call the endpoints
    /// from a browser.
    pub allowed_origins: Vec<String>,
    /// Sign-ups from one network (an IPv4 address or an IPv6 /64) in an
    /// hour.
    pub per_ip_per_hour: i64,
    /// Emails to one address in a day. Over it, nothing more is sent.
    pub per_email_per_day: i64,
    /// Sign-ups an hour from everyone together (`SIGNUP_MAX_PER_HOUR`).
    pub per_hour_in_all: i64,
    /// Sign-ups a day from everyone together (`SIGNUP_MAX_PER_DAY`). Each
    /// can send two emails, so keep it well under the Resend plan's daily
    /// quota, which the billing emails share.
    pub per_day_in_all: i64,
}

impl SignupConfig {
    /// The site at `site_url` (without a trailing slash), callable from it
    /// and from its `www.` twin.
    pub fn for_site(site_url: &str) -> Self {
        let site_url = site_url.trim_end_matches('/').to_owned();
        let mut allowed_origins = vec![site_url.clone()];
        if let Some(host) = site_url.strip_prefix("https://")
            && !host.starts_with("www.")
        {
            allowed_origins.push(format!("https://www.{host}"));
        }
        Self {
            site_url,
            allowed_origins,
            per_ip_per_hour: 5,
            per_email_per_day: 3,
            per_hour_in_all: DEFAULT_PER_HOUR_IN_ALL,
            per_day_in_all: DEFAULT_PER_DAY_IN_ALL,
        }
    }
}

impl Default for SignupConfig {
    fn default() -> Self {
        Self::for_site(DEFAULT_SITE_URL)
    }
}

pub fn routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/signup", post(signup).options(preflight))
        .route("/signup/verify", post(verify).options(preflight))
        .route_layer(middleware::from_fn_with_state(state, cors))
}

// ---------------------------------------------------------------------------
// POST /signup
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignupRequest {
    email: String,
    /// A field people never see (and autofill doesn't know). Bots that
    /// fill in every field fill it in.
    #[serde(default, alias = "website")]
    ref_code: Option<String>,
}

async fn signup(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let request: SignupRequest = parse(&body)?;
    let email = normalize_email(&request.email)
        .ok_or_else(|| ApiError::bad_request("invalid_email", "enter a valid email address"))?;
    if request.ref_code.as_deref().is_some_and(|w| !w.trim().is_empty()) {
        tracing::info!("sign-up with the hidden field filled in: ignored");
        return Ok(check_your_email(&email));
    }
    let mailer = state.mailer.clone().ok_or_else(signup_unavailable)?;
    let limits = &state.signup;
    let ip = client_ip(&headers);

    let slot = take_slot(&state)?;
    let mut tx = state.pool.begin().await?;
    // One sign-up at a time, until its row is in (not while it's emailed),
    // so parallel requests can't all count the same rows and race past the
    // limits. Then the address, against a confirmation creating its account.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('signup-limits', 0))").execute(&mut *tx).await?;
    lock_address(&mut tx, &email).await?;
    let (by_ip, by_email, in_hour, in_day): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE ip = $1 AND created_at > NOW() - INTERVAL '1 hour'), \
                COUNT(*) FILTER (WHERE email = $2), \
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour'), \
                COUNT(*) \
         FROM signups WHERE created_at > NOW() - INTERVAL '1 day'",
    )
    .bind(&ip)
    .bind(&email)
    .fetch_one(&mut *tx)
    .await?;
    if by_ip >= limits.per_ip_per_hour {
        return Err(ApiError::too_many_requests(
            "rate_limited",
            "too many sign-ups from your network; try again in an hour",
            Some(3600),
        ));
    }
    if in_hour >= limits.per_hour_in_all || in_day >= limits.per_day_in_all {
        tracing::warn!(in_hour, in_day, "sign-ups paused: the hourly or daily total is reached");
        return Err(ApiError::unavailable("signup_busy", "sign-ups are busy right now; try again later", 900));
    }
    if by_email >= limits.per_email_per_day {
        // Answer as usual, so the form can't flood an inbox (or tell anyone
        // about it).
        tracing::info!("sign-up for an address already emailed today's limit: nothing sent");
        return Ok(check_your_email(&email));
    }
    // An account whose keys a confirmation never managed to email gets a
    // new link, which finishes that (the note would say they were sent).
    let has_account = account_of(&mut tx, &email).await?.is_some_and(|a| !a.undelivered);
    let token = (!has_account).then(new_token);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO signups (email, kind, ip, token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, CASE WHEN $4::text IS NOT NULL THEN NOW() + make_interval(secs => $5) END) \
         RETURNING id",
    )
    .bind(&email)
    .bind(if has_account { "exists" } else { "verify" })
    .bind(&ip)
    .bind(token.as_deref().map(accounts::hash_secret))
    .bind(LINK_LIFETIME.num_seconds() as f64)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    drop(slot);

    let (subject, paragraphs) = match &token {
        Some(token) => confirm_email(&state.signup.site_url, token),
        None => already_has_account_email(),
    };
    let idempotency_key = format!("signup:{}", Uuid::new_v4().simple());
    if let Err(e) = mailer.send_now(&idempotency_key, &email, subject, &paragraphs).await {
        tracing::warn!(signup = id, error = %e, "sign-up email not sent");
        // Not sent, so it shouldn't count against the limits.
        if let Err(e) = sqlx::query("DELETE FROM signups WHERE id = $1").bind(id).execute(&state.pool).await {
            tracing::warn!(signup = id, error = %e, "removing an unsent sign-up failed");
        }
        return Err(email_unavailable("we couldn't send the email just now; try again in a few minutes"));
    }
    tracing::info!(signup = id, kind = if has_account { "exists" } else { "verify" }, "sign-up email sent");
    Ok(check_your_email(&email))
}

fn check_your_email(email: &str) -> Response {
    (StatusCode::ACCEPTED, Json(json!({ "status": "check_your_email", "email": email }))).into_response()
}

fn confirm_email(site_url: &str, token: &str) -> (&'static str, Vec<Paragraph>) {
    (
        "Confirm your email for StrictLedger",
        vec![
            Paragraph::Text(
                "Confirm this address to get your StrictLedger API keys. Your free account is created as soon as \
                 you open the link, and your live key, sandbox key and the docs arrive in a second email."
                    .to_owned(),
            ),
            Paragraph::Link { text: "Confirm your email:".to_owned(), url: format!("{site_url}/verify#{token}") },
            Paragraph::Text(format!(
                "The link works for {} hours. If you didn't ask for StrictLedger keys, ignore this email: nothing \
                 is created without it.",
                LINK_LIFETIME.num_hours()
            )),
        ],
    )
}

fn already_has_account_email() -> (&'static str, Vec<Paragraph>) {
    (
        "Your StrictLedger account",
        vec![
            Paragraph::Text(
                "Someone, hopefully you, asked for StrictLedger API keys for this address. It already has an \
                 account, so no new one was created."
                    .to_owned(),
            ),
            Paragraph::Text(
                "Your keys were emailed when the account was created. StrictLedger only keeps a hash of each, so we \
                 can't send them again; if you've lost them, contact us and we'll replace them."
                    .to_owned(),
            ),
            Paragraph::Text("If this wasn't you, you can ignore this email.".to_owned()),
        ],
    )
}

// ---------------------------------------------------------------------------
// POST /signup/verify
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    token: String,
}

#[derive(sqlx::FromRow)]
struct PendingSignup {
    id: i64,
    email: String,
    expired: bool,
    account_id: Option<String>,
    outcome: Option<String>,
}

async fn verify(State(state): State<AppState>, body: Bytes) -> Result<Response, ApiError> {
    let request: VerifyRequest = parse(&body)?;
    let token = request.token.trim();
    if !is_token(token) {
        return Err(invalid_link());
    }
    let mailer = state.mailer.clone().ok_or_else(signup_unavailable)?;

    let slot = take_slot(&state)?;
    let mut tx = state.pool.begin().await?;
    let signup: Option<PendingSignup> = sqlx::query_as(
        "SELECT id, email, expires_at <= NOW() AS expired, account_id, outcome \
         FROM signups WHERE token_hash = $1 AND kind = 'verify' FOR UPDATE",
    )
    .bind(accounts::hash_secret(token))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(signup) = signup else { return Err(invalid_link()) };
    if let Some(outcome) = &signup.outcome {
        // Opened again: the link has done its job.
        return Ok(confirmed(StatusCode::OK, outcome, &signup.email));
    }
    if signup.account_id.is_none() && signup.expired {
        return Err(ApiError::not_found("link_expired", "this link has expired; ask for a new one"));
    }
    // Every link for this address, one at a time from here.
    lock_address(&mut tx, &signup.email).await?;
    let account_id = match signup.account_id {
        // An earlier click created the account but couldn't email the keys.
        Some(account_id) => account_id,
        None => {
            let account_id = match account_of(&mut tx, &signup.email).await? {
                Some(existing) if !existing.undelivered => {
                    // Its keys went out already (from another link, or when
                    // the account was made by hand).
                    finish(&mut *tx, signup.id, Some(&existing.id), "account_exists").await?;
                    tx.commit().await?;
                    return Ok(confirmed(StatusCode::OK, "account_exists", &signup.email));
                }
                // Another link created it but couldn't email its keys:
                // this one finishes the job.
                Some(existing) => existing.id,
                None => {
                    let mut new = NewAccount::free(signup.email.clone());
                    new.owner_email = Some(signup.email.clone());
                    let account = accounts::create_account(&mut *tx, &new).await?;
                    tracing::info!(signup = signup.id, account = %account.id, "account created from a sign-up");
                    account.id
                }
            };
            sqlx::query("UPDATE signups SET account_id = $2 WHERE id = $1")
                .bind(signup.id)
                .bind(&account_id)
                .execute(&mut *tx)
                .await?;
            account_id
        }
    };
    // One keys email per account at a time, whichever link started it.
    let sending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM signups WHERE account_id = $1 AND sending_until > NOW())")
            .bind(&account_id)
            .fetch_one(&mut *tx)
            .await?;
    if sending {
        tx.commit().await?;
        return Ok(confirmed(StatusCode::ACCEPTED, "sending", &signup.email));
    }
    sqlx::query("UPDATE signups SET sending_until = NOW() + make_interval(secs => $2) WHERE id = $1")
        .bind(signup.id)
        .bind(SENDING_LEASE.num_seconds() as f64)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    drop(slot);

    // On success this also marks every link that led to the account done.
    match email::email_new_keys(&state.pool, &mailer, &account_id, Some("sign-up")).await {
        Ok(sent) => {
            tracing::info!(signup = signup.id, account = %account_id, live_key = %sent.live.id, test_key = %sent.test.id, "sign-up keys emailed");
            Ok(confirmed(StatusCode::OK, "keys_sent", &signup.email))
        }
        Err(e) => {
            tracing::error!(signup = signup.id, account = %account_id, error = %e, "sign-up keys not emailed");
            if let Err(e) = sqlx::query("UPDATE signups SET sending_until = NULL WHERE id = $1")
                .bind(signup.id)
                .execute(&state.pool)
                .await
            {
                tracing::warn!(signup = signup.id, error = %e, "releasing a sign-up failed");
            }
            Err(email_unavailable("we couldn't email your keys just now; open the link again in a few minutes"))
        }
    }
}

/// The account an address owns, if any, and whether a sign-up created (or
/// took over) it without getting its keys emailed yet.
#[derive(sqlx::FromRow)]
struct AddressAccount {
    id: String,
    undelivered: bool,
}

async fn account_of(conn: &mut sqlx::PgConnection, email: &str) -> Result<Option<AddressAccount>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.id, EXISTS (SELECT 1 FROM signups s WHERE s.account_id = a.id AND s.outcome IS NULL) AS undelivered \
         FROM accounts a WHERE lower(a.owner_email) = $1 AND a.live_account_id IS NULL \
         ORDER BY a.created_at LIMIT 1",
    )
    .bind(email)
    .fetch_optional(conn)
    .await
}

/// Mark a sign-up done with `outcome`, and its account.
async fn finish<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    id: i64,
    account_id: Option<&str>,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE signups SET verified_at = NOW(), outcome = $3, sending_until = NULL, \
                account_id = COALESCE($2, account_id) WHERE id = $1",
    )
    .bind(id)
    .bind(account_id)
    .bind(outcome)
    .execute(executor)
    .await?;
    Ok(())
}

fn confirmed(status: StatusCode, outcome: &str, email: &str) -> Response {
    (status, Json(json!({ "status": outcome, "email": email }))).into_response()
}

fn invalid_link() -> ApiError {
    ApiError::not_found("invalid_link", "this link isn't valid; ask for a new one")
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

/// One of the [`MAX_CONCURRENT`] sign-up slots, or `signup_busy` at once.
fn take_slot(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    state.signup_slots.clone().try_acquire_owned().map_err(|_| {
        tracing::warn!("sign-up turned away: every slot is busy");
        ApiError::unavailable("signup_busy", "sign-ups are busy right now; try again in a few seconds", 5)
    })
}

fn signup_unavailable() -> ApiError {
    ApiError::unavailable("signup_unavailable", "sign-up isn't available right now; try again later", 300)
}

fn email_unavailable(message: &str) -> ApiError {
    ApiError::unavailable("email_unavailable", message, 60)
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))
}

/// Serialise work on one address (sign-ups and confirmations).
async fn lock_address(conn: &mut sqlx::PgConnection, email: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('signup:' || $1, 0))")
        .bind(email)
        .execute(conn)
        .await?;
    Ok(())
}

/// The caller's network as Fly's proxy saw it (`Fly-Client-IP`, which Fly
/// sets itself): the IPv4 address, or the IPv6 /64 (one home or server
/// usually holds a whole /64). `unknown` elsewhere, such as a local run.
fn client_ip(headers: &HeaderMap) -> String {
    let ip = headers.get("fly-client-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<IpAddr>().ok());
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        None => "unknown".to_owned(),
    }
}

/// Delete sign-ups older than [`KEEP_FOR`], except one whose account still
/// waits for its keys (it lets a new link finish the job).
pub async fn prune(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM signups WHERE created_at < NOW() - make_interval(secs => $1) \
           AND NOT (account_id IS NOT NULL AND outcome IS NULL)",
    )
    .bind(KEEP_FOR.num_seconds() as f64)
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// Prune old sign-ups every hour.
pub fn spawn_pruner(pool: PgPool) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PRUNE_INTERVAL);
        loop {
            ticker.tick().await;
            match prune(&pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(deleted = n, "old sign-ups deleted"),
                Err(e) => tracing::warn!(error = %e, "deleting old sign-ups failed; will retry"),
            }
        }
    })
}

fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn is_token(s: &str) -> bool {
    s.len() == TOKEN_LEN && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The address in lower case, or `None` if it doesn't look like one. Plain
/// ASCII addresses only: `name@example.com`.
pub fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() > MAX_EMAIL_LEN || !email.is_ascii() {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c));
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels.last().is_some_and(|tld| tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic()));
    (local_ok && domain_ok).then_some(email)
}

/// CORS for the website: its origins may call these endpoints from a
/// browser (`Content-Type: application/json`, so browsers ask first with a
/// preflight `OPTIONS`). A browser on any other site is refused outright
/// (a plain form post needs no preflight), so other pages can't make their
/// visitors sign addresses up. Callers without a browser send no `Origin`.
async fn cors(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let origin = match request.headers().get(header::ORIGIN) {
        None => None,
        Some(o) => match o.to_str().ok().filter(|o| state.signup.allowed_origins.iter().any(|allowed| allowed == o)) {
            Some(o) => HeaderValue::from_str(o).ok(),
            None => {
                let mut refused = ApiError::forbidden("origin_not_allowed", "sign up on the StrictLedger website").into_response();
                refused.headers_mut().append(header::VARY, HeaderValue::from_static("origin"));
                return refused;
            }
        },
    };
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("POST"));
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type"));
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
    }
    response
}

async fn preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_addresses_are_checked_and_lower_cased() {
        assert_eq!(normalize_email("  Ada@Example.COM "), Some("ada@example.com".to_owned()));
        assert_eq!(normalize_email("first.last+tag@mail.example.co.uk"), Some("first.last+tag@mail.example.co.uk".to_owned()));
        for bad in [
            "",
            "ada",
            "ada@",
            "@example.com",
            "ada@example",
            "ada@@example.com",
            "a@b@example.com",
            "ada@example.c",
            "ada@-example.com",
            "ada@example..com",
            ".ada@example.com",
            "ada.@example.com",
            "a..da@example.com",
            "ada lovelace@example.com",
            "ada@exa mple.com",
            "<ada@example.com>",
            "ådå@example.com",
            "ada@example.123",
        ] {
            assert_eq!(normalize_email(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_email(&format!("{}@example.com", "a".repeat(65))), None);
        assert_eq!(normalize_email(&format!("a@{}.com", "b".repeat(250))), None);
    }

    #[test]
    fn tokens_are_64_lower_hex() {
        let token = new_token();
        assert!(is_token(&token), "{token}");
        assert_ne!(token, new_token());
        assert!(!is_token(&token.to_uppercase()));
        assert!(!is_token(&token[1..]));
        assert!(!is_token(&format!("{}g", &token[1..])));
    }

    #[test]
    fn networks_are_ipv4_addresses_or_ipv6_64s() {
        let ip = |v: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("fly-client-ip", HeaderValue::from_str(v).unwrap());
            client_ip(&headers)
        };
        assert_eq!(ip("203.0.113.7"), "203.0.113.7");
        assert_eq!(ip(" 2001:db8:a:b:1:2:3:4 "), "2001:db8:a:b::/64");
        assert_eq!(ip("2001:DB8:a:b::ffff"), "2001:db8:a:b::/64");
        assert_eq!(ip("::ffff:203.0.113.7"), "203.0.113.7");
        assert_eq!(ip("not an ip"), "unknown");
        assert_eq!(client_ip(&HeaderMap::new()), "unknown");
    }

    #[test]
    fn the_site_and_its_www_twin_may_call() {
        let config = SignupConfig::for_site("https://strictledger.com/");
        assert_eq!(config.site_url, "https://strictledger.com");
        assert_eq!(config.allowed_origins, ["https://strictledger.com", "https://www.strictledger.com"]);
        assert_eq!(SignupConfig::for_site("http://localhost:4173").allowed_origins, ["http://localhost:4173"]);
    }
}
