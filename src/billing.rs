//! The account lifecycle, billed through Stripe ([`crate::stripe`]):
//!
//! 1. **Card.** An account that outgrows the free plan gets a one-time 24 h
//!    grace period (see [`crate::auth`]). Every response during it, and every
//!    refusal after it, carries the account's card link (`X-Card-Url`,
//!    `/billing/card/<card_token>`): a Stripe Checkout page that saves a card
//!    and charges nothing. The link keeps working after the grace period.
//! 2. **Trial.** Stripe's `checkout.session.completed` webhook stores the card
//!    and starts a [`TRIAL_DAYS`] trial on Scale's limits. This is the only way
//!    a trial starts, so every trial has a card (only the free plan needs
//!    none; the admin CLI refuses a trial without one). One trial per
//!    account: a free account that already had one goes straight to step 3,
//!    judged on its last [`TRIAL_DAYS`] days of traffic.
//! 3. **Plan.** When the trial ends, [`run_once`] (every minute) moves the
//!    account to the plan its trial's traffic fits
//!    ([`traffic::fitting_plan`]) and subscribes it in Stripe, charging the
//!    first month at once. Until then an expired trial keeps Scale's limits.
//!    A trial from before that rule has no card, and moves to free.
//! 4. **Failed payments.** If that charge, or a renewal, fails, the account
//!    keeps its plan for [`PAYMENT_DUE_HOURS`]: responses carry the card
//!    link and `X-Payment-Due-By`, and the next card given is charged at
//!    once. If none works in time, the account moves to free and its
//!    subscription is cancelled.
//!
//! Webhook events are checked against the signing secret and handled once
//! each (`stripe_events`), in one transaction with the changes they make, so
//! an event that fails is handled afresh when Stripe sends it again.
//! Account changes reach this process at once and other instances within
//! their auth cache TTL.

use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use tokio::{task::JoinHandle, time::MissedTickBehavior};

use crate::{
    AppState,
    accounts::{self, Plan, TRIAL_DAYS, price_list},
    stripe::{self, Stripe, StripeConfig, StripeError, Subscription},
    traffic,
};

/// How long an account keeps its plan after a charge fails, to give a
/// working card.
pub const PAYMENT_DUE_HOURS: i32 = 48;
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
/// Accounts handled per kind per pass.
const BATCH_SIZE: i64 = 50;
/// A cached Checkout page is reused while it has at least this long left.
const CHECKOUT_MIN_LEFT: TimeDelta = TimeDelta::hours(1);

#[derive(Debug, Clone)]
pub struct BillingConfig {
    /// Where this API is reached from the internet, for the card link and
    /// Checkout's return pages: `https://tokenledger-api.fly.dev`.
    pub public_url: String,
    pub stripe: StripeConfig,
}

pub struct Billing {
    public_url: String,
    pub stripe: Stripe,
}

impl Billing {
    pub fn new(config: BillingConfig) -> Self {
        Self { public_url: config.public_url.trim_end_matches('/').to_owned(), stripe: Stripe::new(config.stripe) }
    }

    /// The page where the account's owner gives a card.
    pub fn card_url(&self, card_token: &str) -> String {
        format!("{}/billing/card/{card_token}", self.public_url)
    }
}

#[derive(Debug)]
pub enum BillingError {
    Database(sqlx::Error),
    Stripe(StripeError),
}

impl std::fmt::Display for BillingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => write!(f, "database error: {e}"),
            Self::Stripe(e) => e.fmt(f),
        }
    }
}

impl From<sqlx::Error> for BillingError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}

impl From<StripeError> for BillingError {
    fn from(e: StripeError) -> Self {
        Self::Stripe(e)
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/billing/card/{token}", get(card_link))
        .route("/billing/card/{token}/{page}", get(card_page))
        .route("/billing/stripe/webhook", post(webhook))
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A small HTML page. `paragraphs` are HTML: escape anything not written here.
fn page(status: StatusCode, title: &str, paragraphs: &[String]) -> Response {
    let body: String = paragraphs.iter().map(|p| format!("<p>{p}</p>")).collect();
    let title = escape(title);
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} · TokenLedger</title><style>\
         body{{font:16px/1.55 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;color:#1b1b1b;background:#fff}}\
         @media (prefers-color-scheme:dark){{body{{color:#e8e8e8;background:#141414}}a{{color:#8ab4ff}}}}\
         </style></head><body><h1>{title}</h1>{body}</body></html>"
    );
    (status, [(header::CACHE_CONTROL, "no-store"), (header::HeaderName::from_static("x-robots-tag"), "noindex")], Html(html))
        .into_response()
}

fn date(t: DateTime<Utc>) -> String {
    t.format("%B %-d, %Y at %H:%M UTC").to_string()
}

fn link(url: &str) -> String {
    let url = escape(url);
    format!("<a href=\"{url}\">{url}</a>")
}

fn unknown_link() -> Response {
    page(StatusCode::NOT_FOUND, "Unknown card link", &["This card link isn't valid. Check that it was copied whole.".into()])
}

fn try_again(err: &BillingError) -> Response {
    tracing::error!(error = %err, "card link failed");
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again in a moment",
        &["The payment page couldn't be opened just now. Reload this page in a minute.".into()],
    )
}

#[derive(Debug, sqlx::FromRow)]
struct CardAccount {
    id: String,
    name: String,
    plan: Plan,
    trial_started_at: Option<DateTime<Utc>>,
    trial_ends_at: Option<DateTime<Utc>>,
    card_added_at: Option<DateTime<Utc>>,
    billed_plan: Option<Plan>,
    payment_due_by: Option<DateTime<Utc>>,
}

/// Card tokens are 32 lowercase hex characters (see migration 0011).
fn is_card_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn account_for_token(pool: &PgPool, token: &str) -> Result<Option<CardAccount>, sqlx::Error> {
    if !is_card_token(token) {
        return Ok(None);
    }
    sqlx::query_as(
        "SELECT a.id, a.name, a.plan, a.trial_started_at, a.trial_ends_at, \
                b.card_added_at, b.billed_plan, b.payment_due_by \
         FROM accounts a LEFT JOIN account_billing b ON b.account_id = a.id \
         WHERE a.card_token = $1 AND a.live_account_id IS NULL",
    )
    .bind(token)
    .fetch_optional(pool)
    .await
}

/// `GET /billing/card/<token>`: off to a Stripe page that saves a card.
async fn card_link(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(billing) = state.billing.clone() else { return unknown_link() };
    let account = match account_for_token(&state.pool, &token).await {
        Ok(Some(account)) => account,
        Ok(None) => return unknown_link(),
        Err(e) => return try_again(&e.into()),
    };
    match open_checkout(&state.pool, &billing, &account, &token).await {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(e) => try_again(&e),
    }
}

/// What the Checkout page says above its button.
fn checkout_message(account: &CardAccount) -> String {
    match (account.plan, account.trial_started_at, account.card_added_at) {
        (Plan::Free, None, _) => format!(
            "Nothing is charged today. Saving your card starts a {TRIAL_DAYS}-day free trial of the Scale plan. \
             When it ends, you're billed monthly for the plan your traffic fits: {}.",
            price_list()
        ),
        (Plan::Free, Some(_), _) => format!(
            "You've had your free trial, so saving your card moves your account to the plan your last \
             {TRIAL_DAYS} days of traffic fit, billed monthly from today: {}.",
            price_list()
        ),
        (_, _, Some(_)) => "This card replaces the one on file and pays for your TokenLedger plan from now on.".to_owned(),
        _ => "This card pays for your TokenLedger plan from now on.".to_owned(),
    }
}

async fn open_checkout(
    pool: &PgPool,
    billing: &Billing,
    account: &CardAccount,
    token: &str,
) -> Result<String, BillingError> {
    sqlx::query("INSERT INTO account_billing (account_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&account.id)
        .execute(pool)
        .await?;
    let (customer, cached_url, cached_until): (Option<String>, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT stripe_customer_id, checkout_url, checkout_expires_at FROM account_billing WHERE account_id = $1",
        )
        .bind(&account.id)
        .fetch_one(pool)
        .await?;
    if let (Some(url), Some(until)) = (cached_url, cached_until)
        && until - Utc::now() > CHECKOUT_MIN_LEFT
    {
        return Ok(url);
    }
    let customer = match customer {
        Some(customer) => customer,
        None => {
            let created = billing.stripe.create_customer(&account.id, &account.name).await?;
            // Another request may have stored one a moment ago: keep that.
            sqlx::query_scalar(
                "UPDATE account_billing SET stripe_customer_id = COALESCE(stripe_customer_id, $2), updated_at = NOW() \
                 WHERE account_id = $1 RETURNING stripe_customer_id",
            )
            .bind(&account.id)
            .bind(&created)
            .fetch_one(pool)
            .await?
        }
    };
    let card_url = billing.card_url(token);
    let checkout = billing
        .stripe
        .create_card_checkout(
            &customer,
            &account.id,
            &format!("{card_url}/done"),
            &format!("{card_url}/cancelled"),
            &checkout_message(account),
        )
        .await?;
    sqlx::query(
        "UPDATE account_billing SET checkout_url = $2, checkout_expires_at = $3, updated_at = NOW() WHERE account_id = $1",
    )
    .bind(&account.id)
    .bind(&checkout.url)
    .bind(checkout.expires_at)
    .execute(pool)
    .await?;
    Ok(checkout.url)
}

/// `GET /billing/card/<token>/done` and `/cancelled`: where Stripe sends the
/// customer back.
async fn card_page(State(state): State<AppState>, Path((token, which)): Path<(String, String)>) -> Response {
    let Some(billing) = state.billing.clone() else { return unknown_link() };
    let account = match account_for_token(&state.pool, &token).await {
        Ok(Some(account)) => account,
        Ok(None) => return unknown_link(),
        Err(e) => return try_again(&e.into()),
    };
    let card_link = link(&billing.card_url(&token));
    match which.as_str() {
        "cancelled" => page(
            StatusCode::OK,
            "No card saved",
            &[format!("Nothing was saved or charged. Open your card link again whenever you're ready: {card_link}")],
        ),
        "done" => {
            let now = Utc::now();
            let until = |ends: Option<DateTime<Utc>>| ends.map_or_else(|| "its end".to_owned(), date);
            let moves_now = || {
                format!(
                    "Within a minute your account moves to the plan its last {TRIAL_DAYS} days of traffic fit, \
                     billed monthly from today: {}.",
                    price_list()
                )
            };
            let text = match account {
                // Before Stripe's webhook has been handled.
                CardAccount { plan: Plan::Free, trial_started_at: None, .. } => format!(
                    "Your card is being saved. Within a minute your account starts its {TRIAL_DAYS}-day free \
                     trial of the Scale plan. Nothing is charged before the trial ends."
                ),
                CardAccount { plan: Plan::Free, .. } => format!("Your card is being saved. {}", moves_now()),
                // Stripe sends the owner here before its webhook arrives, so
                // the payment may not have been tried yet.
                CardAccount { payment_due_by: Some(due), .. } => format!(
                    "Your card is saved, and the payment that failed is tried with it. If it doesn't go through, \
                     give another card at {card_link} before {}, or the account moves to the free plan.",
                    date(due)
                ),
                // A free account that has had its trial is given one that
                // has already ended, so that it's billed at once.
                CardAccount { plan: Plan::Trial, trial_ends_at: Some(ends), .. } if ends <= now => {
                    format!("Your card is saved. {}", moves_now())
                }
                CardAccount { plan: Plan::Trial, trial_ends_at, .. } => format!(
                    "Your card is saved and your free trial of the Scale plan runs until {}. Nothing is charged \
                     before then. After it, you're billed monthly for the plan your traffic fits: {}.",
                    until(trial_ends_at),
                    price_list()
                ),
                CardAccount { billed_plan: Some(plan), .. } => format!(
                    "Your card is saved. Your account is on the {} plan, ${} a month.",
                    plan.title(),
                    plan.price_per_month().unwrap_or_default()
                ),
                CardAccount { .. } => "Your card is saved.".to_owned(),
            };
            page(StatusCode::OK, "Thank you", &[text])
        }
        _ => unknown_link(),
    }
}

// ---------------------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------------------

/// `POST /billing/stripe/webhook`: events from Stripe.
async fn webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(billing) = state.billing.clone() else { return StatusCode::NOT_FOUND.into_response() };
    let refuse = |why: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_webhook", "message": why })));
    let Some(signature) = headers.get("stripe-signature").and_then(|v| v.to_str().ok()) else {
        return refuse("no Stripe-Signature header").into_response();
    };
    if let Err(why) =
        stripe::verify_webhook(&billing.stripe.config.webhook_secret, signature, &body, Utc::now().timestamp())
    {
        tracing::warn!(why, "webhook refused");
        return refuse(why).into_response();
    }
    let Ok(event) = serde_json::from_slice::<Value>(&body) else {
        return refuse("the body is not JSON").into_response();
    };
    match handle_event(&state.pool, &billing, &event).await {
        Ok(changed) => {
            if let Some(account_id) = changed {
                state.auth.forget_account(&account_id);
            }
            Json(json!({ "received": true })).into_response()
        }
        Err(e) => {
            // Stripe sends it again later.
            tracing::error!(event = %event["id"], kind = %event["type"], error = %e, "webhook failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Handle one event, once. Returns the account it changed.
pub async fn handle_event(pool: &PgPool, billing: &Billing, event: &Value) -> Result<Option<String>, BillingError> {
    let (Some(id), Some(kind)) = (event["id"].as_str(), event["type"].as_str()) else { return Ok(None) };
    let object = &event["data"]["object"];
    if let Some(version) = event["api_version"].as_str()
        && version != stripe::API_VERSION
    {
        tracing::warn!(event = id, version, expected = stripe::API_VERSION, "webhook event in another Stripe API version");
    }
    let mut tx = pool.begin().await?;
    let first_time = sqlx::query(
        "INSERT INTO stripe_events (id, event_type, object_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(kind)
    .bind(object["id"].as_str())
    .execute(&mut *tx)
        .await?
        .rows_affected()
        == 1;
    if !first_time {
        return Ok(None);
    }
    let changed = match kind {
        "checkout.session.completed" => card_given(&mut tx, billing, object).await?,
        "invoice.paid" => invoice_paid(&mut tx, object).await?,
        "invoice.payment_failed" => invoice_failed(&mut tx, object).await?,
        "customer.subscription.deleted" => subscription_deleted(&mut tx, object).await?,
        _ => None,
    };
    tx.commit().await?;
    Ok(changed)
}

#[derive(Debug, sqlx::FromRow)]
struct BillingRow {
    plan: Plan,
    trial_started_at: Option<DateTime<Utc>>,
    stripe_customer_id: Option<String>,
    billed_plan: Option<Plan>,
    subscription_id: Option<String>,
    payment_due_by: Option<DateTime<Utc>>,
    unpaid_invoice_id: Option<String>,
}

/// A Checkout page saved a card: keep it, and start the trial (or retry a
/// payment that failed).
async fn card_given(conn: &mut PgConnection, billing: &Billing, session: &Value) -> Result<Option<String>, BillingError> {
    if session["mode"].as_str() != Some("setup") {
        return Ok(None);
    }
    let account_id = session["client_reference_id"].as_str().or(session["metadata"]["account_id"].as_str());
    let (Some(account_id), Some(customer), Some(setup_intent)) =
        (account_id, session["customer"].as_str(), session["setup_intent"].as_str())
    else {
        tracing::warn!(session = %session["id"], "completed Checkout without an account, customer or setup");
        return Ok(None);
    };
    let row: Option<BillingRow> = sqlx::query_as(
        "SELECT a.plan, a.trial_started_at, b.stripe_customer_id, b.billed_plan, b.subscription_id, \
                b.payment_due_by, b.unpaid_invoice_id \
         FROM accounts a JOIN account_billing b ON b.account_id = a.id WHERE a.id = $1 FOR NO KEY UPDATE OF a, b",
    )
    .bind(account_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row.filter(|row| row.stripe_customer_id.as_deref() == Some(customer)) else {
        tracing::warn!(account = account_id, customer, "card saved for an account that isn't this customer's");
        return Ok(None);
    };

    let card = billing.stripe.setup_payment_method(setup_intent).await?;
    billing.stripe.set_default_card(customer, &card).await?;
    // Checkout asks for an email and saves it on the Stripe customer when
    // it has none; keep it too, as who to contact about billing.
    let email = session["customer_details"]["email"].as_str();
    sqlx::query(
        "UPDATE account_billing SET payment_method_id = $2, card_added_at = NOW(), email = COALESCE($3, email), \
                checkout_url = NULL, checkout_expires_at = NULL, updated_at = NOW() WHERE account_id = $1",
    )
    .bind(account_id)
    .bind(&card)
    .bind(email)
    .execute(&mut *conn)
    .await?;

    let now = Utc::now();
    let trial = TimeDelta::days(TRIAL_DAYS);
    match (row.payment_due_by, row.billed_plan, row.plan) {
        (Some(_), Some(plan), _) => {
            // Keyed by this Checkout's setup: the same card given again
            // later is a new attempt, not a replay of the decline.
            let key = format!("retry-{account_id}-{setup_intent}");
            retry_payment(conn, billing, account_id, customer, plan, &row, &card, &key).await?
        }
        (_, _, Plan::Free) => {
            // One trial per account: one that has had its trial is judged
            // on its last TRIAL_DAYS of traffic, now.
            let (starts, ends) = match row.trial_started_at {
                None => (now, now + trial),
                Some(_) => (now - trial, now),
            };
            accounts::start_trial(&mut *conn, account_id, starts, ends).await?;
            tracing::info!(account = account_id, trial_ends_at = %ends.to_rfc3339(), "card given; trial started");
        }
        // A trial or a plan that is paid up: the new card pays from now on.
        _ => tracing::info!(account = account_id, "card replaced"),
    }
    Ok(Some(account_id.to_owned()))
}

/// Charge a new card for a payment that failed.
#[allow(clippy::too_many_arguments)]
async fn retry_payment(
    conn: &mut PgConnection,
    billing: &Billing,
    account_id: &str,
    customer: &str,
    plan: Plan,
    row: &BillingRow,
    card: &str,
    idempotency_key: &str,
) -> Result<(), BillingError> {
    let paid = match (&row.subscription_id, &row.unpaid_invoice_id) {
        // The first charge failed, so there is no subscription yet.
        (None, _) => match subscribe_once(billing, customer, plan, account_id, idempotency_key).await {
            Ok(sub) => {
                sqlx::query(
                    "UPDATE account_billing SET subscription_id = $2, billed_plan = $3, billing_started_at = NOW() \
                     WHERE account_id = $1",
                )
                .bind(account_id)
                .bind(&sub.id)
                .bind(sub.plan.unwrap_or(plan).as_str())
                .execute(&mut *conn)
                .await?;
                true
            }
            Err(StripeError::Card(message)) => {
                tracing::info!(account = account_id, message, "the new card was declined too");
                false
            }
            Err(e) => return Err(e.into()),
        },
        (Some(_), Some(invoice)) => match billing.stripe.pay_invoice(invoice, card).await {
            Ok(()) => true,
            Err(StripeError::Card(message)) => {
                tracing::info!(account = account_id, message, "the new card was declined too");
                false
            }
            // Stripe won't take payment for it (paid by its own retry, or
            // voided): keep the card. If it was paid, `invoice.paid` clears
            // the due date.
            Err(StripeError::Api { status, message }) => {
                tracing::warn!(account = account_id, invoice, status, message, "unpaid invoice can't be paid");
                false
            }
            Err(e) => return Err(e.into()),
        },
        // Nothing known to pay: Stripe retries the invoice with the new
        // default card and `invoice.paid` clears the due date.
        (Some(_), None) => false,
    };
    if paid {
        clear_due(conn, account_id).await?;
        tracing::info!(account = account_id, %plan, "payment went through with the new card");
    }
    Ok(())
}

async fn clear_due(conn: &mut PgConnection, account_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE account_billing SET payment_due_by = NULL, unpaid_invoice_id = NULL, updated_at = NOW() \
         WHERE account_id = $1",
    )
    .bind(account_id)
    .execute(conn)
    .await
    .map(|_| ())
}

async fn invoice_paid(conn: &mut PgConnection, invoice: &Value) -> Result<Option<String>, BillingError> {
    let (Some(customer), Some(id)) = (invoice["customer"].as_str(), invoice["id"].as_str()) else { return Ok(None) };
    Ok(sqlx::query_scalar(
        "UPDATE account_billing SET payment_due_by = NULL, unpaid_invoice_id = NULL, updated_at = NOW() \
         WHERE stripe_customer_id = $1 AND subscription_id IS NOT NULL AND payment_due_by IS NOT NULL \
           AND (unpaid_invoice_id IS NULL OR unpaid_invoice_id = $2) \
         RETURNING account_id",
    )
    .bind(customer)
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// A renewal failed: [`PAYMENT_DUE_HOURS`] to give a working card. (A first
/// charge that fails creates no subscription; [`run_once`] handles it.)
/// Events come in any order, and a failure sent again late must not open a
/// payment window for an invoice that has since been paid.
async fn invoice_failed(conn: &mut PgConnection, invoice: &Value) -> Result<Option<String>, BillingError> {
    let (Some(customer), Some(id)) = (invoice["customer"].as_str(), invoice["id"].as_str()) else { return Ok(None) };
    let account: Option<String> = sqlx::query_scalar(
        "UPDATE account_billing \
         SET payment_due_by = COALESCE(payment_due_by, NOW() + make_interval(hours => $3)), \
             unpaid_invoice_id = $2, updated_at = NOW() \
         WHERE stripe_customer_id = $1 AND subscription_id IS NOT NULL \
           AND NOT EXISTS (SELECT 1 FROM stripe_events WHERE object_id = $2 AND event_type = 'invoice.paid') \
         RETURNING account_id",
    )
    .bind(customer)
    .bind(id)
    .bind(PAYMENT_DUE_HOURS)
    .fetch_optional(conn)
    .await?;
    if let Some(account) = &account {
        tracing::info!(account, invoice = id, "renewal failed; payment due");
    }
    Ok(account)
}

/// The subscription ended in Stripe (cancelled there): back to free.
async fn subscription_deleted(conn: &mut PgConnection, sub: &Value) -> Result<Option<String>, BillingError> {
    let Some(id) = sub["id"].as_str() else { return Ok(None) };
    let account: Option<String> = sqlx::query_scalar(
        "SELECT b.account_id FROM account_billing b JOIN accounts a ON a.id = b.account_id \
         WHERE b.subscription_id = $1 FOR NO KEY UPDATE OF a, b",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(account) = account else { return Ok(None) };
    move_to_free(conn, &account).await?;
    tracing::info!(account, subscription = id, "subscription ended in Stripe; moved to free");
    Ok(Some(account))
}

async fn move_to_free(conn: &mut PgConnection, account_id: &str) -> Result<(), sqlx::Error> {
    accounts::set_plan(&mut *conn, account_id, Plan::Free, false).await?;
    sqlx::query(
        "UPDATE account_billing SET billed_plan = NULL, subscription_id = NULL, payment_due_by = NULL, \
                unpaid_invoice_id = NULL, updated_at = NOW() WHERE account_id = $1",
    )
    .bind(account_id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Subscribe the customer to `plan` unless they already have a subscription
/// still running (an earlier attempt that got through, but whose result was
/// not stored), checking the prices first.
async fn subscribe_once(
    billing: &Billing,
    customer: &str,
    plan: Plan,
    account_id: &str,
    idempotency_key: &str,
) -> Result<Subscription, StripeError> {
    billing.stripe.check_prices().await?;
    if let Some(existing) = billing.stripe.live_subscription(customer).await? {
        tracing::warn!(account = account_id, subscription = existing.id, "already subscribed; keeping it");
        return Ok(existing);
    }
    billing.stripe.subscribe(customer, plan, account_id, idempotency_key).await
}

/// An account's billing, for the admin CLI.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AccountBilling {
    pub stripe_customer_id: Option<String>,
    pub payment_method_id: Option<String>,
    pub card_added_at: Option<DateTime<Utc>>,
    /// The email given on the Checkout page.
    pub email: Option<String>,
    pub billed_plan: Option<Plan>,
    pub subscription_id: Option<String>,
    pub billing_started_at: Option<DateTime<Utc>>,
    pub payment_due_by: Option<DateTime<Utc>>,
    pub unpaid_invoice_id: Option<String>,
}

pub async fn account_billing(pool: &PgPool, account_id: &str) -> Result<Option<AccountBilling>, sqlx::Error> {
    sqlx::query_as(
        "SELECT stripe_customer_id, payment_method_id, card_added_at, email, billed_plan, subscription_id, \
                billing_started_at, payment_due_by, unpaid_invoice_id \
         FROM account_billing WHERE account_id = $1",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await
}

// ---------------------------------------------------------------------------
// Trial ends and overdue payments
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PassStats {
    /// Trials that ended with a charge that went through.
    pub billed: usize,
    /// Trials that ended with a declined charge: payment due.
    pub declined: usize,
    /// Trials without a card (from before trials needed one), moved to free.
    pub trials_to_free: usize,
    /// Accounts whose payment was due and never came, moved to free.
    pub overdue_to_free: usize,
    /// Accounts left for the next pass because something failed.
    pub failed: usize,
}

/// What happened to one account in a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Busy (another instance or request has it) or no longer due.
    Skipped,
    Billed(Plan),
    Declined(Plan),
    TrialToFree,
    OverdueToFree,
    /// Left as it is until billing is configured again.
    Waiting,
}

pub fn spawn(state: AppState, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match run_once(&state).await {
                Ok(stats) if stats != PassStats::default() => tracing::info!(?stats, "billing pass"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "billing pass failed; will retry"),
            }
        }
    })
}

/// One pass: end the trials that are over, move accounts whose payment is
/// overdue to free, and prune old traffic and webhook events.
pub async fn run_once(state: &AppState) -> Result<PassStats, sqlx::Error> {
    let stats = run(state, None).await?;
    traffic::prune(&state.pool).await?;
    sqlx::query("DELETE FROM stripe_events WHERE received_at < NOW() - make_interval(days => $1)")
        .bind(STRIPE_EVENT_DAYS)
        .execute(&state.pool)
        .await?;
    Ok(stats)
}

/// How long handled webhook events are kept. Stripe sends an event again
/// for up to 3 days.
const STRIPE_EVENT_DAYS: i32 = 35;

/// A trial still not billed this long after it ended is logged as an error:
/// it keeps Scale's limits until billing works (wrong prices in Stripe, say).
const STUCK_TRIAL: TimeDelta = TimeDelta::hours(1);

/// A pass over one account only (for tests, which share a database).
pub async fn run_for_account(state: &AppState, account_id: &str) -> Result<PassStats, sqlx::Error> {
    run(state, Some(account_id)).await
}

async fn run(state: &AppState, only: Option<&str>) -> Result<PassStats, sqlx::Error> {
    let mut stats = PassStats::default();
    // A suspended account isn't billed; its trial ends once it is active again.
    let trials: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, trial_ends_at FROM accounts WHERE plan = 'trial' AND status = 'active' AND trial_ends_at <= NOW() \
           AND ($2::text IS NULL OR id = $2) ORDER BY trial_ends_at LIMIT $1",
    )
    .bind(BATCH_SIZE)
    .bind(only)
    .fetch_all(&state.pool)
    .await?;
    let overdue: Vec<String> = if state.billing.is_some() {
        sqlx::query_scalar(
            "SELECT account_id FROM account_billing WHERE payment_due_by <= NOW() \
               AND ($2::text IS NULL OR account_id = $2) ORDER BY payment_due_by LIMIT $1",
        )
        .bind(BATCH_SIZE)
        .bind(only)
        .fetch_all(&state.pool)
        .await?
    } else {
        Vec::new()
    };
    let work = trials.iter().map(|(id, ends)| (id, Some(*ends))).chain(overdue.iter().map(|id| (id, None)));
    for (account_id, trial_ended) in work {
        let result =
            if trial_ended.is_some() { end_trial(state, account_id).await } else { end_overdue(state, account_id).await };
        match result {
            Ok(outcome) => {
                match outcome {
                    Outcome::Billed(_) => stats.billed += 1,
                    Outcome::Declined(_) => stats.declined += 1,
                    Outcome::TrialToFree => stats.trials_to_free += 1,
                    Outcome::OverdueToFree => stats.overdue_to_free += 1,
                    Outcome::Skipped | Outcome::Waiting => {}
                }
                if !matches!(outcome, Outcome::Skipped | Outcome::Waiting) {
                    state.auth.forget_account(account_id);
                }
            }
            Err(e) => {
                stats.failed += 1;
                match trial_ended {
                    Some(ended) if Utc::now() - ended > STUCK_TRIAL => tracing::error!(
                        account = %account_id,
                        error = %e,
                        trial_ended = %ended.to_rfc3339(),
                        "billing: trial still not billed, so it keeps Scale's limits; left for the next pass"
                    ),
                    _ => tracing::warn!(account = %account_id, error = %e, "billing: left for the next pass"),
                }
            }
        }
    }
    Ok(stats)
}

#[derive(Debug, sqlx::FromRow)]
struct EndingTrial {
    trial_started_at: Option<DateTime<Utc>>,
    trial_ends_at: DateTime<Utc>,
    stripe_customer_id: Option<String>,
    payment_method_id: Option<String>,
}

async fn end_trial(state: &AppState, account_id: &str) -> Result<Outcome, BillingError> {
    // The plan is picked from the traffic in the database: write out the
    // seconds still held in memory first.
    state.traffic.flush(&state.pool).await?;
    let mut tx = state.pool.begin().await?;
    // Locked for the whole of it, so two instances never bill one trial.
    let trial: Option<EndingTrial> = sqlx::query_as(
        "SELECT a.trial_started_at, a.trial_ends_at, b.stripe_customer_id, b.payment_method_id \
         FROM accounts a LEFT JOIN account_billing b ON b.account_id = a.id \
         WHERE a.id = $1 AND a.plan = 'trial' AND a.status = 'active' AND a.trial_ends_at <= NOW() \
         FOR NO KEY UPDATE OF a SKIP LOCKED",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(trial) = trial else { return Ok(Outcome::Skipped) };
    let (Some(customer), Some(_card)) = (trial.stripe_customer_id, trial.payment_method_id) else {
        accounts::set_plan(&mut *tx, account_id, Plan::Free, false).await?;
        tx.commit().await?;
        tracing::info!(account = account_id, "trial from before trials needed a card ended; moved to free");
        return Ok(Outcome::TrialToFree);
    };
    let Some(billing) = state.billing.as_deref() else {
        tracing::warn!(account = account_id, "trial with a card ended, but billing is not configured; waiting");
        return Ok(Outcome::Waiting);
    };

    let ends = trial.trial_ends_at;
    let starts = trial.trial_started_at.unwrap_or(ends - TimeDelta::days(TRIAL_DAYS));
    let traffic = traffic::summary(&state.pool, account_id, starts, ends).await?;
    let plan = traffic::fitting_plan(&traffic);
    let key = format!("trial-end-{account_id}-{}-{plan}", ends.timestamp());
    let outcome = match subscribe_once(billing, &customer, plan, account_id, &key).await {
        Ok(sub) => {
            let plan = sub.plan.unwrap_or(plan);
            accounts::set_plan(&mut *tx, account_id, plan, false).await?;
            sqlx::query(
                "UPDATE account_billing SET billed_plan = $2, subscription_id = $3, billing_started_at = NOW(), \
                        payment_due_by = NULL, unpaid_invoice_id = NULL, updated_at = NOW() WHERE account_id = $1",
            )
            .bind(account_id)
            .bind(plan.as_str())
            .bind(&sub.id)
            .execute(&mut *tx)
            .await?;
            Outcome::Billed(plan)
        }
        Err(StripeError::Card(message)) => {
            accounts::set_plan(&mut *tx, account_id, plan, false).await?;
            sqlx::query(
                "UPDATE account_billing SET billed_plan = $2, subscription_id = NULL, \
                        payment_due_by = NOW() + make_interval(hours => $3), updated_at = NOW() WHERE account_id = $1",
            )
            .bind(account_id)
            .bind(plan.as_str())
            .bind(PAYMENT_DUE_HOURS)
            .execute(&mut *tx)
            .await?;
            tracing::info!(account = account_id, %plan, message, "first charge declined; payment due");
            Outcome::Declined(plan)
        }
        Err(e) => return Err(e.into()),
    };
    tx.commit().await?;
    tracing::info!(
        account = account_id,
        %plan,
        peak_actions_per_sec = traffic.peak_actions_per_sec(),
        held_back_on_starter = traffic.held_back(Plan::Starter),
        held_back_on_pro = traffic.held_back(Plan::Pro),
        "trial ended"
    );
    Ok(outcome)
}

async fn end_overdue(state: &AppState, account_id: &str) -> Result<Outcome, BillingError> {
    let Some(billing) = state.billing.as_deref() else { return Ok(Outcome::Waiting) };
    let mut tx = state.pool.begin().await?;
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT b.subscription_id FROM account_billing b JOIN accounts a ON a.id = b.account_id \
         WHERE b.account_id = $1 AND b.payment_due_by <= NOW() FOR NO KEY UPDATE OF a, b SKIP LOCKED",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((subscription,)) = row else { return Ok(Outcome::Skipped) };
    if let Some(subscription) = &subscription {
        billing.stripe.cancel_subscription(subscription).await?;
    }
    move_to_free(&mut tx, account_id).await?;
    tx.commit().await?;
    tracing::info!(account = account_id, "payment never came; moved to free");
    Ok(Outcome::OverdueToFree)
}

/// Check the Stripe prices once at startup, so a wrong price id shows in the
/// log before the first trial ends.
pub fn check_prices_in_background(billing: std::sync::Arc<Billing>) {
    tokio::spawn(async move {
        match billing.stripe.check_prices().await {
            Ok(()) => tracing::info!("Stripe prices match the plans"),
            Err(e) => tracing::error!(error = %e, "Stripe prices are wrong: trials that end will not be billed"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_tokens_are_checked_before_any_query() {
        assert!(is_card_token("0123456789abcdef0123456789abcdef"));
        assert!(!is_card_token("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_card_token("0123456789abcdef"));
        assert!(!is_card_token("../../../../etc/passwd0123456789ab"));
    }

    #[test]
    fn pages_escape_what_they_show() {
        assert_eq!(escape("<a href=\"x\">&</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
        assert_eq!(price_list(), "Starter $19, Pro $97 or Scale $247 a month");
    }
}
