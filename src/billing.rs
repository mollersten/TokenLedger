//! The account lifecycle, billed through Stripe ([`crate::stripe`]):
//!
//! 1. **Card.** A free account that outgrows its 5 actions a minute gets a
//!    one-time 24 h grace period (see [`crate::auth`]) and an email. Every
//!    response during it, and every refusal after it, carries the account's
//!    card link (`X-Card-Url`, `/billing/card/<card_token>`): a Stripe
//!    Checkout page that saves a card and charges nothing.
//! 2. **Trial.** Stripe's `checkout.session.completed` webhook stores the card
//!    and starts a [`TRIAL_DAYS`] trial at Scale's limits, in Flex mode. This
//!    is the only way a trial starts, so every trial has a card. One trial per
//!    account: a free account that already had one goes straight to step 4,
//!    matched on its last [`TRIAL_DAYS`] days of traffic.
//! 3. **Quote (day 5).** 48 hours before the trial ends, [`run_once`] matches
//!    the trial's hours to a plan ([`traffic::trial_match`]: the 95th
//!    percentile hour against each plan's hourly line), stores it in
//!    `pending_plan` and emails it, in one transaction. Later traffic never
//!    raises it. On the account page the owner can cap the account at a lower
//!    plan instead, in Hard Cap mode.
//! 4. **Plan (day 7).** When the trial ends the account is subscribed at that
//!    plan, charging the first month at once. Until then an expired trial
//!    keeps Scale's limits. A trial from before trials needed a card moves to
//!    free.
//! 5. **Billing periods (Flex mode).** An hour above the plan's hourly line is
//!    an overflow hour. On the 10th in a billing period the owner is emailed,
//!    and 72 hours later the subscription moves up a plan (no proration: the
//!    next invoice is at the new price) unless they declined, which turns on
//!    Hard Cap mode from the next renewal. One step per period. At each
//!    renewal (`invoice.paid`), a period with fewer than 10 hours above the
//!    line of the plan below gets an email offering to drop to it (the price
//!    changes now, the limits at the renewal) or to mute such offers for 90
//!    days. A Scale account that runs above its line for 10 hours in a period
//!    is reported to the operator as an Enterprise lead.
//! 6. **Failed payments.** If a charge fails, the account keeps its plan for
//!    [`PAYMENT_DUE_HOURS`]: responses carry the card link and
//!    `X-Payment-Due-By`, and the next card given is charged at once. If none
//!    works in time, the account moves to free and its subscription is
//!    cancelled.
//!
//! The owner sees and changes all of it on the account page,
//! `/billing/account/<card_token>` (see [`crate::account_page`]), which the
//! emails link to. Test accounts (`sl_test_` keys) are never billed, emailed
//! or moved between plans.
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
    accounts::{self, Mode, Plan, TRIAL_DAYS, price_list},
    auth::UPGRADE_NOTICE,
    email,
    stripe::{self, Period, Stripe, StripeConfig, StripeError, Subscription},
    traffic,
};

/// Overflow hours in a billing period that move a Flex account up a plan, and
/// (above the line of the plan below) that keep it from being offered a drop.
pub const OVERFLOW_HOURS: i64 = 10;
/// How long "mute" stops the offers to drop a plan.
pub const DOWNGRADE_MUTE_DAYS: i32 = 90;
/// The trial's quote goes out this long before the trial ends.
pub const QUOTE_NOTICE: TimeDelta = TimeDelta::hours(48);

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
    /// Checkout's return pages: `https://strictledger-api.fly.dev`.
    pub public_url: String,
    pub stripe: StripeConfig,
    /// Who gets the Enterprise alerts (`OPERATOR_EMAIL`); none without it.
    pub operator_email: Option<String>,
    /// Whether emails reach their owners (`RESEND_API_KEY` is set). Without
    /// them no account is moved up a plan, as its owner couldn't be told.
    pub emails: bool,
}

pub struct Billing {
    public_url: String,
    pub stripe: Stripe,
    pub operator_email: Option<String>,
    pub emails: bool,
}

impl Billing {
    pub fn new(config: BillingConfig) -> Self {
        Self {
            public_url: config.public_url.trim_end_matches('/').to_owned(),
            stripe: Stripe::new(config.stripe),
            operator_email: config.operator_email,
            emails: config.emails,
        }
    }

    /// The page where the account's owner gives a card.
    pub fn card_url(&self, card_token: &str) -> String {
        format!("{}/billing/card/{card_token}", self.public_url)
    }

    /// The account page: plan, mode, traffic, and the owner's choices.
    pub fn account_url(&self, card_token: &str) -> String {
        format!("{}/billing/account/{card_token}", self.public_url)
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
        .merge(crate::account_page::routes())
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

pub(crate) fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A small HTML page. `paragraphs` are HTML: escape anything not written here.
fn page(status: StatusCode, title: &str, paragraphs: &[String]) -> Response {
    let body: String = paragraphs.iter().map(|p| format!("<p>{p}</p>")).collect();
    html_page(status, title, &body)
}

/// A page around `body` (HTML). The token in its URL is the only key to it,
/// so it is never cached, indexed, or sent on as a referrer.
pub(crate) fn html_page(status: StatusCode, title: &str, body: &str) -> Response {
    let title = escape(title);
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <title>{title} · StrictLedger</title><style>\
         body{{font:16px/1.55 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#1b1b1b;background:#fff}}\
         button{{font:inherit;padding:.4rem .9rem;margin:.2rem .4rem .2rem 0;border-radius:6px;border:1px solid #888;background:#f4f4f4;cursor:pointer}}\
         form{{display:inline}} .note{{padding:.6rem .9rem;border-radius:6px;background:#eef5ff}} .muted{{color:#777}}\
         svg{{width:100%;height:auto;border:1px solid #ddd;border-radius:6px}}\
         @media (prefers-color-scheme:dark){{body{{color:#e8e8e8;background:#141414}}a{{color:#8ab4ff}}\
         button{{background:#262626;color:#e8e8e8}} .note{{background:#1d2a3a}} svg{{border-color:#333}}}}\
         </style></head><body><h1>{title}</h1>{body}</body></html>"
    );
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::HeaderName::from_static("x-robots-tag"), "noindex"),
        ],
        Html(html),
    )
        .into_response()
}

pub(crate) fn date(t: DateTime<Utc>) -> String {
    t.format("%B %-d, %Y at %H:%M UTC").to_string()
}

pub(crate) fn link(url: &str) -> String {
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
pub(crate) fn is_card_token(token: &str) -> bool {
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
        // The token is the only key: never cached, never sent on.
        Ok(url) => (
            [(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")],
            Redirect::to(&url),
        )
            .into_response(),
        Err(e) => try_again(&e),
    }
}

/// What the Checkout page says above its button.
fn checkout_message(account: &CardAccount) -> String {
    match (account.plan, account.trial_started_at, account.card_added_at) {
        (Plan::Free, None, _) => format!(
            "Nothing is charged today. Saving your card starts a {TRIAL_DAYS}-day free trial of the Scale plan. \
             Two days before it ends we email you the plan your traffic fits ({}), which is what you're then \
             billed monthly; you can pick a lower one instead.",
            price_list()
        ),
        (Plan::Free, Some(_), _) => format!(
            "You've had your free trial, so saving your card moves your account to the plan your last \
             {TRIAL_DAYS} days of traffic fit, billed monthly from today: {}.",
            price_list()
        ),
        (_, _, Some(_)) => "This card replaces the one on file and pays for your StrictLedger plan from now on.".to_owned(),
        _ => "This card pays for your StrictLedger plan from now on.".to_owned(),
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
                     trial of the Scale plan. Nothing is charged before the trial ends, and two days before then \
                     we email you the plan your traffic fits. Follow your traffic on your account page: {}",
                    link(&billing.account_url(&token))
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
                     before then. Two days before, we email you the plan your traffic fits ({}), which you're then \
                     billed monthly. Your account page: {}",
                    until(trial_ends_at),
                    price_list(),
                    link(&billing.account_url(&token))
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
        "invoice.paid" => invoice_paid(&mut tx, pool, billing, object).await?,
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
                store_subscription(&mut *conn, account_id, sub.plan.unwrap_or(plan), &sub).await?;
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

/// Store a new subscription (or one found running) as the account's, billed
/// at `plan`.
async fn store_subscription(
    conn: &mut PgConnection,
    account_id: &str,
    plan: Plan,
    sub: &Subscription,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE account_billing SET subscription_id = $2, billed_plan = $3, subscription_item_id = $4, \
                period_start = $5, period_end = $6, billing_started_at = NOW(), updated_at = NOW() \
         WHERE account_id = $1",
    )
    .bind(account_id)
    .bind(&sub.id)
    .bind(plan.as_str())
    .bind(&sub.item_id)
    .bind(sub.period.map(|p| p.start))
    .bind(sub.period.map(|p| p.end))
    .execute(conn)
    .await
    .map(|_| ())
}

/// An invoice was paid: clear a payment that was due, and when it is the
/// renewal into a new billing period, move the account into it (see
/// [`new_period`]).
async fn invoice_paid(
    conn: &mut PgConnection,
    pool: &PgPool,
    billing: &Billing,
    invoice: &Value,
) -> Result<Option<String>, BillingError> {
    let (Some(customer), Some(id)) = (invoice["customer"].as_str(), invoice["id"].as_str()) else { return Ok(None) };
    let cleared: Option<String> = sqlx::query_scalar(
        "UPDATE account_billing SET payment_due_by = NULL, unpaid_invoice_id = NULL, updated_at = NOW() \
         WHERE stripe_customer_id = $1 AND subscription_id IS NOT NULL AND payment_due_by IS NOT NULL \
           AND (unpaid_invoice_id IS NULL OR unpaid_invoice_id = $2) \
         RETURNING account_id",
    )
    .bind(customer)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    // The subscription it paid for (on `parent` in this API version).
    let paid_for = invoice["parent"]["subscription_details"]["subscription"]
        .as_str()
        .or(invoice["subscription"].as_str());
    let row: Option<CycleRow> = sqlx::query_as(&format!(
        "{CYCLE_SELECT} WHERE b.stripe_customer_id = $1 AND b.subscription_id IS NOT NULL \
           AND a.live_account_id IS NULL FOR NO KEY UPDATE OF a, b"
    ))
    .bind(customer)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row.filter(|row| paid_for.is_none_or(|sub| row.subscription_id.as_deref() == Some(sub))) else {
        return Ok(cleared);
    };
    // Where the subscription is now, from Stripe: events come late and out
    // of order, so the invoice's own period may be an old one.
    let sub = billing.stripe.get_subscription(row.subscription_id.as_deref().unwrap_or_default()).await?;
    let Some(period) = sub.period else { return Ok(cleared) };
    if row.period_start.is_some_and(|start| period.start <= start) {
        return Ok(cleared);
    }
    new_period(conn, pool, billing, &row, &sub, period).await?;
    Ok(Some(row.id))
}

/// An account's billing-cycle state.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct CycleRow {
    pub id: String,
    pub card_token: String,
    pub plan: Plan,
    pub mode: Mode,
    pub pending_plan: Option<Plan>,
    pub pending_plan_at: Option<DateTime<Utc>>,
    pub upgrade_notice_at: Option<DateTime<Utc>>,
    pub upgrade_declined: bool,
    pub upgrade_applied_period: Option<DateTime<Utc>>,
    pub downgrade_muted_until: Option<DateTime<Utc>>,
    pub hard_cap_from: Option<DateTime<Utc>>,
    pub billed_plan: Option<Plan>,
    pub subscription_id: Option<String>,
    pub subscription_item_id: Option<String>,
    pub period_start: Option<DateTime<Utc>>,
    pub payment_due_by: Option<DateTime<Utc>>,
}

pub(crate) const CYCLE_SELECT: &str = "SELECT a.id, a.card_token, a.plan, a.mode, a.pending_plan, \
        a.pending_plan_at, a.upgrade_notice_at, a.upgrade_declined, a.upgrade_applied_period, \
        a.downgrade_muted_until, a.hard_cap_from, b.billed_plan, b.subscription_id, b.subscription_item_id, \
        b.period_start, b.payment_due_by \
     FROM accounts a JOIN account_billing b ON b.account_id = a.id";

/// The renewal into a new billing period, in the webhook's transaction:
/// 1. store the period;
/// 2. a declined upgrade's Hard Cap mode starts;
/// 3. a plan change that was waiting for the renewal (a drop) takes effect;
/// 4. the plan billed for the new period is the subscription's price;
/// 5. a finished upgrade notice (declined, or moot in Hard Cap mode) is
///    cleared, so the new period can have its own step; one still running its
///    72 hours carries on, and applies to the following renewal;
/// 6. a quiet finished period gets the offer to drop a plan.
async fn new_period(
    conn: &mut PgConnection,
    pool: &PgPool,
    billing: &Billing,
    row: &CycleRow,
    sub: &Subscription,
    period: Period,
) -> Result<(), BillingError> {
    sqlx::query(
        "UPDATE account_billing SET period_start = $2, period_end = $3, \
                subscription_item_id = COALESCE($4, subscription_item_id), \
                billed_plan = COALESCE($5, billed_plan), updated_at = NOW() \
         WHERE account_id = $1",
    )
    .bind(&row.id)
    .bind(period.start)
    .bind(period.end)
    .bind(&sub.item_id)
    .bind(sub.plan.map(Plan::as_str))
    .execute(&mut *conn)
    .await?;
    let mut mode = row.mode;
    if row.hard_cap_from.is_some_and(|from| from <= period.start) {
        mode = Mode::HardCap;
        accounts::set_mode(&mut *conn, &row.id, Mode::HardCap).await?;
        tracing::info!(account = row.id, "declined upgrade: Hard Cap mode from this period");
    }
    if let (Some(plan), Some(at)) = (row.pending_plan, row.pending_plan_at)
        && at <= period.start
        && row.plan != Plan::Trial
    {
        accounts::set_plan(&mut *conn, &row.id, plan, false).await?;
        tracing::info!(account = row.id, from = %row.plan, to = %plan, "plan change took effect at the renewal");
    }
    let notice_done = row.upgrade_declined || mode == Mode::HardCap;
    sqlx::query(
        "UPDATE accounts SET \
           pending_plan = CASE WHEN pending_plan_at <= $2 THEN NULL ELSE pending_plan END, \
           pending_plan_at = CASE WHEN pending_plan_at <= $2 THEN NULL ELSE pending_plan_at END, \
           upgrade_notice_at = CASE WHEN $3 THEN NULL ELSE upgrade_notice_at END, \
           upgrade_declined = CASE WHEN $3 THEN FALSE ELSE upgrade_declined END, \
           updated_at = NOW() \
         WHERE id = $1 AND plan <> 'trial'",
    )
    .bind(&row.id)
    .bind(period.start)
    .bind(notice_done)
    .execute(&mut *conn)
    .await?;

    // The offer to drop a plan, judged on the period that just finished at
    // the plan billed for it.
    let (Some(finished_start), Some(billed)) = (row.period_start, row.billed_plan) else { return Ok(()) };
    let had_upgrade = row.upgrade_notice_at.is_some() || row.upgrade_applied_period == Some(finished_start);
    let muted = row.downgrade_muted_until.is_some_and(|until| until > Utc::now());
    let Some(lower) = billed.previous() else { return Ok(()) };
    if mode != Mode::Flex || had_upgrade || muted || row.pending_plan.is_some() || row.payment_due_by.is_some() {
        return Ok(());
    }
    let line = lower.limits().map_or(0, |l| l.hourly_line);
    let over = traffic::overflow_hours(pool, &row.id, finished_start, period.start, line).await?;
    if over < OVERFLOW_HOURS {
        email::queue_downgrade_prompt(conn, &row.id, billed, lower, period.end, billing, &row.card_token, period.start)
            .await?;
        tracing::info!(account = row.id, from = %billed, to = %lower, hours_over = over, "offered a lower plan");
    }
    Ok(())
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
    clear_cycle(&mut *conn, account_id).await?;
    sqlx::query(
        "UPDATE account_billing SET billed_plan = NULL, subscription_id = NULL, subscription_item_id = NULL, \
                period_start = NULL, period_end = NULL, payment_due_by = NULL, unpaid_invoice_id = NULL, \
                updated_at = NOW() WHERE account_id = $1",
    )
    .bind(account_id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Forget an account's billing-cycle state: scheduled changes, notices and
/// mutes. Its mode stays.
async fn clear_cycle(conn: &mut PgConnection, account_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE accounts SET pending_plan = NULL, pending_plan_at = NULL, upgrade_notice_at = NULL, \
                upgrade_declined = FALSE, upgrade_applied_period = NULL, hard_cap_from = NULL, updated_at = NOW() \
         WHERE id = $1",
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
    pub subscription_item_id: Option<String>,
    /// The current billing period.
    pub period_start: Option<DateTime<Utc>>,
    pub period_end: Option<DateTime<Utc>>,
}

pub async fn account_billing(pool: &PgPool, account_id: &str) -> Result<Option<AccountBilling>, sqlx::Error> {
    sqlx::query_as(
        "SELECT stripe_customer_id, payment_method_id, card_added_at, email, billed_plan, subscription_id, \
                billing_started_at, payment_due_by, unpaid_invoice_id, subscription_item_id, period_start, period_end \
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
    /// Trials whose plan was quoted (48 hours before they end).
    pub quoted: usize,
    /// Flex accounts emailed that they move up a plan in 72 hours.
    pub upgrade_notices: usize,
    /// Flex accounts moved up a plan.
    pub upgraded: usize,
    /// Upgrade notices withdrawn because their email couldn't be delivered.
    pub notices_withdrawn: usize,
    /// Enterprise leads reported to the operator.
    pub enterprise_alerts: usize,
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
    // Every step below reads the traffic in the database: write out what is
    // still held in memory first.
    if let Err(e) = state.traffic.flush(&state.pool).await {
        tracing::warn!(error = %e, "billing: traffic flush failed; using what is stored");
    }
    if let Some(billing) = state.billing.as_deref() {
        cycle_pass(state, billing, only, &mut stats).await?;
    }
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
    /// The plan quoted 48 hours before the end (or picked lower since).
    pending_plan: Option<Plan>,
    stripe_customer_id: Option<String>,
    payment_method_id: Option<String>,
}

async fn end_trial(state: &AppState, account_id: &str) -> Result<Outcome, BillingError> {
    let mut tx = state.pool.begin().await?;
    // Locked for the whole of it, so two instances never bill one trial.
    let trial: Option<EndingTrial> = sqlx::query_as(
        "SELECT a.trial_started_at, a.trial_ends_at, a.pending_plan, b.stripe_customer_id, b.payment_method_id \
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
    // The quoted plan; without one (the quote step didn't run, or a free
    // account that had its trial gave a card), the plan its traffic matches.
    let (plan, p95) = match trial.pending_plan {
        Some(plan) => (plan, None),
        None => {
            let matched = traffic::match_between(&state.pool, account_id, starts, ends).await?;
            (matched.plan, Some(matched.p95))
        }
    };
    let key = format!("trial-end-{account_id}-{}-{plan}", ends.timestamp());
    let outcome = match subscribe_once(billing, &customer, plan, account_id, &key).await {
        Ok(sub) => {
            let plan = sub.plan.unwrap_or(plan);
            accounts::set_plan(&mut *tx, account_id, plan, false).await?;
            clear_cycle(&mut tx, account_id).await?;
            store_subscription(&mut tx, account_id, plan, &sub).await?;
            sqlx::query(
                "UPDATE account_billing SET payment_due_by = NULL, unpaid_invoice_id = NULL, updated_at = NOW() \
                 WHERE account_id = $1",
            )
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
            Outcome::Billed(plan)
        }
        Err(StripeError::Card(message)) => {
            accounts::set_plan(&mut *tx, account_id, plan, false).await?;
            clear_cycle(&mut tx, account_id).await?;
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
    tracing::info!(account = account_id, %plan, quoted = trial.pending_plan.is_some(), ?p95, "trial ended");
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Quotes, upgrades and Enterprise leads
// ---------------------------------------------------------------------------

/// The steps of a pass that look at traffic: trial quotes, upgrade notices,
/// upgrades whose notice has run, and Enterprise alerts.
async fn cycle_pass(
    state: &AppState,
    billing: &Billing,
    only: Option<&str>,
    stats: &mut PassStats,
) -> Result<(), sqlx::Error> {
    let pool = &state.pool;
    let mut count = |result: Result<bool, BillingError>, done: &mut usize, account: &str, what: &str| match result {
        Ok(true) => {
            *done += 1;
            state.auth.forget_account(account);
        }
        Ok(false) => {}
        Err(e) => {
            stats.failed += 1;
            tracing::warn!(account, error = %e, what, "billing: left for the next pass");
        }
    };

    // Trials 48 hours from their end, not yet quoted.
    let quotes: Vec<String> = sqlx::query_scalar(
        "SELECT a.id FROM accounts a JOIN account_billing b ON b.account_id = a.id \
         WHERE a.plan = 'trial' AND a.status = 'active' AND a.live_account_id IS NULL AND a.pending_plan IS NULL \
           AND b.payment_method_id IS NOT NULL AND a.trial_ends_at > NOW() \
           AND a.trial_ends_at - make_interval(secs => $2) <= NOW() \
           AND ($3::text IS NULL OR a.id = $3) ORDER BY a.trial_ends_at LIMIT $1",
    )
    .bind(BATCH_SIZE)
    .bind(QUOTE_NOTICE.num_seconds() as f64)
    .bind(only)
    .fetch_all(pool)
    .await?;
    let mut quoted = 0;
    for account in &quotes {
        count(quote_trial(pool, billing, account).await, &mut quoted, account, "trial quote");
    }

    // Flex accounts below Scale with their 10th overflow hour this period,
    // and no upgrade step yet this period. Only when their owner can be
    // emailed: a price never goes up without a notice.
    let due: Vec<(String, i64)> = if !billing.emails {
        Vec::new()
    } else {
        sqlx::query_as(
        "SELECT a.id, COUNT(*) FROM accounts a \
         JOIN account_billing b ON b.account_id = a.id \
         JOIN account_traffic_hourly t ON t.account_id = a.id \
           AND t.hour_start >= date_trunc('hour', b.period_start) AND t.actions > a.hourly_line \
         WHERE a.plan IN ('basic', 'startup') AND a.mode = 'flex' AND a.status = 'active' \
           AND a.live_account_id IS NULL AND a.upgrade_notice_at IS NULL AND a.pending_plan IS NULL \
           AND a.hard_cap_from IS NULL AND b.subscription_id IS NOT NULL AND b.payment_due_by IS NULL \
           AND (a.upgrade_applied_period IS NULL OR a.upgrade_applied_period < b.period_start) \
           AND COALESCE(NULLIF(b.email, ''), NULLIF(a.owner_email, '')) IS NOT NULL \
           AND ($3::text IS NULL OR a.id = $3) \
         GROUP BY a.id HAVING COUNT(*) >= $2 LIMIT $1",
        )
        .bind(BATCH_SIZE)
        .bind(OVERFLOW_HOURS)
        .bind(only)
        .fetch_all(pool)
        .await?
    };
    let mut notices = 0;
    for (account, hours) in &due {
        count(notice_upgrade(pool, billing, account, *hours).await, &mut notices, account, "upgrade notice");
    }

    // Notices whose email can't reach the owner (it was given up on, or
    // emails were turned off) are withdrawn: the plan stays, and the next
    // period may notice again.
    let withdrawn: Vec<String> = sqlx::query_scalar(&format!(
        "UPDATE accounts a SET upgrade_notice_at = NULL, updated_at = NOW() \
         WHERE a.upgrade_notice_at IS NOT NULL AND NOT a.upgrade_declined AND a.live_account_id IS NULL \
           AND ($1::text IS NULL OR a.id = $1) \
           AND NOT EXISTS (SELECT 1 FROM outbox_emails o WHERE o.dedupe_key = {NOTICE_KEY} \
                           AND (o.sent_at IS NULL AND o.attempts < $2 OR o.sent_at IS NOT NULL AND o.last_error IS NULL)) \
         RETURNING a.id"
    ))
    .bind(only)
    .bind(email::MAX_ATTEMPTS)
    .fetch_all(pool)
    .await?;
    for account in &withdrawn {
        tracing::warn!(account, "upgrade notice withdrawn: its email couldn't be delivered");
        state.auth.forget_account(account);
    }
    stats.notices_withdrawn += withdrawn.len();

    // Notices whose 72 hours have run since their email went out, not
    // declined.
    let ripe: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT a.id FROM accounts a JOIN account_billing b ON b.account_id = a.id \
         WHERE a.upgrade_notice_at <= NOW() - make_interval(secs => $2) AND NOT a.upgrade_declined \
           AND a.plan IN ('basic', 'startup') AND a.mode = 'flex' AND a.status = 'active' \
           AND a.live_account_id IS NULL AND b.subscription_id IS NOT NULL AND {NOTICE_DELIVERED} \
           AND ($3::text IS NULL OR a.id = $3) ORDER BY a.upgrade_notice_at LIMIT $1",
    ))
    .bind(BATCH_SIZE)
    .bind(UPGRADE_NOTICE.num_seconds() as f64)
    .bind(only)
    .fetch_all(pool)
    .await?;
    let mut upgraded = 0;
    for account in &ripe {
        count(apply_upgrade(pool, billing, account).await, &mut upgraded, account, "upgrade");
    }

    // Scale accounts with 10 hours above Scale's line this period, not yet
    // reported for it.
    let mut alerts = 0;
    if let Some(operator) = billing.operator_email.as_deref() {
        let leads: Vec<(String, String, i64, DateTime<Utc>)> = sqlx::query_as(
            "SELECT a.id, a.name, COUNT(*), b.period_start FROM accounts a \
             JOIN account_billing b ON b.account_id = a.id \
             JOIN account_traffic_hourly t ON t.account_id = a.id \
               AND t.hour_start >= date_trunc('hour', b.period_start) AND t.actions > a.hourly_line \
             WHERE a.plan = 'scale' AND a.live_account_id IS NULL AND b.period_start IS NOT NULL \
               AND NOT EXISTS (SELECT 1 FROM outbox_emails o WHERE o.dedupe_key = \
                     'enterprise:' || a.id || ':' || FLOOR(EXTRACT(EPOCH FROM b.period_start))::bigint) \
               AND ($3::text IS NULL OR a.id = $3) \
             GROUP BY a.id, a.name, b.period_start HAVING COUNT(*) >= $2 LIMIT $1",
        )
        .bind(BATCH_SIZE)
        .bind(OVERFLOW_HOURS)
        .bind(only)
        .fetch_all(pool)
        .await?;
        for (account, name, hours, period_start) in &leads {
            let mut conn = pool.acquire().await?;
            match email::queue_enterprise_alert(&mut conn, operator, account, name, *hours, *period_start).await {
                Ok(true) => {
                    alerts += 1;
                    tracing::info!(account, hours_over = hours, "Enterprise lead reported");
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(account, error = %e, "billing: Enterprise alert failed"),
            }
        }
    }
    stats.quoted += quoted;
    stats.upgrade_notices += notices;
    stats.upgraded += upgraded;
    stats.enterprise_alerts += alerts;
    Ok(())
}

/// Freeze a trial's plan 48 hours before it ends and email it, in one
/// transaction. Returns whether it was quoted now.
async fn quote_trial(pool: &PgPool, billing: &Billing, account_id: &str) -> Result<bool, BillingError> {
    let mut tx = pool.begin().await?;
    let row: Option<(DateTime<Utc>, Option<DateTime<Utc>>, String)> = sqlx::query_as(
        "SELECT trial_ends_at, trial_started_at, card_token FROM accounts \
         WHERE id = $1 AND plan = 'trial' AND pending_plan IS NULL AND trial_ends_at > NOW() \
         FOR NO KEY UPDATE SKIP LOCKED",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((ends, starts, card_token)) = row else { return Ok(false) };
    let starts = starts.unwrap_or(ends - TimeDelta::days(TRIAL_DAYS));
    let matched = traffic::trial_match(pool, account_id, starts, Utc::now()).await?;
    sqlx::query("UPDATE accounts SET pending_plan = $2, pending_plan_at = $3, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .bind(matched.plan.as_str())
        .bind(ends)
        .execute(&mut *tx)
        .await?;
    email::queue_trial_quote(&mut tx, account_id, matched.plan, matched.p95, ends, billing, &card_token).await?;
    tx.commit().await?;
    tracing::info!(account = account_id, plan = %matched.plan, p95 = matched.p95, "trial quoted");
    Ok(true)
}

/// The dedupe key of an account `a`'s upgrade notice email, in SQL (see
/// [`email::upgrade_notice_key`]): the notice is for the period in
/// `upgrade_applied_period`.
const NOTICE_KEY: &str = "('upgrade:' || a.id || ':' || FLOOR(EXTRACT(EPOCH FROM a.upgrade_applied_period))::bigint)";

/// Whether `a`'s upgrade notice email reached Resend at least the notice
/// period (`$2`, in seconds) ago. Logged-only emails don't count: a price
/// only goes up after its owner was told, and had the full 72 hours.
const NOTICE_DELIVERED: &str = "EXISTS (SELECT 1 FROM outbox_emails o \
     WHERE o.dedupe_key = ('upgrade:' || a.id || ':' || FLOOR(EXTRACT(EPOCH FROM a.upgrade_applied_period))::bigint) \
       AND o.sent_at <= NOW() - make_interval(secs => $2) AND o.last_error IS NULL)";

/// The 10th overflow hour: email the owner that the account moves up a plan
/// in 72 hours. Returns whether the notice went out now.
async fn notice_upgrade(pool: &PgPool, billing: &Billing, account_id: &str, hours: i64) -> Result<bool, BillingError> {
    let mut tx = pool.begin().await?;
    let row: Option<CycleRow> = sqlx::query_as(&format!(
        "{CYCLE_SELECT} WHERE a.id = $1 AND a.upgrade_notice_at IS NULL AND a.mode = 'flex' \
           AND a.plan IN ('basic', 'startup') AND b.period_start IS NOT NULL \
           AND (a.upgrade_applied_period IS NULL OR a.upgrade_applied_period < b.period_start) \
         FOR NO KEY UPDATE OF a SKIP LOCKED"
    ))
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(false) };
    let (Some(next), Some(period_start)) = (row.plan.next(), row.period_start) else { return Ok(false) };
    let now = Utc::now();
    sqlx::query(
        "UPDATE accounts SET upgrade_notice_at = $2, upgrade_declined = FALSE, upgrade_applied_period = $3, \
                updated_at = NOW() WHERE id = $1",
    )
    .bind(account_id)
    .bind(now)
    .bind(period_start)
    .execute(&mut *tx)
    .await?;
    email::queue_upgrade_notice(&mut tx, account_id, row.plan, next, hours, now + UPGRADE_NOTICE, billing, &row.card_token, period_start)
        .await?;
    tx.commit().await?;
    tracing::info!(account = account_id, from = %row.plan, to = %next, hours_over = hours, "upgrade notice sent");
    Ok(true)
}

/// An upgrade notice's 72 hours have run: move the subscription to the next
/// plan's price from its next invoice, and the account to its limits now.
async fn apply_upgrade(pool: &PgPool, billing: &Billing, account_id: &str) -> Result<bool, BillingError> {
    let mut tx = pool.begin().await?;
    let row: Option<CycleRow> = sqlx::query_as(&format!(
        "{CYCLE_SELECT} WHERE a.id = $1 AND a.upgrade_notice_at <= NOW() - make_interval(secs => $2) \
           AND NOT a.upgrade_declined AND a.mode = 'flex' AND a.plan IN ('basic', 'startup') \
           AND {NOTICE_DELIVERED} \
         FOR NO KEY UPDATE OF a SKIP LOCKED"
    ))
    .bind(account_id)
    .bind(UPGRADE_NOTICE.num_seconds() as f64)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(false) };
    let (Some(next), Some(sub), Some(item), Some(notice)) =
        (row.plan.next(), row.subscription_id.as_deref(), row.subscription_item_id.as_deref(), row.upgrade_notice_at)
    else {
        return Ok(false);
    };
    let key = format!("upgrade-{account_id}-{}-{next}", notice.timestamp());
    billing.stripe.change_subscription_price(sub, item, next, &key).await?;
    accounts::set_plan(&mut *tx, account_id, next, false).await?;
    sqlx::query(
        "UPDATE accounts SET upgrade_notice_at = NULL, upgrade_declined = FALSE, \
                upgrade_applied_period = (SELECT period_start FROM account_billing WHERE account_id = $1), \
                updated_at = NOW() WHERE id = $1",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(account = account_id, from = %row.plan, to = %next, "upgraded after its notice");
    Ok(true)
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
        assert_eq!(price_list(), "Basic $19, Startup $79 or Scale $349 a month");
    }
}
