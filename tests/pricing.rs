//! The pricing: per-minute limits in Flex and Hard Cap mode, the free plan's
//! one-time grace period, the trial's quote, the billing-cycle rules (the
//! 10-hour upgrade, decline, drop and mute), the account page, the email
//! outbox, and the developer sandbox staying outside all of it. Against a
//! fake Stripe and a fake Resend; local database only, like every test here.

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use backend::{
    accounts::{self, Mode, NewAccount, Plan},
    auth::{HEADER_CARD_URL, HEADER_PLAN_CHANGE_AT, HEADER_UPGRADE_TO},
    billing::{self, PassStats},
    email::{self, EmailConfig, Mailer, Paragraph},
    stripe,
};
use chrono::{DateTime, TimeDelta, Utc};
use common::{
    TestApp, TestResponse,
    fake_stripe::{FakeStripe, GOOD_CARD, OPERATOR_EMAIL, PUBLIC_URL, WEBHOOK_SECRET},
    unique_tenant,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const OWNER_EMAIL: &str = "owner@example.test";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn header<'a>(res: &'a TestResponse, name: &str) -> Option<&'a str> {
    res.headers.get(name).map(|v| v.to_str().unwrap())
}

async fn account(app: &TestApp) -> accounts::Account {
    accounts::get_account(&app.pool, &app.account_id).await.unwrap().unwrap()
}

async fn sql(app: &TestApp, query: &str) {
    sqlx::query(query).bind(&app.account_id).execute(&app.pool).await.unwrap();
}

/// The upgrade notice's email reached Resend `hours` ago (no mailer runs in
/// these tests, so it would otherwise wait in the outbox).
async fn notice_delivered(app: &TestApp, hours: i32) {
    let updated = sqlx::query(
        "UPDATE outbox_emails SET sent_at = NOW() - make_interval(hours => $2), last_error = NULL, attempts = 1 \
         WHERE account_id = $1 AND kind = 'upgrade_notice' AND sent_at IS NULL",
    )
    .bind(&app.account_id)
    .bind(hours)
    .execute(&app.pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(updated, 1, "one notice waiting to be sent");
}

/// A time on a whole second, as Stripe's periods are.
fn whole(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(t.timestamp(), 0).unwrap()
}

fn hour_of(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(t.timestamp().div_euclid(3600) * 3600, 0).unwrap()
}

/// The free plan's grace trigger counts the clock hour's actions: don't
/// start a test that seeds the hour just before it ends.
async fn away_from_the_hour_edge() {
    let into_hour = Utc::now().timestamp().rem_euclid(3600);
    if into_hour >= 3600 - 30 {
        tokio::time::sleep(Duration::from_secs((3600 - into_hour + 1) as u64)).await;
    }
}

/// Record `actions` actions for the current clock hour, as if counted
/// before this server started.
async fn hour_so_far(app: &TestApp, actions: i64) {
    sqlx::query("INSERT INTO account_hourly_usage (account_id, hour_start, request_count) VALUES ($1, $2, $3)")
        .bind(&app.account_id)
        .bind(hour_of(Utc::now()))
        .bind(actions)
        .execute(&app.pool)
        .await
        .unwrap();
}

/// Write `hours` hours of `actions` actions each into the traffic history,
/// starting at the hour of `from`.
async fn traffic(app: &TestApp, from: DateTime<Utc>, hours: i32, actions: f64) {
    sqlx::query(
        "INSERT INTO account_traffic_hourly (account_id, hour_start, actions, peak_actions_per_sec) \
         SELECT $1, $2 + make_interval(hours => h), $4, $4 / 3600 FROM generate_series(0, $3 - 1) AS h \
         ON CONFLICT (account_id, hour_start) DO UPDATE SET actions = EXCLUDED.actions",
    )
    .bind(&app.account_id)
    .bind(hour_of(from))
    .bind(hours)
    .bind(actions)
    .execute(&app.pool)
    .await
    .unwrap();
}

#[derive(Debug, sqlx::FromRow)]
struct Email {
    kind: String,
    to_address: String,
    subject: String,
    text_body: String,
}

async fn emails(pool: &sqlx::PgPool, account_id: &str) -> Vec<Email> {
    sqlx::query_as("SELECT kind, to_address, subject, text_body FROM outbox_emails WHERE account_id = $1 ORDER BY id")
        .bind(account_id)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn pass(app: &TestApp) -> PassStats {
    billing::run_for_account(&app.state, &app.account_id).await.unwrap()
}

async fn billing_of(app: &TestApp) -> billing::AccountBilling {
    billing::account_billing(&app.pool, &app.account_id).await.unwrap().unwrap()
}

/// A request from a browser (no API key), with the raw answer.
async fn browse(app: &TestApp, method: Method, path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
    let response = app.api.router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    (status, headers, body)
}

async fn page(app: &TestApp) -> (StatusCode, String) {
    let (status, _, body) = browse(app, Method::GET, &format!("/billing/account/{}", account(app).await.card_token)).await;
    (status, body)
}

/// Press a button on the account page.
async fn press(app: &TestApp, action: &str) -> (StatusCode, String) {
    let token = account(app).await.card_token;
    let (status, _, body) = browse(app, Method::POST, &format!("/billing/account/{token}/{action}")).await;
    (status, body)
}

async fn webhook(app: &TestApp, event: &Value) -> StatusCode {
    let body = event.to_string();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/billing/stripe/webhook")
        .header("stripe-signature", stripe::sign_webhook(WEBHOOK_SECRET, body.as_bytes(), Utc::now().timestamp()))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    app.api.router.clone().oneshot(request).await.unwrap().status()
}

fn event(kind: &str, object: Value) -> Value {
    json!({ "id": format!("evt_{}", Uuid::new_v4().simple()), "type": kind, "data": { "object": object } })
}

/// A free account whose owner email is known.
fn owned_free() -> NewAccount {
    let mut account = NewAccount::free("pricing test");
    account.owner_email = Some(OWNER_EMAIL.to_owned());
    account
}

/// A free account that gave a card and is on its trial: its Checkout email
/// is the owner's.
async fn on_trial(fake: &FakeStripe) -> (TestApp, String) {
    on_trial_with(fake, fake.billing()).await
}

async fn on_trial_with(fake: &FakeStripe, billing: backend::billing::Billing) -> (TestApp, String) {
    let app = TestApp::spawn_with_billing(NewAccount::free("pricing test"), billing).await;
    let token = account(&app).await.card_token;
    let (status, _, _) = browse(&app, Method::GET, &format!("/billing/card/{token}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let customer = billing_of(&app).await.stripe_customer_id.unwrap();
    let setup = format!("seti_{}", Uuid::new_v4().simple());
    fake.saves(&setup, GOOD_CARD);
    let saved = event(
        "checkout.session.completed",
        json!({ "id": "cs_test", "object": "checkout.session", "mode": "setup", "client_reference_id": app.account_id,
                "customer": customer, "setup_intent": setup, "metadata": { "account_id": app.account_id },
                "customer_details": { "email": OWNER_EMAIL } }),
    );
    assert_eq!(webhook(&app, &saved).await, StatusCode::OK);
    assert_eq!(account(&app).await.plan, Plan::Trial);
    (app, customer)
}

/// An account billed on `plan` (its trial quoted at it, then ended), in its
/// first billing period.
async fn billed_on(fake: &FakeStripe, plan: Plan) -> (TestApp, String) {
    billed_on_with(fake, plan, fake.billing()).await
}

async fn billed_on_with(fake: &FakeStripe, plan: Plan, billing: backend::billing::Billing) -> (TestApp, String) {
    let (app, customer) = on_trial_with(fake, billing).await;
    sqlx::query("UPDATE accounts SET pending_plan = $2, pending_plan_at = trial_ends_at WHERE id = $1")
        .bind(&app.account_id)
        .bind(plan.as_str())
        .execute(&app.pool)
        .await
        .unwrap();
    assert!(accounts::end_trial(&app.pool, &app.account_id).await.unwrap());
    assert_eq!(pass(&app).await.billed, 1);
    let a = account(&app).await;
    assert_eq!((a.plan, a.mode), (plan, Mode::Flex));
    (app, customer)
}

async fn subscription(app: &TestApp) -> String {
    billing_of(app).await.subscription_id.unwrap()
}

/// Put the subscription in the period `start`..`end`, in the fake Stripe
/// and as stored (as if it had always been there).
async fn set_period(app: &TestApp, fake: &FakeStripe, start: DateTime<Utc>, end: DateTime<Utc>) {
    let (start, end) = (whole(start), whole(end));
    fake.set_period(&subscription(app).await, start.timestamp(), end.timestamp());
    sqlx::query("UPDATE account_billing SET period_start = $2, period_end = $3 WHERE account_id = $1")
        .bind(&app.account_id)
        .bind(start)
        .bind(end)
        .execute(&app.pool)
        .await
        .unwrap();
}

/// The subscription renews into `start`..`end`: Stripe moves it there and
/// sends `invoice.paid`.
async fn renew(app: &TestApp, fake: &FakeStripe, customer: &str, start: DateTime<Utc>, end: DateTime<Utc>) {
    let sub = subscription(app).await;
    fake.set_period(&sub, whole(start).timestamp(), whole(end).timestamp());
    let invoice = json!({ "id": format!("in_renewal_{}", Uuid::new_v4().simple()), "customer": customer,
                          "parent": { "subscription_details": { "subscription": sub } } });
    assert_eq!(webhook(app, &event("invoice.paid", invoice)).await, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Limits, modes and the free plan's grace period
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_quick_burst_on_free_is_refused_without_using_up_the_grace_period() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(owned_free(), fake.billing()).await;
    away_from_the_hour_edge().await;
    let tenant = unique_tenant("cus_burst");
    let mut admitted = 0;
    let mut refused = Vec::new();
    for _ in 0..25 {
        let res = app.grant_raw(&tenant, 1).await;
        match res.status {
            StatusCode::OK => admitted += 1,
            StatusCode::TOO_MANY_REQUESTS => refused.push(res),
            other => panic!("unexpected {other}: {}", res.body),
        }
    }
    assert!((20..=21).contains(&admitted), "a burst of 20 (and one refill every 12 s): {admitted}");
    let first = &refused[0];
    assert_eq!(first.body["error"], "rate_limited");
    let retry: u64 = header(first, "retry-after").unwrap().parse().unwrap();
    assert!((1..=12).contains(&retry), "one action every 12 s: {retry}");
    let message = first.body["message"].as_str().unwrap();
    assert!(message.contains("limited to 5 actions (grants and charges) a minute, with bursts of up to 20"), "{message}");
    assert_eq!(account(&app).await.grace_ends_at, None, "fewer than 250 actions this hour: no grace period");
    assert!(emails(&app.pool, &app.account_id).await.is_empty());
}

#[tokio::test]
async fn a_busy_free_hour_starts_the_one_time_grace_period_and_emails_the_owner() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(owned_free(), fake.billing()).await;
    away_from_the_hour_edge().await;
    hour_so_far(&app, 240).await;
    let tenant = unique_tenant("cus_grace");

    // Past the burst the hour has 260 actions: refused, the grace period
    // starts instead, and its bucket starts full.
    for i in 0..30 {
        let res = app.grant_raw(&tenant, 1).await;
        assert_eq!(res.status, StatusCode::OK, "grant {i}: {}", res.body);
    }
    let a = account(&app).await;
    let ends = a.grace_ends_at.expect("grace period running");
    assert!((ends - Utc::now() - TimeDelta::hours(24)).num_seconds().abs() < 60);
    let res = app.grant_raw(&tenant, 1).await;
    let card_url = format!("{PUBLIC_URL}/billing/card/{}", a.card_token);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("trial"));
    assert_eq!(header(&res, HEADER_CARD_URL), Some(card_url.as_str()));
    let sent = emails(&app.pool, &app.account_id).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((sent[0].kind.as_str(), sent[0].to_address.as_str()), ("grace_started", OWNER_EMAIL));
    assert!(sent[0].text_body.contains("60 actions a minute"), "{}", sent[0].text_body);
    assert!(sent[0].text_body.contains(&card_url), "{}", sent[0].text_body);
    assert!(sent[0].text_body.contains("Basic") && sent[0].text_body.contains("$349"), "the tiers: {}", sent[0].text_body);

    // The grace bucket holds 60.
    let refusal = loop {
        let res = app.grant_raw(&tenant, 1).await;
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            break res;
        }
        assert_eq!(res.status, StatusCode::OK);
    };
    let message = refusal.body["message"].as_str().unwrap();
    assert!(message.contains("during its grace period is limited to 60 actions"), "{message}");

    // Once over, it never starts again, however busy the hour.
    sql(&app, "UPDATE accounts SET grace_ends_at = NOW() - INTERVAL '1 minute' WHERE id = $1").await;
    let ended = account(&app).await.grace_ends_at;
    let mut refused = false;
    for _ in 0..5 {
        if app.grant_raw(&tenant, 1).await.status == StatusCode::TOO_MANY_REQUESTS {
            refused = true;
            break;
        }
    }
    assert!(refused, "back on the free plan's limits");
    assert_eq!(account(&app).await.grace_ends_at, ended);
    assert_eq!(emails(&app.pool, &app.account_id).await.len(), 1);
}

#[tokio::test]
async fn reaching_the_free_hourly_line_starts_the_grace_period_without_a_refusal() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(owned_free(), fake.billing()).await;
    away_from_the_hour_edge().await;
    hour_so_far(&app, 295).await;
    let tenant = unique_tenant("cus_line");
    for _ in 0..4 {
        assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::OK);
    }
    assert_eq!(account(&app).await.grace_ends_at, None, "299 actions this hour");
    assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::OK);
    assert!(account(&app).await.grace_ends_at.is_some(), "the 300th action starts it");
    assert_eq!(emails(&app.pool, &app.account_id).await.len(), 1);
}

/// A Basic account with tiny limits: 3 in Hard Cap mode, 6 in Flex mode, both
/// refilling one a minute.
fn small_basic() -> NewAccount {
    let mut account = NewAccount::on_plan("pricing test", Plan::Basic);
    account.sustained_per_min = Some(1);
    account.burst_size = Some(3);
    account.flex_per_min = Some(1);
    account.flex_burst_size = Some(6);
    account
}

#[tokio::test]
async fn hard_cap_refuses_past_the_burst_and_flex_absorbs_up_to_its_ceiling() {
    let app = TestApp::spawn_full(small_basic(), Duration::ZERO).await;
    let tenant = unique_tenant("cus_modes");
    let res = app.patch("/v1/settings", json!({ "mode": "hard_cap" })).await;
    assert_eq!((res.status, res.body["mode"].clone()), (StatusCode::OK, json!("hard_cap")), "{}", res.body);

    for _ in 0..3 {
        assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::OK);
    }
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!((res.status, res.body["error"].clone()), (StatusCode::TOO_MANY_REQUESTS, json!("rate_limited")));
    let retry: u64 = header(&res, "retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    assert!(res.body["message"].as_str().unwrap().contains("in Hard Cap mode is limited to 1 actions"), "{}", res.body);

    // Refused, it can still switch; Flex has a bucket of its own, starting
    // full.
    let res = app.patch("/v1/settings", json!({ "mode": "flex" })).await;
    assert_eq!((res.status, res.body["mode"].clone()), (StatusCode::OK, json!("flex")), "{}", res.body);
    for _ in 0..6 {
        assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::OK);
    }
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(res.body["message"].as_str().unwrap().contains("at its Flex ceiling"), "{}", res.body);

    // Back to Hard Cap: its bucket is still spent.
    app.patch("/v1/settings", json!({ "mode": "hard_cap" })).await;
    assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_mode_is_a_setting_of_the_billed_plans_only() {
    let basic = TestApp::spawn_full(NewAccount::on_plan("pricing test", Plan::Basic), Duration::ZERO).await;
    assert_eq!(basic.get("/v1/settings").await.body["mode"], "flex", "Flex by default");
    let res = basic.patch("/v1/settings", json!({ "mode": "turbo" })).await;
    assert_eq!((res.status, res.body["error"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_settings")));

    let free = TestApp::spawn_full(NewAccount::free("pricing test"), Duration::ZERO).await;
    assert_eq!(free.get("/v1/settings").await.body["mode"], "hard_cap", "free is always capped");
    let res = free.patch("/v1/settings", json!({ "mode": "flex" })).await;
    assert_eq!((res.status, res.body["error"].clone()), (StatusCode::UNPROCESSABLE_ENTITY, json!("mode_not_available")));

    let custom = TestApp::spawn().await;
    assert_eq!(custom.get("/v1/settings").await.body["mode"], Value::Null);
    let res = custom.patch("/v1/settings", json!({ "mode": "hard_cap" })).await;
    assert_eq!(res.body["error"], "mode_not_available");

    // A test key: no mode, though other settings still work.
    let key = accounts::issue_test_key(&basic.pool, &basic.account_id, None).await.unwrap().unwrap();
    let test = basic.api.with_key(Some(&key.secret));
    let res = common::send(&test, Method::PATCH, "/v1/settings", None, Some(json!({ "mode": "hard_cap" }))).await;
    assert_eq!(
        (res.status, res.body["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_available_in_test_mode"))
    );
    let res = common::send(&test, Method::PATCH, "/v1/settings", None, Some(json!({ "item_retention_days": 30 }))).await;
    assert_eq!((res.status, res.body["mode"].clone()), (StatusCode::OK, Value::Null), "{}", res.body);
    assert_eq!(account(&basic).await.mode, Mode::Flex, "the live account's mode is untouched");
}

// ---------------------------------------------------------------------------
// The trial's quote
// ---------------------------------------------------------------------------

/// Make the trial 5 days old with 2 days left (when its quote is due), with
/// 12 busy hours of 10,000 actions on its second day: Startup's traffic.
async fn trial_on_day_five(app: &TestApp) -> DateTime<Utc> {
    let started = Utc::now() - TimeDelta::hours(121);
    sqlx::query(
        "UPDATE accounts SET trial_started_at = $2, trial_ends_at = $2 + INTERVAL '7 days' WHERE id = $1",
    )
    .bind(&app.account_id)
    .bind(started)
    .execute(&app.pool)
    .await
    .unwrap();
    traffic(app, started + TimeDelta::days(1), 12, 10_000.0).await;
    started
}

#[tokio::test]
async fn the_trial_is_quoted_once_two_days_ahead_and_billed_at_that_quote() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake).await;
    // Not before the quote is due.
    assert_eq!(pass(&app).await.quoted, 0);
    let started = trial_on_day_five(&app).await;

    assert_eq!(pass(&app).await, PassStats { quoted: 1, ..PassStats::default() });
    let a = account(&app).await;
    assert_eq!((a.pending_plan, a.pending_plan_at), (Some(Plan::Startup), a.trial_ends_at));
    let sent = emails(&app.pool, &app.account_id).await;
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].kind.as_str(), sent[0].to_address.as_str()), ("trial_quote", OWNER_EMAIL));
    assert!(sent[0].subject.contains("Startup"), "{}", sent[0].subject);
    assert!(sent[0].text_body.contains("$79"), "{}", sent[0].text_body);
    assert!(sent[0].text_body.contains(&format!("{PUBLIC_URL}/billing/account/{}", a.card_token)));
    assert_eq!(pass(&app).await.quoted, 0, "quoted once");

    // Scale-sized traffic after the quote doesn't raise it.
    traffic(&app, started + TimeDelta::days(2), 40, 200_000.0).await;
    let res = app.grant_raw(&unique_tenant("cus_quote"), 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("startup"));
    pass(&app).await;
    assert_eq!(account(&app).await.pending_plan, Some(Plan::Startup));

    // Day 7: billed at the quote.
    assert!(accounts::end_trial(&app.pool, &app.account_id).await.unwrap());
    assert_eq!(pass(&app).await.billed, 1);
    let a = account(&app).await;
    assert_eq!((a.plan, a.mode, a.pending_plan), (Plan::Startup, Mode::Flex, None));
    assert_eq!(fake.subscriptions()[0].price, "price_startup");
    assert_eq!(emails(&app.pool, &app.account_id).await.len(), 1);
}

#[tokio::test]
async fn a_quoted_trial_can_be_capped_at_a_lower_plan_in_hard_cap_mode() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake).await;
    let (status, body) = press(&app, "cap-basic").await;
    assert_eq!(status, StatusCode::CONFLICT, "nothing quoted yet: {body}");
    trial_on_day_five(&app).await;
    pass(&app).await;
    let (status, body) = page(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("cap-basic") && !body.contains("cap-startup"), "only plans below the quote: {body}");

    let (status, body) = press(&app, "cap-basic").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Capped"), "{body}");
    let a = account(&app).await;
    assert_eq!((a.pending_plan, a.mode), (Some(Plan::Basic), Mode::HardCap));
    assert_eq!(press(&app, "cap-basic").await.0, StatusCode::OK, "pressed twice: no change");
    assert_eq!(press(&app, "cap-startup").await.0, StatusCode::CONFLICT, "not above the plan picked");
    // The trial itself keeps running in Flex mode.
    let res = app.grant_raw(&unique_tenant("cus_cap"), 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("basic"));

    assert!(accounts::end_trial(&app.pool, &app.account_id).await.unwrap());
    assert_eq!(pass(&app).await.billed, 1);
    let a = account(&app).await;
    assert_eq!((a.plan, a.mode), (Plan::Basic, Mode::HardCap));
    assert_eq!(fake.subscriptions()[0].price, "price_basic");
}

// ---------------------------------------------------------------------------
// The billing cycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ten_hours_over_the_line_move_a_flex_account_up_after_72_hours_once_a_period() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Basic).await;
    let now = Utc::now();
    let period_start = whole(now - TimeDelta::days(5));
    set_period(&app, &fake, period_start, now + TimeDelta::days(25)).await;
    let sub = subscription(&app).await;
    let item = fake.subscription(&sub).item_id;

    // 9 hours over Basic's 3,600 (and some before the period): nothing yet.
    traffic(&app, now - TimeDelta::days(8), 20, 9_000.0).await;
    traffic(&app, now - TimeDelta::days(4), 9, 5_000.0).await;
    traffic(&app, now - TimeDelta::days(3), 30, 3_600.0).await;
    assert_eq!(pass(&app).await, PassStats::default());

    // The 10th: the notice, at once.
    traffic(&app, now - TimeDelta::days(2), 1, 5_000.0).await;
    assert_eq!(pass(&app).await, PassStats { upgrade_notices: 1, ..PassStats::default() });
    let notice = account(&app).await.upgrade_notice_at.expect("notice running");
    let sent = emails(&app.pool, &app.account_id).await;
    let last = sent.last().unwrap();
    assert_eq!((last.kind.as_str(), last.to_address.as_str()), ("upgrade_notice", OWNER_EMAIL));
    assert!(last.text_body.contains("in 10 separate hours"), "{}", last.text_body);
    assert!(last.text_body.contains("Startup plan ($79 a month)"), "{}", last.text_body);
    let res = app.grant_raw(&unique_tenant("cus_up"), 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("startup"));
    let change_at: i64 = header(&res, HEADER_PLAN_CHANGE_AT).unwrap().parse().unwrap();
    assert_eq!(change_at, (notice + TimeDelta::hours(72)).timestamp());
    assert_eq!(account(&app).await.plan, Plan::Basic, "nothing changes for 72 hours");
    assert_eq!(pass(&app).await, PassStats::default());

    // 72 hours later, but the email is still in the outbox (Resend is
    // down): no price goes up before its owner was told.
    sql(&app, "UPDATE accounts SET upgrade_notice_at = NOW() - INTERVAL '72 hours 1 minute' WHERE id = $1").await;
    assert_eq!(pass(&app).await, PassStats::default());
    // Delivered 71 hours ago: the owner still gets all 72 hours.
    notice_delivered(&app, 71).await;
    assert_eq!(pass(&app).await, PassStats::default());
    // 72 hours after delivery: the price, on the same item, and the limits.
    sql(&app, "UPDATE outbox_emails SET sent_at = NOW() - INTERVAL '72 hours 1 minute' WHERE account_id = $1").await;
    assert_eq!(pass(&app).await, PassStats { upgraded: 1, ..PassStats::default() });
    let s = fake.subscription(&sub);
    assert_eq!((s.price.as_str(), s.item_id.as_str(), s.item_count()), ("price_startup", item.as_str(), 1));
    assert_eq!(s.prorations, ["none"]);
    let a = account(&app).await;
    assert_eq!((a.plan, a.sustained_per_min, a.flex_per_min, a.upgrade_notice_at), (Plan::Startup, Some(300), Some(1_800), None));
    let res = app.grant_raw(&unique_tenant("cus_up"), 1).await;
    assert_eq!((header(&res, HEADER_UPGRADE_TO), header(&res, HEADER_PLAN_CHANGE_AT)), (None, None));

    // One step a period: 10 hours over Startup's line too, but not until
    // the next period.
    traffic(&app, now - TimeDelta::days(1), 10, 20_000.0).await;
    assert_eq!(pass(&app).await, PassStats::default());
    renew(&app, &fake, &customer, now - TimeDelta::hours(12), now + TimeDelta::days(29)).await;
    assert_eq!(billing_of(&app).await.billed_plan, Some(Plan::Startup), "the price Stripe bills now");
    traffic(&app, now - TimeDelta::hours(11), 10, 20_000.0).await;
    assert_eq!(pass(&app).await, PassStats { upgrade_notices: 1, ..PassStats::default() });
    assert!(emails(&app.pool, &app.account_id).await.last().unwrap().subject.contains("Scale"));
}

#[tokio::test]
async fn a_notice_just_before_the_renewal_still_waits_its_72_hours() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Basic).await;
    let now = Utc::now();
    set_period(&app, &fake, now - TimeDelta::days(30), now + TimeDelta::hours(1)).await;
    traffic(&app, now - TimeDelta::days(20), 10, 5_000.0).await;
    assert_eq!(pass(&app).await.upgrade_notices, 1);
    let notice = account(&app).await.upgrade_notice_at;

    // The renewal an hour later is at the old price; the notice runs on.
    let new_start = whole(now - TimeDelta::minutes(1));
    renew(&app, &fake, &customer, new_start, now + TimeDelta::days(30)).await;
    let a = account(&app).await;
    assert_eq!((a.plan, a.upgrade_notice_at, a.upgrade_declined), (Plan::Basic, notice, false));
    assert_eq!(fake.subscription(&subscription(&app).await).price, "price_basic");
    assert_eq!(pass(&app).await, PassStats::default());

    sql(&app, "UPDATE accounts SET upgrade_notice_at = NOW() - INTERVAL '73 hours' WHERE id = $1").await;
    notice_delivered(&app, 73).await;
    assert_eq!(pass(&app).await.upgraded, 1);
    assert_eq!(account(&app).await.plan, Plan::Startup);
    assert_eq!(fake.subscription(&subscription(&app).await).price, "price_startup");
    // That was this period's step.
    let applied: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT upgrade_applied_period FROM accounts WHERE id = $1")
            .bind(&app.account_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(applied, Some(new_start));
}

#[tokio::test]
async fn an_upgrade_notice_that_never_reaches_the_owner_is_withdrawn() {
    let fake = FakeStripe::start().await;
    let (app, _) = billed_on(&fake, Plan::Basic).await;
    let now = Utc::now();
    set_period(&app, &fake, now - TimeDelta::days(5), now + TimeDelta::days(25)).await;
    traffic(&app, now - TimeDelta::days(4), 10, 5_000.0).await;
    assert_eq!(pass(&app).await.upgrade_notices, 1);

    // Still being retried: the notice runs on.
    sql(&app, "UPDATE outbox_emails SET attempts = 11, last_error = 'Resend answered 503' WHERE account_id = $1").await;
    sql(&app, "UPDATE accounts SET upgrade_notice_at = NOW() - INTERVAL '73 hours' WHERE id = $1").await;
    assert_eq!(pass(&app).await, PassStats::default());
    assert!(account(&app).await.upgrade_notice_at.is_some());

    // Given up on: withdrawn, the plan and price stay, and the API stops
    // announcing a change.
    sql(&app, "UPDATE outbox_emails SET attempts = 12 WHERE account_id = $1").await;
    assert_eq!(pass(&app).await, PassStats { notices_withdrawn: 1, ..PassStats::default() });
    let a = account(&app).await;
    assert_eq!((a.plan, a.upgrade_notice_at), (Plan::Basic, None));
    assert_eq!(fake.subscription(&subscription(&app).await).price, "price_basic");
    let res = app.grant_raw(&unique_tenant("cus_withdrawn"), 1).await;
    assert_eq!((header(&res, HEADER_UPGRADE_TO), header(&res, HEADER_PLAN_CHANGE_AT)), (None, None));
    // This period has had its step.
    assert_eq!(pass(&app).await, PassStats::default());

    // The same when emails were only logged (no RESEND_API_KEY).
    let (app, _) = billed_on(&fake, Plan::Basic).await;
    set_period(&app, &fake, now - TimeDelta::days(5), now + TimeDelta::days(25)).await;
    traffic(&app, now - TimeDelta::days(4), 10, 5_000.0).await;
    assert_eq!(pass(&app).await.upgrade_notices, 1);
    assert_eq!(email::send_due_for_account(&app.pool, None, &app.account_id).await.unwrap(), 0);
    assert_eq!(pass(&app).await.notices_withdrawn, 1);

    // And with emails off, no notice starts at all.
    let mut quiet = fake.billing();
    quiet.emails = false;
    let (app, _) = billed_on_with(&fake, Plan::Basic, quiet).await;
    set_period(&app, &fake, now - TimeDelta::days(5), now + TimeDelta::days(25)).await;
    traffic(&app, now - TimeDelta::days(4), 10, 5_000.0).await;
    assert_eq!(pass(&app).await, PassStats::default());
    assert!(account(&app).await.upgrade_notice_at.is_none());
}

#[tokio::test]
async fn declining_an_upgrade_keeps_the_plan_and_caps_it_from_the_renewal() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Basic).await;
    let now = Utc::now();
    let period_end = whole(now + TimeDelta::days(25));
    set_period(&app, &fake, now - TimeDelta::days(5), period_end).await;
    assert_eq!(press(&app, "decline").await.0, StatusCode::CONFLICT, "no upgrade to decline");
    traffic(&app, now - TimeDelta::days(4), 10, 5_000.0).await;
    assert_eq!(pass(&app).await.upgrade_notices, 1);
    let (_, body) = page(&app).await;
    assert!(body.contains("/decline"), "{body}");

    let (status, body) = press(&app, "decline").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Declined"), "{body}");
    let a = account(&app).await;
    assert_eq!((a.upgrade_declined, a.hard_cap_from, a.mode), (true, Some(period_end), Mode::Flex));
    assert_eq!(press(&app, "decline").await.0, StatusCode::OK, "pressed twice: no change");
    let res = app.grant_raw(&unique_tenant("cus_decline"), 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), None, "no upgrade coming");

    sql(&app, "UPDATE accounts SET upgrade_notice_at = NOW() - INTERVAL '73 hours' WHERE id = $1").await;
    assert_eq!(pass(&app).await, PassStats::default(), "declined: never applied");
    assert!(fake.requests(Method::POST, &format!("/v1/subscriptions/{}", subscription(&app).await)).is_empty());

    // The renewal: Hard Cap mode, and the notice is cleared.
    renew(&app, &fake, &customer, period_end, period_end + TimeDelta::days(30)).await;
    let a = account(&app).await;
    assert_eq!((a.plan, a.mode, a.hard_cap_from), (Plan::Basic, Mode::HardCap, None));
    assert_eq!((a.upgrade_notice_at, a.upgrade_declined), (None, false));
    assert_eq!(app.get("/v1/settings").await.body["mode"], "hard_cap");
    // Flex again with one click.
    let (status, _) = press(&app, "flex").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(account(&app).await.mode, Mode::Flex);
}

#[tokio::test]
async fn switching_to_hard_cap_declines_a_running_upgrade() {
    let fake = FakeStripe::start().await;
    let (app, _) = billed_on(&fake, Plan::Startup).await;
    let now = Utc::now();
    set_period(&app, &fake, now - TimeDelta::days(5), now + TimeDelta::days(25)).await;
    traffic(&app, now - TimeDelta::days(4), 10, 20_000.0).await;
    assert_eq!(pass(&app).await.upgrade_notices, 1);
    let res = app.patch("/v1/settings", json!({ "mode": "hard_cap" })).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(account(&app).await.upgrade_declined);
    sql(&app, "UPDATE accounts SET upgrade_notice_at = NOW() - INTERVAL '73 hours' WHERE id = $1").await;
    assert_eq!(pass(&app).await, PassStats::default());
    assert_eq!(account(&app).await.plan, Plan::Startup);
}

#[tokio::test]
async fn a_quiet_period_offers_a_drop_billed_from_the_next_invoice() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Startup).await;
    let now = Utc::now();
    set_period(&app, &fake, now - TimeDelta::days(30), now + TimeDelta::hours(1)).await;
    // Busy, but never above Basic's 3,600 for 10 hours.
    traffic(&app, now - TimeDelta::days(20), 9, 10_000.0).await;
    traffic(&app, now - TimeDelta::days(10), 30, 3_000.0).await;
    let (status, _) = press(&app, "drop").await;
    assert_eq!(status, StatusCode::OK, "a drop can be chosen at any time");
    sql(&app, "UPDATE accounts SET pending_plan = NULL, pending_plan_at = NULL WHERE id = $1").await;

    let period_end = whole(now + TimeDelta::days(30));
    renew(&app, &fake, &customer, now, period_end).await;
    let sent = emails(&app.pool, &app.account_id).await;
    let offer = sent.iter().find(|e| e.kind == "downgrade_prompt").expect("offered a drop");
    assert_eq!(offer.to_address, OWNER_EMAIL);
    assert!(offer.subject.contains("$60"), "{}", offer.subject);
    let effective = format!("next bill on {}", period_end.format("%B %-d, %Y"));
    assert!(offer.text_body.contains(&effective), "{effective}: {}", offer.text_body);

    let sub = subscription(&app).await;
    let (status, body) = press(&app, "drop").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let s = fake.subscription(&sub);
    assert_eq!((s.price.as_str(), s.item_count()), ("price_basic", 1));
    assert_eq!(s.prorations.last().map(String::as_str), Some("none"));
    let a = account(&app).await;
    assert_eq!((a.plan, a.pending_plan, a.pending_plan_at), (Plan::Startup, Some(Plan::Basic), Some(period_end)));
    assert_eq!(a.sustained_per_min, Some(300), "this month's limits are paid for");
    let res = app.grant_raw(&unique_tenant("cus_drop"), 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("basic"));
    assert_eq!(header(&res, HEADER_PLAN_CHANGE_AT), Some(period_end.timestamp().to_string().as_str()));
    let updates = fake.requests(Method::POST, &format!("/v1/subscriptions/{sub}")).len();
    assert_eq!(press(&app, "drop").await.0, StatusCode::OK, "pressed twice: no change");
    assert_eq!(fake.requests(Method::POST, &format!("/v1/subscriptions/{sub}")).len(), updates);

    // At the renewal it moves to Basic's limits, and isn't offered a drop
    // for the period it chose one in.
    renew(&app, &fake, &customer, period_end, period_end + TimeDelta::days(30)).await;
    let a = account(&app).await;
    assert_eq!((a.plan, a.sustained_per_min, a.pending_plan), (Plan::Basic, Some(60), None));
    assert_eq!(billing_of(&app).await.billed_plan, Some(Plan::Basic));
    assert_eq!(emails(&app.pool, &app.account_id).await.iter().filter(|e| e.kind == "downgrade_prompt").count(), 1);
    // Basic is the floor: never offered free, and nothing to drop to.
    renew(&app, &fake, &customer, period_end + TimeDelta::days(30), period_end + TimeDelta::days(60)).await;
    assert_eq!(emails(&app.pool, &app.account_id).await.iter().filter(|e| e.kind == "downgrade_prompt").count(), 1);
    assert_eq!(press(&app, "drop").await.0, StatusCode::CONFLICT);
    assert_eq!(press(&app, "mute").await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn muted_drop_offers_stay_quiet_for_90_days() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Scale).await;
    let now = Utc::now();
    set_period(&app, &fake, now - TimeDelta::days(30), now).await;
    let (status, body) = press(&app, "mute").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let until = account(&app).await.downgrade_muted_until.unwrap();
    assert!((until - now - TimeDelta::days(90)).num_minutes().abs() < 5);
    renew(&app, &fake, &customer, now, now + TimeDelta::days(30)).await;
    assert!(emails(&app.pool, &app.account_id).await.iter().all(|e| e.kind != "downgrade_prompt"));

    // Once the mute is over, a quiet period is offered a drop again.
    sql(&app, "UPDATE accounts SET downgrade_muted_until = NOW() - INTERVAL '1 minute' WHERE id = $1").await;
    renew(&app, &fake, &customer, now + TimeDelta::days(30), now + TimeDelta::days(60)).await;
    let sent = emails(&app.pool, &app.account_id).await;
    let offer = sent.iter().find(|e| e.kind == "downgrade_prompt").expect("offered a drop");
    assert!(offer.text_body.contains("Startup"), "{}", offer.text_body);
}

#[tokio::test]
async fn a_busy_scale_account_is_reported_to_the_operator_once_a_period() {
    let fake = FakeStripe::start().await;
    let (app, customer) = billed_on(&fake, Plan::Scale).await;
    let now = Utc::now();
    // A start with a fraction of a second, as the database may hold one.
    let start = now - TimeDelta::days(5) + TimeDelta::milliseconds(700);
    fake.set_period(&subscription(&app).await, start.timestamp(), (now + TimeDelta::days(25)).timestamp());
    sqlx::query("UPDATE account_billing SET period_start = $2 WHERE account_id = $1")
        .bind(&app.account_id)
        .bind(start)
        .execute(&app.pool)
        .await
        .unwrap();
    traffic(&app, now - TimeDelta::days(4), 9, 150_000.0).await;
    assert_eq!(pass(&app).await.enterprise_alerts, 0);
    traffic(&app, now - TimeDelta::days(3), 1, 150_000.0).await;
    assert_eq!(pass(&app).await, PassStats { enterprise_alerts: 1, ..PassStats::default() });
    let sent = emails(&app.pool, &app.account_id).await;
    let alert = sent.iter().find(|e| e.kind == "enterprise_alert").unwrap();
    assert_eq!(alert.to_address, OPERATOR_EMAIL);
    assert!(alert.text_body.contains("in 10 hours"), "{}", alert.text_body);
    assert_eq!(pass(&app).await.enterprise_alerts, 0, "once a period");
    // Scale is the top: no upgrade notice.
    assert!(account(&app).await.upgrade_notice_at.is_none());

    renew(&app, &fake, &customer, now - TimeDelta::hours(12), now + TimeDelta::days(29)).await;
    traffic(&app, now - TimeDelta::hours(11), 10, 150_000.0).await;
    assert_eq!(pass(&app).await.enterprise_alerts, 1, "a new period");
}

// ---------------------------------------------------------------------------
// The account page
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_hosted_pages_are_never_cached_indexed_or_sent_on() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(NewAccount::free("pricing test"), fake.billing()).await;
    let token = account(&app).await.card_token;
    for (method, path) in [
        (Method::GET, format!("/billing/account/{token}")),
        (Method::POST, format!("/billing/account/{token}/mute")),
        (Method::GET, format!("/billing/card/{token}")),
        (Method::GET, format!("/billing/card/{token}/cancelled")),
    ] {
        let (status, headers, _) = browse(&app, method, &path).await;
        assert!(status != StatusCode::NOT_FOUND, "{path}: {status}");
        assert_eq!(headers.get(header::CACHE_CONTROL).map(|v| v.to_str().unwrap()), Some("no-store"), "{path}");
        assert_eq!(headers.get(header::REFERRER_POLICY).map(|v| v.to_str().unwrap()), Some("no-referrer"), "{path}");
    }
    let (_, headers, _) = browse(&app, Method::GET, &format!("/billing/account/{token}")).await;
    assert!(headers.get("x-robots-tag").is_some_and(|v| v.to_str().unwrap().contains("noindex")));
}

#[tokio::test]
async fn the_account_page_shows_the_plan_and_its_traffic() {
    let fake = FakeStripe::start().await;
    // A free account has no billing row yet, and still has a page.
    let free = TestApp::spawn_with_billing(NewAccount::free("pricing test"), fake.billing()).await;
    let (status, body) = page(&free).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Free"), "{body}");
    assert_eq!(press(&free, "flex").await.0, StatusCode::CONFLICT, "no modes on free");
    assert_eq!(press(&free, "explode").await.0, StatusCode::CONFLICT);

    let (app, _) = billed_on(&fake, Plan::Startup).await;
    traffic(&app, Utc::now() - TimeDelta::days(2), 3, 25_000.0).await;
    let (status, body) = page(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Startup") && body.contains("Flex"), "{body}");
    assert!(body.contains("<svg"), "the traffic chart: {body}");
    assert!(body.contains("18,000"), "Startup's hourly line: {body}");
    assert!(body.contains("/hard-cap") && body.contains("/drop") && body.contains("/mute"), "{body}");

    let (status, body) = press(&app, "hard-cap").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Hard Cap mode is on"), "{body}");
    assert_eq!(account(&app).await.mode, Mode::HardCap);
    assert_eq!(press(&app, "hard-cap").await.0, StatusCode::OK, "pressed twice: no change");

    // Links that aren't anyone's.
    let (status, _, _) = browse(&app, Method::GET, &format!("/billing/account/{}", "0".repeat(32))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = browse(&app, Method::POST, "/billing/account/not-a-token/drop").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// The email outbox
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeResend {
    /// Answer 500 to this many requests first.
    failures_left: usize,
    received: Vec<(HeaderMap, Value)>,
}

async fn resend(State(state): State<Arc<Mutex<FakeResend>>>, headers: HeaderMap, Json(body): Json<Value>) -> impl IntoResponse {
    let mut s = state.lock().unwrap();
    s.received.push((headers, body));
    if s.failures_left > 0 {
        s.failures_left -= 1;
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "message": "try again" })));
    }
    (StatusCode::OK, Json(json!({ "id": Uuid::new_v4().to_string() })))
}

async fn fake_resend(failures: usize) -> (Mailer, Arc<Mutex<FakeResend>>) {
    let state = Arc::new(Mutex::new(FakeResend { failures_left: failures, ..FakeResend::default() }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route("/emails", post(resend)).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mailer = Mailer::new(EmailConfig {
        api_base: base,
        api_key: "re_test_fake".to_owned(),
        from: "StrictLedger <billing@strictledger.test>".to_owned(),
    });
    (mailer, state)
}

#[derive(Debug, sqlx::FromRow)]
struct Delivery {
    sent_at: Option<DateTime<Utc>>,
    attempts: i32,
    last_error: Option<String>,
    next_attempt_at: DateTime<Utc>,
}

async fn delivery(app: &TestApp, key: &str) -> Delivery {
    sqlx::query_as("SELECT sent_at, attempts, last_error, next_attempt_at FROM outbox_emails WHERE dedupe_key = $1")
        .bind(key)
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn emails_go_out_once_through_resend_and_failures_are_retried() {
    let app = TestApp::spawn_with(owned_free()).await;
    let (mailer, fake) = fake_resend(1).await;
    let key = format!("test:{}", Uuid::new_v4().simple());
    let paragraphs = [Paragraph::Text("Hello & welcome".to_owned())];
    let mut conn = app.pool.acquire().await.unwrap();
    assert!(email::queue(&mut conn, Some(&app.account_id), "test", &key, OWNER_EMAIL, "Hi", &paragraphs).await.unwrap());
    assert!(!email::queue(&mut conn, Some(&app.account_id), "test", &key, OWNER_EMAIL, "Hi", &paragraphs).await.unwrap(), "deduplicated");
    drop(conn);

    // Resend fails: tried again later, not now.
    assert_eq!(email::send_due_for_account(&app.pool, Some(&mailer), &app.account_id).await.unwrap(), 0);
    let d = delivery(&app, &key).await;
    assert_eq!((d.sent_at, d.attempts), (None, 1));
    assert!(d.last_error.as_deref().unwrap().contains("500"), "{d:?}");
    assert!(d.next_attempt_at > Utc::now() + TimeDelta::seconds(30), "{d:?}");
    assert_eq!(email::send_due_for_account(&app.pool, Some(&mailer), &app.account_id).await.unwrap(), 0, "not due yet");

    sqlx::query("UPDATE outbox_emails SET next_attempt_at = NOW() WHERE dedupe_key = $1")
        .bind(&key)
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(email::send_due_for_account(&app.pool, Some(&mailer), &app.account_id).await.unwrap(), 1);
    let d = delivery(&app, &key).await;
    assert!(d.sent_at.is_some() && d.last_error.is_none(), "{d:?}");
    assert_eq!(email::send_due_for_account(&app.pool, Some(&mailer), &app.account_id).await.unwrap(), 0, "sent once");

    {
        let received = &fake.lock().unwrap().received;
        assert_eq!(received.len(), 2);
        let (headers, body) = &received[1];
        assert_eq!(headers["authorization"], "Bearer re_test_fake");
        assert_eq!(headers["idempotency-key"], key.as_str(), "so a retry Resend already took isn't sent twice");
        assert_eq!(body["to"], json!([OWNER_EMAIL]));
        assert_eq!(body["from"], "StrictLedger <billing@strictledger.test>");
        assert!(body["text"].as_str().unwrap().contains("Hello & welcome"));
        assert!(body["html"].as_str().unwrap().contains("Hello &amp; welcome"));
    }

    // An email that keeps failing is given up on after MAX_ATTEMPTS.
    let doomed = format!("test:{}", Uuid::new_v4().simple());
    let mut conn = app.pool.acquire().await.unwrap();
    email::queue(&mut conn, Some(&app.account_id), "test", &doomed, OWNER_EMAIL, "Hi", &[]).await.unwrap();
    drop(conn);
    sqlx::query("UPDATE outbox_emails SET attempts = $2, last_error = 'Resend answered 422' WHERE dedupe_key = $1")
        .bind(&doomed)
        .bind(email::MAX_ATTEMPTS)
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(email::send_due_for_account(&app.pool, Some(&mailer), &app.account_id).await.unwrap(), 0);
    assert_eq!(fake.lock().unwrap().received.len(), 2, "not tried again");
    assert_eq!(delivery(&app, &doomed).await.sent_at, None);
}

#[tokio::test]
async fn a_new_accounts_keys_are_emailed_and_never_stored() {
    let app = TestApp::spawn_with(owned_free()).await;
    let (mailer, fake) = fake_resend(0).await;
    let sent = email::email_new_keys(&app.pool, &mailer, &app.account_id, Some("first")).await.unwrap();
    assert_eq!(sent.to, OWNER_EMAIL);
    assert!(sent.live.prefix.starts_with("sl_live_") && sent.test.prefix.starts_with("sl_test_"));
    let (live_key, test_key) = {
        let received = &fake.lock().unwrap().received;
        assert_eq!(received.len(), 1);
        let (headers, body) = &received[0];
        assert_eq!(body["to"], json!([OWNER_EMAIL]));
        assert_eq!(body["subject"], "Your StrictLedger API keys");
        assert_eq!(headers["idempotency-key"], format!("keys:{}:{}", sent.live.id, sent.test.id).as_str());
        let text = body["text"].as_str().unwrap();
        assert!(text.contains("5 actions (grants and charges) a minute"), "{text}");
        let find = |prefix: &str| {
            let at = text.find(prefix).unwrap_or_else(|| panic!("no {prefix} key in {text}"));
            text[at..at + accounts::KEY_LEN].to_owned()
        };
        let (live_key, test_key) = (find("sl_live_"), find("sl_test_"));
        let html = body["html"].as_str().unwrap();
        assert!(html.contains(&live_key) && html.contains(&test_key), "{html}");
        (live_key, test_key)
    };
    assert!(live_key.starts_with(sent.live.prefix.trim_end_matches('…')));
    assert!(!format!("{sent:?}").contains(&live_key[8..]), "the result never holds a secret");
    // Only hashes are kept: no secret in the outbox or in any key column.
    for secret in [&live_key, &test_key] {
        let stored: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM outbox_emails WHERE text_body LIKE '%' || $1 || '%' OR html_body LIKE '%' || $1 || '%') \
                  + (SELECT COUNT(*) FROM api_keys k WHERE k::text LIKE '%' || $1 || '%')",
        )
        .bind(&secret[8..])
        .fetch_one(&app.pool)
        .await
        .unwrap();
        assert_eq!(stored, 0);
    }
    // Both work: the live key on the account, the sandbox key on its test account.
    let live = common::send(&app.api.with_key(Some(&live_key)), Method::GET, "/v1/settings", None, None).await;
    assert_eq!((live.status, live.body["mode"].clone()), (StatusCode::OK, json!("hard_cap")));
    let test_api = app.api.with_key(Some(&test_key));
    let test = common::send(&test_api, Method::GET, "/v1/settings", None, None).await;
    assert_eq!((test.status, test.body["mode"].clone()), (StatusCode::OK, Value::Null));
    // What GET answered can be sent back as it is, `"mode": null` included.
    let back = common::send(&test_api, Method::PATCH, "/v1/settings", None, Some(test.body.clone())).await;
    assert_eq!((back.status, back.body), (StatusCode::OK, test.body));

    // Resend refuses the email: both keys are revoked at once.
    let (refusing, _) = fake_resend(1).await;
    let error = email::email_new_keys(&app.pool, &refusing, &app.account_id, None).await.err().unwrap();
    assert!(error.contains("so the new keys were revoked") && error.contains("may still arrive"), "{error}");
    let live_keys: Vec<(String, bool)> = sqlx::query_as(
        "SELECT k.key_prefix, k.revoked_at IS NOT NULL FROM api_keys k JOIN accounts a ON a.id = k.account_id \
         WHERE a.id = $1 OR a.live_account_id = $1 ORDER BY k.created_at",
    )
    .bind(&app.account_id)
    .fetch_all(&app.pool)
    .await
    .unwrap();
    let revoked = live_keys.iter().filter(|(_, revoked)| *revoked).count();
    assert_eq!(revoked, 2, "{live_keys:?}");

    // No address: no keys at all.
    let quiet = TestApp::spawn_with(NewAccount::free("no address")).await;
    let keys = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM api_keys k JOIN accounts a ON a.id = k.account_id \
             WHERE a.id = $1 OR a.live_account_id = $1",
        )
        .bind(&quiet.account_id)
        .fetch_one(&quiet.pool)
    };
    let before = keys().await.unwrap();
    let error = email::email_new_keys(&quiet.pool, &mailer, &quiet.account_id, None).await.err().unwrap();
    assert!(error.contains("no email address"), "{error}");
    assert_eq!(keys().await.unwrap(), before, "no keys issued");
}

#[tokio::test]
async fn without_resend_emails_are_logged_and_set_aside() {
    let app = TestApp::spawn_with(owned_free()).await;
    let key = format!("test:{}", Uuid::new_v4().simple());
    let mut conn = app.pool.acquire().await.unwrap();
    email::queue(&mut conn, Some(&app.account_id), "test", &key, OWNER_EMAIL, "Hi", &[]).await.unwrap();
    drop(conn);
    assert_eq!(email::send_due_for_account(&app.pool, None, &app.account_id).await.unwrap(), 0);
    let d = delivery(&app, &key).await;
    assert!(d.sent_at.is_some(), "not tried again and again");
    assert_eq!(d.last_error.as_deref(), Some("email not configured"));
}

// ---------------------------------------------------------------------------
// The developer sandbox
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_accounts_stay_outside_the_pricing() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(owned_free(), fake.billing()).await;
    let key = accounts::issue_test_key(&app.pool, &app.account_id, None).await.unwrap().unwrap();
    let test_account = key.account_id.clone();
    let test = app.api.with_key(Some(&key.secret));
    away_from_the_hour_edge().await;
    // As busy as can be: far over every line, refused by its own limits.
    sqlx::query("INSERT INTO account_hourly_usage (account_id, hour_start, request_count) VALUES ($1, $2, 900)")
        .bind(&test_account)
        .bind(hour_of(Utc::now()))
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_traffic_hourly (account_id, hour_start, actions) \
         SELECT $1, $2 - make_interval(hours => h), 500000 FROM generate_series(1, 48) AS h",
    )
    .bind(&test_account)
    .bind(hour_of(Utc::now()))
    .execute(&app.pool)
    .await
    .unwrap();
    let tenant = unique_tenant("cus_sandbox");
    let mut refused = None;
    for _ in 0..30 {
        let res = common::post(&test, "/v1/credits/grant", &common::new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
        assert!(header(&res, HEADER_UPGRADE_TO).is_none() && header(&res, HEADER_PLAN_CHANGE_AT).is_none());
        assert!(header(&res, HEADER_CARD_URL).is_none());
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            refused = Some(res);
            break;
        }
    }
    let refused = refused.expect("a test key has fixed limits");
    assert_eq!(refused.body["error"], "rate_limited");
    assert!(refused.body["message"].as_str().unwrap().contains("a second"), "its own per-second limit: {}", refused.body);

    let before = fake.request_count();
    let stats = billing::run_for_account(&app.state, &test_account).await.unwrap();
    assert_eq!(stats, PassStats::default());
    assert_eq!(fake.request_count(), before, "nothing reaches Stripe");
    let t = accounts::get_account(&app.pool, &test_account).await.unwrap().unwrap();
    assert_eq!((t.plan, t.grace_ends_at, t.pending_plan, t.upgrade_notice_at), (Plan::Paid, None, None, None));
    assert_eq!((t.sustained_per_min, t.hourly_request_limit), (None, Some(1_000)));
    assert!(emails(&app.pool, &test_account).await.is_empty());
    assert!(!accounts::set_mode(&app.pool, &test_account, Mode::HardCap).await.unwrap(), "a test account has no mode");
    let (status, _, _) = browse(&app, Method::GET, &format!("/billing/account/{}", t.card_token)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a test account has no account page");

    // The live account is untouched by its test account's traffic.
    let live = account(&app).await;
    assert_eq!((live.plan, live.grace_ends_at), (Plan::Free, None));
    assert!(emails(&app.pool, &app.account_id).await.is_empty());
}
