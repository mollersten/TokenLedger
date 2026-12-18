//! The account lifecycle against a fake Stripe (see `common::fake_stripe`):
//! the card link during the grace period, the trial a card starts, the plan
//! picked from the trial's traffic when it ends, failed payments, and the
//! webhook's checks. (The trial's quote, billing periods, upgrades and drops
//! are in `pricing.rs`.) Local database only, like every test here.

mod common;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use backend::{
    accounts::{self, NewAccount, Plan},
    auth::{HEADER_CARD_URL, HEADER_PAYMENT_DUE_BY, HEADER_TRIAL_ENDS, HEADER_UPGRADE_TO, Usage},
    billing::{self, PassStats},
    stripe,
};
use chrono::{DateTime, TimeDelta, Utc};
use common::{
    TestApp, TestResponse,
    fake_stripe::{DECLINED_CARD, FakeStripe, GOOD_CARD, PUBLIC_URL, WEBHOOK_SECRET},
    unique_tenant,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

/// A free account that reaches its hourly line on its 3rd action (which
/// starts its grace period), with a burst of 3 and a grace rate of 1 action a
/// minute (burst 1), so tests get there in a few requests.
fn small_free() -> NewAccount {
    let mut account = NewAccount::free("billing test");
    account.burst_size = Some(3);
    account.hourly_line = Some(3);
    account.flex_per_min = Some(1);
    account.flex_burst_size = Some(1);
    account
}

/// A GET without the API key (a browser), with the raw answer.
async fn browse(app: &TestApp, path: &str) -> (StatusCode, Option<String>, String) {
    let request = Request::builder().method(Method::GET).uri(path).body(Body::empty()).unwrap();
    let response = app.api.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_owned());
    let body = String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    (status, location, body)
}

/// Send `event` to the webhook as Stripe would, signed at `signed_at`.
async fn webhook_signed(app: &TestApp, event: &Value, secret: &str, signed_at: i64) -> StatusCode {
    let body = event.to_string();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/billing/stripe/webhook")
        .header("stripe-signature", stripe::sign_webhook(secret, body.as_bytes(), signed_at))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    app.api.router.clone().oneshot(request).await.unwrap().status()
}

async fn webhook(app: &TestApp, event: &Value) -> StatusCode {
    webhook_signed(app, event, WEBHOOK_SECRET, Utc::now().timestamp()).await
}

fn event(kind: &str, object: Value) -> Value {
    json!({ "id": format!("evt_{}", Uuid::new_v4().simple()), "type": kind, "data": { "object": object } })
}

/// The email the owner types on the (fake) Checkout page.
const OWNER_EMAIL: &str = "owner@example.test";

fn card_saved(account_id: &str, customer: &str, setup_intent: &str) -> Value {
    event(
        "checkout.session.completed",
        json!({ "id": "cs_test", "object": "checkout.session", "mode": "setup", "client_reference_id": account_id,
                "customer": customer, "setup_intent": setup_intent, "metadata": { "account_id": account_id },
                "customer_details": { "email": OWNER_EMAIL } }),
    )
}

async fn card_token(app: &TestApp) -> String {
    sqlx::query_scalar("SELECT card_token FROM accounts WHERE id = $1")
        .bind(&app.account_id)
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

#[derive(Debug, sqlx::FromRow)]
struct BillingRow {
    stripe_customer_id: Option<String>,
    payment_method_id: Option<String>,
    email: Option<String>,
    billed_plan: Option<String>,
    subscription_id: Option<String>,
    payment_due_by: Option<DateTime<Utc>>,
    unpaid_invoice_id: Option<String>,
}

async fn billing_row(app: &TestApp) -> BillingRow {
    sqlx::query_as(
        "SELECT stripe_customer_id, payment_method_id, email, billed_plan, subscription_id, payment_due_by, \
                unpaid_invoice_id \
         FROM account_billing WHERE account_id = $1",
    )
    .bind(&app.account_id)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

async fn account(app: &TestApp) -> accounts::Account {
    accounts::get_account(&app.pool, &app.account_id).await.unwrap().unwrap()
}

fn header<'a>(res: &'a TestResponse, name: &str) -> Option<&'a str> {
    res.headers.get(name).map(|v| v.to_str().unwrap())
}

/// Open the account's card link (which makes its Stripe customer) and have
/// the fake Stripe save `card` with it. Returns the customer.
async fn give_card(app: &TestApp, fake: &FakeStripe, card: &str) -> String {
    let token = card_token(app).await;
    let (status, _, body) = browse(app, &format!("/billing/card/{token}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let customer = billing_row(app).await.stripe_customer_id.expect("a Stripe customer");
    let setup = format!("seti_{}", Uuid::new_v4().simple());
    fake.saves(&setup, card);
    assert_eq!(webhook(app, &card_saved(&app.account_id, &customer, &setup)).await, StatusCode::OK);
    customer
}

/// A free account that gave `card` and is on its trial.
async fn on_trial(fake: &FakeStripe, card: &str) -> (TestApp, String) {
    let app = TestApp::spawn_with_billing(NewAccount::free("billing test"), fake.billing()).await;
    let customer = give_card(&app, fake, card).await;
    assert_eq!(account(&app).await.plan, Plan::Trial);
    (app, customer)
}

/// Make the account's trial a full one (started 7 days ago, a minute left)
/// and write its traffic straight into the history: `hours` hours with
/// `actions` actions each, from its second day on (inside the 5 days its
/// plan is matched on).
async fn trial_traffic(app: &TestApp, hours: i32, actions: f64) {
    sqlx::query(
        "UPDATE accounts SET trial_started_at = NOW() - INTERVAL '7 days', \
                trial_ends_at = NOW() + INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(&app.account_id)
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO account_traffic_hourly (account_id, hour_start, actions, peak_actions_per_sec) \
         SELECT $1, date_trunc('hour', NOW() - INTERVAL '6 days', 'UTC') + make_interval(hours => h), $3, $3 / 60 \
         FROM generate_series(0, $2 - 1) AS h",
    )
    .bind(&app.account_id)
    .bind(hours)
    .bind(actions)
    .execute(&app.pool)
    .await
    .unwrap();
}

async fn end_trial(app: &TestApp) -> PassStats {
    assert!(accounts::end_trial(&app.pool, &app.account_id).await.unwrap());
    billing::run_for_account(&app.state, &app.account_id).await.unwrap()
}

/// An invoice id of its own: the tests share a database, and a paid invoice
/// is remembered (stripe_events) across runs.
fn invoice_id(name: &str) -> String {
    format!("in_{name}_{}", Uuid::new_v4().simple())
}

fn close_to(t: Option<DateTime<Utc>>, expected: DateTime<Utc>) -> bool {
    t.is_some_and(|t| (t - expected).num_seconds().abs() < 60)
}

#[tokio::test]
async fn the_grace_period_hands_out_a_card_link_to_a_checkout_page() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(small_free(), fake.billing()).await;
    let tenant = unique_tenant("cus_card");
    let token = card_token(&app).await;
    let card_url = format!("{PUBLIC_URL}/billing/card/{token}");

    for _ in 0..2 {
        let res = app.grant_raw(&tenant, 1).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(header(&res, HEADER_CARD_URL), None, "no card link while within the plan");
    }
    // Reaching the hourly line starts the grace period: the trial, and
    // where to give a card.
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("trial"));
    assert_eq!(header(&res, HEADER_CARD_URL), Some(card_url.as_str()));
    // Reads carry it too, and so do refusals, with the link in the message.
    let res = app.get(&format!("/v1/tenants/{tenant}/wallet")).await;
    assert_eq!(header(&res, HEADER_CARD_URL), Some(card_url.as_str()));
    assert_eq!(app.grant_raw(&tenant, 1).await.status, StatusCode::OK, "the grace bucket starts full");
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header(&res, HEADER_CARD_URL), Some(card_url.as_str()));
    let message = res.body["message"].as_str().unwrap();
    assert!(message.contains(&format!("give a card at {card_url}")), "{message}");
    assert!(message.contains("Basic $19, Startup $79 or Scale $349 a month"), "{message}");

    // The link makes a Stripe customer and a Checkout page that saves a card.
    let (status, location, _) = browse(&app, &format!("/billing/card/{token}")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let checkout = location.unwrap();
    assert!(checkout.starts_with("https://checkout.stripe.test/"), "{checkout}");
    let customers = fake.requests(Method::POST, "/v1/customers");
    assert_eq!(customers.len(), 1);
    assert_eq!(customers[0].form["metadata[account_id]"], app.account_id);
    let sessions = fake.requests(Method::POST, "/v1/checkout/sessions");
    assert_eq!(sessions.len(), 1);
    let form = &sessions[0].form;
    assert_eq!((form["mode"].as_str(), form["currency"].as_str()), ("setup", "usd"));
    assert_eq!(form["allowed_payment_method_types[0]"], "card", "cards only");
    assert!(!form.contains_key("payment_method_types[0]"), "removed in API version 2026-09-30");
    let all = fake.state.lock().unwrap().requests.clone();
    assert!(all.iter().all(|r| r.stripe_version.as_deref() == Some(stripe::API_VERSION)), "every request pins the API version");
    assert_eq!(form["client_reference_id"], app.account_id);
    assert_eq!(form["success_url"], format!("{card_url}/done"));
    assert_eq!(form["cancel_url"], format!("{card_url}/cancelled"));
    assert!(form["custom_text[submit][message]"].contains("Nothing is charged today"), "{form:?}");

    // Opening it again reuses that page.
    let (_, again, _) = browse(&app, &format!("/billing/card/{token}")).await;
    assert_eq!(again.as_deref(), Some(checkout.as_str()));
    assert_eq!(fake.requests(Method::POST, "/v1/checkout/sessions").len(), 1);

    // Coming back without a card, and links that aren't anyone's.
    let (status, _, body) = browse(&app, &format!("/billing/card/{token}/cancelled")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Nothing was saved or charged"), "{body}");
    let (status, _, _) = browse(&app, &format!("/billing/card/{}", "0".repeat(32))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = browse(&app, "/billing/card/not-a-token").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_saved_card_starts_the_trial_once() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(small_free(), fake.billing()).await;
    let tenant = unique_tenant("cus_trial");
    for _ in 0..3 {
        app.grant_raw(&tenant, 1).await;
    }
    assert!(account(&app).await.grace_ends_at.is_some(), "grace period running");
    let token = card_token(&app).await;
    browse(&app, &format!("/billing/card/{token}")).await;
    let customer = billing_row(&app).await.stripe_customer_id.unwrap();
    fake.saves("seti_trial", GOOD_CARD);
    let saved = card_saved(&app.account_id, &customer, "seti_trial");

    // Unsigned, wrongly signed or stale events change nothing.
    let now = Utc::now().timestamp();
    assert_eq!(webhook_signed(&app, &saved, "whsec_wrong", now).await, StatusCode::BAD_REQUEST);
    assert_eq!(webhook_signed(&app, &saved, WEBHOOK_SECRET, now - 600).await, StatusCode::BAD_REQUEST);
    assert_eq!(account(&app).await.plan, Plan::Free);

    assert_eq!(webhook(&app, &saved).await, StatusCode::OK);
    let a = account(&app).await;
    assert_eq!(a.plan, Plan::Trial);
    assert!(close_to(a.trial_started_at, Utc::now()));
    assert!(close_to(a.trial_ends_at, Utc::now() + TimeDelta::days(7)));
    assert_eq!((a.sustained_per_min, a.flex_per_min, a.flex_burst_size), (Some(1_800), Some(3_600), Some(7_500)));
    assert_eq!((a.rate_limit_per_sec, a.hourly_request_limit), (None, None));
    assert!(a.grace_ends_at.unwrap() <= Utc::now(), "the trial ends the grace period");
    let row = billing_row(&app).await;
    assert_eq!(row.payment_method_id.as_deref(), Some(GOOD_CARD));
    assert_eq!(row.email.as_deref(), Some(OWNER_EMAIL), "who to contact about billing");
    let defaults = fake.requests(Method::POST, &format!("/v1/customers/{customer}"));
    assert_eq!(defaults[0].form["invoice_settings[default_payment_method]"], GOOD_CARD);

    // Every response now says when the trial ends and the plan it heads for.
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("basic"));
    assert_eq!(header(&res, HEADER_TRIAL_ENDS).unwrap().parse::<i64>().unwrap(), a.trial_ends_at.unwrap().timestamp());
    assert_eq!(header(&res, HEADER_CARD_URL), None);

    // Stripe sending the event again does nothing more.
    let calls = fake.request_count();
    assert_eq!(webhook(&app, &saved).await, StatusCode::OK);
    assert_eq!(fake.request_count(), calls);
    assert_eq!(account(&app).await.trial_ends_at, a.trial_ends_at);

    let (status, _, body) = browse(&app, &format!("/billing/card/{token}/done")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("free trial of the Scale plan runs until"), "{body}");
    leave_no_trial(&app).await;
}

/// Don't leave a trial with a fake Stripe customer in the local database,
/// for a local server with billing to try to bill when it ends.
async fn leave_no_trial(app: &TestApp) {
    accounts::set_plan(&app.pool, &app.account_id, Plan::Free, false).await.unwrap();
}

#[tokio::test]
async fn when_the_trial_ends_the_account_moves_to_the_plan_its_traffic_fits() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, GOOD_CARD).await;
    // 12 hours above Basic's line of 3,600 (over 5% of the hours): its 95th
    // percentile hour is 10,000, which Startup's 18,000 covers.
    trial_traffic(&app, 12, 10_000.0).await;
    let res = app.grant_raw(&unique_tenant("cus_after"), 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("startup"), "the plan the traffic so far fits");

    let stats = end_trial(&app).await;
    assert_eq!(stats, PassStats { billed: 1, ..PassStats::default() });
    let a = account(&app).await;
    assert_eq!((a.plan, a.mode), (Plan::Startup, accounts::Mode::Flex));
    assert_eq!((a.sustained_per_min, a.burst_size, a.read_rate_limit_per_sec), (Some(300), Some(750), Some(250)));
    let row = billing_row(&app).await;
    assert_eq!(row.billed_plan.as_deref(), Some("startup"));
    let subs = fake.subscriptions();
    assert_eq!(subs.len(), 1);
    assert_eq!((subs[0].customer.as_str(), subs[0].price.as_str()), (customer.as_str(), "price_startup"));
    assert_eq!(row.subscription_id.as_deref(), Some(subs[0].id.as_str()));
    // Its item and billing period are kept, for upgrades and drops.
    let b = billing::account_billing(&app.pool, &app.account_id).await.unwrap().unwrap();
    assert_eq!(b.subscription_item_id.as_deref(), Some(subs[0].item_id.as_str()));
    assert_eq!(b.period_start.map(|t| t.timestamp()), Some(subs[0].period_start));
    assert_eq!(b.period_end.map(|t| t.timestamp()), Some(subs[0].period_end));
    let created = &fake.requests(Method::POST, "/v1/subscriptions")[0];
    assert_eq!(created.form["payment_behavior"], "error_if_incomplete");
    assert_eq!(created.form["metadata[account_id]"], app.account_id);
    assert!(created.idempotency_key.as_deref().unwrap().starts_with("trial-end-"));
    assert_eq!(fake.requests(Method::GET, "/v1/prices/").len(), 3, "the prices were checked first");

    // On its plan and within it: no notice any more. And nothing twice.
    let res = app.grant_raw(&unique_tenant("cus_after"), 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), None);
    assert_eq!(billing::run_for_account(&app.state, &app.account_id).await.unwrap(), PassStats::default());
    assert_eq!(fake.subscriptions().len(), 1);
}

#[tokio::test]
async fn a_quiet_trial_ends_on_basic_and_a_busy_one_on_scale() {
    let fake = FakeStripe::start().await;
    let (quiet, _) = on_trial(&fake, GOOD_CARD).await;
    end_trial(&quiet).await;
    assert_eq!(account(&quiet).await.plan, Plan::Basic);

    let (busy, _) = on_trial(&fake, GOOD_CARD).await;
    trial_traffic(&busy, 40, 200_000.0).await;
    end_trial(&busy).await;
    assert_eq!(account(&busy).await.plan, Plan::Scale, "nothing fits: the largest plan");
    let prices: Vec<String> = fake.subscriptions().into_iter().map(|s| s.price).collect();
    assert_eq!(prices, ["price_basic", "price_scale"]);
}

#[tokio::test]
async fn a_declined_first_charge_leaves_48_hours_to_give_a_working_card() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, DECLINED_CARD).await;
    let stats = end_trial(&app).await;
    assert_eq!(stats, PassStats { declined: 1, ..PassStats::default() });
    let a = account(&app).await;
    assert_eq!(a.plan, Plan::Basic, "the plan it fits, kept while the payment is due");
    let row = billing_row(&app).await;
    assert_eq!((row.billed_plan.as_deref(), row.subscription_id.as_deref()), (Some("basic"), None));
    assert!(close_to(row.payment_due_by, Utc::now() + TimeDelta::hours(48)));

    let token = card_token(&app).await;
    let res = app.grant_raw(&unique_tenant("cus_due"), 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("basic"));
    assert_eq!(header(&res, HEADER_CARD_URL), Some(format!("{PUBLIC_URL}/billing/card/{token}").as_str()));
    assert_eq!(
        header(&res, HEADER_PAYMENT_DUE_BY).unwrap().parse::<i64>().unwrap(),
        row.payment_due_by.unwrap().timestamp()
    );

    // Back from Checkout before the webhook: it says the payment is coming,
    // not that it failed.
    let (_, _, body) = browse(&app, &format!("/billing/card/{token}/done")).await;
    assert!(body.contains("the payment that failed is tried with it"), "{body}");

    // Another declined card changes nothing; a working one is charged at once.
    give_card_again(&app, &fake, &customer, DECLINED_CARD).await;
    assert!(billing_row(&app).await.payment_due_by.is_some());
    give_card_again(&app, &fake, &customer, GOOD_CARD).await;
    let row = billing_row(&app).await;
    assert_eq!(row.payment_due_by, None);
    assert!(row.subscription_id.is_some());
    assert_eq!(fake.subscriptions().len(), 1);
    assert_eq!(account(&app).await.plan, Plan::Basic);
    let b = billing::account_billing(&app.pool, &app.account_id).await.unwrap().unwrap();
    assert!(b.subscription_item_id.is_some() && b.period_end.is_some(), "the retried subscription is kept whole");
    let res = app.grant_raw(&unique_tenant("cus_due"), 1).await;
    assert_eq!(header(&res, HEADER_PAYMENT_DUE_BY), None);
}

/// Save another card through a new Checkout (the card link) for a customer.
async fn give_card_again(app: &TestApp, fake: &FakeStripe, customer: &str, card: &str) {
    let setup = format!("seti_{}", Uuid::new_v4().simple());
    fake.saves(&setup, card);
    assert_eq!(webhook(app, &card_saved(&app.account_id, customer, &setup)).await, StatusCode::OK);
}

#[tokio::test]
async fn no_working_card_in_48_hours_moves_the_account_to_free() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake, DECLINED_CARD).await;
    end_trial(&app).await;
    // Not yet due: nothing happens.
    assert_eq!(billing::run_for_account(&app.state, &app.account_id).await.unwrap(), PassStats::default());
    sqlx::query("UPDATE account_billing SET payment_due_by = NOW() - INTERVAL '1 minute' WHERE account_id = $1")
        .bind(&app.account_id)
        .execute(&app.pool)
        .await
        .unwrap();
    let stats = billing::run_for_account(&app.state, &app.account_id).await.unwrap();
    assert_eq!(stats, PassStats { overdue_to_free: 1, ..PassStats::default() });
    let a = account(&app).await;
    assert_eq!((a.plan, a.sustained_per_min, a.hourly_request_limit), (Plan::Free, Some(5), None));
    let row = billing_row(&app).await;
    assert_eq!((row.billed_plan, row.payment_due_by), (None, None));
    // Never refused outright: it carries on within the free plan.
    assert_eq!(app.grant_raw(&unique_tenant("cus_free"), 1).await.status, StatusCode::OK);
}

#[tokio::test]
async fn failed_renewals_are_paid_with_the_next_card_or_end_on_free() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, GOOD_CARD).await;
    end_trial(&app).await;
    let sub = billing_row(&app).await.subscription_id.unwrap();

    // A renewal fails: 48 hours, and the new card pays that invoice.
    let (renewal, next, last) = (invoice_id("renewal"), invoice_id("next"), invoice_id("last"));
    let failed = event("invoice.payment_failed", json!({ "id": renewal, "customer": customer, "subscription": sub }));
    assert_eq!(webhook(&app, &failed).await, StatusCode::OK);
    let row = billing_row(&app).await;
    assert!(close_to(row.payment_due_by, Utc::now() + TimeDelta::hours(48)));
    assert_eq!(row.unpaid_invoice_id.as_deref(), Some(renewal.as_str()));
    let res = app.grant_raw(&unique_tenant("cus_renew"), 1).await;
    assert!(header(&res, HEADER_PAYMENT_DUE_BY).is_some());
    give_card_again(&app, &fake, &customer, GOOD_CARD).await;
    let paid = fake.requests(Method::POST, &format!("/v1/invoices/{renewal}/pay"));
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].form["payment_method"], GOOD_CARD);
    assert_eq!(billing_row(&app).await.payment_due_by, None);

    // Stripe's own retry going through clears it too.
    let failed = event("invoice.payment_failed", json!({ "id": next, "customer": customer, "subscription": sub }));
    webhook(&app, &failed).await;
    assert!(billing_row(&app).await.payment_due_by.is_some());
    webhook(&app, &event("invoice.paid", json!({ "id": next, "customer": customer }))).await;
    assert_eq!(billing_row(&app).await.payment_due_by, None);
    // A failure for it sent again late (events come in any order) is
    // ignored: that invoice is paid.
    let late = event("invoice.payment_failed", json!({ "id": next, "customer": customer, "subscription": sub }));
    assert_eq!(webhook(&app, &late).await, StatusCode::OK);
    assert_eq!(billing_row(&app).await.payment_due_by, None);

    // Unpaid past the 48 hours: the subscription is cancelled and the
    // account moves to free.
    webhook(&app, &event("invoice.payment_failed", json!({ "id": last, "customer": customer }))).await;
    sqlx::query("UPDATE account_billing SET payment_due_by = NOW() - INTERVAL '1 minute' WHERE account_id = $1")
        .bind(&app.account_id)
        .execute(&app.pool)
        .await
        .unwrap();
    billing::run_for_account(&app.state, &app.account_id).await.unwrap();
    assert_eq!(fake.requests(Method::DELETE, &format!("/v1/subscriptions/{sub}")).len(), 1);
    assert_eq!(account(&app).await.plan, Plan::Free);
    assert_eq!(billing_row(&app).await.subscription_id, None);
}

#[tokio::test]
async fn a_subscription_cancelled_in_stripe_moves_the_account_to_free() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake, GOOD_CARD).await;
    end_trial(&app).await;
    let sub = billing_row(&app).await.subscription_id.unwrap();
    assert_eq!(webhook(&app, &event("customer.subscription.deleted", json!({ "id": sub }))).await, StatusCode::OK);
    assert_eq!(account(&app).await.plan, Plan::Free);
}

#[tokio::test]
async fn an_account_gets_one_trial() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, GOOD_CARD).await;
    end_trial(&app).await;
    let sub = billing_row(&app).await.subscription_id.unwrap();
    webhook(&app, &event("customer.subscription.deleted", json!({ "id": sub }))).await;
    assert_eq!(account(&app).await.plan, Plan::Free);

    // Back with a card: straight to the plan its last 7 days fit.
    give_card_again(&app, &fake, &customer, GOOD_CARD).await;
    let a = account(&app).await;
    assert_eq!(a.plan, Plan::Trial);
    assert!(a.trial_ends_at.unwrap() <= Utc::now());
    let (_, _, body) = browse(&app, &format!("/billing/card/{}/done", card_token(&app).await)).await;
    assert!(body.contains("moves to the plan its last 7 days of traffic fit, billed monthly from today"), "{body}");
    assert!(!body.contains("Nothing is charged"), "{body}");
    let stats = billing::run_for_account(&app.state, &app.account_id).await.unwrap();
    assert_eq!(stats.billed, 1);
    assert_eq!(account(&app).await.plan, Plan::Basic);
}

#[tokio::test]
async fn a_trial_without_a_card_heads_for_free() {
    // Only a trial from before trials needed a card can have none: a trial
    // now starts when a card is saved, and the admin CLI refuses one without.
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(NewAccount::on_plan("billing test", Plan::Trial), fake.billing()).await;
    let res = app.grant_raw(&unique_tenant("cus_oldtrial"), 1).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("free"));
    assert_eq!(header(&res, HEADER_CARD_URL), None);
    assert!(header(&res, HEADER_TRIAL_ENDS).is_some());
    assert_eq!(end_trial(&app).await.trials_to_free, 1);
    assert_eq!(account(&app).await.plan, Plan::Free);
    assert!(fake.requests(Method::POST, "/v1/subscriptions").is_empty());
}

#[tokio::test]
async fn wrong_stripe_prices_charge_nothing() {
    for wrong in ["amount", "every 3 months"] {
        let fake = FakeStripe::start().await;
        match wrong {
            "amount" => fake.set_price("price_startup", 9_900),
            _ => fake.set_price_every("price_scale", 3),
        }
        let (app, _) = on_trial(&fake, GOOD_CARD).await;
        let stats = end_trial(&app).await;
        assert_eq!(stats, PassStats { failed: 1, ..PassStats::default() }, "{wrong}");
        assert!(fake.requests(Method::POST, "/v1/subscriptions").is_empty());
        // Still on its trial's limits, and tried again next pass.
        assert_eq!(account(&app).await.plan, Plan::Trial);
        assert_eq!(app.grant_raw(&unique_tenant("cus_price"), 1).await.status, StatusCode::OK);
        leave_no_trial(&app).await;
    }
}

#[tokio::test]
async fn a_card_for_an_invoice_stripe_has_settled_is_kept() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, GOOD_CARD).await;
    end_trial(&app).await;
    let sub = billing_row(&app).await.subscription_id.unwrap();
    let settled = invoice_id("settled");
    let failed = event("invoice.payment_failed", json!({ "id": settled, "customer": customer, "subscription": sub }));
    webhook(&app, &failed).await;
    // Stripe's own retry paid it before the new card arrived: paying it
    // again is refused, but the card is kept and the event handled.
    fake.settle_invoice(&settled);
    let other_card = "pm_card_mastercard";
    give_card_again(&app, &fake, &customer, other_card).await;
    assert_eq!(billing_row(&app).await.payment_method_id.as_deref(), Some(other_card));
    assert!(billing_row(&app).await.payment_due_by.is_some(), "until Stripe says it's paid");
    webhook(&app, &event("invoice.paid", json!({ "id": settled, "customer": customer }))).await;
    assert_eq!(billing_row(&app).await.payment_due_by, None);
}

#[tokio::test]
async fn a_subscription_still_running_in_stripe_is_not_doubled() {
    let fake = FakeStripe::start().await;
    let (app, customer) = on_trial(&fake, GOOD_CARD).await;
    // Past due, from an earlier attempt: billing again would charge twice.
    let old = fake.add_subscription(&customer, "price_basic", "past_due");
    assert_eq!(end_trial(&app).await.billed, 1);
    assert!(fake.requests(Method::POST, "/v1/subscriptions").is_empty());
    assert_eq!(billing_row(&app).await.subscription_id.as_deref(), Some(old.as_str()));
}

#[tokio::test]
async fn a_suspended_account_is_not_billed_until_it_is_active_again() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake, GOOD_CARD).await;
    accounts::set_status(&app.pool, &app.account_id, false).await.unwrap();
    assert_eq!(end_trial(&app).await, PassStats::default());
    assert_eq!(account(&app).await.plan, Plan::Trial);
    accounts::set_status(&app.pool, &app.account_id, true).await.unwrap();
    assert_eq!(billing::run_for_account(&app.state, &app.account_id).await.unwrap().billed, 1);
}

#[tokio::test]
async fn traffic_still_in_memory_counts_when_the_trial_ends() {
    let fake = FakeStripe::start().await;
    let (app, _) = on_trial(&fake, GOOD_CARD).await;
    // 5,000 actions in the trial's one hour so far, not yet written out:
    // more than Basic's line of 3,600, so the trial fits Startup.
    let second = Utc::now() - TimeDelta::seconds(1);
    for _ in 0..5_000 {
        app.state.traffic.record(&app.account_id, Usage::Grant, second);
    }
    assert_eq!(end_trial(&app).await.billed, 1);
    assert_eq!(account(&app).await.plan, Plan::Startup);
}

#[tokio::test]
async fn traffic_is_recorded_per_hour_as_the_rate_limits_count_it() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_traffic");
    for _ in 0..3 {
        app.grant(&tenant, 10).await;
    }
    let hold = app.reserve(&tenant, 2, 60).await;
    let reservation: Uuid = hold.body["reservation_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(app.commit(&tenant, reservation, 2, &common::new_key()).await.status, StatusCode::OK);
    app.get(&format!("/v1/tenants/{tenant}/wallet")).await;
    app.state.traffic.flush_at(&app.pool, Utc::now() + TimeDelta::seconds(2)).await.unwrap();
    let (actions, peak): (f64, f64) = sqlx::query_as(
        "SELECT SUM(actions), MAX(peak_actions_per_sec) FROM account_traffic_hourly WHERE account_id = $1",
    )
    .bind(&app.account_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(actions, 4.0, "3 grants, and a charge (reserve and commit) as one; reads don't count");
    assert!(peak > 0.0 && peak <= 4.0, "{peak}");
}

#[tokio::test]
async fn without_billing_there_is_no_card_link() {
    let app = TestApp::spawn_with(small_free()).await;
    let tenant = unique_tenant("cus_nobilling");
    for _ in 0..3 {
        app.grant_raw(&tenant, 1).await;
    }
    let res = app.grant_raw(&tenant, 1).await;
    assert_eq!(header(&res, HEADER_UPGRADE_TO), Some("trial"));
    assert_eq!(header(&res, HEADER_CARD_URL), None);
    let (status, _, _) = browse(&app, &format!("/billing/card/{}", card_token(&app).await)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
