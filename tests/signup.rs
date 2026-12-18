//! Self-serve sign-up: the website's form emails a confirmation link, and
//! confirming creates a free account and emails its live key, sandbox key
//! and the docs. Against a fake Resend; local database only.

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use backend::{
    AppState,
    accounts::{self, Account, NewAccount, Plan},
    router,
    signup::{self, SignupConfig},
};
use common::{
    TestResponse,
    fake_resend::{FakeResend, fake_resend},
    test_pool,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const SITE: &str = "https://strictledger.test";

struct Site {
    router: Router,
    pool: PgPool,
    resend: Arc<Mutex<FakeResend>>,
}

/// Limits high enough that tests running at the same time don't trip them.
fn roomy() -> SignupConfig {
    let mut config = SignupConfig::for_site(SITE);
    config.per_ip_per_hour = 1_000;
    config.per_hour_in_all = i64::MAX;
    config.per_day_in_all = i64::MAX;
    config
}

async fn site(config: SignupConfig) -> Site {
    site_with_slots(config, signup::MAX_CONCURRENT).await
}

async fn site_with_slots(config: SignupConfig, slots: usize) -> Site {
    let pool = test_pool().await;
    let (mailer, resend) = fake_resend(0).await;
    let state = AppState::with_auth_cache_ttl(pool.clone(), Duration::ZERO)
        .with_mailer(Arc::new(mailer))
        .with_signup(config)
        .with_signup_slots(slots);
    Site { router: router(state), pool, resend }
}

fn unique_email() -> String {
    format!("dev_{}@example.test", Uuid::new_v4().simple())
}

/// A client network no other test uses: a random IPv6 /64.
fn unique_ip() -> String {
    let b = *Uuid::new_v4().as_bytes();
    format!("2001:db8:{:x}:{:x}::1", u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]]))
}

async fn call(router: &Router, method: Method, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> TestResponse {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = match body {
        Some(b) => builder.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    TestResponse { status, body, headers, replayed: false }
}

impl Site {
    async fn sign_up(&self, email: &str, ip: &str) -> TestResponse {
        call(&self.router, Method::POST, "/signup", &[("fly-client-ip", ip)], Some(json!({ "email": email }))).await
    }

    async fn confirm(&self, token: &str) -> TestResponse {
        call(&self.router, Method::POST, "/signup/verify", &[], Some(json!({ "token": token }))).await
    }

    fn emails_to(&self, to: &str) -> Vec<Value> {
        let received = &self.resend.lock().unwrap().received;
        received.iter().map(|(_, body)| body.clone()).filter(|e| e["to"] == json!([to])).collect()
    }

    fn fail_next(&self, n: usize) {
        self.resend.lock().unwrap().failures_left = n;
    }

    async fn accounts_of(&self, email: &str) -> Vec<Account> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM accounts WHERE owner_email = $1 ORDER BY created_at")
            .bind(email)
            .fetch_all(&self.pool)
            .await
            .unwrap();
        let mut found = Vec::new();
        for id in ids {
            found.push(accounts::get_account(&self.pool, &id).await.unwrap().unwrap());
        }
        found
    }

    /// (all live keys, unrevoked live keys) of an account.
    async fn live_keys(&self, account_id: &str) -> (i64, i64) {
        sqlx::query_as(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE revoked_at IS NULL) FROM api_keys WHERE account_id = $1",
        )
        .bind(account_id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn signup_rows(&self, email: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM signups WHERE email = $1").bind(email).fetch_one(&self.pool).await.unwrap()
    }
}

/// The token in a confirmation email's link.
fn link_token(email: &Value) -> String {
    let text = email["text"].as_str().unwrap();
    let link = format!("{SITE}/verify#");
    let at = text.find(&link).unwrap_or_else(|| panic!("no link in {text}")) + link.len();
    text[at..at + 64].to_owned()
}

/// A secret from the keys email.
fn key_in(email: &Value, prefix: &str) -> String {
    let text = email["text"].as_str().unwrap();
    let at = text.find(prefix).unwrap_or_else(|| panic!("no {prefix} key in {text}"));
    text[at..at + accounts::KEY_LEN].to_owned()
}

fn with_key(router: &Router, key: &str) -> common::Api {
    common::Api { router: router.clone(), api_key: Some(key.to_owned()) }
}

#[tokio::test]
async fn signing_up_and_confirming_creates_a_free_account_and_emails_its_keys() {
    let site = site(roomy()).await;
    let email = unique_email();
    let typed = format!("  {}  ", email.to_uppercase());

    let asked = site.sign_up(&typed, &unique_ip()).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.body);
    assert_eq!(asked.body, json!({ "status": "check_your_email", "email": email }));
    let sent = site.emails_to(&email);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["subject"], "Confirm your email for StrictLedger");
    let token = link_token(&sent[0]);
    assert!(sent[0]["html"].as_str().unwrap().contains(&format!("{SITE}/verify#{token}")));
    // Nothing is created before the address is confirmed, and only the
    // token's hash is kept.
    assert!(site.accounts_of(&email).await.is_empty());
    let (by_hash, by_token): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE token_hash = $1), COUNT(*) FILTER (WHERE s::text LIKE '%' || $2 || '%') \
         FROM signups s WHERE email = $3",
    )
    .bind(accounts::hash_secret(&token))
    .bind(&token)
    .bind(&email)
    .fetch_one(&site.pool)
    .await
    .unwrap();
    assert_eq!((by_hash, by_token), (1, 0));

    let confirmed = site.confirm(&token).await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.body);
    assert_eq!(confirmed.body, json!({ "status": "keys_sent", "email": email }));
    let created = site.accounts_of(&email).await;
    assert_eq!(created.len(), 1);
    assert_eq!((created[0].plan, created[0].name.as_str()), (Plan::Free, email.as_str()));

    let sent = site.emails_to(&email);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1]["subject"], "Your StrictLedger API keys");
    let text = sent[1]["text"].as_str().unwrap();
    assert!(text.contains("npm install strictledger-sdk") && text.contains("TokenLedgerSDK#readme"), "{text}");
    let (live, test) = (key_in(&sent[1], "sl_live_"), key_in(&sent[1], "sl_test_"));
    let settings = common::send(&with_key(&site.router, &live), Method::GET, "/v1/settings", None, None).await;
    assert_eq!((settings.status, settings.body["mode"].clone()), (StatusCode::OK, json!("hard_cap")));
    let sandbox = common::send(&with_key(&site.router, &test), Method::GET, "/v1/settings", None, None).await;
    assert_eq!(sandbox.status, StatusCode::OK);

    // Opening the link again changes nothing and sends nothing.
    let again = site.confirm(&token).await;
    assert_eq!((again.status, again.body.clone()), (StatusCode::OK, json!({ "status": "keys_sent", "email": email })));
    assert_eq!(site.emails_to(&email).len(), 2);
    assert_eq!(site.accounts_of(&email).await.len(), 1);
    assert_eq!(site.live_keys(&created[0].id).await, (1, 1));

    // Signing up again: the same answer, a note instead of a link, and no
    // second account.
    let twice = site.sign_up(&email, &unique_ip()).await;
    assert_eq!((twice.status, twice.body.clone()), (asked.status, asked.body.clone()));
    let sent = site.emails_to(&email);
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2]["subject"], "Your StrictLedger account");
    assert!(!sent[2]["text"].as_str().unwrap().contains("/verify#"));
    assert_eq!(site.accounts_of(&email).await.len(), 1);
}

#[tokio::test]
async fn bad_addresses_links_and_bodies_are_refused() {
    let site = site(roomy()).await;
    let ip = unique_ip();
    for bad in ["", "not-an-email", "ada@example", "ada lovelace@example.com"] {
        let r = site.sign_up(bad, &ip).await;
        assert_eq!((r.status, r.body["error"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_email")), "{bad:?}");
    }
    let r = call(&site.router, Method::POST, "/signup", &[], Some(json!({ "email": unique_email(), "name": "x" }))).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_request")));
    let r = call(&site.router, Method::POST, "/signup/verify", &[], Some(json!({}))).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_request")));

    // The hidden field filled in (a bot): the usual answer, nothing sent or kept.
    let email = unique_email();
    for field in ["ref_code", "website"] {
        let r = call(&site.router, Method::POST, "/signup", &[], Some(json!({ "email": email, field: "spam.example" }))).await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    assert!(site.emails_to(&email).is_empty());
    assert_eq!(site.signup_rows(&email).await, 0);

    for token in ["", "short", &"A".repeat(64), &format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())] {
        let r = site.confirm(token).await;
        assert_eq!((r.status, r.body["error"].clone()), (StatusCode::NOT_FOUND, json!("invalid_link")), "{token:?}");
    }

    // An expired link creates nothing.
    let email = unique_email();
    site.sign_up(&email, &unique_ip()).await;
    let token = link_token(&site.emails_to(&email)[0]);
    sqlx::query("UPDATE signups SET expires_at = NOW() - INTERVAL '1 minute' WHERE email = $1")
        .bind(&email)
        .execute(&site.pool)
        .await
        .unwrap();
    let r = site.confirm(&token).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::NOT_FOUND, json!("link_expired")));
    assert!(site.accounts_of(&email).await.is_empty());
}

#[tokio::test]
async fn sign_ups_are_limited_per_network_per_address_and_in_all() {
    let mut config = roomy();
    config.per_ip_per_hour = 2;
    let site = site(config).await;
    let ip = unique_ip();
    for _ in 0..2 {
        assert_eq!(site.sign_up(&unique_email(), &ip).await.status, StatusCode::ACCEPTED);
    }
    let refused = site.sign_up(&unique_email(), &ip).await;
    assert_eq!((refused.status, refused.body["error"].clone()), (StatusCode::TOO_MANY_REQUESTS, json!("rate_limited")));
    assert_eq!(refused.headers[header::RETRY_AFTER], "3600");

    // An address gets three emails a day; after that the answer is the same
    // but nothing is sent, so the form can't flood an inbox.
    let site = self::site(roomy()).await;
    let email = unique_email();
    for _ in 0..4 {
        let r = site.sign_up(&email, &unique_ip()).await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    assert_eq!(site.emails_to(&email).len(), 3);
    assert_eq!(site.signup_rows(&email).await, 3);

    // Everyone together.
    let mut config = roomy();
    config.per_hour_in_all = 0;
    let busy = self::site(config).await;
    let email = unique_email();
    let r = busy.sign_up(&email, &unique_ip()).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("signup_busy")));
    assert!(busy.emails_to(&email).is_empty());
}

#[tokio::test]
async fn when_resend_fails_nothing_is_lost_and_the_link_can_be_opened_again() {
    let site = site(roomy()).await;
    let email = unique_email();

    // The confirmation email isn't accepted: an error, and nothing counts.
    site.fail_next(1);
    let r = site.sign_up(&email, &unique_ip()).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("email_unavailable")));
    assert_eq!(site.signup_rows(&email).await, 0);
    assert_eq!(site.sign_up(&email, &unique_ip()).await.status, StatusCode::ACCEPTED);
    let token = link_token(site.emails_to(&email).last().unwrap());

    // The keys email isn't accepted: the account exists, but its keys are
    // revoked again, and opening the link again sends a working pair.
    site.fail_next(1);
    let r = site.confirm(&token).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("email_unavailable")));
    let created = site.accounts_of(&email).await;
    assert_eq!(created.len(), 1);
    assert_eq!(site.live_keys(&created[0].id).await, (1, 0));

    let r = site.confirm(&token).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({ "status": "keys_sent", "email": email })));
    assert_eq!(site.accounts_of(&email).await.len(), 1);
    assert_eq!(site.live_keys(&created[0].id).await, (2, 1));
    let keys = site.emails_to(&email).into_iter().filter(|e| e["subject"] == "Your StrictLedger API keys").collect::<Vec<_>>();
    assert_eq!(keys.len(), 2, "one refused, one sent");
    let live = key_in(keys.last().unwrap(), "sl_live_");
    let ok = common::send(&with_key(&site.router, &live), Method::GET, "/v1/settings", None, None).await;
    assert_eq!(ok.status, StatusCode::OK);
}

#[tokio::test]
async fn clicking_twice_at_once_sends_one_pair_of_keys() {
    let site = site(roomy()).await;
    let email = unique_email();
    site.sign_up(&email, &unique_ip()).await;
    let token = link_token(&site.emails_to(&email)[0]);
    let (a, b) = tokio::join!(site.confirm(&token), site.confirm(&token));
    let mut statuses = [a.body["status"].as_str().unwrap().to_owned(), b.body["status"].as_str().unwrap().to_owned()];
    statuses.sort();
    assert!(
        statuses == ["keys_sent", "keys_sent"] || statuses == ["keys_sent", "sending"],
        "{statuses:?}: {:?} {:?}",
        a.body,
        b.body
    );
    let accounts = site.accounts_of(&email).await;
    assert_eq!(accounts.len(), 1);
    assert_eq!(site.live_keys(&accounts[0].id).await, (1, 1));
    let keys = site.emails_to(&email).into_iter().filter(|e| e["subject"] == "Your StrictLedger API keys").count();
    assert_eq!(keys, 1);
}

#[tokio::test]
async fn two_links_for_one_address_make_one_account() {
    let site = site(roomy()).await;
    let email = unique_email();
    site.sign_up(&email, &unique_ip()).await;
    site.sign_up(&email, &unique_ip()).await;
    let sent = site.emails_to(&email);
    let (first, second) = (link_token(&sent[0]), link_token(&sent[1]));
    assert_ne!(first, second);
    assert_eq!(site.confirm(&second).await.body["status"], "keys_sent");
    let r = site.confirm(&first).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({ "status": "account_exists", "email": email })));
    assert_eq!(site.accounts_of(&email).await.len(), 1);
    // And it stays that way when opened again.
    assert_eq!(site.confirm(&first).await.body["status"], "account_exists");
}

#[tokio::test]
async fn the_website_may_call_from_the_browser_and_other_sites_may_not() {
    let site = site(roomy()).await;
    let preflight = |origin: &'static str, path: &'static str| {
        let router = site.router.clone();
        async move {
            call(
                &router,
                Method::OPTIONS,
                path,
                &[("origin", origin), ("access-control-request-method", "POST"), ("access-control-request-headers", "content-type")],
                None,
            )
            .await
        }
    };
    for path in ["/signup", "/signup/verify"] {
        let ok = preflight(SITE, path).await;
        assert_eq!(ok.status, StatusCode::NO_CONTENT);
        assert_eq!(ok.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], SITE);
        assert_eq!(ok.headers[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
        assert_eq!(ok.headers[header::ACCESS_CONTROL_ALLOW_HEADERS], "content-type");
        let www = preflight("https://www.strictledger.test", path).await;
        assert_eq!(www.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://www.strictledger.test");
        let other = preflight("https://evil.example", path).await;
        assert_eq!((other.status, other.body["error"].clone()), (StatusCode::FORBIDDEN, json!("origin_not_allowed")));
        assert!(!other.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
    // Another site's page can't sign its visitors' browsers up for anything,
    // not even with a form post that needs no preflight.
    let email = unique_email();
    let r = call(&site.router, Method::POST, "/signup", &[("origin", "https://evil.example")], Some(json!({ "email": email }))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(site.emails_to(&email).is_empty());
    let r = call(
        &site.router,
        Method::POST,
        "/signup",
        &[("origin", SITE), ("fly-client-ip", &unique_ip())],
        Some(json!({ "email": unique_email() })),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(r.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], SITE);
    // The API itself sends no CORS headers: its key never belongs in a browser.
    let r = call(&site.router, Method::GET, "/v1/settings", &[("origin", SITE)], None).await;
    assert!(!r.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn without_resend_sign_up_is_off() {
    let pool = test_pool().await;
    let router = router(AppState::with_auth_cache_ttl(pool.clone(), Duration::ZERO).with_signup(roomy()));
    let email = unique_email();
    let r = call(&router, Method::POST, "/signup", &[], Some(json!({ "email": email }))).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("signup_unavailable")));
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let r = call(&router, Method::POST, "/signup/verify", &[], Some(json!({ "token": token }))).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("signup_unavailable")));
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signups WHERE email = $1").bind(&email).fetch_one(&pool).await.unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn parallel_sign_ups_from_one_network_stop_at_the_limit() {
    let mut config = roomy();
    config.per_ip_per_hour = 5;
    // Enough slots that all 20 race at the database, as from several
    // machines.
    let site = site_with_slots(config, 20).await;
    // Different addresses in one IPv6 /64 count as one network.
    let prefix = unique_ip().trim_end_matches("::1").to_owned();
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let router = site.router.clone();
            let ip = format!("{prefix}::{:x}", i + 1);
            tokio::spawn(async move {
                call(&router, Method::POST, "/signup", &[("fly-client-ip", &ip)], Some(json!({ "email": unique_email() })))
                    .await
                    .status
            })
        })
        .collect();
    let (mut accepted, mut refused) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::ACCEPTED => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!((accepted, refused), (5, 15));
}

#[tokio::test]
async fn sign_ups_stop_at_the_daily_total() {
    let mut config = roomy();
    config.per_day_in_all = 0;
    let site = site(config).await;
    let email = unique_email();
    let r = site.sign_up(&email, &unique_ip()).await;
    assert_eq!((r.status, r.body["error"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("signup_busy")));
    assert!(site.emails_to(&email).is_empty());
}

fn keys_emails(site: &Site, email: &str) -> usize {
    site.emails_to(email).iter().filter(|e| e["subject"] == "Your StrictLedger API keys").count()
}

#[tokio::test]
async fn a_new_link_finishes_an_account_whose_keys_never_went_out() {
    // Four emails to one address in this test.
    let mut config = roomy();
    config.per_email_per_day = 10;
    let site = site(config).await;
    let email = unique_email();
    site.sign_up(&email, &unique_ip()).await;
    site.sign_up(&email, &unique_ip()).await;
    let links: Vec<String> = site.emails_to(&email).iter().map(link_token).collect();

    // The first link creates the account, but its keys email is refused.
    site.fail_next(1);
    assert_eq!(site.confirm(&links[0]).await.status, StatusCode::SERVICE_UNAVAILABLE);
    let account = site.accounts_of(&email).await.remove(0);
    assert_eq!(site.live_keys(&account.id).await, (1, 0));

    // Asking again sends a new link, not the note that says the keys went out.
    assert_eq!(site.sign_up(&email, &unique_ip()).await.status, StatusCode::ACCEPTED);
    let sent = site.emails_to(&email);
    assert_eq!(sent.last().unwrap()["subject"], "Confirm your email for StrictLedger");
    let third = link_token(sent.last().unwrap());

    // The second link finishes the job: the same account, one working pair.
    let r = site.confirm(&links[1]).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({ "status": "keys_sent", "email": email })));
    assert_eq!(site.accounts_of(&email).await.len(), 1);
    assert_eq!(site.live_keys(&account.id).await, (2, 1));
    assert_eq!(keys_emails(&site, &email), 2, "one refused, one sent");

    // Every link is done now, and none sends anything more.
    assert_eq!(site.confirm(&links[0]).await.body["status"], "keys_sent");
    assert_eq!(site.confirm(&third).await.body["status"], "account_exists");
    assert_eq!(keys_emails(&site, &email), 2);
    assert_eq!(site.live_keys(&account.id).await, (2, 1));
    // And asking again now gets the note.
    site.sign_up(&email, &unique_ip()).await;
    assert_eq!(site.emails_to(&email).last().unwrap()["subject"], "Your StrictLedger account");
}

#[tokio::test]
async fn a_link_waits_while_another_link_is_emailing_the_keys() {
    let site = site(roomy()).await;
    let email = unique_email();
    site.sign_up(&email, &unique_ip()).await;
    site.sign_up(&email, &unique_ip()).await;
    let links: Vec<String> = site.emails_to(&email).iter().map(link_token).collect();
    site.fail_next(1);
    assert_eq!(site.confirm(&links[0]).await.status, StatusCode::SERVICE_UNAVAILABLE);
    let lease = |secs: i64| {
        let pool = site.pool.clone();
        let hash = accounts::hash_secret(&links[0]);
        async move {
            sqlx::query("UPDATE signups SET sending_until = NOW() + make_interval(secs => $2) WHERE token_hash = $1")
                .bind(hash)
                .bind(secs as f64)
                .execute(&pool)
                .await
                .unwrap();
        }
    };

    // The first link is emailing the keys right now: the second waits.
    lease(60).await;
    let r = site.confirm(&links[1]).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::ACCEPTED, json!({ "status": "sending", "email": email })));
    assert_eq!(keys_emails(&site, &email), 1, "only the refused one");

    // Its process died mid-send: once the lease lapses, the second finishes.
    lease(-1).await;
    let r = site.confirm(&links[1]).await;
    assert_eq!((r.status, r.body["status"].clone()), (StatusCode::OK, json!("keys_sent")));
    let accounts = site.accounts_of(&email).await;
    assert_eq!(accounts.len(), 1);
    assert_eq!(site.live_keys(&accounts[0].id).await, (2, 1));
}

#[tokio::test]
async fn an_account_made_by_hand_is_found_whatever_the_case() {
    let site = site(roomy()).await;
    let email = unique_email();
    // A link from before the account was made.
    site.sign_up(&email, &unique_ip()).await;
    let token = link_token(&site.emails_to(&email)[0]);
    let mut by_hand = NewAccount::free("made by hand");
    by_hand.owner_email = Some(email.to_uppercase());
    let account = accounts::create_account(&site.pool, &by_hand).await.unwrap();

    let r = site.confirm(&token).await;
    assert_eq!((r.status, r.body["status"].clone()), (StatusCode::OK, json!("account_exists")));
    site.sign_up(&email, &unique_ip()).await;
    let sent = site.emails_to(&email);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1]["subject"], "Your StrictLedger account");
    assert_eq!(keys_emails(&site, &email), 0);
    assert_eq!(site.live_keys(&account.id).await, (0, 0));
}

#[tokio::test]
async fn old_sign_ups_are_deleted_unless_their_keys_are_still_owed() {
    let site = site(roomy()).await;
    let (done, owed, unconfirmed) = (unique_email(), unique_email(), unique_email());
    for email in [&done, &owed, &unconfirmed] {
        site.sign_up(email, &unique_ip()).await;
    }
    site.confirm(&link_token(&site.emails_to(&done)[0])).await;
    site.fail_next(1);
    site.confirm(&link_token(&site.emails_to(&owed)[0])).await;
    sqlx::query("UPDATE signups SET created_at = NOW() - INTERVAL '31 days' WHERE email = ANY($1)")
        .bind(vec![done.clone(), owed.clone(), unconfirmed.clone()])
        .execute(&site.pool)
        .await
        .unwrap();
    assert!(signup::prune(&site.pool).await.unwrap() >= 2);
    assert_eq!(
        (site.signup_rows(&done).await, site.signup_rows(&owed).await, site.signup_rows(&unconfirmed).await),
        (0, 1, 0)
    );
    // The owed account still gets a link that finishes it.
    site.sign_up(&owed, &unique_ip()).await;
    let r = site.confirm(&link_token(site.emails_to(&owed).last().unwrap())).await;
    assert_eq!(r.body["status"], "keys_sent");
    assert_eq!(site.accounts_of(&owed).await.len(), 1);
}

#[tokio::test]
async fn a_flood_of_sign_ups_leaves_the_api_its_database_connections() {
    test_pool().await; // migrated
    let url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| common::DEFAULT_TEST_DATABASE_URL.to_owned());
    let pool = backend::connect(&url, 4).await.unwrap();
    let (mailer, _resend) = fake_resend(0).await;
    let router = router(
        AppState::with_auth_cache_ttl(pool.clone(), Duration::ZERO).with_mailer(Arc::new(mailer)).with_signup(roomy()),
    );
    // Hold the lock every sign-up waits for, as a slow database would.
    let mut holder = PgConnection::connect(&url).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('signup-limits', 0))").execute(&mut holder).await.unwrap();
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let router = router.clone();
            tokio::spawn(async move {
                let ip = unique_ip();
                let r = call(&router, Method::POST, "/signup", &[("fly-client-ip", &ip)], Some(json!({ "email": unique_email() })))
                    .await;
                (r.status, r.body["error"].clone())
            })
        })
        .collect();
    // Nine are turned away at once; the other three hold every slot,
    // waiting on the lock, so none can be freed before the unlock.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tasks.iter().filter(|t| t.is_finished()).count() < 12 - signup::MAX_CONCURRENT {
        assert!(tokio::time::Instant::now() < deadline, "the busy answers didn't come");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(tasks.iter().filter(|t| t.is_finished()).count(), 12 - signup::MAX_CONCURRENT);
    // Three sign-ups wait with a connection each; the fourth connection is
    // still there for the API.
    let one: i32 = tokio::time::timeout(Duration::from_secs(1), sqlx::query_scalar("SELECT 1").fetch_one(&pool))
        .await
        .expect("the API still gets a connection")
        .unwrap();
    assert_eq!(one, 1);
    sqlx::query("SELECT pg_advisory_unlock(hashtextextended('signup-limits', 0))").execute(&mut holder).await.unwrap();
    let (mut accepted, mut busy) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            (StatusCode::ACCEPTED, _) => accepted += 1,
            (StatusCode::SERVICE_UNAVAILABLE, code) if code == json!("signup_busy") => busy += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((accepted, busy), (signup::MAX_CONCURRENT, 12 - signup::MAX_CONCURRENT));
}
