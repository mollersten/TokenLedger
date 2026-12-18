//! Test mode: a `sl_test_` key belongs to the account's test account, whose
//! customers and balances are separate from the real ones. It is never
//! billed, never prompted to upgrade, never starts a grace period, and has
//! fixed limits of its own.

mod common;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use backend::{
    accounts::{self, NewAccount, TEST_ACTIONS_PER_SEC, TEST_KEY_PREFIX},
    auth::{HEADER_CARD_URL, HEADER_UPGRADE_TO},
};
use common::{Api, TestApp, fake_stripe::FakeStripe, new_key, post, unique_tenant};
use serde_json::json;
use tower::ServiceExt;

async fn test_api(app: &TestApp) -> (String, Api) {
    let key = accounts::issue_test_key(&app.pool, &app.account_id, Some("test"))
        .await
        .expect("issue test key")
        .expect("live account exists");
    assert!(key.secret.starts_with(TEST_KEY_PREFIX));
    assert_ne!(key.account_id, app.account_id, "a test key belongs to the test account");
    (key.account_id, app.api.with_key(Some(&key.secret)))
}

async fn balance(api: &Api, tenant: &str) -> serde_json::Value {
    let res = common::send(api, Method::GET, &format!("/v1/tenants/{tenant}/wallet"), None, None).await;
    if res.status == StatusCode::OK { res.body["available_credits"].clone() } else { json!(null) }
}

#[tokio::test]
async fn test_and_live_customers_are_separate() {
    let app = TestApp::spawn().await;
    let (test_account, test) = test_api(&app).await;
    let tenant = unique_tenant("cus_mode");

    app.grant(&tenant, 100).await;
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 7 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);

    assert_eq!(balance(&app.api, &tenant).await, json!(100));
    assert_eq!(balance(&test, &tenant).await, json!(7));
    assert_eq!(app.balances(&tenant).await, (100, 0));
    assert_eq!(common::balances(&app.pool, &test_account, &tenant).await, (7, 0));

    // A second test key reaches the same test account.
    let again = accounts::issue_test_key(&app.pool, &app.account_id, None).await.unwrap().unwrap();
    assert_eq!(again.account_id, test_account);
    // A test account has no test account of its own.
    assert!(accounts::issue_test_key(&app.pool, &test_account, None).await.unwrap().is_none());
    let account = accounts::get_account(&app.pool, &test_account).await.unwrap().unwrap();
    assert_eq!(account.live_account_id.as_deref(), Some(app.account_id.as_str()));
}

#[tokio::test]
async fn test_keys_never_get_upgrade_prompts_or_a_grace_period() {
    // A free live account, so a live key would be pointed to an upgrade.
    let app = TestApp::spawn_with(NewAccount::free("test mode prompts")).await;
    let (test_account, test) = test_api(&app).await;
    let tenant = unique_tenant("cus_mode_limits");
    post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1000 })).await;

    // Go well over the test rate limit, all at once.
    let mut limited = 0;
    for _ in 0..(TEST_ACTIONS_PER_SEC * 3) {
        let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
        assert!(res.headers.get(HEADER_UPGRADE_TO).is_none(), "test responses never prompt: {:?}", res.headers);
        assert!(res.headers.get(HEADER_CARD_URL).is_none());
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(res.body["error"], "rate_limited", "{}", res.body);
            limited += 1;
        }
    }
    assert!(limited > 0, "the test rate limit applies");
    let grace: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT grace_ends_at FROM accounts WHERE id = $1")
            .bind(&test_account)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(grace.is_none(), "a test account never starts a grace period");
    // The live account's own limits weren't touched.
    let live_grace: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT grace_ends_at FROM accounts WHERE id = $1")
            .bind(&app.account_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(live_grace.is_none());
}

#[tokio::test]
async fn a_test_account_has_no_card_link() {
    let fake = FakeStripe::start().await;
    let app = TestApp::spawn_with_billing(NewAccount::free("test mode card"), fake.billing()).await;
    let (test_account, _) = test_api(&app).await;
    let token: String = sqlx::query_scalar("SELECT card_token FROM accounts WHERE id = $1")
        .bind(&test_account)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let request = Request::builder().uri(format!("/billing/card/{token}")).body(Body::empty()).unwrap();
    let response = app.api.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_revoked_test_key_is_refused_and_malformed_ones_too() {
    let app = TestApp::spawn_full(NewAccount::unlimited("test mode revoke"), std::time::Duration::ZERO).await;
    let key = accounts::issue_test_key(&app.pool, &app.account_id, None).await.unwrap().unwrap();
    let test = app.api.with_key(Some(&key.secret));
    let tenant = unique_tenant("cus_mode_revoke");
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);

    assert!(accounts::revoke_key(&app.pool, &key.id).await.unwrap());
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.body);

    let wrong = format!("tl_tset_{}", &key.secret[TEST_KEY_PREFIX.len()..]);
    let res = post(&app.api.with_key(Some(&wrong)), "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 }))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn suspending_the_live_account_stops_its_test_keys_too() {
    let app = TestApp::spawn_full(NewAccount::unlimited("test mode suspend"), std::time::Duration::ZERO).await;
    let (_, test) = test_api(&app).await;
    let tenant = unique_tenant("cus_mode_suspend");
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);

    assert!(accounts::set_status(&app.pool, &app.account_id, false).await.unwrap());
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert_eq!(res.body["error"], "account_suspended");

    assert!(accounts::set_status(&app.pool, &app.account_id, true).await.unwrap());
    let res = post(&test, "/v1/credits/grant", &new_key(), json!({ "tenant_id": tenant, "amount": 1 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
}

#[tokio::test]
async fn a_test_account_copies_item_retention_and_takes_no_live_keys() {
    let app = TestApp::spawn().await;
    sqlx::query("UPDATE accounts SET item_retention_days = 30 WHERE id = $1")
        .bind(&app.account_id)
        .execute(&app.pool)
        .await
        .unwrap();
    let (test_account, _) = test_api(&app).await;
    assert_eq!(accounts::item_retention_days(&app.pool, &test_account).await.unwrap(), Some(30));
    // A later change on the live account carries over.
    accounts::set_item_retention_days(&app.pool, &app.account_id, Some(90)).await.unwrap();
    assert_eq!(accounts::item_retention_days(&app.pool, &test_account).await.unwrap(), Some(90));
    assert!(accounts::issue_key(&app.pool, &test_account, None).await.is_err(), "live keys only for real accounts");
}
