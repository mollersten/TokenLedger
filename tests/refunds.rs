//! Refunds of committed charges (`POST /v1/credits/refund`): all or part of a
//! charge comes back as permanent credits, never more than it took, once per
//! idempotency key, and optionally takes back the item the charge paid for.

mod common;

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use common::{TestApp, new_key, reservation_id, unique_tenant};
use serde_json::json;
use uuid::Uuid;

/// A committed charge of `credits` for `tenant`; returns its id.
async fn charge(app: &TestApp, tenant: &str, credits: i64) -> Uuid {
    let id = reservation_id(&app.reserve(tenant, credits, 300).await);
    let res = app.commit(tenant, id, credits, &new_key()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    id
}

async fn refund(app: &TestApp, key: &str, body: serde_json::Value) -> common::TestResponse {
    app.post("/v1/credits/refund", key, body).await
}

#[tokio::test]
async fn full_refund_returns_the_charge() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_full");
    app.grant(&tenant, 100).await;
    let id = charge(&app, &tenant, 30).await;
    assert_eq!(app.balances(&tenant).await, (70, 0));

    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id, "reason": "duplicate order" })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["refunded_credits"], 30);
    assert_eq!(res.body["total_refunded_credits"], 30);
    assert_eq!(res.body["charged_credits"], 30);
    assert_eq!(res.body["available_credits"], 100);
    assert_eq!(app.balances(&tenant).await, (100, 0));
    assert_eq!(app.count_ledger(&tenant, "REFUND").await, 1);
    let last = app.ledger_for(id).await.pop().unwrap();
    assert_eq!(last, ("REFUND".to_owned(), 30, 0));
    app.assert_ledger_reconciles(&tenant).await;
}

#[tokio::test]
async fn partial_refunds_never_exceed_the_charge() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_part");
    app.grant(&tenant, 100).await;
    let id = charge(&app, &tenant, 30).await;

    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id, "credits": 10 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["total_refunded_credits"], 10);

    // 25 more would make 35 of a 30-credit charge.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id, "credits": 25 })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", res.body);
    assert_eq!(res.body["error"], "refund_exceeds_charge");
    assert_eq!(res.body["refundable_credits"], 20);

    // No amount: everything left.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["refunded_credits"], 20);
    assert_eq!(res.body["total_refunded_credits"], 30);

    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", res.body);
    assert_eq!(res.body["refundable_credits"], 0);
    assert_eq!(app.balances(&tenant).await, (100, 0));
    app.assert_ledger_reconciles(&tenant).await;
}

#[tokio::test]
async fn a_repeated_refund_replays_instead_of_refunding_twice() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_replay");
    app.grant(&tenant, 100).await;
    let id = charge(&app, &tenant, 30).await;
    let key = new_key();
    let body = json!({ "tenant_id": tenant, "reservation_id": id, "credits": 10 });

    let first = refund(&app, &key, body.clone()).await;
    let again = refund(&app, &key, body).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body, first.body);
    assert_eq!(app.balances(&tenant).await, (80, 0));
    assert_eq!(app.count_ledger(&tenant, "REFUND").await, 1);
}

#[tokio::test]
async fn only_a_committed_charge_can_be_refunded() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_pending");
    app.grant(&tenant, 100).await;
    let pending = reservation_id(&app.reserve(&tenant, 10, 300).await);
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": pending })).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.body);
    assert_eq!(res.body["error"], "charge_not_refundable");
    assert_eq!(res.body["status"], "PENDING");

    let released = reservation_id(&app.reserve(&tenant, 10, 300).await);
    app.release(&tenant, released, &new_key()).await;
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": released })).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.body);
    assert_eq!(res.body["status"], "RELEASED");

    // A charge committed at 0 took nothing, so there is nothing to refund.
    let free = reservation_id(&app.reserve(&tenant, 10, 300).await);
    app.commit(&tenant, free, 0, &new_key()).await;
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": free })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", res.body);
    assert_eq!(app.count_ledger(&tenant, "REFUND").await, 0);
}

#[tokio::test]
async fn a_charge_belongs_to_its_own_customer() {
    let app = TestApp::spawn().await;
    let owner = unique_tenant("cus_refund_owner");
    let other = unique_tenant("cus_refund_other");
    app.grant(&owner, 100).await;
    app.grant(&other, 100).await;
    let id = charge(&app, &owner, 30).await;

    let res = refund(&app, &new_key(), json!({ "tenant_id": other, "reservation_id": id })).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.body);
    assert_eq!(res.body["error"], "reservation_not_found");
    assert_eq!(app.balances(&other).await, (100, 0));

    // Nor can another account refund it.
    let (_, other_api) = app.second_account(backend::accounts::NewAccount::unlimited("refund isolation")).await;
    let res = common::post(&other_api, "/v1/credits/refund", &new_key(), json!({ "tenant_id": owner, "reservation_id": id }))
        .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(app.balances(&owner).await, (70, 0));
}

#[tokio::test]
async fn refunded_credits_are_permanent_even_when_the_charge_spent_expiring_ones() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_bucket");
    app.grant_expiring(&tenant, 50, Utc::now() + ChronoDuration::hours(1)).await;
    let id = charge(&app, &tenant, 30).await;
    // 20 expiring left; the refund adds 30 permanent.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(app.wallet_state(&tenant).await, (50, 0, 20));
    app.assert_buckets_reconcile(&tenant).await;
    app.assert_ledger_reconciles(&tenant).await;
}

#[tokio::test]
async fn revoke_item_takes_back_what_the_charge_paid_for() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_item");
    app.grant(&tenant, 100).await;
    let item = json!({ "tenant_id": tenant, "feature": "lookup", "item_key": "email:p_1", "estimate_credits": 5, "ttl_seconds": 60 });

    let res = app.post("/v1/credits/reserve", &new_key(), item.clone()).await;
    let id = reservation_id(&res);
    assert_eq!(app.commit(&tenant, id, 5, &new_key()).await.status, StatusCode::OK);
    assert_eq!(app.count_owned_items(&tenant).await, 1);

    // Refunding without revoke_item keeps the item owned.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id, "credits": 2 })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["item_revoked"], false);
    assert_eq!(app.count_owned_items(&tenant).await, 1);

    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": id, "revoke_item": true })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["refunded_credits"], 3);
    assert_eq!(res.body["item_revoked"], true);
    assert_eq!(app.count_owned_items(&tenant).await, 0);

    // The next request for the item is charged again.
    let res = app.post("/v1/credits/reserve", &new_key(), item).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["already_charged"], false);
    assert_eq!(app.balances(&tenant).await, (95, 5));

    // revoke_item on a plain charge is a mistake, not ignored.
    let plain = charge(&app, &tenant, 1).await;
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": plain, "revoke_item": true })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", res.body);
    assert_eq!(res.body["error"], "not_an_item_charge");
}

#[tokio::test]
async fn refund_requests_are_validated() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_invalid");
    app.grant(&tenant, 100).await;
    let id = charge(&app, &tenant, 10).await;
    for body in [
        json!({ "tenant_id": tenant, "reservation_id": id, "credits": 0 }),
        json!({ "tenant_id": tenant, "reservation_id": id, "credits": -5 }),
        json!({ "tenant_id": tenant, "reservation_id": id, "amount": 5 }),
        json!({ "tenant_id": tenant, "reservation_id": "not-a-uuid" }),
    ] {
        let res = refund(&app, &new_key(), body.clone()).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}: {}", res.body);
    }
    assert_eq!(app.balances(&tenant).await, (90, 0));
}

#[tokio::test]
async fn concurrent_refunds_never_exceed_the_charge() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_race");
    app.grant(&tenant, 100).await;
    let id = charge(&app, &tenant, 30).await;
    // Two different refunds of 20 each: only one fits in a 30-credit charge.
    let a = json!({ "tenant_id": tenant, "reservation_id": id, "credits": 20 });
    let (key_a, key_b) = (new_key(), new_key());
    let (first, second) = tokio::join!(refund(&app, &key_a, a.clone()), refund(&app, &key_b, a));
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNPROCESSABLE_ENTITY], "{} / {}", first.body, second.body);
    assert_eq!(app.balances(&tenant).await, (90, 0));
    assert_eq!(app.count_ledger(&tenant, "REFUND").await, 1);
    app.assert_ledger_reconciles(&tenant).await;
}

#[tokio::test]
async fn a_racing_duplicate_refund_applies_once_including_its_item_revocation() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_dup");
    app.grant(&tenant, 100).await;
    let item = json!({ "tenant_id": tenant, "feature": "lookup", "item_key": "email:p_dup", "estimate_credits": 5, "ttl_seconds": 60 });
    let id = reservation_id(&app.post("/v1/credits/reserve", &new_key(), item).await);
    app.commit(&tenant, id, 5, &new_key()).await;

    let key = new_key();
    let body = json!({ "tenant_id": tenant, "reservation_id": id, "credits": 2, "revoke_item": true });
    let (first, second) = tokio::join!(refund(&app, &key, body.clone()), refund(&app, &key, body));
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert_eq!(first.body, second.body, "the duplicate replays the first answer");
    assert_eq!(app.count_ledger(&tenant, "REFUND").await, 1);
    assert_eq!(app.count_owned_items(&tenant).await, 0);
    assert_eq!(app.balances(&tenant).await, (97, 0));
    app.assert_ledger_reconciles(&tenant).await;
}

#[tokio::test]
async fn an_item_can_be_revoked_after_a_full_refund_but_not_once_bought_again() {
    let app = TestApp::spawn().await;
    let tenant = unique_tenant("cus_refund_revoke_later");
    app.grant(&tenant, 100).await;
    let item = json!({ "tenant_id": tenant, "feature": "lookup", "item_key": "email:p_later", "estimate_credits": 5, "ttl_seconds": 60 });
    let first = reservation_id(&app.post("/v1/credits/reserve", &new_key(), item.clone()).await);
    app.commit(&tenant, first, 5, &new_key()).await;

    // Refunded in full, item kept.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": first })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(app.count_owned_items(&tenant).await, 1);

    // Then the item is taken back, with nothing left to refund.
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": first, "revoke_item": true })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["refunded_credits"], 0);
    assert_eq!(res.body["item_revoked"], true);
    assert_eq!(app.count_owned_items(&tenant).await, 0);

    // Bought again by a new charge: the old charge can't take it back.
    let second = reservation_id(&app.post("/v1/credits/reserve", &new_key(), item).await);
    app.commit(&tenant, second, 5, &new_key()).await;
    let res = refund(&app, &new_key(), json!({ "tenant_id": tenant, "reservation_id": first, "revoke_item": true })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", res.body);
    assert_eq!(res.body["error"], "item_not_owned");
    assert_eq!(app.count_owned_items(&tenant).await, 1, "the new purchase stays owned");
    assert_eq!(app.balances(&tenant).await, (95, 0));
    app.assert_ledger_reconciles(&tenant).await;
}
