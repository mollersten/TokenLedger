//! The free plan: actions per hour per account, the one-time grace period,
//! the per-second limit, and upgrading out of it. Only actions (grants and
//! reserves) count toward the hourly limit; everything is limited per second.

mod common;

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode, header};
use backend::{
    AppState,
    accounts::{self, NewAccount, Plan},
    auth::{self, HEADER_GRACE_ENDS, HEADER_LIMIT, HEADER_REMAINING, HEADER_RESET, HEADER_UPGRADE_TO},
    router,
};
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use common::{Api, TestApp, TestResponse, new_key, send, unique_tenant};
use serde_json::json;
use tokio::sync::Barrier;

fn header_num(res: &TestResponse, name: &str) -> Option<i64> {
    res.headers.get(name).map(|v| v.to_str().unwrap().parse().unwrap())
}

/// `(limit, remaining, grace ends)` from the rate-limit headers.
fn quota(res: &TestResponse) -> (i64, i64, Option<i64>) {
    (
        header_num(res, HEADER_LIMIT).unwrap_or_else(|| panic!("no rate-limit headers: {:?}", res.headers)),
        header_num(res, HEADER_REMAINING).unwrap(),
        header_num(res, HEADER_GRACE_ENDS),
    )
}

/// One action: a reserve for a customer who has no wallet. It counts toward
/// the hourly limit and is answered 402 (admitted) without touching any
/// balance, or 429 when the limit refuses it.
async fn act(api: &Api) -> TestResponse {
    let body = json!({ "tenant_id": unique_tenant("cus_act"), "feature": "f", "estimate_credits": 1 });
    send(api, Method::POST, "/v1/credits/reserve", Some(&new_key()), Some(body)).await
}

/// These tests count actions within one clock hour, so don't start one in
/// the last minute of an hour.
async fn away_from_hour_boundary() {
    let now = Utc::now();
    if now.minute() == 59 {
        let wait = 61 - u64::from(now.second());
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// A free account with the per-second limit lifted, so tests can send
/// hundreds of requests quickly. A zero auth cache TTL makes plan changes
/// visible immediately.
async fn free_app_without_per_second_limit() -> TestApp {
    let mut account = NewAccount::free("free plan test");
    account.rate_limit_per_sec = None;
    account.burst_per_sec = None;
    account.read_rate_limit_per_sec = None;
    TestApp::spawn_full(account, Duration::ZERO).await
}

async fn grace_ends_at(app: &TestApp) -> Option<DateTime<Utc>> {
    accounts::get_account(&app.pool, &app.account_id).await.unwrap().unwrap().grace_ends_at
}

async fn hourly_count(app: &TestApp) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(request_count), 0)::int8 FROM account_hourly_usage \
         WHERE account_id = $1 AND hour_start = $2",
    )
    .bind(&app.account_id)
    .bind(auth::hour_start(Utc::now()))
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn free_plan_has_the_documented_limits() {
    away_from_hour_boundary().await;
    let free = NewAccount::free("free");
    assert_eq!(free.plan, Plan::Free);
    assert_eq!(free.hourly_request_limit, Some(120));
    assert_eq!(free.grace_hourly_request_limit, Some(600));
    assert_eq!(free.rate_limit_per_sec, None, "the hourly limit sets the free plan's pace");
    assert_eq!(free.burst_per_sec, Some(5), "actions in any one second");
    assert_eq!(free.read_rate_limit_per_sec, Some(10), "reads per second");
    assert_eq!((free.trial_ends_at, free.monthly_request_limit, free.max_tenants), (None, None, None));

    let app = TestApp::spawn_with(free).await;
    let tenant = unique_tenant("cus_free");
    let res = app.grant(&tenant, 10).await;
    assert_eq!(quota(&res), (120, 119, None));
    let reset = auth::hour_start(Utc::now()) + TimeDelta::hours(1);
    assert_eq!(header_num(&res, HEADER_RESET), Some(reset.timestamp()));

    // Reads don't count, but report where the account stands.
    let res = app.get(&format!("/v1/tenants/{tenant}/wallet")).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(quota(&res), (120, 119, None));
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(quota(&res), (120, 118, None));

    // Accounts without an hourly limit get no rate-limit headers.
    let paid = TestApp::spawn().await;
    let res = paid.grant(&tenant, 10).await;
    assert!(res.headers.get(HEADER_LIMIT).is_none());
}

#[tokio::test]
async fn free_plan_allows_ten_reads_per_second_across_all_keys() {
    away_from_hour_boundary().await;
    let app = TestApp::spawn_with(NewAccount::free("per second")).await;
    let second = accounts::issue_key(&app.pool, &app.account_id, None).await.unwrap();
    let keys = [app.api.clone(), app.api.with_key(Some(&second.secret))];
    let path = format!("/v1/tenants/{}/wallet", unique_tenant("cus_burst"));

    let mut allowed = 0;
    let mut limited = Vec::new();
    for i in 0..14 {
        let res = send(&keys[i % 2], Method::GET, &path, None, None).await;
        match res.status {
            StatusCode::NOT_FOUND => allowed += 1,
            StatusCode::TOO_MANY_REQUESTS => limited.push(res),
            other => panic!("unexpected {other}: {}", res.body),
        }
    }
    assert!((10..=11).contains(&allowed), "both keys share one 10/s budget, got {allowed}");
    assert_eq!(limited[0].body["error"], "rate_limited");
    assert_eq!(limited[0].headers.get(header::RETRY_AFTER).unwrap(), "1");
}

#[tokio::test]
async fn going_over_the_hourly_limit_starts_a_one_time_grace_period() {
    away_from_hour_boundary().await;
    let app = free_app_without_per_second_limit().await;
    let tenant = unique_tenant("cus_grace");
    app.grant(&tenant, 1_000).await;
    let path = format!("/v1/tenants/{tenant}/wallet");

    // Actions 2..=120 are inside the free limit.
    for _ in 2..=120 {
        assert_eq!(act(&app.api).await.status, StatusCode::PAYMENT_REQUIRED);
    }
    assert_eq!(grace_ends_at(&app).await, None, "no grace period before the limit is passed");

    // Action 121 goes over: the grace period starts and the action is
    // allowed at the grace limit.
    let before = Utc::now();
    let res = act(&app.api).await;
    let after = Utc::now();
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED, "{}", res.body);
    let ends = grace_ends_at(&app).await.expect("grace period started");
    assert!(ends >= before + TimeDelta::hours(24) - TimeDelta::seconds(1));
    assert!(ends <= after + TimeDelta::hours(24) + TimeDelta::seconds(1));
    assert_eq!(quota(&res), (600, 479, Some(ends.timestamp())));
    assert_eq!(res.headers[HEADER_UPGRADE_TO], "trial", "the grace period points free accounts to the trial");

    for _ in 122..=600 {
        assert_eq!(act(&app.api).await.status, StatusCode::PAYMENT_REQUIRED);
    }
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "601st action in the hour");
    assert_eq!(res.body["error"], "hourly_limit_exceeded");
    assert!(res.body["message"].as_str().unwrap().contains("grace period"), "{}", res.body);
    assert!(res.body["message"].as_str().unwrap().contains("free trial"), "{}", res.body);
    assert_eq!(quota(&res), (600, 0, Some(ends.timestamp())));
    assert_eq!(res.headers[HEADER_UPGRADE_TO], "trial");
    let retry: i64 = res.headers.get(header::RETRY_AFTER).unwrap().to_str().unwrap().parse().unwrap();
    assert!((1..=3600).contains(&retry), "retry when the hour resets: {retry}");

    // Once the grace period is over the free limit applies again, and going
    // over it does not start another one.
    let ended = Utc::now() - TimeDelta::minutes(1);
    accounts::set_grace_end(&app.pool, &app.account_id, Some(ended)).await.unwrap();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.body["error"], "hourly_limit_exceeded");
    assert!(res.body["message"].as_str().unwrap().contains("grace period ended"), "{}", res.body);
    assert_eq!(quota(&res), (120, 0, None));
    assert_eq!(grace_ends_at(&app).await.unwrap().timestamp_micros(), ended.timestamp_micros());
    // Over the limit, the balance can still be read.
    let res = app.get(&path).await;
    assert_eq!(res.status, StatusCode::OK, "reads are never refused by the hourly limit");
    assert_eq!(quota(&res), (120, 0, None));

    // Upgrading lifts the limits straight away.
    accounts::set_plan(&app.pool, &app.account_id, Plan::Paid, false).await.unwrap();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED);
    assert!(res.headers.get(HEADER_LIMIT).is_none());
    let paid = accounts::get_account(&app.pool, &app.account_id).await.unwrap().unwrap();
    assert_eq!(
        (paid.hourly_request_limit, paid.grace_hourly_request_limit, paid.rate_limit_per_sec),
        (None, None, None)
    );

    // Moving back to free brings the limits back, without a new grace period.
    accounts::set_plan(&app.pool, &app.account_id, Plan::Free, false).await.unwrap();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(quota(&res), (120, 0, None));
    assert_eq!(grace_ends_at(&app).await.unwrap().timestamp_micros(), ended.timestamp_micros());

    // Only accepted actions are counted: 600 within the limits plus one
    // while paid. The reads were not counted.
    app.state.usage.flush(&app.pool).await.unwrap();
    assert_eq!(hourly_count(&app).await, 601);
}

#[tokio::test]
async fn grace_period_can_be_extended_or_reset() {
    away_from_hour_boundary().await;
    let mut account = NewAccount::free("grace admin");
    account.rate_limit_per_sec = None;
    account.burst_per_sec = None;
    account.read_rate_limit_per_sec = None;
    account.hourly_request_limit = Some(2);
    account.grace_hourly_request_limit = Some(4);
    let app = TestApp::spawn_full(account, Duration::ZERO).await;

    // Extending a grace period that has not started starts it now.
    let ends = accounts::extend_grace(&app.pool, &app.account_id, 2).await.unwrap().unwrap();
    assert!((ends - Utc::now() - TimeDelta::hours(2)).num_seconds().abs() <= 2);
    let res = act(&app.api).await;
    assert_eq!(quota(&res), (4, 3, Some(ends.timestamp())));

    accounts::set_grace_end(&app.pool, &app.account_id, Some(Utc::now() - TimeDelta::seconds(1))).await.unwrap();
    assert_eq!(quota(&act(&app.api).await), (2, 0, None));
    assert_eq!(act(&app.api).await.status, StatusCode::TOO_MANY_REQUESTS);

    // After a reset the next action over the limit starts a fresh 24 hours.
    accounts::set_grace_end(&app.pool, &app.account_id, None).await.unwrap();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED, "admitted (the customer just has no credits)");
    let ends = grace_ends_at(&app).await.unwrap();
    assert!((ends - Utc::now() - TimeDelta::hours(24)).num_seconds().abs() <= 2);
    assert_eq!(quota(&res), (4, 1, Some(ends.timestamp())));

    // Without a grace limit the hourly limit is hard.
    let change = accounts::LimitChange { grace_hourly_request_limit: Some(None), ..Default::default() };
    accounts::set_limits(&app.pool, &app.account_id, &change).await.unwrap();
    accounts::set_grace_end(&app.pool, &app.account_id, None).await.unwrap();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(quota(&res), (2, 0, None));
    assert_eq!(grace_ends_at(&app).await, None);
}

#[tokio::test]
async fn servers_share_the_count_and_the_grace_period() {
    away_from_hour_boundary().await;
    let mut account = NewAccount::free("two servers");
    account.rate_limit_per_sec = None;
    account.burst_per_sec = None;
    account.read_rate_limit_per_sec = None;
    let app = TestApp::spawn_with(account).await;
    let server = || {
        let state = AppState::new(app.pool.clone());
        let api = Api { router: router(state.clone()), api_key: app.api.api_key.clone() };
        (state, api)
    };

    // Server C caches the account before the grace period starts.
    let (state_c, api_c) = server();
    assert_eq!(quota(&act(&api_c).await), (120, 119, None));

    // Server A takes the account over its limit.
    for _ in 0..120 {
        act(&app.api).await;
    }
    let res = act(&app.api).await;
    let ends = grace_ends_at(&app).await.expect("grace period started");
    assert_eq!(quota(&res), (600, 600 - 121, Some(ends.timestamp())));
    app.state.usage.flush(&app.pool).await.unwrap();

    // A new server B sees both the count and the grace period.
    let (_, api_b) = server();
    let res = act(&api_b).await;
    assert_eq!(quota(&res), (600, 600 - 122, Some(ends.timestamp())), "121 flushed by A, plus this one");

    // Server C still has the old cached account; once its count catches up
    // it finds the grace period A started rather than starting a new one.
    state_c.usage.flush(&app.pool).await.unwrap();
    let res = act(&api_c).await;
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(quota(&res).2, Some(ends.timestamp()));
    assert_eq!(grace_ends_at(&app).await, Some(ends));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn hourly_limit_is_exact_under_concurrency() {
    away_from_hour_boundary().await;
    let mut account = NewAccount::free("concurrent");
    account.rate_limit_per_sec = None;
    account.burst_per_sec = None;
    account.read_rate_limit_per_sec = None;
    account.hourly_request_limit = Some(50);
    account.grace_hourly_request_limit = Some(100);
    let app = TestApp::spawn_with(account).await;

    const TASKS: usize = 16;
    const PER_TASK: usize = 10;
    let barrier = Arc::new(Barrier::new(TASKS));
    let mut handles = Vec::new();
    for _ in 0..TASKS {
        let (api, barrier) = (app.api.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut statuses = Vec::new();
            for _ in 0..PER_TASK {
                statuses.push(act(&api).await);
            }
            statuses
        }));
    }
    let mut admitted = 0;
    let mut grace_headers = std::collections::HashSet::new();
    for h in handles {
        for res in h.await.unwrap() {
            match res.status {
                StatusCode::PAYMENT_REQUIRED => admitted += 1,
                StatusCode::TOO_MANY_REQUESTS => assert_eq!(res.body["error"], "hourly_limit_exceeded"),
                other => panic!("unexpected {other}: {}", res.body),
            }
            if let Some(ends) = header_num(&res, HEADER_GRACE_ENDS) {
                grace_headers.insert(ends);
            }
        }
    }
    assert_eq!(admitted, 100, "exactly the grace limit");
    let ends = grace_ends_at(&app).await.unwrap();
    assert_eq!(grace_headers.into_iter().collect::<Vec<_>>(), vec![ends.timestamp()], "one grace period");
    app.state.usage.flush(&app.pool).await.unwrap();
    assert_eq!(hourly_count(&app).await, 100);
}

#[tokio::test]
async fn only_actions_count_and_a_started_charge_can_always_finish() {
    away_from_hour_boundary().await;
    let mut account = NewAccount::free("actions only");
    account.rate_limit_per_sec = None;
    account.burst_per_sec = None;
    account.read_rate_limit_per_sec = None;
    account.hourly_request_limit = Some(2);
    account.grace_hourly_request_limit = None;
    let app = TestApp::spawn_full(account, Duration::ZERO).await;
    let tenant = unique_tenant("cus_actions");

    // Action 1: a grant. Action 2: a reserve, the start of a charge.
    app.grant(&tenant, 50).await;
    let hold = app.reserve(&tenant, 10, 60).await;
    assert_eq!(hold.status, StatusCode::OK, "{}", hold.body);
    assert_eq!(quota(&hold), (2, 0, None));
    let reservation = hold.body["reservation_id"].as_str().unwrap().to_owned();

    // The hour's actions are used up: a new charge is refused...
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.body["error"], "hourly_limit_exceeded");
    assert!(res.body["message"].as_str().unwrap().contains("actions"), "{}", res.body);

    // ...but the charge already started still finishes, the balance can be
    // read, and settings still work.
    let commit = app
        .post(
            "/v1/credits/commit",
            &new_key(),
            json!({ "tenant_id": tenant, "reservation_id": reservation, "actual_credits_used": 7 }),
        )
        .await;
    assert_eq!(commit.status, StatusCode::OK, "{}", commit.body);
    assert_eq!(quota(&commit), (2, 0, None), "finishing a charge is not an action");
    let wallet = app.get(&format!("/v1/tenants/{tenant}/wallet")).await;
    assert_eq!(wallet.status, StatusCode::OK);
    assert_eq!(wallet.body["available_credits"], 43);
    assert_eq!(app.get("/v1/settings").await.status, StatusCode::OK);

    // Two actions were counted: the commit, the reads and the refused action
    // were not.
    app.state.usage.flush(&app.pool).await.unwrap();
    assert_eq!(hourly_count(&app).await, 2);
}

#[test]
fn each_plan_is_at_least_as_generous_as_the_one_below() {
    // `None` is unlimited, the most generous a limit can be.
    fn at_most(lower: Option<f64>, upper: Option<f64>) -> bool {
        match (lower, upper) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(l), Some(u)) => l <= u,
        }
    }
    /// What a plan allows, as numbers that compare across plans: the normal
    /// rate in actions per hour (the free plan's hourly limit, or the normal
    /// rate per second times 3 600), the burst, reads, the monthly limit and
    /// the tenant limit.
    fn allowance(plan: Plan) -> [Option<f64>; 5] {
        let limits = plan.default_limits();
        let speed = plan.speed();
        let per_hour = match (limits.hourly_request_limit.flatten(), speed.and_then(|s| s.actions_per_sec)) {
            (Some(hourly), _) => Some(f64::from(hourly)),
            (None, Some(per_sec)) => Some(f64::from(per_sec) * 3_600.0),
            (None, None) => None,
        };
        [
            per_hour,
            speed.map(|s| f64::from(s.burst_per_sec)),
            speed.map(|s| f64::from(s.reads_per_sec)),
            limits.monthly_request_limit.flatten().map(|m| m as f64),
            limits.max_tenants.flatten().map(f64::from),
        ]
    }
    let ladder = [Plan::Free, Plan::Starter, Plan::Pro, Plan::Scale, Plan::Paid];
    for pair in ladder.windows(2) {
        let (lower, upper) = (allowance(pair[0]), allowance(pair[1]));
        for (i, name) in ["actions/hour", "burst", "reads/s", "monthly", "tenants"].iter().enumerate() {
            assert!(at_most(lower[i], upper[i]), "{:?} allows more {name} than {:?}", pair[0], pair[1]);
        }
    }
    assert_eq!(allowance(Plan::Trial), allowance(Plan::Scale), "a trial runs on Scale's limits");
    let prices: Vec<_> = [Plan::Starter, Plan::Pro, Plan::Scale].iter().map(|p| p.price_per_month().unwrap()).collect();
    assert_eq!(prices, [19, 97, 247]);
}

#[tokio::test]
async fn using_up_the_burst_budget_starts_the_grace_period_and_points_to_the_next_plan() {
    let app = TestApp::spawn_full(NewAccount::on_plan("starter", Plan::Starter), Duration::ZERO).await;
    let tenant = unique_tenant("cus_burst_budget");
    let res = app.grant(&tenant, 100).await;
    assert!(!res.headers.contains_key(HEADER_UPGRADE_TO), "no prompt while within the plan");

    // The account has run above its normal rate for its 1% of the time: the
    // first time, the grace period starts instead of a refusal.
    app.state.limiter.set_tokens(&app.account_id, 1, 0.0);
    let before = Utc::now();
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::PAYMENT_REQUIRED, "admitted: {}", res.body);
    let ends = grace_ends_at(&app).await.expect("grace period started");
    assert!(ends >= before + TimeDelta::hours(24) - TimeDelta::seconds(1));
    assert_eq!(res.headers[HEADER_UPGRADE_TO], "pro");
    assert_eq!(header_num(&res, HEADER_GRACE_ENDS), Some(ends.timestamp()));

    // During the grace period the burst budget doesn't apply, and every
    // response, reads included, points to the next plan.
    for _ in 0..5 {
        assert_eq!(act(&app.api).await.status, StatusCode::PAYMENT_REQUIRED);
    }
    let read = app.get(&format!("/v1/tenants/{tenant}/wallet")).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.headers[HEADER_UPGRADE_TO], "pro");

    // Once it has ended, a spent budget slows the account to its normal
    // rate, and the refusal says where to go.
    let ended = Utc::now() - TimeDelta::minutes(1);
    accounts::set_grace_end(&app.pool, &app.account_id, Some(ended)).await.unwrap();
    app.state.limiter.set_tokens(&app.account_id, 1, 0.0);
    let res = act(&app.api).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.body);
    assert_eq!(res.body["error"], "rate_limited");
    assert!(res.body["message"].as_str().unwrap().contains("upgrade to pro ($97 a month"), "{}", res.body);
    assert_eq!(res.headers[HEADER_UPGRADE_TO], "pro");
    assert!(!res.headers.contains_key(HEADER_GRACE_ENDS), "the grace period is over");
    assert_eq!(grace_ends_at(&app).await.unwrap().timestamp_micros(), ended.timestamp_micros(), "it doesn't start again");

    // The plan ladder: where each plan points.
    let next: Vec<_> = Plan::ALL.iter().map(|p| p.next()).collect();
    assert_eq!(next, [Some(Plan::Trial), Some(Plan::Pro), Some(Plan::Scale), Some(Plan::Paid), None, None]);
}
