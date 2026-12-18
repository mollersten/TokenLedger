//! HTTP layer: request parsing, the idempotent transaction envelope shared by
//! every mutating endpoint, and the read-only wallet endpoint. Every `/v1`
//! route runs behind [`auth::require_api_key`]; all data access is scoped to
//! the caller's account.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    AppState,
    accounts::{self, Mode, Plan},
    auth::{self, AuthContext},
    error::ApiError,
    idempotency, import, ledger,
    models::{CommitRequest, GrantRequest, RefundRequest, ReleaseRequest, ReserveRequest, validate_tenant_id},
};

const RECENT_LEDGER_LIMIT: i64 = 20;
const IMPORT_BODY_LIMIT: usize = 16 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/v1/credits/grant", post(grant))
        .route("/v1/credits/reserve", post(reserve))
        .route("/v1/credits/commit", post(commit))
        .route("/v1/credits/release", post(release))
        .route("/v1/credits/refund", post(refund))
        // 100 tenants with 5 000 purchases and long keys can exceed axum's
        // 2 MB default; this is still bounded by the counts in `import::parse`.
        .route("/v1/import", post(import_tenants).layer(DefaultBodyLimit::max(IMPORT_BODY_LIMIT)))
        .route("/v1/settings", get(get_settings).patch(update_settings))
        .route("/v1/tenants/{tenant_id}/wallet", get(get_wallet))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_api_key));
    Router::new()
        .merge(v1)
        // The card link and Stripe's webhook: no API key (a browser, Stripe).
        .merge(crate::billing::routes())
        // The website's sign-up form: no API key (a browser).
        .merge(crate::signup::routes(state.clone()))
        // Readiness (can reach the database) vs. liveness (the process
        // answers): a database blip should not get every instance restarted.
        .route("/healthz", get(health))
        .route("/livez", get(|| async { Json(json!({ "status": "ok" })) }))
        .with_state(state)
}

type Caller = Extension<Arc<AuthContext>>;

// ---------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Grant,
    Reserve,
    Commit,
    Release,
    Refund,
}

impl Endpoint {
    fn name(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Reserve => "reserve",
            Self::Commit => "commit",
            Self::Release => "release",
            Self::Refund => "refund",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Grant => "/v1/credits/grant",
            Self::Reserve => "/v1/credits/reserve",
            Self::Commit => "/v1/credits/commit",
            Self::Release => "/v1/credits/release",
            Self::Refund => "/v1/credits/refund",
        }
    }
}

enum Mutation {
    Grant(GrantRequest),
    Reserve(ReserveRequest),
    Commit(CommitRequest),
    Release(ReleaseRequest),
    Refund(RefundRequest),
}

fn parse_body<T: DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value).map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))
}

impl Mutation {
    fn parse(endpoint: Endpoint, value: Value) -> Result<Self, ApiError> {
        let mutation = match endpoint {
            Endpoint::Grant => Self::Grant(parse_body(value)?),
            Endpoint::Reserve => Self::Reserve(parse_body(value)?),
            Endpoint::Commit => Self::Commit(parse_body(value)?),
            Endpoint::Release => Self::Release(parse_body(value)?),
            Endpoint::Refund => Self::Refund(parse_body(value)?),
        };
        match &mutation {
            Self::Grant(r) => r.validate()?,
            Self::Reserve(r) => r.validate()?,
            Self::Commit(r) => r.validate()?,
            Self::Release(r) => r.validate()?,
            Self::Refund(r) => r.validate()?,
        }
        Ok(mutation)
    }

    fn tenant_id(&self) -> &str {
        match self {
            Self::Grant(r) => &r.tenant_id,
            Self::Reserve(r) => &r.tenant_id,
            Self::Commit(r) => &r.tenant_id,
            Self::Release(r) => &r.tenant_id,
            Self::Refund(r) => &r.tenant_id,
        }
    }
}

/// The envelope every mutating endpoint runs in:
///
/// 1. Validate `Idempotency-Key` and the body (failures are not cached).
/// 2. `BEGIN`, lock the wallet row `FOR UPDATE` (grant creates it if needed,
///    subject to the account's tenant limit) and, in the same statement, read
///    any response already stored under the key: if there is one, replay it.
///    Then expire any credit bucket that is past its expiry.
/// 3. Decide the outcome and its writes in memory (commit/release read the
///    reservation first; spending from a wallet with expiring credits reads
///    its buckets).
/// 4. Flush all writes plus the idempotency record in one statement, gated
///    on the idempotency insert: if a duplicate with the same key committed
///    while we waited for the lock, nothing is written and its stored
///    response is replayed instead. Otherwise `COMMIT`.
async fn execute(
    state: &AppState,
    caller: &AuthContext,
    headers: &HeaderMap,
    body: &[u8],
    endpoint: Endpoint,
) -> Result<Response, ApiError> {
    let key = idempotency::extract_key(headers)?;
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("request body is not valid JSON: {e}")))?;
    let hash = idempotency::request_hash(&value);
    let mutation = Mutation::parse(endpoint, value)?;
    let account_id = caller.account_id.as_str();
    let tenant_id = mutation.tenant_id().to_owned();

    // Wait here, without a database connection, while this wallet already
    // has requests in flight (see `gate`).
    let _permit = state.gates.wallet(account_id, &tenant_id).await?;
    let mut tx = state.pool.begin().await?;
    let locked = match &mutation {
        Mutation::Grant(_) => Some(
            ledger::lock_or_create_wallet_for_request(&mut tx, account_id, &tenant_id, caller.max_tenants, Some(&key))
                .await?,
        ),
        _ => ledger::lock_wallet_for_request(&mut tx, account_id, &tenant_id, Some(&key)).await?,
    };
    let Some((locked, stored)) = locked else {
        tx.rollback().await?;
        // A tenant that was never granted anything has no wallet yet: to a
        // reserve that means 0 credits, the same answer as an empty wallet
        // (not stored for replay: there is no wallet to store it under).
        if let Mutation::Reserve(req) = &mutation {
            return Ok((
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "allowed": false,
                    "error": "insufficient_credits",
                    "available_credits": 0,
                    "requested_credits": req.estimate_credits,
                })),
            )
                .into_response());
        }
        return Err(ApiError::wallet_not_found(&tenant_id));
    };
    // A retry of a request that already completed: answer what it answered.
    if let Some(stored) = stored {
        tx.rollback().await?;
        return idempotency::replay(stored, endpoint.path(), &hash);
    }
    // An item reserve decides from the item's state, which a duplicate of
    // this request (same key) may have just changed while we waited for the
    // lock. Answer that duplicate's stored response rather than a conflict.
    if let Mutation::Reserve(req) = &mutation
        && req.item_key.is_some()
        && let Some(stored) = idempotency::lookup(&mut *tx, account_id, &tenant_id, &key).await?
    {
        tx.rollback().await?;
        return idempotency::replay(stored, endpoint.path(), &hash);
    }

    let mut op = ledger::Op::begin(&mut tx, locked, endpoint.name()).await?;
    let outcome = match mutation {
        Mutation::Grant(req) => ledger::grant(&mut op, req)?,
        Mutation::Reserve(req) => ledger::reserve(&mut tx, &mut op, req).await?,
        Mutation::Commit(req) => ledger::commit(&mut tx, &mut op, req).await?,
        Mutation::Release(req) => ledger::release(&mut tx, &mut op, req).await?,
        Mutation::Refund(req) => ledger::refund(&mut tx, &mut op, req).await?,
    };

    op.record_idempotency(&key, endpoint.path(), &hash, &outcome);
    if !op.flush(&mut tx).await? {
        tx.rollback().await?;
        let stored = idempotency::lookup(&state.pool, account_id, &tenant_id, &key)
            .await?
            .ok_or_else(|| ApiError::internal("idempotency key conflicted but no stored response was found"))?;
        return idempotency::replay(stored, endpoint.path(), &hash);
    }
    tx.commit().await?;

    Ok((outcome.status, Json(outcome.body)).into_response())
}

async fn grant(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    execute(&state, &caller, &headers, &body, Endpoint::Grant).await
}

async fn reserve(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    execute(&state, &caller, &headers, &body, Endpoint::Reserve).await
}

async fn commit(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    execute(&state, &caller, &headers, &body, Endpoint::Commit).await
}

async fn release(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    execute(&state, &caller, &headers, &body, Endpoint::Release).await
}

async fn refund(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    execute(&state, &caller, &headers, &body, Endpoint::Refund).await
}

/// Move up to 100 tenants over from another billing system (see [`import`]).
/// Answers 200 with a result per tenant, including the ones that failed.
async fn import_tenants(
    State(state): State<AppState>,
    Extension(caller): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let key = idempotency::extract_key(&headers)?;
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("request body is not valid JSON: {e}")))?;
    let tenants = import::parse(value)?;
    // Imports are not limited in volume, only in how many run at once per
    // account, so one client cannot occupy the pool with parallel imports.
    let Some(_permit) = state.gates.imports.try_acquire(&caller.account_id) else {
        return Err(ApiError::conflict(
            "import_in_progress",
            format!("{} imports are already running for this account; send the next one when they finish", crate::gate::IMPORT_PERMITS),
            Some(1),
        ));
    };
    import::check_caps(&state, &caller.account_id).await?;
    Ok(Json(import::run(&state, &caller, &key, tenants).await?))
}

// ---------------------------------------------------------------------------
// Account settings
// ---------------------------------------------------------------------------

/// The mode a plan fixes: none on a test account or the custom plan, Hard
/// Cap on the free plan (except its grace period) and Flex on a trial.
/// `None` on Basic, Startup and Scale, where the owner chooses.
fn fixed_mode(caller: &AuthContext) -> Option<Option<Mode>> {
    match caller.plan {
        _ if caller.is_test || caller.sustained_per_min.is_none() => Some(None),
        Plan::Free => Some(Some(Mode::HardCap)),
        Plan::Trial => Some(Some(Mode::Flex)),
        _ => None,
    }
}

/// The account's mode as it applies now (`null` for none).
fn settings_mode(caller: &AuthContext, stored: Mode) -> Value {
    json!(fixed_mode(caller).unwrap_or(Some(stored)).map(Mode::as_str))
}

fn settings_body(item_retention_days: Option<i32>, mode: Value) -> Json<Value> {
    Json(json!({ "item_retention_days": item_retention_days, "mode": mode }))
}

async fn get_settings(State(state): State<AppState>, Extension(caller): Caller) -> Result<Json<Value>, ApiError> {
    let (days, mode): (Option<i32>, Mode) =
        sqlx::query_as("SELECT item_retention_days, mode FROM accounts WHERE id = $1")
            .bind(&caller.account_id)
            .fetch_one(&state.pool)
            .await?;
    Ok(settings_body(days, settings_mode(&caller, mode)))
}

/// - `{"item_retention_days": 90}` makes owned items expire 90 days after they
///   were bought (the next request for one is charged again); `null` keeps
///   them forever.
/// - `{"mode": "flex" | "hard_cap"}` switches the plan's mode: Flex absorbs
///   spikes up to the plan's Flex rate, Hard Cap refuses above its rate with
///   a 429 and never changes the plan on its own. On a plan that fixes the
///   mode (a test key, the free plan, a trial, a custom plan; see
///   `fixed_mode`) only the mode it has is accepted, and changes nothing.
///   `null` is the same as leaving it out, so a GET's answer can be sent
///   back as it is.
///
/// Takes effect at once.
async fn update_settings(
    State(state): State<AppState>,
    Extension(caller): Caller,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let invalid = |message: String| ApiError::bad_request("invalid_settings", message);
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("request body is not valid JSON: {e}")))?;
    let Value::Object(map) = value else {
        return Err(invalid("expected an object".to_owned()));
    };
    if let Some(field) = map.keys().find(|k| !matches!(k.as_str(), "item_retention_days" | "mode")) {
        return Err(invalid(format!("unknown field `{field}`")));
    }
    if map.is_empty() {
        return Err(invalid(
            "send item_retention_days (a number of days, or null for forever) and/or mode (flex or hard_cap)"
                .to_owned(),
        ));
    }
    let max = accounts::MAX_ITEM_RETENTION_DAYS;
    let days = match map.get("item_retention_days") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => match v.as_i64() {
            Some(d) if (1..=i64::from(max)).contains(&d) => Some(Some(d as i32)),
            _ => return Err(invalid(format!("item_retention_days must be 1-{max} or null"))),
        },
    };
    let mut mode = match map.get("mode") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str().and_then(Mode::parse) {
            Some(mode) => Some(mode),
            None => return Err(invalid("mode must be \"flex\" or \"hard_cap\"".to_owned())),
        },
    };
    // On a plan that fixes the mode, sending the mode it has (as GET gave it)
    // changes nothing; any other is refused.
    if let Some(wanted) = mode
        && let Some(fixed) = fixed_mode(&caller)
    {
        if fixed == Some(wanted) {
            mode = None;
        } else if caller.is_test {
            return Err(ApiError::unprocessable(
                "not_available_in_test_mode",
                "a test account has fixed limits and no mode: change the mode with your live key",
            ));
        } else {
        match caller.plan {
            _ if caller.sustained_per_min.is_none() => {
                return Err(ApiError::unprocessable(
                    "mode_not_available",
                    "this account is on a custom plan, which has no modes: contact us to change its limits",
                ));
            }
            Plan::Free => {
                return Err(ApiError::unprocessable(
                    "mode_not_available",
                    "the free plan is always in Hard Cap mode: give a card (see X-Card-Url) for a plan with Flex mode",
                ));
            }
            _ => {
                return Err(ApiError::unprocessable(
                    "mode_not_available",
                    "a trial always runs in Flex mode: to be billed in Hard Cap mode at a lower plan, use the account \
                     page linked in the trial's emails, or change the mode once the trial ends",
                ));
            }
        }
        }
    }
    if let Some(days) = days {
        accounts::set_item_retention_days(&state.pool, &caller.account_id, days).await?;
    }
    if let Some(mode) = mode {
        accounts::set_mode(&state.pool, &caller.account_id, mode).await?;
        state.auth.forget_account(&caller.account_id);
    }
    let (days, stored_mode): (Option<i32>, Mode) =
        sqlx::query_as("SELECT item_retention_days, mode FROM accounts WHERE id = $1")
            .bind(&caller.account_id)
            .fetch_one(&state.pool)
            .await?;
    Ok(settings_body(days, settings_mode(&caller, stored_mode)))
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

async fn get_wallet(
    State(state): State<AppState>,
    Extension(caller): Caller,
    Path(tenant_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    validate_tenant_id(&tenant_id)?;
    // One statement, so one round trip and one snapshot: the balances and
    // the ledger tail agree.
    let Some(ledger::WalletView { wallet, buckets, recent }) =
        ledger::read_wallet_view(&state.pool, &caller.account_id, &tenant_id, RECENT_LEDGER_LIMIT).await?
    else {
        return Err(ApiError::wallet_not_found(&tenant_id));
    };

    // Credits past their expiry are left out even if no request or reaper
    // pass has written their CREDIT_EXPIRE entry yet.
    let due: i64 = buckets.iter().filter(|b| b.due).map(|b| b.bucket.remaining).sum();
    let live: Vec<_> = buckets.into_iter().filter(|b| !b.due).map(|b| b.bucket).collect();
    Ok(Json(json!({
        "tenant_id": wallet.tenant_id,
        "available_credits": wallet.available_credits - due,
        "reserved_credits": wallet.reserved_credits,
        "expiring_credits": wallet.expiring_credits - due,
        "permanent_credits": wallet.permanent_credits(),
        "next_expiry_at": live.first().map(|b| b.expires_at),
        "credit_buckets": live,
        "updated_at": wallet.updated_at,
        "recent_ledger": recent,
    })))
}

async fn health(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(Json(json!({ "status": "ok" })))
}
