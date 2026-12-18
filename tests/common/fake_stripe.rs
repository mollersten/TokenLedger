//! A fake Stripe on 127.0.0.1 with the calls `backend::stripe` makes, so the
//! billing tests run the real HTTP client without reaching Stripe. Every
//! request is recorded; cards can be set to decline.
//!
//! Subscriptions have items and a billing period on them, as in the pinned
//! API version. An update with `items[0][id]` changes that item's price; one
//! with only `items[0][price]` adds a second item, as Stripe does (and as the
//! server must never do).

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use backend::{
    billing::{Billing, BillingConfig},
    stripe::{Prices, StripeConfig},
};
use serde_json::{Value, json};

pub const WEBHOOK_SECRET: &str = "whsec_test_fake";
pub const PUBLIC_URL: &str = "https://api.strictledger.test";
pub const OPERATOR_EMAIL: &str = "ops@strictledger.test";
/// A card that always works, and one that is always declined.
pub const GOOD_CARD: &str = "pm_card_visa";
pub const DECLINED_CARD: &str = "pm_card_chargeDeclined";

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: Method,
    pub path: String,
    pub form: HashMap<String, String>,
    pub idempotency_key: Option<String>,
    pub stripe_version: Option<String>,
}

/// Days in a fake billing period.
pub const PERIOD_DAYS: i64 = 30;

#[derive(Debug, Clone)]
pub struct FakeSubscription {
    pub id: String,
    pub customer: String,
    /// Its first item's price.
    pub price: String,
    pub status: &'static str,
    pub item_id: String,
    /// Prices of items added by an update without an item id.
    pub extra_items: Vec<String>,
    pub period_start: i64,
    pub period_end: i64,
    /// The `proration_behavior` of each update.
    pub prorations: Vec<String>,
}

impl FakeSubscription {
    pub fn item_count(&self) -> usize {
        1 + self.extra_items.len()
    }
}

#[derive(Default)]
pub struct FakeState {
    pub requests: Vec<Recorded>,
    run: String,
    next_id: u64,
    /// setup intent → the card it saved
    pub setups: HashMap<String, String>,
    /// customer → default card
    pub default_card: HashMap<String, String>,
    pub declined: HashSet<String>,
    pub subscriptions: Vec<FakeSubscription>,
    /// price → (cents, interval)
    pub prices: HashMap<String, (i64, &'static str)>,
    /// price → months per period, when not 1
    pub every: HashMap<String, i64>,
    /// Invoices already paid or voided: paying one again is refused.
    pub settled: HashSet<String>,
    idempotent: HashMap<String, Value>,
}

#[derive(Clone)]
pub struct FakeStripe {
    pub base_url: String,
    pub state: Arc<Mutex<FakeState>>,
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(text: &str) -> HashMap<String, String> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn card_error() -> Response {
    (
        StatusCode::PAYMENT_REQUIRED,
        Json(json!({ "error": { "type": "card_error", "code": "card_declined", "message": "Your card was declined." } })),
    )
        .into_response()
}

fn not_found(path: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": { "type": "invalid_request_error", "message": format!("No such object: {path}") } })),
    )
        .into_response()
}

fn subscription_json(sub: &FakeSubscription) -> Value {
    let item = |id: &str, price: &str| {
        json!({ "id": id, "price": { "id": price },
                "current_period_start": sub.period_start, "current_period_end": sub.period_end })
    };
    let mut items = vec![item(&sub.item_id, &sub.price)];
    for (i, price) in sub.extra_items.iter().enumerate() {
        items.push(item(&format!("{}_extra{i}", sub.item_id), price));
    }
    json!({ "id": sub.id, "customer": sub.customer, "status": sub.status, "items": { "data": items } })
}

async fn handle(
    State(state): State<Arc<Mutex<FakeState>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let form = if method == Method::GET {
        parse_form(uri.query().unwrap_or(""))
    } else {
        parse_form(&String::from_utf8_lossy(&body))
    };
    let idempotency_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok()).map(str::to_owned);
    let mut s = state.lock().unwrap();
    let stripe_version = headers.get("stripe-version").and_then(|v| v.to_str().ok()).map(str::to_owned);
    s.requests.push(Recorded {
        method: method.clone(),
        path: path.clone(),
        form: form.clone(),
        idempotency_key: idempotency_key.clone(),
        stripe_version,
    });
    if let Some(key) = &idempotency_key
        && let Some(stored) = s.idempotent.get(key)
    {
        return Json(stored.clone()).into_response();
    }
    s.next_id += 1;
    // Ids are unique across fakes: the tests share one database.
    let n = format!("{}{}", s.run, s.next_id);
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let answer = match (method.as_str(), segments.as_slice()) {
        ("POST", ["v1", "customers"]) => json!({ "id": format!("cus_fake{n}"), "name": form.get("name") }),
        ("POST", ["v1", "customers", id]) => {
            if let Some(card) = form.get("invoice_settings[default_payment_method]") {
                s.default_card.insert((*id).to_owned(), card.clone());
            }
            json!({ "id": id })
        }
        ("POST", ["v1", "checkout", "sessions"]) => {
            let expires_at = chrono::Utc::now().timestamp() + 24 * 3600;
            json!({ "id": format!("cs_fake{n}"), "url": format!("https://checkout.stripe.test/c/pay/cs_fake{n}"),
                    "expires_at": expires_at, "mode": form.get("mode") })
        }
        ("GET", ["v1", "setup_intents", id]) => {
            let card = s.setups.get(*id).cloned().unwrap_or_else(|| GOOD_CARD.to_owned());
            json!({ "id": id, "payment_method": card, "status": "succeeded" })
        }
        ("GET", ["v1", "subscriptions"]) => {
            let customer = form.get("customer").cloned().unwrap_or_default();
            // Like Stripe: one status, "all", or by default all but cancelled.
            let status = form.get("status").cloned().unwrap_or_default();
            let wanted = |sub: &FakeSubscription| match status.as_str() {
                "all" => true,
                "" => sub.status != "canceled",
                status => sub.status == status,
            };
            let data: Vec<Value> = s
                .subscriptions
                .iter()
                .filter(|sub| sub.customer == customer && wanted(sub))
                .map(subscription_json)
                .collect();
            json!({ "object": "list", "data": data })
        }
        ("POST", ["v1", "subscriptions"]) => {
            let customer = form.get("customer").cloned().unwrap_or_default();
            let card = s.default_card.get(&customer).cloned().unwrap_or_default();
            if card.is_empty() || s.declined.contains(&card) {
                return card_error();
            }
            let now = chrono::Utc::now().timestamp();
            let sub = FakeSubscription {
                id: format!("sub_fake{n}"),
                customer,
                price: form.get("items[0][price]").cloned().unwrap_or_default(),
                status: "active",
                item_id: format!("si_fake{n}"),
                extra_items: Vec::new(),
                period_start: now,
                period_end: now + PERIOD_DAYS * 86_400,
                prorations: Vec::new(),
            };
            s.subscriptions.push(sub.clone());
            subscription_json(&sub)
        }
        ("GET", ["v1", "subscriptions", id]) => match s.subscriptions.iter().find(|sub| sub.id == *id) {
            Some(sub) => subscription_json(sub),
            None => return not_found(&path),
        },
        ("POST", ["v1", "subscriptions", id]) => {
            let Some(sub) = s.subscriptions.iter_mut().find(|sub| sub.id == *id) else { return not_found(&path) };
            if let Some(price) = form.get("items[0][price]") {
                match form.get("items[0][id]") {
                    Some(item) if *item == sub.item_id => sub.price = price.clone(),
                    Some(_) => return not_found("/v1/subscription_items"),
                    None => sub.extra_items.push(price.clone()),
                }
            }
            sub.prorations.push(form.get("proration_behavior").cloned().unwrap_or_else(|| "create_prorations".into()));
            subscription_json(sub)
        }
        ("DELETE", ["v1", "subscriptions", id]) => match s.subscriptions.iter_mut().find(|sub| sub.id == *id) {
            Some(sub) => {
                sub.status = "canceled";
                subscription_json(sub)
            }
            None => return not_found(&path),
        },
        ("POST", ["v1", "invoices", id, "pay"]) => {
            let card = form.get("payment_method").cloned().unwrap_or_default();
            if s.declined.contains(&card) {
                return card_error();
            }
            if s.settled.contains(*id) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": { "type": "invalid_request_error", "message": "Invoice is already paid" } })),
                )
                    .into_response();
            }
            json!({ "id": id, "status": "paid" })
        }
        ("GET", ["v1", "prices", id]) => match s.prices.get(*id) {
            Some((cents, interval)) => json!({ "id": id, "unit_amount": cents, "currency": "usd", "active": true,
                                               "recurring": { "interval": interval,
                                                              "interval_count": s.every.get(*id).copied().unwrap_or(1) } }),
            None => return not_found(&path),
        },
        _ => return not_found(&path),
    };
    if let Some(key) = idempotency_key {
        s.idempotent.insert(key, answer.clone());
    }
    Json(answer).into_response()
}

impl FakeStripe {
    pub async fn start() -> Self {
        let mut state = FakeState { run: uuid::Uuid::new_v4().simple().to_string()[..12].to_owned(), ..FakeState::default() };
        state.declined.insert(DECLINED_CARD.to_owned());
        for (price, cents) in [("price_basic", 1_900), ("price_startup", 7_900), ("price_scale", 34_900)] {
            state.prices.insert(price.to_owned(), (cents, "month"));
        }
        let state = Arc::new(Mutex::new(state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(handle).with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base_url, state }
    }

    pub fn billing(&self) -> Billing {
        Billing::new(BillingConfig {
            public_url: PUBLIC_URL.to_owned(),
            stripe: StripeConfig {
                api_base: self.base_url.clone(),
                secret_key: "sk_test_fake".to_owned(),
                webhook_secret: WEBHOOK_SECRET.to_owned(),
                prices: Prices {
                    basic: "price_basic".to_owned(),
                    startup: "price_startup".to_owned(),
                    scale: "price_scale".to_owned(),
                },
            },
            operator_email: Some(OPERATOR_EMAIL.to_owned()),
            emails: true,
        })
    }

    pub fn subscription(&self, id: &str) -> FakeSubscription {
        self.state.lock().unwrap().subscriptions.iter().find(|s| s.id == id).cloned().expect("no such subscription")
    }

    /// Move a subscription into its next billing period (its start is the
    /// old end), as a renewal does. Returns the new period.
    pub fn renew(&self, id: &str) -> (i64, i64) {
        let mut s = self.state.lock().unwrap();
        let sub = s.subscriptions.iter_mut().find(|s| s.id == id).expect("no such subscription");
        sub.period_start = sub.period_end;
        sub.period_end = sub.period_start + PERIOD_DAYS * 86_400;
        (sub.period_start, sub.period_end)
    }

    /// Set a subscription's current period.
    pub fn set_period(&self, id: &str, start: i64, end: i64) {
        let mut s = self.state.lock().unwrap();
        let sub = s.subscriptions.iter_mut().find(|s| s.id == id).expect("no such subscription");
        (sub.period_start, sub.period_end) = (start, end);
    }

    /// The setup `setup_intent` saves `card`.
    pub fn saves(&self, setup_intent: &str, card: &str) {
        self.state.lock().unwrap().setups.insert(setup_intent.to_owned(), card.to_owned());
    }

    pub fn requests(&self, method: Method, path_start: &str) -> Vec<Recorded> {
        let s = self.state.lock().unwrap();
        s.requests.iter().filter(|r| r.method == method && r.path.starts_with(path_start)).cloned().collect()
    }

    pub fn request_count(&self) -> usize {
        self.state.lock().unwrap().requests.len()
    }

    pub fn subscriptions(&self) -> Vec<FakeSubscription> {
        self.state.lock().unwrap().subscriptions.clone()
    }

    pub fn set_price(&self, price: &str, cents: i64) {
        self.state.lock().unwrap().prices.insert(price.to_owned(), (cents, "month"));
    }

    /// Make `price` bill every `months` months.
    pub fn set_price_every(&self, price: &str, months: i64) {
        self.state.lock().unwrap().every.insert(price.to_owned(), months);
    }

    /// Mark an invoice as paid (or voided) in Stripe.
    pub fn settle_invoice(&self, invoice: &str) {
        self.state.lock().unwrap().settled.insert(invoice.to_owned());
    }

    /// A subscription made outside this server (or an earlier attempt).
    pub fn add_subscription(&self, customer: &str, price: &str, status: &'static str) -> String {
        let id = {
            let s = self.state.lock().unwrap();
            format!("sub_old{}{}", s.run, s.subscriptions.len())
        };
        let now = chrono::Utc::now().timestamp();
        let sub = FakeSubscription {
            id: id.clone(),
            customer: customer.to_owned(),
            price: price.to_owned(),
            status,
            item_id: format!("si_{id}"),
            extra_items: Vec::new(),
            period_start: now,
            period_end: now + PERIOD_DAYS * 86_400,
            prorations: Vec::new(),
        };
        self.state.lock().unwrap().subscriptions.push(sub);
        id
    }
}
