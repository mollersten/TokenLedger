//! A small Stripe client with only the calls the account lifecycle needs
//! (see [`crate::billing`]), over Stripe's form-encoded HTTP API, and the
//! webhook signature check.
//!
//! `api_base` is `https://api.stripe.com` in production; the tests point it
//! at a fake Stripe on this machine.

use std::{
    fmt,
    sync::OnceLock,
    time::Duration,
};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Method;
use serde_json::Value;
use sha2::Sha256;

use crate::accounts::{BILLED_PLANS, Plan};

pub const DEFAULT_API_BASE: &str = "https://api.stripe.com";
/// The Stripe API version every request is made with, so that the account's
/// default version (which Stripe moves on) can't change what this client
/// sends or gets back. Create the webhook endpoint with this `api_version`
/// too ([`crate::billing`] logs a warning for an event in another version).
/// Checked end to end against Stripe's test mode on 2026-12-12.
pub const API_VERSION: &str = "2026-11-18.endive";
/// A webhook whose signature is older (or newer) than this is refused, so a
/// captured event cannot be replayed later.
pub const WEBHOOK_TOLERANCE_SECS: i64 = 300;
const TIMEOUT: Duration = Duration::from_secs(20);

/// The Stripe prices (monthly, USD) of the plans billed automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prices {
    pub basic: String,
    pub startup: String,
    pub scale: String,
}

impl Prices {
    pub fn of(&self, plan: Plan) -> Option<&str> {
        match plan {
            Plan::Basic => Some(&self.basic),
            Plan::Startup => Some(&self.startup),
            Plan::Scale => Some(&self.scale),
            Plan::Free | Plan::Trial | Plan::Paid => None,
        }
    }

    /// The billed plan a Stripe price belongs to.
    pub fn plan_of(&self, price: &str) -> Option<Plan> {
        BILLED_PLANS.into_iter().find(|plan| self.of(*plan) == Some(price))
    }
}

#[derive(Clone)]
pub struct StripeConfig {
    pub api_base: String,
    pub secret_key: String,
    pub webhook_secret: String,
    pub prices: Prices,
}

// Never print the keys.
impl fmt::Debug for StripeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripeConfig")
            .field("api_base", &self.api_base)
            .field("mode", &self.mode())
            .field("prices", &self.prices)
            .finish_non_exhaustive()
    }
}

impl StripeConfig {
    /// "live" or "test", from the secret key's prefix.
    pub fn mode(&self) -> &'static str {
        if self.secret_key.starts_with("sk_live_") || self.secret_key.starts_with("rk_live_") { "live" } else { "test" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StripeError {
    /// The card was declined, or the charge needs the customer to be there
    /// (authentication): a working card has to be given.
    Card(String),
    /// Stripe refused the request for another reason.
    Api { status: u16, message: String },
    /// Stripe could not be reached, or answered something unexpected.
    Unavailable(String),
}

impl fmt::Display for StripeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Card(message) => write!(f, "card refused: {message}"),
            Self::Api { status, message } => write!(f, "Stripe answered {status}: {message}"),
            Self::Unavailable(message) => write!(f, "Stripe unavailable: {message}"),
        }
    }
}

impl std::error::Error for StripeError {}

/// A hosted Checkout page that saves a card.
#[derive(Debug, Clone)]
pub struct Checkout {
    pub url: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    /// The plan of its first item's price, if it is one of ours.
    pub plan: Option<Plan>,
    /// Its one item (`si_…`): a price change replaces that item's price.
    pub item_id: Option<String>,
    /// The billing period it is in (in this API version, on the item).
    pub period: Option<Period>,
}

/// A subscription's current billing period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

impl Period {
    /// From a subscription item (or, in older API versions, the
    /// subscription itself).
    pub fn of(value: &Value) -> Option<Self> {
        let at = |field: &str| value[field].as_i64().and_then(|secs| DateTime::from_timestamp(secs, 0));
        Some(Self { start: at("current_period_start")?, end: at("current_period_end")? })
    }
}

pub struct Stripe {
    pub config: StripeConfig,
    http: reqwest::Client,
    prices_checked: OnceLock<()>,
}

type Form<'a> = Vec<(&'a str, String)>;

fn text(value: &Value, field: &str) -> Result<String, StripeError> {
    value[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| StripeError::Unavailable(format!("Stripe's answer has no `{field}`")))
}

impl Stripe {
    pub fn new(config: StripeConfig) -> Self {
        let http = reqwest::Client::builder().timeout(TIMEOUT).build().unwrap_or_default();
        Self { config, http, prices_checked: OnceLock::new() }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        form: &Form<'_>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, StripeError> {
        let url = format!("{}{path}", self.config.api_base.trim_end_matches('/'));
        let mut request = self
            .http
            .request(method.clone(), &url)
            .bearer_auth(&self.config.secret_key)
            .header("Stripe-Version", API_VERSION);
        if method == Method::GET {
            request = request.query(form);
        } else if !form.is_empty() {
            request = request.form(form);
        }
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.send().await.map_err(|e| StripeError::Unavailable(format!("{method} {path}: {e}")))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|e| StripeError::Unavailable(format!("{method} {path}: unreadable answer: {e}")))?;
        if status.is_success() {
            return Ok(body);
        }
        let error = &body["error"];
        let message = error["message"].as_str().unwrap_or("no message").to_owned();
        Err(match (status.as_u16(), error["type"].as_str()) {
            (402, _) | (_, Some("card_error")) => StripeError::Card(message),
            (429 | 500.., _) => StripeError::Unavailable(format!("{method} {path}: {status}: {message}")),
            (code, _) => StripeError::Api { status: code, message: format!("{method} {path}: {message}") },
        })
    }

    /// A customer for an account, made once (the idempotency key covers a
    /// retry within Stripe's 24 hours; the caller stores the id).
    pub async fn create_customer(&self, account_id: &str, name: &str) -> Result<String, StripeError> {
        let form = vec![("name", name.to_owned()), ("metadata[account_id]", account_id.to_owned())];
        let customer = self.call(Method::POST, "/v1/customers", &form, Some(&format!("customer-{account_id}"))).await?;
        text(&customer, "id")
    }

    /// A Checkout page in setup mode: it saves a card for off-session
    /// charges and charges nothing. Cards only: other methods (bank debits)
    /// can finish Checkout before they're verified, and the first charge
    /// at the end of the trial would then fail.
    pub async fn create_card_checkout(
        &self,
        customer: &str,
        account_id: &str,
        success_url: &str,
        cancel_url: &str,
        message: &str,
    ) -> Result<Checkout, StripeError> {
        let form = vec![
            ("mode", "setup".to_owned()),
            ("allowed_payment_method_types[0]", "card".to_owned()),
            ("currency", "usd".to_owned()),
            ("customer", customer.to_owned()),
            ("client_reference_id", account_id.to_owned()),
            ("metadata[account_id]", account_id.to_owned()),
            ("setup_intent_data[metadata][account_id]", account_id.to_owned()),
            ("success_url", success_url.to_owned()),
            ("cancel_url", cancel_url.to_owned()),
            ("custom_text[submit][message]", message.to_owned()),
        ];
        let session = self.call(Method::POST, "/v1/checkout/sessions", &form, None).await?;
        let expires_at = session["expires_at"]
            .as_i64()
            .and_then(|t| DateTime::from_timestamp(t, 0))
            .unwrap_or_else(|| Utc::now() + chrono::TimeDelta::hours(23));
        Ok(Checkout { url: text(&session, "url")?, expires_at })
    }

    /// The card a completed setup saved.
    pub async fn setup_payment_method(&self, setup_intent: &str) -> Result<String, StripeError> {
        let intent = self.call(Method::GET, &format!("/v1/setup_intents/{setup_intent}"), &Vec::new(), None).await?;
        match &intent["payment_method"] {
            Value::String(id) => Ok(id.clone()),
            Value::Object(pm) => text(&Value::Object(pm.clone()), "id"),
            _ => Err(StripeError::Unavailable(format!("setup {setup_intent} has no card"))),
        }
    }

    /// Make `payment_method` the card the customer's invoices are paid with.
    pub async fn set_default_card(&self, customer: &str, payment_method: &str) -> Result<(), StripeError> {
        let form = vec![("invoice_settings[default_payment_method]", payment_method.to_owned())];
        self.call(Method::POST, &format!("/v1/customers/{customer}"), &form, None).await.map(|_| ())
    }

    /// The customer's subscription that is still running, if any: active, or
    /// past due, unpaid, paused or trialing (a new one would bill twice), but
    /// not cancelled or never paid.
    pub async fn live_subscription(&self, customer: &str) -> Result<Option<Subscription>, StripeError> {
        let form = vec![("customer", customer.to_owned()), ("status", "all".to_owned()), ("limit", "100".to_owned())];
        let list = self.call(Method::GET, "/v1/subscriptions", &form, None).await?;
        let ended = ["canceled", "incomplete", "incomplete_expired"];
        Ok(list["data"]
            .as_array()
            .and_then(|subs| subs.iter().find(|sub| !ended.contains(&sub["status"].as_str().unwrap_or("canceled"))))
            .map(|sub| self.subscription(sub)))
    }

    fn subscription(&self, sub: &Value) -> Subscription {
        let item = &sub["items"]["data"][0];
        let price = item["price"]["id"].as_str().unwrap_or_default();
        Subscription {
            id: sub["id"].as_str().unwrap_or_default().to_owned(),
            plan: self.config.prices.plan_of(price),
            item_id: item["id"].as_str().map(str::to_owned),
            period: Period::of(item).or_else(|| Period::of(sub)),
        }
    }

    /// A subscription by id.
    pub async fn get_subscription(&self, subscription: &str) -> Result<Subscription, StripeError> {
        let sub = self.call(Method::GET, &format!("/v1/subscriptions/{subscription}"), &Vec::new(), None).await?;
        Ok(self.subscription(&sub))
    }

    /// Move a subscription to `plan`'s price from its next invoice, with no
    /// proration: the current period stays as paid. The price goes on the
    /// subscription's existing item (`item_id`); a price without the item id
    /// would add a second item and bill both.
    pub async fn change_subscription_price(
        &self,
        subscription: &str,
        item_id: &str,
        plan: Plan,
        idempotency_key: &str,
    ) -> Result<Subscription, StripeError> {
        let price = self
            .config
            .prices
            .of(plan)
            .ok_or_else(|| StripeError::Api { status: 400, message: format!("no Stripe price for the {plan} plan") })?;
        let form = vec![
            ("items[0][id]", item_id.to_owned()),
            ("items[0][price]", price.to_owned()),
            ("proration_behavior", "none".to_owned()),
            ("metadata[plan]", plan.as_str().to_owned()),
        ];
        let sub =
            self.call(Method::POST, &format!("/v1/subscriptions/{subscription}"), &form, Some(idempotency_key)).await?;
        let changed = self.subscription(&sub);
        if changed.plan != Some(plan) {
            return Err(StripeError::Unavailable(format!(
                "subscription {subscription} is not on the {plan} price after the change"
            )));
        }
        Ok(changed)
    }

    /// Subscribe the customer to `plan`, charging the first month at once
    /// with their default card. A declined charge creates nothing and is
    /// [`StripeError::Card`].
    pub async fn subscribe(
        &self,
        customer: &str,
        plan: Plan,
        account_id: &str,
        idempotency_key: &str,
    ) -> Result<Subscription, StripeError> {
        let price = self
            .config
            .prices
            .of(plan)
            .ok_or_else(|| StripeError::Api { status: 400, message: format!("no Stripe price for the {plan} plan") })?;
        let form = vec![
            ("customer", customer.to_owned()),
            ("items[0][price]", price.to_owned()),
            ("payment_behavior", "error_if_incomplete".to_owned()),
            ("off_session", "true".to_owned()),
            ("metadata[account_id]", account_id.to_owned()),
            ("metadata[plan]", plan.as_str().to_owned()),
        ];
        let sub = self.call(Method::POST, "/v1/subscriptions", &form, Some(idempotency_key)).await?;
        text(&sub, "id")?;
        Ok(Subscription { plan: Some(plan), ..self.subscription(&sub) })
    }

    /// Pay an open invoice (a failed renewal) with `payment_method`.
    pub async fn pay_invoice(&self, invoice: &str, payment_method: &str) -> Result<(), StripeError> {
        let form = vec![("payment_method", payment_method.to_owned()), ("off_session", "true".to_owned())];
        self.call(Method::POST, &format!("/v1/invoices/{invoice}/pay"), &form, None).await.map(|_| ())
    }

    /// Cancel a subscription now. One that is already gone counts as done.
    pub async fn cancel_subscription(&self, subscription: &str) -> Result<(), StripeError> {
        match self.call(Method::DELETE, &format!("/v1/subscriptions/{subscription}"), &Vec::new(), None).await {
            Ok(_) | Err(StripeError::Api { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Check, once per process, that each billed plan's Stripe price is
    /// its list price ([`Plan::price_per_month`]) a month in US dollars, so
    /// a mistyped price id never charges the wrong amount.
    pub async fn check_prices(&self) -> Result<(), StripeError> {
        if self.prices_checked.get().is_some() {
            return Ok(());
        }
        for plan in BILLED_PLANS {
            let id = self.config.prices.of(plan).unwrap_or_default();
            let price = self.call(Method::GET, &format!("/v1/prices/{id}"), &Vec::new(), None).await?;
            let expected = plan.price_per_month().map(|dollars| i64::from(dollars) * 100);
            let (amount, currency, interval) =
                (price["unit_amount"].as_i64(), price["currency"].as_str(), price["recurring"]["interval"].as_str());
            // Every month, not every 3, and not archived.
            let every = price["recurring"]["interval_count"].as_i64().unwrap_or(1);
            if price["active"].as_bool() == Some(false) {
                return Err(StripeError::Api {
                    status: 400,
                    message: format!("Stripe price {id} for the {plan} plan is archived"),
                });
            }
            if amount != expected || currency != Some("usd") || interval != Some("month") || every != 1 {
                return Err(StripeError::Api {
                    status: 400,
                    message: format!(
                        "Stripe price {id} for the {plan} plan is {} {} every {} {}, not ${} a month",
                        amount.map_or("?".to_owned(), |a| format!("{:.2}", a as f64 / 100.0)),
                        currency.unwrap_or("?"),
                        every,
                        interval.unwrap_or("one-time"),
                        plan.price_per_month().unwrap_or_default(),
                    ),
                });
            }
        }
        let _ = self.prices_checked.set(());
        Ok(())
    }
}

type HmacSha256 = Hmac<Sha256>;

/// Check a webhook's `Stripe-Signature` header against the raw body.
pub fn verify_webhook(secret: &str, header: &str, body: &[u8], now: i64) -> Result<(), &'static str> {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", t)) => timestamp = Some(t),
            Some(("v1", sig)) => signatures.push(sig),
            _ => {}
        }
    }
    let t = timestamp.ok_or("no timestamp in Stripe-Signature")?;
    let signed_at: i64 = t.parse().map_err(|_| "bad timestamp in Stripe-Signature")?;
    if (now - signed_at).abs() > WEBHOOK_TOLERANCE_SECS {
        return Err("Stripe-Signature timestamp is too old");
    }
    for sig in signatures {
        let Ok(expected) = hex::decode(sig) else { continue };
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| "bad webhook secret")?;
        mac.update(t.as_bytes());
        mac.update(b".");
        mac.update(body);
        if mac.verify_slice(&expected).is_ok() {
            return Ok(());
        }
    }
    Err("no matching signature in Stripe-Signature")
}

/// A `Stripe-Signature` header for `body`, as Stripe signs it: for tests and
/// local checks that play Stripe.
pub fn sign_webhook(secret: &str, body: &[u8], timestamp: i64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("t={timestamp},v1={}", hex::encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signatures() {
        let body = br#"{"id":"evt_1"}"#;
        let header = sign_webhook("whsec_test", body, 1_000);
        assert_eq!(verify_webhook("whsec_test", &header, body, 1_000), Ok(()));
        assert_eq!(verify_webhook("whsec_test", &header, body, 1_000 + WEBHOOK_TOLERANCE_SECS), Ok(()));
        assert!(verify_webhook("whsec_test", &header, body, 1_000 + WEBHOOK_TOLERANCE_SECS + 1).is_err(), "too old");
        assert!(verify_webhook("whsec_other", &header, body, 1_000).is_err(), "other secret");
        assert!(verify_webhook("whsec_test", &header, br#"{"id":"evt_2"}"#, 1_000).is_err(), "other body");
        // Stripe sends several v1 signatures while a secret is being rolled.
        let rolled = format!("{},v1=00ff,v0=abc", sign_webhook("whsec_test", body, 1_000).replace("t=1000,", "t=1000,v1=beef,"));
        assert_eq!(verify_webhook("whsec_test", &rolled, body, 1_000), Ok(()));
        assert!(verify_webhook("whsec_test", "v1=abc", body, 1_000).is_err(), "no timestamp");
    }

    #[test]
    fn prices_map_to_plans() {
        let prices = Prices { basic: "price_b".into(), startup: "price_s".into(), scale: "price_x".into() };
        assert_eq!(prices.of(Plan::Startup), Some("price_s"));
        assert_eq!(prices.of(Plan::Trial), None);
        assert_eq!(prices.plan_of("price_x"), Some(Plan::Scale));
        assert_eq!(prices.plan_of("price_other"), None);
    }

    #[test]
    fn debug_never_shows_the_keys() {
        let config = StripeConfig {
            api_base: DEFAULT_API_BASE.into(),
            secret_key: "sk_live_secret".into(),
            webhook_secret: "whsec_secret".into(),
            prices: Prices { basic: "a".into(), startup: "b".into(), scale: "c".into() },
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("live"));
    }
}
