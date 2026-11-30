use std::{env, net::SocketAddr, time::Duration};

use crate::{
    auth,
    billing::{self, BillingConfig},
    idempotency, import, reaper,
    stripe::{self, Prices, StripeConfig},
};

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: SocketAddr,
    pub max_connections: u32,
    pub reaper_interval: Duration,
    pub auth_cache_ttl: Duration,
    pub usage_flush_interval: Duration,
    pub import_caps: import::ImportCaps,
    /// `None` keeps idempotency records forever.
    pub idempotency_retention: Option<Duration>,
    /// Stripe billing; `None` (no `STRIPE_SECRET_KEY`) turns it off: no card
    /// link, so no trials (a trial always has a card).
    pub billing: Option<BillingConfig>,
    /// How often trial ends and overdue payments are handled.
    pub billing_interval: Duration,
}

/// Supabase's session pooler allows 15 sessions on the smallest compute; 10
/// leaves room for the admin CLI and a second instance during a deploy (set
/// `DATABASE_MAX_CONNECTIONS` lower when running several instances).
pub const DEFAULT_MAX_CONNECTIONS: u32 = 10;

fn positive(name: &str, default: i64) -> Result<i64, String> {
    match env::var(name) {
        Ok(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("{name} must be a whole number greater than 0")),
        },
        Err(_) => Ok(default),
    }
}

fn millis(name: &str, default: Duration) -> Result<Duration, String> {
    match env::var(name) {
        Ok(v) => Ok(Duration::from_millis(v.parse().map_err(|e| format!("invalid {name}: {e}"))?)),
        Err(_) => Ok(default),
    }
}

/// Stripe settings: all of them, or (without `STRIPE_SECRET_KEY`) none.
fn billing_from_env() -> Result<Option<BillingConfig>, String> {
    let Ok(secret_key) = env::var("STRIPE_SECRET_KEY") else { return Ok(None) };
    let need = |name: &str| env::var(name).map_err(|_| format!("{name} must be set when STRIPE_SECRET_KEY is"));
    let price = |name: &str| {
        let id = need(name)?;
        if id.starts_with("price_") { Ok(id) } else { Err(format!("{name} must be a Stripe price id (price_…)")) }
    };
    if !(secret_key.starts_with("sk_") || secret_key.starts_with("rk_")) {
        return Err("STRIPE_SECRET_KEY must be a Stripe secret key (sk_… or rk_…)".to_owned());
    }
    let public_url = need("PUBLIC_BASE_URL")?;
    if !(public_url.starts_with("https://") || public_url.starts_with("http://127.0.0.1") || public_url.starts_with("http://localhost")) {
        return Err("PUBLIC_BASE_URL must start with https:// (or be http://localhost for local runs)".to_owned());
    }
    Ok(Some(BillingConfig {
        public_url,
        stripe: StripeConfig {
            api_base: env::var("STRIPE_API_BASE").unwrap_or_else(|_| stripe::DEFAULT_API_BASE.to_owned()),
            secret_key,
            webhook_secret: need("STRIPE_WEBHOOK_SECRET")?,
            prices: Prices {
                starter: price("STRIPE_PRICE_STARTER")?,
                pro: price("STRIPE_PRICE_PRO")?,
                scale: price("STRIPE_PRICE_SCALE")?,
            },
        },
    }))
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let database_url = env::var("DATABASE_URL")
            .map_err(|_| "DATABASE_URL must be set (see .env.example)".to_owned())?;
        let bind_addr = env::var("BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
            .parse()
            .map_err(|e| format!("invalid BIND_ADDR: {e}"))?;
        let max_connections = match env::var("DATABASE_MAX_CONNECTIONS") {
            Ok(v) => v.parse().map_err(|e| format!("invalid DATABASE_MAX_CONNECTIONS: {e}"))?,
            Err(_) => DEFAULT_MAX_CONNECTIONS,
        };
        Ok(Self {
            database_url,
            bind_addr,
            max_connections,
            reaper_interval: millis("REAPER_INTERVAL_MS", reaper::DEFAULT_INTERVAL)?,
            auth_cache_ttl: millis("AUTH_CACHE_TTL_MS", auth::DEFAULT_AUTH_CACHE_TTL)?,
            usage_flush_interval: millis("USAGE_FLUSH_INTERVAL_MS", auth::DEFAULT_USAGE_FLUSH_INTERVAL)?,
            idempotency_retention: match env::var("IDEMPOTENCY_RETENTION_HOURS") {
                Err(_) => Some(idempotency::DEFAULT_RETENTION),
                Ok(v) => match v.parse::<u32>() {
                    Ok(0) => None,
                    Ok(hours) => Some(Duration::from_secs(u64::from(hours) * 3600)),
                    Err(_) => return Err("IDEMPOTENCY_RETENTION_HOURS must be 0 (keep forever) or a number of hours".to_owned()),
                },
            },
            billing: billing_from_env()?,
            billing_interval: millis("BILLING_INTERVAL_MS", billing::DEFAULT_INTERVAL)?,
            import_caps: import::ImportCaps {
                customers_per_day: positive("IMPORT_CUSTOMERS_PER_DAY", import::DEFAULT_CUSTOMERS_PER_DAY)?,
                purchases_per_day: positive("IMPORT_PURCHASES_PER_DAY", import::DEFAULT_PURCHASES_PER_DAY)?,
            },
        })
    }
}
