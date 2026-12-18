use std::{env, net::SocketAddr, time::Duration};

use crate::{
    auth,
    billing::{self, BillingConfig},
    email::{self, EmailConfig},
    idempotency, import, reaper,
    signup::{self, SignupConfig},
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
    /// Emails through Resend; `None` (no `RESEND_API_KEY`) logs them instead.
    pub email: Option<EmailConfig>,
    /// How often the email outbox is sent.
    pub email_interval: Duration,
    /// The website (`SITE_URL`) and who may call sign-up from a browser
    /// (`SIGNUP_ORIGINS`, comma-separated; the site and its www twin by
    /// default).
    pub signup: SignupConfig,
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
    let operator_email = env::var("OPERATOR_EMAIL").ok().filter(|e| e.contains('@'));
    Ok(Some(BillingConfig {
        operator_email,
        // Set from the email settings once both are read (see `from_env`).
        emails: false,
        public_url,
        stripe: StripeConfig {
            api_base: env::var("STRIPE_API_BASE").unwrap_or_else(|_| stripe::DEFAULT_API_BASE.to_owned()),
            secret_key,
            webhook_secret: need("STRIPE_WEBHOOK_SECRET")?,
            prices: Prices {
                basic: price("STRIPE_PRICE_BASIC")?,
                startup: price("STRIPE_PRICE_STARTUP")?,
                scale: price("STRIPE_PRICE_SCALE")?,
            },
        },
    }))
}

/// Resend settings: all of them, or (without `RESEND_API_KEY`) none.
pub fn email_from_env() -> Result<Option<EmailConfig>, String> {
    let Ok(api_key) = env::var("RESEND_API_KEY") else { return Ok(None) };
    if !api_key.starts_with("re_") {
        return Err("RESEND_API_KEY must be a Resend API key (re_…)".to_owned());
    }
    let from = env::var("EMAIL_FROM").map_err(|_| "EMAIL_FROM must be set when RESEND_API_KEY is".to_owned())?;
    if !from.contains('@') {
        return Err("EMAIL_FROM must be an address on a domain verified in Resend, like `StrictLedger <billing@example.com>`".to_owned());
    }
    Ok(Some(EmailConfig {
        api_base: env::var("RESEND_API_BASE").unwrap_or_else(|_| email::DEFAULT_API_BASE.to_owned()),
        api_key,
        from,
    }))
}

fn signup_from_env() -> Result<SignupConfig, String> {
    let site_url = env::var("SITE_URL").unwrap_or_else(|_| signup::DEFAULT_SITE_URL.to_owned());
    if !(site_url.starts_with("https://") || site_url.starts_with("http://localhost") || site_url.starts_with("http://127.0.0.1")) {
        return Err("SITE_URL must start with https:// (or be http://localhost for local runs)".to_owned());
    }
    let mut config = SignupConfig::for_site(&site_url);
    config.per_hour_in_all = positive("SIGNUP_MAX_PER_HOUR", signup::DEFAULT_PER_HOUR_IN_ALL)?;
    config.per_day_in_all = positive("SIGNUP_MAX_PER_DAY", signup::DEFAULT_PER_DAY_IN_ALL)?;
    if let Ok(origins) = env::var("SIGNUP_ORIGINS") {
        config.allowed_origins =
            origins.split(',').map(|o| o.trim().trim_end_matches('/').to_owned()).filter(|o| !o.is_empty()).collect();
    }
    Ok(config)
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
        let email = email_from_env()?;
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
            billing: billing_from_env()?.map(|billing| BillingConfig { emails: email.is_some(), ..billing }),
            billing_interval: millis("BILLING_INTERVAL_MS", billing::DEFAULT_INTERVAL)?,
            email,
            email_interval: millis("EMAIL_INTERVAL_MS", email::DEFAULT_INTERVAL)?,
            signup: signup_from_env()?,
            import_caps: import::ImportCaps {
                customers_per_day: positive("IMPORT_CUSTOMERS_PER_DAY", import::DEFAULT_CUSTOMERS_PER_DAY)?,
                purchases_per_day: positive("IMPORT_PURCHASES_PER_DAY", import::DEFAULT_PURCHASES_PER_DAY)?,
            },
        })
    }
}
