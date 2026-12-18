//! Emails to account owners (and the operator), through an outbox.
//!
//! Every decision that should be announced (a free account's grace period,
//! a trial's quote, an upgrade notice, a downgrade prompt, the Enterprise
//! alert) inserts its email into `outbox_emails` in the same transaction as
//! the change itself, so a crash can neither lose one nor send one for a
//! change that rolled back. `dedupe_key` makes each announcement go out once.
//! A background loop ([`spawn_sender`]) sends what is due through Resend,
//! with the dedupe key as Resend's idempotency key, and retries failures with
//! backoff. Without `RESEND_API_KEY` emails are logged and marked skipped.
//!
//! Owners are reached at the email Checkout recorded (`account_billing.email`)
//! or, before a card is given, the account's `owner_email`. Test accounts
//! never get email.

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use tokio::{task::JoinHandle, time::MissedTickBehavior};

use crate::{
    accounts::{self, IssuedKey, Plan, TRIAL_DAYS, price_list},
    billing::Billing,
};

pub const DEFAULT_API_BASE: &str = "https://api.resend.com";
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(20);
/// Emails sent per pass.
const BATCH_SIZE: i64 = 20;
/// The longest wait between attempts at one email.
const MAX_BACKOFF: TimeDelta = TimeDelta::hours(6);
/// How long a pass holds the emails it is sending, so another instance
/// doesn't send them too. Longer than a batch can take ([`TIMEOUT`] each).
const LEASE: TimeDelta = TimeDelta::minutes(10);
/// Attempts at one email before it is given up on (about a day of retries).
pub const MAX_ATTEMPTS: i32 = 12;
/// The pause between sends, under Resend's default of 2 requests a second.
const SEND_GAP: Duration = Duration::from_millis(600);

/// Resend settings: `RESEND_API_KEY`, `EMAIL_FROM` and `OPERATOR_EMAIL`.
#[derive(Clone)]
pub struct EmailConfig {
    pub api_base: String,
    pub api_key: String,
    /// `StrictLedger <billing@example.com>`, on a domain verified in Resend.
    pub from: String,
}

// Never print the key.
impl std::fmt::Debug for EmailConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailConfig").field("api_base", &self.api_base).field("from", &self.from).finish_non_exhaustive()
    }
}

pub struct Mailer {
    config: EmailConfig,
    http: reqwest::Client,
}

impl Mailer {
    pub fn new(config: EmailConfig) -> Self {
        let http = reqwest::Client::builder().timeout(TIMEOUT).build().unwrap_or_default();
        Self { config, http }
    }

    async fn send(&self, email: &Outgoing) -> Result<(), String> {
        self.post(&email.dedupe_key, &email.to_address, &email.subject, &email.text_body, &email.html_body).await
    }

    /// Send one email now, outside the outbox: for what must never be
    /// stored, like API keys. `idempotency_key` stops a retry from sending
    /// it twice.
    pub async fn send_now(
        &self,
        idempotency_key: &str,
        to: &str,
        subject: &str,
        paragraphs: &[Paragraph],
    ) -> Result<(), String> {
        let (text, html) = render(subject, paragraphs);
        self.post(idempotency_key, to, subject, &text, &html).await
    }

    async fn post(&self, idempotency_key: &str, to: &str, subject: &str, text: &str, html: &str) -> Result<(), String> {
        let url = format!("{}/emails", self.config.api_base.trim_end_matches('/'));
        let response = self
            .http
            .post(&url)
            .bearer_auth(&self.config.api_key)
            .header("Idempotency-Key", idempotency_key)
            .json(&json!({
                "from": self.config.from,
                "to": [to],
                "subject": subject,
                "text": text,
                "html": html,
            }))
            .send()
            .await
            .map_err(|e| format!("Resend unreachable: {e}"))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body = response.text().await.unwrap_or_default();
        Err(format!("Resend answered {status}: {}", body.chars().take(300).collect::<String>()))
    }
}

// ---------------------------------------------------------------------------
// Queueing
// ---------------------------------------------------------------------------

/// Insert an email unless one with `dedupe_key` exists. Returns whether it
/// was queued now.
#[allow(clippy::too_many_arguments)]
pub async fn queue(
    conn: &mut PgConnection,
    account_id: Option<&str>,
    kind: &str,
    dedupe_key: &str,
    to: &str,
    subject: &str,
    paragraphs: &[Paragraph],
) -> Result<bool, sqlx::Error> {
    let (text, html) = render(subject, paragraphs);
    let inserted = sqlx::query(
        "INSERT INTO outbox_emails (account_id, kind, dedupe_key, to_address, subject, text_body, html_body) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (dedupe_key) DO NOTHING",
    )
    .bind(account_id)
    .bind(kind)
    .bind(dedupe_key)
    .bind(to)
    .bind(subject)
    .bind(text)
    .bind(html)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Who to email about an account: the Checkout email, else its owner email.
/// `None` for a test account or one with neither.
pub async fn owner_address(conn: &mut PgConnection, account_id: &str) -> Result<Option<String>, sqlx::Error> {
    let address: Option<Option<String>> = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(b.email, ''), NULLIF(a.owner_email, '')) \
         FROM accounts a LEFT JOIN account_billing b ON b.account_id = a.id \
         WHERE a.id = $1 AND a.live_account_id IS NULL",
    )
    .bind(account_id)
    .fetch_optional(conn)
    .await?;
    Ok(address.flatten())
}

/// One paragraph of an email: plain text, text with a link at the end, or
/// something to copy (shown in a monospace font).
#[derive(Debug, Clone)]
pub enum Paragraph {
    Text(String),
    Link { text: String, url: String },
    Code(String),
}

fn text(s: impl Into<String>) -> Paragraph {
    Paragraph::Text(s.into())
}

fn link(s: impl Into<String>, url: impl Into<String>) -> Paragraph {
    Paragraph::Link { text: s.into(), url: url.into() }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The plain-text and HTML bodies.
fn render(subject: &str, paragraphs: &[Paragraph]) -> (String, String) {
    let mut text_body = String::new();
    let mut html = format!(
        "<!doctype html><html><body style=\"font:15px/1.5 system-ui,sans-serif;color:#1b1b1b;max-width:34rem\">\
         <h2 style=\"font-size:18px\">{}</h2>",
        escape(subject)
    );
    for paragraph in paragraphs {
        match paragraph {
            Paragraph::Text(t) => {
                text_body.push_str(t);
                html.push_str(&format!("<p>{}</p>", escape(t)));
            }
            Paragraph::Link { text: t, url } => {
                text_body.push_str(&format!("{t} {url}"));
                html.push_str(&format!("<p>{} <a href=\"{}\">{}</a></p>", escape(t), escape(url), escape(url)));
            }
            Paragraph::Code(code) => {
                text_body.push_str(&format!("    {code}"));
                html.push_str(&format!(
                    "<p><code style=\"font:14px ui-monospace,monospace;background:#f3f3f3;padding:2px 4px;\
                     word-break:break-all\">{}</code></p>",
                    escape(code)
                ));
            }
        }
        text_body.push_str("\n\n");
    }
    text_body.push_str("StrictLedger\n");
    html.push_str("<p style=\"color:#777\">StrictLedger</p></body></html>");
    (text_body, html)
}

fn date(t: DateTime<Utc>) -> String {
    t.format("%B %-d, %Y at %H:%M UTC").to_string()
}

fn tier_table() -> String {
    "The plans: Basic $19 a month (60 actions a minute), Startup $79 (300 a minute) and Scale $349 \
     (1,800 a minute), each with room for bursts."
        .to_owned()
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

/// Where the SDK's documentation is, for the keys email.
const DOCS_URL: &str = "https://github.com/mollersten/TokenLedgerSDK#readme";
const LLMS_URL: &str = "https://github.com/mollersten/TokenLedgerSDK/blob/main/llms.txt";

/// A key that was emailed: its id and the start of it, never the secret.
#[derive(Debug)]
pub struct EmailedKey {
    pub id: String,
    pub prefix: String,
}

impl From<IssuedKey> for EmailedKey {
    fn from(key: IssuedKey) -> Self {
        Self { id: key.id, prefix: key.prefix }
    }
}

/// The keys emailed to an account's owner.
#[derive(Debug)]
pub struct EmailedKeys {
    pub to: String,
    pub live: EmailedKey,
    pub test: EmailedKey,
}

/// Issue a new live key and a new test (sandbox) key for `account_id` and
/// email both to its owner (see [`owner_address`]).
///
/// Sent straight through Resend, never through the outbox: only the keys'
/// hashes are stored. If Resend doesn't accept the email, both keys are
/// revoked again, so an account's keys only ever reach an address that
/// works.
pub async fn email_new_keys(
    pool: &PgPool,
    mailer: &Mailer,
    account_id: &str,
    label: Option<&str>,
) -> Result<EmailedKeys, String> {
    let db = |e: sqlx::Error| format!("database error: {e}");
    let account = accounts::get_account(pool, account_id).await.map_err(db)?.ok_or("account not found")?;
    if account.live_account_id.is_some() {
        return Err("that is a test account: pass the real account's id".to_owned());
    }
    let mut conn = pool.acquire().await.map_err(db)?;
    let to = owner_address(&mut conn, account_id)
        .await
        .map_err(db)?
        .ok_or("the account has no email address: set one with set-email")?;
    drop(conn);
    let live = accounts::issue_key(pool, account_id, label).await.map_err(db)?;
    let test = match accounts::issue_test_key(pool, account_id, Some("test")).await {
        Ok(Some(test)) => test,
        failed => {
            let why = match failed {
                Err(e) => db(e),
                _ => "account not found".to_owned(),
            };
            return Err(format!("{why}{}", revoke_all(pool, &[&live.id]).await));
        }
    };
    let mut paragraphs = vec![text(format!(
        "Welcome to StrictLedger. Your account \"{}\" is ready, on the {} plan.",
        account.name,
        account.plan.title()
    ))];
    if let Some(limits) = account.plan.limits() {
        paragraphs.push(text(format!(
            "It allows {} actions (grants and charges) a minute, with bursts of up to {}. Reading balances has a \
             separate allowance.",
            limits.sustained_per_min, limits.burst
        )));
    }
    paragraphs.extend([
        text("Your live key, for your production server. It reaches your real customers and their balances:"),
        Paragraph::Code(live.secret.clone()),
        text(
            "Your sandbox key, for development and CI. It reaches a separate test account, with its own customers \
             and balances, that is never billed:",
        ),
        Paragraph::Code(test.secret.clone()),
        text(
            "Keep both on your server, for example in the STRICTLEDGER_API_KEY environment variable: never in a \
             frontend, an app or a repository, and delete this email once they're stored. StrictLedger only keeps \
             a hash of each, so we can't show them again; if one is lost or leaks, contact us and we'll replace it.",
        ),
        text("To start: npm install strictledger-sdk"),
        link("The documentation:", DOCS_URL),
        link("Building with an AI coding assistant? Point it at:", LLMS_URL),
    ]);
    let key = format!("keys:{}:{}", live.id, test.id);
    if let Err(e) = mailer.send_now(&key, &to, "Your StrictLedger API keys", &paragraphs).await {
        // No address here: this ends up in the server's logs.
        return Err(format!(
            "the keys email wasn't sent ({e}){}. If Resend took it after all, the email may still arrive, \
             with keys that no longer work.",
            revoke_all(pool, &[&live.id, &test.id]).await
        ));
    }
    // Sign-ups that were waiting for this account's keys are done, whether
    // a confirmation link or the operator sent them. Failing to record it
    // only means a later link could send a second pair.
    let done = sqlx::query(
        "UPDATE signups SET verified_at = NOW(), outcome = 'keys_sent', sending_until = NULL \
         WHERE account_id = $1 AND outcome IS NULL",
    )
    .bind(account_id)
    .execute(pool)
    .await;
    if let Err(e) = done {
        tracing::error!(account = %account_id, error = %e, "recording the keys email on the account's sign-ups failed");
    }
    Ok(EmailedKeys { to, live: live.into(), test: test.into() })
}

/// Revoke keys nobody was given, and say how that went (for an error).
async fn revoke_all(pool: &PgPool, key_ids: &[&str]) -> String {
    let mut failed = Vec::new();
    for id in key_ids {
        if let Err(e) = accounts::revoke_key(pool, id).await {
            failed.push(format!("{id} ({e})"));
        }
    }
    if failed.is_empty() {
        ", so the new keys were revoked".to_owned()
    } else {
        format!("; revoking the new keys failed for {}: revoke them with revoke-key", failed.join(", "))
    }
}

/// A free account's one-time grace period started.
pub async fn queue_grace_started(
    conn: &mut PgConnection,
    account_id: &str,
    ends_at: DateTime<Utc>,
    billing: Option<&Billing>,
) -> Result<(), sqlx::Error> {
    let Some(to) = owner_address(conn, account_id).await? else {
        tracing::info!(account = account_id, "grace period started; no owner email to tell");
        return Ok(());
    };
    let card_token: String = sqlx::query_scalar("SELECT card_token FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_one(&mut *conn)
        .await?;
    let mut paragraphs = vec![
        text(format!(
            "Your app has outgrown StrictLedger's free plan (5 actions a minute). So it doesn't break, it can run at \
             60 actions a minute until {}, once.",
            date(ends_at)
        )),
        text(tier_table()),
    ];
    match billing {
        Some(billing) => paragraphs.push(link(
            format!(
                "Add a card to start a {TRIAL_DAYS}-day free trial at Scale speed. Nothing is charged during the \
                 trial; two days before it ends we email you the plan your traffic fits:"
            ),
            billing.card_url(&card_token),
        )),
        None => paragraphs.push(text("Reply to this email to move to a paid plan.")),
    }
    queue(conn, Some(account_id), "grace_started", &format!("grace:{account_id}"), &to, "Your app outgrew the free plan", &paragraphs)
        .await
        .map(|_| ())
}

/// A trial's quote, frozen on day 5: the plan it's billed at on day 7.
pub async fn queue_trial_quote(
    conn: &mut PgConnection,
    account_id: &str,
    plan: Plan,
    p95_per_hour: f64,
    charge_at: DateTime<Utc>,
    billing: &Billing,
    card_token: &str,
) -> Result<(), sqlx::Error> {
    let Some(to) = owner_address(conn, account_id).await? else {
        tracing::warn!(account = account_id, "trial quote not emailed: the account has no email address");
        return Ok(());
    };
    let price = plan.price_per_month().unwrap_or_default();
    let paragraphs = vec![
        text(format!(
            "Your trial ends on {}. Your traffic so far fits the {} plan: {:.0} actions an hour on a typical busy \
             hour (the 95th percentile, so one-off spikes don't count).",
            date(charge_at),
            plan.title(),
            p95_per_hour
        )),
        text(format!(
            "On {} we'll charge ${price} for the first month of {}, with no interruption to your app. Nothing \
             higher will be charged than this.",
            date(charge_at),
            plan.title()
        )),
        link(
            "See your traffic chart, or cap your account at a lower plan if this was a one-off launch spike:",
            billing.account_url(card_token),
        ),
    ];
    let key = format!("trial-quote:{account_id}:{}", charge_at.timestamp());
    queue(conn, Some(account_id), "trial_quote", &key, &to, &format!("Your trial ends in 2 days: {} plan", plan.title()), &paragraphs)
        .await
        .map(|_| ())
}

/// The 10-hour rule fired: the account moves up a tier after 72 hours unless
/// its owner declines.
#[allow(clippy::too_many_arguments)]
pub async fn queue_upgrade_notice(
    conn: &mut PgConnection,
    account_id: &str,
    from: Plan,
    to_plan: Plan,
    hours_over: i64,
    applies_at: DateTime<Utc>,
    billing: &Billing,
    card_token: &str,
    period_start: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(to) = owner_address(conn, account_id).await? else {
        tracing::warn!(account = account_id, "upgrade notice not emailed: the account has no email address");
        return Ok(());
    };
    let line = from.limits().map_or(0, |l| l.hourly_line);
    let paragraphs = vec![
        text(format!(
            "Your app ran above the {} plan's {line} actions an hour in {hours_over} separate hours this billing \
             period. Flex mode absorbed every one of them, with no errors.",
            from.title()
        )),
        text(format!(
            "So on {} your account moves to the {} plan (${} a month), from your next bill. Nothing changes before \
             then.",
            date(applies_at),
            to_plan.title(),
            to_plan.price_per_month().unwrap_or_default()
        )),
        link(
            format!(
                "To stay on {} instead, decline before then. Your account then switches to Hard Cap mode at the next \
                 renewal: requests over the plan's limits get a 429 instead of being absorbed. See your traffic and \
                 decide here:",
                from.title()
            ),
            billing.account_url(card_token),
        ),
    ];
    let key = upgrade_notice_key(account_id, period_start);
    queue(
        conn,
        Some(account_id),
        "upgrade_notice",
        &key,
        &to,
        &format!("Your StrictLedger plan moves to {} in 72 hours", to_plan.title()),
        &paragraphs,
    )
    .await
    .map(|_| ())
}

/// The dedupe key of the upgrade notice for the period starting at
/// `period_start` (billing reads it in SQL to see that the notice went out).
pub fn upgrade_notice_key(account_id: &str, period_start: DateTime<Utc>) -> String {
    format!("upgrade:{account_id}:{}", period_start.timestamp())
}

/// A quiet billing period: the owner can drop to the tier below.
#[allow(clippy::too_many_arguments)]
pub async fn queue_downgrade_prompt(
    conn: &mut PgConnection,
    account_id: &str,
    from: Plan,
    to_plan: Plan,
    effective_at: DateTime<Utc>,
    billing: &Billing,
    card_token: &str,
    period_start: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(to) = owner_address(conn, account_id).await? else {
        tracing::warn!(account = account_id, "downgrade offer not emailed: the account has no email address");
        return Ok(());
    };
    let saving = from.price_per_month().unwrap_or_default() - to_plan.price_per_month().unwrap_or_default();
    let paragraphs = vec![
        text(format!(
            "Last billing period your traffic stayed within the {} plan's limits. You can move down from {} and \
             save ${saving} a month.",
            to_plan.title(),
            from.title()
        )),
        text(format!(
            "If you drop now, the lower price applies from your next bill on {}. This month is already paid for, so \
             there's no refund for it, and you keep {}'s limits until then.",
            date(effective_at),
            from.title()
        )),
        link(
            "Drop to the lower plan, or mute these suggestions for 90 days if you expect to grow, with one click here:",
            billing.account_url(card_token),
        ),
    ];
    let key = format!("downgrade:{account_id}:{}", period_start.timestamp());
    queue(
        conn,
        Some(account_id),
        "downgrade_prompt",
        &key,
        &to,
        &format!("You could save ${saving} a month on StrictLedger"),
        &paragraphs,
    )
    .await
    .map(|_| ())
}

/// For the operator: a Scale account ran above its line for 10+ hours in a
/// period, so it may want an Enterprise plan.
pub async fn queue_enterprise_alert(
    conn: &mut PgConnection,
    operator: &str,
    account_id: &str,
    name: &str,
    hours_over: i64,
    period_start: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let paragraphs = vec![text(format!(
        "{name} ({account_id}) on the Scale plan ran above 108,000 actions an hour in {hours_over} hours this billing \
         period. Worth reaching out about an Enterprise plan."
    ))];
    let key = format!("enterprise:{account_id}:{}", period_start.timestamp());
    queue(conn, Some(account_id), "enterprise_alert", &key, operator, &format!("Enterprise lead: {name}"), &paragraphs).await
}

/// For messages: the plans and prices.
pub fn prices() -> String {
    price_list()
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

#[derive(Debug, sqlx::FromRow)]
struct Outgoing {
    id: i64,
    dedupe_key: String,
    to_address: String,
    subject: String,
    text_body: String,
    html_body: String,
    attempts: i32,
}

/// Send the emails that are due. Returns how many went out.
pub async fn send_due(pool: &PgPool, mailer: Option<&Mailer>) -> Result<usize, sqlx::Error> {
    send(pool, mailer, None).await
}

/// [`send_due`] for one account's emails only (for tests, which share a
/// database).
pub async fn send_due_for_account(pool: &PgPool, mailer: Option<&Mailer>, account_id: &str) -> Result<usize, sqlx::Error> {
    send(pool, mailer, Some(account_id)).await
}

async fn send(pool: &PgPool, mailer: Option<&Mailer>, only: Option<&str>) -> Result<usize, sqlx::Error> {
    // Lease the due emails (another instance skips them for LEASE), then
    // send with no transaction open: Resend may take seconds to answer.
    let due: Vec<Outgoing> = sqlx::query_as(
        "UPDATE outbox_emails SET next_attempt_at = NOW() + make_interval(secs => $3) \
         WHERE id IN (SELECT id FROM outbox_emails \
                      WHERE sent_at IS NULL AND attempts < $4 AND next_attempt_at <= NOW() \
                        AND ($2::text IS NULL OR account_id = $2) \
                      ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED) \
         RETURNING id, dedupe_key, to_address, subject, text_body, html_body, attempts",
    )
    .bind(BATCH_SIZE)
    .bind(only)
    .bind(LEASE.num_seconds() as f64)
    .bind(MAX_ATTEMPTS)
    .fetch_all(pool)
    .await?;
    let mut sent = 0;
    for (i, email) in due.iter().enumerate() {
        let Some(mailer) = mailer else {
            tracing::info!(to = %email.to_address, subject = %email.subject, "email not sent: RESEND_API_KEY not set");
            sqlx::query("UPDATE outbox_emails SET sent_at = NOW(), last_error = 'email not configured' WHERE id = $1")
                .bind(email.id)
                .execute(pool)
                .await?;
            continue;
        };
        if i > 0 {
            tokio::time::sleep(SEND_GAP).await;
        }
        match mailer.send(email).await {
            Ok(()) => {
                sqlx::query("UPDATE outbox_emails SET sent_at = NOW(), attempts = attempts + 1, last_error = NULL WHERE id = $1")
                    .bind(email.id)
                    .execute(pool)
                    .await?;
                sent += 1;
            }
            Err(error) => {
                let backoff = TimeDelta::minutes(1 << email.attempts.clamp(0, 9)).min(MAX_BACKOFF);
                if email.attempts + 1 >= MAX_ATTEMPTS {
                    tracing::error!(email = email.id, attempts = email.attempts + 1, error, "email not sent; giving up");
                } else {
                    tracing::warn!(email = email.id, attempts = email.attempts + 1, error, "email not sent; will retry");
                }
                sqlx::query(
                    "UPDATE outbox_emails SET attempts = attempts + 1, last_error = $2, \
                            next_attempt_at = NOW() + make_interval(secs => $3) WHERE id = $1",
                )
                .bind(email.id)
                .bind(&error)
                .bind(backoff.num_seconds() as f64)
                .execute(pool)
                .await?;
            }
        }
    }
    Ok(sent)
}

/// Send due emails every `interval`.
pub fn spawn_sender(pool: PgPool, mailer: Option<Arc<Mailer>>, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = send_due(&pool, mailer.as_deref()).await {
                tracing::warn!(error = %e, "email pass failed; will retry");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_escape_and_link() {
        let (text_body, html) = render(
            "Hi <you>",
            &[Paragraph::Text("a & b".into()), Paragraph::Link { text: "Go:".into(), url: "https://x/?a=1&b=2".into() }],
        );
        assert!(text_body.contains("a & b\n\nGo: https://x/?a=1&b=2"));
        assert!(html.contains("Hi &lt;you&gt;"));
        assert!(html.contains("a &amp; b"));
        assert!(html.contains("href=\"https://x/?a=1&amp;b=2\""));
    }
}
