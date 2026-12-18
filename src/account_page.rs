//! The account page, `/billing/account/<card_token>`: the owner's view of
//! their plan, mode and traffic, and the choices the emails link to.
//!
//! Like the card link, the token in the URL is the only key (there is no
//! login), so the page is never cached, indexed or sent on as a referrer, and
//! a test account's token is unknown here. Every choice is a POST to
//! `/billing/account/<token>/<action>`, is idempotent, and refuses states it
//! doesn't fit:
//!
//! | action | when | does |
//! |---|---|---|
//! | `flex`, `hard-cap` | on a billed plan | switches the mode (Hard Cap also declines a running upgrade notice) |
//! | `decline` | an upgrade notice is running | no upgrade; Hard Cap mode from the next renewal |
//! | `drop` | Startup or Scale, nothing else scheduled | the lower plan's price from the next invoice, its limits from the renewal |
//! | `mute` | Startup or Scale | no offers to drop for 90 days |
//! | `cap-basic`, `cap-startup` | a trial with its quote, below the quote | billed at that plan when the trial ends, in Hard Cap mode |

use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};

use crate::{
    AppState,
    accounts::{self, BILLED_PLANS, Mode, Plan},
    auth::UPGRADE_NOTICE,
    billing::{Billing, BillingError, DOWNGRADE_MUTE_DAYS, date, escape, html_page, is_card_token, link},
    traffic,
};

/// Days of hourly traffic on the chart.
pub const CHART_DAYS: i64 = 30;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/billing/account/{token}", get(show))
        .route("/billing/account/{token}/{action}", post(act))
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct PageRow {
    id: String,
    name: String,
    plan: Plan,
    mode: Mode,
    trial_started_at: Option<DateTime<Utc>>,
    trial_ends_at: Option<DateTime<Utc>>,
    grace_ends_at: Option<DateTime<Utc>>,
    pending_plan: Option<Plan>,
    pending_plan_at: Option<DateTime<Utc>>,
    upgrade_notice_at: Option<DateTime<Utc>>,
    upgrade_declined: bool,
    downgrade_muted_until: Option<DateTime<Utc>>,
    hard_cap_from: Option<DateTime<Utc>>,
    subscription_id: Option<String>,
    subscription_item_id: Option<String>,
    period_end: Option<DateTime<Utc>>,
    payment_due_by: Option<DateTime<Utc>>,
    has_card: bool,
}

const PAGE_SELECT: &str = "SELECT a.id, a.name, a.plan, a.mode, a.trial_started_at, a.trial_ends_at, a.grace_ends_at, \
        a.pending_plan, a.pending_plan_at, a.upgrade_notice_at, a.upgrade_declined, a.downgrade_muted_until, \
        a.hard_cap_from, b.subscription_id, b.subscription_item_id, b.period_end, b.payment_due_by, \
        COALESCE(b.payment_method_id IS NOT NULL, FALSE) AS has_card \
     FROM accounts a LEFT JOIN account_billing b ON b.account_id = a.id \
     WHERE a.card_token = $1 AND a.live_account_id IS NULL";

async fn load(conn: &mut PgConnection, token: &str, lock: bool) -> Result<Option<PageRow>, sqlx::Error> {
    if !is_card_token(token) {
        return Ok(None);
    }
    let sql = if lock { format!("{PAGE_SELECT} FOR NO KEY UPDATE OF a") } else { PAGE_SELECT.to_owned() };
    sqlx::query_as(&sql).bind(token).fetch_optional(conn).await
}

fn unknown() -> Response {
    html_page(
        StatusCode::NOT_FOUND,
        "Unknown account link",
        "<p>This account link isn't valid. Check that it was copied whole.</p>",
    )
}

fn failed(error: &BillingError) -> Response {
    tracing::error!(error = %error, "account page failed");
    html_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again in a moment",
        "<p>This page couldn't be loaded just now. Reload it in a minute; nothing was changed.</p>",
    )
}

/// `GET /billing/account/<token>`
async fn show(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let row = match state.pool.acquire().await {
        Ok(mut conn) => load(&mut conn, &token, false).await,
        Err(e) => Err(e),
    };
    match row {
        Ok(Some(row)) => render(&state.pool, state.billing.as_deref(), &token, &row, None, StatusCode::OK).await,
        Ok(None) => unknown(),
        Err(e) => failed(&e.into()),
    }
}

/// What a choice did, for the page shown after it.
enum Done {
    Changed(String),
    Unchanged(String),
    Refused(String),
}

/// `POST /billing/account/<token>/<action>`
async fn act(State(state): State<AppState>, Path((token, action)): Path<(String, String)>) -> Response {
    let result = async {
        let mut tx = state.pool.begin().await?;
        let Some(row) = load(&mut tx, &token, true).await? else { return Ok(None) };
        let done = apply(&mut tx, state.billing.as_deref(), &row, &action).await?;
        tx.commit().await?;
        Ok::<_, BillingError>(Some((row.id, done)))
    }
    .await;
    let (account_id, done) = match result {
        Ok(Some(done)) => done,
        Ok(None) => return unknown(),
        Err(e) => return failed(&e),
    };
    let (status, message) = match done {
        Done::Changed(message) => {
            state.auth.forget_account(&account_id);
            tracing::info!(account = account_id, action, "account page choice");
            (StatusCode::OK, message)
        }
        Done::Unchanged(message) => (StatusCode::OK, message),
        Done::Refused(message) => (StatusCode::CONFLICT, message),
    };
    let mut conn = match state.pool.acquire().await {
        Ok(conn) => conn,
        Err(e) => return failed(&e.into()),
    };
    match load(&mut conn, &token, false).await {
        Ok(Some(row)) => render(&state.pool, state.billing.as_deref(), &token, &row, Some(&message), status).await,
        Ok(None) => unknown(),
        Err(e) => failed(&e.into()),
    }
}

fn on_billed_plan(row: &PageRow) -> bool {
    BILLED_PLANS.contains(&row.plan)
}

/// A pending upgrade notice: running, not declined.
fn upgrade_running(row: &PageRow) -> Option<DateTime<Utc>> {
    row.upgrade_notice_at.filter(|_| !row.upgrade_declined && row.mode == Mode::Flex).map(|at| at + UPGRADE_NOTICE)
}

async fn apply(
    conn: &mut PgConnection,
    billing: Option<&Billing>,
    row: &PageRow,
    action: &str,
) -> Result<Done, BillingError> {
    let now = Utc::now();
    let refused = |why: &str| Ok(Done::Refused(why.to_owned()));
    match action {
        "flex" | "hard-cap" => {
            let mode = if action == "flex" { Mode::Flex } else { Mode::HardCap };
            if !on_billed_plan(row) {
                return refused("Modes apply to the Basic, Startup and Scale plans.");
            }
            if row.mode == mode && row.hard_cap_from.is_none() {
                return Ok(Done::Unchanged(format!("Your account is already in {} mode.", mode.title())));
            }
            accounts::set_mode(&mut *conn, &row.id, mode).await?;
            Ok(Done::Changed(match mode {
                Mode::Flex => "Flex mode is on: spikes above your plan are absorbed instead of refused.".to_owned(),
                Mode::HardCap => {
                    "Hard Cap mode is on: requests above your plan's limits get a 429, and your plan never changes \
                     on its own."
                        .to_owned()
                }
            }))
        }
        "decline" => {
            if row.upgrade_notice_at.is_some() && row.upgrade_declined {
                return Ok(Done::Unchanged("You've already declined this upgrade.".to_owned()));
            }
            if upgrade_running(row).is_none() {
                return refused("There's no upgrade waiting to decline.");
            }
            let from = row.period_end.unwrap_or(now);
            sqlx::query(
                "UPDATE accounts SET upgrade_declined = TRUE, hard_cap_from = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(&row.id)
            .bind(from)
            .execute(&mut *conn)
            .await?;
            Ok(Done::Changed(format!(
                "Declined: you stay on the {} plan. From your next renewal on {} the account is in Hard Cap mode, \
                 so requests above the plan's limits get a 429 instead of being absorbed. You can switch back to \
                 Flex mode here at any time.",
                row.plan.title(),
                date(from)
            )))
        }
        "drop" => {
            let Some(lower) = row.plan.previous() else {
                return refused("Basic is the lowest paid plan.");
            };
            if let (Some(plan), Some(_)) = (row.pending_plan, row.pending_plan_at)
                && plan == lower
            {
                return Ok(Done::Unchanged(format!("Your account already moves to {} at the renewal.", lower.title())));
            }
            if row.pending_plan.is_some() || upgrade_running(row).is_some() || row.payment_due_by.is_some() {
                return refused("Another change to this plan is already scheduled; it can be dropped after it.");
            }
            let (Some(billing), Some(sub), Some(item), Some(period_end)) =
                (billing, row.subscription_id.as_deref(), row.subscription_item_id.as_deref(), row.period_end)
            else {
                return refused("This account has no subscription to change.");
            };
            if period_end <= now {
                return refused("Your renewal is being processed: try again in a few minutes.");
            }
            let key = format!("drop-{}-{}-{lower}", row.id, period_end.timestamp());
            billing.stripe.change_subscription_price(sub, item, lower, &key).await?;
            sqlx::query(
                "UPDATE accounts SET pending_plan = $2, pending_plan_at = $3, updated_at = NOW() WHERE id = $1",
            )
            .bind(&row.id)
            .bind(lower.as_str())
            .bind(period_end)
            .execute(&mut *conn)
            .await?;
            Ok(Done::Changed(format!(
                "Done: your next bill, on {}, is for the {} plan (${} a month), and the account moves to its limits \
                 then. This month is already paid for, so you keep the {} plan's limits until then.",
                date(period_end),
                lower.title(),
                lower.price_per_month().unwrap_or_default(),
                row.plan.title()
            )))
        }
        "mute" => {
            if row.plan.previous().is_none() || !on_billed_plan(row) {
                return refused("Offers to drop a plan are only made on Startup and Scale.");
            }
            if row.downgrade_muted_until.is_some_and(|until| until > now + TimeDelta::days(1)) {
                return Ok(Done::Unchanged("Offers to drop a plan are already muted.".to_owned()));
            }
            let until = now + TimeDelta::days(i64::from(DOWNGRADE_MUTE_DAYS));
            sqlx::query("UPDATE accounts SET downgrade_muted_until = $2, updated_at = NOW() WHERE id = $1")
                .bind(&row.id)
                .bind(until)
                .execute(&mut *conn)
                .await?;
            Ok(Done::Changed(format!("Muted: no offers to drop a plan until {}.", date(until))))
        }
        "cap-basic" | "cap-startup" => {
            let target = if action == "cap-basic" { Plan::Basic } else { Plan::Startup };
            if row.plan != Plan::Trial || row.trial_ends_at.is_none_or(|ends| ends <= now) {
                return refused("A plan can be picked here only during the free trial.");
            }
            let Some(quoted) = row.pending_plan else {
                return refused("Your trial's plan is quoted two days before it ends; you can pick a lower one then.");
            };
            if quoted == target && row.mode == Mode::HardCap {
                return Ok(Done::Unchanged(format!("Your account is already capped at {}.", target.title())));
            }
            if !(rank(target) < rank(quoted)) {
                return refused("Only a plan below the quoted one can be picked.");
            }
            sqlx::query(
                "UPDATE accounts SET pending_plan = $2, mode = 'hard_cap', hard_cap_from = NULL, updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&row.id)
            .bind(target.as_str())
            .execute(&mut *conn)
            .await?;
            Ok(Done::Changed(format!(
                "Capped: when the trial ends on {} you're billed ${} a month for {}, in Hard Cap mode: requests \
                 above its limits get a 429 instead of moving you up a plan.",
                date(row.trial_ends_at.unwrap_or(now)),
                target.price_per_month().unwrap_or_default(),
                target.title()
            )))
        }
        _ => refused("Unknown choice."),
    }
}

fn rank(plan: Plan) -> usize {
    BILLED_PLANS.iter().position(|p| *p == plan).unwrap_or(usize::MAX)
}

fn thousands(n: f64) -> String {
    let digits = format!("{:.0}", n.max(0.0));
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn button(token: &str, action: &str, label: &str) -> String {
    format!(
        "<form method=\"post\" action=\"/billing/account/{}/{}\"><button type=\"submit\">{}</button></form>",
        escape(token),
        escape(action),
        escape(label)
    )
}

/// 30 days of hourly actions as bars, with the hourly lines of `lines`.
fn chart(hours: &[f64], lines: &[(Plan, f64)]) -> String {
    let (width, height) = (hours.len().max(1) as f64, 200.0);
    let busiest = hours.iter().copied().fold(0.0, f64::max);
    let top = lines.iter().map(|(_, line)| *line).fold(busiest, f64::max).max(1.0) * 1.12;
    let first_line = lines.iter().map(|(_, line)| *line).fold(f64::INFINITY, f64::min);
    let mut svg = format!(
        "<svg viewBox=\"0 0 {width} {height}\" preserveAspectRatio=\"none\" role=\"img\" \
         aria-label=\"Actions per hour over the last {CHART_DAYS} days\">"
    );
    for (i, actions) in hours.iter().enumerate() {
        if *actions <= 0.0 {
            continue;
        }
        let h = actions / top * height;
        let color = if *actions > first_line { "#e8590c" } else { "#4c6ef5" };
        svg.push_str(&format!(
            "<rect x=\"{i}\" y=\"{:.2}\" width=\"1\" height=\"{h:.2}\" fill=\"{color}\"/>",
            height - h
        ));
    }
    for (plan, line) in lines {
        let y = height - line / top * height;
        svg.push_str(&format!(
            "<line x1=\"0\" x2=\"{width}\" y1=\"{y:.2}\" y2=\"{y:.2}\" stroke=\"#888\" stroke-dasharray=\"6 4\" \
             vector-effect=\"non-scaling-stroke\"><title>{}: {} actions an hour</title></line>",
            plan.title(),
            thousands(*line)
        ));
    }
    svg.push_str("</svg>");
    let legend: Vec<String> =
        lines.iter().map(|(plan, line)| format!("{} {} an hour", plan.title(), thousands(*line))).collect();
    format!(
        "{svg}<p class=\"muted\">Actions (grants and charges) per hour, {CHART_DAYS} days ago to now; busiest hour \
         {}. Dashed: {}. Orange hours are above the line.</p>",
        thousands(busiest),
        legend.join(", ")
    )
}

async fn render(
    pool: &PgPool,
    billing: Option<&Billing>,
    token: &str,
    row: &PageRow,
    message: Option<&str>,
    status: StatusCode,
) -> Response {
    let now = Utc::now();
    let hours = match traffic::hourly_actions(pool, &row.id, now - TimeDelta::days(CHART_DAYS), now).await {
        Ok(hours) => hours,
        Err(e) => return failed(&e.into()),
    };
    let mut body = String::new();
    if let Some(message) = message {
        body.push_str(&format!("<p class=\"note\">{}</p>", escape(message)));
    }
    let price = |plan: Plan| plan.price_per_month().map_or(String::new(), |p| format!(" (${p} a month)"));
    let limits = |plan: Plan| {
        plan.limits().map_or(String::new(), |l| {
            format!(
                "{} actions a minute with bursts of up to {}; in Flex mode up to {} a minute; line {} an hour",
                thousands(f64::from(l.sustained_per_min)),
                thousands(f64::from(l.burst)),
                thousands(f64::from(l.flex_per_min)),
                thousands(f64::from(l.hourly_line))
            )
        })
    };

    // What the account is on, and what is scheduled.
    let mut summary = vec![];
    match row.plan {
        Plan::Free => {
            summary.push(format!("<b>{}</b> is on the <b>free plan</b>: {}.", escape(&row.name), limits(Plan::Free)));
            if let Some(ends) = row.grace_ends_at.filter(|ends| *ends > now) {
                summary.push(format!(
                    "Its one-time grace period runs until {}: up to 60 actions a minute meanwhile.",
                    date(ends)
                ));
            }
        }
        Plan::Trial => {
            let ends = row.trial_ends_at.map_or_else(|| "its end".to_owned(), date);
            summary.push(format!(
                "<b>{}</b> is on a <b>free trial of the Scale plan</b> until {ends}, in Flex mode.",
                escape(&row.name)
            ));
            match row.pending_plan {
                Some(plan) => summary.push(format!(
                    "When it ends you're billed for the <b>{}</b> plan{}{}. Nothing higher will be charged.",
                    plan.title(),
                    price(plan),
                    if row.mode == Mode::HardCap { ", in Hard Cap mode" } else { "" }
                )),
                None => {
                    let starts = row.trial_started_at.unwrap_or(now);
                    if let Ok(matched) = traffic::trial_match(pool, &row.id, starts, now).await {
                        summary.push(format!(
                            "At its traffic so far (95th percentile hour: {} actions) it fits the {} plan{}. Two \
                             days before the trial ends we email you the plan you'll be billed for.",
                            thousands(matched.p95),
                            matched.plan.title(),
                            price(matched.plan)
                        ));
                    }
                }
            }
        }
        Plan::Paid => summary.push(format!("<b>{}</b> is on a custom plan.", escape(&row.name))),
        plan => {
            summary.push(format!(
                "<b>{}</b> is on the <b>{}</b> plan{}, in <b>{}</b> mode: {}.",
                escape(&row.name),
                plan.title(),
                price(plan),
                row.mode.title(),
                limits(plan)
            ));
            if let Some(end) = row.period_end {
                summary.push(format!("Next bill: {}.", date(end)));
            }
        }
    }
    if let (Some(plan), Some(at)) = (row.pending_plan, row.pending_plan_at)
        && row.plan != Plan::Trial
    {
        summary.push(format!("<b>Scheduled:</b> moves to the {} plan{} on {}.", plan.title(), price(plan), date(at)));
    }
    if let (Some(at), Some(next)) = (upgrade_running(row), row.plan.next()) {
        summary.push(format!(
            "<b>Scheduled:</b> your app ran above the plan's line in 10 hours this billing period, so it moves to \
             the {} plan{} on {} unless you decline below.",
            next.title(),
            price(next),
            date(at)
        ));
    }
    if let Some(from) = row.hard_cap_from {
        summary.push(format!("<b>Scheduled:</b> Hard Cap mode from {}.", date(from)));
    }
    if let Some(due) = row.payment_due_by {
        let card = billing.map_or(String::new(), |b| format!(" at {}", link(&b.card_url(token))));
        summary.push(format!("<b>A payment failed:</b> give a working card{card} by {}.", date(due)));
    }
    for line in summary {
        body.push_str(&format!("<p>{line}</p>"));
    }

    // The chart, with the lines that matter.
    let lines: Vec<(Plan, f64)> = match row.plan {
        Plan::Trial => {
            let busiest = hours.iter().copied().fold(0.0, f64::max);
            let mut lines: Vec<(Plan, f64)> = BILLED_PLANS
                .iter()
                .filter_map(|p| p.limits().map(|l| (*p, f64::from(l.hourly_line))))
                .filter(|(_, line)| *line <= busiest.max(1.0) * 2.0)
                .collect();
            if lines.is_empty() {
                lines.push((Plan::Basic, f64::from(Plan::Basic.limits().map_or(0, |l| l.hourly_line))));
            }
            lines
        }
        plan => plan.limits().map(|l| vec![(plan, f64::from(l.hourly_line))]).unwrap_or_default(),
    };
    body.push_str(&chart(&hours, &lines));

    // The choices.
    if on_billed_plan(row) {
        body.push_str("<h2>Mode</h2>");
        let l = row.plan.limits();
        let (flex_rate, sustained, burst, line) = l.map_or((0, 0, 0, 0), |l| {
            (l.flex_per_min, l.sustained_per_min, l.burst, l.hourly_line)
        });
        body.push_str(&format!(
            "<p><b>Flex</b>: spikes are absorbed up to {} actions a minute instead of refused. If your app runs \
             above {} actions an hour in 10 hours of a billing period, we email you and move you up a plan 72 \
             hours later, unless you decline.</p><p><b>Hard Cap</b>: requests above {} a minute (bursts of up to \
             {}) get a 429 with Retry-After, and the plan never changes on its own.</p>",
            thousands(f64::from(flex_rate)),
            thousands(f64::from(line)),
            thousands(f64::from(sustained)),
            thousands(f64::from(burst)),
        ));
        body.push_str(&match row.mode {
            Mode::Flex => button(token, "hard-cap", "Switch to Hard Cap"),
            Mode::HardCap => button(token, "flex", "Switch to Flex"),
        });
        if row.hard_cap_from.is_some() {
            body.push_str(&button(token, "flex", "Stay in Flex"));
        }
        if upgrade_running(row).is_some() {
            body.push_str("<h2>Upgrade</h2>");
            body.push_str(&button(token, "decline", &format!("Decline: stay on {}", row.plan.title())));
        }
        if let Some(lower) = row.plan.previous() {
            body.push_str("<h2>A lower plan</h2>");
            if row.pending_plan.is_none() && upgrade_running(row).is_none() && row.subscription_id.is_some() {
                let when = row.period_end.map_or_else(|| "your next bill".to_owned(), date);
                body.push_str(&format!(
                    "<p>Drop to {}{}: the lower price applies from your next bill on {when}, and you keep {}'s \
                     limits until then (this month is already paid, so there's no refund for it).</p>",
                    lower.title(),
                    price(lower),
                    row.plan.title()
                ));
                body.push_str(&button(token, "drop", &format!("Drop to {}", lower.title())));
            }
            match row.downgrade_muted_until.filter(|until| *until > now) {
                Some(until) => body.push_str(&format!("<p class=\"muted\">Offers to drop are muted until {}.</p>", date(until))),
                None => body.push_str(&button(token, "mute", "Mute offers for 90 days")),
            }
        }
    }
    if row.plan == Plan::Trial
        && let Some(quoted) = row.pending_plan
    {
        let lower: Vec<Plan> = BILLED_PLANS.into_iter().filter(|p| rank(*p) < rank(quoted)).collect();
        if !lower.is_empty() {
            body.push_str(
                "<h2>Cap at a lower plan</h2><p>If the trial's traffic was a one-off (a launch, a load test), pick a \
                 lower plan. It runs in Hard Cap mode: requests above its limits get a 429.</p>",
            );
            for plan in lower {
                let action = if plan == Plan::Basic { "cap-basic" } else { "cap-startup" };
                body.push_str(&button(token, action, &format!("Cap at {}{}", plan.title(), price(plan))));
            }
        }
    }
    if row.plan == Plan::Free
        && let Some(billing) = billing
    {
        let what = if row.trial_started_at.is_none() {
            "Give a card to start a 7-day free trial of the Scale plan; nothing is charged during it"
        } else {
            "Give a card to move to the plan your last 7 days of traffic fit, billed monthly"
        };
        body.push_str(&format!("<p>{what}: {}</p>", link(&billing.card_url(token))));
    }
    if !row.has_card && row.plan != Plan::Free {
        body.push_str("<p class=\"muted\">No card on file.</p>");
    }
    html_page(status, "Your StrictLedger plan", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_get_thousands_separators() {
        assert_eq!(thousands(0.0), "0");
        assert_eq!(thousands(999.0), "999");
        assert_eq!(thousands(3_600.0), "3,600");
        assert_eq!(thousands(108_000.0), "108,000");
        assert_eq!(thousands(1_234_567.4), "1,234,567");
    }

    #[test]
    fn hours_above_the_line_are_orange() {
        let svg = chart(&[0.0, 100.0, 5_000.0], &[(Plan::Basic, 3_600.0)]);
        assert_eq!(svg.matches("<rect").count(), 2, "no bar for a quiet hour");
        assert!(svg.contains("#e8590c"), "the hour above the line");
        assert!(svg.contains("Basic: 3,600 actions an hour"));
    }
}
