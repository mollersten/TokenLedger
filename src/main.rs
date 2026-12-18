use std::sync::Arc;

use backend::{AppState, auth, billing, config::Config, email, reaper, signup};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    let pool = backend::connect(&config.database_url, config.max_connections).await?;
    backend::migrate(&pool).await?;
    tracing::info!(
        database = %backend::database_label(&config.database_url),
        max_connections = config.max_connections,
        "database connected and migrations applied"
    );

    let mut state = AppState::with_auth_cache_ttl(pool.clone(), config.auth_cache_ttl)
        .with_import_caps(config.import_caps)
        .with_signup(config.signup.clone());
    match config.billing {
        Some(billing_config) => {
            tracing::info!(
                mode = billing_config.stripe.mode(),
                public_url = %billing_config.public_url,
                "billing through Stripe"
            );
            state = state.with_billing(billing::Billing::new(billing_config));
            if let Some(billing) = state.billing.clone() {
                billing::check_prices_in_background(billing);
            }
        }
        None => tracing::info!("billing off (no STRIPE_SECRET_KEY): no card link, so no trials"),
    }
    let reaper = reaper::spawn(pool.clone(), config.reaper_interval);
    let flusher = auth::spawn_usage_flusher(
        pool.clone(),
        state.usage.clone(),
        state.traffic.clone(),
        config.usage_flush_interval,
    );
    let lifecycle = billing::spawn(state.clone(), config.billing_interval);
    let mailer = match config.email {
        Some(email_config) => {
            tracing::info!(from = %email_config.from, site = %config.signup.site_url, "emails through Resend; sign-up on");
            let mailer = Arc::new(email::Mailer::new(email_config));
            state = state.with_mailer(mailer.clone());
            signup::spawn_pruner(pool.clone());
            Some(mailer)
        }
        None => {
            tracing::info!(
                "emails off (no RESEND_API_KEY): logged instead of sent, no account is moved up a plan, as its \
                 owner couldn't be told, and sign-up is off"
            );
            None
        }
    };
    let sender = email::spawn_sender(pool.clone(), mailer, config.email_interval);
    let pruner = backend::idempotency::spawn_pruner(
        pool.clone(),
        config.idempotency_retention,
        backend::idempotency::PRUNE_INTERVAL,
    );
    let app = backend::router(state.clone());

    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    reaper.abort();
    flusher.abort();
    pruner.abort();
    lifecycle.abort();
    sender.abort();
    if let Err(err) = state.usage.flush(&pool).await {
        tracing::warn!(error = %err, "final usage flush failed");
    }
    // Every second so far counts, the current one included.
    let after_now = chrono::Utc::now() + chrono::TimeDelta::seconds(1);
    if let Err(err) = state.traffic.flush_at(&pool, after_now).await {
        tracing::warn!(error = %err, "final traffic flush failed");
    }
    Ok(())
}

/// Ctrl-C locally; SIGTERM from Docker and most hosting platforms. In-flight
/// requests finish, then the reaper stops and the last usage counts are
/// written.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutting down");
}
