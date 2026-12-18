//! A fake Resend: records every email posted to it and can fail the first
//! requests, for the email outbox, the keys email and sign-up.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use backend::email::{EmailConfig, Mailer};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Default)]
pub struct FakeResend {
    /// Answer 500 to this many requests first.
    pub failures_left: usize,
    pub received: Vec<(HeaderMap, Value)>,
}

async fn resend(State(state): State<Arc<Mutex<FakeResend>>>, headers: HeaderMap, Json(body): Json<Value>) -> impl IntoResponse {
    let mut s = state.lock().unwrap();
    s.received.push((headers, body));
    if s.failures_left > 0 {
        s.failures_left -= 1;
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "message": "try again" })));
    }
    (StatusCode::OK, Json(json!({ "id": Uuid::new_v4().to_string() })))
}

/// A mailer that sends to a new fake Resend, and what that fake received.
pub async fn fake_resend(failures: usize) -> (Mailer, Arc<Mutex<FakeResend>>) {
    let state = Arc::new(Mutex::new(FakeResend { failures_left: failures, ..FakeResend::default() }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route("/emails", post(resend)).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mailer = Mailer::new(EmailConfig {
        api_base: base,
        api_key: "re_test_fake".to_owned(),
        from: "StrictLedger <billing@strictledger.test>".to_owned(),
    });
    (mailer, state)
}
