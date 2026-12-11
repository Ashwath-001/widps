// HTTP layer (axum): login, sessions, CSRF and roles; typed /api/v1 routes plus the legacy /api handlers.
use crate::api::legacy::{self, ApiCtx};
use crate::api::auth::{self, AuthConfig, LoginError, Role, Session, SessionCheck, COOKIE_NAME};
use crate::store::db::{AckResult, AlertQuery};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub const MAX_BODY_BYTES: usize = 10 * 1024;
const BACKGROUND_HEADER: &str = "x-widps-background";
const CSRF_HEADER: &str = "x-csrf-token";
const MAX_PAGE: u32 = 500;

#[derive(Clone)]
pub struct AppState {
    pub ctx: ApiCtx,
    pub auth: Arc<AuthConfig>,
}

#[derive(Clone)]
struct RequestId(String);

/// Binds `bind` (default 127.0.0.1:8787) on a dedicated thread with its own tokio runtime.
pub fn spawn(bind: String, ctx: ApiCtx, auth: AuthConfig) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("[api] cannot start runtime: {}", e);
                return;
            }
        };
        rt.block_on(async move {
            let listener = match tokio::net::TcpListener::bind(&bind).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("[api] COULD NOT BIND {}: {}", bind, e);
                    return;
                }
            };
            println!("[api] listening on http://{} (expects TLS termination by nginx)", bind);
            let app = router(AppState { ctx, auth: Arc::new(auth) });
            if let Err(e) = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await {
                eprintln!("[api] server stopped: {}", e);
            }
        });
    });
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/session", get(session_info))
        .route("/api/stream", get(stream))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/session", get(session_info))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/alerts", get(v1_alerts))
        .route("/api/v1/alerts/archive", post(v1_archive))
        .route("/api/v1/alerts/{id}", get(v1_alert))
        .route("/api/v1/alerts/{id}/ack", post(v1_ack))
        .route("/api/v1/alerts/{id}/verdict", post(v1_verdict))
        .route("/api/v1/audit/verify", get(v1_audit_verify))
        .route("/api/v1/audit/log", get(v1_audit_log))
        .route("/api/v1/logs", get(v1_logs))
        .route("/api/v1/ai/explanations", get(v1_explanations))
        .route("/api/v1/ai/evaluation", get(v1_evaluation))
        .route("/api/v1/recon", get(v1_recon_list))
        .route("/api/v1/recon/isolate", post(v1_recon_isolate))
        .route("/api/v1/recon/pin", post(v1_recon_pin))
        .route("/api/v1/recon/verdict", post(v1_recon_verdict))
        .route("/api/v1/recon/active", get(v1_active_status))
        .route("/api/v1/recon/active/policy", post(v1_active_policy))
        .route("/api/v1/recon/active/kill", post(v1_active_kill))
        .route("/api/v1/recon/active/preview", get(v1_active_preview))
        .route("/api/v1/recon/active/approve", post(v1_active_approve))
        .route("/api/v1/recon/active/deny", post(v1_active_deny))
        .fallback(legacy)
        .layer(axum::middleware::map_response(security_headers))
        .layer(axum::middleware::from_fn(request_id))
        .with_state(state)
}

async fn request_id(mut req: Request, next: Next) -> Response {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    let id = format!("{:016x}", OsRng.next_u64());
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut res = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert("x-request-id", v);
    }
    let code = res.status().as_u16();
    if path != "/favicon.ico" {
        if code >= 500 {
            crate::log_error!("http", "HTTP server error", "method" => method.as_str(), "path" => path, "status" => code, "request_id" => id);
        } else if matches!(code, 401 | 403 | 429) {
            crate::log_warn!("security", "HTTP access denied or rate-limited", "method" => method.as_str(), "path" => path, "status" => code, "request_id" => id);
        }
    }
    res
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// One error type, rendered as {"error": "...", ...} on /api and {"error": {code, message, request_id}} on /api/v1.
#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    reason: Option<&'static str>,
    retry_after: Option<i64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), reason: None, retry_after: None }
    }
    fn unauthenticated(reason: &'static str) -> Self {
        Self { reason: Some(reason), ..Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in required") }
    }
    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error")
    }

    fn render(self, v1: bool, request_id: &str) -> Response {
        let body = if v1 {
            let mut e = serde_json::json!({ "code": self.code, "message": self.message, "request_id": request_id });
            if let Some(r) = self.reason {
                e["reason"] = r.into();
            }
            serde_json::json!({ "error": e })
        } else {
            let legacy = if self.code == "unauthenticated" { "unauthenticated".to_string() } else { self.message.clone() };
            let mut e = serde_json::json!({ "error": legacy });
            if let Some(r) = self.reason {
                e["reason"] = r.into();
            }
            e
        };
        let mut res = (self.status, [(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response();
        if let Some(s) = self.retry_after {
            res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(s.max(1) as u64));
        }
        res
    }
}

struct Ctx {
    v1: bool,
    rid: String,
}

impl Ctx {
    fn of(parts_path: &str, ext: &axum::http::Extensions) -> Self {
        Self {
            v1: parts_path.starts_with("/api/v1/"),
            rid: ext.get::<RequestId>().map(|r| r.0.clone()).unwrap_or_default(),
        }
    }
    fn err(&self, e: ApiError) -> Response {
        e.render(self.v1, &self.rid)
    }
}

fn json_ok(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn header_str<'a>(h: &'a HeaderMap, name: impl header::AsHeaderName) -> &'a str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// Peer address; X-Real-IP is trusted only when the peer is the local proxy.
fn client_ip(ext: &axum::http::Extensions, h: &HeaderMap) -> String {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let forwarded = header_str(h, "x-real-ip").trim().parse::<std::net::IpAddr>().ok();
    match (peer, forwarded) {
        (Some(p), Some(f)) if p.is_loopback() => f.to_string(),
        (Some(p), _) => p.to_string(),
        (None, Some(f)) => f.to_string(),
        (None, None) => "unknown".into(),
    }
}

fn session_cookie(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == COOKIE_NAME).then(|| v.to_string())
    })
}

fn set_cookie_header(raw: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{}={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}", COOKIE_NAME, raw, max_age))
        .expect("cookie value is hex")
}

fn clear_cookie_header() -> HeaderValue {
    HeaderValue::from_str(&format!("{}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0", COOKIE_NAME)).unwrap()
}

/// The Origin must be this host (any scheme) or listed in WIDPS_ALLOWED_ORIGINS.
fn origin_ok(h: &HeaderMap, cfg: &AuthConfig) -> bool {
    let origin = header_str(h, header::ORIGIN).trim_end_matches('/');
    if origin.is_empty() || origin == "null" {
        return false;
    }
    if cfg.allowed_origins.iter().any(|o| o == origin) {
        return true;
    }
    let host = header_str(h, header::HOST);
    let origin_host = origin.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

fn json_body_ok(h: &HeaderMap, body: &[u8]) -> bool {
    body.is_empty() || header_str(h, header::CONTENT_TYPE).to_ascii_lowercase().starts_with("application/json")
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(|_| ApiError::internal())
}

/// Resolves the session cookie, records anomalies (audit + alert), and returns the session.
async fn authenticate(st: &AppState, h: &HeaderMap, ip: &str) -> Result<Session, ApiError> {
    let Some(raw) = session_cookie(h) else { return Err(ApiError::unauthenticated("missing")) };
    let touch = header_str(h, BACKGROUND_HEADER) != "1";
    let ua = header_str(h, header::USER_AGENT).to_string();
    let (db, cfg, ip_s) = (st.ctx.database.clone(), st.auth.clone(), ip.to_string());
    let check = blocking(move || {
        let db = db.lock().unwrap_or_else(|e| e.into_inner());
        auth::validate(&db, &cfg, &raw, &ip_s, &ua, touch, now())
    })
    .await?;
    match check {
        SessionCheck::Valid(s) => Ok(s),
        SessionCheck::Expired => Err(ApiError::unauthenticated("expired")),
        SessionCheck::Invalid => Err(ApiError::unauthenticated("invalid")),
        SessionCheck::Anomalous { session, reason, revoked } => {
            let (db, actor, user) = (st.ctx.database.clone(), format!("{}@{}", session.username, ip), session.username.clone());
            let policy = if revoked { "force_relogin" } else { "alert_only" };
            let detail = format!("{} (policy: {})", reason, policy);
            let _ = blocking(move || {
                db.lock().unwrap_or_else(|e| e.into_inner()).record_audit(&actor, "session_anomaly", &user, &detail);
                crate::store::alert::fire_from("auth", None, crate::store::alert::Severity::Medium, "Session Anomaly",
                    &format!("Session of '{}' used from a different client: {}. Policy: {}.", user, reason, policy));
            })
            .await;
            if revoked { Err(ApiError::unauthenticated("anomaly")) } else { Ok(session) }
        }
    }
}

/// CSRF and role checks for anything that is not GET/HEAD.
fn check_write(h: &HeaderMap, method: &Method, session: &Session, cfg: &AuthConfig, body: &[u8]) -> Result<(), ApiError> {
    if method == Method::GET || method == Method::HEAD {
        return Ok(());
    }
    if !origin_ok(h, cfg) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "origin_not_allowed", "origin not allowed"));
    }
    if !crate::store::audit::digest_eq(header_str(h, CSRF_HEADER), &session.csrf_token) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "csrf", "missing or invalid CSRF token"));
    }
    if session.role != Role::Admin {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "admin role required"));
    }
    if !json_body_ok(h, body) {
        return Err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type", "Content-Type must be application/json"));
    }
    Ok(())
}

async fn read_body(body: Body) -> Result<Bytes, ApiError> {
    to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", "request body too large"))
}

/// A request that passed authentication, CSRF and role checks.
struct Authed {
    session: Session,
    actor: String,
    parts: Parts,
    body: Bytes,
    ctx: Ctx,
}

async fn guard(st: &AppState, req: Request) -> Result<Authed, Response> {
    let (parts, body) = req.into_parts();
    let ctx = Ctx::of(parts.uri.path(), &parts.extensions);
    let ip = client_ip(&parts.extensions, &parts.headers);
    let session = authenticate(st, &parts.headers, &ip).await.map_err(|e| ctx.err(e))?;
    let body = read_body(body).await.map_err(|e| ctx.err(e))?;
    check_write(&parts.headers, &parts.method, &session, &st.auth, &body).map_err(|e| ctx.err(e))?;
    Ok(Authed { actor: format!("{}@{}", session.username, ip), session, parts, body, ctx })
}

fn query_map(parts: &Parts) -> HashMap<String, String> {
    parts.uri.query().unwrap_or("").split('&').filter_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        Some((k.to_string(), v.replace('+', " ")))
    }).collect()
}

fn session_json(s: &Session) -> String {
    serde_json::json!({
        "username": s.username,
        "role": s.role,
        "csrf_token": s.csrf_token,
        "idle_expires_at": s.idle_expires_at,
        "absolute_expires_at": s.absolute_expires_at,
    })
    .to_string()
}

async fn login(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let c = Ctx::of(parts.uri.path(), &parts.extensions);
    let ip = client_ip(&parts.extensions, &parts.headers);
    let h = parts.headers;
    let body = match read_body(body).await {
        Ok(b) => b,
        Err(e) => return c.err(e),
    };
    if !origin_ok(&h, &st.auth) {
        return c.err(ApiError::new(StatusCode::FORBIDDEN, "origin_not_allowed", "origin not allowed"));
    }
    if body.is_empty() || !json_body_ok(&h, &body) {
        return c.err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type", "Content-Type must be application/json"));
    }
    let creds: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let (Some(user), Some(pass)) = (creds["username"].as_str(), creds["password"].as_str()) else {
        return c.err(ApiError::bad_request("bad_request", "username and password required"));
    };
    let invalid = || ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "invalid credentials");
    if user.len() > 64 || pass.len() > auth::MAX_PASSWORD_LEN {
        return c.err(invalid());
    }
    let (user, pass, ua, prev) = (user.to_string(), pass.to_string(), header_str(&h, header::USER_AGENT).to_string(), session_cookie(&h));
    let (db, cfg) = (st.ctx.database.clone(), st.auth.clone());
    let result = match blocking(move || {
        let db = db.lock().unwrap_or_else(|e| e.into_inner());
        auth::login(&db, &cfg, &user, &pass, &ip, &ua, prev.as_deref(), now())
    })
    .await
    {
        Ok(r) => r,
        Err(e) => return c.err(e),
    };
    match result {
        Ok((raw, session)) => {
            let mut res = json_ok(StatusCode::OK, session_json(&session));
            res.headers_mut().insert(header::SET_COOKIE, set_cookie_header(&raw, st.auth.absolute_secs));
            res
        }
        Err(LoginError::Locked { retry_after }) => c.err(ApiError {
            retry_after: Some(retry_after),
            ..ApiError::new(StatusCode::TOO_MANY_REQUESTS, "locked", "too many failed attempts; try again later")
        }),
        Err(LoginError::Invalid) => c.err(invalid()),
        Err(LoginError::Internal(e)) => {
            eprintln!("[auth] login error: {}", e);
            c.err(ApiError::internal())
        }
    }
}

async fn logout(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let c = Ctx::of(parts.uri.path(), &parts.extensions);
    let ip = client_ip(&parts.extensions, &parts.headers);
    let h = parts.headers;
    let session = match authenticate(&st, &h, &ip).await {
        Ok(s) => s,
        Err(e) => return c.err(e),
    };
    if !origin_ok(&h, &st.auth) || !crate::store::audit::digest_eq(header_str(&h, CSRF_HEADER), &session.csrf_token) {
        return c.err(ApiError::new(StatusCode::FORBIDDEN, "csrf", "missing or invalid CSRF token"));
    }
    let raw = session_cookie(&h).unwrap_or_default();
    let (db, actor, user) = (st.ctx.database.clone(), format!("{}@{}", session.username, ip), session.username.clone());
    let _ = blocking(move || {
        let db = db.lock().unwrap_or_else(|e| e.into_inner());
        auth::logout(&db, &raw);
        db.record_audit(&actor, "logout", &user, "");
    })
    .await;
    let mut res = json_ok(StatusCode::OK, r#"{"status":"logged_out"}"#.into());
    res.headers_mut().insert(header::SET_COOKIE, clear_cookie_header());
    res
}

async fn session_info(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let c = Ctx::of(parts.uri.path(), &parts.extensions);
    let ip = client_ip(&parts.extensions, &parts.headers);
    match authenticate(&st, &parts.headers, &ip).await {
        Ok(s) => json_ok(StatusCode::OK, session_json(&s)),
        Err(e) => c.err(e),
    }
}

/// SSE: requires a session; the stream ends when the session expires or is revoked.
async fn stream(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let c = Ctx::of(parts.uri.path(), &parts.extensions);
    let ip = client_ip(&parts.extensions, &parts.headers);
    let h = parts.headers;
    if let Err(e) = authenticate(&st, &h, &ip).await {
        return c.err(e);
    }
    let raw = session_cookie(&h).unwrap_or_default();
    let ua = header_str(&h, header::USER_AGENT).to_string();
    let last_id: u64 = header_str(&h, "last-event-id").parse().unwrap_or(0);
    let (catch_up, rx) = {
        let mut b = st.ctx.sse_broadcaster.lock().unwrap_or_else(|e| e.into_inner());
        (b.catch_up_since(last_id), b.subscribe())
    };
    let (tx, out) = tokio::sync::mpsc::channel::<Result<Bytes, Infallible>>(64);
    let (db, cfg) = (st.ctx.database.clone(), st.auth.clone());
    std::thread::spawn(move || {
        let send = |s: String| tx.blocking_send(Ok(Bytes::from(s))).is_ok();
        if (!catch_up.is_empty() && !send(catch_up)) || !send("event: connected\ndata: {\"status\":\"ok\"}\n\n".into()) {
            return;
        }
        loop {
            match rx.recv_timeout(Duration::from_secs(15)) {
                Ok(msg) => {
                    if !send(msg) {
                        return;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let still_valid = {
                        let db = db.lock().unwrap_or_else(|e| e.into_inner());
                        matches!(auth::validate(&db, &cfg, &raw, &ip, &ua, false, now()), SessionCheck::Valid(_))
                    };
                    if !still_valid {
                        let _ = send("event: session_ended\ndata: {}\n\n".into());
                        return;
                    }
                    if !send(": keepalive\n\n".into()) {
                        return;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(out));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(body)
        .unwrap()
}

fn parse_id(c: &Ctx, raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| c.err(ApiError::bad_request("invalid_id", "alert id must be a positive integer")))
}

fn parse_limit(c: &Ctx, q: &HashMap<String, String>, default: u32) -> Result<u32, Response> {
    match q.get("limit") {
        None => Ok(default),
        Some(v) => v.parse::<u32>().ok().filter(|n| (1..=MAX_PAGE).contains(n))
            .ok_or_else(|| c.err(ApiError::bad_request("invalid_limit", format!("limit must be 1-{}", MAX_PAGE)))),
    }
}

fn parse_body(c: &Ctx, body: &Bytes) -> Result<serde_json::Value, Response> {
    if body.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(body).map_err(|_| c.err(ApiError::bad_request("invalid_json", "body is not valid JSON")))
}

async fn db_call<T: Send + 'static>(st: &AppState, f: impl FnOnce(&crate::store::db::Database) -> T + Send + 'static) -> Result<T, ApiError> {
    let db = st.ctx.database.clone();
    blocking(move || f(&db.lock().unwrap_or_else(|e| e.into_inner()))).await
}

/// GET /api/v1/alerts?limit=&before_id=&severity=&detector=&acknowledged=&include_archived=
async fn v1_alerts(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let q = query_map(&a.parts);
    let limit = match parse_limit(&a.ctx, &q, 100) { Ok(v) => v, Err(r) => return r };
    let before_id = match q.get("before_id").map(|v| parse_id(&a.ctx, v)).transpose() { Ok(v) => v, Err(r) => return r };
    let severity = q.get("severity").cloned();
    if let Some(s) = &severity {
        if !matches!(s.as_str(), "Low" | "Medium" | "High" | "Critical") {
            return a.ctx.err(ApiError::bad_request("invalid_severity", "severity must be Low, Medium, High or Critical"));
        }
    }
    let acknowledged = match q.get("acknowledged").map(String::as_str) {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => return a.ctx.err(ApiError::bad_request("invalid_acknowledged", "acknowledged must be true or false")),
    };
    let detector = q.get("detector").filter(|d| d.len() <= 40).cloned();
    let query = AlertQuery { before_id, limit, severity, detector, acknowledged, include_archived: q.get("include_archived").map(String::as_str) == Some("true") };
    match db_call(&st, move |db| db.list_alerts(&query)).await {
        Ok(items) => {
            let next = (items.len() as u32 == limit).then(|| items.last().map(|a| a.id)).flatten();
            json_ok(StatusCode::OK, serde_json::json!({ "items": items, "next_before_id": next }).to_string())
        }
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_alert(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let id = match parse_id(&a.ctx, &id) { Ok(v) => v, Err(r) => return r };
    match db_call(&st, move |db| db.get_alert(id)).await {
        Ok(Some(alert)) => json_ok(StatusCode::OK, serde_json::to_string(&alert).unwrap_or_default()),
        Ok(None) => a.ctx.err(ApiError::not_found("alert not found")),
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_ack(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let id = match parse_id(&a.ctx, &id) { Ok(v) => v, Err(r) => return r };
    let actor = a.actor.clone();
    let result = db_call(&st, move |db| {
        let r = db.ack_alert(id, &actor);
        if r == AckResult::Done {
            db.record_audit(&actor, "alert_ack", &id.to_string(), "");
        }
        (r, db.get_alert(id))
    })
    .await;
    match result {
        Ok((AckResult::NotFound, _)) | Ok((_, None)) => a.ctx.err(ApiError::not_found("alert not found")),
        Ok((r, Some(alert))) => json_ok(StatusCode::OK, serde_json::json!({ "status": if r == AckResult::Done { "acknowledged" } else { "already_acknowledged" }, "alert": alert }).to_string()),
        Err(e) => a.ctx.err(e),
    }
}

/// POST /api/v1/alerts/{id}/verdict {"verdict": "true_positive"|"false_positive"|"benign", "label"?: "Deauth_Flood"}
async fn v1_verdict(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let id = match parse_id(&a.ctx, &id) { Ok(v) => v, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    let verdict = body["verdict"].as_str().unwrap_or("").to_string();
    if !matches!(verdict.as_str(), "true_positive" | "false_positive" | "benign") {
        return a.ctx.err(ApiError::bad_request("invalid_verdict", "verdict must be true_positive, false_positive or benign"));
    }
    let label = body["label"].as_str().map(str::to_string);
    if let Some(l) = &label {
        if l.is_empty() || l.len() > 40 || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return a.ctx.err(ApiError::bad_request("invalid_label", "label must be 1-40 characters: letters, digits, '_'"));
        }
    }
    let actor = a.actor.clone();
    let verdict_for_db = verdict.clone();
    let result = db_call(&st, move |db| {
        if !db.set_verdict(id, &verdict_for_db, label.as_deref(), &actor) {
            return None;
        }
        let alert = db.get_alert(id)?;
        let suppressed_duplicates = if matches!(verdict_for_db.as_str(), "false_positive" | "benign") {
            match alert.bssid.as_deref().map(str::trim).filter(|b| !b.is_empty() && !b.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF")) {
                Some(bssid) => db.ack_matching_false_positives(bssid, &alert.title, &verdict_for_db, label.as_deref(), &actor),
                None => 0,
            }
        } else {
            0
        };
        db.record_audit(
            &actor,
            "alert_verdict",
            &id.to_string(),
            &format!("{} {} (cleared={})", verdict_for_db, label.as_deref().unwrap_or(""), suppressed_duplicates).trim().to_string(),
        );
        Some((alert, suppressed_duplicates))
    })
    .await;
    match result {
        Ok(Some((alert, suppressed_duplicates))) => {
            if let Some(bssid) = alert.bssid.as_deref().map(str::trim).filter(|b| !b.is_empty() && !b.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF")) {
                if matches!(verdict.as_str(), "false_positive" | "benign") {
                    st.ctx
                        .threat_scorer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .suppress_device(bssid, std::time::Duration::from_secs(1800));
                    if !st.ctx.containment.active_mac_set().contains(&bssid.to_uppercase()) {
                        if let Some(ap) = st.ctx.ap_store.lock().unwrap_or_else(|e| e.into_inner()).get_mut(bssid) {
                            ap.status = "Normal".to_string();
                        }
                    }
                } else {
                    st.ctx
                        .threat_scorer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .unsuppress_device(bssid);
                }
            }
            json_ok(
                StatusCode::OK,
                serde_json::json!({
                    "status": "recorded",
                    "suppressed_duplicates": suppressed_duplicates,
                    "alert": alert
                })
                .to_string(),
            )
        }
        Ok(None) => a.ctx.err(ApiError::not_found("alert not found")),
        Err(e) => a.ctx.err(e),
    }
}

/// POST /api/v1/alerts/archive {"confirm": "CLEAR"}
async fn v1_archive(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    if body["confirm"] != "CLEAR" {
        return a.ctx.err(ApiError::bad_request("confirmation_required", r#"send {"confirm":"CLEAR"} to archive all alerts"#));
    }
    let (db, actor) = (st.ctx.database.clone(), a.actor.clone());
    match blocking(move || legacy::archive_alerts(&db, &actor)).await {
        Ok(Ok((n, file))) => json_ok(StatusCode::OK, serde_json::json!({ "status": "archived", "archived": n, "archive_file": file }).to_string()),
        Ok(Err(e)) => {
            eprintln!("[api] archive failed: {}", e);
            a.ctx.err(ApiError::internal())
        }
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_audit_verify(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    match db_call(&st, |db| (db.verify_alert_chain(), db.verify_audit_chain())).await {
        Ok((alerts, audit_log)) => {
            let clean = alerts.is_clean() && audit_log.is_clean();
            json_ok(StatusCode::OK, serde_json::json!({ "status": if clean { "clean" } else { "tampered" }, "alerts": alerts, "audit_log": audit_log }).to_string())
        }
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_audit_log(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    if a.session.role != Role::Admin {
        return a.ctx.err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "admin role required"));
    }
    let q = query_map(&a.parts);
    let limit = match parse_limit(&a.ctx, &q, 100) { Ok(v) => v, Err(r) => return r };
    let before_id = match q.get("before_id").map(|v| parse_id(&a.ctx, v)).transpose() { Ok(v) => v, Err(r) => return r };
    match db_call(&st, move |db| db.audit_page(before_id, limit)).await {
        Ok(items) => {
            let next = (items.len() as u32 == limit).then(|| items.last().map(|e| e.id)).flatten();
            json_ok(StatusCode::OK, serde_json::json!({ "items": items, "next_before_id": next }).to_string())
        }
        Err(e) => a.ctx.err(e),
    }
}

/// GET /api/v1/logs?level=&service=&limit=&offset= ; newest first, invalid lines are skipped (admin only).
async fn v1_logs(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    if a.session.role != Role::Admin {
        return a.ctx.err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "admin role required"));
    }
    let q = query_map(&a.parts);
    let limit = match parse_limit(&a.ctx, &q, 100) { Ok(v) => v as usize, Err(r) => return r };
    let offset: usize = match q.get("offset").map(|v| v.parse::<usize>()) {
        None => 0,
        Some(Ok(v)) => v,
        Some(Err(_)) => return a.ctx.err(ApiError::bad_request("invalid_offset", "offset must be a non-negative integer")),
    };
    let level = q.get("level").map(|l| l.to_ascii_uppercase());
    let service = q.get("service").cloned();
    let path = format!("data/logs/widps-{}.jsonl", chrono::Local::now().format("%Y-%m-%d"));
    let res = blocking(move || {
        let text = read_tail(&path, 4 * 1024 * 1024);
        let mut matched = text.lines().rev().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(|v| {
            level.as_deref().is_none_or(|lv| v["level"].as_str() == Some(lv)) && service.as_deref().is_none_or(|s| v["service"].as_str() == Some(s))
        });
        let items: Vec<serde_json::Value> = matched.by_ref().skip(offset).take(limit).collect();
        let more = matched.next().is_some();
        serde_json::json!({ "items": items, "next_offset": more.then_some(offset + limit) })
    })
    .await;
    match res {
        Ok(v) => json_ok(StatusCode::OK, v.to_string()),
        Err(e) => a.ctx.err(e),
    }
}

/// GET /api/v1/ai/explanations?limit=&before_id=
async fn v1_explanations(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let q = query_map(&a.parts);
    let limit = match parse_limit(&a.ctx, &q, 50) { Ok(v) => v, Err(r) => return r };
    let before_id = match q.get("before_id").map(|v| parse_id(&a.ctx, v)).transpose() { Ok(v) => v, Err(r) => return r };
    match db_call(&st, move |db| db.list_explanations(before_id, limit)).await {
        Ok(items) => {
            let next = (items.len() as u32 == limit).then(|| items.last().map(|e| e.id)).flatten();
            json_ok(StatusCode::OK, serde_json::json!({ "items": items, "next_before_id": next }).to_string())
        }
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_evaluation(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    match crate::ml::bridge::load_evaluation(&crate::ml::bridge::model_dir()) {
        Ok(v) => json_ok(StatusCode::OK, v.to_string()),
        Err(e) => a.ctx.err(ApiError::not_found(e)),
    }
}

fn normalize_valid_bssid(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    if up.len() == 17 && up.split(':').count() == 6 && up.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        if up != "FF:FF:FF:FF:FF:FF" && up != "00:00:00:00:00:00" {
            return Some(up);
        }
    }
    None
}

/// GET /api/v1/recon -> Live per-AP L2 behavior & Observation Bay dossiers.
async fn v1_recon_list(State(st): State<AppState>, req: Request) -> Response {
    if let Err(r) = guard(&st, req).await {
        return r;
    }
    let items = { let mut rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()); rt.tick(); rt.list_snapshots() };
    let observing_count = items.iter().filter(|i| i.state == crate::detect::recon::ReconState::Observing).count();
    let verified_count = items.iter().filter(|i| i.state == crate::detect::recon::ReconState::VerifiedThreat).count();
    json_ok(
        StatusCode::OK,
        serde_json::json!({
            "items": items,
            "total": items.len(),
            "observingCount": observing_count,
            "verifiedCount": verified_count
        })
        .to_string(),
    )
}

/// POST /api/v1/recon/isolate {"bssid":"...", "ssid"?: "...", "reason"?: "..."}
async fn v1_recon_isolate(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    let Some(bssid) = body["bssid"].as_str().and_then(normalize_valid_bssid) else {
        return a.ctx.err(ApiError::bad_request("invalid_bssid", "valid non-broadcast BSSID required"));
    };
    let ssid_body = body["ssid"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let reason = body["reason"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Isolated for SOC observation & L2 recon");

    let ap_ssid = st
        .ctx
        .ap_store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&bssid)
        .map(|ap| ap.ssid.clone())
        .filter(|s| !s.is_empty() && s != "<hidden>");
    let effective_ssid = ssid_body.or(ap_ssid);

    let dossier = st
        .ctx
        .recon_tracker
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .isolate_to_observe(&bssid, effective_ssid.as_deref(), reason);

    // Clear current blind score escalation while under observation
    st.ctx.threat_scorer.lock().unwrap_or_else(|e| e.into_inner()).clear_device(&bssid);
    if !st.ctx.containment.active_mac_set().contains(&bssid) {
        if let Some(ap) = st.ctx.ap_store.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&bssid) {
            ap.status = "Normal".to_string();
        }
    }

    let db = st.ctx.database.clone();
    let actor = a.actor.clone();
    let bssid_db = bssid.clone();
    let note_db = reason.to_string();
    let cleared = blocking(move || {
        let db = db.lock().unwrap_or_else(|e| e.into_inner());
        let n = db.ack_all_for_bssid(&bssid_db, None, &actor);
        db.record_audit(&actor, "recon_isolate", &bssid_db, &format!("{} (cleared_alerts={})", note_db, n));
        n
    })
    .await
    .unwrap_or(0);

    json_ok(
        StatusCode::OK,
        serde_json::json!({
            "status": "observing",
            "clearedAlerts": cleared,
            "dossier": dossier
        })
        .to_string(),
    )
}

/// POST /api/v1/recon/pin {"bssid":"...", "channel"?: 6} -> locks monitor hopper on AP channel for 4s
async fn v1_recon_pin(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    let Some(bssid) = body["bssid"].as_str().and_then(normalize_valid_bssid) else {
        return a.ctx.err(ApiError::bad_request("invalid_bssid", "valid BSSID required"));
    };
    let req_ch = body["channel"].as_u64().and_then(|v| u8::try_from(v).ok()).filter(|&c| (1..=165).contains(&c));
    let recon_ch = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()).channel_for(&bssid);
    let ap_ch = st
        .ctx
        .ap_store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&bssid)
        .map(|ap| ap.channel)
        .filter(|&c| (1..=165).contains(&c));
    let ch = match req_ch.or(recon_ch).or(ap_ch) {
        Some(c) => c,
        None => return a.ctx.err(ApiError::bad_request("unknown_channel", "channel unknown for target BSSID")),
    };

    let until_ms = st.ctx.channel_pin.pin(ch, 4000);
    st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()).set_pin_until(&bssid, until_ms);

    let db = st.ctx.database.clone();
    let actor = a.actor.clone();
    let bssid_db = bssid.clone();
    let _ = blocking(move || {
        db.lock().unwrap_or_else(|e| e.into_inner()).record_audit(&actor, "recon_pin", &bssid_db, &format!("channel={} dwell=4000ms", ch));
    })
    .await;

    json_ok(
        StatusCode::OK,
        serde_json::json!({
            "status": "pinned",
            "bssid": bssid,
            "channel": ch,
            "untilMs": until_ms
        })
        .to_string(),
    )
}

/// POST /api/v1/recon/verdict {"bssid":"...", "action": "clear"|"promote", "reason"?: "..."}
async fn v1_recon_verdict(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    let Some(bssid) = body["bssid"].as_str().and_then(normalize_valid_bssid) else {
        return a.ctx.err(ApiError::bad_request("invalid_bssid", "valid BSSID required"));
    };
    let action = body["action"].as_str().unwrap_or("");
    if !matches!(action, "clear" | "promote") {
        return a.ctx.err(ApiError::bad_request("invalid_action", "action must be 'clear' or 'promote'"));
    }
    let clear = action == "clear";
    let note = body["reason"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(
        if clear { "Cleared by SOC analyst after observation" } else { "Escalated to Confirmed Threat after SOC recon" }
    );

    let dossier = {
        let mut rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner());
        if rt.set_verdict(&bssid, clear, note).is_none() {
            rt.isolate_to_observe(&bssid, None, note);
            rt.set_verdict(&bssid, clear, note)
        } else {
            rt.set_verdict(&bssid, clear, note)
        }
    };

    if clear {
        st.ctx
            .threat_scorer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .suppress_device(&bssid, std::time::Duration::from_secs(1800));
        if !st.ctx.containment.active_mac_set().contains(&bssid) {
            if let Some(ap) = st.ctx.ap_store.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&bssid) {
                ap.status = "Normal".to_string();
            }
        }
    } else {
        let mut ts = st.ctx.threat_scorer.lock().unwrap_or_else(|e| e.into_inner());
        ts.unsuppress_device(&bssid);
        let ssid_ref = dossier.as_ref().map(|d| d.ssid.as_str()).filter(|s| *s != "<hidden>");
        ts.add_evidence(&bssid, ssid_ref, "soc_recon", 65.0, note);
        if let Some(ap) = st.ctx.ap_store.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&bssid) {
            ap.status = "Malicious".to_string();
        }
    }

    let db = st.ctx.database.clone();
    let actor = a.actor.clone();
    let bssid_db = bssid.clone();
    let note_db = note.to_string();
    let action_s = action.to_string();
    let _ = blocking(move || {
        let db = db.lock().unwrap_or_else(|e| e.into_inner());
        if clear {
            let _ = db.ack_all_for_bssid(&bssid_db, Some("false_positive"), &actor);
        }
        db.record_audit(&actor, "recon_verdict", &bssid_db, &format!("{}: {}", action_s, note_db));
    })
    .await;

    json_ok(
        StatusCode::OK,
        serde_json::json!({
            "status": if clear { "cleared" } else { "promoted" },
            "dossier": dossier
        })
        .to_string(),
    )
}

fn active_suspect(st: &AppState, bssid: &str) -> Option<crate::detect::active::SuspectInfo> {
    use crate::detect::recon::ReconState;
    let snap = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()).snapshot_of(bssid)?;
    let score = st.ctx.threat_scorer.lock().unwrap_or_else(|e| e.into_inner()).get_score(bssid);
    let ssid = if snap.ssid == "<hidden>" { String::new() } else { snap.ssid.clone() };
    Some(crate::detect::active::SuspectInfo { bssid: snap.bssid, ssid, channel: snap.channel, score, probe_ready_state: matches!(snap.state, ReconState::Observing | ReconState::Inconclusive) })
}

fn active_known_device(st: &AppState) -> impl Fn(&str) -> bool + Send + 'static {
    let aps: std::collections::HashSet<String> = st.ctx.ap_store.lock().unwrap_or_else(|e| e.into_inner()).keys().map(|k| k.to_ascii_uppercase()).collect();
    let clients: std::collections::HashSet<String> = st.ctx.client_tracker.lock().unwrap_or_else(|e| e.into_inner()).get_all_clients().into_iter().map(|c| c.mac.to_ascii_uppercase()).collect();
    let wl = crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap_or_else(|e| e.into_inner()).clone();
    move |m: &str| aps.contains(m) || clients.contains(m) || wl.as_ref().is_some_and(|w| w.lock().unwrap_or_else(|e| e.into_inner()).has_bssid(m))
}

fn active_body(a: &Authed) -> Result<(String, crate::detect::active::TestId, String), Response> {
    let body = parse_body(&a.ctx, &a.body)?;
    let Some(bssid) = body["bssid"].as_str().and_then(normalize_valid_bssid) else { return Err(a.ctx.err(ApiError::bad_request("invalid_bssid", "valid BSSID required"))) };
    let Some(test) = body["test"].as_str().and_then(crate::detect::active::TestId::parse) else { return Err(a.ctx.err(ApiError::bad_request("invalid_test", "test must be 'karma_probe' or 'probe_consistency'"))) };
    let reason = body["reason"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("").chars().take(200).collect();
    Ok((bssid, test, reason))
}

async fn v1_active_status(State(st): State<AppState>, req: Request) -> Response {
    if let Err(r) = guard(&st, req).await { return r; }
    let tests: Vec<serde_json::Value> = crate::detect::active::TestId::ALL.iter().map(|t| serde_json::json!({ "id": t, "frameCount": t.frame_count() })).collect();
    json_ok(StatusCode::OK, serde_json::json!({ "status": st.ctx.active.status(), "tests": tests }).to_string())
}

async fn v1_active_policy(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let patch: crate::detect::active::ActivePolicyPatch = match serde_json::from_slice(&a.body) { Ok(p) => p, Err(e) => return a.ctx.err(ApiError::bad_request("invalid_body", e.to_string())) };
    let known = active_known_device(&st);
    let (engine, db, actor) = (st.ctx.active.clone(), st.ctx.database.clone(), a.actor.clone());
    let out = blocking(move || {
        let persist = |json: &str| db.lock().unwrap_or_else(|e| e.into_inner()).save_setting(crate::detect::active::policy::SETTINGS_KEY, json);
        engine.update_policy(patch, &actor, &known, &persist)
    }).await;
    match out {
        Ok(Ok(p)) => json_ok(StatusCode::OK, serde_json::json!({ "policy": p }).to_string()),
        Ok(Err(e)) => a.ctx.err(ApiError::bad_request("invalid_policy", e)),
        Err(e) => a.ctx.err(e),
    }
}

async fn v1_active_kill(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let body = match parse_body(&a.ctx, &a.body) { Ok(v) => v, Err(r) => return r };
    let Some(engaged) = body["engaged"].as_bool() else { return a.ctx.err(ApiError::bad_request("invalid_body", "engaged (bool) required")) };
    let reason: String = body["reason"].as_str().unwrap_or("").trim().chars().take(200).collect();
    let (engine, actor) = (st.ctx.active.clone(), a.actor.clone());
    let ok = blocking(move || engine.set_kill_switch(engaged, &actor, &reason)).await.unwrap_or(false);
    if !ok { return a.ctx.err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "audit_failed", "kill switch release needs a successful audit write")); }
    if engaged {
        let observing: Vec<String> = { let rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()); rt.list_snapshots().into_iter().filter(|s| s.state == crate::detect::recon::ReconState::Probing).map(|s| s.bssid).collect() };
        let mut rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner());
        for b in observing { rt.abort_probing(&b, "Active test aborted by kill switch"); }
    }
    json_ok(StatusCode::OK, serde_json::json!({ "status": st.ctx.active.status() }).to_string())
}

async fn v1_active_preview(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let q = query_map(&a.parts);
    let Some(bssid) = q.get("bssid").and_then(|b| normalize_valid_bssid(b)) else { return a.ctx.err(ApiError::bad_request("invalid_bssid", "valid BSSID required")) };
    let Some(test) = q.get("test").and_then(|t| crate::detect::active::TestId::parse(t)) else { return a.ctx.err(ApiError::bad_request("invalid_test", "test must be 'karma_probe' or 'probe_consistency'")) };
    let Some(suspect) = active_suspect(&st, &bssid) else { return a.ctx.err(ApiError::not_found("no Observation Bay dossier for this BSSID")) };
    let body = match st.ctx.active.evaluate(&suspect, test) {
        Ok(plan) => serde_json::json!({ "allowed": true, "plan": plan, "score": suspect.score }),
        Err((reason, detail, plan)) => serde_json::json!({ "allowed": false, "reason": reason, "detail": detail, "plan": plan, "score": suspect.score }),
    };
    json_ok(StatusCode::OK, body.to_string())
}

async fn v1_active_approve(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let (bssid, test, _) = match active_body(&a) { Ok(v) => v, Err(r) => return r };
    let Some(suspect) = active_suspect(&st, &bssid) else { return a.ctx.err(ApiError::not_found("no Observation Bay dossier for this BSSID")) };
    let (engine, actor, s2) = (st.ctx.active.clone(), a.actor.clone(), suspect.clone());
    let decision = match blocking(move || engine.plan_probe(&actor, &s2, test)).await { Ok(d) => d, Err(e) => return a.ctx.err(e) };
    let dossier = {
        let mut rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner());
        if let crate::detect::active::Decision::DryRunLogged { plan } = &decision {
            rt.begin_probing(&bssid, &format!("Active test {} approved", test.as_str()));
            rt.abort_probing(&bssid, &format!("Dry run logged: would send {} probe frame(s) on CH {}; nothing transmitted", plan.frame_count, plan.channel));
        }
        rt.snapshot_of(&bssid)
    };
    let status = if decision.is_allowed() { StatusCode::OK } else { StatusCode::CONFLICT };
    json_ok(status, serde_json::json!({ "result": decision, "dossier": dossier }).to_string())
}

async fn v1_active_deny(State(st): State<AppState>, req: Request) -> Response {
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    let (bssid, test, reason) = match active_body(&a) { Ok(v) => v, Err(r) => return r };
    let reason = if reason.is_empty() { "Denied by SOC analyst".to_string() } else { reason };
    let (engine, actor, b2, r2) = (st.ctx.active.clone(), a.actor.clone(), bssid.clone(), reason.clone());
    let audited = blocking(move || engine.record_operator_deny(&actor, &b2, Some(test), &r2)).await.unwrap_or(false);
    if !audited { return a.ctx.err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "audit_failed", "denial could not be audited")); }
    let dossier = { let mut rt = st.ctx.recon_tracker.lock().unwrap_or_else(|e| e.into_inner()); rt.abort_probing(&bssid, &reason); rt.snapshot_of(&bssid) };
    json_ok(StatusCode::OK, serde_json::json!({ "status": "denied", "dossier": dossier }).to_string())
}

/// Last `max` bytes of a file, starting at a line boundary.
fn read_tail(path: &str, max: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 { text.split_once('\n').map(|(_, rest)| rest.to_string()).unwrap_or_default() } else { text }
}

async fn openapi(State(st): State<AppState>, req: Request) -> Response {
    if let Err(r) = guard(&st, req).await {
        return r;
    }
    json_ok(StatusCode::OK, openapi_doc().to_string())
}

pub fn openapi_doc() -> serde_json::Value {
    let op = |summary: &str| serde_json::json!({ "summary": summary, "responses": { "200": { "description": "OK" } } });
    serde_json::json!({
        "openapi": "3.0.3",
        "info": { "title": "WIDPS sensor API", "version": "1" },
        "components": {
            "securitySchemes": {
                "session": { "type": "apiKey", "in": "cookie", "name": COOKIE_NAME },
                "csrf": { "type": "apiKey", "in": "header", "name": "X-CSRF-Token", "description": "required on every non-GET request, with a same-origin Origin header" }
            }
        },
        "security": [{ "session": [] }],
        "x-error-shape": { "error": { "code": "string", "message": "string", "request_id": "string", "reason": "string (401 only)" } },
        "paths": {
            "/api/v1/auth/login": { "post": op("Sign in with {username, password}; sets the session cookie and returns the CSRF token") },
            "/api/v1/auth/logout": { "post": op("End the session") },
            "/api/v1/auth/session": { "get": op("Current user, role, CSRF token and expiry") },
            "/api/v1/stream": { "get": op("Server-sent events: alert, ml_prediction, connected, session_ended") },
            "/api/v1/alerts": { "get": op("Alerts newest first; query: limit (1-500), before_id, severity, detector, acknowledged, include_archived") },
            "/api/v1/alerts/{id}": { "get": op("One alert") },
            "/api/v1/alerts/{id}/ack": { "post": op("Acknowledge (admin)") },
            "/api/v1/alerts/{id}/verdict": { "post": op("Record analyst verdict {verdict: true_positive|false_positive|benign, label?} (admin)") },
            "/api/v1/alerts/archive": { "post": op("Archive all visible alerts {confirm: \"CLEAR\"} (admin)") },
            "/api/v1/audit/verify": { "get": op("Verify the alert and audit hash chains") },
            "/api/v1/audit/log": { "get": op("Audit log newest first; query: limit, before_id (admin)") },
            "/api/v1/logs": { "get": op("Structured logs for today; query: level, service, limit, offset (admin)") },
            "/api/v1/ai/explanations": { "get": op("SHAP explanations for ML predictions, newest first; query: limit (1-500), before_id") },
            "/api/v1/ai/evaluation": { "get": op("Cached hold-out evaluation of the model in use (accuracy, macro F1, confusion matrix, method)") },
            "/api/v1/recon": { "get": op("Live per-AP L2 behavior & Observation Bay dossiers") },
            "/api/v1/recon/isolate": { "post": op("Move a BSSID into SOC Observation Bay without blind critical escalation (admin)") },
            "/api/v1/recon/pin": { "post": op("Pin monitor radio to a BSSID's channel for 4s focused recon dwell (admin)") },
            "/api/v1/recon/verdict": { "post": op("Clear benign AP or promote verified threat after SOC recon (admin)") },
            "/api/v1/openapi.json": { "get": op("This document") },
            "/api/v1/{legacy}": { "get": op("Every other /api/<path> route is also served as /api/v1/<path> with v1 error bodies; these keep their legacy response shapes until ported") }
        }
    })
}

/// Every other /api route: session, CSRF and role checks, then the unchanged handler in api_server.rs.
async fn legacy(State(st): State<AppState>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let c = Ctx::of(&path, req.extensions());
    if !path.starts_with("/api/") {
        return c.err(ApiError::not_found("not found"));
    }
    let a = match guard(&st, req).await { Ok(a) => a, Err(r) => return r };
    if a.parts.method != Method::GET && a.parts.method != Method::HEAD && a.parts.method != Method::POST {
        return a.ctx.err(ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "method not allowed"));
    }
    let method = if a.parts.method == Method::HEAD { "GET".to_string() } else { a.parts.method.as_str().to_string() };
    let mut url = a.parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    if let Some(rest) = url.strip_prefix("/api/v1/") {
        url = format!("/api/{}", rest);
    }
    let url_path = url.split('?').next().unwrap_or(&url).trim_end_matches('/');
    if (matches!(url_path, "/api/audit/log" | "/api/logs" | "/api/logs/services" | "/api/report" | "/api/users" | "/api/webhook")
        || url_path.starts_with("/api/users/")
        || url_path.starts_with("/api/webhook/"))
        && a.session.role != Role::Admin
    {
        return a.ctx.err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "admin role required"));
    }
    let body = String::from_utf8_lossy(&a.body).to_string();
    let (ctx, actor) = (st.ctx.clone(), a.actor.clone());
    match blocking(move || legacy::handle(&ctx, &method, &url, &body, &actor)).await {
        Ok(r) if r.status == 404 && a.ctx.v1 => a.ctx.err(ApiError::not_found("not found")),
        Ok(r) => {
            let mut res = (
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                [(header::CONTENT_TYPE, r.content_type)],
                r.body,
            )
                .into_response();
            if let Some(csp) = r.csp {
                res.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
            }
            res
        }
        Err(e) => a.ctx.err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::legacy::ApiCtx;
    use crate::store::db::Database;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU32, AtomicU8};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const PW: &str = "correct horse battery";
    const HOST: &str = "widps.local";
    const ORIGIN: &str = "https://widps.local";
    const UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

    fn state_with(cfg: AuthConfig) -> AppState {
        crate::store::audit::init_for_tests();
        let dir = std::env::temp_dir().join(format!("widps-web-{}-{}", std::process::id(), auth_rand()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("w.db").display().to_string());
        auth::create_user(&db, "admin", PW, Role::Admin, 0).unwrap();
        auth::create_user(&db, "viewer", PW, Role::Viewer, 0).unwrap();
        let database = Arc::new(Mutex::new(db));
        let containment = Arc::new(crate::detect::containment::ContainmentEngine::new(
            crate::detect::containment::ContainmentPolicy::default(),
            Arc::clone(&database),
            None,
        ));
        let active = Arc::new(crate::detect::active::ActiveEngine::new(crate::detect::active::policy::ActivePolicy { probe_mac: "02:11:22:33:44:55".into(), ..Default::default() }, crate::detect::active::KillSwitch::new(std::env::temp_dir().join(format!("widps_web_kill_{}", auth_rand()))), Box::new(Arc::clone(&database))));
        let ctx = ApiCtx {
            runtime: Arc::new(crate::api::legacy::RuntimeState::new("wlan1mon")),
            ap_store: Arc::new(Mutex::new(HashMap::new())),
            current_channel: Arc::new(AtomicU8::new(1)),
            client_tracker: Arc::new(Mutex::new(crate::detect::client_tracker::ClientTracker::new())),
            packets_per_second: Arc::new(AtomicU32::new(0)),
            traffic_history: Arc::new(Mutex::new(Default::default())),
            ml_prediction: Arc::new(Mutex::new(None)),
            ml_bridge: None,
            threat_scorer: Arc::new(Mutex::new(crate::detect::threat_scorer::ThreatScorer::new())),
            sse_broadcaster: Arc::new(Mutex::new(crate::api::sse::SseBroadcaster::new())),
            config_flags: Arc::new(crate::app::config::ConfigFlags::new()),
            database,
            webhook_config: Arc::new(Mutex::new(crate::api::webhook::WebhookConfig::default())),
            containment,
            recon_tracker: Arc::new(Mutex::new(crate::detect::recon::ReconTracker::new())),
            channel_pin: Arc::new(crate::capture::channel_hopper::ChannelPin::new()),
            active,
        };
        AppState { ctx, auth: Arc::new(cfg) }
    }

    fn auth_rand() -> String {
        use argon2::password_hash::rand_core::{OsRng, RngCore};
        format!("{:x}", OsRng.next_u64())
    }

    fn state() -> AppState {
        state_with(AuthConfig::default())
    }

    fn req(method: &str, uri: &str) -> axum::http::request::Builder {
        HttpRequest::builder().method(method).uri(uri).header(header::HOST, HOST).header(header::USER_AGENT, UA)
    }

    async fn send(st: &AppState, r: HttpRequest<Body>) -> (StatusCode, HeaderMap, String) {
        let res = router(st.clone()).oneshot(r).await.unwrap();
        let (p, b) = res.into_parts();
        let bytes = b.collect().await.unwrap().to_bytes();
        (p.status, p.headers, String::from_utf8_lossy(&bytes).to_string())
    }

    struct Login {
        cookie: String,
        csrf: String,
        set_cookie: String,
    }

    async fn login_as(st: &AppState, user: &str) -> Login {
        let body = serde_json::json!({"username": user, "password": PW}).to_string();
        let r = req("POST", "/api/auth/login").header(header::ORIGIN, ORIGIN).header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body)).unwrap();
        let (status, headers, body) = send(st, r).await;
        assert_eq!(status, StatusCode::OK, "{}", body);
        let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
        let cookie = set_cookie.split(';').next().unwrap().to_string();
        let csrf = serde_json::from_str::<serde_json::Value>(&body).unwrap()["csrf_token"].as_str().unwrap().to_string();
        Login { cookie, csrf, set_cookie }
    }

    fn authed(method: &str, uri: &str, l: &Login) -> axum::http::request::Builder {
        req(method, uri).header(header::COOKIE, &l.cookie)
    }

    fn write(uri: &str, l: &Login, body: &str) -> HttpRequest<Body> {
        authed("POST", uri, l).header(header::ORIGIN, ORIGIN).header(CSRF_HEADER, &l.csrf)
            .header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap()
    }

    const ROUTES: &[&str] = &[
        "/api/alerts", "/api/networks", "/api/aps", "/api/status", "/api/traffic", "/api/clients", "/api/ai/predict",
        "/api/ai/shap", "/api/ai/history", "/api/ai/accuracy", "/api/threats", "/api/events", "/api/audit/integrity",
        "/api/audit/log", "/api/profiles", "/api/honeypot/status", "/api/siem/status", "/api/report", "/api/logs",
        "/api/logs/services", "/api/config", "/api/online-learning/status", "/api/intel", "/api/intel/threats",
        "/api/intel/feed", "/api/whitelist", "/api/stream", "/api/auth/session", "/api/alerts/1/ack",
        "/api/alerts/1/confirm", "/api/intel/AA-BB-CC-DD-EE-FF/blacklist", "/api/nope",
    ];

    #[tokio::test]
    async fn a3_every_route_requires_a_session() {
        let st = state();
        for path in ROUTES {
            for m in ["GET", "POST"] {
                let (status, headers, body) = send(&st, req(m, path).body(Body::empty()).unwrap()).await;
                // GET-only routes answer a POST with 405 before authentication, without any data.
                let get_only = matches!(*path, "/api/stream" | "/api/auth/session");
                if m == "POST" && get_only {
                    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{} {}", m, path);
                    assert!(body.is_empty());
                    continue;
                }
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{} {} -> {}", m, path, body);
                assert!(headers.get("access-control-allow-origin").is_none());
            }
        }
        let (status, _, _) = send(&st, req("GET", "/healthz").body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a1_a2_cookie_flags_and_no_secret_in_body() {
        let st = state();
        let l = login_as(&st, "admin").await;
        let sc = &l.set_cookie;
        assert!(sc.starts_with("__Host-widps_sid="), "{}", sc);
        for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(sc.contains(flag), "missing {} in {}", flag, sc);
        }
        assert!(!sc.to_ascii_lowercase().contains("domain="));
        let raw = l.cookie.split_once('=').unwrap().1;
        let (_, _, body) = send(&st, authed("GET", "/api/auth/session", &l).body(Body::empty()).unwrap()).await;
        assert!(!body.contains(raw), "session id must never appear in a response body");
    }

    #[tokio::test]
    async fn legacy_routes_work_with_a_session() {
        let st = state();
        let l = login_as(&st, "viewer").await;
        for path in ["/api/status", "/api/networks", "/api/alerts", "/api/audit/integrity", "/api/config", "/api/whitelist"] {
            let (status, headers, body) = send(&st, authed("GET", path, &l).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{} -> {}", path, body);
            assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "application/json");
            assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        }
        let (status, _, _) = send(&st, authed("GET", "/api/nope", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a8_wrong_password_and_unknown_user_identical_then_lockout() {
        let st = state();
        let mk = |u: &str, p: &str| {
            req("POST", "/api/auth/login").header(header::ORIGIN, ORIGIN).header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({"username": u, "password": p}).to_string())).unwrap()
        };
        let a = send(&st, mk("admin", "wrong password!!")).await;
        let b = send(&st, mk("ghost", "wrong password!!")).await;
        assert_eq!((a.0, &a.2), (b.0, &b.2));
        assert_eq!(a.0, StatusCode::UNAUTHORIZED);
        for _ in 0..5 {
            send(&st, mk("admin", "wrong password!!")).await;
        }
        let (status, headers, _) = send(&st, mk("admin", PW)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.get(header::RETRY_AFTER).is_some());
    }

    #[tokio::test]
    async fn a9_csrf_origin_and_content_type_are_enforced() {
        let st = state();
        let l = login_as(&st, "admin").await;
        let body = r#"{"action":"clear"}"#;
        let no_token = authed("POST", "/api/alerts", &l).header(header::ORIGIN, ORIGIN).header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body)).unwrap();
        assert_eq!(send(&st, no_token).await.0, StatusCode::FORBIDDEN);
        let bad_token = authed("POST", "/api/alerts", &l).header(header::ORIGIN, ORIGIN).header(CSRF_HEADER, "00".repeat(32))
            .header(header::CONTENT_TYPE, "application/json").body(Body::from(body)).unwrap();
        assert_eq!(send(&st, bad_token).await.0, StatusCode::FORBIDDEN);
        let no_origin = authed("POST", "/api/alerts", &l).header(CSRF_HEADER, &l.csrf)
            .header(header::CONTENT_TYPE, "application/json").body(Body::from(body)).unwrap();
        assert_eq!(send(&st, no_origin).await.0, StatusCode::FORBIDDEN);
        for evil in ["https://evil.com", "http://localhost.evil.com", "https://widps.local.evil.com", "null"] {
            let r = authed("POST", "/api/alerts", &l).header(header::ORIGIN, evil).header(CSRF_HEADER, &l.csrf)
                .header(header::CONTENT_TYPE, "application/json").body(Body::from(body)).unwrap();
            assert_eq!(send(&st, r).await.0, StatusCode::FORBIDDEN, "{}", evil);
        }
        let plain = authed("POST", "/api/alerts", &l).header(header::ORIGIN, ORIGIN).header(CSRF_HEADER, &l.csrf)
            .header(header::CONTENT_TYPE, "text/plain").body(Body::from(body)).unwrap();
        assert_eq!(send(&st, plain).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (status, _, resp) = send(&st, write("/api/alerts", &l, body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "reaches the handler, which wants the confirm field: {}", resp);
    }

    #[tokio::test]
    async fn login_csrf_requires_same_origin() {
        let st = state();
        let r = req("POST", "/api/auth/login").header(header::ORIGIN, "https://evil.com").header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"username": "admin", "password": PW}).to_string())).unwrap();
        assert_eq!(send(&st, r).await.0, StatusCode::FORBIDDEN);
        let form = req("POST", "/api/auth/login").header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from("username=admin")).unwrap();
        assert_eq!(send(&st, form).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn viewer_cannot_write_admin_can() {
        let st = state();
        let v = login_as(&st, "viewer").await;
        let (status, _, body) = send(&st, write("/api/config", &v, "{}")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", body);
        let a = login_as(&st, "admin").await;
        let cfg = r#"{"channel_hopping":false}"#;
        let (status, _, body) = send(&st, write("/api/config", &a, cfg)).await;
        assert_eq!(status, StatusCode::OK, "{}", body);
        let audit = st.ctx.database.lock().unwrap().recent_audit(5);
        assert!(audit.iter().any(|e| e.action == "config_change" && e.actor.starts_with("admin@")));
    }

    #[tokio::test]
    async fn a7_logout_invalidates_cookie() {
        let st = state();
        let l = login_as(&st, "admin").await;
        let r = authed("POST", "/api/auth/logout", &l).header(header::ORIGIN, ORIGIN).header(CSRF_HEADER, &l.csrf).body(Body::empty()).unwrap();
        let (status, headers, _) = send(&st, r).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
        let (status, _, _) = send(&st, authed("GET", "/api/status", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a4_login_rotates_and_revokes_presented_cookie() {
        let st = state();
        let first = login_as(&st, "admin").await;
        let body = serde_json::json!({"username": "admin", "password": PW}).to_string();
        let r = req("POST", "/api/auth/login").header(header::COOKIE, &first.cookie).header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json").body(Body::from(body)).unwrap();
        let (status, headers, _) = send(&st, r).await;
        assert_eq!(status, StatusCode::OK);
        let new_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
        assert_ne!(new_cookie, first.cookie);
        assert_eq!(send(&st, authed("GET", "/api/status", &first).body(Body::empty()).unwrap()).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a5_idle_expiry_returns_expired() {
        let st = state();
        let l = login_as(&st, "admin").await;
        st.ctx.database.lock().unwrap().conn().execute("UPDATE sessions SET last_seen = last_seen - 100000", []).unwrap();
        let (status, _, body) = send(&st, authed("GET", "/api/status", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("expired"), "{}", body);
    }

    #[tokio::test]
    async fn a11_anomaly_is_audited_and_force_relogin_blocks() {
        let mut cfg = AuthConfig::default();
        cfg.anomaly_policy = auth::AnomalyPolicy::ForceRelogin;
        let st = state_with(cfg);
        let l = login_as(&st, "admin").await;
        let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
        let r = HttpRequest::builder().uri("/api/status").header(header::HOST, HOST).header(header::USER_AGENT, chrome)
            .header(header::COOKIE, &l.cookie).body(Body::empty()).unwrap();
        let (status, _, body) = send(&st, r).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("anomaly"));
        let audit = st.ctx.database.lock().unwrap().recent_audit(5);
        assert!(audit.iter().any(|e| e.action == "session_anomaly"));
    }

    #[tokio::test]
    async fn body_limit_is_enforced() {
        let st = state();
        let l = login_as(&st, "admin").await;
        let big = "x".repeat(MAX_BODY_BYTES + 1);
        assert_eq!(send(&st, write("/api/config", &l, &big)).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a18_stream_requires_session_and_streams_events() {
        let st = state();
        let (status, _, _) = send(&st, req("GET", "/api/stream").body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let l = login_as(&st, "viewer").await;
        let res = router(st.clone()).oneshot(authed("GET", "/api/stream", &l).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "text/event-stream");
        let mut body = res.into_body();
        let first = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap();
        assert!(String::from_utf8_lossy(first.data_ref().unwrap()).contains("event: connected"));
        st.ctx.sse_broadcaster.lock().unwrap().push("alert", "{\"title\":\"t\"}");
        let next = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap();
        assert!(String::from_utf8_lossy(next.data_ref().unwrap()).contains("event: alert"));
    }

    #[tokio::test]
    async fn b9_open_stream_does_not_block_other_requests() {
        let st = state();
        let l = login_as(&st, "viewer").await;
        let _stream = router(st.clone()).oneshot(authed("GET", "/api/stream", &l).body(Body::empty()).unwrap()).await.unwrap();
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let (st, cookie) = (st.clone(), l.cookie.clone());
            tasks.push(tokio::spawn(async move {
                let r = req("GET", "/api/status").header(header::COOKIE, cookie).header(BACKGROUND_HEADER, "1").body(Body::empty()).unwrap();
                router(st).oneshot(r).await.unwrap().status()
            }));
        }
        for t in tasks {
            assert_eq!(tokio::time::timeout(Duration::from_secs(10), t).await.unwrap().unwrap(), StatusCode::OK);
        }
    }

    #[test]
    fn origin_matching() {
        let cfg = AuthConfig { allowed_origins: vec!["http://localhost:5173".into()], ..Default::default() };
        let mk = |origin: &str, host: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
            h
        };
        assert!(origin_ok(&mk("https://widps.local", "widps.local"), &cfg));
        assert!(origin_ok(&mk("http://localhost:5173", "127.0.0.1:8787"), &cfg));
        assert!(!origin_ok(&mk("https://widps.local.evil.com", "widps.local"), &cfg));
        assert!(!origin_ok(&mk("https://evil.com", "widps.local"), &cfg));
    }

    fn seed_alerts(st: &AppState, n: usize) -> Vec<i64> {
        let db = st.ctx.database.lock().unwrap();
        (0..n)
            .map(|i| db.insert_alert("2026-04-01 09:00:00", if i % 2 == 0 { "High" } else { "Critical" }, &format!("t{}", i), "d",
                Some("AA:BB:CC:DD:EE:01"), "deauth_flood").unwrap().id)
            .collect()
    }

    async fn json_of(st: &AppState, r: HttpRequest<Body>) -> (StatusCode, serde_json::Value) {
        let (s, _, b) = send(st, r).await;
        (s, serde_json::from_str(&b).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test]
    async fn v1_alerts_list_pages_and_filters() {
        let st = state();
        let ids = seed_alerts(&st, 5);
        let l = login_as(&st, "viewer").await;
        let (s, v) = json_of(&st, authed("GET", "/api/v1/alerts?limit=2", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        let got: Vec<i64> = v["items"].as_array().unwrap().iter().map(|a| a["id"].as_i64().unwrap()).collect();
        assert_eq!(got, vec![ids[4], ids[3]]);
        assert_eq!(v["items"][0]["detector"], "deauth_flood");
        assert_eq!(v["items"][0]["bssid"], "AA:BB:CC:DD:EE:01");
        let next = v["next_before_id"].as_i64().unwrap();
        let (_, v2) = json_of(&st, authed("GET", &format!("/api/v1/alerts?limit=2&before_id={}", next), &l).body(Body::empty()).unwrap()).await;
        assert_eq!(v2["items"][0]["id"].as_i64(), Some(ids[2]));
        let (_, crit) = json_of(&st, authed("GET", "/api/v1/alerts?severity=Critical", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(crit["items"].as_array().unwrap().len(), 2);
        assert!(crit["next_before_id"].is_null());
        for bad in ["limit=0", "limit=501", "limit=x", "before_id=-1", "severity=Bogus", "acknowledged=maybe"] {
            let (s, e) = json_of(&st, authed("GET", &format!("/api/v1/alerts?{}", bad), &l).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{}", bad);
            assert!(e["error"]["code"].is_string() && e["error"]["request_id"].is_string(), "{}: {}", bad, e);
        }
    }

    #[tokio::test]
    async fn v1_ack_uses_real_ids_and_records_actor() {
        let st = state();
        let ids = seed_alerts(&st, 3);
        let a = login_as(&st, "admin").await;
        let (s, v) = json_of(&st, write(&format!("/api/v1/alerts/{}/ack", ids[1]), &a, "")).await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["status"], "acknowledged");
        assert!(v["alert"]["ack_by"].as_str().unwrap().starts_with("admin@"));
        let (_, v) = json_of(&st, write(&format!("/api/v1/alerts/{}/ack", ids[1]), &a, "")).await;
        assert_eq!(v["status"], "already_acknowledged");
        let (_, one) = json_of(&st, authed("GET", &format!("/api/v1/alerts/{}", ids[0]), &a).body(Body::empty()).unwrap()).await;
        assert_eq!(one["acknowledged"], false, "only the targeted alert changes");
        let (s, e) = json_of(&st, write("/api/v1/alerts/99999/ack", &a, "")).await;
        assert_eq!((s, e["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
        let (s, _) = json_of(&st, write("/api/v1/alerts/abc/ack", &a, "")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let audit = st.ctx.database.lock().unwrap().recent_audit(10);
        assert_eq!(audit.iter().filter(|e| e.action == "alert_ack").count(), 1, "repeat ack is not audited twice");
    }

    #[tokio::test]
    async fn v1_verdict_and_viewer_restrictions() {
        let st = state();
        let ids = seed_alerts(&st, 1);
        let v = login_as(&st, "viewer").await;
        let (s, _) = json_of(&st, write(&format!("/api/v1/alerts/{}/verdict", ids[0]), &v, r#"{"verdict":"false_positive"}"#)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = json_of(&st, authed("GET", "/api/v1/audit/log", &v).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "audit log is admin-only");
        let a = login_as(&st, "admin").await;
        let (s, body) = json_of(&st, write(&format!("/api/v1/alerts/{}/verdict", ids[0]), &a, r#"{"verdict":"true_positive","label":"Deauth_Flood"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", body);
        assert_eq!(body["alert"]["verdict"], "true_positive");
        assert_eq!(body["alert"]["verdict_label"], "Deauth_Flood");
        for bad in [r#"{"verdict":"maybe"}"#, r#"{"verdict":"benign","label":"x y"}"#, "not json"] {
            let (s, _) = json_of(&st, write(&format!("/api/v1/alerts/{}/verdict", ids[0]), &a, bad)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{}", bad);
        }
        let (_, log) = json_of(&st, authed("GET", "/api/v1/audit/log?limit=5", &a).body(Body::empty()).unwrap()).await;
        assert!(log["items"].as_array().unwrap().iter().any(|e| e["action"] == "alert_verdict"));
    }

    #[tokio::test]
    async fn v1_verdict_false_positive_suppresses_duplicates_and_scorer() {
        let st = state();
        let mut ids = Vec::new();
        {
            let db = st.ctx.database.lock().unwrap();
            for _ in 0..3 {
                ids.push(
                    db.insert_alert(
                        "2026-12-06 12:00:00",
                        "Critical",
                        "Composite Threat Score Exceeded",
                        "test",
                        Some("60:BD:2C:C7:0A:D9"),
                        "threat_scorer",
                    )
                    .unwrap()
                    .id,
                );
            }
        }
        st.ctx.threat_scorer.lock().unwrap().add_evidence("60:BD:2C:C7:0A:D9", Some("Test"), "rogue_ap", 25.0, "test");
        assert!(st.ctx.threat_scorer.lock().unwrap().get_score("60:BD:2C:C7:0A:D9") > 0.0);

        let a = login_as(&st, "admin").await;
        let (s, body) = json_of(&st, write(&format!("/api/v1/alerts/{}/verdict", ids[0]), &a, r#"{"verdict":"false_positive"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", body);
        assert_eq!(body["suppressed_duplicates"], 3);
        assert_eq!(st.ctx.threat_scorer.lock().unwrap().get_score("60:BD:2C:C7:0A:D9"), 0.0);

        // Further evidence stays suppressed until snooze expires or verdict changes.
        st.ctx.threat_scorer.lock().unwrap().add_evidence("60:BD:2C:C7:0A:D9", Some("Test"), "rogue_ap", 50.0, "repeat");
        assert_eq!(st.ctx.threat_scorer.lock().unwrap().get_score("60:BD:2C:C7:0A:D9"), 0.0);

        let (_, list) = json_of(&st, authed("GET", "/api/v1/alerts", &a).body(Body::empty()).unwrap()).await;
        for item in list["items"].as_array().unwrap() {
            assert_eq!(item["acknowledged"], true);
            assert_eq!(item["verdict"], "false_positive");
        }
    }

    #[tokio::test]
    async fn v1_archive_requires_confirmation_and_hides_alerts() {
        let st = state();
        seed_alerts(&st, 2);
        let a = login_as(&st, "admin").await;
        let (s, e) = json_of(&st, write("/api/v1/alerts/archive", &a, "{}")).await;
        assert_eq!((s, e["error"]["code"].as_str()), (StatusCode::BAD_REQUEST, Some("confirmation_required")));
        let (s, v) = json_of(&st, write("/api/v1/alerts/archive", &a, r#"{"confirm":"CLEAR"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["archived"], 2);
        let file = std::path::PathBuf::from(v["archive_file"].as_str().unwrap());
        assert!(file.exists());
        assert!(file.starts_with(std::env::temp_dir()), "tests must not write into the working copy: {}", file.display());
        let (_, list) = json_of(&st, authed("GET", "/api/v1/alerts", &a).body(Body::empty()).unwrap()).await;
        assert!(list["items"].as_array().unwrap().is_empty());
        let (_, all) = json_of(&st, authed("GET", "/api/v1/alerts?include_archived=true", &a).body(Body::empty()).unwrap()).await;
        assert_eq!(all["items"].as_array().unwrap().len(), 2);
        let (_, verify) = json_of(&st, authed("GET", "/api/v1/audit/verify", &a).body(Body::empty()).unwrap()).await;
        assert_eq!(verify["status"], "clean", "{}", verify);
    }

    #[tokio::test]
    async fn v1_errors_have_shape_and_request_id_header() {
        let st = state();
        let (s, h, b) = send(&st, req("GET", "/api/v1/alerts").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["error"]["code"], "unauthenticated");
        assert_eq!(v["error"]["reason"], "missing");
        assert_eq!(v["error"]["request_id"].as_str().unwrap(), h.get("x-request-id").unwrap().to_str().unwrap());
        let (_, _, legacy) = send(&st, req("GET", "/api/status").body(Body::empty()).unwrap()).await;
        let lv: serde_json::Value = serde_json::from_str(&legacy).unwrap();
        assert_eq!((lv["error"].as_str(), lv["reason"].as_str()), (Some("unauthenticated"), Some("missing")), "legacy shape unchanged");
    }

    #[tokio::test]
    async fn v1_mirrors_legacy_routes_and_unknown_is_404() {
        let st = state();
        let l = login_as(&st, "viewer").await;
        for p in ["/api/v1/status", "/api/v1/networks", "/api/v1/whitelist", "/api/v1/config"] {
            let (s, _, b) = send(&st, authed("GET", p, &l).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::OK, "{} -> {}", p, b);
        }
        let (s, e) = json_of(&st, authed("GET", "/api/v1/nope", &l).body(Body::empty()).unwrap()).await;
        assert_eq!((s, e["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
        let (s, v) = json_of(&st, req("POST", "/api/v1/auth/login").header(header::ORIGIN, ORIGIN).header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"username":"viewer","password":PW}).to_string())).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["csrf_token"].is_string());
    }

    #[tokio::test]
    async fn legacy_intel_and_whitelist_validate_input() {
        let st = state();
        let a = login_as(&st, "admin").await;
        let (s, _, b) = send(&st, write("/api/intel/AA-BB-CC-DD-EE-FG/blacklist", &a, "{}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", b);
        let (s, _, b) = send(&st, write("/api/whitelist", &a, r#"{"ssid":"Lab","bssid":"not-a-mac"}"#)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", b);
        let long = "x".repeat(33);
        let (s, _, _) = send(&st, write("/api/whitelist", &a, &serde_json::json!({"ssid": long, "bssid": "AA:BB:CC:DD:EE:FF"}).to_string())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn openapi_lists_every_typed_v1_route() {
        let st = state();
        let l = login_as(&st, "viewer").await;
        let (s, doc) = json_of(&st, authed("GET", "/api/v1/openapi.json", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        let src = include_str!("web.rs");
        let routes: Vec<&str> = src.lines().filter_map(|l| l.trim().strip_prefix(".route(\"/api/v1/")).map(|r| r.split('"').next().unwrap()).collect();
        assert!(routes.len() >= 12);
        for r in routes {
            let p = format!("/api/v1/{}", r);
            assert!(doc["paths"].get(&p).is_some(), "{} missing from openapi.json", p);
        }
    }

    #[tokio::test]
    async fn config_updates_are_partial() {
        let st = state();
        let a = login_as(&st, "admin").await;
        assert_eq!(send(&st, write("/api/config", &a, r#"{"retention_days":30,"auto_archive_hours":24}"#)).await.0, StatusCode::OK);
        let (s, _, b) = send(&st, write("/api/config", &a, r#"{"channel_hopping":false}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", b);
        let (_, cfg) = json_of(&st, authed("GET", "/api/v1/config", &a).body(Body::empty()).unwrap()).await;
        assert_eq!((cfg["retention_days"].as_u64(), cfg["auto_archive_hours"].as_u64(), cfg["channel_hopping"].as_bool()),
            (Some(30), Some(24), Some(false)), "{}", cfg);
        assert!(cfg.get("passive_scan").is_none() && cfg.get("client_warnings").is_none());
        let (s, _, b) = send(&st, write("/api/config", &a, r#"{"retention_days":"forever"}"#)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", b);
        let audit = st.ctx.database.lock().unwrap().recent_audit(10);
        let changes: Vec<&str> = audit.iter().filter(|e| e.action == "config_change").map(|e| e.detail.as_str()).collect();
        assert_eq!(changes, vec!["channel_hopping=false", "auto_archive_hours=24, retention_days=30"]);
    }

    #[tokio::test]
    async fn status_reports_real_mode_not_a_healthy_default() {
        let st = state();
        let l = login_as(&st, "viewer").await;
        let (_, v) = json_of(&st, authed("GET", "/api/status", &l).body(Body::empty()).unwrap()).await;
        assert_eq!((v["monitoringActive"].as_bool(), v["captureMode"].as_str(), v["aiModelStatus"].as_str()),
            (Some(false), Some("starting"), Some("Not running")), "{}", v);
        st.ctx.runtime.set_capture_mode(crate::api::legacy::CaptureMode::Simulated);
        let (_, v) = json_of(&st, authed("GET", "/api/status", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(v["monitoringActive"], false);
        assert!(v["detectionEngineStatus"].as_str().unwrap().starts_with("Simulated"));
        st.ctx.runtime.set_capture_mode(crate::api::legacy::CaptureMode::Live);
        st.ctx.runtime.set_ml_running(true);
        let (_, v) = json_of(&st, authed("GET", "/api/status", &l).body(Body::empty()).unwrap()).await;
        assert_eq!((v["monitoringActive"].as_bool(), v["aiModelStatus"].as_str()), (Some(true), Some("Running (Random Forest)")));
    }

    #[tokio::test]
    async fn containment_endpoints_enforce_rbac_and_lifecycle() {
        let st = state();
        let v = login_as(&st, "viewer").await;
        let a = login_as(&st, "admin").await;

        let (s, _) = json_of(&st, authed("GET", "/api/containment", &v).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);

        let (s, _) = json_of(&st, write("/api/containment/policy", &v, r#"{"mode":"enforce"}"#)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let (s, p) = json_of(&st, write("/api/containment/policy", &a, r#"{"mode":"enforce","auto_quarantine_score":85,"default_ttl_secs":1800}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", p);
        assert_eq!(p["mode"], "enforce");
        assert_eq!(p["auto_quarantine_score"], 85);

        let (s, blk) = json_of(&st, write("/api/containment/block", &a, r#"{"mac":"12:34:56:78:9A:BC","reason":"Evil Twin test","score":94}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", blk);
        assert_eq!(blk["mac"], "12:34:56:78:9A:BC");

        let (s, state_after) = json_of(&st, authed("GET", "/api/containment", &v).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(state_after["active_count"], 1);

        let (s, rel) = json_of(&st, write("/api/containment/release", &a, r#"{"mac":"12:34:56:78:9A:BC"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", rel);
        assert_eq!(rel["status"], "released");
    }

    #[tokio::test]
    async fn v1_explanations_list_stored_shap_with_paging() {
        let st = state();
        {
            let db = st.ctx.database.lock().unwrap();
            for i in 0..3 {
                let pid = db.insert_ml_prediction("Deauth_Flood", 0.9, 80, 50, Some("AA:BB:CC:DD:EE:01")).unwrap();
                db.insert_shap_explanation(&crate::store::db::NewExplanation {
                    prediction_id: pid,
                    bssid: Some("AA:BB:CC:DD:EE:01"),
                    label: "Deauth_Flood",
                    confidence: 0.9,
                    top_features_json: &format!(r#"[{{"feature":"f{}","shap_value":0.1}}]"#, i),
                    full_json: "{}",
                    base_value: Some(0.2),
                    explain_ms: Some(30.0),
                    model_dir: Some("ml/output_mgmt"),
                })
                .unwrap();
            }
        }
        let l = login_as(&st, "viewer").await;
        let (s, v) = json_of(&st, authed("GET", "/api/v1/ai/explanations?limit=2", &l).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["items"][0]["top_features"][0]["feature"], "f2", "top_features is parsed JSON, newest first");
        assert_eq!(v["items"][0]["bssid"], "AA:BB:CC:DD:EE:01");
        let next = v["next_before_id"].as_i64().unwrap();
        let (_, v2) = json_of(&st, authed("GET", &format!("/api/v1/ai/explanations?before_id={}", next), &l).body(Body::empty()).unwrap()).await;
        assert_eq!(v2["items"].as_array().unwrap().len(), 1);
        let (s, _) = json_of(&st, req("GET", "/api/v1/ai/explanations").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn viewer_cannot_read_admin_logs_audit_or_report() {
        let st = state();
        let viewer = login_as(&st, "viewer").await;
        let admin = login_as(&st, "admin").await;
        for p in ["/api/v1/logs", "/api/logs", "/api/logs/services", "/api/audit/log", "/api/report", "/api/users", "/api/webhook"] {
            let (s, _, _) = send(&st, authed("GET", p, &viewer).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "viewer must be forbidden on {}", p);
            let (s_admin, h_admin, _) = send(&st, authed("GET", p, &admin).body(Body::empty()).unwrap()).await;
            assert_eq!(s_admin, StatusCode::OK, "admin must succeed on {}", p);
            if p == "/api/report" {
                let csp = h_admin.get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()).unwrap_or("");
                assert!(csp.contains("default-src 'none'"), "report must include strict CSP: {}", csp);
            }
        }
    }

    #[tokio::test]
    async fn prediction_benign_feedback_queues_normal_sample_and_enforces_rbac() {
        let st = state();
        let pid_with_features;
        let pid_without_features;
        {
            let db = st.ctx.database.lock().unwrap();
            pid_with_features = db.insert_ml_prediction("Evil_Twin", 0.91, 82, 42, Some("AA:BB:CC:DD:EE:FF")).unwrap();
            let vec_json = serde_json::to_string(&vec![0.125_f64; 120]).unwrap();
            db.save_prediction_features(pid_with_features, &vec_json);
            pid_without_features = db.insert_ml_prediction("Normal", 0.99, 0, 12, None).unwrap();
        }
        let viewer = login_as(&st, "viewer").await;
        let admin = login_as(&st, "admin").await;

        let url = format!("/api/ai/predictions/{}/benign", pid_with_features);
        let (s, _) = json_of(&st, write(&url, &viewer, r#"{"whitelist":true}"#)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let no_feat_url = format!("/api/ai/predictions/{}/benign", pid_without_features);
        let (s, err) = json_of(&st, write(&no_feat_url, &admin, "{}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", err);

        let (s, bad_mac) = json_of(&st, write(&url, &admin, r#"{"bssid":"not-a-mac"}"#)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", bad_mac);

        let (s, res) = json_of(&st, write(&url, &admin, r#"{"whitelist":true,"ssid":"OfficeWiFi"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", res);
        assert_eq!(res["status"], "queued_benign");
        assert_eq!(res["original_label"], "Evil_Twin");
        assert_eq!(res["bssid"], "AA:BB:CC:DD:EE:FF");
        assert_eq!(res["pending_retrain"], 1);

        let (s, ol) = json_of(&st, authed("GET", "/api/online-learning/status", &viewer).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(ol["total_confirmed_samples"], 1);
        assert_eq!(ol["pending_retrain"], 1);

        let (s, hist) = json_of(&st, authed("GET", "/api/ai/history", &viewer).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(hist[0]["has_features"], false);
        assert_eq!(hist[1]["has_features"], true);
    }

    #[tokio::test]
    async fn v1_recon_isolate_pin_and_verdict_lifecycle() {
        let st = state();
        let viewer = login_as(&st, "viewer").await;
        let admin = login_as(&st, "admin").await;

        let (s, _) = json_of(&st, write("/api/v1/recon/isolate", &viewer, r#"{"bssid":"60:BD:2C:C7:0A:D9"}"#)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        st.ctx.threat_scorer.lock().unwrap().add_evidence("60:BD:2C:C7:0A:D9", Some("Airtel_Ja$_01"), "rogue_ap", 45.0, "test");
        let (s, res) = json_of(&st, write("/api/v1/recon/isolate", &admin, r#"{"bssid":"60:BD:2C:C7:0A:D9","ssid":"Airtel_Ja$_01","reason":"Observe behavior"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", res);
        assert_eq!(res["status"], "observing");
        assert_eq!(st.ctx.threat_scorer.lock().unwrap().get_score("60:BD:2C:C7:0A:D9"), 0.0);

        let (s, pin) = json_of(&st, write("/api/v1/recon/pin", &admin, r#"{"bssid":"60:BD:2C:C7:0A:D9","channel":6}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", pin);
        assert_eq!(st.ctx.channel_pin.active_channel(), Some(6));

        let (s, list) = json_of(&st, authed("GET", "/api/v1/recon", &viewer).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list["observingCount"], 1);

        let (s, clr) = json_of(&st, write("/api/v1/recon/verdict", &admin, r#"{"bssid":"60:BD:2C:C7:0A:D9","action":"clear","reason":"Genuine ISP mesh"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{}", clr);
        assert_eq!(clr["status"], "cleared");
    }
}

