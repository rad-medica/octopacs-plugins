//! What every octoPACS plugin service shares.
//!
//! A plugin button in the console is only a link the browser opens on another origin: the console's session does not
//! travel with it, and octoPACS sends no CORS headers. So each service here:
//! * holds **no** PACS credential of its own (the broker is the one exception, and it scopes it to a study);
//! * asks the staff user for their own API token once, checks it against the PACS and keeps it server-side behind an
//!   `HttpOnly` cookie;
//! * relays DICOMweb on its own origin (`/dicomweb/...`), so a browser viewer needs neither CORS nor the token.

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Body;
use axum::extract::{FromRef, FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Form, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::services::{ServeDir, ServeFile};

// ---- configuration ----------------------------------------------------------------------------------

pub struct Cfg {
    /// Plugin name: also the manifest name and the cookie suffix.
    pub name: &'static str,
    pub addr: SocketAddr,
    /// How browsers reach this service. Always ends with `/`.
    pub public_url: String,
    /// Path of `public_url` (`/`, or `/plugins/ohif/` behind the octoPACS plugin proxy). Starts and ends with `/`.
    pub base: String,
    /// Where the octoPACS plugin proxy reaches this service; empty when it is served at its own root (not proxied).
    pub upstream: String,
    /// octoPACS HTTP origin, without a trailing `/`.
    pub pacs: String,
}

impl Cfg {
    /// `PLUGIN_ADDR` (default `127.0.0.1:<port>`), `PLUGIN_PUBLIC_URL` (default `http://<addr>/`),
    /// `PACS_URL` (default `http://127.0.0.1:8080`). A public URL with a path (`https://pacs/plugins/ohif/`) means the
    /// octoPACS plugin proxy serves it there; `PLUGIN_UPSTREAM_URL` (default `http://<addr>/`, loopback for `0.0.0.0`)
    /// is where that proxy reaches this service.
    pub fn from_env(name: &'static str, port: u16) -> Result<Self> {
        let addr: SocketAddr = std::env::var("PLUGIN_ADDR").unwrap_or_else(|_| format!("127.0.0.1:{port}")).parse().context("PLUGIN_ADDR must be ip:port")?;
        let mut public_url = std::env::var("PLUGIN_PUBLIC_URL").unwrap_or_else(|_| format!("http://{addr}/"));
        if !public_url.ends_with('/') {
            public_url.push('/');
        }
        let pacs = std::env::var("PACS_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into()).trim_end_matches('/').to_string();
        for (what, u) in [("PLUGIN_PUBLIC_URL", &public_url), ("PACS_URL", &pacs)] {
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                bail!("{what} must be http(s)");
            }
        }
        let parsed = reqwest::Url::parse(&public_url).context("PLUGIN_PUBLIC_URL is not a URL")?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            bail!("PLUGIN_PUBLIC_URL must have no query or fragment");
        }
        let base = parsed.path().to_string();
        let upstream = if base == "/" {
            String::new()
        } else {
            let local = if addr.ip().is_unspecified() { SocketAddr::from(([127, 0, 0, 1], addr.port())) } else { addr };
            let u = std::env::var("PLUGIN_UPSTREAM_URL").unwrap_or_else(|_| format!("http://{local}/"));
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                bail!("PLUGIN_UPSTREAM_URL must be http(s)");
            }
            u
        };
        Ok(Self { name, addr, public_url, base, upstream, pacs })
    }

    /// A path of this service as the browser sees it: `path("login")` is `/login`, or `/plugins/ohif/login` behind the proxy.
    pub fn path(&self, p: &str) -> String {
        format!("{}{}", self.base, p.trim_start_matches('/'))
    }

    /// Origin the browser uses. Behind the proxy it is the configured public URL's (the request reaches this service
    /// from the proxy); at the root it comes from the request, as a reverse proxy in front may terminate TLS.
    pub fn origin(&self, headers: &HeaderMap) -> String {
        if self.base == "/" {
            return origin(headers);
        }
        let end = self.public_url.len() - self.base.len();
        self.public_url[..end].to_string()
    }

    fn secure(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

/// A directory that must hold an `index.html` (a viewer build).
pub fn site_dir(var: &str, default: &str) -> Result<PathBuf> {
    let dir = PathBuf::from(std::env::var(var).unwrap_or_else(|_| default.into()));
    if !dir.join("index.html").is_file() {
        bail!("{var}={} has no index.html", dir.display());
    }
    Ok(dir)
}

// ---- sessions ---------------------------------------------------------------------------------------

/// Server-side sessions behind an `HttpOnly` cookie. Lost on restart: the user signs in again.
pub struct Sessions<T> {
    cookie: String,
    secure: bool,
    ttl: Duration,
    map: Mutex<HashMap<String, (T, Instant)>>,
}

/// 244 random bits from the OS generator.
pub fn random_id() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

fn cookie_of<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

impl<T: Clone> Sessions<T> {
    /// Cookies ignore the port, so every service on one host needs its own cookie name.
    pub fn new(cookie: String, secure: bool, ttl: Duration) -> Self {
        Self { cookie, secure, ttl, map: Mutex::new(HashMap::new()) }
    }

    fn set_cookie(&self, id: &str, max_age: u64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!("{}={id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}", self.cookie)).expect("cookie is ascii")
    }

    /// Start a session; the value goes into `Set-Cookie`.
    pub fn open(&self, value: T) -> HeaderValue {
        let id = random_id();
        let mut map = self.map.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, (_, until)| *until > now);
        map.insert(id.clone(), (value, now + self.ttl));
        self.set_cookie(&id, self.ttl.as_secs())
    }

    pub fn get(&self, headers: &HeaderMap) -> Option<T> {
        let id = cookie_of(headers, &self.cookie)?;
        let map = self.map.lock().unwrap();
        map.get(id).filter(|(_, until)| *until > Instant::now()).map(|(v, _)| v.clone())
    }

    /// End the session; the value goes into `Set-Cookie`.
    pub fn close(&self, headers: &HeaderMap) -> HeaderValue {
        if let Some(id) = cookie_of(headers, &self.cookie) {
            self.map.lock().unwrap().remove(id);
        }
        self.set_cookie("", 0)
    }

    /// Drop every session `f` selects (a revoked share, for instance).
    pub fn drop_where(&self, f: impl Fn(&T) -> bool) {
        self.map.lock().unwrap().retain(|_, (v, _)| !f(v));
    }
}

// ---- the gateway and the staff session ---------------------------------------------------------------

pub struct Gateway {
    pub cfg: Cfg,
    pub http: reqwest::Client,
    staff: Sessions<Staff>,
}

pub type Shared = Arc<Gateway>;

/// A signed-in PACS user: their own token, relayed upstream, never sent to the browser.
#[derive(Clone)]
pub struct Staff {
    pub token: String,
    pub username: String,
    pub role: String,
}

impl Staff {
    /// Roles that may hand patient data to someone outside the PACS.
    pub fn may_share(&self) -> bool {
        matches!(self.role.as_str(), "admin" | "clinician")
    }
}

impl Gateway {
    pub fn new(cfg: Cfg) -> Result<Shared> {
        let http = reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).build()?;
        let staff = Sessions::new(format!("pp_{}", cfg.name.replace('-', "_")), cfg.secure(), Duration::from_secs(12 * 3600));
        Ok(Arc::new(Self { cfg, http, staff }))
    }

    /// Who a token belongs to, as the PACS says.
    pub async fn whoami(&self, token: &str) -> Result<Staff> {
        let me = self.get_json(token, "/api/me").await?;
        let text = |k: &str| me.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Ok(Staff { token: token.to_string(), username: text("username"), role: text("role") })
    }

    pub async fn get_json(&self, token: &str, path: &str) -> Result<Value> {
        let r = self.http.get(format!("{}{path}", self.cfg.pacs)).bearer_auth(token).timeout(Duration::from_secs(30)).send().await?;
        if !r.status().is_success() {
            bail!("PACS answered {} to {path}", r.status());
        }
        Ok(r.json().await?)
    }

    /// SOP Instance UIDs of a study, in series and instance order.
    pub async fn instances(&self, token: &str, study: &str) -> Result<Vec<String>> {
        let v = self.get_json(token, &format!("/api/studies/{study}/instances")).await?;
        let rows = v.as_array().ok_or_else(|| anyhow!("unexpected instance list"))?;
        Ok(rows.iter().filter_map(|r| r.get("sop_uid").and_then(Value::as_str)).filter(|u| uid_ok(u)).map(str::to_string).collect())
    }

    /// One instance as stored (Part 10, no transcoding).
    pub async fn fetch_dicom(&self, token: &str, sop_uid: &str) -> Result<Vec<u8>> {
        let url = format!("{}/wado?requestType=WADO&objectUID={sop_uid}&contentType=application/dicom&transferSyntax=*", self.cfg.pacs);
        let r = self.http.get(url).bearer_auth(token).timeout(Duration::from_secs(120)).send().await?;
        if !r.status().is_success() {
            bail!("PACS answered {} for instance {sop_uid}", r.status());
        }
        Ok(r.bytes().await?.to_vec())
    }
}

/// A DICOM UID, and nothing that could alter a URL or a file name.
pub fn uid_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn wants_html(parts: &Parts) -> bool {
    parts.method == Method::GET && parts.headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| a.contains("text/html"))
}

fn to_login(gw: &Gateway, parts: &Parts) -> Response {
    let login = gw.cfg.path("login");
    if !wants_html(parts) {
        return (StatusCode::UNAUTHORIZED, format!("sign in at {login}")).into_response();
    }
    let next = gw.cfg.path(parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
    Redirect::to(&format!("{login}?next={}", pct(&next))).into_response()
}

/// Handlers take `Staff` as an argument: without a session a page goes to `/login`, anything else gets 401.
impl<S> FromRequestParts<S> for Staff
where
    Shared: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let gw = Shared::from_ref(state);
        gw.staff.get(&parts.headers).ok_or_else(|| to_login(&gw, parts))
    }
}

/// Middleware for routes that take no `Staff` argument (static files).
pub async fn require_staff(State(gw): State<Shared>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    if gw.staff.get(&parts.headers).is_none() {
        return to_login(&gw, &parts);
    }
    next.run(Request::from_parts(parts, body)).await
}

// ---- pages --------------------------------------------------------------------------------------------

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

const CSS: &str = "*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,sans-serif;background:#0f1418;color:#e6edf3}\
main{max-width:720px;margin:0 auto;padding:32px 20px}h1{font-size:22px;margin:0 0 4px}p{margin:8px 0}.muted{color:#9aa7b2;font-size:14px}\
.card{background:#172027;border:1px solid #26333d;border-radius:10px;padding:20px;margin-top:16px}\
label{display:block;font-size:14px;color:#9aa7b2;margin:12px 0 4px}input,select{width:100%;padding:10px;border-radius:8px;border:1px solid #33434f;background:#0f1418;color:inherit;font:inherit}\
button,.btn{display:inline-block;margin-top:16px;padding:10px 18px;border-radius:8px;border:0;background:#3fb6a8;color:#06201c;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}\
.btn.ghost,button.ghost{background:transparent;color:#e6edf3;border:1px solid #33434f}.err{color:#ff8a80}a{color:#6fd3c6}\
table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:8px 6px;border-bottom:1px solid #26333d}code{font-size:13px;word-break:break-all}";

/// A complete HTML page. `body` is trusted markup: escape every value with [`esc`].
pub fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"referrer\" content=\"no-referrer\"><title>{}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>",
        esc(title)
    ))
}

pub fn error_page(status: StatusCode, message: &str) -> Response {
    (status, page("Error", &format!("<h1>No se pudo completar</h1><p class=\"err\">{}</p>", esc(message)))).into_response()
}

/// Only a path on this service: never `//host` or a scheme. `home` when there is none.
fn safe_next<'a>(next: Option<&'a str>, home: &'a str) -> &'a str {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.starts_with("/\\") => n,
        _ => home,
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
}

fn login_form(gw: &Gateway, next: &str, error: &str) -> Html<String> {
    let err = if error.is_empty() { String::new() } else { format!("<p class=\"err\">{}</p>", esc(error)) };
    page(
        "Iniciar sesión",
        &format!(
            "<h1>{}</h1><p class=\"muted\">Este servicio trabaja con tus permisos en octoPACS. Pega tu token de API una vez; se guarda solo en este servidor mientras dure la sesión.</p>\
             <form class=\"card\" method=\"post\" action=\"{}\">{err}<input type=\"hidden\" name=\"next\" value=\"{}\">\
             <label for=\"t\">Token de API de octoPACS</label><input id=\"t\" name=\"token\" type=\"password\" autocomplete=\"off\" required autofocus>\
             <button type=\"submit\">Entrar</button></form>",
            esc(gw.cfg.name),
            esc(&gw.cfg.path("login")),
            esc(next)
        ),
    )
}

async fn login_page(State(gw): State<Shared>, Query(q): Query<LoginQuery>) -> Html<String> {
    login_form(&gw, safe_next(q.next.as_deref(), &gw.cfg.base), "")
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
    next: Option<String>,
}

async fn login(State(gw): State<Shared>, Form(f): Form<LoginForm>) -> Response {
    let next = safe_next(f.next.as_deref(), &gw.cfg.base);
    match gw.whoami(f.token.trim()).await {
        Ok(staff) => {
            tracing::info!("{} signed in as {}", staff.username, staff.role);
            ([(header::SET_COOKIE, gw.staff.open(staff))], Redirect::to(next)).into_response()
        }
        Err(e) => {
            tracing::warn!("sign-in refused: {e}");
            (StatusCode::UNAUTHORIZED, login_form(&gw, next, "octoPACS no aceptó ese token.")).into_response()
        }
    }
}

async fn logout(State(gw): State<Shared>, headers: HeaderMap) -> Response {
    ([(header::SET_COOKIE, gw.staff.close(&headers))], Redirect::to(&gw.cfg.path("login"))).into_response()
}

/// `/login`, `/logout` and `/healthz`, for any state that holds the gateway.
pub fn staff_routes<S>() -> Router<S>
where
    Shared: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/login", get(login_page).post(login))
        .route("/logout", get(logout))
        .route("/healthz", get(|| async { Json(json!({ "ok": true })) }))
}

// ---- DICOMweb relay -----------------------------------------------------------------------------------

/// A Host header is echoed upstream so the PACS builds its absolute URLs for this origin: host[:port] only.
fn host_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 255 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

const RELAY_REQUEST: &[header::HeaderName] = &[header::ACCEPT, header::RANGE, header::IF_NONE_MATCH];
const RELAY_RESPONSE: &[header::HeaderName] = &[header::CONTENT_TYPE, header::CONTENT_LENGTH, header::CONTENT_RANGE, header::ETAG, header::CACHE_CONTROL, header::WARNING];

/// Relay one read-only request to the PACS with `token`. `path_and_query` is the upstream path (`/dicomweb/...`).
/// The browser's origin and this service's base path go along (`Host`, `X-Forwarded-Proto`, `X-Forwarded-Prefix`), so
/// `BulkDataURI` and `RetrieveURL` in the answer point back at this service.
pub async fn relay(gw: &Gateway, token: &str, method: &Method, path_and_query: &str, headers: &HeaderMap) -> Response {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return (StatusCode::METHOD_NOT_ALLOWED, "read only").into_response();
    }
    let mut req = gw.http.request(method.clone(), format!("{}{path_and_query}", gw.cfg.pacs)).bearer_auth(token);
    for name in RELAY_REQUEST {
        for v in headers.get_all(name) {
            req = req.header(name, v);
        }
    }
    let origin = gw.cfg.origin(headers);
    if let Some((proto, host)) = origin.split_once("://").filter(|(_, h)| host_ok(h)) {
        req = req.header(header::HOST, host).header("x-forwarded-proto", proto);
    }
    // Always sent, even empty: it tells octoPACS the links must lead back to this relay, not to its own public URL.
    req = req.header("x-forwarded-prefix", gw.cfg.base.trim_end_matches('/'));
    match req.send().await {
        Ok(up) => {
            let mut out = Response::builder().status(up.status());
            for name in RELAY_RESPONSE {
                if let Some(v) = up.headers().get(name) {
                    out = out.header(name, v);
                }
            }
            out.body(Body::from_stream(up.bytes_stream())).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            tracing::warn!("PACS unreachable: {e}");
            (StatusCode::BAD_GATEWAY, "PACS unreachable").into_response()
        }
    }
}

async fn staff_dicomweb(State(gw): State<Shared>, staff: Staff, req: Request) -> Response {
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    relay(&gw, &staff.token, req.method(), pq, req.headers()).await
}

/// `/dicomweb/...` relayed with the signed-in user's own token.
pub fn dicomweb_routes<S>() -> Router<S>
where
    Shared: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    Router::new().route("/dicomweb/{*rest}", get(staff_dicomweb))
}

/// Origin the browser used to reach this service (a reverse proxy may terminate TLS in front).
pub fn origin(headers: &HeaderMap) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).filter(|v| host_ok(v)).unwrap_or("localhost");
    let proto = match headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) {
        Some("https") => "https",
        _ => "http",
    };
    format!("{proto}://{host}")
}

/// `app-config.js` for an OHIF build served by this crate: one DICOMweb source, the relay on this same origin.
pub async fn ohif_config(State(gw): State<Shared>) -> Response {
    let base = gw.cfg.base.trim_end_matches('/');
    let router = if base.is_empty() { "null".to_string() } else { format!("'{base}'") };
    let js = OHIF_CONFIG.replace("__ROUTER__", &router).replace("/__BASE__dicomweb", &format!("{base}/dicomweb"));
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], js).into_response()
}

const OHIF_CONFIG: &str = r#"window.config = {
  routerBasename: __ROUTER__,
  extensions: [],
  modes: [],
  showStudyList: true,
  defaultDataSourceName: 'dicomweb',
  dataSources: [{
    namespace: '@ohif/extension-default.dataSourcesModule.dicomweb',
    sourceName: 'dicomweb',
    configuration: {
      friendlyName: 'octoPACS',
      name: 'octopacs',
      qidoRoot: window.location.origin + '/__BASE__dicomweb',
      wadoRoot: window.location.origin + '/__BASE__dicomweb',
      wadoUriRoot: window.location.origin + '/__BASE__dicomweb/wado',
      qidoSupportsIncludeField: false,
      imageRendering: 'wadors',
      thumbnailRendering: 'wadors',
      enableStudyLazyLoad: true,
      supportsFuzzyMatching: false,
      supportsWildcard: true,
      supportsReject: false,
      singlepart: 'bulkdata,video,pdf',
      omitQuotationForMultipartRequest: true,
    },
  }],
};
"#;

// ---- static sites ----------------------------------------------------------------------------------------

/// A built single-page viewer: files from `dir`, unknown paths fall back to `index.html` (client-side routes).
pub fn site(dir: &Path) -> ServeDir<ServeFile> {
    ServeDir::new(dir).append_index_html_on_directories(true).fallback(ServeFile::new(dir.join("index.html")))
}

/// What a webpack build made for `/` writes as its public path; chunks, CSS and workers load from there.
const WEBPACK_ROOT: &str = "__webpack_require__.p = \"/\"";

/// The scripts and stylesheets of a webpack build made for `/`, moved under `base`: `(route, rewritten file)` for each
/// script that holds [`WEBPACK_ROOT`] and each stylesheet with a root-absolute `url(/…)` (fonts, images). Nothing at the
/// root, or for builds with relative paths (Vite).
pub fn rebase_bundles(dir: &Path, base: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    if base == "/" {
        return Ok(out);
    }
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d)? {
            let p = e?.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
                if ext != "js" && ext != "css" {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                let new = if ext == "js" {
                    text.replace(WEBPACK_ROOT, &format!("__webpack_require__.p = \"{base}\""))
                } else {
                    rebase_css(&text, base)
                };
                if new != text {
                    let rel = p.strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
                    out.push((format!("/{rel}"), new.into_bytes()));
                }
            }
        }
    }
    Ok(out)
}

/// `url(/x)` (also quoted) becomes `url(<base>x)`; `url(//host/…)` is another origin and stays.
fn rebase_css(css: &str, base: &str) -> String {
    let mut out = css.to_string();
    for q in ["", "\"", "'"] {
        let from = format!("url({q}/");
        let mut s = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(&from) {
            let after = &rest[i + from.len()..];
            s.push_str(&rest[..i]);
            if after.starts_with('/') {
                s.push_str(&from);
            } else {
                s.push_str(&format!("url({q}{base}"));
            }
            rest = after;
        }
        s.push_str(rest);
        out = s;
    }
    out
}

/// `index.html` of a build made for `/`, moved under `base`: root-absolute `src` and `href` and OHIF's
/// `window.PUBLIC_URL` get the prefix. Protocol-relative `//host` URLs are left alone.
pub fn rebase_html(html: &str, base: &str) -> String {
    if base == "/" {
        return html.to_string();
    }
    let mut out = html.replace("PUBLIC_URL=\"/\"", &format!("PUBLIC_URL=\"{base}\""));
    for attr in ["src=\"", "href=\""] {
        let mut done = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(attr) {
            let (head, tail) = rest.split_at(i + attr.len());
            done.push_str(head);
            if tail.starts_with('/') && !tail.starts_with("//") {
                done.push_str(base);
                rest = &tail[1..];
            } else {
                rest = tail;
            }
        }
        done.push_str(rest);
        out = done;
    }
    out
}

// ---- ZIP of a study ----------------------------------------------------------------------------------------

pub struct StudyZip {
    /// Anonymous temp file (deleted on close), rewound.
    pub file: tokio::fs::File,
    pub len: u64,
    pub written: usize,
    pub skipped: usize,
}

/// Every instance of a study as a ZIP. `transform` returns the bytes to store, or `None` to leave the instance out.
/// `readme(written, skipped)` adds a `README.txt` that travels with the files.
pub async fn zip_study(
    gw: &Gateway,
    token: &str,
    study: &str,
    transform: impl Fn(Vec<u8>) -> Result<Option<Vec<u8>>> + Send + Sync,
    readme: Option<&(dyn Fn(usize, usize) -> String + Sync)>,
) -> Result<StudyZip> {
    let uids = gw.instances(token, study).await?;
    if uids.is_empty() {
        bail!("the study has no instances you can read");
    }
    // shortcut: the whole ZIP is built on disk before the first byte is sent and there is no size cap; stream it
    // (and bound concurrent downloads) once studies of several GB are downloaded routinely.
    // Fast deflate: uncompressed CT/MR shrink 2-3x, already-compressed pixel data costs little.
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).compression_level(Some(1));
    let mut zw = zip::ZipWriter::new(tempfile::tempfile()?);
    let (mut written, mut skipped) = (0usize, 0usize);
    for uid in &uids {
        let Some(bytes) = transform(gw.fetch_dicom(token, uid).await?).with_context(|| format!("instance {uid}"))? else {
            skipped += 1;
            continue;
        };
        written += 1;
        // One instance at a time keeps memory flat; the write is a blocking call on a multi-thread runtime.
        tokio::task::block_in_place(|| -> Result<()> {
            zw.start_file(format!("IMG{written:05}.dcm"), opts)?;
            zw.write_all(&bytes)?;
            Ok(())
        })?;
    }
    if written == 0 {
        bail!("no instance of the study could be included");
    }
    let file = tokio::task::block_in_place(|| -> Result<std::fs::File> {
        if let Some(text) = readme {
            zw.start_file("README.txt", opts)?;
            zw.write_all(text(written, skipped).as_bytes())?;
        }
        Ok(zw.finish()?)
    })?;
    let mut file = tokio::fs::File::from_std(file);
    let len = file.metadata().await?.len();
    tokio::io::AsyncSeekExt::rewind(&mut file).await?;
    Ok(StudyZip { file, len, written, skipped })
}

/// Send a ZIP built by [`zip_study`] as a download. `stem` must be safe for a header (use a UID).
pub fn zip_response(file: tokio::fs::File, len: u64, stem: &str) -> Response {
    let stem: String = stem.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).collect();
    (
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{stem}.zip\"")),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(file)),
    )
        .into_response()
}

// ---- manifest and serving ------------------------------------------------------------------------------------

/// The manifest octoPACS installs (console -> Plugins -> manifest URL): one button per study that opens
/// `<base_url><action_path>`. `base_url` defaults to this service's public URL and stays editable in the console.
pub fn manifest(cfg: &Cfg, description: &str, label: &str, action_path: &str) -> Value {
    json!({
        "name": cfg.name,
        "version": env!("CARGO_PKG_VERSION"),
        "description": description,
        "settings": [{
            "key": "base_url", "label": "Dirección del servicio", "type": "url", "default": cfg.public_url,
            "help": "Dirección con la que el navegador llega a este plugin. Termina en /."
        }],
        "actions": [{ "id": "open", "label": label, "url": format!("{{setting.base_url|raw}}{action_path}"), "target": "_blank" }],
        "upstream": cfg.upstream,
    })
}

pub fn init_logs() {
    tracing_subscriber::fmt().with_target(false).init();
}

/// Serve `app` plus `/plugin.json`. With `OCTOPACS_REGISTER_TOKEN` or `OCTOPACS_REGISTER_TOKEN_FILE`, the service
/// also registers itself in octoPACS (retrying until the PACS answers), so nobody has to paste its manifest URL.
pub async fn serve(gw: &Shared, manifest: Value, app: Router) -> Result<()> {
    let cfg = &gw.cfg;
    if let Some(token) = register_token()? {
        tokio::spawn(register(gw.clone(), token, manifest.clone()));
    }
    let app = app.route("/plugin.json", get(move || async move { Json(manifest) }));
    let listener = tokio::net::TcpListener::bind(cfg.addr).await.with_context(|| format!("cannot listen on {}", cfg.addr))?;
    tracing::info!("{} on {} (public {}), PACS {}; manifest at {}plugin.json", cfg.name, cfg.addr, cfg.public_url, cfg.pacs, cfg.public_url);
    axum::serve(listener, app).await?;
    Ok(())
}

fn register_token() -> Result<Option<String>> {
    if let Some(t) = std::env::var("OCTOPACS_REGISTER_TOKEN").ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
        return Ok(Some(t));
    }
    match std::env::var("OCTOPACS_REGISTER_TOKEN_FILE") {
        Ok(f) if !f.is_empty() => {
            let t = std::fs::read_to_string(&f).with_context(|| format!("OCTOPACS_REGISTER_TOKEN_FILE={f}"))?.trim().to_string();
            if t.is_empty() {
                bail!("OCTOPACS_REGISTER_TOKEN_FILE={f} is empty");
            }
            Ok(Some(t))
        }
        _ => Ok(None),
    }
}

/// POST the manifest to `/api/plugins/register` until octoPACS takes it. A refusal (4xx) is final: it is logged.
async fn register(gw: Shared, token: String, manifest: Value) {
    let url = format!("{}/api/plugins/register", gw.cfg.pacs);
    let mut wait = 2;
    loop {
        match gw.http.post(&url).bearer_auth(&token).json(&manifest).timeout(Duration::from_secs(30)).send().await {
            Ok(r) if r.status().is_success() => {
                tracing::info!("registered in octoPACS ({url})");
                return;
            }
            Ok(r) if r.status().is_client_error() => {
                let status = r.status();
                tracing::error!("octoPACS refused the registration: {status} {}", r.text().await.unwrap_or_default());
                return;
            }
            Ok(r) => tracing::warn!("octoPACS answered {} to the registration; retrying in {wait} s", r.status()),
            Err(e) => tracing::warn!("octoPACS unreachable for the registration ({e}); retrying in {wait} s"),
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(60);
    }
}

fn index_page<S: Clone + Send + Sync + 'static>(index: Arc<str>) -> axum::routing::MethodRouter<S> {
    get(move || {
        let index = index.clone();
        async move { ([(header::CACHE_CONTROL, "no-cache")], Html(index.to_string())) }
    })
}

/// A whole viewer plugin: sign-in, same-origin DICOMweb, the built viewer behind the session, a public manifest.
pub async fn serve_viewer(gw: Shared, dir: PathBuf, manifest: Value, extra: Router<Shared>) -> Result<()> {
    // The build's index.html, moved under the base path when the plugin proxy serves it (the files themselves are not).
    let index: Arc<str> = rebase_html(&std::fs::read_to_string(dir.join("index.html"))?, &gw.cfg.base).into();
    let files = ServeDir::new(&dir).append_index_html_on_directories(false).fallback(index_page::<()>(index.clone()));
    let mut rebased = Router::new();
    for (path, body) in rebase_bundles(&dir, &gw.cfg.base)? {
        let body: Arc<[u8]> = body.into();
        let mime = if path.ends_with(".css") { "text/css; charset=utf-8" } else { "text/javascript; charset=utf-8" };
        rebased = rebased.route(&path, get(move || {
            let body = body.clone();
            // Revalidated: the same file name holds another path when PLUGIN_PUBLIC_URL changes.
            async move { ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "no-cache")], body.to_vec()) }
        }));
    }
    let guarded = Router::new()
        .merge(extra)
        .merge(rebased)
        .merge(dicomweb_routes())
        .route("/", index_page(index.clone()))
        .route("/index.html", index_page(index))
        .fallback_service(files)
        .layer(from_fn_with_state(gw.clone(), require_staff));
    let app = Router::new().merge(staff_routes()).merge(guarded).with_state(gw.clone());
    serve(&gw, manifest, app).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_for_the_root_moves_under_the_proxy_path() {
        let html = r#"<script>window.PUBLIC_URL="/"</script><script src="/app.js"></script><link href="/a.css"><img src="//cdn.example/x.png"><a href="./rel">"#;
        assert_eq!(rebase_html(html, "/"), html);
        assert_eq!(
            rebase_html(html, "/plugins/ohif/"),
            r#"<script>window.PUBLIC_URL="/plugins/ohif/"</script><script src="/plugins/ohif/app.js"></script><link href="/plugins/ohif/a.css"><img src="//cdn.example/x.png"><a href="./rel">"#
        );
    }

    #[test]
    fn webpack_bundles_load_their_chunks_under_the_proxy_path() {
        let dir = std::env::temp_dir().join(format!("gw-rebase-{}", random_id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("app.js"), "a;__webpack_require__.p = \"/\";b").unwrap();
        std::fs::write(dir.join("sub/w.js"), "__webpack_require__.p = \"/\"").unwrap();
        std::fs::write(dir.join("vite.js"), "import('./x.js')").unwrap();
        std::fs::write(dir.join("app.css"), "a{src:url(/f.woff2)}b{src:url('/g.png')}c{src:url(//cdn/x)}d{src:url(./h)}").unwrap();
        std::fs::write(dir.join("plain.css"), "a{color:red}").unwrap();
        assert!(rebase_bundles(&dir, "/").unwrap().is_empty());
        let mut got = rebase_bundles(&dir, "/plugins/ohif/").unwrap();
        got.sort();
        assert_eq!(got, vec![
            ("/app.css".to_string(), b"a{src:url(/plugins/ohif/f.woff2)}b{src:url('/plugins/ohif/g.png')}c{src:url(//cdn/x)}d{src:url(./h)}".to_vec()),
            ("/app.js".to_string(), b"a;__webpack_require__.p = \"/plugins/ohif/\";b".to_vec()),
            ("/sub/w.js".to_string(), b"__webpack_require__.p = \"/plugins/ohif/\"".to_vec()),
        ]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paths_and_origin_follow_the_public_url() {
        let cfg = |public: &str, base: &str| Cfg { name: "ohif", addr: "127.0.0.1:1".parse().unwrap(), public_url: public.into(), base: base.into(), upstream: String::new(), pacs: String::new() };
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:18101"));
        let proxied = cfg("https://pacs.example:8443/plugins/ohif/", "/plugins/ohif/");
        assert_eq!((proxied.path("login"), proxied.path("/viewer?x=1"), proxied.origin(&h)), ("/plugins/ohif/login".into(), "/plugins/ohif/viewer?x=1".into(), "https://pacs.example:8443".into()));
        let root = cfg("http://127.0.0.1:18101/", "/");
        assert_eq!((root.path("login"), root.origin(&h)), ("/login".into(), "http://127.0.0.1:18101".into()));
    }

    #[test]
    fn uids_and_redirect_targets_are_checked() {
        assert!(uid_ok("1.2.840.10008.1.2") && !uid_ok("") && !uid_ok("1.2/../x") && !uid_ok("1.2&a=b") && !uid_ok(&"1".repeat(65)));
        assert_eq!(safe_next(Some("/viewer?StudyInstanceUIDs=1.2"), "/"), "/viewer?StudyInstanceUIDs=1.2");
        for bad in [Some("//evil.example"), Some("https://evil.example"), Some("/\\evil"), None] {
            assert_eq!(safe_next(bad, "/plugins/ohif/"), "/plugins/ohif/");
        }
        assert!(host_ok("pacs.local:8080") && !host_ok("a b") && !host_ok("x\ny"));
    }

    #[test]
    fn sessions_expire_and_close() {
        let s: Sessions<u8> = Sessions::new("pp_t".into(), false, Duration::from_secs(60));
        let set = s.open(7);
        let id = set.to_str().unwrap().split(';').next().unwrap().to_string();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, format!("other=1; {id}").parse().unwrap());
        assert_eq!(s.get(&h), Some(7));
        s.close(&h);
        assert_eq!(s.get(&h), None);
        let gone: Sessions<u8> = Sessions::new("pp_t".into(), false, Duration::ZERO);
        let set = gone.open(1);
        h.insert(header::COOKIE, set.to_str().unwrap().split(';').next().unwrap().parse().unwrap());
        assert_eq!(gone.get(&h), None);
    }
}
