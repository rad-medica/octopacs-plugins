//! `results-broker`: hands a study to someone outside the PACS (the patient, a referring physician) through a link.
//!
//! * Staff (clinician or admin, signed in with their own token) create a link for one study: it expires, can be
//!   revoked and may ask for an access code.
//! * Whoever opens the link gets a small page with a viewer and a ZIP download. They never see a PACS token: the
//!   broker relays DICOMweb with its own read-only credential, and every relayed path is pinned to the study, series
//!   and instances of that one link.
//! * Link tokens are stored hashed; a leaked `shares.json` opens nothing.

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{FromRef, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, map_response, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use chrono::{DateTime, Duration, Utc};
use gateway::{error_page, esc, manifest, page, relay, staff_routes, uid_ok, zip_response, zip_study, Cfg, Gateway, Sessions, Shared, Staff};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Wrong access codes before a link locks itself.
const MAX_FAILED: u32 = 5;

#[derive(Clone, Serialize, Deserialize)]
struct Share {
    /// Public handle, for the staff list and the logs. Opens nothing.
    id: String,
    /// SHA-256 of the link token.
    hash: String,
    study: String,
    created_by: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    #[serde(default)]
    pin_hash: Option<String>,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    failed: u32,
    #[serde(default)]
    hits: u64,
    #[serde(default)]
    last_access: Option<DateTime<Utc>>,
}

impl Share {
    fn status(&self, now: DateTime<Utc>) -> &'static str {
        if self.revoked {
            "revocado"
        } else if self.failed >= MAX_FAILED {
            "bloqueado"
        } else if now >= self.expires_at {
            "caducado"
        } else {
            "activo"
        }
    }

    fn live(&self, now: DateTime<Utc>) -> bool {
        self.status(now) == "activo"
    }
}

/// What one link may read: its study, and the series and instances that belong to it. octoPACS resolves series and
/// instance paths by their own UID alone, so the study segment is not enough to pin a request.
struct Scope {
    share: String,
    study: String,
    series: HashSet<String>,
    sops: HashSet<String>,
}

/// Query parameters a visitor may send. Anything else is dropped: octoPACS lets a `StudyInstanceUID` (or any other
/// attribute) in the query widen a search past the study in the path.
const QUERY_OK: &[&str] = &["includefield", "limit", "offset", "fuzzymatching", "accept", "window", "viewport", "quality"];

fn safe_query(query: Option<&str>) -> String {
    query
        .unwrap_or("")
        .split('&')
        .filter(|kv| QUERY_OK.contains(&kv.split('=').next().unwrap_or("").to_ascii_lowercase().as_str()))
        .map(|kv| format!("&{kv}"))
        .collect()
}

/// The upstream path for a relayed request, or `None` when it reaches outside the link's study.
fn scoped(path: &str, query: Option<&str>, sc: &Scope) -> Option<String> {
    if path.contains('%') || path.contains("..") || path.contains('\\') || path.contains("//") {
        return None;
    }
    let rest = path.strip_prefix("/dicomweb/studies")?;
    if rest.is_empty() {
        // Study search: the client's filters are dropped and the study is forced.
        return Some(format!("/dicomweb/studies?StudyInstanceUID={}{}", sc.study, safe_query(query)));
    }
    let segs: Vec<&str> = rest.strip_prefix('/')?.split('/').collect();
    if segs[0] != sc.study {
        return None;
    }
    let mut i = 1;
    while i < segs.len() {
        let allowed = match segs[i] {
            "series" => Some(&sc.series),
            "instances" => Some(&sc.sops),
            _ => None,
        };
        match (allowed, segs.get(i + 1)) {
            (Some(set), Some(uid)) => {
                if !set.contains(*uid) {
                    return None;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    let q = safe_query(query);
    Some(if q.is_empty() { path.to_string() } else { format!("{path}?{}", &q[1..]) })
}

fn sha(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn pin_hash(share_id: &str, pin: &str) -> String {
    sha(&format!("{share_id}\0{}", pin.trim()))
}

struct Broker {
    gw: Shared,
    /// Read-only PACS credential of the broker itself. Never leaves this process.
    token: String,
    file: PathBuf,
    shares: Mutex<Vec<Share>>,
    visitors: Sessions<Arc<Scope>>,
    /// Optional OHIF build offered as "advanced viewer".
    viewer: Option<PathBuf>,
    max_days: i64,
}

/// Router state. A local type, so the gateway's `Shared` can be taken out of it (`FromRef`).
#[derive(Clone)]
struct App(Arc<Broker>);

impl std::ops::Deref for App {
    type Target = Broker;
    fn deref(&self) -> &Broker {
        &self.0
    }
}

impl FromRef<App> for Shared {
    fn from_ref(app: &App) -> Shared {
        app.gw.clone()
    }
}

impl Broker {
    /// Persist the list (temp file + rename, so a crash never leaves half a file). Call with the lock held.
    fn save(&self, shares: &[Share]) -> Result<()> {
        let tmp = self.file.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(shares)?)?;
        std::fs::rename(&tmp, &self.file)?;
        Ok(())
    }

    /// Change one share and persist. Returns the updated copy.
    fn update(&self, id: &str, f: impl FnOnce(&mut Share)) -> Option<Share> {
        let mut shares = self.shares.lock().unwrap();
        let s = shares.iter_mut().find(|s| s.id == id)?;
        f(s);
        let out = s.clone();
        if let Err(e) = self.save(&shares) {
            tracing::error!("cannot persist shares: {e:#}");
        }
        Some(out)
    }

    fn by_token(&self, token: &str) -> Option<Share> {
        let hash = sha(token);
        self.shares.lock().unwrap().iter().find(|s| s.hash == hash && s.live(Utc::now())).cloned()
    }

    async fn scope_of(&self, share: &Share) -> Result<Scope> {
        let rows = self.gw.get_json(&self.token, &format!("/dicomweb/studies/{}/instances", share.study)).await?;
        let uid = |r: &Value, tag: &str| r.get(tag).and_then(|e| e.get("Value")).and_then(|v| v.get(0)).and_then(Value::as_str).map(str::to_string);
        let (mut series, mut sops) = (HashSet::new(), HashSet::new());
        for r in rows.as_array().map(Vec::as_slice).unwrap_or_default() {
            series.extend(uid(r, "0020000E"));
            sops.extend(uid(r, "00080018"));
        }
        if sops.is_empty() {
            bail!("the broker's PACS user cannot read study {}", share.study);
        }
        Ok(Scope { share: share.id.clone(), study: share.study.clone(), series, sops })
    }
}

/// A visitor who opened a link that is still live.
struct Visitor(Arc<Scope>);

impl FromRequestParts<App> for Visitor {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Response> {
        let scope = app.visitors.get(&parts.headers);
        let live = scope.as_ref().is_some_and(|sc| app.shares.lock().unwrap().iter().any(|s| s.id == sc.share && s.live(Utc::now())));
        match scope {
            Some(sc) if live => Ok(Visitor(sc)),
            _ => Err(error_page(StatusCode::UNAUTHORIZED, "El enlace ya no está disponible. Pide uno nuevo al centro que te lo entregó.")),
        }
    }
}

async fn require_visitor(State(app): State<App>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    match Visitor::from_request_parts(&mut parts, &app).await {
        Ok(_) => next.run(Request::from_parts(parts, body)).await,
        Err(r) => r,
    }
}

// ---- staff side ------------------------------------------------------------------------------------------

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn when(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn study_card(study: &Value) -> String {
    format!(
        "<p><b>{}</b> · {}</p><p class=\"muted\">{} · {} · {}</p>",
        esc(text(study, "patient_name")),
        esc(text(study, "patient_id")),
        esc(text(study, "study_date")),
        esc(text(study, "modalities")),
        esc(text(study, "description"))
    )
}

#[derive(Deserialize)]
struct StudyQuery {
    study: String,
}

fn may_share(staff: &Staff) -> Result<(), Response> {
    if staff.may_share() {
        Ok(())
    } else {
        Err(error_page(StatusCode::FORBIDDEN, "Solo los roles clinician y admin pueden entregar estudios fuera del PACS."))
    }
}

/// A form posted by a page of another origin is refused (cookies ignore the port, so `SameSite` is not enough).
fn same_origin(headers: &HeaderMap, cfg: &Cfg) -> bool {
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => cfg.public_url.trim_end_matches('/') == origin,
        None => true,
    }
}

async fn share_page(State(app): State<App>, staff: Staff, Query(q): Query<StudyQuery>) -> Response {
    if let Err(r) = may_share(&staff) {
        return r;
    }
    if !uid_ok(&q.study) {
        return error_page(StatusCode::BAD_REQUEST, "UID de estudio inválido");
    }
    // With the staff user's own token: nobody shares a study they cannot see.
    let study = match app.gw.get_json(&staff.token, &format!("/api/studies/{}", q.study)).await {
        Ok(s) => s,
        Err(e) => return error_page(StatusCode::NOT_FOUND, &format!("{e:#}")),
    };
    let now = Utc::now();
    let rows: String = app
        .shares
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.study == q.study)
        .rev()
        .map(|s| {
            let revoke = if s.live(now) {
                format!("<form method=\"post\" action=\"/revoke\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"ghost\" style=\"margin:0;padding:4px 10px\">Revocar</button></form>", esc(&s.id))
            } else {
                String::new()
            };
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}{}</td><td>{}</td><td>{revoke}</td></tr>",
                esc(&s.id),
                esc(&s.created_by),
                when(s.expires_at),
                s.status(now),
                if s.pin_hash.is_some() { " · con código" } else { "" },
                s.hits
            )
        })
        .collect();
    let days: String = [1, 3, 7, 14, 30].iter().filter(|d| **d <= app.max_days).map(|d| format!("<option value=\"{d}\"{}>{d} día{}</option>", if *d == 7 { " selected" } else { "" }, if *d == 1 { "" } else { "s" })).collect();
    let list = if rows.is_empty() {
        "<p class=\"muted\">Este estudio no tiene enlaces todavía.</p>".to_string()
    } else {
        format!("<table><tr><th>Enlace</th><th>Creado por</th><th>Caduca</th><th>Estado</th><th>Accesos</th><th></th></tr>{rows}</table>")
    };
    page(
        "Entregar resultados",
        &format!(
            "<h1>Entregar resultados</h1><p class=\"muted\">Crea un enlace para que el paciente o su médico vean y descarguen este estudio sin cuenta en el PACS.</p>\
             <div class=\"card\">{}</div>\
             <form class=\"card\" method=\"post\" action=\"/share\"><input type=\"hidden\" name=\"study\" value=\"{}\">\
             <label for=\"d\">El enlace caduca en</label><select id=\"d\" name=\"days\">{days}</select>\
             <label for=\"p\">Código de acceso (opcional, 4 a 12 caracteres)</label><input id=\"p\" name=\"pin\" maxlength=\"12\" autocomplete=\"off\" placeholder=\"p. ej. los 4 últimos dígitos del documento\">\
             <p class=\"muted\">Con código, el enlace solo no basta: entrégalo por otro canal. Tras {MAX_FAILED} intentos fallidos el enlace se bloquea.</p>\
             <button type=\"submit\">Crear enlace</button></form>\
             <div class=\"card\"><h1 style=\"font-size:16px\">Enlaces de este estudio</h1>{list}</div>",
            study_card(&study),
            esc(&q.study)
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
struct NewShare {
    study: String,
    days: i64,
    #[serde(default)]
    pin: String,
}

async fn create_share(State(app): State<App>, staff: Staff, headers: HeaderMap, Form(f): Form<NewShare>) -> Response {
    if let Err(r) = may_share(&staff) {
        return r;
    }
    let pin = f.pin.trim();
    if !same_origin(&headers, &app.gw.cfg) || !uid_ok(&f.study) || !(1..=app.max_days).contains(&f.days) || !(pin.is_empty() || (4..=12).contains(&pin.chars().count())) {
        return error_page(StatusCode::BAD_REQUEST, "Datos inválidos: revisa los días y el código (4 a 12 caracteres).");
    }
    if let Err(e) = app.gw.get_json(&staff.token, &format!("/api/studies/{}", f.study)).await {
        return error_page(StatusCode::NOT_FOUND, &format!("{e:#}"));
    }
    let token = gateway::random_id();
    let now = Utc::now();
    let id = gateway::random_id()[..10].to_string();
    let share = Share {
        hash: sha(&token),
        pin_hash: (!pin.is_empty()).then(|| pin_hash(&id, pin)),
        id,
        study: f.study.clone(),
        created_by: staff.username.clone(),
        created_at: now,
        expires_at: now + Duration::days(f.days),
        revoked: false,
        failed: 0,
        hits: 0,
        last_access: None,
    };
    // Fail now, not when the patient opens it: the broker's own user must be able to read the study.
    if let Err(e) = app.scope_of(&share).await {
        return error_page(StatusCode::BAD_GATEWAY, &format!("{e:#}"));
    }
    {
        let mut shares = app.shares.lock().unwrap();
        shares.push(share.clone());
        if let Err(e) = app.save(&shares) {
            shares.pop();
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, &format!("no se pudo guardar el enlace: {e:#}"));
        }
    }
    tracing::info!("share {} created by {} for study {} until {}", share.id, staff.username, share.study, when(share.expires_at));
    let link = format!("{}r/{token}", app.gw.cfg.public_url);
    page(
        "Enlace creado",
        &format!(
            "<h1>Enlace creado</h1><p class=\"muted\">Cópialo ahora: no se vuelve a mostrar. Caduca el {}.{}</p>\
             <div class=\"card\"><code id=\"l\">{}</code><br><button type=\"button\" onclick=\"navigator.clipboard.writeText(document.getElementById('l').textContent).then(()=>this.textContent='Copiado')\">Copiar enlace</button>\
             <a class=\"btn ghost\" href=\"/share?study={}\">Volver</a></div>",
            when(share.expires_at),
            if share.pin_hash.is_some() { " Entrega el código de acceso por otro canal." } else { "" },
            esc(&link),
            esc(&share.study)
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
struct Revoke {
    id: String,
}

async fn revoke(State(app): State<App>, staff: Staff, headers: HeaderMap, Form(f): Form<Revoke>) -> Response {
    if let Err(r) = may_share(&staff) {
        return r;
    }
    if !same_origin(&headers, &app.gw.cfg) {
        return error_page(StatusCode::BAD_REQUEST, "Origen no permitido.");
    }
    match app.update(&f.id, |s| s.revoked = true) {
        Some(s) => {
            app.visitors.drop_where(|sc| sc.share == s.id);
            tracing::info!("share {} revoked by {}", s.id, staff.username);
            Redirect::to(&format!("/share?study={}", s.study)).into_response()
        }
        None => error_page(StatusCode::NOT_FOUND, "Ese enlace no existe."),
    }
}

// ---- visitor side ------------------------------------------------------------------------------------------

fn not_found() -> Response {
    // One answer for unknown, expired, revoked and locked links: nothing to probe.
    error_page(StatusCode::NOT_FOUND, "Este enlace no es válido o ya caducó. Pide uno nuevo al centro que te lo entregó.")
}

fn pin_form(token: &str, error: &str) -> Response {
    let err = if error.is_empty() { String::new() } else { format!("<p class=\"err\">{}</p>", esc(error)) };
    page(
        "Código de acceso",
        &format!(
            "<h1>Tus resultados</h1><p class=\"muted\">Este enlace está protegido. Escribe el código de acceso que te entregó el centro.</p>\
             <form class=\"card\" method=\"post\" action=\"/r/{}\">{err}<label for=\"p\">Código de acceso</label><input id=\"p\" name=\"pin\" type=\"password\" maxlength=\"12\" autocomplete=\"off\" required autofocus><button type=\"submit\">Entrar</button></form>",
            esc(token)
        ),
    )
    .into_response()
}

async fn enter(app: &App, share: &Share) -> Response {
    let scope = match app.scope_of(share).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("share {}: {e:#}", share.id);
            return error_page(StatusCode::BAD_GATEWAY, "El estudio no está disponible en este momento. Inténtalo más tarde.");
        }
    };
    app.update(&share.id, |s| {
        s.failed = 0;
        s.hits += 1;
        s.last_access = Some(Utc::now());
    });
    tracing::info!("share {} opened (study {})", share.id, share.study);
    ([(header::SET_COOKIE, app.visitors.open(Arc::new(scope)))], Redirect::to("/entrega")).into_response()
}

async fn open_link(State(app): State<App>, Path(token): Path<String>) -> Response {
    match app.by_token(&token) {
        Some(s) if s.pin_hash.is_some() => pin_form(&token, ""),
        Some(s) => enter(&app, &s).await,
        None => not_found(),
    }
}

#[derive(Deserialize)]
struct Pin {
    pin: String,
}

async fn open_with_pin(State(app): State<App>, Path(token): Path<String>, Form(f): Form<Pin>) -> Response {
    let Some(share) = app.by_token(&token) else {
        return not_found();
    };
    if share.pin_hash.as_deref() == Some(pin_hash(&share.id, &f.pin).as_str()) {
        return enter(&app, &share).await;
    }
    let left = app.update(&share.id, |s| s.failed += 1).map_or(0, |s| MAX_FAILED.saturating_sub(s.failed));
    tracing::warn!("share {}: wrong access code ({left} attempts left)", share.id);
    if left == 0 {
        return not_found();
    }
    pin_form(&token, &format!("Código incorrecto. Quedan {left} intentos."))
}

async fn landing(State(app): State<App>, Visitor(sc): Visitor) -> Response {
    let study = app.gw.get_json(&app.token, &format!("/api/studies/{}", sc.study)).await.unwrap_or(Value::Null);
    let advanced = if app.viewer.is_some() { format!(" <a class=\"btn ghost\" href=\"/viewer?StudyInstanceUIDs={}\">Visor avanzado</a>", esc(&sc.study)) } else { String::new() };
    page(
        "Tus resultados",
        &format!(
            "<h1>Tus resultados</h1><div class=\"card\">{}<p class=\"muted\">{} series · {} imágenes</p>\
             <a class=\"btn\" href=\"/visor\">Ver imágenes</a>{advanced} <a class=\"btn ghost\" href=\"/descargar\">Descargar ZIP</a></div>\
             <p class=\"muted\">Las imágenes no reemplazan el informe de tu médico. El ZIP contiene los archivos DICOM originales, con tus datos personales: guárdalo en un lugar seguro. <a href=\"/salir\">Cerrar</a></p>",
            study_card(&study),
            sc.series.len(),
            sc.sops.len()
        ),
    )
    .into_response()
}

async fn light_viewer(Visitor(sc): Visitor) -> Response {
    // The UID is digits and dots (checked when the link was created), safe inside a script string.
    page("Imágenes", &include_str!("viewer.html").replace("__STUDY__", &sc.study)).into_response()
}

async fn download(State(app): State<App>, Visitor(sc): Visitor) -> Response {
    match zip_study(&app.gw, &app.token, &sc.study, |b| Ok(Some(b)), None).await {
        Ok(z) => {
            tracing::info!("share {} downloaded study {} ({} instances)", sc.share, sc.study, z.written);
            zip_response(z.file, z.len, "estudio")
        }
        Err(e) => {
            tracing::error!("share {}: {e:#}", sc.share);
            error_page(StatusCode::BAD_GATEWAY, "No se pudo preparar la descarga. Inténtalo más tarde.")
        }
    }
}

async fn dicomweb(State(app): State<App>, Visitor(sc): Visitor, req: Request) -> Response {
    match scoped(req.uri().path(), req.uri().query(), &sc) {
        Some(upstream) => relay(&app.gw, &app.token, req.method(), &upstream, req.headers()).await,
        None => {
            tracing::warn!("share {} asked for {} outside its study", sc.share, req.uri().path());
            (StatusCode::FORBIDDEN, "outside this link").into_response()
        }
    }
}

async fn leave(State(app): State<App>, headers: HeaderMap) -> Response {
    ([(header::SET_COOKIE, app.visitors.close(&headers))], page("Sesión cerrada", "<h1>Sesión cerrada</h1><p class=\"muted\">Puedes cerrar esta pestaña.</p>")).into_response()
}

async fn harden(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    if h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.starts_with("text/html")) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

fn load(file: &std::path::Path) -> Result<Vec<Share>> {
    match std::fs::read(file) {
        Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{} is not a share list", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    gateway::init_logs();
    let gw = Gateway::new(Cfg::from_env("results-broker", 18105)?)?;
    // Its pages and patient links are written for the root of their own origin: patients get a link to this service,
    // not to the PACS, so it is never put behind the octoPACS plugin proxy.
    if gw.cfg.base != "/" {
        anyhow::bail!("results-broker must be served at the root of its own origin: PLUGIN_PUBLIC_URL without a path");
    }
    let token_file = std::env::var("BROKER_PACS_TOKEN_FILE").map_err(|_| anyhow!("BROKER_PACS_TOKEN_FILE is required: a file with the API token of a reader user of octoPACS"))?;
    let token = std::fs::read_to_string(&token_file).with_context(|| format!("reading {token_file}"))?.trim().to_string();
    let who = gw.whoami(&token).await.context("the broker's PACS token was refused")?;
    if who.role != "reader" {
        tracing::warn!("the broker's PACS user '{}' has role {}: give it a reader user", who.username, who.role);
    }
    let data = PathBuf::from(std::env::var("BROKER_DATA").unwrap_or_else(|_| "broker-data".into()));
    std::fs::create_dir_all(&data)?;
    let file = data.join("shares.json");
    let viewer = match std::env::var("BROKER_VIEWER_DIR") {
        Ok(_) => Some(gateway::site_dir("BROKER_VIEWER_DIR", "")?),
        Err(_) => None,
    };
    let max_days = std::env::var("BROKER_MAX_DAYS").ok().and_then(|d| d.parse().ok()).filter(|d| (1..=365).contains(d)).unwrap_or(30);
    let app = App(Arc::new(Broker {
        visitors: Sessions::new("pp_results_visitor".into(), gw.cfg.public_url.starts_with("https://"), std::time::Duration::from_secs(2 * 3600)),
        shares: Mutex::new(load(&file)?),
        gw: gw.clone(),
        token,
        file,
        viewer: viewer.clone(),
        max_days,
    }));
    let m = manifest(&gw.cfg, "Entrega de resultados: crea un enlace con caducidad para que el paciente vea y descargue su estudio", "Entregar resultados", "share?study={study_uid}");
    let mut router = Router::new()
        .route("/share", get(share_page).post(create_share))
        .route("/revoke", post(revoke))
        .route("/r/{token}", get(open_link).post(open_with_pin))
        .route("/entrega", get(landing))
        .route("/visor", get(light_viewer))
        .route("/descargar", get(download))
        .route("/salir", get(leave))
        .route("/dicomweb/{*rest}", get(dicomweb))
        .merge(staff_routes());
    if let Some(dir) = viewer {
        let ohif = Router::new().route("/app-config.js", get(gateway::ohif_config)).fallback_service(gateway::site(&dir)).layer(from_fn_with_state(app.clone(), require_visitor));
        router = router.merge(ohif);
    }
    gateway::serve(&gw, m, router.layer(map_response(harden)).with_state(app)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope { share: "s".into(), study: "1.2.3".into(), series: HashSet::from(["1.2.3.1".to_string()]), sops: HashSet::from(["1.2.3.1.1".to_string()]) }
    }

    #[test]
    fn a_link_reads_its_own_study_and_nothing_else() {
        let sc = scope();
        let ok = |p: &str| scoped(p, None, &sc).is_some();
        assert!(ok("/dicomweb/studies/1.2.3/series") && ok("/dicomweb/studies/1.2.3/metadata") && ok("/dicomweb/studies/1.2.3/series/1.2.3.1/instances"));
        assert!(ok("/dicomweb/studies/1.2.3/series/1.2.3.1/instances/1.2.3.1.1/frames/1") && ok("/dicomweb/studies/1.2.3/series/1.2.3.1/instances/1.2.3.1.1/rendered"));
        // Another study, by its own path or smuggled as a series or instance of this one.
        assert!(!ok("/dicomweb/studies/9.9.9/series") && !ok("/dicomweb/studies/9.9.9"));
        assert!(!ok("/dicomweb/studies/1.2.3/series/9.9.9.1/instances") && !ok("/dicomweb/studies/1.2.3/series/1.2.3.1/instances/9.9.9.1.1/rendered"));
        assert!(!ok("/dicomweb/studies/1.2.3/instances/9.9.9.1.1"));
        // Other trees and path tricks.
        for p in ["/dicomweb/series", "/dicomweb/instances", "/api/studies", "/dicomweb/studies/1.2.3/../9.9.9", "/dicomweb/studies/1.2.3%2F..", "/dicomweb/studies//9.9.9", "/dicomweb/studiesX"] {
            assert!(!ok(p), "{p}");
        }
        // The study search is forced onto this study, whatever the client filters by.
        assert_eq!(scoped("/dicomweb/studies", Some("PatientID=*&StudyInstanceUID=9.9.9&limit=5"), &sc).unwrap(), "/dicomweb/studies?StudyInstanceUID=1.2.3&limit=5");
        assert_eq!(scoped("/dicomweb/studies/1.2.3/series", Some("includefield=all"), &sc).unwrap(), "/dicomweb/studies/1.2.3/series?includefield=all");
        // A filter in the query cannot widen a search inside the study path to another study.
        for q in ["StudyInstanceUID=9.9.9", "0020000D=9.9.9", "studyinstanceuid=9.9.9&limit=2", "PatientID=*", "%53tudyInstanceUID=9.9.9"] {
            let up = scoped("/dicomweb/studies/1.2.3/series", Some(q), &sc).unwrap();
            assert!(!up.contains("9.9.9") && !up.contains("PatientID") && !up.contains('%'), "{q} -> {up}");
        }
        assert_eq!(scoped("/dicomweb/studies/1.2.3/instances", Some("StudyInstanceUID=9.9.9&limit=2"), &sc).unwrap(), "/dicomweb/studies/1.2.3/instances?limit=2");
    }

    #[test]
    fn expired_revoked_and_locked_links_are_dead() {
        let now = Utc::now();
        let live = Share { id: "a".into(), hash: sha("tok"), study: "1.2.3".into(), created_by: "x".into(), created_at: now, expires_at: now + Duration::days(1), pin_hash: None, revoked: false, failed: 0, hits: 0, last_access: None };
        assert!(live.live(now));
        assert!(!Share { expires_at: now - Duration::seconds(1), ..live.clone() }.live(now));
        assert!(!Share { revoked: true, ..live.clone() }.live(now));
        assert!(!Share { failed: MAX_FAILED, ..live.clone() }.live(now));
        assert_ne!(pin_hash("a", "1234"), pin_hash("b", "1234"));
        assert_eq!(pin_hash("a", " 1234 "), pin_hash("a", "1234"));
        assert!(!serde_json::to_string(&live).unwrap().contains("tok"), "the token itself is never stored");
    }
}
