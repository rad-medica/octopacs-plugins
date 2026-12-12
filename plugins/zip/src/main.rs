//! `study-zip`: a "Descargar ZIP" button on every study. The instances leave exactly as stored.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use gateway::{error_page, manifest, staff_routes, uid_ok, zip_response, zip_study, Cfg, Gateway, Shared, Staff};
use serde::Deserialize;

#[derive(Deserialize)]
struct Download {
    study: String,
}

async fn download(State(gw): State<Shared>, staff: Staff, Query(q): Query<Download>) -> Response {
    if !uid_ok(&q.study) {
        return error_page(StatusCode::BAD_REQUEST, "UID de estudio inválido");
    }
    match zip_study(&gw, &staff.token, &q.study, |b| Ok(Some(b)), None).await {
        Ok(z) => {
            tracing::info!("{} downloaded {} ({} instances, {} bytes)", staff.username, q.study, z.written, z.len);
            zip_response(z.file, z.len, &q.study)
        }
        Err(e) => error_page(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    gateway::init_logs();
    let gw = Gateway::new(Cfg::from_env("study-zip", 18103)?)?;
    let m = manifest(&gw.cfg, "Descarga un estudio completo como ZIP de archivos DICOM, tal como están guardados", "Descargar ZIP", "zip?study={study_uid}");
    let app = Router::new().route("/plugin.json", get(move || async move { Json(m) })).route("/zip", get(download)).merge(staff_routes()).with_state(gw.clone());
    gateway::serve(&gw.cfg, app).await
}
