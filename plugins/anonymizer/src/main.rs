//! `anonymizer`: an "Anonimizar y descargar" button on every study. Nothing is written back to the PACS: the
//! de-identified copy leaves as a ZIP, under new UIDs.

mod deid;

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

fn readme(written: usize, skipped: usize) -> String {
    format!(
        "Estudio anonimizado por RustPACS.\n\nMétodo: {}.\n\nInstancias incluidas: {written}\nInstancias excluidas: {skipped} (informes estructurados, documentos encapsulados, estados de presentación e imágenes marcadas con anotaciones quemadas).\n\n\
         Se eliminan los elementos privados, todos los nombres de persona y textos libres, los identificadores del paciente, del centro y del personal, y se reemplazan todos los UID.\n\
         Se conservan las fechas, el sexo, la edad, el peso y la talla.\n\n\
         LÍMITE: el texto quemado en los píxeles (ecografías, capturas secundarias, radiografías con rótulo) NO se detecta ni se borra. Revise las imágenes antes de compartirlas.\n",
        deid::METHOD
    )
}

async fn download(State(gw): State<Shared>, staff: Staff, Query(q): Query<Download>) -> Response {
    if !uid_ok(&q.study) {
        return error_page(StatusCode::BAD_REQUEST, "UID de estudio inválido");
    }
    // A fresh secret per download: the same study anonymized twice shares no UID and no pseudonym.
    let secret = gateway::random_id();
    match zip_study(&gw, &staff.token, &q.study, |b| deid::deidentify(&b, &secret), Some(&readme)).await {
        Ok(z) => {
            tracing::info!("{} anonymized {} ({} instances, {} left out)", staff.username, q.study, z.written, z.skipped);
            zip_response(z.file, z.len, &format!("anon-{}", deid::remap_uid(&secret, &q.study)))
        }
        Err(e) => error_page(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    gateway::init_logs();
    let gw = Gateway::new(Cfg::from_env("anonymizer", 18104)?)?;
    let m = manifest(&gw.cfg, "Descarga una copia anonimizada del estudio como ZIP (según PS3.15 anexo E, sin declaración de conformidad). No borra texto quemado en la imagen", "Anonimizar y descargar", "anonymize?study={study_uid}");
    let app = Router::new().route("/plugin.json", get(move || async move { Json(m) })).route("/anonymize", get(download)).merge(staff_routes()).with_state(gw.clone());
    gateway::serve(&gw.cfg, app).await
}
