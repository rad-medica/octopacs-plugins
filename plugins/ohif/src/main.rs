//! `ohif`: the OHIF viewer on its own origin, reading octoPACS through the same-origin `/dicomweb` relay.
//! The build is not in this repository: `scripts/fetch-ohif.sh` downloads the pinned official release.

use axum::routing::get;
use axum::Router;
use gateway::{manifest, site_dir, Cfg, Gateway};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    gateway::init_logs();
    let gw = Gateway::new(Cfg::from_env("ohif", 18101)?)?;
    let dir = site_dir("OHIF_DIR", "plugins/ohif/dist")?;
    let m = manifest(&gw.cfg, "Visor OHIF: botón «Ver en OHIF» en cada estudio", "Ver en OHIF", "viewer?StudyInstanceUIDs={study_uid}");
    // OHIF loads /app-config.js at start: ours replaces the one in the build.
    let extra = Router::new().route("/app-config.js", get(gateway::ohif_config));
    gateway::serve_viewer(gw, dir, m, extra).await
}
