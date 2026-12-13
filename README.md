# octopacs-plugins

Plugins for [octoPACS](https://github.com/rad-medica/octopacs): viewers, ZIP download, an anonymizer and a results
delivery broker. Nothing here runs inside the PACS: each plugin is its own small HTTP service (or just a manifest)
that octoPACS installs from a manifest URL and shows as a button on every study.

**Not a medical device. Not for diagnostic use.**

## What is here

| Plugin | Kind | Button | Default port |
|---|---|---|---|
| `ohif` | service | Ver en OHIF | 18101 |
| `radspider-web` | service | Ver en radspider-web | 18102 |
| `study-zip` | service | Descargar ZIP | 18103 |
| `anonymizer` | service | Anonimizar y descargar | 18104 |
| `results-broker` | service | Entregar resultados | 18105 |
| `radspider-desktop`, `radiant`, `osirix`, `horos`, `weasis`, `oviyam` | manifest only | Ver en … | — |

octoPACS now does the five services itself: it hosts `ohif` and `radspider-web` (downloading the pinned build) and
has `study-zip`, `anonymizer` and `results-broker` built in, each installed with one click in the marketplace, with no
service to run. The services here are kept for octoPACS versions without that. `oviyam` is a Java web application that
needs its own Tomcat, so it is not in the marketplace: install `plugins/oviyam/manifest.json` by its URL once Oviyam
runs somewhere.

`crates/gateway` is what the services share: sign-in, the same-origin DICOMweb relay, ZIP building, the manifest.

## Marketplace

`marketplace.json` is the catalog the octoPACS console shows in *Plugins → Marketplace*. Each entry has `name`,
`description`, `manifest` and optionally `service` and `docs`. A relative `manifest` is resolved against the catalog's
own URL (the manifest-only viewers install straight from this repository). A `service` entry points at the address
where that service runs by default; the console lets the operator change it, and the service must be running before
it is installed. Add a plugin here when you add it to the repository.

## How a plugin authenticates

A plugin button is a link the browser opens on another origin. The console's session does not travel with it and
octoPACS sends no CORS headers. So:

- **Staff services** (`ohif`, `radspider-web`, `study-zip`, `anonymizer`) hold no PACS credential. On first use the
  user pastes their own octoPACS API token; the service checks it against `/api/me`, keeps it in memory and sets an
  `HttpOnly` cookie. Every request to the PACS goes out with that user's token, so the PACS still enforces their role
  and bucket access. Sessions last 12 hours and are lost on restart.
- **Viewers** read DICOMweb from `/dicomweb/...` on the service's own origin, relayed to the PACS (read only: GET and
  HEAD). The browser's `Host` is passed on, so `RetrieveURL` and `BulkDataURI` point back at the relay.
- **`results-broker`** is the only service with a credential of its own: the token of a `reader` user, read from a
  file. It never reaches a browser, and each link can only read its own study (see below).

## Run

```sh
cargo build --release
export PACS_URL=http://127.0.0.1:8080          # octoPACS HTTP origin

scripts/fetch-ohif.sh                          # pinned official OHIF build -> plugins/ohif/dist (not versioned)
./target/release/ohif
RADSPIDER_WEB_DIR=/path/to/radspider-web/dist ./target/release/radspider-web
./target/release/study-zip
./target/release/anonymizer
BROKER_PACS_TOKEN_FILE=/secure/reader.token ./target/release/results-broker
```

Then, in the octoPACS console, *Plugins → URL del manifest*: `http://<host>:<port>/plugin.json` for each service, and
paste the `plugins/<name>/manifest.json` of the manifest-only viewers into *manifest inline*.

Or let each service register itself: give it the register token shown in *Plugins → Auto-registro*
(`OCTOPACS_REGISTER_TOKEN_FILE=/secure/plugin-register.token`). It posts its manifest to
`$PACS_URL/api/plugins/register` at start-up, retrying with backoff while octoPACS is down; a refusal (4xx) is final and
logged. Registering again updates the manifest but keeps the plugin paused if an admin paused it.

### Behind the octoPACS plugin proxy

With the octoPACS setting `plugins.proxy` (`port` or `path`), one octoPACS port serves every service at
`/plugins/<name>/`. Start the service with `PLUGIN_PUBLIC_URL` pointing there, e.g.
`PLUGIN_PUBLIC_URL=https://pacs.example/plugins/ohif/`: links, cookies, sign-in redirects and the OHIF/webpack chunk path
follow that prefix, and the manifest declares `upstream` (where the proxy reaches the service; `PLUGIN_UPSTREAM_URL`,
default `http://<PLUGIN_ADDR>/`). The relay sends `X-Forwarded-Prefix`, so octoPACS answers with URLs under the same
prefix. `results-broker` refuses a path: it serves public share links and must stay at the root of its own origin.
In `path` mode plugin pages share the console's origin and could read its stored token: only run trusted builds there.

| Variable | Default | Applies to |
|---|---|---|
| `PACS_URL` | `http://127.0.0.1:8080` | all |
| `PLUGIN_ADDR` | `127.0.0.1:<port>` | all: listen address |
| `PLUGIN_PUBLIC_URL` | `http://<addr>/` | all: how browsers reach the service; becomes the button's base URL. A path (`/plugins/<name>/`) puts it behind the octoPACS proxy |
| `PLUGIN_UPSTREAM_URL` | `http://<addr>/` | all, with a path in `PLUGIN_PUBLIC_URL`: where the octoPACS proxy reaches the service |
| `OCTOPACS_REGISTER_TOKEN` / `OCTOPACS_REGISTER_TOKEN_FILE` | — | all: register with octoPACS at start-up |
| `OHIF_DIR` | `plugins/ohif/dist` | `ohif` |
| `RADSPIDER_WEB_DIR` | `plugins/radspider-web/dist` | `radspider-web` |
| `BROKER_PACS_TOKEN_FILE` | required | `results-broker`: file with the token of a `reader` user |
| `BROKER_DATA` | `broker-data` | `results-broker`: where `shares.json` lives |
| `BROKER_MAX_DAYS` | `30` | `results-broker`: longest link lifetime |
| `BROKER_VIEWER_DIR` | — | `results-broker`: an OHIF build, offered as "advanced viewer" |

Put each service behind TLS before exposing it. With `PLUGIN_PUBLIC_URL=https://…` cookies are `Secure` and the
relay tells the PACS `X-Forwarded-Proto: https`.

## results-broker

Staff with role `clinician` or `admin` open *Entregar resultados* on a study and create a link: lifetime of 1 to
`BROKER_MAX_DAYS` days, optional access code. Whoever opens the link gets the study summary, a light viewer
(server-rendered images, works on a phone), the optional OHIF viewer and a ZIP of the original files.

- The link token has 244 random bits and is shown once. Only its SHA-256 is stored.
- A link can be revoked; revoking also ends the sessions opened from it. Five wrong access codes lock it.
- Every relayed path is pinned to the link's study **and** to the series and instances that belong to it (octoPACS
  resolves series and instance paths by their own UID). Study search is forced onto that study, and only a short
  list of query parameters passes (octoPACS lets a `StudyInstanceUID` in the query override the path). Only GET.
- Unknown, expired, revoked and locked links all answer the same 404.
- Pages are sent with `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex` and `Cache-Control: no-store`.
- Opens, downloads, refusals and revocations go to the log with the link's public id, never its token.

Limits: the ZIP a visitor downloads is **not** anonymized (it is their own study). Access codes are short, so the
lockout is what protects them, not their hash. Shares live in one JSON file: fine for hundreds, not for millions.

## anonymizer

Modelled on PS3.15 Annex E (Basic Application Level Confidentiality Profile, with the options *Retain Longitudinal
Temporal Information (full dates)* and *Retain Patient Characteristics*). **It is not a conformance claim**: the tag
list was written by hand and has not been diffed against Table E.1-1. To compensate, every person name (VR PN) and
every free-text element (VR LT, ST, UT) is removed whatever its tag.

- removes private elements, curves, overlays and the identifying elements listed in `plugins/anonymizer/src/deid.rs`;
- empties accession number, referring physician, birth date and study ID; replaces patient name and ID with a
  pseudonym;
- replaces every UID not defined by the DICOM standard with a `2.25.` UID, consistently inside one download and
  unlinkable across downloads (a fresh secret each time);
- leaves out structured reports, encapsulated documents, presentation states and instances flagged
  `BurnedInAnnotation = YES`; the ZIP carries a `README.txt` saying how many;
- writes nothing back to the PACS.

**It does not detect or remove text burned into the pixels** (ultrasound, secondary captures, scanned film). Look at
the images before sharing them.

## Manifest-only viewers

They only build a link; the viewer must be installed on the workstation (or deployed, for Oviyam) and know the PACS.

| Plugin | Link |
|---|---|
| `radspider-desktop`, `radiant` | `radspider://` / `radiant://?n=paet&v=<node>&n=pstv&v=0020000D&v="<uid>"` |
| `osirix`, `horos` | `osirix://?methodName=retrieve&serverName=<name>&filterKey=StudyInstanceUID&filterValue=<uid>` |
| `weasis` | `weasis://?$dicom:rs --url "<dicomweb>" -r "studyUID=<uid>"` |
| `oviyam` | `<base>viewer.html?serverName=<name>&studyUID=<uid>` |

Weasis sends no octoPACS token: give it a DICOMweb address that does not ask for one (a proxy inside the clinical
network that adds the credential). These link formats follow each viewer's documentation and have not been tested
against the applications themselves.

## Test

```sh
cargo test --workspace
node scripts/dev-seed.mjs http://127.0.0.1:8080 /path/to/admin.token   # two small synthetic CT studies
```
