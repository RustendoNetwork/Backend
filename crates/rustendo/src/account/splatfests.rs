//! Splatoon 3's Splatfests: admins put one on the schedule here, and games get its data pack through `/api/bcat`.
//! npln keeps the schedule (its `/internal/splatoon3/fests`); this service has the packs.
//!
//! The operator supplies the packs; none ship with Rustendo. They sit in `packs` under the title's `BCAT_DIR` folder,
//! as in the RAMDRAGONS BCAT archive:
//!
//! ```text
//! 0100c2500fc20000/packs/decryptionKeys.json
//! 0100c2500fc20000/packs/JUEA-00201 - Speed vs. Power vs. Tactics/<jp|us|eu|ap>-default/files/<file>
//! ```
//!
//! All packs stay there: only that of the Splatfest npln tells games about is delivered, under that Splatfest's id.

use super::mkw::npln_bytes;
use super::*;
use std::time::Instant;

pub(super) const TITLE: &str = "0100c2500fc20000";
const SUMMARY: &str = "summary.yml";
const REGIONS: [&str; 4] = ["JP", "US", "EU", "AP"];

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/admin/splatoon3/fests", get(list).post(add))
        .route("/api/admin/splatoon3/fests/{id}", axum::routing::delete(remove))
}

struct Pack {
    /// Its folder.
    folder: String,
    /// The folder's name without the id: `Speed vs. Power vs. Tactics`.
    name: String,
    teams: Vec<String>,
    regions: Vec<&'static str>,
    /// `FestResourceID` and `FestResourceRevision` of its summary.
    resource: String,
    revision: String,
    /// Its row of `decryptionKeys.json`: `base`, `bh`, and `wa`, `wb`, `wc` for the results that can be shown.
    keys: Value,
}

impl Pack {
    /// One of `keys`, empty when it is missing or not the 32 hex digits npln takes.
    fn key(&self, k: &str) -> &str {
        self.keys[k].as_str().filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or_default()
    }

    fn result_teams(&self) -> Vec<&String> {
        ["wa", "wb", "wc"].iter().zip(&self.teams).filter(|(k, _)| !self.key(k).is_empty()).map(|(_, t)| t).collect()
    }
}

fn packs_dir() -> PathBuf {
    bcat::bcat_dir().join(TITLE).join("packs")
}

/// The packs a whole Splatfest can be held with: those with keys for the notice, the battles and a result.
fn packs(dir: &std::path::Path) -> Vec<Pack> {
    let keys: Value = std::fs::read(dir.join("decryptionKeys.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let one = |folder: String| {
        let (id, name) = folder.split_once(" - ")?;
        let regions: Vec<_> = REGIONS.into_iter().filter(|r| dir.join(&folder).join(region_dir(r)).join("files").join(SUMMARY).is_file()).collect();
        let summary = std::fs::read_to_string(dir.join(&folder).join(region_dir(regions.first()?)).join("files").join(SUMMARY)).ok()?;
        let field = |k: &str| summary.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(':')).map(|v| v.trim().to_owned());
        let (resource, revision) = (field("FestResourceID")?, field("FestResourceRevision")?);
        // The resource too: the archive has a pack under another Splatfest's id, which that one's keys do not open.
        let keys = keys.as_array()?.iter().find(|k| k["id"] == id && k["resource_id"] == *resource)?.clone();
        let teams = name.split(" (").next()?.split(" vs. ").map(str::to_owned).collect();
        let pack = Pack { name: name.to_owned(), teams, regions, resource, revision, keys, folder };
        Some(pack).filter(|p| !p.key("base").is_empty() && !p.key("bh").is_empty() && !p.result_teams().is_empty())
    };
    let mut all: Vec<Pack> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| one(e.file_name().into_string().ok()?)).collect();
    all.sort_by(|a, b| a.folder.cmp(&b.folder));
    all
}

fn region_dir(region: &str) -> String {
    format!("{}-default", region.to_lowercase())
}

async fn all_packs() -> Vec<Pack> {
    tokio::task::spawn_blocking(|| packs(&packs_dir())).await.unwrap_or_default()
}

/// `{packs: [{pack, name, teams, result_teams, regions}], fests: [{id, name, pack, teams, result_teams, regions, open,
/// start, mid, end, close, votes, …}], deliver}`: `result_teams` are those whose win the game can show, `deliver` is the
/// id of the Splatfest whose pack games get now.
async fn list(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    roles::allow(&app, &headers, "splatoon3.view")?;
    let mut all: Value = serde_json::from_slice(&npln_bytes(&app, "GET", "/internal/splatoon3/fests", "").await?).unwrap_or_default();
    let packs = all_packs().await;
    all["packs"] = packs.iter().map(|p| json!({ "pack": p.folder, "name": p.name, "teams": p.teams, "result_teams": p.result_teams(), "regions": p.regions })).collect();
    Ok(Json(all))
}

#[derive(Deserialize)]
struct AddReq {
    /// As the list names it.
    pack: String,
    /// When the battles start, at an even hour: `2027-02-06T00:00:00Z`. The other times follow from it.
    start: String,
}

/// Puts a Splatfest on the schedule: `{id}`.
async fn add(State(app): S, headers: HeaderMap, Json(r): Json<AddReq>) -> ApiResult<Json<Value>> {
    let me = roles::allow(&app, &headers, "splatoon3.festivals")?;
    let p = all_packs().await.into_iter().find(|p| p.folder == r.pack).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such pack"))?;
    let result = ["wa", "wb", "wc"].map(|k| p.key(k));
    let fest = json!({
        "name": p.name, "pack": p.folder, "team_names": p.teams, "result_teams": p.result_teams(), "start": r.start, "regions": p.regions,
        "teams": p.teams.len(), "game_data": p.resource, "game_data_revision": p.revision,
        "keys": { "notice": p.key("base"), "start": p.key("bh"), "result": result.iter().find(|k| !k.is_empty()), "alpha": result[0], "bravo": result[1], "charlie": result[2] },
    });
    let answer: Value = serde_json::from_slice(&npln_bytes(&app, "POST", "/internal/splatoon3/fests", &fest.to_string()).await?).unwrap_or_default();
    forget();
    app.db.write(|d| roles::record(d, me, "schedule Splatfest", answer["id"].as_str().unwrap_or_default(), &format!("{} at {}", p.name, r.start)))?;
    Ok(Json(answer))
}

/// Takes a Splatfest off the schedule. Votes and wins stay in npln's file; its id is not used again once anyone voted.
async fn remove(State(app): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let me = roles::allow(&app, &headers, "splatoon3.festivals")?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(err(StatusCode::NOT_FOUND, "no such Splatfest"));
    }
    npln_bytes(&app, "DELETE", &format!("/internal/splatoon3/fests/{id}"), "").await?;
    forget();
    app.db.write(|d| roles::record(d, me, "remove Splatfest", &id, ""))?;
    Ok(Json(json!({ "ok": true })))
}

/// npln's schedule and when it was asked for. Every game that starts asks, so once a minute is enough.
static SCHEDULE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

fn forget() {
    *SCHEDULE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The schedule npln last gave. When it cannot be reached the old one stays; with none, that is the error.
async fn schedule(app: &App) -> ApiResult<Value> {
    let held = SCHEDULE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some((at, v)) = &held
        && at.elapsed().as_secs() < 60
    {
        return Ok(v.clone());
    }
    let v = match (npln_bytes(app, "GET", "/internal/splatoon3/fests", "").await, held) {
        (Ok(bytes), _) => serde_json::from_slice(&bytes).unwrap_or_default(),
        (Err(_), Some((_, old))) => old,
        (Err(e), None) => return Err(e),
    };
    *SCHEDULE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), v.clone()));
    Ok(v)
}

/// What BCAT delivers for Splatoon 3 now.
pub(super) struct Delivery {
    pub id: String,
    regions: Vec<String>,
    folder: PathBuf,
    summary: String,
}

impl Delivery {
    /// The pack's folders: `us-default` and so on, with where each is.
    pub fn directories(&self) -> Vec<(String, PathBuf)> {
        self.regions.iter().map(|r| (region_dir(r), self.folder.join(region_dir(r)))).filter(|(_, d)| d.is_dir()).collect()
    }

    /// The file's own bytes instead of the pack's: the summary names this Splatfest, not the one the pack was made for.
    pub fn instead(&self, name: &str) -> Option<&[u8]> {
        (name == SUMMARY).then_some(self.summary.as_bytes())
    }
}

/// None when no Splatfest is coming, or when npln is not set up.
pub(super) async fn delivery(app: &App) -> ApiResult<Option<Delivery>> {
    if app.npln.is_none() || app.internal_key.is_none() {
        return Ok(None);
    }
    let all = schedule(app).await?;
    let Some(f) = all["fests"].as_array().into_iter().flatten().find(|f| f["id"] == all["deliver"]) else { return Ok(None) };
    let text = |k: &str| f[k].as_str().unwrap_or_default().to_owned();
    // A Splatfest written into npln's file by hand may name no pack, and this must stay one folder's name.
    let (id, pack) = (text("id"), text("pack"));
    if pack.is_empty() || pack.contains(['/', '\\']) || pack.starts_with('.') {
        return Ok(None);
    }
    let summary = format!("FestID: {id}\r\nFestResourceID: {}\r\nFestResourceRevision: {}\r\n", text("game_data"), text("game_data_revision"));
    let regions = f["regions"].as_array().into_iter().flatten().filter_map(|r| Some(r.as_str()?.to_owned())).collect();
    Ok(Some(Delivery { id, regions, folder: packs_dir().join(pack), summary }))
}
