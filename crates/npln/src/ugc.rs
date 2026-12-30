//! nn.npln.ugcstore.v1.Ugcstore: documents players write (Mario Kart World: a time-trial ghost is a document
//! `users/<user>/publicItems/…` with the ghost file as its attachment), and the HTTPS side of attachments: the game's
//! own HTTP client uploads the bytes to a link IssueUploadUri gives and downloads them from a link IssueAttachmentUri
//! gives. Shapes from the game's code (MKW 1.8.0):
//!
//! ```text
//! IssueUploadUri       { 1 parent "tenants/current" }                -> { 1 upload link }
//! CommitDocuments      { 1 parent, 2 repeated Write, 3 }             -> { 1 repeated WriteResult { 1 Timestamp }, 2 Timestamp }
//!   Write, one of      1 { 1 Document, 2, 3 }  set a document        2 { 1 name, 2 precondition }  delete
//!                      5 { 1 document name, 2, 3 attachment name }  attach   6 { name, entries { 1 key, 2 MapValue } }
//!                      (3 and 4 are not read yet)
//! GetDocument          { 1 name, 2, 3 }                              -> Document { 1 name, 2 MapValue fields, 3, 4 Timestamp }
//! IssueAttachmentUri   { 1, 4 string, 2 or 3 }                       -> { 1 download link }
//! ```
//!
//! Links are capabilities: a random token in the path, the upload one known only to the player who asked for it, the
//! download one expiring after an hour. Uploads follow the resumable protocol the game's client speaks
//! (`Content-Range: bytes a-b/total`, `bytes */total` to ask what is stored; 308 with `Range` until complete).
//!
//! Stored under `NPLN_UGC_DIR` (default `data/npln/ugc`): `documents.json`, `leaderboards.json` and `blobs/<token>`.

use crate::mapvalue;
use crate::pb::{self, Out, Val};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, Method, StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

/// The largest attachment taken (a ghost is a few hundred KB).
pub const MAX_BLOB: usize = 8 << 20;
const DOWNLOAD_SECONDS: u64 = 3600;
const UPLOAD_SECONDS: u64 = 7 * 24 * 3600;
const FILE: &str = "documents.json";
/// The path prefix of attachment links on the NPLN listener.
pub const HTTP_PREFIX: &str = "/ugc/";

/// The host attachment links name: under `*.lp1.t.npln.srv.nintendo.net`, so the dev certificate covers it and
/// sni-router sends it to npln (`NPLN_UGC_HOST`).
fn host() -> String {
    crate::env("NPLN_UGC_HOST", "ugc.lp1.t.npln.srv.nintendo.net")
}

#[cfg(not(test))]
pub(crate) fn dir() -> PathBuf {
    PathBuf::from(crate::env("NPLN_UGC_DIR", "data/npln/ugc"))
}

#[cfg(test)]
pub(crate) fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("rustendo-npln-ugc-{}", std::process::id()))
}

/// Tests share the stores (statics): they take this lock.
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn load_json(name: &str) -> Option<Json> {
    serde_json::from_slice(&std::fs::read(dir().join(name)).ok()?).ok()
}

pub(crate) fn save_json(name: &str, value: &Json) {
    let (d, tmp) = (dir(), dir().join(format!("{name}.tmp")));
    let done = std::fs::create_dir_all(&d)
        .and_then(|_| std::fs::write(&tmp, value.to_string()))
        .and_then(|_| std::fs::rename(&tmp, d.join(name)));
    if let Err(e) = done {
        tracing::warn!("npln ugc: {name} not saved: {e}");
    }
}

pub(crate) fn b64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub(crate) fn b64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap_or_default()
}

fn token() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 24];
    rand_core::OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Doc {
    name: String,
    /// Document field 2 (a MapValue), as the game wrote it or merged from its writes.
    fields: Vec<u8>,
    created: u64,
    updated: u64,
    /// attachment name -> upload token (its bytes are `blobs/<token>` once the upload is complete)
    attachments: BTreeMap<String, String>,
}

struct Upload {
    tenant: String,
    owner: String,
    bytes: Vec<u8>,
    done: bool,
    issued: u64,
}

#[derive(Default)]
struct Store {
    docs: BTreeMap<String, Doc>,
    uploads: HashMap<String, Upload>,
    /// download token -> (upload token, expiry)
    downloads: HashMap<String, (String, u64)>,
}

static STORE: Mutex<Option<Store>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Store) -> T) -> T {
    let mut guard = STORE.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(load))
}

fn load() -> Store {
    let mut s = Store::default();
    for (key, d) in load_json(FILE).as_ref().and_then(|j| j.as_object()).into_iter().flatten() {
        let attachments = d["attachments"].as_object().into_iter().flatten();
        let doc = Doc {
            name: d["name"].as_str().unwrap_or(key).to_owned(),
            fields: b64_decode(d["fields"].as_str().unwrap_or_default()),
            created: d["created"].as_u64().unwrap_or(0),
            updated: d["updated"].as_u64().unwrap_or(0),
            attachments: attachments.map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned())).collect(),
        };
        s.docs.insert(key.clone(), doc);
    }
    s
}

fn save(s: &Store) {
    let docs: serde_json::Map<String, Json> = s
        .docs
        .iter()
        .map(|(k, d)| {
            let doc = json!({ "name": d.name, "fields": b64_encode(&d.fields), "created": d.created, "updated": d.updated,
                "attachments": d.attachments });
            (k.clone(), doc)
        })
        .collect();
    save_json(FILE, &Json::Object(docs));
}

/// A document's path, `users/<uid>/<collection>/…`, whatever form its name comes in: `tenants/<t>/documents/<path>`,
/// `tenants/<t>/<path>` or `<path>`. None for another tenant's, or one under no player.
fn path<'a>(tenant: &str, name: &'a str) -> Option<&'a str> {
    let name = name.trim_matches('/');
    let path = match name.strip_prefix("tenants/") {
        Some(rest) => {
            let (_, path) = rest.split_once('/').filter(|(t, _)| *t == "current" || *t == tenant)?;
            path.strip_prefix("documents/").unwrap_or(path)
        }
        None => name,
    };
    path.starts_with("users/").then_some(path)
}

/// One key per document. It starts with the game's tenant, so games' documents stay apart; Mario Kart World's, stored
/// before there were others, have none.
fn key(tenant: &str, name: &str) -> Option<String> {
    let path = path(tenant, name)?;
    Some(if tenant == crate::MARIO_KART_WORLD { path.to_owned() } else { format!("{tenant}/{path}") })
}

fn blob_path(upload: &str) -> PathBuf {
    dir().join("blobs").join(upload)
}

/// Splatoon 3's attachments (splatoon3/store.rs) use the same blobs and links as the ghosts here.
pub(crate) fn store_blob(bytes: &[u8]) -> std::io::Result<String> {
    let t = token();
    std::fs::create_dir_all(dir().join("blobs"))?;
    std::fs::write(blob_path(&t), bytes)?;
    Ok(t)
}

pub(crate) fn read_blob(blob: &str) -> Option<Vec<u8>> {
    std::fs::read(blob_path(blob)).ok()
}

pub(crate) fn remove_blobs(blobs: &[String]) {
    for b in blobs {
        let _ = std::fs::remove_file(blob_path(b));
    }
}

impl Upload {
    /// Whether it is this player's in this game, and whole.
    fn ready(&self, tenant: &str, uid: &str) -> bool {
        self.done && self.owner == uid && self.tenant == tenant
    }
}

/// The blob a finished upload of this player left, taken once.
pub(crate) fn uploaded(link: &str, tenant: &str, uid: &str) -> Option<String> {
    let t = link.rsplit('/').next()?;
    with(|s| {
        s.uploads.get(t).filter(|u| u.ready(tenant, uid))?;
        s.uploads.remove(t);
        Some(t.to_owned())
    })
}

/// A download link for a blob.
pub(crate) fn link_blob(blob: &str) -> String {
    let (t, now) = (token(), pb::now());
    with(|s| {
        s.downloads.retain(|_, (_, until)| *until > now);
        s.downloads.insert(t.clone(), (blob.to_owned(), now + DOWNLOAD_SECONDS));
    });
    format!("https://{}{HTTP_PREFIX}d/{t}", host())
}

/// The UTF-8 strings among a message's length-delimited fields, this level and the next.
fn strings(m: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (_, v) in pb::decode(m).unwrap_or_default() {
        let Val::Len(b) = v else { continue };
        match std::str::from_utf8(b) {
            Ok(s) if !s.is_empty() && s.chars().all(|c| !c.is_control()) => out.push(s.to_owned()),
            _ => out.extend(pb::decode(b).unwrap_or_default().into_iter().filter_map(|(_, v)| match v {
                Val::Len(b) => std::str::from_utf8(b).ok().filter(|s| !s.is_empty()).map(str::to_owned),
                _ => None,
            })),
        }
    }
    out
}

fn merge(old: &[u8], new: &mapvalue::Map) -> Vec<u8> {
    let mut all = mapvalue::map(old);
    all.extend(new.iter().map(|(k, v)| (k.clone(), v.clone())));
    mapvalue::encode_map(&all).0
}

/// IssueUploadUri: a new upload link for the caller.
pub fn issue_upload_uri(tenant: &str, uid: &str) -> Vec<u8> {
    let t = token();
    with(|s| {
        let now = pb::now();
        s.uploads.retain(|_, u| now.saturating_sub(u.issued) < UPLOAD_SECONDS);
        s.uploads.insert(t.clone(), Upload { tenant: tenant.to_owned(), owner: uid.to_owned(), bytes: Vec::new(), done: false, issued: now });
    });
    tracing::info!("npln ugc: upload link for {uid}");
    Out::new().str(1, &format!("https://{}{HTTP_PREFIX}u/{t}", host())).0
}

/// The document a write's operation names (`case` is the write's field).
fn target(case: u64, op: &[u8]) -> String {
    match case {
        1 => pb::string(pb::first(op, 1).unwrap_or_default(), 1),
        6 => strings(op).into_iter().find(|n| n.contains('/')).unwrap_or_default(),
        _ => pb::string(op, 1),
    }
}

/// Whether the document is under the player's own `users/<uid>/`. `publicItems` alone names none: a ban on ghosts and
/// the admin tools go by `publicItems/<item>`.
fn owns(tenant: &str, name: &str, uid: &str) -> bool {
    let mut parts = path(tenant, name).unwrap_or_default().split('/').skip(1);
    !uid.is_empty() && parts.next() == Some(uid) && parts.next().is_some_and(|c| c != "publicItems" || parts.next().is_some())
}

/// The document as `uid` may see it: of another player's only `publicItems`, the rest are as good as missing.
fn visible<'a>(s: &'a Store, tenant: &str, name: &str, uid: &str) -> Option<&'a Doc> {
    let public = path(tenant, name)?.split('/').nth(2) == Some("publicItems");
    s.docs.get(&key(tenant, name)?).filter(|_| public || owns(tenant, name, uid))
}

/// CommitDocuments: applies each write; one WriteResult per write. None, with nothing applied, when one of them is to
/// a document that is not the caller's.
pub fn commit_documents(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<u8>> {
    let now = pb::now();
    for w in pb::all(request, 2) {
        let Some((case, Val::Len(op))) = pb::decode(w).unwrap_or_default().into_iter().next() else { continue };
        let name = target(case, op);
        if !owns(tenant, &name, uid) {
            tracing::warn!("npln ugc: {uid} may not write {name:?}");
            return None;
        }
    }
    let mut reply = Out::new();
    with(|s| {
        for w in pb::all(request, 2) {
            apply(s, w, tenant, uid, now);
            reply = std::mem::take(&mut reply).msg(1, &Out::new().msg(1, &pb::seconds(now)));
        }
        save(s);
    });
    Some(reply.msg(2, &pb::seconds(now)).0)
}

fn apply(s: &mut Store, write: &[u8], tenant: &str, uid: &str, now: u64) {
    let Some((case, Val::Len(op))) = pb::decode(write).unwrap_or_default().into_iter().next() else {
        tracing::warn!("npln ugc: a write that is not one: {}", crate::protobuf_fields(write));
        return;
    };
    // commit_documents took the caller's own documents only, so each has a key
    let Some(key) = key(tenant, &target(case, op)) else { return };
    let upsert = |s: &mut Store, name: &str, fields: Option<&[u8]>, entries: &mapvalue::Map| {
        let doc = s.docs.entry(key.clone()).or_insert_with(|| Doc { name: name.to_owned(), created: now, ..Doc::default() });
        doc.updated = now;
        match fields {
            Some(f) if doc.fields.is_empty() => doc.fields = f.to_vec(),
            Some(f) => doc.fields = merge(&doc.fields, &mapvalue::map(f)),
            None => {}
        }
        if !entries.is_empty() {
            doc.fields = merge(&doc.fields, entries);
        }
    };
    match case {
        1 => {
            let doc = pb::first(op, 1).unwrap_or_default();
            let name = target(case, op);
            tracing::info!("npln ugc: {uid} writes {name}");
            upsert(s, &name, pb::first(doc, 2), &mapvalue::Map::new());
        }
        2 => {
            let name = pb::string(op, 1);
            tracing::info!("npln ugc: {uid} deletes {name}");
            remove(s, &key);
        }
        3 => set_attachment(s, op, &key, uid, now),
        // Jamboree clears its profile's attachment before it ever had one: nothing to remove is fine.
        4 => {
            let name = pb::string(op, 1);
            tracing::info!("npln ugc: {uid} clears the attachment of {name}");
            if let Some(d) = s.docs.get_mut(&key) {
                for t in std::mem::take(&mut d.attachments).into_values() {
                    let _ = std::fs::remove_file(blob_path(&t));
                }
                d.updated = now;
            }
        }
        5 => attach(s, op, &key, tenant, uid, now),
        6 => {
            let name = target(case, op);
            let entries: mapvalue::Map = pb::decode(op)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(_, v)| match v {
                    Val::Len(e) => Some(e),
                    _ => None,
                })
                .filter_map(|e| {
                    let k = std::str::from_utf8(pb::first(e, 1)?).ok()?;
                    Some((k.to_owned(), mapvalue::value(pb::first(e, 2)?)))
                })
                .collect();
            tracing::info!("npln ugc: {uid} sets {} fields of {name}", entries.len());
            upsert(s, &name, None, &entries);
        }
        _ => tracing::info!("npln ugc: write {case} not handled yet: {}", crate::protobuf_fields(op)),
    }
}

/// Removes a document and its attachments' bytes; false when there is no such document.
fn remove(s: &mut Store, key: &str) -> bool {
    let Some(d) = s.docs.remove(key) else { return false };
    for t in d.attachments.values() {
        let _ = std::fs::remove_file(blob_path(t));
    }
    true
}

/// Mario Kart World's time-trial ghosts (`users/<u>/publicItems/…`), newest first, for the admin tools (internal.rs):
/// `[{path, user, fields, created, updated, size}]`, size the attachment bytes stored (null: none uploaded).
pub(crate) fn admin_ghosts() -> Json {
    with(|s| {
        let mut ghosts: Vec<(&String, &Doc)> = s.docs.iter().filter(|(k, _)| k.starts_with("users/") && k.split('/').nth(2) == Some("publicItems")).collect();
        ghosts.sort_by(|a, b| b.1.updated.cmp(&a.1.updated).then(a.0.cmp(b.0)));
        let ghosts = ghosts.into_iter().map(|(k, d)| {
            let sizes: Vec<u64> = d.attachments.values().filter_map(|t| std::fs::metadata(blob_path(t)).ok()).map(|m| m.len()).collect();
            json!({
                "path": k,
                "user": k.split('/').nth(1),
                "fields": mapvalue::map_json(&mapvalue::map(&d.fields)),
                "created": d.created,
                "updated": d.updated,
                "size": (!sizes.is_empty()).then(|| sizes.iter().sum::<u64>()),
            })
        });
        Json::Array(ghosts.collect())
    })
}

/// Deletes one of Mario Kart World's ghosts and its bytes for an admin, `of` this player alone when one is given (a
/// score's `ugc_path` is what its player sent); false when there is no such ghost.
pub(crate) fn admin_delete(name: &str, of: Option<&str>) -> bool {
    let game = crate::MARIO_KART_WORLD;
    let ghost = path(game, name).is_some_and(|p| p.split('/').nth(2) == Some("publicItems"));
    let Some(key) = key(game, name).filter(|_| ghost && of.is_none_or(|uid| owns(game, name, uid))) else { return false };
    with(|s| {
        let gone = remove(s, &key);
        if gone {
            save(s);
        }
        gone
    })
}

/// Write 5: the document's attachment is the bytes of an upload: the one whose link a field names, else the
/// caller's latest finished one (the game asks for the link, uploads, then commits). An upload is taken once.
fn attach(s: &mut Store, op: &[u8], key: &str, tenant: &str, uid: &str, now: u64) {
    let name = pb::string(op, 1);
    let attachment = Some(pb::string(op, 3)).filter(|a| !a.is_empty()).unwrap_or_else(|| "data".into());
    let named = strings(op).into_iter().find_map(|v| {
        let t = v.rsplit_once(&format!("{HTTP_PREFIX}u/")).map_or(v.as_str(), |(_, t)| t).to_owned();
        s.uploads.get(&t).is_some_and(|u| u.ready(tenant, uid)).then_some(t)
    });
    let latest = || s.uploads.iter().filter(|(_, u)| u.ready(tenant, uid)).max_by_key(|(_, u)| u.issued).map(|(t, _)| t.clone());
    let Some(upload) = named.or_else(latest) else {
        tracing::warn!("npln ugc: {uid} attaches {attachment} to {name} with no finished upload");
        return;
    };
    tracing::info!("npln ugc: {uid} attaches {attachment} to {name}");
    let doc = s.docs.entry(key.to_owned()).or_insert_with(|| Doc { name: name.clone(), created: now, ..Doc::default() });
    doc.updated = now;
    let old = doc.attachments.insert(attachment, upload.clone());
    s.uploads.remove(&upload);
    if let Some(old) = old {
        let _ = std::fs::remove_file(blob_path(&old));
    }
}

/// Write 3: the attachment's bytes inside the write itself {1 document name, 2 bytes, 3 exists, 4 MIME type}.
fn set_attachment(s: &mut Store, op: &[u8], key: &str, uid: &str, now: u64) {
    let (name, body) = (pb::string(op, 1), pb::first(op, 2).unwrap_or_default());
    let t = token();
    let stored = std::fs::create_dir_all(dir().join("blobs")).and_then(|_| std::fs::write(blob_path(&t), body));
    if let Err(e) = stored {
        tracing::warn!("npln ugc: attachment of {name} not stored: {e}");
        return;
    }
    tracing::info!("npln ugc: {uid} attaches {} B to {name}", body.len());
    let doc = s.docs.entry(key.to_owned()).or_insert_with(|| Doc { name: name.clone(), created: now, ..Doc::default() });
    doc.updated = now;
    if let Some(old) = doc.attachments.insert("data".into(), t) {
        let _ = std::fs::remove_file(blob_path(&old));
    }
}

fn document(d: &Doc, name: &str) -> Out {
    let mut o = Out::new().str(1, name);
    if !d.fields.is_empty() {
        o = o.bytes(2, &d.fields);
    }
    o.msg(3, &pb::seconds(d.created)).msg(4, &pb::seconds(d.updated))
}

/// GetDocument: the document, or None (NOT_FOUND).
pub fn get_document(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<u8>> {
    let name = pb::string(request, 1);
    with(|s| visible(s, tenant, &name, uid).map(|d| document(d, &name).0))
}

/// BulkGetDocuments: one result per name, `1 Document` for a stored one and `missing` (2 name, 4 read time) for the
/// rest; None when none is stored, which keeps the empty answer the profile read takes.
pub fn bulk_get_documents(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<Vec<u8>>> {
    let names: Vec<String> = pb::all(request, 2).into_iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
    with(|s| {
        if !names.iter().any(|n| visible(s, tenant, n, uid).is_some()) {
            return None;
        }
        let now = pb::seconds(pb::now());
        Some(
            names
                .iter()
                .map(|n| match visible(s, tenant, n, uid) {
                    Some(d) => Out::new().msg(1, &document(d, n)).0,
                    None => Out::new().str(2, n).msg(4, &now).0,
                })
                .collect(),
        )
    })
}

/// IssueAttachmentUri: a download link for a document's attachment, named by any of the request's strings
/// (`<document>` or `<document>/attachments/<name>`); None (NOT_FOUND) when there is no such attachment with bytes.
pub fn issue_attachment_uri(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<u8>> {
    let asked = strings(request);
    let link = with(|s| {
        let (doc, named) = asked.iter().find_map(|a| {
            let (doc, att) = a.split_once("/attachments/").map_or((a.as_str(), None), |(d, n)| (d, Some(n)));
            visible(s, tenant, doc, uid).map(|d| (d, att))
        })?;
        let upload = named
            .and_then(|n| doc.attachments.get(n))
            .or_else(|| asked.iter().find_map(|a| doc.attachments.get(a)))
            .or_else(|| doc.attachments.values().next())?
            .clone();
        if !blob_path(&upload).is_file() {
            return None;
        }
        Some(upload)
    });
    match link {
        Some(blob) => {
            tracing::info!("npln ugc: download link for {uid}");
            Some(Out::new().str(1, &link_blob(&blob)).0)
        }
        None => {
            tracing::info!("npln ugc: {uid} asks for an attachment not here: {asked:?}");
            None
        }
    }
}

// ---- HTTPS: the game's HTTP client --------------------------------------------------------------------------------

/// A `Content-Range` value: `bytes a-b/total`, `bytes */total`, `/*` for a total not known yet.
#[derive(Debug, PartialEq)]
struct ContentRange {
    span: Option<(usize, usize)>,
    total: Option<usize>,
}

fn content_range(v: &str) -> Option<ContentRange> {
    let (span, total) = v.trim().strip_prefix("bytes")?.trim().split_once('/')?;
    let total = if total == "*" { None } else { Some(total.parse().ok()?) };
    let span = if span == "*" {
        None
    } else {
        let (a, b) = span.split_once('-')?;
        let (a, b): (usize, usize) = (a.parse().ok()?, b.parse().ok()?);
        (a <= b).then_some((a, b))?.into()
    };
    Some(ContentRange { span, total })
}

/// One PUT to an upload link: the status and, while incomplete, what is stored (`Range: bytes=0-n`).
fn put(upload: &str, range: Option<&str>, body: &[u8]) -> (StatusCode, Option<usize>) {
    let range = match range.map(content_range) {
        Some(None) => return (StatusCode::BAD_REQUEST, None),
        Some(Some(r)) => Some(r),
        None => None,
    };
    with(|s| {
        let Some(u) = s.uploads.get_mut(upload) else { return (StatusCode::NOT_FOUND, None) };
        if u.done {
            // a status request or a repeat after completion
            return (StatusCode::OK, None);
        }
        let declared = range.as_ref().and_then(|r| r.total);
        let total = match range {
            None => {
                u.bytes = body.to_vec();
                Some(body.len())
            }
            Some(ContentRange { span: None, total }) => total.filter(|t| *t == u.bytes.len()),
            Some(ContentRange { span: Some((a, b)), total }) => {
                if a > u.bytes.len() || (b - a).checked_add(1) != Some(body.len()) {
                    // a gap or a body of another length: say what is stored, the client resends from there
                    return (StatusCode::PERMANENT_REDIRECT, Some(u.bytes.len()));
                }
                u.bytes.truncate(a);
                u.bytes.extend_from_slice(body);
                total
            }
        };
        if u.bytes.len() > MAX_BLOB || declared.is_some_and(|t| t > MAX_BLOB) {
            s.uploads.remove(upload);
            return (StatusCode::PAYLOAD_TOO_LARGE, None);
        }
        if total != Some(u.bytes.len()) {
            return (StatusCode::PERMANENT_REDIRECT, Some(u.bytes.len()));
        }
        let path = blob_path(upload);
        let written = std::fs::create_dir_all(path.parent().expect("blobs dir")).and_then(|_| std::fs::write(&path, &u.bytes));
        if let Err(e) = written {
            tracing::warn!("npln ugc: upload not stored: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, None);
        }
        tracing::info!("npln ugc: upload of {} by {} complete ({} B)", &upload[..8], u.owner, u.bytes.len());
        u.done = true;
        u.bytes = Vec::new();
        (StatusCode::OK, None)
    })
}

/// The bytes behind a download link, or None when the link is unknown or expired.
fn get(download: &str) -> Option<Vec<u8>> {
    let upload = with(|s| s.downloads.get(download).filter(|(_, until)| *until > pb::now()).map(|(u, _)| u.clone()))?;
    std::fs::read(blob_path(&upload)).ok()
}

/// `Range: bytes=a-b` (or `a-`) over `len` bytes.
fn range(h: &HeaderMap, len: usize) -> Option<(usize, usize)> {
    let v = h.get("range")?.to_str().ok()?.strip_prefix("bytes=")?;
    let (a, b) = v.split_once('-')?;
    let a: usize = a.parse().ok()?;
    let b: usize = if b.is_empty() { len.checked_sub(1)? } else { b.parse::<usize>().ok()?.min(len.checked_sub(1)?) };
    (a <= b).then_some((a, b))
}

/// `/ugc/u/<token>` (PUT) and `/ugc/d/<token>` (GET), on the NPLN listener over HTTP/1.1.
pub async fn http(parts: Parts, body: Body) -> Response {
    let path = parts.uri.path().strip_prefix(HTTP_PREFIX).unwrap_or_default();
    let (kind, t) = path.split_once('/').unwrap_or_default();
    match (&parts.method, kind) {
        (&Method::PUT | &Method::POST, "u") => {
            let Ok(body) = axum::body::to_bytes(body, MAX_BLOB).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let cr = parts.headers.get("content-range").and_then(|v| v.to_str().ok());
            let (status, stored) = put(t, cr, &body);
            tracing::info!("npln ugc: PUT {} B, Content-Range {cr:?} -> {status}", body.len());
            let mut r = Response::builder().status(status).header("content-length", "0");
            if let Some(n) = stored.filter(|n| *n > 0) {
                r = r.header("range", format!("bytes=0-{}", n - 1));
            }
            r.body(Body::empty()).expect("valid response")
        }
        (&Method::GET | &Method::HEAD, "d") => {
            let Some(bytes) = get(t) else {
                tracing::info!("npln ugc: GET of an unknown or expired link");
                return StatusCode::NOT_FOUND.into_response();
            };
            let len = bytes.len();
            let (status, (a, b)) = match range(&parts.headers, len) {
                Some(r) => (StatusCode::PARTIAL_CONTENT, r),
                None => (StatusCode::OK, (0, len.saturating_sub(1))),
            };
            let part = if len == 0 { Bytes::new() } else { Bytes::from(bytes).slice(a..=b) };
            tracing::info!("npln ugc: GET -> {status}, {} of {len} B", part.len());
            let mut r = Response::builder()
                .status(status)
                .header("content-type", "application/octet-stream")
                .header("content-length", part.len().to_string());
            if status == StatusCode::PARTIAL_CONTENT {
                r = r.header("content-range", format!("bytes {a}-{b}/{len}"));
            }
            let body = if parts.method == Method::HEAD { Body::empty() } else { Body::from(part) };
            r.body(body).expect("valid response")
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
pub(crate) fn reset() {
    *STORE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Store::default());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upload_token(reply: &[u8]) -> String {
        let link = pb::string(reply, 1);
        assert!(link.starts_with("https://ugc.lp1.t.npln.srv.nintendo.net/ugc/u/"), "{link}");
        link.rsplit('/').next().unwrap().to_owned()
    }

    #[test]
    fn reads_content_ranges() {
        assert_eq!(content_range("bytes 0-9/20"), Some(ContentRange { span: Some((0, 9)), total: Some(20) }));
        assert_eq!(content_range("bytes 10-19/*"), Some(ContentRange { span: Some((10, 19)), total: None }));
        assert_eq!(content_range("bytes */20"), Some(ContentRange { span: None, total: Some(20) }));
        assert_eq!(content_range("bytes 9-0/20"), None);
        assert_eq!(content_range("lines 0-9/20"), None);
    }

    #[test]
    fn a_ghost_goes_up_in_parts_and_comes_down() {
        let _g = test_lock();
        reset();
        let t = upload_token(&issue_upload_uri("t-x", "u-a"));
        let ghost: Vec<u8> = (0..30u8).collect();
        assert_eq!(put(&t, Some("bytes */*"), b""), (StatusCode::PERMANENT_REDIRECT, Some(0)), "nothing stored yet");
        assert_eq!(put(&t, Some("bytes 0-9/*"), &ghost[..10]), (StatusCode::PERMANENT_REDIRECT, Some(10)));
        assert_eq!(put(&t, Some("bytes 20-29/30"), &ghost[20..]), (StatusCode::PERMANENT_REDIRECT, Some(10)), "a gap");
        assert_eq!(put(&t, Some("bytes 10-29/30"), &ghost[10..]), (StatusCode::OK, None));
        assert_eq!(put(&t, Some("bytes */30"), b""), (StatusCode::OK, None), "complete");
        assert_eq!(put("nope", None, b"x").0, StatusCode::NOT_FOUND);

        // commit: the document, then its attachment (the link named by nothing: the caller's latest upload)
        let name = "tenants/current/documents/users/u-a/publicItems/ghost1";
        let fields = mapvalue::encode_map(&[("msec".to_owned(), mapvalue::Value::Int(90_000))].into_iter().collect());
        let set = Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, name).msg(2, &fields)));
        let att = Out::new().msg(5, &Out::new().str(1, name).str(3, "ghost"));
        let reply = commit_documents(&Out::new().str(1, "tenants/current").msg(2, &set).msg(2, &att).0, "t-x", "u-a").expect("its own document");
        assert_eq!(pb::all(&reply, 1).len(), 2, "one result per write");

        // the upload was taken: it cannot be attached again, and a new one replaces its bytes
        let blob = || with(|s| s.docs[&key("t-x", name).unwrap()].attachments["ghost"].clone());
        let again = || commit_documents(&Out::new().msg(2, &att).0, "t-x", "u-a").expect("its own document");
        let first = blob();
        again();
        assert_eq!(blob(), first);
        upload_token(&issue_upload_uri("t-x", "u-a")); // never sent
        let elsewhere = upload_token(&issue_upload_uri("t-y", "u-a"));
        put(&elsewhere, None, b"another game's");
        again();
        assert_eq!(blob(), first, "only a whole one of this game");
        let t = upload_token(&issue_upload_uri("t-x", "u-a"));
        put(&t, None, &ghost);
        again();
        assert!(blob() == t && !blob_path(&first).exists());

        // another player reads it by the path the score names
        let doc = get_document(&Out::new().str(1, "users/u-a/publicItems/ghost1").0, "t-x", "u-b").expect("the document");
        assert_eq!(mapvalue::map(pb::first(&doc, 2).unwrap())["msec"], mapvalue::Value::Int(90_000));
        let link = pb::string(&issue_attachment_uri(&Out::new().str(1, name).str(4, "ghost").0, "t-x", "u-b").unwrap(), 1);
        assert_eq!(get(link.rsplit('/').next().unwrap()), Some(ghost));
        assert_eq!(get("nope"), None);
        assert!(issue_attachment_uri(&Out::new().str(1, "users/u-x/publicItems/none").0, "t-x", "u-b").is_none());

        // the profile read stays as it was while it names nothing stored
        assert!(bulk_get_documents(&Out::new().str(1, "tenants/current").str(2, "tenants/current/documents/x").0, "t-x", "u-b").is_none());
        let both = bulk_get_documents(&Out::new().str(2, name).str(2, "tenants/current/documents/x").0, "t-x", "u-b").unwrap();
        assert!(pb::first(&both[0], 1).is_some() && pb::string(&both[1], 2).ends_with("/x"));
    }

    #[test]
    fn an_attachment_inside_a_commit() {
        let _g = test_lock();
        reset();
        let name = "tenants/current/documents/users/u-a/profile/p";
        let commit = |case: u64, op: Out| commit_documents(&Out::new().msg(2, &Out::new().msg(case, &op)).0, "t-x", "u-a");
        commit(4, Out::new().str(1, name)); // nothing there yet
        assert!(get_document(&Out::new().str(1, name).0, "t-x", "u-a").is_none());
        commit(3, Out::new().str(1, name).bytes(2, b"picture").str(4, "image/jpeg"));
        assert!(issue_attachment_uri(&Out::new().str(1, name).0, "t-x", "u-b").is_none(), "not a public item");
        let link = pb::string(&issue_attachment_uri(&Out::new().str(1, name).0, "t-x", "u-a").unwrap(), 1);
        assert_eq!(get(link.rsplit('/').next().unwrap()), Some(b"picture".to_vec()));
        commit(4, Out::new().str(1, name));
        assert!(issue_attachment_uri(&Out::new().str(1, name).0, "t-x", "u-a").is_none());
        assert!(get_document(&Out::new().str(1, name).0, "t-x", "u-a").is_some(), "the document stays");
    }

    #[test]
    fn players_write_only_their_own_documents() {
        let _g = test_lock();
        reset();
        let doc = |name: &str| Out::new().msg(1, &Out::new().str(1, name));
        let write = |case: u64, op: Out| Out::new().msg(2, &Out::new().msg(case, &op)).0;
        for (tenant, mine) in [("t-x", "users/u-a/publicItems/g"), (crate::JAMBOREE, "tenants/current/documents/users/u-a/privateItems/Data")] {
            let stored = || get_document(&Out::new().str(1, mine).0, tenant, "u-a");
            assert!(commit_documents(&write(1, doc(mine)), tenant, "u-a").is_some());
            assert!(commit_documents(&write(3, Out::new().str(1, mine).bytes(2, b"mine")), tenant, "u-a").is_some());
            let before = stored().expect("the document");
            let entry = Out::new().str(1, "k").msg(2, &Out::new().varint(3, 1));
            let named = || Out::new().str(1, mine);
            for (case, op) in [(1, doc(mine)), (2, named()), (3, named().bytes(2, b"theirs")), (4, named()), (5, named()), (6, named().msg(2, &entry))] {
                assert!(commit_documents(&write(case, op), tenant, "u-b").is_none(), "write {case}");
            }
            // one foreign write refuses the whole commit
            let both = [write(1, doc("users/u-b/publicItems/g")), write(2, named())].concat();
            assert!(commit_documents(&both, tenant, "u-b").is_none());
            assert!(get_document(&Out::new().str(1, "users/u-b/publicItems/g").0, tenant, "u-b").is_none());
            assert_eq!(stored(), Some(before));
            let link = pb::string(&issue_attachment_uri(&named().0, tenant, "u-a").unwrap(), 1);
            assert_eq!(get(link.rsplit('/').next().unwrap()), Some(b"mine".to_vec()));
        }
        for name in ["", "x", "users/u-a", "users/u-a/publicItems", "users/u-a/publicItems/", "users/u-ab/g", "users/u-b/documents/users/u-c/g", "t-adf89f68-lp1/users/u-b/g"] {
            assert!(!owns("t-x", name, "u-a") && !owns("t-x", name, ""), "{name}");
        }
        assert!(owns("t-x", "users/u-a/documents/users/u-b/g", "u-a"), "stored as it is named");
    }

    #[test]
    fn only_the_owner_reads_private_documents() {
        let _g = test_lock();
        reset();
        for tenant in ["t-x", crate::JAMBOREE] {
            let [private, public] = ["privateItems/Data", "publicItems/g"].map(|p| format!("tenants/current/documents/users/u-a/{p}"));
            for name in [&private, &public] {
                let set = Out::new().msg(3, &Out::new().str(1, name).bytes(2, b"file"));
                commit_documents(&Out::new().msg(2, &set).0, tenant, "u-a").expect("its own document");
            }
            // whether GetDocument, IssueAttachmentUri and BulkGetDocuments give it
            let reads = |name: &str, uid: &str| {
                let one = Out::new().str(1, name);
                let bulk = bulk_get_documents(&Out::new().str(2, name).str(2, &public).0, tenant, uid).unwrap();
                (get_document(&one.0, tenant, uid).is_some(), issue_attachment_uri(&one.0, tenant, uid).is_some(), pb::first(&bulk[0], 1).is_some())
            };
            assert_eq!(reads(&private, "u-a"), (true, true, true));
            assert_eq!(reads(&public, "u-b"), (true, true, true));
            for uid in ["u-b", "u-", ""] {
                assert_eq!(reads(&private, uid), (false, false, false), "{uid}");
            }
            assert_eq!(reads("users/u-a/privateItems/Data", "u-b"), (false, false, false), "by another form of its name");
            let file = Out::new().str(1, &format!("{private}/attachments/data"));
            assert!(issue_attachment_uri(&file.0, tenant, "u-b").is_none() && issue_attachment_uri(&file.0, tenant, "u-a").is_some());
            assert!(bulk_get_documents(&Out::new().str(2, &private).0, tenant, "u-b").is_none(), "as when nothing is stored");
        }
        // one game's token reaches no other game's documents
        let public = "users/u-a/publicItems/g";
        for name in [public.to_owned(), format!("{}/{public}", crate::JAMBOREE), format!("tenants/{}/documents/{public}", crate::JAMBOREE)] {
            for tenant in ["t-y", crate::MARIO_KART_WORLD] {
                assert!(get_document(&Out::new().str(1, &name).0, tenant, "u-a").is_none(), "{name} as {tenant}");
            }
        }
    }

    #[test]
    fn an_admin_deletes_only_the_ghost_of_the_player() {
        let _g = test_lock();
        reset();
        for (tenant, name) in [(crate::MARIO_KART_WORLD, "users/u-a/publicItems/g"), (crate::MARIO_KART_WORLD, "users/u-a/privateItems/d"), (crate::JAMBOREE, "users/u-b/publicItems/g")] {
            let set = Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, name)));
            commit_documents(&Out::new().msg(2, &set).0, tenant, name.split('/').nth(1).unwrap()).expect("its own document");
        }
        assert!(!admin_delete("users/u-a/publicItems/g", Some("u-b")), "a score that names another player's ghost");
        assert!(!admin_delete("users/u-a/privateItems/d", Some("u-a")));
        assert!(!admin_delete("t-adf89f68-lp1/users/u-b/publicItems/g", None) && !admin_delete("users/u-b/publicItems/g", None));
        assert!(admin_delete("users/u-a/publicItems/g", Some("u-a")));
    }

    #[test]
    fn a_single_put_and_too_much() {
        let _g = test_lock();
        reset();
        let t = upload_token(&issue_upload_uri("t-x", "u-a"));
        assert_eq!(put(&t, Some(&format!("bytes 0-{}/*", usize::MAX)), b"x").0, StatusCode::PERMANENT_REDIRECT, "no overflow");
        assert_eq!(put(&t, None, b"whole"), (StatusCode::OK, None));
        let t = upload_token(&issue_upload_uri("t-x", "u-a"));
        assert_eq!(put(&t, Some(&format!("bytes */{}", MAX_BLOB + 1)), b"").0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn names_have_one_key() {
        let data = "tenants/current/documents/users/u-a/privateItems/Data";
        assert_eq!(key(crate::JAMBOREE, data).as_deref(), Some("t-adf89f68-lp1/users/u-a/privateItems/Data"));
        for name in ["tenants/current/documents/users/u-a/publicItems/g", "tenants/current/users/u-a/publicItems/g", "users/u-a/publicItems/g"] {
            assert_eq!(key(crate::MARIO_KART_WORLD, name).as_deref(), Some("users/u-a/publicItems/g"), "as stored before");
            assert_eq!(key("t-x", name).as_deref(), Some("t-x/users/u-a/publicItems/g"));
        }
        for name in ["tenants/t-y/documents/users/u-a/publicItems/g", "t-x/users/u-a/publicItems/g", "x", ""] {
            assert_eq!(key("t-x", name), None, "{name}");
        }
    }
}
