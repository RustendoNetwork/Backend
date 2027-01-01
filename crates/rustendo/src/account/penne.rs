//! The Penne push frontline (`fro-N.hac.lp1.penne.srv.nintendo.net`): the persistent connection the
//! console opens with the login ticket `val.` issued (npln.rs). It is one HTTP/1.1 POST whose chunked
//! request body carries the console's frames and whose held-open response carries ours, both as
//! `u32-LE length` + FlatBuffers envelope (penne_proto.rs).
//!
//! The console runs a strict state machine over it. Each step reads one message and fails the
//! connection on anything else, and a console that cannot finish it reports a 2154 (npns) error,
//! for example while linking an account:
//!
//! 1. we send `HandoverResult(0)` on connect (it waits 70s for it);
//! 2. it sends `RootHash`, a digest per record namespace it holds; we answer a `RootHash` with no
//!    entries ("this server holds no records"), and it replies `SyncComplete`;
//! 3. steady state: it sends requests (`SubscribeTopic`, `PutRecord`, `PowerState`, `DAPresence`,
//!    `ReloadLink`) and waits for an `Ack` naming each one; `Ping` wants a `Pong`.
//!
//! Sleep: every frame we send can wake a sleeping console, which costs it battery and heat. While it
//! sleeps we send no `Ping` and hold friends' presence until it wakes; only friend requests go through.
//!
//! Presence: `DAPresence` says what each signed-in user is doing. A session keeps those claims alive
//! while the console is awake and connected, and takes them back when it sleeps or leaves
//! (console_presence.rs).
//!
//! Push: friend changes on the account service ([`notify_friend`]) and friends' presence go to every
//! linked console of the recipient as a kind-1 message in a `PutRecord`, addressed to the console account and routed
//! to the system friends module. A frontline is found by its login ticket (`val.` saves ticket ->
//! penne id) and a recipient by the account links (`god.` saves penne id -> console account -> NSA).
//!
//! shortcut: a console that is offline when the event happens never gets it (no outbox); it sees the
//! change on its next friend list refresh. A frontline whose ticket is unknown still runs, without
//! push. Invitations are not pushed.
//!
//! The `PowerState` and `DAPresence` payloads and the fields a friend event needs were read from
//! OpenPak's nx-penne and nx-baas (AGPL-3.0-only; README Credits).

use super::{
    App, Data,
    console_presence::{self, Claim},
    penne_proto::{self as proto, Table, kind},
};
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    collections::{HashMap, HashSet},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
};
use tokio::sync::{Notify, Semaphore, mpsc};

/// How often an awake console is pinged, so routers on the way keep the connection. 60s is the `idle`
/// Nintendo's own `persistent_connection_params_simple` gives (npln.rs `conn_params`).
const PING_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a frontline may say nothing before it is closed. A console that lost its connection in its sleep
/// leaves no other trace, as we send it nothing. An awake one answers a Ping every minute.
/// Same as the Penne timeouts of the nginx in front (deploy/nginx).
const SILENCE: std::time::Duration = std::time::Duration::from_secs(4 * 3600);

/// How long a frontline without a known login ticket lasts, however much it says. Not refused outright: a
/// console whose ticket is gone would try again at once, over and over.
const UNKNOWN_FOR: std::time::Duration = std::time::Duration::from_secs(600);

/// How long a frame may wait for room in a full queue. A console that takes nothing for this long is gone.
const SEND_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Frontlines one console may hold: it can have more than one while reconnecting. A new one ends the oldest.
const MAX_PER_CONSOLE: usize = 4;

/// Places for frontlines with and without a known ticket. Apart, so nobody without a ticket can take a
/// console's place; together well under sni-router's connection cap, so other services keep theirs.
static KNOWN: Semaphore = Semaphore::const_new(4096);
static UNKNOWN: Semaphore = Semaphore::const_new(512);

/// A frontline's queue, whether its console is asleep, and the signal that ends it for a newer one.
type Line = (mpsc::WeakSender<Bytes>, Arc<AtomicBool>, Arc<Notify>);

/// Live frontlines by penne id (one console can hold more than one while reconnecting). Weak, so
/// a session that ends still closes its response.
static LIVE: LazyLock<Mutex<HashMap<String, Vec<Line>>>> = LazyLock::new(Default::default);

/// Queues one frame on every live frontline of a penne registration; returns how many took it.
/// Never blocks: a frontline whose queue is full misses this frame. Without `wake`, sleeping consoles
/// are left alone.
fn push(penne: &str, frame: &[u8], wake: bool) -> usize {
    let live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let senders = live.get(penne).map_or(&[][..], Vec::as_slice);
    senders.iter().filter(|(_, asleep, _)| wake || !asleep.load(Relaxed)).filter_map(|(w, ..)| w.upgrade()).filter(|tx| tx.try_send(Bytes::from(frame.to_vec())).is_ok()).count()
}

/// Sends `kind` (`friend_request_received`, `friend_request_authorized`, `friend_deleted`) about
/// account `about` to every console where account `to` is linked. Called inside the account store's
/// write, so it only queues frames.
///
/// The body carries `type`, an event `id` and `friendId` (the other side's NSA id). The console drops
/// a received request that does not say which channel it came by.
pub(super) fn notify_friend(d: &Data, to: u64, kind: &str, about: u64) {
    let Some(about) = d.accounts.get(&about) else { return };
    let mut body = serde_json::json!({ "type": kind, "id": format!("{:016x}", crate::util::random_u64()), "friendId": about.baas_id });
    if kind == "friend_request_received" {
        body["value"] = serde_json::json!({ "channels": ["FRIEND_CODE"] });
    }
    deliver(d, &[to], kind, &body.to_string());
}

/// Queues one friends-module event on every console where any of the accounts `to` is linked.
pub(super) fn deliver(d: &Data, to: &[u64], kind: &str, body: &str) {
    let nsa_ids: HashSet<String> = to.iter().filter_map(|p| d.accounts.get(p)).map(|a| a.baas_id.to_ascii_lowercase()).collect();
    if nsa_ids.is_empty() {
        return;
    }
    let now = crate::util::now();
    // Nobody looks at presence on a sleeping console: it gets the latest when it wakes (`Console::missed`).
    let wake = kind != "presence_updated";
    let mut sent = 0;
    for (penne, accounts) in &d.penne_links {
        for (console_account, nsa) in accounts {
            if !nsa_ids.contains(&nsa.to_ascii_lowercase()) {
                continue;
            }
            if let Some(frame) = proto::build_message(kind, proto::FRIENDS_RECEIVER, console_account, body, now) {
                sent += push(penne, &proto::frame(&frame), wake);
            }
        }
    }
    tracing::info!(target: "penne", kind, to = to.len(), sent, "friend event");
}

fn host(h: &HeaderMap) -> String {
    h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase()
}

/// The console reports its last frontline attempt back on its Penne-family requests: `X-Fro-Result`
/// is the result code it recorded, `X-Login-Try` how many times it has tried, `X-Npc`/`X-Execution`
/// its own state counters. Logged whenever not the all-zero value, so the console tells us directly
/// why a login or frontline failed.
fn log_fro_result(headers: &HeaderMap) {
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let fro = h("x-fro-result");
    if !fro.is_empty() && fro != "000-0000" {
        tracing::info!(target: "nalink", fro_result = %fro, login_try = %h("x-login-try"),
            npc = %h("x-npc"), execution = %h("x-execution"), host = %host(headers),
            "console reports last frontline result");
    }
}

/// Takes any request on a `fro-` host before route matching, whatever path or method the console
/// uses, and runs it as a frontline session. Every other host falls through to normal routing.
pub(super) async fn frontline_intercept(
    State(app): State<Arc<App>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    log_fro_result(req.headers());
    if !host(req.headers()).starts_with("fro-") {
        return next.run(req).await;
    }
    let ticket = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let penne = ticket.and_then(|t| app.db.read(|d| d.penne_tickets.get(&crate::util::token_key(t.trim())).map(|(p, _)| p.clone())));
    // A sleeping console still reconnects, and repeats the presence of the game it suspended.
    let asleep = req.headers().get("x-power-state").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("sleep") || v.eq_ignore_ascii_case("asleep"));
    tracing::info!(target: "penne", host = %host(req.headers()), uri = %req.uri(), known = penne.is_some(), asleep, "frontline opened");
    let asleep = Arc::new(AtomicBool::new(asleep));
    let console = penne.clone().map(|penne| Console { app, penne, asleep: asleep.clone(), claims: HashMap::new() });
    frontline(penne, console, asleep, req.into_body())
}

/// Starts a frontline session and returns its held-open response, registered for push under
/// `penne` when the console is known.
fn frontline(penne: Option<String>, console: Option<Console>, asleep: Arc<AtomicBool>, body: Body) -> Response {
    let known = penne.is_some();
    let Ok(place) = if known { &KNOWN } else { &UNKNOWN }.try_acquire() else {
        tracing::warn!(target: "penne", known, "too many frontlines, refusing one");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let replaced: Arc<Notify> = Default::default();
    // Room for a burst: many friends can change presence at once.
    let (tx, rx) = mpsc::channel(64);
    // Cannot fail: the channel is new and has room.
    let _ = tx.try_send(Bytes::from(proto::handover_frame()));
    if let Some(p) = penne {
        let mut live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|_, v| {
            v.retain(|(w, ..)| w.upgrade().is_some_and(|tx| !tx.is_closed()));
            !v.is_empty()
        });
        let lines = live.entry(p).or_default();
        while lines.len() >= MAX_PER_CONSOLE {
            lines.remove(0).2.notify_one();
        }
        lines.push((tx.downgrade(), asleep.clone(), replaced.clone()));
    }
    tokio::spawn(async move {
        let _place = place;
        let mut console = console;
        tokio::select! {
            _ = session(body, tx, &mut console, &asleep) => {}
            _ = replaced.notified() => tracing::info!(target: "penne", "frontline replaced by a newer one"),
            _ = tokio::time::sleep(UNKNOWN_FOR), if !known => tracing::info!(target: "penne", "frontline without a known ticket closed"),
        }
        if let Some(c) = console {
            c.disconnected();
        }
    });
    ([(header::CONTENT_TYPE, "application/octet-stream")], Body::from_stream(Downlink(rx))).into_response()
}

/// The response body: our frames, as the session queues them. Ends (closing the connection) when the
/// session drops its sender. Deliberately sends no keepalive bytes: the console parses this stream
/// as length-prefixed frames, so any filler would desync it.
struct Downlink(mpsc::Receiver<Bytes>);

impl futures_core::Stream for Downlink {
    type Item = Result<Bytes, std::convert::Infallible>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

/// The console behind a frontline whose ticket is known, and the presence it reports.
struct Console {
    app: Arc<App>,
    penne: String,
    /// Kept by [`session`], shared with [`LIVE`].
    asleep: Arc<AtomicBool>,
    /// Device account -> (pid, NSA id, latest claim), kept while asleep to restore on waking.
    claims: HashMap<String, (u64, String, Claim)>,
}

impl Console {
    /// Takes what a frame says about the console's users; any frame also renews what stands.
    fn heard(&mut self, frame: &[u8]) {
        let Some(root) = Table::root(frame) else { return };
        let payload = root.table(1);
        match root.u8(0) {
            Some(kind::POWER_STATE) if payload.and_then(power_state) == Some("Sleep") => {
                for (device, (pid, ..)) in &self.claims {
                    console_presence::withdraw(&self.app, *pid, device, false);
                }
            }
            Some(kind::DA_PRESENCE) => {
                let claim = payload.and_then(|p| {
                    let presence = p.table(2)?;
                    // FlatBuffers leaves a zero (offline) state out.
                    Some((p.str(0)?, p.str(1)?, Claim::from_frame(presence.u8(0).unwrap_or(0), presence.str(1).unwrap_or(""))))
                });
                match claim.and_then(|(device, nsa, claim)| Some((device, self.owner(device, nsa)?, nsa, claim))) {
                    Some((device, pid, nsa, claim)) => {
                        tracing::debug!(target: "penne", pid, state = ?claim.state, asleep = self.asleep.load(Relaxed), "presence");
                        self.claims.insert(device.to_ascii_lowercase(), (pid, nsa.to_string(), claim));
                    }
                    None => tracing::warn!(target: "penne", "presence for a user not linked on this console ignored"),
                }
            }
            _ => {}
        }
        // A profile unlinked (or linked to someone else) since its last frame no longer speaks for them.
        let mut claims = std::mem::take(&mut self.claims);
        claims.retain(|device, (pid, nsa, _)| self.owner(device, nsa) == Some(*pid));
        self.claims = claims;
        if !self.asleep.load(Relaxed) {
            for (device, (pid, _, claim)) in &self.claims {
                console_presence::publish(&self.app, *pid, device, claim.clone());
            }
        }
    }

    /// The account a presence frame speaks for: the one its device account is linked to, else the NSA
    /// if it was linked over this console's own penne id. Device account ids are random, and known only
    /// to their console and the services it signs in to.
    fn owner(&self, device: &str, nsa: &str) -> Option<u64> {
        self.app.db.read(|d| {
            if let Some(a) = d.device_accounts.get(&device.to_ascii_lowercase()) {
                return a.pid;
            }
            let linked = d.penne_links.get(&self.penne)?.values().any(|v| v.eq_ignore_ascii_case(nsa));
            d.accounts.values().find(|a| linked && a.baas_id.eq_ignore_ascii_case(nsa)).map(|a| a.pid)
        })
    }

    /// Frames for the presence changes its users' friends had while it was asleep or not connected.
    fn missed(&self) -> Vec<Vec<u8>> {
        let users: Vec<(String, u64)> = self.app.db.read(|d| {
            let links = d.penne_links.get(&self.penne).into_iter().flatten();
            links.filter_map(|(account, nsa)| Some((account.clone(), d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(nsa))?.pid))).collect()
        });
        let now = crate::util::now();
        let message = |account: &str, body: String| proto::build_message("presence_updated", proto::FRIENDS_RECEIVER, account, &body, now);
        users.iter().flat_map(|(account, pid)| console_presence::missed(&self.app, *pid).into_iter().filter_map(|b| message(account, b))).collect()
    }

    /// Its frontline ended. With another one open and awake, that one speaks for its users: ending their claims
    /// early could show them offline until its next Pong, up to a minute later.
    fn disconnected(self) {
        let live = LIVE.lock().unwrap_or_else(|e| e.into_inner()).get(&self.penne).is_some_and(|l| l.iter().any(|(w, asleep, _)| !asleep.load(Relaxed) && w.upgrade().is_some()));
        if live {
            return;
        }
        for (device, (pid, ..)) in &self.claims {
            console_presence::withdraw(&self.app, *pid, device, true);
        }
    }
}

/// The state in a `PowerState` payload, as the word its Ack carries. The field is a number, not a
/// string: 0 (left out by FlatBuffers) awake, 1 asleep. Unanswered, or answered with the wrong word,
/// the console drops the frontline 10s later.
fn power_state(payload: Table) -> Option<&'static str> {
    match payload.u16(0).unwrap_or(0) {
        0 => Some("Awake"),
        1 => Some("Sleep"),
        _ => None,
    }
}

/// Queues one frame for the console; false when it is gone or takes nothing.
async fn send(tx: &mpsc::Sender<Bytes>, frame: &[u8]) -> bool {
    tx.send_timeout(Bytes::from(proto::frame(frame)), SEND_WAIT).await.is_ok()
}

/// Reads the console's frames off the request body and queues an answer for each. When the uplink
/// ends the downlink stays open until the console hangs up (dropping the response body), so a client
/// that sends a finite body still gets a held-open frontline.
async fn session(body: Body, tx: mpsc::Sender<Bytes>, console: &mut Option<Console>, asleep: &AtomicBool) {
    let mut uplink = body.into_data_stream();
    let mut frames = proto::FrameReader::default();
    let mut steady = false;
    let mut ping = tokio::time::interval(PING_EVERY);
    // Not the default burst: a console that wakes must not get a Ping for every minute it slept.
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Counts from the last word heard: our own Pings do not extend it.
    let mut silence = std::pin::pin!(tokio::time::sleep(SILENCE));
    loop {
        let chunk = tokio::select! {
            c = std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut uplink), cx)) => c,
            _ = &mut silence => {
                tracing::info!(target: "penne", "nothing heard for hours");
                break;
            }
            _ = tx.closed() => break,
            _ = ping.tick(), if steady && !asleep.load(Relaxed) => {
                let now = crate::util::now();
                if !send(&tx, &proto::build_ping(now, now)).await {
                    break;
                }
                tracing::debug!(target: "penne", "ping sent");
                continue;
            }
        };
        match chunk {
            Some(Ok(data)) => {
                silence.as_mut().reset(tokio::time::Instant::now() + SILENCE);
                frames.push(&data);
            }
            Some(Err(e)) => {
                tracing::info!(target: "penne", error = %e, "frontline uplink failed");
                break;
            }
            None => {
                tracing::debug!(target: "penne", "frontline uplink ended; holding the downlink");
                let _ = tokio::time::timeout(SILENCE, tx.closed()).await;
                break;
            }
        }
        loop {
            match frames.next() {
                Ok(Some(frame)) => {
                    let root = Table::root(&frame);
                    let ty = root.and_then(|r| r.u8(0));
                    let mut catch_up = false;
                    if !steady && ty == Some(kind::SYNC_COMPLETE) {
                        steady = true;
                        ping.reset_immediately();
                        catch_up = !asleep.load(Relaxed);
                    }
                    if ty == Some(kind::POWER_STATE)
                        && let Some(state) = root.and_then(|r| r.table(1)).and_then(power_state)
                    {
                        let slept = asleep.swap(state == "Sleep", Relaxed);
                        catch_up = steady && slept && state == "Awake";
                    }
                    if let Some(reply) = answer(&frame) {
                        if !send(&tx, &reply).await {
                            return;
                        }
                    }
                    if let Some(c) = console.as_mut() {
                        c.heard(&frame);
                    }
                    // After the Ack: the console waits for that first.
                    if catch_up {
                        for missed in console.as_ref().map(Console::missed).unwrap_or_default() {
                            if !send(&tx, &missed).await {
                                return;
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    // Dropping the sender ends the response; the console reconnects from the handover.
                    tracing::warn!(target: "penne", error = %e, "frontline stream broken; closing");
                    return;
                }
            }
        }
    }
    tracing::info!(target: "penne", "frontline closed");
}

/// The reply one console frame needs, if any.
fn answer(frame: &[u8]) -> Option<Vec<u8>> {
    let Some(root) = Table::root(frame) else {
        tracing::warn!(target: "penne", len = frame.len(), "undecodable frame ignored");
        return None;
    };
    let ty = root.u8(0).unwrap_or(0);
    let payload = root.table(1);
    let text = |id| payload.and_then(|p| p.str(id));
    let now = crate::util::now();
    let ack = |name: &str| proto::build_ack(name, now);
    let reply = match ty {
        kind::ROOT_HASH => Some(proto::build_empty_root_hash(now)),
        // Ping carries three u64s; Pong echoes the first.
        kind::PING => Some(proto::build_pong(payload.and_then(|p| p.u64(0)).unwrap_or(0), now)),
        // `{1: bool retry, 2: "", 3: topic}` (seen live: `openpak_news`, `nx_data_<title id>`). The
        // console re-sends it with the retry flag ~8s later until an Ack with this exact name.
        kind::SUBSCRIBE_TOPIC => Some(ack("topic.subscription")),
        // Its own record upload/delete: `{0: [Entry]}`, Entry `{0: kind, 1: Record}`, Record
        // `{0: name, ..}`. The Ack names the record.
        kind::PUT_RECORD | kind::DELETE_RECORD => {
            let entry = payload.and_then(|p| p.vec_table(0, 0));
            entry.and_then(|e| e.table(1)).and_then(|r| r.str(0)).map(ack)
        }
        kind::POWER_STATE => payload.and_then(power_state).map(ack),
        // `reload_link-<8 hex>`, seen live; acked with the whole string it sent.
        kind::RELOAD_LINK => text(0).filter(|s| s.starts_with("reload_link-")).map(ack),
        // Its presence for one signed-in account: `{0: device account, 1: nsa id, ..}`. The Ack it
        // waits for is `<nsa>/<device account>`; until then it publishes nothing else.
        kind::DA_PRESENCE => match (text(0), text(1)) {
            (Some(device), Some(nsa)) => Some(ack(&format!("{nsa}/{device}"))),
            _ => None,
        },
        // SyncComplete, Ack, Pong, Hi, Idle...: nothing owed. LeafHash only follows a RootHash that
        // listed entries, which ours never does.
        _ => None,
    };
    let logged = if ty == kind::SYNC_COMPLETE { "sync complete" } else { "frame" };
    // shortcut: bytes logged while the console's 10s drop after its last frame is unexplained (the
    // frames carry ids, no credentials); drop `hex` once the steady state holds.
    let hex: String = frame.iter().take(512).map(|b| format!("{b:02x}")).collect();
    tracing::info!(target: "penne", kind = ty, answered = reply.is_some(), detail = ?text(0).or(text(1)), %hex, "{logged}");
    if ty == kind::LEAF_HASH {
        tracing::warn!(target: "penne", namespace = ?text(0), "unexpected LeafHash drill-down left unanswered");
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    fn ack_name(reply: &[u8]) -> String {
        let root = Table::root(reply).unwrap();
        assert_eq!(root.u8(0), Some(kind::ACK));
        root.table(1).unwrap().str(0).unwrap().to_string()
    }

    #[test]
    fn answers_the_requests_the_console_waits_on() {
        // A console-style RootHash: count 20, its own digests ignored.
        let rh = proto::build_empty_root_hash(1);
        let reply = answer(&rh).unwrap();
        let root = Table::root(&reply).unwrap();
        assert_eq!((root.u8(0), root.str(2)), (Some(kind::ROOT_HASH), Some("NX")));
        assert!(root.table(1).unwrap().vec_table(0, 0).is_none());

        assert!(answer(&proto::build_pong(7, 1)).is_none(), "a Pong needs no reply");
        let ack = proto::build_ack("topic.subscription", 1);
        assert!(answer(&ack).is_none(), "an Ack needs no reply");
        assert!(answer(b"\xff\xff").is_none());
    }

    #[test]
    fn acks_carry_the_expected_names() {
        // Console-style requests, each needing an Ack with a specific name.
        assert_eq!(ack_name(&answer(&proto::build_power_state(None)).unwrap()), "Awake");
        assert_eq!(ack_name(&answer(&proto::build_power_state(Some(1))).unwrap()), "Sleep");
        assert!(answer(&proto::build_power_state(Some(7))).is_none(), "a wrong word is worse than none");
        assert_eq!(ack_name(&answer(&proto::build_strings(kind::DA_PRESENCE, &["dev1", "nsa1"])).unwrap()), "nsa1/dev1");
        assert_eq!(ack_name(&answer(&proto::build_strings(kind::RELOAD_LINK, &["reload_link-"])).unwrap()), "reload_link-");
        assert!(answer(&proto::build_strings(kind::RELOAD_LINK, &["other"])).is_none());
        assert_eq!(ack_name(&answer(&proto::build_put_record("c-storage.summary")).unwrap()), "c-storage.summary");
        assert_eq!(ack_name(&answer(&proto::build_strings(kind::SUBSCRIBE_TOPIC, &[])).unwrap()), "topic.subscription");
    }

    /// Reads one HTTP chunk's data.
    async fn read_chunk(r: &mut BufReader<tokio::net::TcpStream>) -> Vec<u8> {
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        let n = usize::from_str_radix(line.trim(), 16).unwrap();
        let mut data = vec![0; n + 2];
        r.read_exact(&mut data).await.unwrap();
        data.truncate(n);
        data
    }

    /// The whole point: the server must answer frames on the request body while the response is
    /// still streaming. Real TCP, real hyper, chunked both ways.
    #[tokio::test]
    async fn full_duplex_over_http1() {
        let app = axum::Router::new().fallback(|req: axum::extract::Request| async { frontline(Some("duplex-test".into()), None, Default::default(), req.into_body()) });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut r = BufReader::new(sock);
        r.get_mut()
            .write_all(b"POST / HTTP/1.1\r\nHost: fro-3.hac.lp1.penne.srv.nintendo.net\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        loop {
            line.clear();
            r.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        assert_eq!(read_chunk(&mut r).await, proto::handover_frame());

        let rh = proto::frame(&proto::build_empty_root_hash(1));
        let req = [format!("{:x}\r\n", rh.len()).into_bytes(), rh, b"\r\n".to_vec()].concat();
        r.get_mut().write_all(&req).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_chunk(&mut r)).await.expect("no sync answer");
        let root = Table::root(&got[4..]).unwrap();
        assert_eq!((root.u8(0), root.str(2)), (Some(kind::ROOT_HASH), Some("NX")));

        // SyncComplete puts the session in its steady state: the server Pings at once.
        let sc = proto::frame(&proto::build_strings(kind::SYNC_COMPLETE, &[]));
        let req = [format!("{:x}\r\n", sc.len()).into_bytes(), sc, b"\r\n".to_vec()].concat();
        r.get_mut().write_all(&req).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_chunk(&mut r)).await.expect("no ping");
        assert_eq!(Table::root(&got[4..]).unwrap().u8(0), Some(kind::PING));

        // Push: a frame queued for this penne id arrives on the open response.
        let msg = proto::frame(&proto::build_message("friend_deleted", proto::FRIENDS_RECEIVER, &"0".repeat(32), "{}", 1).unwrap());
        assert_eq!(push("duplex-test", &msg, false), 1);
        assert_eq!(push("someone-else", &msg, true), 0);
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_chunk(&mut r)).await.expect("no push");
        assert_eq!(got, msg);
    }

    /// Time is paused, so hours pass at once: no Ping reaches a sleeping console, and one that wakes gets
    /// one, not a burst for the time it slept.
    #[tokio::test(start_paused = true)]
    async fn a_sleeping_console_is_left_alone() {
        let (up, body) = mpsc::channel(8);
        let asleep: Arc<AtomicBool> = Default::default();
        let mut down = frontline(Some("sleep-test".into()), None, asleep, Body::from_stream(Downlink(body))).into_body().into_data_stream();
        // Kinds that arrive within `secs`.
        let mut kinds = async |secs| {
            let mut got = vec![];
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
            let next = |cx: &mut Context<'_>| futures_core::Stream::poll_next(Pin::new(&mut down), cx);
            let mut next = next;
            while let Ok(f) = tokio::time::timeout_at(end, std::future::poll_fn(&mut next)).await {
                got.push(Table::root(&f.unwrap().unwrap()[4..]).unwrap().u8(0).unwrap());
            }
            got
        };
        let say = async |frame: Vec<u8>| up.send(Bytes::from(proto::frame(&frame))).await.unwrap();
        let msg = proto::frame(&proto::build_ping(0, 1));
        let pings = |k: &[u8]| k.iter().filter(|&&k| k == kind::PING).count();

        say(proto::build_strings(kind::SYNC_COMPLETE, &[])).await;
        assert_eq!(pings(&kinds(290).await), 5, "one at once, then one a minute");

        say(proto::build_power_state(Some(1))).await;
        assert_eq!(kinds(3 * 3600).await, [kind::ACK], "hours asleep: only the Ack for going to sleep");
        assert_eq!((push("sleep-test", &msg, false), push("sleep-test", &msg, true)), (0, 1));
        assert_eq!(kinds(1).await.len(), 1);

        say(proto::build_power_state(None)).await;
        let woke = kinds(30).await;
        assert_eq!((woke.len(), pings(&woke)), (2, 1), "the Ack and one Ping: {woke:?}");

        // Its connection is lost while it sleeps: the frontline does not stay forever.
        say(proto::build_power_state(Some(1))).await;
        assert_eq!(kinds(60).await, [kind::ACK]);
        let end = std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut down), cx));
        assert!(tokio::time::timeout(SILENCE, end).await.expect("still open").is_none());
        assert_eq!(push("sleep-test", &msg, true), 0);
    }

    /// Waits for a frontline to close, and says after how long.
    async fn open_for(down: Response) -> std::time::Duration {
        let (t, mut down) = (tokio::time::Instant::now(), down.into_body().into_data_stream());
        while std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut down), cx)).await.is_some() {}
        t.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn frontlines_are_limited() {
        let line = |penne: Option<&str>, asleep| {
            let (up, body) = mpsc::channel(8);
            (up, frontline(penne.map(Into::into), None, Arc::new(AtomicBool::new(asleep)), Body::from_stream(Downlink(body))))
        };
        let sync = || Bytes::from(proto::frame(&proto::build_strings(kind::SYNC_COMPLETE, &[])));

        // Without a known ticket: closed after minutes, also when it keeps talking.
        let (up, down) = line(None, false);
        tokio::spawn(async move { while up.send(sync()).await.is_ok() { tokio::time::sleep(std::time::Duration::from_secs(60)).await } });
        assert_eq!(open_for(down).await.as_secs(), UNKNOWN_FOR.as_secs());

        // An awake console that is pinged but never answers does not stay either.
        let (up, down) = line(Some("mute-test"), false);
        up.send(sync()).await.unwrap();
        assert_eq!(open_for(down).await.as_secs(), SILENCE.as_secs());

        // One console's newest frontlines stay; the oldest makes room.
        let mut lines: Vec<_> = (0..=MAX_PER_CONSOLE).map(|_| line(Some("many-test"), true)).collect();
        assert_eq!(open_for(lines.remove(0).1).await.as_secs(), 0);
        assert_eq!(push("many-test", b"x", true), MAX_PER_CONSOLE);

        // No places left for strangers: refused, while a known console still gets in.
        let _all = UNKNOWN.try_acquire_many(UNKNOWN.available_permits() as u32).unwrap();
        assert_eq!(line(None, false).1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(line(Some("known-test"), false).1.status(), StatusCode::OK);
    }
}
