//! Friends, blocked players, presence and lobby messages for Splatoon 3. Who is a friend or blocked comes from
//! people.rs, who is online from friends.rs; the messages are this game's.
//!
//! Message order and timing adapted from OpenPak's npln server (`titles/splatoon-3/npln`: friends.go, presence.go,
//! lobby.go), Copyright the OpenPak contributors, AGPL-3.0-only.

use super::{Answer, TENANT, last, people, send, stream};
use crate::matchmaking::user_name;
use crate::pb::{self, Out, now, seconds};
use crate::{friends, mapvalue, ugc};
use axum::response::Response;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::{Sender, channel};
use tokio::time::{interval, sleep};

/// The friend list says it speaks again within 50 s, and does at half that.
const FRIENDS_ALIVE: u64 = 50;
/// How much of the friend list goes in one message.
const CHUNK: usize = 4096;

fn friend_user(uid: &str, friend: &str) -> Out {
    Out::new()
        .str(1, &format!("{}/friendUsers/{friend}", user_name(TENANT, uid)))
        .str(2, &user_name(TENANT, friend))
        .str(3, &friends::hex_id(friend))
        .msg(4, &Out::new().varint(2, 1).varint(3, 1)) // each sees the other's presence
}

/// ListFriendUsers
pub fn friend_users(uid: &str) -> Vec<u8> {
    people::friends(uid).iter().fold(Out::new(), |o, f| o.msg(1, &friend_user(uid, f))).0
}

fn blocking_user(uid: &str, blocked: &str) -> Out {
    Out::new()
        .str(1, &format!("{}/blockingUsers/{blocked}", user_name(TENANT, uid)))
        .str(2, &user_name(TENANT, blocked))
        .str(3, &friends::hex_id(blocked))
}

/// ListBlockingUsers
pub fn blocking_users(uid: &str) -> Vec<u8> {
    people::blocked(uid).iter().fold(Out::new(), |o, b| o.msg(1, &blocking_user(uid, b))).0
}

/// The lists as SubscribeFriendUsers' messages {1 repeated friend {1 id, 2 user}, 2 repeated blocked {1 id, 2 user},
/// 3 keep-alive interval}: the interval is in the first alone, and alone when both lists are empty.
fn friend_accounts(uid: &str) -> Vec<Vec<u8>> {
    let mut messages = vec![Out::new()];
    let friends = people::friends(uid).into_iter().map(|f| (1, friend_user(uid, &f), f));
    let blocked = people::blocked(uid).into_iter().map(|b| (2, blocking_user(uid, &b), b));
    for (field, user, who) in friends.chain(blocked) {
        let account = Out::new().str(1, &friends::hex_id(&who)).msg(2, &user);
        if messages.last().is_some_and(|m| !m.0.is_empty() && m.0.len() + account.0.len() > CHUNK) {
            messages.push(Out::new());
        }
        let m = messages.pop().unwrap_or_default();
        messages.push(m.msg(field, &account));
    }
    let first = std::mem::take(&mut messages[0]);
    messages[0] = first.msg(3, &seconds(FRIENDS_ALIVE));
    messages.into_iter().map(|m| m.0).collect()
}

pub fn friend_stream(uid: String) -> Response {
    stream(move |tx| async move {
        let mut sent = Vec::new();
        let mut quiet = 0;
        while !tx.is_closed() {
            people::refresh(&uid).await;
            let list = friend_accounts(&uid);
            if sent != list {
                for m in &list {
                    send(&tx, m);
                }
                (sent, quiet) = (list, 0);
            } else if quiet >= FRIENDS_ALIVE / 2 {
                send(&tx, &Out::new().msg(3, &seconds(FRIENDS_ALIVE)).0);
                quiet = 0;
            }
            quiet += 1;
            sleep(Duration::from_secs(1)).await;
        }
    })
}

/// {1 how often, 2 how long without one before the game gives up}
fn heartbeat() -> Out {
    Out::new().msg(1, &seconds(30)).msg(2, &seconds(50))
}

/// What the server says on KeepAlive: at once, on its beat, and after each presence change.
pub fn keep_alive_ack() -> Vec<u8> {
    Out::new().msg(1, &heartbeat()).0
}

/// Each friend's presence {1 name, 2 online or offline, 3 attributes}, by name; `only` when the game asked for some.
fn presences(uid: &str, only: &[String]) -> Vec<(String, Vec<u8>)> {
    let named = people::friends(uid).into_iter().map(|f| (format!("{}/presence", user_name(TENANT, &f)), f));
    named
        .filter(|(name, _)| only.is_empty() || only.contains(name))
        .map(|(name, f)| {
            let online = friends::presence(&f);
            let p = Out::new().str(1, &name).varint(2, if online.is_some() { friends::ONLINE } else { friends::OFFLINE });
            let p = online.unwrap_or_default().iter().fold(p, |p, (k, v)| p.msg(3, &Out::new().str(1, k).msg(2, &mapvalue::encode(v))));
            (name, p.0)
        })
        .collect()
}

fn presence_message(changed: &[&Vec<u8>], all: &[(String, Vec<u8>)]) -> Vec<u8> {
    let token = all.iter().fold(Out::new(), |o, (name, _)| {
        let uid = last(name.trim_end_matches("/presence"));
        o.msg(1, &Out::new().str(1, uid).str(2, ""))
    });
    let list = changed.iter().fold(Out::new(), |o, p| o.bytes(1, p));
    Out::new().msg(1, &list.str(2, &ugc::b64_encode(&token.0))).0
}

/// SubscribePresences {2 which}: a heartbeat, everyone's presence, "that is all", then what changes.
pub fn presence_stream(request: &[u8], uid: String) -> Response {
    let only: Vec<String> = pb::all(request, 2).into_iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
    stream(move |tx| async move {
        let beat = Out::new().msg(3, &heartbeat()).0;
        send(&tx, &beat);
        let mut known: HashMap<String, Vec<u8>> = HashMap::new();
        let mut seconds = 0u64;
        while !tx.is_closed() {
            people::refresh(&uid).await;
            let all = presences(&uid, &only);
            let changed: Vec<&Vec<u8>> = all.iter().filter(|(n, p)| known.get(n) != Some(p)).map(|(_, p)| p).collect();
            if !changed.is_empty() {
                send(&tx, &presence_message(&changed, &all));
            }
            known = all.into_iter().collect();
            if seconds == 0 {
                send(&tx, &Out::new().msg(2, &Out::new()).0);
            } else if seconds.is_multiple_of(30) {
                send(&tx, &beat);
            }
            seconds += 1;
            sleep(Duration::from_secs(1)).await;
        }
    })
}

const BEAT: Duration = Duration::from_secs(20);

/// SubscribeMaintenanceSchedules: none, said again now and then.
pub fn maintenance() -> Response {
    stream(|tx| async move {
        let mut beat = interval(BEAT);
        loop {
            beat.tick().await;
            if !send(&tx, &Out::new().msg(2, &Out::new()).0) {
                return;
            }
        }
    })
}

// ---- lobby messages: invitations and what the lobby's other players do

struct Listener {
    uid: String,
    lobby: String,
    tx: Sender<Vec<u8>>,
}

static LISTENERS: Mutex<Vec<Listener>> = Mutex::new(Vec::new());

/// Where a listener is in the messages. The game wants each later than the one before.
fn resume_token() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    format!("{{\"v\":1,\"t\":\"{ms}-{}\"}}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// RecvMessage {2 lobby}, a stream of {1 message | 2 keep-alive {1 idle limit, 2 resume token}}.
/// shortcut: a message sent while its receiver is not listening is lost, the resume token brings nothing back.
pub fn lobby_stream(request: &[u8], uid: String) -> Response {
    let (tx, mut messages) = channel(64);
    let lobby = last(&pb::string(request, 2)).to_owned();
    LISTENERS.lock().unwrap_or_else(|e| e.into_inner()).push(Listener { uid, lobby, tx });
    stream(move |tx| async move {
        let mut beat = interval(BEAT);
        loop {
            let m = tokio::select! {
                Some(m) = messages.recv() => m,
                _ = beat.tick() => Out::new().msg(2, &Out::new().msg(1, &seconds(60)).str(2, &resume_token())).0,
                _ = tx.closed() => return,
            };
            send(&tx, &m);
        }
    })
}

/// SendMessage {2 receivers, 3 body} and SendLobbyMessage {2 lobby, 3 body}. A sender who names themselves gets their
/// message back; the game waits for it.
pub fn lobby(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let named: Vec<String> = pb::all(request, 2).into_iter().map(|n| last(&String::from_utf8_lossy(n)).to_owned()).collect();
    let to_lobby = match method {
        "SendMessage" => false,
        "SendLobbyMessage" => true,
        _ => return None,
    };
    let message = Out::new()
        .bytes(1, pb::first(request, 3).unwrap_or_default())
        .str(2, &user_name(TENANT, uid))
        .str(4, &resume_token())
        .msg(5, &seconds(now()));
    let message = Out::new().msg(1, &message).0;
    let mut all = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|l| !l.tx.is_closed());
    let to = all.iter().filter(|l| named.iter().any(|n| !n.is_empty() && n == if to_lobby { &l.lobby } else { &l.uid }));
    let reached = to.filter(|l| l.tx.try_send(message.clone()).is_ok()).count();
    tracing::info!("npln splatoon3: a lobby message from {uid} reached {reached}");
    Some(Ok(Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_friend_list_is_split_and_says_its_interval_once() {
        let me = "u-00000000000f0000";
        let users: Vec<String> = (1..61).map(|i| format!("u-00000000000f{i:04x}")).collect();
        let users: Vec<&str> = users.iter().map(String::as_str).collect();
        friends::signed_in("u-00000000000fffff", TENANT); // here, but nobody's friend
        people::set(me, &users[..58], &users[58..]);
        let m = friend_accounts(me);
        assert!(m.len() > 1 && m.iter().all(|m| m.len() < CHUNK + 512));
        let listed = |field| m.iter().flat_map(|m| pb::all(m, field)).map(|a| format!("u-{}", pb::string(a, 1))).collect::<Vec<_>>();
        assert_eq!((listed(1), listed(2)), (users[..58].iter().map(|u| u.to_string()).collect(), users[58..].iter().map(|u| u.to_string()).collect()));
        assert_eq!((presences(me, &[]).len(), pb::all(&blocking_users(me), 1).len()), (58, 2));
        assert!(friend_accounts("u-00000000000fffff").len() == 1 && friend_users("u-00000000000fffff").is_empty());
        assert_eq!(m.iter().filter(|m| pb::first(m, 3).is_some()).count(), 1);
    }

    #[tokio::test]
    async fn a_lobby_message_reaches_who_it_names_and_its_sender() {
        let (a, b, c) = (channel(4), channel(4), channel(4));
        let rx = [("u-la", a), ("u-lb", b), ("u-lc", c)].map(|(uid, (tx, rx))| {
            LISTENERS.lock().unwrap().push(Listener { uid: uid.into(), lobby: format!("lobby-{uid}"), tx });
            rx
        });
        let r = Out::new().str(2, "tenants/x/users/u-la").str(2, "tenants/x/users/u-lb").msg(3, &Out::new().str(3, "Invite"));
        lobby("SendMessage", &r.0, "u-la").unwrap().unwrap();
        lobby("SendLobbyMessage", &Out::new().str(2, "tenants/x/lobbies/lobby-u-lc").0, "u-la").unwrap().unwrap();
        let [mut a, mut b, mut c] = rx;
        assert!(a.try_recv().is_ok());
        let m = b.try_recv().unwrap();
        let m = pb::first(&m, 1).unwrap();
        assert_eq!((pb::string(pb::first(m, 1).unwrap(), 3), pb::string(m, 2)), ("Invite".into(), format!("tenants/{TENANT}/users/u-la")));
        assert!(b.try_recv().is_err() && c.try_recv().is_ok() && c.try_recv().is_err());
    }
}
