//! Friends and presence, as NPLN's Friends and PresenceService serve them. Shapes from Reservoir's notes
//! (gitlab.com/seighttt/droplet, server branch; read, not copied):
//!
//! ```text
//! SubscribeFriendUsers (stream)  {1 friends, …}; a friend: 1 its id as hex (strtoull base 16; 0 drops it),
//!                                2 its user {2 "tenants/<t>/users/<u>"}
//! SubscribePresences (stream)    {1 {1 presences, 2 a string}}; a presence: 1 "<user>/presence",
//!                                2 1 online / 2 offline, 3 attributes {1 key, 2 MapValue}
//! KeepAlive's presence change    {1 {… {1 ".../presence", 3 attributes}}, 2 field mask {1 "attributes.<key>"}}
//! ```
//!
//! The game lists a friend's lobby from PlayerName, GameStatus, SessionId, MaxParticipants, CurrentParticipants,
//! UsePassword, Level, Style and Difficulty, and joins it by SessionId (GameSessionService/JoinGameSession).
//!
//! shortcut: with NPLN_EVERYONE_FRIENDS (on unless set to 0) every player signed in to a game is everyone's friend:
//! no friend requests yet. A real friend list comes with Rustendo's accounts.

use super::mapvalue::{self, Map};
use super::pb::{self, Out};
use std::collections::HashMap;
use std::sync::Mutex;

pub const ONLINE: u64 = 1;
pub const OFFLINE: u64 = 2;

#[derive(Default)]
struct User {
    tenant: String,
    /// KeepAlive streams open: online while one is.
    streams: u32,
    presence: Map,
}

static USERS: Mutex<Option<HashMap<String, User>>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut HashMap<String, User>) -> T) -> T {
    let mut g = USERS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

fn everyone_friends() -> bool {
    std::env::var("NPLN_EVERYONE_FRIENDS").map_or(true, |v| v != "0")
}

/// A player signed in to a game (IssuePrearrangedUserToken).
pub fn signed_in(uid: &str, tenant: &str) {
    with(|u| {
        let user = u.entry(uid.to_owned()).or_default();
        if user.tenant != tenant {
            user.tenant = tenant.to_owned();
            user.presence.clear(); // another game's
        }
    });
}

/// Every player seen in a game.
pub fn known(tenant: &str) -> Vec<String> {
    with(|u| u.iter().filter(|(_, x)| x.tenant == tenant).map(|(id, _)| id.clone()).collect())
}

/// A player's presence; None while offline.
pub fn presence(uid: &str) -> Option<Map> {
    with(|u| u.get(uid).filter(|x| x.streams > 0).map(|x| x.presence.clone()))
}

/// Whether the user signed in to this game since the server started.
pub fn plays(uid: &str, tenant: &str) -> bool {
    with(|u| u.get(uid).is_some_and(|x| x.tenant == tenant))
}

/// A KeepAlive stream opened (+1) or closed (-1).
pub fn stream(uid: &str, delta: i32) {
    with(|u| {
        let user = u.entry(uid.to_owned()).or_default();
        user.streams = user.streams.saturating_add_signed(delta);
    });
}

/// The presence a KeepAlive request carries, with the keys its field mask names (empty: every key).
fn presence_of(request: &[u8], read: fn(&[u8]) -> mapvalue::Value) -> Option<(Map, Vec<String>)> {
    fn walk(m: &[u8], depth: u32, read: fn(&[u8]) -> mapvalue::Value) -> Option<Map> {
        if depth > 6 {
            return None;
        }
        if pb::first(m, 1).is_some_and(|n| n.ends_with(b"/presence")) {
            return Some(pb::all(m, 3).into_iter().fold(Map::new(), |mut acc, e| {
                acc.insert(pb::string(e, 1), pb::first(e, 2).map(read).unwrap_or(mapvalue::Value::Null));
                acc
            }));
        }
        pb::decode(m)?.into_iter().find_map(|(_, v)| match v {
            pb::Val::Len(b) if pb::decode(b).is_some() => walk(b, depth + 1, read),
            _ => None,
        })
    }
    let change = pb::first(request, 1)?;
    let attrs = walk(change, 0, read)?;
    let mask = pb::all(change, 2)
        .into_iter()
        .flat_map(|m| pb::all(m, 1))
        .filter_map(|p| std::str::from_utf8(p).ok()?.strip_prefix("attributes.").map(str::to_owned))
        .collect();
    Some((attrs, mask))
}

/// A presence change on KeepAlive: the whole set, or with a mask only the keys it names (a named key left out is
/// cleared). The game sends everything once, then only what changed. Splatoon 3 leaves the mask out then: its
/// attributes add to what is there.
pub fn presence_change(uid: &str, request: &[u8], splatoon: bool) {
    let Some((attrs, mask)) = presence_of(request, if splatoon { mapvalue::exact } else { mapvalue::value }) else { return };
    with(|u| {
        let user = u.entry(uid.to_owned()).or_default();
        if mask.is_empty() {
            if !splatoon {
                user.presence.clear();
            }
            user.presence.extend(attrs);
        } else {
            for k in mask {
                match attrs.get(&k) {
                    Some(v) => user.presence.insert(k, v.clone()),
                    None => user.presence.remove(&k),
                };
            }
        }
        let shown: Vec<String> = user.presence.iter().map(|(k, v)| format!("{k}={}", v.text())).collect();
        tracing::info!("npln presence: {uid} {}", shown.join(" "));
    });
}

/// The caller's friends: (uid, tenant), not the caller.
pub fn friends_of(uid: &str) -> Vec<(String, String)> {
    if !everyone_friends() {
        return Vec::new();
    }
    with(|u| {
        let mine = u.get(uid).map(|x| x.tenant.clone()).unwrap_or_default();
        let mut f: Vec<(String, String)> =
            u.iter().filter(|(id, x)| *id != uid && x.tenant == mine).map(|(id, x)| (id.clone(), x.tenant.clone())).collect();
        f.sort();
        f
    })
}

pub fn hex_id(uid: &str) -> String {
    uid.strip_prefix("u-").unwrap_or(uid).to_owned()
}

/// SubscribeFriendUsers' message for this caller.
pub fn friend_users(uid: &str) -> Vec<u8> {
    friends_of(uid)
        .iter()
        .fold(Out::new(), |o, (f, tenant)| {
            o.msg(1, &Out::new().str(1, &hex_id(f)).msg(2, &Out::new().str(2, &super::matchmaking::user_name(tenant, f))))
        })
        .0
}

/// SubscribePresences' message for this caller: each friend online (with its presence) or offline.
pub fn presences(uid: &str) -> Vec<u8> {
    let friends = friends_of(uid);
    let list = with(|u| {
        friends.iter().fold(Out::new(), |o, (f, tenant)| {
            let user = u.get(f);
            let online = user.is_some_and(|x| x.streams > 0);
            let mut p = Out::new()
                .str(1, &format!("{}/presence", super::matchmaking::user_name(tenant, f)))
                .varint(2, if online { ONLINE } else { OFFLINE });
            if online {
                for (k, v) in &user.expect("online").presence {
                    p = p.msg(3, &Out::new().str(1, k).msg(2, &mapvalue::encode(v)));
                }
            }
            o.msg(1, &p)
        })
    });
    Out::new().msg(1, &list.str(2, "p")).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapvalue::Value;

    #[test]
    fn friends_see_each_others_presence() {
        signed_in("u-aa01", "t-f");
        signed_in("u-bb02", "t-f");
        signed_in("u-cc03", "t-other");
        stream("u-bb02", 1);
        // KeepAlive: 1 {1 {1 ".../presence", 3 {1 "SessionId", 2 {7 "gs-1"}}}, 2 {1 "attributes.SessionId"}}
        let attr = Out::new().str(1, "SessionId").msg(2, &mapvalue::encode(&Value::Str("gs-1".into())));
        let p = Out::new().str(1, "tenants/t-f/users/current/presence").msg(3, &attr);
        let change = Out::new().msg(1, &p).msg(2, &Out::new().str(1, "attributes.SessionId"));
        presence_change("u-bb02", &Out::new().msg(1, &change).0, false);
        let f = friend_users("u-aa01");
        assert_eq!(pb::all(&f, 1).len(), 1, "same game only");
        assert_eq!(pb::string(pb::first(&f, 1).unwrap(), 1), "bb02");
        let ps = presences("u-aa01");
        let p = pb::first(pb::first(&ps, 1).unwrap(), 1).unwrap();
        assert_eq!(pb::uint(p, 2), Some(ONLINE));
        assert_eq!(pb::string(pb::first(p, 3).unwrap(), 1), "SessionId");
    }
}
