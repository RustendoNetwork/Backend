//! Who a player's friends are and whom they block: the lists of their Rustendo account, which the console's own
//! friend list shows too. The account service is asked (`NEX_ACCOUNT_URL`, `RUSTENDO_INTERNAL_KEY`); without a key
//! nobody has friends here.

use crate::pb::now;
use std::collections::HashMap;
use std::sync::{Mutex, Once};

/// How old a list may get while its player is here, in seconds.
const FRESH: u64 = 10;

#[derive(Default)]
struct People {
    /// As the account service names them: `baas_id`s.
    friends: Vec<String>,
    blocked: Vec<String>,
    asked: u64,
}

static PEOPLE: Mutex<Option<HashMap<String, People>>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut HashMap<String, People>) -> T) -> T {
    f(PEOPLE.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default())
}

fn users(uid: &str, list: impl Fn(&People) -> &Vec<String>) -> Vec<String> {
    with(|all| all.get(uid).map(|p| list(p).iter().map(|id| format!("u-{id}")).collect()).unwrap_or_default())
}

/// A player's friends, whether or not they are here.
pub fn friends(uid: &str) -> Vec<String> {
    users(uid, |p| &p.friends)
}

pub fn blocked(uid: &str) -> Vec<String> {
    users(uid, |p| &p.blocked)
}

/// Whether a call's answer depends on these lists.
pub fn matter(call: &str) -> bool {
    ["friends.v1.", "toyohr.v1.Locker/", "toyohr.v1.Canola/"].iter().any(|s| call.starts_with(s))
        || matches!(call, "matchmaking.v1.GameSessionService/QueryGameSessions" | "ugcstore.v1.Ugcstore/RunQuery")
}

/// `{friends: [baas_id], blocked: [baas_id]}`
fn read(body: &[u8]) -> Option<People> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let ids = |k: &str| v[k].as_array()?.iter().map(|id| Some(id.as_str()?.to_owned())).collect::<Option<Vec<_>>>();
    Some(People { friends: ids("friends")?, blocked: ids("blocked")?, asked: 0 })
}

/// Asks for a player's lists again once they are old. While the account service does not answer, the last ones stay.
pub async fn refresh(uid: &str) {
    if with(|all| all.get(uid).is_some_and(|p| now() < p.asked + FRESH)) {
        return;
    }
    let answer = match crate::ask_account(uid, "/people").await {
        Some(Ok((200, body))) => read(&body).ok_or_else(|| "not the lists asked for".to_owned()),
        Some(Ok((404, _))) => Ok(People::default()),
        Some(Ok((status, _))) => Err(format!("status {status}")),
        Some(Err(e)) => Err(format!("{e:#}")),
        None => {
            static ONCE: Once = Once::new();
            if std::env::var("RUSTENDO_INTERNAL_KEY").is_err() {
                ONCE.call_once(|| tracing::warn!("npln splatoon3: RUSTENDO_INTERNAL_KEY is not set, so nobody has friends"));
            }
            return;
        }
    };
    with(|all| {
        let mine = all.entry(uid.to_owned()).or_default();
        match answer {
            Ok(new) => *mine = new,
            Err(why) => tracing::warn!("npln splatoon3: friends of {uid} not known anew: {why}"),
        }
        mine.asked = now();
    });
}

#[cfg(test)]
pub fn set(uid: &str, friends: &[&str], blocked: &[&str]) {
    let ids = |l: &[&str]| l.iter().map(|u| u.trim_start_matches("u-").to_owned()).collect();
    with(|all| all.insert(uid.to_owned(), People { friends: ids(friends), blocked: ids(blocked), asked: 0 }));
}
