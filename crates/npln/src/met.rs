//! Tells the account service who plays with whom ("players you met"): `POST /internal/met` (`NEX_ACCOUNT_URL`,
//! `RUSTENDO_INTERNAL_KEY`; nothing without a key).

use super::matchmaking::{with, State};
use std::collections::{BTreeSet, HashMap};

/// Session id -> everyone already told to have been in it.
#[derive(Default)]
pub struct Told(HashMap<String, BTreeSet<String>>);

impl Told {
    /// The sessions someone new came into: (tenant, its players now).
    fn news(&mut self, s: &State) -> Vec<(String, Vec<String>)> {
        self.0.retain(|id, _| s.sessions.contains_key(id));
        let mut out = Vec::new();
        for gs in s.sessions.values().filter(|gs| gs.members.len() > 1) {
            let told = self.0.entry(gs.id.clone()).or_default();
            let before = told.len();
            told.extend(gs.members.iter().cloned());
            if told.len() > before {
                out.push((gs.tenant.clone(), gs.members.clone()));
            }
        }
        out
    }

    /// Called every matcher tick.
    pub fn pass(&mut self) {
        let news = with(|s| self.news(s));
        let Ok(key) = std::env::var("RUSTENDO_INTERNAL_KEY") else { return };
        for (tenant, members) in news {
            let title = match tenant.as_str() {
                crate::JAMBOREE => "0100965017338000",
                super::splatoon3::TENANT => super::splatoon3::TITLE_ID,
                _ => "", // the account service knows what they are playing
            };
            let players: Vec<&str> = members.iter().filter_map(|m| m.strip_prefix("u-")).collect();
            let body = serde_json::json!({ "title_id": title, "players": players }).to_string();
            let (url, key) = (crate::env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080"), key.clone());
            tokio::spawn(async move {
                let host = url.trim_start_matches("http://").trim_end_matches('/');
                if let Err(e) = rustendo_common::internal::request(host, &key, "POST", "/internal/met", &body).await {
                    tracing::warn!("npln: players who met not recorded: {e:#}");
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matchmaking::Session;

    #[test]
    fn each_newcomer_is_told_once() {
        let (mut s, mut told) = (State::default(), Told::default());
        let mut gs = Session::new("t", "gs-1", "c", 4);
        gs.members = vec!["u-a".into()];
        s.sessions.insert("gs-1".into(), gs);
        assert!(told.news(&s).is_empty(), "alone");
        s.sessions.get_mut("gs-1").unwrap().members.push("u-b".into());
        assert_eq!(told.news(&s), [("t".to_owned(), vec!["u-a".to_owned(), "u-b".to_owned()])]);
        assert!(told.news(&s).is_empty());
        s.sessions.get_mut("gs-1").unwrap().members = vec!["u-b".into(), "u-c".into()];
        assert_eq!(told.news(&s).len(), 1);
        s.sessions.clear();
        told.news(&s);
        assert!(told.0.is_empty());
    }
}
