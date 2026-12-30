//! nn.npln.auth.v1.Auth: NPLN's sign-in. The game trades its network service account id token for an NPLN user token
//! it then sends as the bearer on every other NPLN call.
//!
//! The message schemas are not public and are not embedded in the game (only the method names are), so the fields are
//! derived from the game's own code (observed).
//!
//! IssuePrearrangedUserTokenRequest, from the capture (`data/npln/captures/*IssuePrearrangedUserToken.bin`):
//! ```text
//! 1: string parent          "tenants/<tenant-id>"
//! 3: message credential { 1: string id_token }   the network service account id token
//! ```
//!
//! Response, from the game's own code (MKW 1.8.0). The handlers that consume it (six `nn::async` work items, vtable
//! slot 4: main+0xf4bee0, 0xf516b0, 0xf5ebb0, 0xf63fd0, 0xf692f0, 0xf69f10) copy the response, take its token
//! submessage (main+0xf7f750 copies it), and validate that message's first string as a
//! resource name (main+0xfe1dc0 → parser main+0xfe1e20) — aborting when it is missing, as the default instance's empty
//! name is not `tenants/<tenant>/users/<user>`. Field numbers come from the serializers (`_InternalSerialize`,
//! vtable slot 12):
//! ```text
//! IssuePrearrangedUserTokenResponse (class main+0x3474de8, seen parsed in a traced run; serializer main+0xf7c3a0)
//!   1: message user (class main+0x34751f8, serializer main+0xf82dc0)
//!        1: string name       "tenants/<tenant>/users/<user>"
//!        2: string            an alias (Reservoir sends "E")
//!        3, 4: Timestamp      created, updated (main+0x12aa3c0 serializes google.protobuf.Timestamp)
//!        5: varint
//!        (and a repeated or map field at +0x20, not sent)
//!   2: message token (class main+0x3475068)
//!        1: string name       "tenants/<tenant>/users/<user>"   validated, aborts if malformed or missing
//!        2: string            kept with field 3 (main+0xf4c6d0); not sent back in the calls seen so far
//!        3: string            the access token: later calls send it as `authorization` (and the user id as `uid`)
//!        4: message expires_in (google.protobuf.Duration: 1 int64 seconds, 2 int32 nanos), added to steady_clock::now()
//! ```
//! A first run with the token in field 1 aborted: the game parsed it as `user` and found no token.
//! Strings are checked as UTF-8 (proto3 `string`). The token is a bearer the game echoes back to this same server, so
//! any opaque value is accepted: a prefix, so that it does not read as a JWT, and claims signed by this server.

use crate::protobuf_fields;
use crate::splatoon3::token;


pub fn issue_prearranged_user_token(request: &[u8]) -> Option<Vec<u8>> {
    issue(request, crate::VERIFY_ID_TOKEN.get().map(|v| &**v), std::env::var("NPLN_OPEN_SIGN_IN").is_ok_and(|v| v == "1"))
}

/// The NPLN user of an account's credential message {1 id token}.
pub fn account(credential: &[u8]) -> Option<String> {
    let mut request = Vec::new();
    put_bytes(&mut request, 3, credential);
    user_id(&request, crate::VERIFY_ID_TOKEN.get().map(|v| &**v), std::env::var("NPLN_OPEN_SIGN_IN").is_ok_and(|v| v == "1"))
}

type Verify<'a> = Option<&'a (dyn Fn(&str) -> Option<String> + Send + Sync)>;

fn issue(request: &[u8], verify: Verify, open: bool) -> Option<Vec<u8>> {
    tracing::info!("npln auth: IssuePrearrangedUserToken request fields {}", protobuf_fields(request));
    let tenant = request_parent(request).and_then(|p| p.strip_prefix("tenants/").map(str::to_owned));
    let Some(tenant) = tenant else {
        tracing::warn!("npln auth: no tenant in the request parent; answering UNIMPLEMENTED");
        return None;
    };
    // NPLN user ids are "u-" and a hex or base32 id (u-<16 hex> or u-<base32>).
    // A bare number was accepted by the sign-in, but the lobby still failed after "Please wait...".
    let Some(user_id) = user_id(request, verify, open) else {
        tracing::warn!("npln auth: the id token is not a Rustendo account's; refused");
        return None;
    };
    tracing::info!("npln auth: signed in as {user_id}");
    let token = token_message(&tenant, &user_id)?;
    crate::friends::signed_in(&user_id, &tenant);
    let mut response = Vec::new();
    put_bytes(&mut response, 1, &user_message(&tenant, &user_id));
    put_bytes(&mut response, 2, &token);
    Some(response)
}

/// Super Mario Party Jamboree signs in with two calls instead of one: CreateUser { 1 parent, 2 user, 3 credential }
/// gives the user, then IssueToken { 1 user name, 2 credential } its token, which RefreshToken { 1 user name,
/// 2 refresh token } renews. IssueAnonymousUserToken { 1 tenant, 2 credential } gives a token alone. Shapes from
/// OpenPak's npln (AGPL-3.0; read, not copied). None: the credential is no account's.
pub fn create_user(request: &[u8], tenant: &str) -> Option<Vec<u8>> {
    let uid = account_in(request, 3)?;
    tracing::info!("npln auth: created {uid}");
    crate::friends::signed_in(&uid, tenant);
    Some(user_message(tenant, &uid))
}

pub fn issue_token(request: &[u8], tenant: &str) -> Option<Vec<u8>> {
    let uid = account_in(request, 2)?;
    let token = token_message(tenant, &uid)?;
    tracing::info!("npln auth: signed in as {uid}");
    crate::friends::signed_in(&uid, tenant);
    Some(crate::pb::Out::new().bytes(1, &token).0)
}

/// New tokens for the game the refresh token is for, whichever one the call names.
pub fn refresh_token(request: &[u8]) -> Option<Vec<u8>> {
    let (tenant, uid) = proven(&crate::pb::string(request, 2), REFRESH)?;
    Some(crate::pb::Out::new().bytes(1, &token_message(&tenant, &uid)?).0)
}

/// UserService/QueryUserExternalIds: which NPLN users some accounts are {1 tenant, 2 {1 external ids {1 type, 2 id}}},
/// or the reverse {3 {1 user names}} -> {1 {1 name, 2 user, 3 external id}}. An id is the account's, in hex, which is
/// also the user's after "u-"; one that never signed in to this game is left out.
pub fn query_user_external_ids(request: &[u8], tenant: &str) -> Vec<u8> {
    use crate::pb::{self, Out};
    let ids = pb::first(request, 2).map(|c| pb::all(c, 1)).unwrap_or_default().into_iter().map(|e| pb::string(e, 2).to_ascii_lowercase());
    let users = pb::first(request, 3).map(|c| pb::all(c, 1)).unwrap_or_default();
    let users = users.into_iter().filter_map(|u| std::str::from_utf8(u).ok()?.rsplit("/u-").next().map(str::to_owned));
    ids.chain(users)
        .filter(|id| crate::friends::plays(&format!("u-{id}"), tenant))
        .fold(Out::new(), |o, id| {
            let external = Out::new().varint(1, 1).str(2, &id);
            let name = format!("tenants/{tenant}/userExternalIds/{id}");
            o.msg(1, &Out::new().str(1, &name).str(2, &format!("tenants/{tenant}/users/u-{id}")).msg(3, &external))
        })
        .0
}

fn account_in(request: &[u8], credential: u64) -> Option<String> {
    let uid = user_id_in(
        request,
        credential,
        crate::VERIFY_ID_TOKEN.get().map(|v| &**v),
        std::env::var("NPLN_OPEN_SIGN_IN").is_ok_and(|v| v == "1"),
    );
    if uid.is_none() {
        tracing::warn!("npln auth: the id token is not a Rustendo account's; refused");
    }
    uid
}

const TOKEN_PREFIX: &str = "rustendo-npln-";
/// Kinds of token (`iss`), so that one cannot stand in for another; none is one of Splatoon 3's.
const REFRESH: &str = "rustendo-npln-user-refresh";
const ACCESS: &str = "rustendo-npln-user-access";
const GAMESYNC: &str = "rustendo-npln-gamesync-credential";

fn make_token(uid: &str, kind: &str, aud: &str, ttl: u64) -> String {
    format!("{TOKEN_PREFIX}{}", token::plain(kind, uid, aud, ttl))
}

#[cfg(test)]
pub fn access_token(tenant: &str, uid: &str) -> String {
    make_token(uid, ACCESS, tenant, token::TTL)
}

/// (what it is for, whose it is) of a token of this kind this server issued, while it lasts.
fn proven(token: &str, kind: &str) -> Option<(String, String)> {
    let claims = token::verify(token.strip_prefix(TOKEN_PREFIX)?, kind)?;
    Some((claims["aud"].as_str()?.to_owned(), claims["sub"].as_str()?.to_owned()))
}

/// The tenant and user a bearer token proves. A refresh token must be taken too: Jamboree sends that one on every call.
pub fn bearer(token: &str) -> Option<(String, String)> {
    [ACCESS, REFRESH].iter().find_map(|kind| proven(token, kind))
}

/// What a member's own entry of a game session holds, for Gamesync's IssueToken: good for that session only.
pub fn gamesync_credential(session: &str, uid: &str) -> String {
    make_token(uid, GAMESYNC, session, token::TTL)
}

/// (session id, uid)
pub fn gamesync_credential_member(credential: &str) -> Option<(String, String)> {
    proven(credential, GAMESYNC)
}

/// None for a tenant no token may be for: one that is no plain name, or a word of document names (documents are stored
/// under it), or Splatoon 3's, which signs in on its own.
fn token_message(tenant: &str, user_id: &str) -> Option<Vec<u8>> {
    let plain = !tenant.is_empty() && tenant.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !plain || matches!(tenant, "users" | "current") || tenant == crate::splatoon3::TENANT {
        tracing::warn!("npln auth: no sign-in for tenant {tenant:?}");
        return None;
    }
    let mut token = Vec::new();
    put_string(&mut token, 1, &format!("tenants/{tenant}/users/{user_id}"));
    put_string(&mut token, 2, &make_token(user_id, REFRESH, tenant, token::REFRESH_TTL));
    put_string(&mut token, 3, &make_token(user_id, ACCESS, tenant, token::TTL));
    let mut expires_in = Vec::new();
    put_varint(&mut expires_in, 1 << 3); // seconds, varint
    put_varint(&mut expires_in, TOKEN_SECONDS);
    put_bytes(&mut token, 4, &expires_in);
    Some(token)
}

fn user_message(tenant: &str, user_id: &str) -> Vec<u8> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut timestamp = Vec::new();
    put_varint(&mut timestamp, 1 << 3);
    put_varint(&mut timestamp, now);
    let mut user = Vec::new();
    put_string(&mut user, 1, &format!("tenants/{tenant}/users/{user_id}"));
    put_string(&mut user, 2, USER_ALIAS);
    put_bytes(&mut user, 3, &timestamp); // created
    put_bytes(&mut user, 4, &timestamp); // updated
    user
}

/// The NPLN user for a sign-in: `u-` and the account's `baas_id` (16 hex digits), from the credential's id token,
/// which the account service signed (`/api/game/id-token`, or `/api/nex-token` for a PC launcher). The id after `u-`
/// is the account's id on the game's servers: friends are matched by it. A launcher's game mod may hand the game the
/// id token inside an unsigned JWT of its own, in the claim `nnex` (the MKWMP mod does); that inner token is verified.
///
/// With `NPLN_OPEN_SIGN_IN=1` a token that is not an account's still signs in, as a user of its own: "u-" and an
/// FNV-1a hash of the token (Rustendo-MKW-Plugin's placeholder names the player, `;player=`). Off by default.
fn user_id(request: &[u8], verify: Verify, open: bool) -> Option<String> {
    user_id_in(request, 3, verify, open)
}

/// [`user_id`] with the credential in field `credential`.
fn user_id_in(request: &[u8], credential: u64, verify: Verify, open: bool) -> Option<String> {
    let token = crate::field_bytes(request, credential).and_then(|c| crate::field_bytes(c, 1)).unwrap_or_default();
    // Jamboree reads the token from a buffer as a C string: bytes that belong to no JWT can follow it.
    let end = token.iter().position(|b| !(b.is_ascii_alphanumeric() || b"-_.;=".contains(b))).unwrap_or(token.len());
    let token = std::str::from_utf8(&token[..end]).unwrap_or_default();
    if let Some(verify) = verify {
        let account = [Some(token.to_owned()), wrapped(token)].into_iter().flatten().find_map(|t| verify(&t));
        if let Some(sub) = account.filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Some(format!("u-{}", sub.to_ascii_lowercase()));
        }
    }
    if open {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in token.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        return Some(format!("u-{h:016x}"));
    }
    None
}

/// The `nnex` claim of an unsigned JWT a game mod wrapped the id token in; None for anything else.
fn wrapped(jwt: &str) -> Option<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let claims = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
    claims.get("nnex")?.as_str().map(str::to_owned)
}

/// User field 2, a short alias (Reservoir sends "E"; its meaning is not known yet).
const USER_ALIAS: &str = "E";

/// How long the game may use a token before it asks again (an hour, a guess: no capture of Nintendo's answer).
const TOKEN_SECONDS: u64 = 3600;

/// The request's `parent` field (field 1, string).
fn request_parent(request: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < request.len() {
        let key = varint(request, &mut i)?;
        let (field, wire) = (key >> 3, key & 7);
        if wire == 2 {
            let len = varint(request, &mut i)? as usize;
            let bytes = request.get(i..i + len)?;
            i += len;
            if field == 1 {
                return Some(String::from_utf8_lossy(bytes).into_owned());
            }
        } else if wire == 0 {
            varint(request, &mut i)?;
        } else {
            return None; // other wire types: not expected in this request
        }
    }
    None
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Appends a length-delimited (wire type 2) field: a string, bytes or an embedded message.
pub(crate) fn put_bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

pub(crate) fn put_string(out: &mut Vec<u8>, field: u64, value: &str) {
    put_bytes(out, field, value.as_bytes());
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_request_parent() {
        // The captured request: parent "tenants/t-e96531c6-lp1", credential { id_token }.
        let req = b"
tenants/t-e96531c6-lp1
rustendo-stage0-placeholder";
        assert_eq!(request_parent(req).as_deref(), Some("tenants/t-e96531c6-lp1"));
        assert!(issue(req, None, false).is_none(), "a token that is no account's is refused");
        let resp = issue(req, None, true).expect("a response");
        // 1: user, 2: token { 1: name, 2, 3, 4: Duration { 1: 3600 } }
        let name = format!("tenants/t-e96531c6-lp1/users/{}", user_id(req, None, true).unwrap());
        let name = name.as_bytes();
        // one user per token: another player's token is another user
        let mut other = Vec::new();
        put_string(&mut other, 1, "tenants/t-e96531c6-lp1");
        let mut credential = Vec::new();
        put_string(&mut credential, 1, "rustendo-stage0-placeholder;player=2");
        put_bytes(&mut other, 3, &credential);
        assert_ne!(user_id(req, None, true).unwrap(), user_id(&other, None, true).unwrap());
        assert!(user_id(&other, None, true).unwrap().starts_with("u-") && user_id(&other, None, true).unwrap().len() == 18);
        // 1: user { 1: name, 2: alias, 3, 4: Timestamps }
        let user = crate::field_bytes(&resp, 1).expect("user");
        assert_eq!(crate::field_bytes(user, 1), Some(&name[..]));
        assert_eq!(crate::field_bytes(user, 2), Some(&b"E"[..]));
        // 2: token, to the end
        let mut i = 2 + user.len();
        assert_eq!(resp[i], 0x12);
        i += 1;
        assert_eq!(varint(&resp, &mut i), Some((resp.len() - i) as u64));
        assert_eq!(&resp[i..i + 2], &[0x0a, name.len() as u8]);
        assert!(resp.ends_with(&[0x22, 3, 0x08, 0x90, 0x1c]));
    }

    #[test]
    fn an_account_signs_in_as_its_baas_id() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        // the account service's check, faked: one good token (rustendo's npln.rs tests the real one)
        let verify = |t: &str| (t == "good.id.token").then(|| "88A55A02DA3AB07B".to_owned());
        let request = |token: &str| {
            let (mut r, mut c) = (Vec::new(), Vec::new());
            put_string(&mut r, 1, "tenants/t-e96531c6-lp1");
            put_string(&mut c, 1, token);
            put_bytes(&mut r, 3, &c);
            r
        };
        assert_eq!(user_id(&request("good.id.token"), Some(&verify), false).as_deref(), Some("u-88a55a02da3ab07b"));
        // inside a mod's unsigned JWT, in the claim nnex
        let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({ "sub": "x", "nnex": "good.id.token" }).to_string());
        let wrapper = format!("eyJhbGciOiJSUzI1NiJ9.{claims}.{}", URL_SAFE_NO_PAD.encode([0u8; 64]));
        assert_eq!(user_id(&request(&wrapper), Some(&verify), false).as_deref(), Some("u-88a55a02da3ab07b"));
        // what follows the token in the game's buffer is not part of it
        let mut trailing = b"good.id.token".to_vec();
        trailing.extend([0xbc, 0x30, 0x3a]);
        let trailing = crate::pb::Out::new().msg(3, &crate::pb::Out::new().bytes(1, &trailing)).0;
        assert_eq!(user_id(&trailing, Some(&verify), false).as_deref(), Some("u-88a55a02da3ab07b"));
        // a token the account service does not vouch for, or a wrapper around one, is refused
        assert_eq!(user_id(&request("other.id.token"), Some(&verify), false), None);
        let forged = URL_SAFE_NO_PAD.encode(serde_json::json!({ "nnex": "a.b.c" }).to_string());
        assert_eq!(user_id(&request(&format!("x.{forged}.y")), Some(&verify), false), None);
    }

    #[test]
    fn a_token_names_its_user_and_renews() {
        let token = token_message("t-x", "u-88a55a02da3ab07b").unwrap();
        let me = Some(("t-x".to_owned(), "u-88a55a02da3ab07b".to_owned()));
        assert_eq!(bearer(&crate::pb::string(&token, 3)), me);
        assert_eq!(bearer(&crate::pb::string(&token, 2)), me, "the one Jamboree sends");
        assert_eq!(bearer("gs-0011"), None);
        assert_eq!(bearer("rustendo-npln-u-88a55a02da3ab07b-field3-longer"), None, "a token must be signed");
        assert_eq!(bearer(&make_token("u-88a55a02da3ab07b", ACCESS, "t-x", 0)), None, "expired");
        assert_eq!(bearer(&gamesync_credential("gs-1", "u-88a55a02da3ab07b")), None, "a session's credential is no sign-in");
        let request = crate::pb::Out::new().str(1, "user").str(2, &crate::pb::string(&token, 2));
        let renewed = refresh_token(&request.0).unwrap();
        let renewed = crate::field_bytes(&renewed, 1).unwrap();
        assert_eq!(bearer(&crate::pb::string(renewed, 3)), me, "for the same game");
        let access = crate::pb::Out::new().str(1, "user").str(2, &crate::pb::string(&token, 3));
        assert!(refresh_token(&access.0).is_none(), "an access token renews nothing");
        assert!(refresh_token(b"").is_none());
        for tenant in ["", "users/u-1/publicItems", "users", "current", crate::splatoon3::TENANT] {
            assert!(token_message(tenant, "u-1").is_none(), "{tenant}");
        }
        // CreateUser holds the credential in field 3, IssueToken in field 2
        let verify = |t: &str| (t == "good").then(|| "88A55A02DA3AB07B".to_owned());
        let credential = crate::pb::Out::new().str(1, "good");
        let issue = crate::pb::Out::new().str(1, "user").msg(2, &credential).0;
        assert_eq!(user_id_in(&issue, 2, Some(&verify), false).as_deref(), Some("u-88a55a02da3ab07b"));
        assert_eq!(user_id_in(&issue, 3, Some(&verify), false), None);
    }

    #[test]
    fn no_tenant_means_unimplemented() {
        assert!(issue_prearranged_user_token(b"").is_none());
    }
}
