//! The NPLN calls Mario Kart World makes right after sign-in, answered as a new player with nothing stored: no
//! friends, no documents, no maintenance. Each reply's message type is the one the game parses for that call, seen in a
//! traced run with the plugin's call trace; the classes and field numbers are in docs/mkw.md. With these replies (empty
//! messages, as the mapping run sent) the game goes on without an error.
//!
//! Empty is the honest answer where the player has nothing; fields that need real content (leaderboard ranks) get
//! filled once the calls that use them are mapped.

/// matchmaking.v1.GameSessionService/ListLatencyMeasurementServers, response class main+0x34c6aa0 (serializer
/// main+0x151c060): `1: repeated server, 2: string` (a page token, probably). A server (class main+0x34c74b0,
/// serializer main+0x1534970) is `1, 2, 3: string, 4, 5: varint`. With no server the game shows a communication error
/// once a race is chosen, without another call (a run of 26/11/2026).
///
/// Server: `1: name, 2: string (not used by the measurement), 3: host, 4: port, 5: protocol` (1, probably UDP; the
/// measurement task main+0x1500340 skips any other value). The game resolves field 3, sends STUN Binding Requests to
/// host:port and keeps only replies from that same address (traced runs of 26/11/2026).
/// The UDP port `rustendo npln` listens on for the measurement (field 4).
pub const LATENCY_PORTS: [u16; 1] = [7777];

/// The address the game sends its measurement to: the one this server's UDP replies come from, as the game drops a
/// reply from any other (`NPLN_LATENCY_HOST`, default 127.0.0.1 for a server on the same PC).
pub fn latency_host() -> String {
    std::env::var("NPLN_LATENCY_HOST").ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| "127.0.0.1".into())
}

const STUN_MAGIC: u32 = 0x2112_a442;

/// The Binding Success Response (RFC 5389) to a Binding Request, with the sender's address as XOR-MAPPED-ADDRESS;
/// None for anything else. The game's request is 20 bytes: type 0x0001, length 0, the magic cookie, a 12-byte
/// transaction id.
pub fn stun_binding_response(req: &[u8], from: std::net::SocketAddr) -> Option<Vec<u8>> {
    if req.len() < 20 || req[0..2] != [0, 1] || req[4..8] != STUN_MAGIC.to_be_bytes() {
        return None;
    }
    let std::net::SocketAddr::V4(v4) = from else { return None };
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[0x01, 0x01, 0, 12]); // Binding Success Response, 12 bytes of attributes
    out.extend_from_slice(&req[4..20]); // cookie and transaction id
    out.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 0x01]); // XOR-MAPPED-ADDRESS, IPv4
    out.extend_from_slice(&(v4.port() ^ (STUN_MAGIC >> 16) as u16).to_be_bytes());
    out.extend_from_slice(&(u32::from(*v4.ip()) ^ STUN_MAGIC).to_be_bytes());
    Some(out)
}

pub fn list_latency_measurement_servers() -> Vec<u8> {
    use super::auth::{put_bytes, put_string, put_varint};
    // NPLN_LATENCY_SERVERS=none: no server, as Reservoir answers (an experiment while the lobby's error is open).
    if std::env::var("NPLN_LATENCY_SERVERS").is_ok_and(|v| v == "none") {
        return Vec::new();
    }
    let mut server = Vec::new();
    put_string(&mut server, 1, "tenants/current/latencyMeasurementServers/rustendo");
    put_string(&mut server, 2, "rustendo");
    put_string(&mut server, 3, &latency_host());
    put_varint(&mut server, 4 << 3);
    put_varint(&mut server, LATENCY_PORTS[0] as u64);
    put_varint(&mut server, 5 << 3);
    put_varint(&mut server, 1);
    let mut response = Vec::new();
    put_bytes(&mut response, 1, &server);
    response
}

/// friends.v1.Friends/ActivateUser: the response (class main+0x34b1980) has no fields.
pub fn activate_user() -> Vec<u8> {
    Vec::new()
}

/// The server's keep-alive on PresenceService/KeepAlive (lib.rs keeps the stream): case 1, {1: Duration 30 s,
/// 2: Duration 30 s}, the timing the game's idle deadline follows.
pub fn keep_alive_ack() -> Vec<u8> {
    use super::auth::{put_bytes, put_varint};
    let mut duration = Vec::new();
    put_varint(&mut duration, 1 << 3);
    put_varint(&mut duration, 30);
    let mut timing = Vec::new();
    put_bytes(&mut timing, 1, &duration);
    put_bytes(&mut timing, 2, &duration);
    let mut ack = Vec::new();
    put_bytes(&mut ack, 1, &timing);
    ack
}

/// A KeepAlive request that changes the player's presence (case 1), as opposed to a heartbeat (case 2).
pub fn is_presence_change(request: &[u8]) -> bool {
    super::field_bytes(request, 1).is_some()
}

/// ugcstore.v1.Ugcstore/BulkGetDocuments, a server stream. Request (class main+0x34cc3d8): `1: parent, 2: repeated
/// document name, 3, 4`. Each reply (class main+0x34cc458, serializer main+0x15bf290) is `1: document (message) or
/// 2: the name of a missing one (string), 4: read time (google.protobuf.Timestamp)`. A new player has none of the
/// three the game asks for (its normal/battle/survival records), so each comes back missing. One empty reply instead
/// made the game show "A communication error has occurred" after "Please wait..." (26/11/2026).
/// shortcut: nothing is stored; answer found documents once CommitDocuments is mapped.
pub fn bulk_get_documents(request: &[u8]) -> Vec<Vec<u8>> {
    use super::auth::{put_bytes, put_string, put_varint};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut read_time = Vec::new();
    put_varint(&mut read_time, 1 << 3);
    put_varint(&mut read_time, now);
    repeated_strings(request, 2)
        .map(|name| {
            let mut reply = Vec::new();
            put_string(&mut reply, 2, name);
            put_bytes(&mut reply, 4, &read_time);
            reply
        })
        .collect()
}

/// Every value of a repeated string field, in order (fields not length-delimited are skipped).
fn repeated_strings(m: &[u8], n: u64) -> impl Iterator<Item = &str> {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < m.len() {
            let key = varint(m, &mut i)?;
            match key & 7 {
                0 => {
                    varint(m, &mut i)?;
                }
                1 => i += 8,
                5 => i += 4,
                2 => {
                    let len = varint(m, &mut i)? as usize;
                    let b = m.get(i..i.checked_add(len)?)?;
                    i += len;
                    if key >> 3 == n {
                        return std::str::from_utf8(b).ok();
                    }
                }
                _ => return None,
            }
        }
        None
    })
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

/// maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules, a server stream of class main+0x34bef98:
/// one empty message (no maintenance scheduled), then the stream stays open.
pub fn maintenance_schedules() -> Vec<u8> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_latency_server() {
        let r = super::list_latency_measurement_servers();
        let server = crate::field_bytes(&r, 1).expect("field 1");
        assert_eq!(crate::field_bytes(server, 3), Some(super::latency_host().as_bytes()));
        assert!(server.ends_with(&[0x20, 0xe1, 0x3c, 0x28, 0x01]), "4: 7777, 5: 1");
    }

    #[test]
    fn answers_a_stun_binding_request() {
        // The game's request, from a traced run.
        let req: &[u8] = &[
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 0xe1, 0xd0, 0x7f, 0x2a,
        ];
        let from = "127.0.0.1:60723".parse().unwrap();
        let r = super::stun_binding_response(req, from).unwrap();
        assert_eq!(&r[..4], &[0x01, 0x01, 0x00, 0x0c]);
        assert_eq!(&r[4..20], &req[4..]);
        // port 60723 ^ 0x2112, 127.0.0.1 ^ 0x2112a442
        assert_eq!(&r[20..], &[0, 0x20, 0, 8, 0, 1, 0xcc, 0x21, 0x5e, 0x12, 0xa4, 0x43]);
        assert!(super::stun_binding_response(&[0x01, 0x01, 0, 0], from).is_none());
    }

    #[test]
    fn keep_alive_ack_is_two_30_second_durations() {
        assert_eq!(super::keep_alive_ack(), vec![0x0a, 8, 0x0a, 2, 0x08, 30, 0x12, 2, 0x08, 30]);
        assert!(super::is_presence_change(&[0x0a, 0]));
        assert!(!super::is_presence_change(&[0x12, 0]));
    }

    #[test]
    fn every_asked_document_is_missing() {
        // 1: "t", 2: "a", 2: "bc"
        let req: &[u8] = &[0x0a, 1, b't', 0x12, 1, b'a', 0x12, 2, b'b', b'c'];
        let r = super::bulk_get_documents(req);
        assert_eq!(r.len(), 2);
        assert_eq!(&r[1][..4], &[0x12, 2, b'b', b'c']);
        assert_eq!(r[1][4], 0x22, "4: read time");
    }

}
