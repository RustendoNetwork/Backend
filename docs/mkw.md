# Mario Kart World: online service notes

Mario Kart World (Switch 2) talks to NPLN, Nintendo's gRPC service: HTTP/2 over TLS at
`<tenant>.lp1.t.npln.srv.nintendo.net` (tenant `t-e96531c6-lp1`), served by `rustendo npln` on :8006 behind
`rustendo sni-router` on :443 (code: `crates/npln`, the `rustendo-npln` crate; `rustendo npln` runs it). The game runs as mkw-recomp with the Rustendo-MKW-Plugin, which sends its sockets and
TLS to Rustendo.

NPLN's message schemas are not in the game (descriptors stripped, only method names), so each one is read off the
game's own code: the serializer of each message class gives its field numbers and offsets, and a call trace of a run
says which classes a call parses and what the game does with them.

## Mapping a call

1. Message classes: `tools/npln_messages.py` in Rustendo-MKW-Plugin lists every protobuf class of the game (vtable,
   `_InternalParse`, `_InternalSerialize`, fields as number:wire@offset). Its output is derived from the game: it goes
   to the mod folder (`mods/rustendo/npln-messages.tsv`), never into git.
2. Call trace: with `mods/rustendo/trace.txt` present, the plugin traces every guest call from the first NPLN lookup
   (`trace:` lines in `logs/mkw.log`): each message parsed or serialized with its class, the arguments of the functions
   listed in `trace.txt`, and the thread's last calls at each SDK abort.
3. Rustendo's capture (`data/npln/captures`, and the `npln` log) has each call's path, headers and bodies.

## Calls (confirmed against the game's code, MKW 1.8.0)

### `/nn.npln.auth.v1.Auth/IssuePrearrangedUserToken`

The first call: the network service account id token for an NPLN user token.

```text
request                               response
1: string parent "tenants/<tenant>"   1: message user
3: message { 1: string id_token }        1: string name "tenants/<tenant>/users/<user>"
                                         2: string
                                         3, 4: message (probably timestamps)
                                         5: varint
                                      2: message token
                                         1: string name "tenants/<tenant>/users/<user>"
                                         2: string
                                         3: string
                                         4: google.protobuf.Duration expires_in
```

The response is read by six `nn::async` work items (`main+0xf4bee0` and five siblings): each copies `token`, checks
`name` with the resource-name parser (`main+0xfe1dc0`, which aborts on anything but `tenants/<t>/users/<u>`, including
a missing `token`), keeps name and fields 2 and 3 (`main+0xf4c6d0`) and adds `expires_in` (seconds × 10⁹ + nanos) to
the steady clock. The response class (`main+0x3474de8`) was seen parsed in a traced run; a token sent in field 1
was read as `user` and the game aborted. Later calls carry token field 3 as `authorization` and the user id (the name's last part) as `uid`.

### Calls after sign-in (mapped from a traced run, MKW 1.8.0)

Every later call sends `authorization` (token field 3), `uid` and `npln-tenant-id`; resource names use
`tenants/current` and `tenants/current/users/current`. Answered UNIMPLEMENTED, the game shows error 2321-4224;
answered OK with empty messages (`NPLN_PROBE_EMPTY_OK=1`), it goes on without an error.

Message classes are the game's vtables (`npln-messages.tsv`); fields as number:wire, from the serializers. `len` is a
string, bytes or submessage; which one is still to be read for each field.

| Call | Request | Response |
|---|---|---|
| `matchmaking.v1.GameSessionService/ListLatencyMeasurementServers` | `0x34c6a20`: 1 len (`"tenants/current"`), 2 varint (20), 3 len | `0x34c6aa0`: 1 len, 2 len |
| `leaderboard.v1.LeaderboardService/UpdateHolder` | `0x34bc170`: 1 len (holder `0x34bc5f0`), 2 len (`0x3478428`) | `0x34bc5f0` (the holder): 1 len, 2 varint, 3-8 len |
| `friends.v1.Friends/ActivateUser` | `0x34b1900`: 1 len (`"tenants/current/users/current"`) | `0x34b1980`: no fields |
| `maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules` (server stream) | `0x34bef18`: 1 len (`"tenants/current"`) | `0x34bef98`: 1 len, 2 len |
| `ugcstore.v1.Ugcstore/BulkGetDocuments` | `0x34cc3d8`: 1 len (`"tenants/current"`), 2 len repeated (document names), 3 len, 4 len | `0x34cc458`: 1 len, 2 len, 4 len |
| `friends.v1.Friends/SubscribeFriendUsers` (server stream) | `0x34b1a00`: 1 len | `0x34b1b80`: 1 len, 2 len, 3 len |
| `friends.v1.PresenceService/KeepAlive` | not seen | not seen |

The two subscriptions are server streams: an answer that ends the stream makes the game subscribe again at once (maintenance: 357
times in one run), so Rustendo keeps them open
(one message, no trailers).

Rustendo answers these (`crates/npln/src/services.rs`) as a new player with nothing stored, as Reservoir does: empty messages
(no latency servers, documents or maintenance), UpdateHolder empty, BulkGetDocuments one empty message and the end.
KeepAlive is a two-way stream: the game sends its presence and heartbeats; the server acks each presence change and
every 5 s (`{1: {1: Duration 30 s, 2: Duration 30 s}}`), or the game gives up with "A communication error has
occurred".

`NPLN_PROBE_EMPTY_OK=1` answers every unimplemented method OK with an empty message: the game then parses each
method's response type, and the call trace names it.

## Playing online (two games on one PC)

What Rustendo serves for a match, from Reservoir's notes (gitlab.com/seighttt/droplet, server branch; read, not
copied) and the game's own behaviour; module docs have the message shapes:

- `npln/matchmaking.rs`: tickets (create, a stream that tracks them, cancel), the matcher (one session for tickets of
  one config and version after 5 s, a lone ticket after 15 s, Knockout Tour after 60 s), game sessions (join, get),
  rooms (CreateGameSessionCreationTicket), room IDs (6-digit short aliases, Search by Room ID) and ICE servers.
- `npln/gamesync.rs`: Gamesync at `gamesync.npln.nintendo.net` (in the dev certificate and sni-router's routes): tokens,
  the listen stream, document writes with field transforms and deferred writes, and Mario Kart World's race referee.
- `npln/friends.rs`: friends and presence. Every player signed in to a game is everyone's friend
  (`NPLN_EVERYONE_FRIENDS`, on unless `0`); presence comes from KeepAlive and goes out on SubscribePresences, which the
  game reads a friend's lobby from (SessionId) to join it.
- UDP: STUN for the latency measurement (7777, `NPLN_LATENCY_SERVERS=none` lists none) and ICE (3478, 3479), Pia's NAT
  check (10025, 10125, 33334), its quality reports (34343, counted).

A second game on the same PC: its own profile folder and player (the plugin makes the NPLN user from the profile
folder and `RUSTENDO_PLAYER`), and `MKW_ASSUME_FOCUS=1` on both so a window in the background does not pause its game
and drop the other:

```powershell
$env:MKW_ASSUME_FOCUS = "1"; $env:RUSTENDO_PLAYER = "2"; & "<mkw-recomp>\mkw.exe" --profile "<game>\profile2" --mod rustendo --play
```

Working (26-27/11/2026): matchmaking into one race, joining a friend's room by its ID. Open: a race started from a
friend's room (the countdown lags, the host gets a communication error).

## Playing with a Rustendo account from a PC launcher (MKWMP)

The MKWMP launcher (github.com/anarqz/mkwmp) can play on Rustendo: the player signs in with their Rustendo account in
the browser, and the launcher's game mod points the game at Rustendo. The launcher's routes are in
`account/play_api.rs`; register the launcher as a developer app with the scopes `identity friends presence game` and
the redirect `http://127.0.0.1:1/callback` (any port is allowed on loopback).

- The game token (`POST /api/nex-token`) is the account's id_token. NPLN's sign-in (`crates/npln/src/auth.rs`) verifies it with
  the account service's key (`RUSTENDO_SIGNING_KEY`, else `<data>/signing_key.pem`: npln needs the same file) and signs
  the player in as `u-<baas_id>`. The `baas_id` is the account's id on the game's servers, which the launcher gives the
  mod and the game matches friends by.
- `GET /api/developers/network-config` tells the launcher where the game connects: `NPLN_SERVER_HOST` (sni-router's
  :443; default 127.0.0.1), `NPLN_NAT_HOST` (Pia's NAT check; default 127.0.0.2) and the CA the game trusts
  (`NPLN_CA_FILE`, else `<data>/certs/ca.pem`).
- `NPLN_OPEN_SIGN_IN=1` lets a token that is no account's sign in as a user of its own (Rustendo-MKW-Plugin's
  placeholder token). Off by default: without it only Rustendo accounts sign in to NPLN.

## Time trials: leaderboards and ghosts (MKW 1.8.0)

Mapped from the game's code (no capture of Nintendo's answers exists): the methods the game uses are listed in its
service tables (`main+0x3706a08` leaderboard, `main+0x3707340` ugcstore, `main+0x3706150` appconfig), the RPC stubs
(`main+0x141cbc0`, `main+0x15cff10`) name each method's slot, and each slot's caller builds the request and reply
classes. Field numbers come from the parsers; names are inferred.

The game's time-trial code (`main+0x20fb3f0` registers, `main+0x20fc560` reads its own score, `main+0x20fb9e0`,
`0x20fbc60` and `0x20fc040` browse) uses the category `TimeAttack_<course hash, 8 hex>` and season `current`.

| Call | Request | Reply |
|---|---|---|
| `leaderboard.v1.LeaderboardService/RegisterScore` | `0x34bc370`: 1 Score | Score |
| `…/GetScore` | 1 name `tenants/current/categories/<c>/seasons/current/scoreHolders/<u>` | Score (NOT_FOUND: none) |
| `…/FetchRankScore` | 1 name | `0x34bc470`: 1 Score |
| `…/BrowseLeaderboard` | `0x34bc270`: 1 parent, one of 3 {1 holder `tenants/current/holders/<u>`} (that holder's score: seen before a friend's ghost download), 4 {1 holder, 2 int32 count (19 seen)} (around a holder), 5 {1 string, 2 int32 page size (10 seen), 3 string} (from the top) | `0x34bc2f0`: 1 page `0x34bbf70` {1 name, 2 repeated Score, 3, 4 string, 5/7/8 Timestamp, 6 int32, 9/10 bool, 11/12 int32} |
| `ugcstore.v1.Ugcstore/IssueUploadUri` | `0x34cc758`: 1 parent `tenants/current` | `0x34cc7d8`: 1 link |
| `…/CommitDocuments` | `0x34cc558`: 1 parent, 2 repeated Write `0x34cc858`, 3 | `0x34cc5d8`: 1 repeated WriteResult {1, 2 repeated MapValue}, 2 Timestamp |
| `…/GetDocument` | `0x34cc358`: 1 name, 2, 3 | Document `0x34cc2d8` {1 name, 2 MapValue fields, 3, 4 Timestamp} |
| `…/IssueAttachmentUri` | `0x34cc658`: 1, 4 string, one of 2/3 | `0x34cc6d8`: 1 link |
| `appconfig.v1.Appconfig/FindApplicationConfig` | 1 `tenants/current`, 2 `InetParam` | not mapped (UNIMPLEMENTED; the game goes on) |

Score (`0x34bc4f0`): 1 name, 2 holder (the game registers `tenants/current/holders/default` for itself; Rustendo answers
`tenants/current/holders/<u>`, the name it browses by), 3 int64 value (the time), 4 string,
5 MapValue fields, 6 Timestamp, 7 Holder, 8 {1 int32, 2 int32} (the rank: Rustendo sends 1 the place, 2 the number of
entries, a guess). The game's fields: `driver`, `vehicle`, `sticker`, `course`, `is_handle`, `name`, `version`,
`game_version`, `ugc_path`, `ugc_slot`; `ugc_path` names the ghost's document.

Write (`0x34cc858`) is a oneof: 1 {1 Document, 2, 3} set, 2 {1 name, 2 precondition} delete, 3, 4 (not read),
5 {1 document name `tenants/current/documents/<path>`, 2, 3 attachment name} attach, 6 {name, entries {1 key,
2 MapValue}}. The ghost upload (`main+0x2105dd0`, document `users/<u>/publicItems/…` with `version`, `game_version`,
`course`, `driver`, `vehicle`, `sticker`, `msec`, `is_handle`, `name`) asks for an upload link, sends the bytes with
its HTTP client, then commits the document and its attachment (`main+0x159b900`, "ugcstore.upload").

Rustendo (`crates/npln/src/leaderboard.rs`, `ugc.rs`): one best score per user and category (lowest first for
`TimeAttack_*`), documents and their attachments, all kept under `NPLN_UGC_DIR` (default `data/npln/ugc`). Links are
`https://ugc.lp1.t.npln.srv.nintendo.net/ugc/u/<token>` (upload) and `…/ugc/d/<token>` (download, an hour):
`NPLN_UGC_HOST` changes the host; the dev certificate's `*.lp1.t.npln.srv.nintendo.net` covers it and sni-router
sends it to npln, which answers HTTP/1.1 on the same port. An upload takes one PUT, or parts with
`Content-Range: bytes a-b/total` (`bytes */total` asks what is stored); the answer is 308 with `Range: bytes=0-n`
until the bytes are complete, then 200. An attachment's bytes are the upload whose link the write names, else the
player's latest upload link.

The game moves the ghost bytes over the console's TLS service, which stock mkw-recomp lacks: only the MKWMP mod build
(1.5.1 and later, `nnssl.c`) answers it, checking the server certificate against the CA the launcher gives.
Leaderboard calls are gRPC and need no mod.

Seen working on 28/11/2026: an upload (one PUT of 419 829 B), its commit (write 1 with mask `*`, write 5 with the
upload link in field 2) and score, then another account's Browse (3 by holder), IssueAttachmentUri and the download.

Not seen on the wire yet: which strings IssueAttachmentUri carries, Write fields 2 and 3 of case 1 and 5, the
meaning of Rank field 2 and of the page's other fields. The `npln` log names each call (`npln leaderboard:`,
`npln ugc:`) and the capture keeps every request body.
