# Rustendo (public backend)

A free, community-run replacement for the Nintendo Switch online services, written in Rust
(some parts follow other projects' code, see [Credits](#credits)). This is the self-hosting
build: everything needed to run your own Rustendo on your own machine or network, with no
separate website to set up.

What differs from the Rustendo network's own deployment:

- **No website needed.** The account service serves a small page itself: create an account,
  sign in, see your console sign-in details, and add or accept friends. Apps (PC game
  launchers, ACNHRecomp) sign in through the same page
  (OAuth 2.0 with PKCE).
- **SQLite storage.** Every service keeps its records in one file, `data/rustendo.db`. Nothing
  to install. A PostgreSQL `DATABASE_URL` still works if you want one.
- **Website-only API is stubbed.** Admin panel, email verification and password reset, Discord
  linking, two-factor sign-in, developer app registration and site content answer
  `501 {"error":"not_in_public_build"}`.
- **Any app may sign in**, as long as its redirect is on this computer
  (`http://127.0.0.1:<port>/…` or `http://localhost:<port>/…`). There is no app registry.
- **Consoles on custom firmware can link from the console itself** (System Settings, Users,
  Link Nintendo Account), signing in with the Rustendo username and password. See
  [Linking a console](#linking-a-console-custom-firmware).

## Where the code comes from

Rustendo is written fresh in Rust and contains no code from Nintendo. Three parts follow other projects' code (see
[Credits](#credits)): the Super Smash Bros. Ultimate support is adapted from SmashNet, with permission,
console account linking, friends and presence follow OpenPak, and so do the Super Mario Party Jamboree and Splatoon 3
support.

- Nextendo's public documentation was read to learn *which* services a replacement needs. Its
  Splatoon 3 server was also consulted for facts it measured against Nintendo's service (field
  names, starting values, point rules, Splatfest times and keys). The comments in
  `crates/npln/src/splatoon3/` name them where they are used; the code there is our own.
- Nextendo's repositories use the PolyForm Shield license, which does not fit this project's
  AGPL-3.0: do not copy or translate code from them without asking the maintainers first.
- Wire formats come from public protocol documentation and observed behaviour.
- Contributors: do not paste or translate code from other implementations without the maintainers'
  agreement, a compatible license and a credit. Describe the
  behaviour in your own words and write the code fresh. Mark anything not yet checked against
  a real console with a `shortcut:` comment.

## Quick start

```bash
cargo build --release
sh scripts/dev-certs.sh data/certs          # private CA + a certificate for every hostname
RUSTENDO_INTERNAL_KEY=change-me ./target/release/rustendo all
```

Then open <http://127.0.0.1:8080/>, create an account, and enter the **BaaS ID** and
**password** it shows in your console or emulator. Point the Nintendo hostnames at your server
(DNS override or the emulator's redirect setting) and make the client trust `data/certs/ca.pem`.
Keep `ca.key` private: it can sign a certificate for any of those names.

For TLS behind the SNI router, set `SNI_LISTEN=0.0.0.0:443` and point each service's
`*_CERT_FILE` / `*_KEY_FILE` at `data/certs/server.pem` / `server.key`.

## Services

One binary, one subcommand per service. `rustendo all` runs `sni-router`, `nncs`, `dauth`,
`account` and `scsi`; the game servers run on their own.

| Subcommand   | What it does | Default listen |
|--------------|--------------|----------------|
| `sni-router` | Hands each TLS connection on :443 to the service for its hostname | `[::]:443` |
| `dauth`      | Device / application auth tokens | `[::]:8001` |
| `account`    | Accounts, the sign-in page, BaaS login, JWK Set, app API, `/internal/*` for game servers, BCAT | BaaS `[::]:8002`, page and API `127.0.0.1:8080` |
| `scsi`       | Cloud saves, one archive per account per title | `[::]:8003` |
| `nncs`       | NAT check for peer-to-peer titles | UDP `10025`, `10125` |
| `nex-auth` / `nex-secure` | NEX auth and secure servers for one title (`NEX_GAME=acnh` for Animal Crossing: New Horizons, `mk8dx` for Mario Kart 8 Deluxe, `ssbu` for Super Smash Bros. Ultimate; see [below](#mario-kart-8-deluxe) and [docs/ssbu.md](docs/ssbu.md)) | `[::]:60000` / `[::]:60001` |
| `datastore-api` | The games' own APIs and NEX DataStore file transfers (crates/datastore; `acnh-api` still works as its old name); ACNH: see [docs/acnh.md](docs/acnh.md) | `[::]:8004` |
| `npln`       | NPLN, the gRPC online service of newer games: Splatoon 3 ([docs/splatoon3.md](docs/splatoon3.md)), Super Mario Party Jamboree ([docs/smpj.md](docs/smpj.md)); notes in [docs/npln.md](docs/npln.md) | `[::]:8006` |

Tools: `rustendo acnh-extract <romfs> [out]` (game names and pictures from your own dump),
`acnh-import-designs <folder>`, `acnh-import-dream <folder>`.

## Account service API

The page (cookie session, `SameSite=Strict`): `GET /`, `POST /login`, `/register`, `/logout`,
`/friends`, `/country` (two-letter ISO code, `GB` by default; games show it as the player's
flag), and `GET|POST /oauth/authorize`.

Apps (`Authorization: Bearer <access token>`):

| Method | Path | Answer |
|--------|------|--------|
| GET  | `/oauth/authorize?client_id&redirect_uri&state&code_challenge&code_challenge_method=S256` | the sign-in and Allow page; redirects with `code` and `state` |
| POST | `/oauth/token` | form: `grant_type=authorization_code` (code, code_verifier, redirect_uri, client_id) or `refresh_token` (refresh_token, client_id). Access 1 h, refresh 30 days, rotated on use |
| POST | `/oauth/revoke` | form: `token` |
| GET  | `/api/me`, `/api/oauth/userinfo` | `{pid, username, friend_code, npln_account_id, country, account: {country}, …}` |
| GET  | `/api/game/id-token` | `{id_token, expires_in, nickname}` for game servers |
| GET/POST | `/api/nex-token` | `{nex_token, pid, username, friend_code, npln_account_id, expires_in}` |
| GET  | `/api/developers/network-config[?game=mk8dx]` | `{server_host, nat_host, ca_pem}` |
| GET  | `/api/my-lobby` | `{in_lobby: false}` or `{in_lobby: true, lobby_id, title_id, host_pid, is_host, players, max_players, joinable, code?, members: [{pid, username}]}`, from the game servers' lobby syncs |
| GET  | `/api/tls-pins` | no token: the base64 SHA-256 of the game servers' public key (`ACCOUNT_CERT_FILE`), for clients that pin it |
| GET  | `/api/online-status` | with the id_token: `{allow, reason}` |
| POST | `/api/presence` | `{status, app_id?, description?, app_field?}` every minute while playing: `status` 0 offline, 1 online, 2 in an online play session; `description` UTF-8, at most 64 bytes (control characters stripped); `app_field` standard base64, at most 192 bytes decoded (400 when invalid or too long) |
| GET/POST | `/api/friends` | list (with `receive_requests`; each friend's `presence: {status, app_id, description, app_field, updated_at}`, shown only to friends their privacy settings and blocks allow); `{friend_code}`, or `{pid}` of a player on one of your lists, sends a request |
| POST | `/api/friends/{accept,remove,decline}` | `{friend_code}` or `{pid}` |
| POST | `/api/friends/block`, `/api/friends/unblock` | `{friend_code}` or `{pid}`: a block also ends the friendship and any request; they are not told. Up to 300 |
| GET  | `/api/friends/blocked` | `{blocked: [{pid, username, npln_account_id, avatar, badge}]}` |
| POST | `/api/friends/settings` | `{receive_requests: bool}`: the console's "receive friend requests" |
| GET  | `/api/recent-players` | players met online, latest first (100): `{players: [{pid, username, avatar, badge, title_id, met}]}`. Ask one with `{pid}`: neither side sees the other's friend code until they are friends |
| GET/PUT/DELETE | `/api/saves`, `/api/saves/{application_id}` | cloud saves (same store as `scsi`) |
| GET  | `/api/bcat/{title}`, `/api/bcat/{title}/{dir}/{file}` | BCAT delivery cache from `BCAT_DIR` |

`/api/oauth/authorize`, `/api/oauth/token` and `/api/oauth/revoke` are aliases.

Game servers (`X-Internal-Key: $RUSTENDO_INTERNAL_KEY`) also use `GET /internal/blocks` ->
`{blocks: [[pid who blocks, pid who is blocked]]}` and `GET /internal/blocks/baas` (the same by
`baas_id`), which nex-secure and npln ask every 10 s so automatic matchmaking keeps such pairs
apart, `POST /internal/met` `{title_id, players: [pid or "baas id"]}` for "players you met", and
`POST /internal/lobbies/sync` `{source, lobbies: [{lobby_id, title_id, host_pid?, host_baas?, members: [pid or "baas id"],
max_players, joinable, created?, code?}]}` (204), which replaces that server's live lobbies; they expire after 90 s.

## Configuration

All settings are environment variables.

| Variable | Default | Meaning |
|----------|---------|---------|
| `RUSTENDO_DATA_DIR` | `data` | The SQLite file, cloud saves, game files and the signing key. JSON files from an older setup at the same paths are read in on first start |
| `DATABASE_URL` | unset (`$DATA/rustendo.db`) | `sqlite:<path>` for another SQLite file, or `postgres://user:password@host/db` |
| `RUSTENDO_SIGNING_KEY` | `$DATA/signing_key.pem` | RSA key that signs every token; made on first start |
| `RUSTENDO_INTERNAL_KEY` | unset (internal API off) | Shared secret for `/internal/*`; game servers need the same value |
| `ACCOUNT_LISTEN` / `ACCOUNT_WEB_LISTEN` | `[::]:8002` / `127.0.0.1:8080` | BaaS listener; page and app API listener |
| `ACCOUNT_SECURE_COOKIE` | `false` | `true` when the page is served over HTTPS |
| `ACCOUNT_TRUSTED_PROXIES` | `127.0.0.1,::1` | IPs or CIDR networks whose `X-Forwarded-For` names the client (for the per-client limits); `none` trusts none. Requests from them that name no client (consoles through the SNI router without nginx) skip the console limits, as everyone would share one |
| `RUSTENDO_PUBLIC_IP` | `127.0.0.1` | Fallback IPv4 returned by `GET /v1/ip` (connection test) when the client address from `App::client_ip` is loopback, private, link-local, unspecified, or IPv6 (e.g. behind `sni-router`) |
| `SNI_EXEMPT_IPS` | unset | IPs or CIDR networks of public proxies in front of the SNI router, which allows other clients 64 connections each (an IPv6 /64 is one client). Private and loopback addresses are always exempt |
| `DAUTH_LISTEN`, `SCSI_LISTEN`, `NNCS_LISTEN`, `SNI_LISTEN` / `SNI_ROUTES` | see above | Listen addresses and SNI routes (`host=backend,*.domain=backend`) |
| `{DAUTH,ACCOUNT,SCSI}_CERT_FILE` / `_KEY_FILE` | unset | Turns on TLS for that service (needed behind `sni-router`) |
| `NEX_ACCOUNT_URL` | `http://127.0.0.1:8080` | Account service for game servers (presence, reports, account checks) |
| `NPLN_SERVER_HOST` / `NPLN_NAT_HOST` / `NPLN_CA_FILE` | `127.0.0.1` / `127.0.0.2` / `$DATA/certs/ca.pem` | What `/api/developers/network-config` tells launchers |
| `MK8DX_SERVER_HOST` / `MK8DX_NAT_HOST` | the `NPLN_` values | The same for `?game=mk8dx` |
| `BCAT_DIR` | `$DATA/bcat` | `<title id>/<YYYY-MM-DD>/directories/<dir>/files/<file>`; Splatfest packs in `0100c2500fc20000/packs` (see [docs/splatoon3.md](docs/splatoon3.md#splatfests)) |
| `NPLN_INTERNAL_URL` | unset | npln's internal `host:port` (`NPLN_INTERNAL_LISTEN`), for Splatfest scheduling and pack delivery |
| `SCSI_MAX_SAVE_BYTES` | 40 MiB | Upload limit per save |

The game servers' settings (`NEX_*`, `ACNH_*`, `NPLN_*`) are in [docs/acnh.md](docs/acnh.md),
[docs/npln.md](docs/npln.md) and at the top of each service's source file.

## Linking a console (custom firmware)

Instead of typing the BaaS ID and password into a sysmodule, a console can link a user from its
own Nintendo Account screen. The account service answers the hosts that flow uses, and
`sni-router`'s default routes send them there: `accounts.nintendo.com`,
`api.accounts.nintendo.com`, `*.baas.nintendo.com`, and the bootstrap the console runs first
(`*.vermillion.srv.nintendo.net`, `*.penne.srv.nintendo.net`, `*.dragons.nintendo.net`,
`*.eshop.nintendo.net`). `dauth` also answers `aauth`, `acert` and `dcert`.

1. Redirect those hostnames to your server and make the console trust `data/certs/ca.pem`
   (`scripts/dev-certs.sh` puts all of them in the certificate).
2. On the console, link the user and sign in with your Rustendo username and password.
3. The console's BaaS user now belongs to that account: games get id_tokens with its pid.

A linked console also gets its friend list, friend requests (sent by friend code, from the page or
the console) and friends' presence from this server, pushed over its Penne frontline. Friends'
icons show the default: the public build has no avatar renderer.

Each request is logged (targets `nalink`, `req`, `sni`), so a link that stops shows the last
endpoint the console reached. eShop and licence lists are empty, and in-game push (the Penne
frontline) is held open but sends nothing.

## Mario Kart 8 Deluxe

Run a second NEX pair for it next to ACNH's: `NEX_GAME=mk8dx` on both, `NEX_AUTH_LISTEN=[::]:60010`
for `nex-auth`, and another `NEX_SECURE_LISTEN` (and `NEX_SECURE_INTERNAL_LISTEN`) for its
`nex-secure`, named in `NEX_SECURE_URL`.
`sni-router` sends `g2b309e01-lp1.s.n.srv.nintendo.net` (MK8's game server) to `127.0.0.1:60010`.
Built: login (LoginEx with the ticket key), Utility settings and unique ids, Ranking profile
blocks and uploads (profiles kept in memory only), auto-matchmaking and the lobby calls, and the
host's UDP port as the NAT check saw it (`nncs` reports each probe to every
`NEX_SECURE_INTERNAL_URL`, comma-separated). Not built: tournaments and room codes.

The game server's address and the NAT check's must be two different IPs (locally `127.0.0.1` and
`127.0.0.2`); one IP for both fails the NAT check (2618-0201).

## Super Smash Bros. Ultimate

`NEX_GAME=ssbu` on its own `nex-auth` (`NEX_AUTH_LISTEN=[::]:60020`) and `nex-secure` pair.
`sni-router` sends `g23380901-lp1.s.n.srv.nintendo.net` to `127.0.0.1:60020`; if you set
`SNI_ROUTES` yourself, put that host before `*.s.n.srv.nintendo.net` (Animal Crossing's).
Battle Arenas (create, browse, join by five-character ID) and Quickplay are built; Quickplay and
joining an arena are not yet confirmed with the game. Utility and DataStore calls answer empty, so
there are no in-game events, shared stages or replays. Tournaments are not built.
See [docs/ssbu.md](docs/ssbu.md).

## Security notes

- This build is made for a home or LAN server. The page listens on loopback by default; to
  open it to others, put it behind HTTPS and set `ACCOUNT_SECURE_COOKIE=true`.
- Keep `/internal/*`, `RUSTENDO_INTERNAL_KEY`, the signing key and `ca.key` private.
- Passwords are hashed with Argon2id; each account allows 10 wrong passwords per 15 minutes.
  Sign-in is limited to 10 tries per client (an IPv6 /64) per minute, console endpoints to 300,
  and new console device accounts to 20.
  Session and app tokens are stored as SHA-256 hashes.
- There is no admin panel: to ban or lock an account, set `banned` / `locked` on it in the
  `accounts.json` document in `rustendo.db` while the service is stopped.

## Credits

- DevilsAvocado: Dream Suite address search (`q[id]` on `GET dream_lands`).
- [SmashNet](https://github.com/lofyisback-web/citron-nextendo-android) (Copyright (C) 2026 SmashNet
  contributors, AGPL-3.0-or-later): the Super Smash Bros. Ultimate support is adapted from its server,
  which builds on [Pretendo Network](https://github.com/PretendoNetwork)'s NEX libraries (AGPL-3.0).
- OpenPak (Copyright the OpenPak contributors, AGPL-3.0-only),
  [nx-baas](https://github.com/openpak/nx-baas) and [nx-penne](https://github.com/openpak/nx-penne).
  Written again in Rust from reading their source, in `crates/rustendo/src/account/`:
  - `console_presence.rs`: the presence model and the `presence_updated` event.
  - `penne.rs`, `penne_proto.rs`: the `PowerState` and `DAPresence` frames, and what a friend event must carry.
  - `nalink.rs`: the device account password format, taking in device accounts from another network,
    unlinking, silent authorize, image upload, the profile sync reply and the membership replies.
  - `baas_friends.rs`: the friend-code query, blocks and friend settings, and `default_avatar.jpg`
    (with its 128 and 512 versions `default_avatar_128.jpg` and `default_avatar_512.jpg`).
  - `npln.rs`, `vermillion.rs`: account links answering any method, the family and nearby-console replies, and the
    console's network time.
  - Super Mario Party Jamboree in `crates/npln`: how its rooms, room sync and sign-in behave, from OpenPak's npln.

  Also from OpenPak's [switch-nex](https://github.com/openpak/switch-nex) (AGPL-3.0-only): the shapes of
  Super Smash Bros. Ultimate's DataStore answers and its queue answer, in `crates/nex/src/secure.rs`.

  And from OpenPak's npln server (`openpak/npln`, AGPL-3.0-only): the Splatoon 3 support in
  `crates/npln/src/splatoon3/` (sign-in tokens, schedules, saves and documents, game records, friends and lobby
  messages, lockers and plaza posts, codes, matchmaking, Gamesync and the referee) is adapted from it, written again in Rust.

## License

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE.md) (AGPL-3.0-only),
with one additional term under its section 7(b): works based on Rustendo must credit it. Anything
built on Rustendo must be released under the AGPL-3.0 with its full source code, including when
it is only run as a network service. We also ask, as a request and not a license condition, that
Rustendo is never sold or put behind a paywall; see [LICENSE.md](LICENSE.md). Versions released
before this change stay under MIT OR Apache-2.0.
