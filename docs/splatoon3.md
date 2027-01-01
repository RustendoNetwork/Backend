# Splatoon 3: online service notes

Splatoon 3 (title `0100C2500FC20000`) talks to NPLN, Nintendo's gRPC service, under its own tenant,
`t-dce9377b-lp1`: gRPC over HTTP/2 and TLS at `t-dce9377b-lp1.lp1.t.npln.srv.nintendo.net` and
`gamesync.npln.nintendo.net`. `rustendo npln` serves it (`crates/npln/src/splatoon3/`).

**State:** the game (11.2.0, in Eden) signs in, gets its schedules, makes and writes its save, searches for a public
battle, and joins the session with its Gamesync documents and NAT check. A whole match, private rooms, Salmon Run,
lockers and the plaza have only been tested with unit tests and an HTTP/2 client playing the consoles.

The message shapes and the server's behaviour come from OpenPak's npln server (AGPL-3.0-only), whose files are named
at the top of each Rust file. The form of a match's verdict, the battle history and the Salmon Run point cards are what
the Nextendo project measured against Nintendo's service.

## Running it

- Run `rustendo npln` (`NPLN_LISTEN`, default `[::]:8006`) behind `sni-router` on :443. `NPLN_CERT_FILE` and
  `NPLN_KEY_FILE` name a certificate for `*.lp1.t.npln.srv.nintendo.net` and `gamesync.npln.nintendo.net`
  (`scripts/dev-certs.sh` makes one).
- npln checks sign-ins with the account service's key: both need the same `RUSTENDO_SIGNING_KEY`, or the same
  `<data>/signing_key.pem`.
- For friends, blocks and posting bans, npln needs `NEX_ACCOUNT_URL` and `RUSTENDO_INTERNAL_KEY` (the account service's
  key). Without the key nobody has friends or blocks in the game, and everyone may post.
- For Splatfests, gear orders and moderation, npln also needs `NPLN_INTERNAL_LISTEN`: its plain-HTTP `/internal` API, below.
  The account service needs `NPLN_INTERNAL_URL` for Splatfests.
- Open UDP 3478 and 3479 (STUN and TURN), 7777 (latency) and 10025, 10125 and 33334 (NAT check),
  33335 and 34343 (Pia reports, not answered).
- A player signs in with their Rustendo account's id token. `NPLN_OPEN_SIGN_IN=1` accepts any token (testing only).
- A console must accept your certificate: Borealis installs the patches for that. The game checks certificates
  itself, so the system patch is not enough: it needs Borealis's `npln_game_ca_verification` patch, which matches one
  game version (12.0.1). Without it a console shows `2321-4992` in the lobby.
- The game asks BCAT, Nintendo's delivery service, for data before it goes online, and Rustendo delivers none. Borealis's
  `splatoon3_bcat_sync` patch (12.0.1) makes the game go on without it. Without the patch a console shows `2122-2404`,
  or `2122-2502` if `SNI_ROUTES` has no entry for `bcat-list-lp1.cdn.nintendo.net`.
- The console's clock must be set from the network, or the game does not sign in (OpenPak's finding). It asks
  `api.hac.lp1.ctest.srv.nintendo.net/v1/time`, which the account service answers; a certificate made before that was
  added does not name the host, so make a new one. The community `sys-patch` module's `blankcal0crashfix_17.0.0+` patch
  stops the clock from being set: set it to `0` in that module's settings.
- `NPLN_LATENCY_HOST`: the public IP of this server's UDP ports.
- `SPLATOON3_MIN_PLAYERS` (2-7): a public battle starts with this many players once the one who waited longest has
  searched for 60 seconds. Unset, battles need eight. Every player needs Borealis's `splatoon3_short_lobbies` patch
  (12.0.1), and the server cannot tell who has it: a player without it gets an error. Splatfest battles always need
  full teams. Not yet tested with the game.
- Players behind strict NATs are relayed by the built-in TURN server on UDP 3479 (`crates/npln/src/turn.rs`). Two
  players who both use it need no other port. For one who does and one who does not, also open UDP 49160-49359
  (`NPLN_TURN_PORTS`, first-last). A relayed match costs this server its traffic, in and out. IPv4 only.
- `NPLN_TURN_HOST` (host or host:port) and `NPLN_TURN_SECRET` name another TURN server instead (coturn's
  `use-auth-secret`). A stock coturn does not work: the game puts what it asks for after the message's signature, which
  coturn ignores, so no relay forms (OpenPak's finding; their npln repository has a patched build,
  `titles/stardew-valley/deploy/oci/Dockerfile.coturn`). The built-in server reads it.

Saves, documents and ranks are kept in one file per player, `splatoon3/<user>.json` in `NPLN_UGC_DIR` (default `data/npln/ugc`).
`signing_key.der` beside them signs the players' tokens: keep it private, and keep it, or everyone signs in again.

## What works

| Part | Notes |
|---|---|
| Sign-in | Signed tokens (ES256): this game reads them, they cannot be opaque |
| Saves | Create, read (a save below level 10 is raised to it, new or old), write (what is sent is merged in), rename, delete |
| Schedules | Battles, Salmon Run and the season, computed from the time: the same for every server, not Nintendo's |
| Records | Rank, X Power, challenges, power measurements and tags, made with their starting values |
| Documents | A player writes only their own; one commit is stored whole or not at all |
| Friends | The player's Rustendo friends, with presence and lobby messages. A change shows within about 10 seconds. `NPLN_EVERYONE_FRIENDS` does not apply to this game |
| Blocks | The players blocked on the console; their lockers and plaza posts are not listed either. Matchmaking keeps the two apart, whichever of them blocks |
| Private battles | Rooms with a password and a room ID; ten places. Open to new players at once: the game otherwise asks for a first public battle, which needs eight players |
| Battle history | Each player's last 50 battles. Without powers before and after, and the exact length |
| Salmon Run points | The Grizzco point cards (total, and one per shift). The points of a shift follow a rule fitted to 17 of Nintendo's results |
| Public battles | Start with eight players who search the same thing, or fewer after 60 seconds if `SPLATOON3_MIN_PLAYERS` allows it. Parties of up to four stay in one match |
| Salmon Run | Four players, or two and more after 30 seconds |
| Referee | The result more than half the players report decides a match (see below) |
| Ratings | Glicko-2 for turf war, Anarchy and X battles the matcher made (see below) |
| Big Run, Eggstra Work, Challenges | The ones you schedule (see below) |
| Splatfests | Scheduled through the account service: teams, matchmaking, Tricolor, results, news, and the data pack for Eden (see below). Not yet held in the game |
| Gear orders | You order gear for a player (see below) |
| Leaderboards | X Power by rule, the best shifts of a Big Run or Eggstra Work and everyone's Golden Eggs in a Big Run, the ratings of a Challenge |
| Lockers, plaza | Lockers, locker photos, drawings and Tableturf decks of other players, and "Fresh!" votes (one per player) |
| Codes | Replay codes (they begin with R) and Salmon Run scenario codes |
| TURN | Relays players whose NATs cannot reach each other |

## What does not

Players cannot order gear themselves: that needs a shop with the game's list of gear, which Rustendo does not have.

These answer "none" or "not implemented": replays reserved for download in Nintendo's phone app, and short aliases of documents. The history of Salmon Run shifts
(`CoopResults`) stays empty: the form of its documents is not known.

A report about a player is only logged.

The rank letter and its points are the game's own to write, so a modified game can write any. Ratings are not used to
match players.

## Big Runs, Eggstra Work and Challenges

There are none until you list them in `splatoon3-events.json` in `NPLN_UGC_DIR`. The server reads the file at each use:
no restart is needed. The game asks for its schedules when it opens the lobby, and not all the time.

```json
{
  "big_runs": [
    { "id": "bigrun-1", "start": "2027-01-09T00:00:00Z", "end": "2027-01-11T00:00:00Z", "stage": 102 }
  ],
  "eggstra_works": [
    {
      "id": "eggstra-1", "start": "2027-01-23T00:00:00Z", "end": "2027-01-25T00:00:00Z", "stage": 1,
      "specials": [1, 1, 1, 1], "randoms": [0, 0, 0, 0], "waves": [1, 2, 3, 4, 5]
    }
  ],
  "challenges": [
    {
      "id": "challenge-1", "event_type": "DeepFog", "rule": 1, "stages": [1, 2],
      "start": "2027-01-16T00:00:00Z", "end": "2027-01-17T00:00:00Z",
      "slots": [{ "start": "2027-01-16T02:00:00Z", "end": "2027-01-16T04:00:00Z" }]
    }
  ]
}
```

| Field | Values |
|---|---|
| `id` | Letters, digits, `-` and `_`. Results are kept under it: do not change it, or use it again |
| `start`, `end` | UTC, ending in `Z`. Events of one kind must not overlap |
| `stage` (Big Run) | 100, or 102 to 107 |
| `stage` (Eggstra Work) | 1, 2, 4, 6, 7, 8 or 9 |
| `specials`, `randoms` | Four numbers each: the game's `SpecialAry` and `RandomAry`. What each number stands for is not confirmed |
| `waves` | Five numbers from -1 to 18, one per wave: the game's `WaveAry`. What each stands for is not confirmed |
| `rewards` | Optional, up to four ids |
| `boss` | `SakelienGiant` (default), `SakeRope`, `SakeJaw`, `Triple` or `Random` |
| `weapons`, `grizzco_weapon` | Four weapon ids, and one; -1 (default) is random |
| `reward_type`, `reward_gear_id` | `Head` (default), `Clothes` or `Shoes`, and its id from 21000 (default 21010) |
| `borders` | Golden Eggs for gold, silver and bronze; default `[135, 110, 85]` |
| `event_type` (Challenge) | The game's own id of the event, which gives it its name and special rules. See below |
| `rule` | 0 Turf War, 1 to 4 the ranked rules. The game takes 5 too; what it stands for is not confirmed |
| `stages` | Two different ids from 1 to 26 |
| `slots` | One to six times to play, inside the event |
| `url`, `url_for_qr` | Optional links |

An event outside these limits is left out, and the log says why: the game would drop every schedule with it. A Big Run
replaces the normal shifts it overlaps; Eggstra Work runs beside them, and stays listed for 31 days for its result. The game gets the Challenge that is on or next, and the one after it.

Only matches the matcher made, and whose result most players agree on, count for a board. A Big Run counts a shift's
Golden Eggs once for the total and keeps each player's best. A Challenge starts everyone at 1500 and rates them as
other battles do; those ratings are its own. Boards are kept in `splatoon3-boards.json`.

**Seen in the game** (11.2.0, in Eden): its Stages menu lists a Big Run and a `DeepFog` Challenge from this file.

**Not confirmed with the game:**

- **Joining** a Big Run, an Eggstra Work or a Challenge, and playing one.
- **Eggstra Work** has not been shown to the game at all yet.
- **Leaderboard names:** the server knows a board by the words in its name (`BigRun`, `League`, `X…` with a rule). If a
  ranking stays empty, look for "no leaderboard is known as" in the log.
- **Scores** are sent as whole numbers. If the game shows X Power ten times too small, it counts tenths.
- **Challenge Power** on the result screen: the server keeps its own rating and does not change the game's record of it.

### Event types

These are the rows of the game's `LeagueTypeInfo` table, the same from version 11.0.0 to 12.0.0 (from
[Leanny's data](https://github.com/Leanny/splat3)). Any other `event_type` is refused. The names in brackets are the
game's English ones, where known.

- **New rules:** `DeepFog`, `FastMove`, `Geyser`, `HighJump`, `Modified_Rainmaker`, `Modified_TowerControl`, `RainmakerDrop`
- **Special weapons:** `SpecialRush_JetPack`, `SpecialRush_Skewer`, `SpecialRush_UltraShot`, `SpecialRush_UltraStamp` (Ultra Stamp
  Rally), `SpecialRush_ZipCaster`, `SuperSpecialWeapon_Chariot` (Bucket of Crab Tanks)
- **Sub weapons:** `SuperBeacon` (Super Jump-a-thon), `SuperSubWeapon_CurlingBomb`, `SuperSubWeapon_LineMarker`,
  `SuperSubWeapon_SplashBomb` (Splat Bomb Rush)
- **One kind of weapon:** `WeaponLimited_Blaster`, `WeaponLimited_Charger`, `WeaponLimited_Maneuver`, `WeaponLimited_RollerBrush`,
  `WeaponLimited_Shelter`, `WeaponLimited_Slosher` (Supreme Sloshers), `WeaponLimited_Spinner`, `RollerBrushSpeedUp`
- **Loadouts:** `CostumeParty`, `RandomWeapon`, `RandomWeaponAndGearPower` (Sheldon's Gear-Ability Shuffle)
- **Cups:** `MonthlyLeagueMatchReal` (Monthly Challenge), `NewSeasonCup`, `PairCup`, `Usually`, `UsuallyRehearsals`
- **Tournaments:** `Competitions` and `CompetitionRehearsals`, each followed by `AU`, `EU`, `JP` or `US`
- **X Battle play-offs:** `XMatchPlayOff_GroupAtlantic`, `XMatchPlayOff_GroupPacific`, and both as `XMatchPlayOff_EndOfSeason_Group…`

## Splatfests

The game takes a Splatfest's art and words from a data pack that reaches the console through BCAT, Nintendo's delivery
service. None ship with Rustendo: the operator supplies them. **No Splatfest has been held in the game on Rustendo yet.**
The server's side is tested with unit tests and the real packs, not with a console.

**Set up the packs once.** The RAMDRAGONS BCAT archive has the packs of the past Splatfests in its folder
`Splatoon 3 (Thunder) - Encrypted`. Put all that is in it in `bcat/0100c2500fc20000/packs` in the data folder of the
account service (`BCAT_DIR`, see the README):

```text
bcat/0100c2500fc20000/packs/decryptionKeys.json
bcat/0100c2500fc20000/packs/JUEA-00201 - Speed vs. Power vs. Tactics/us-default/files/...
```

All packs stay there. A pack is offered when `decryptionKeys.json` has its keys for the notice, the battles and at least
one result. The account service needs `NPLN_INTERNAL_URL` and `RUSTENDO_INTERNAL_KEY`, npln `NPLN_INTERNAL_LISTEN` and
the same key.

**Schedule one** through the account service, with `X-Internal-Key: $RUSTENDO_INTERNAL_KEY` (there is no admin page
here). `GET /api/admin/splatoon3/fests` lists the packs that can be used and the schedule; `POST
/api/admin/splatoon3/fests` `{pack, start}` schedules one, with `pack` a folder name from that list and `start` when its
battles start (an even hour, UTC, as `2027-02-06T00:00:00Z`); `DELETE /api/admin/splatoon3/fests/{id}` takes it off.
Teams open 184 hours before the start, battles last 48 hours, and the result is out 2 hours later. No restart is needed.
Two Splatfests may not overlap, from team choice to result.

- Each gets a new id (`RSTD-00001` and so on), also when it is held again: a save remembers the Splatfests it joined.
  The pack's `summary.yml` is served with that id; its other files are unchanged.
- **Results:** the archive only has the key for the result scene of the team that won back then. When another team wins,
  the game gets no key for it and cannot show the scene. What it does then is not known.
- **Delivery:** `/api/bcat/0100c2500fc20000` serves the pack of the Splatfest that is announced, else of the next one. The
  Rustendo build of Eden fetches it when the game syncs BCAT, at its start. A console does not get it yet: it asks in
  Nintendo's own protocol.

The schedule is kept in npln's `splatoon3-events.json`, where a Splatfest can also be written by hand, for other times or
a pack of your own:

```json
{
  "splatfests": [
    {
      "id": "RSTD-00001", "start": "2027-02-06T00:00:00Z", "pack": "JUEA-00201 - Speed vs. Power vs. Tactics",
      "game_data": "juea-ability", "game_data_revision": "<40 hex digits>",
      "keys": { "notice": "<32 hex digits>", "start": "<32 hex digits>", "result": "<32 hex digits>" }
    }
  ]
}
```

| Field | Values |
|---|---|
| `id` | Four capitals, `-`, five digits. Use a new one each time |
| `pack` | The pack's folder. Without it nothing is delivered |
| `open` | When players can choose a team; default 184 hours before `start` |
| `start`, `mid`, `end` | The battles, and halftime; default 24 hours to `mid` and 48 to `end` |
| `close` | When the result is out; default 2 hours after `end` |
| `regions` | Of `JP`, `US`, `EU` and `AP`; default all |
| `teams` | 3 (default) or 2. Tricolor battles need 3 |
| `game_data`, `game_data_revision` | `FestResourceID` and `FestResourceRevision` in the pack's `summary.yml` |
| `keys` | What the pack's files are encrypted with. `alpha`, `bravo` and `charlie` are optional: with any of them, the winner's is the result's key. Each is given out only when its phase begins |
| `tricolor_stages` | Two different stage ids; default `[2, 12]` |

All times must be at an even hour (UTC).

- **Teams:** a player chooses once. Four of a team play four of another; when no other team has four, they play their
  own, and that battle counts for nobody.
- **Tricolor:** four players of the leading team defend against two of each other team.
- **Result:** points for the votes before the start, all votes, and the wins in Open, Pro and Tricolor battles. The game
  names the first part after conch shells, which the server does not count.
- **News:** a win in a 10x, 100x or 333x battle is told to everyone. The server does not make such battles: it only
  reports what the consoles' agreed result says. The form of the news is not confirmed.
- Votes and wins are kept in `splatoon3-fests.json`.

## Gear orders

You can order gear for a player, who picks it up from Murch in the game's plaza. The player needs a Splatoon 3 save.
The game sees one order at a time; up to 20 more wait. Ask npln's internal listener (`NPLN_INTERNAL_LISTEN`) with
`X-Internal-Key: $RUSTENDO_INTERNAL_KEY`; `{user}` is the player's NPLN user, `u-` and their BaaS ID in lower case.

| Call | What it does |
|---|---|
| `GET /internal/splatoon3/orders/{user}` | The player's orders, the next first |
| `POST /internal/splatoon3/orders/{user}` `{kind, gear_id, main_skill, price}` | Orders one more. `kind` is `head`, `clothes` or `shoes`; `main_skill` 0 to 13 or 100 to 111; `price` 1 to 999999 |
| `DELETE /internal/splatoon3/orders/{user}` | Takes back every order not picked up |

The server does not check that a `gear_id` exists.

## Moderating posts

Everyone sees every locker, locker photo, plaza drawing and Tableturf deck, except those of players they blocked. You
can remove one with npln's internal API (same listener and key as gear orders). It works at once, without a restart.

| Call | What it does |
|---|---|
| `GET /internal/splatoon3/posts` | Every post, the latest first: its path, kind, player, votes, fields and attachments |
| `POST /internal/splatoon3/attachment` `{name}` | One of a post's attachments: the drawing or photo |
| `POST /internal/splatoon3/posts/delete` `{path}` | Deletes the post with its document, votes, codes and attachments |

To stop a player from posting, add the restriction `splatoon3.post` to their account's `restrictions` in the
`accounts.json` document in `rustendo.db`, while the account service is stopped (there is no admin panel here).
A banned player can still play and delete their own posts. They cannot post, or change what they posted before; those
posts stay up until you delete them. A deleted post does not come back by itself, but a player who is not banned
can post it again. Copies another console already downloaded stay on that console.

## Who won

The match itself runs between the consoles, so the server cannot see it. It compares what the consoles report:

- A result that more than half the match's players report is the verdict. One modified game cannot change it; more than
  half of them together can.
- Without such a result, the largest group decides once everyone still there has reported, 5 seconds after the first
  report when half have, or after 20 seconds. The game would otherwise wait for ever. Such a match rates nobody.
- Who reported otherwise is logged.
- The teams and the rule used for ratings must also be what more than half the players' requests say.

A rated match changes `mmr_*`, or `x_mmr_*` and `x_power_*`, in each player's `VsUserAttribute`. From the first rated
match after a start, what a game writes to those fields is ignored.

The verdict also gathers each player's own part (`personal_result`) from every report, so the server waits up to 2
seconds for the last ones after most agree.

**Not confirmed:** the form of `game_rule` in a real request. When `rating.rs` cannot read it, the match is decided but
not rated, and the log says "not rated" and why. Capture a real request to settle it.

## Details that matter

- **A missing document** must arrive as headers with `content-length: 0`, no data, then trailers with `grpc-status: 5`
  and `grpc-status-details-bin`. In gRPC's short form (status in the headers) the game shows an error where it should
  start a new save.
- **Station ids** (`ussid`, `ucsid`, `upcsid` in a member's documents) are the server's, from 1. Consoles write 0; a
  peer that reads 0 never connects (2318-1201).
- **The verdict** `@@RefereeResult/<id>` has status -1 (accepted), 0 (kick off, once a console wrote its `@@Profile`)
  and 1 (decided). It never goes back.
- **An ICE server set** with any field missing is dropped by the game, which then sends no STUN at all.
- **A public battle below eight players** is refused by the game (2321-3072), unless it has Borealis's
  `splatoon3_short_lobbies` patch.
- **Listing documents** (`RunQuery`) shows a player their own documents and everyone's posts. OpenPak's server lists
  everyone's documents. If a list in the game stays empty, look here first. Any document can be read by its exact name.

## To check with the game first

1. Which token it sends as its bearer (field 2 or 3 of the token message); both are accepted.
2. That a new player gets past the first save (`GetSaveRecord`, then `CreateSaveRecord`).
3. A private battle between two consoles, up to the result screen.
4. Whether the log says "not rated" after a public battle.
5. That a drawing, a locker and a replay code of one console reach another. The `type` it asks for with `SelectDocuments`
   is a guess.
6. That it lets players into a Big Run, an Eggstra Work and a Challenge from the lobby (its Stages menu shows the first
   and the last).
7. What it shows a player who is banned from posting (the server answers PERMISSION_DENIED).
8. What it reads from `__gs/s`: the server puts both the room's flags and the reader's own session there.
9. That a drawing can be posted. The server now tells the game to skip Nintendo's image sharing service
   (`IsAbleToSendImageWithoutSns`).
10. That Murch offers a gear order, and that the next one comes after it.
11. That the friend list shows the player's Rustendo friends.
