# Super Mario Party Jamboree

Status (2026-12-25): on Eden, the game (2.4.0) signs in, passes the NAT check, sends and reads minigame rankings, and
opens an online room with a room code. Two players were matched and started a board with two CPU players. A whole board,
and joining a room from the list or by its code, are not checked yet.

| Item | Value |
|---|---|
| Title id | `0100965017338000` |
| NPLN tenant | `t-adf89f68-lp1` (host `t-adf89f68-lp1.lp1.t.npln.srv.nintendo.net`) |
| Room sync | `gamesync.npln.nintendo.net` |

The game uses NPLN (gRPC over HTTP/2 and TLS), served by `rustendo npln` behind `sni-router`. What only this game gets is
switched on by its tenant (`JAMBOREE` in `crates/npln/src/lib.rs`). OpenPak's npln was read to learn the behaviour (see the
README's credits).

## Running it

- `rustendo all`, plus `rustendo npln`, which is not part of `all`. `NEX_ACCOUNT_URL` must name the account service.
- Eden needs the Rustendo fork with its socket and certificate fixes of 2026-12-25; before them the game never connected.
- Eden must also have the fixes for the friend list (without friends the room list stays empty) and for the graphics
  descriptor queue (it overflowed and crashed both games as the match loaded).
- Two copies of the game on one PC need separate saves. A copied save carries the first player's unique id, and the game may
  then leave a room it has just joined.
- Install the game's update as well. Without it, the base game crashed in its network code in our first run.

## What the server does

- **Sign-in** (`Auth`): `CreateUser`, `IssueToken`, `RefreshToken` and `IssuePrearrangedUserToken` take the account's id
  token. Going online a second time, the game sent the token with other bytes after it. The server ignores them.
- **Tokens** are signed, and each is for one game: the server takes the player and the game from the token, not from the
  headers. A call without a valid one is refused (`UNAUTHENTICATED`), except signing in and what a game may ask before
  that. The game sends the refresh token (field 2 of the token message) on its calls, so that one must be accepted too.
- **Profile** (`Ugcstore`): one private document per player, with its attachment inside the commit. Documents are kept
  apart from other games'.
- **Rankings** (`LeaderboardService`): one category per minigame, `Minigame_xxxxxxxx`. The highest score is best: for
  minigames against the clock the game itself sends 1,000,000,000,000 minus the time in milliseconds.
- **Rooms** (`GameSessionService`): create, search, join (with a password), update by the host, list players. A room's size
  is the number after the P in its configuration's name (`BqP4MatchmakingConfigs`: 4). Its code is six capital letters
  without I, O and Z.
- **Matchmaking** (`Matchmaker`): players of one `gameMode` are matched, never one alone. A full room starts at once, a
  smaller one when no one new has come for 10 seconds. Players who block each other, either way, are kept apart. Leaving
  the search ends it.
- **Room sync** (`Gamesync`): the room's documents, sent to every player as they change. A player whose stream closes
  leaves the room. When the host leaves, no one else can join; the room goes with its last player.

## To check with the game

- Two players: joining by code, from the room list and from an invitation, then a whole board. Players connect to each
  other directly.
- There is no relay: port 3479 answers only STUN. Players behind a strict NAT may not reach each other.
- A search for some users' rooms lists them without checking that they are friends.
- Transactions in `Gamesync` do not check whether what they read has changed since.
- Renewing a token: no renewal was seen yet. It needs more than an hour online.
