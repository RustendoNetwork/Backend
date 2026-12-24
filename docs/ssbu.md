# Super Smash Bros. Ultimate

Status (2026-12-24): on Eden, Smash signs in and a player can create a Battle Arena; joining one is not checked yet.
Quickplay did not start; a fix is in, not yet tried with the game (see below). The behaviour is adapted from SmashNet's server (AGPL-3.0-or-later, see the
README's credits), where Battle Arenas work with real players and Quickplay is still experimental.

| Item | Value |
|---|---|
| Title id | `01006A800016E000` (13.0.5) |
| NEX game server id | `23380901` (host `g23380901-lp1.s.n.srv.nintendo.net`) |
| Access key | `9587602b` |
| NEX version | 4.0.0 |

## Running it

Its own `nex-auth` and `nex-secure` pair with `NEX_GAME=ssbu`, next to the other games', for example:

- `nex-auth`: `NEX_GAME=ssbu NEX_AUTH_LISTEN=[::]:60020`, with `NEX_SECURE_URL` naming the secure server below.
- `nex-secure`: `NEX_GAME=ssbu NEX_SECURE_LISTEN=[::]:60021 NEX_SECURE_INTERNAL_LISTEN=127.0.0.1:60083`.
  Players connect to 60021, so it must be reachable from them; 60020 sits behind `sni-router`.

`sni-router` sends the game's host to `127.0.0.1:60020` by default. If you set `SNI_ROUTES` yourself, add the host
before `*.s.n.srv.nintendo.net`, which goes to Animal Crossing. To have `nncs` report NAT probes to it as well, add its
internal address to `NEX_SECURE_INTERNAL_URL` (comma-separated).

## How it differs from the other games

The calls live with the other games' in `crates/nex/src/secure.rs` and `matchmaking.rs`. What only Smash should get is
switched on by `Rules::arenas`. 109/55, 56 and 58 must stay behind it: Mario Kart 8 Deluxe uses those numbers for
tournaments. 109/12, 31, 41 and 21/3, 40 are ordinary NEX calls, answered for every game.

- An arena is a session the player creates (109/38). The server gives it a five-character ID, kept in the codeword:
  109/55 returns it to the host and 109/56 finds an arena by it. 109/4 and 109/52 browse. A search never returns
  passwords or session keys.
- Quickplay is an auto-matchmade session (109/40). It never joins an arena, and arena searches never show it.
- Hosts can change every session field (109/34) and attributes (109/12) and end several sessions at once (21/3).
- Utility (110) and DataStore (115) calls get answers with nothing in them, but in the exact shape the game reads: it
  stops with "unstable network connection" when one is refused or cut short. So there are no in-game events, shared stages or replays.
- The secure connection carries a packet type 8 about every 3 seconds, answered like a ping.

## To check with the game

- Quickplay: until 2026-12-24 it stopped with "unstable network connection" on Eden right after 115/84, which we
  answered with only an empty list. OpenPak's switch-nex, whose changelog records fixing the same error, sends a
  structure after that list; 115/95 is a structure too. Both now match it. Not yet tried with the game.
  `nex-secure` logs what the game sends in these calls.
- 109/58 now returns the queue number the game asks for (2 if none), as OpenPak does; it was 0. Check that creating a
  Battle Arena still works.
- `nncs` answers NAT test 102 from the port the packet came to, as SmashNet does. This did not fix Quickplay. `nncs`
  serves every game, so check that Animal Crossing and Mario Kart 8 Deluxe players still reach each other.
- A wrong arena password returns `0x800300D5`, the shared code's answer; SmashNet sends `0x00030065`.
- Tournaments (201) are not implemented.
