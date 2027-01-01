# Animal Crossing: New Horizons: online service notes

Facts for interoperability, from the game (3.0.3, build id `FF1D1C05670DB6021C85B624A710B963`),
its recompilation's run logs and a full traffic capture (gates opened and closed, design portal,
Dream Suite), and public protocol documentation (Kinnay's NintendoClients wiki). No game code is
copied into Rustendo; this file records names, numbers and formats only. "Confirmed" means seen
byte for byte in the capture; the capture's server side was Nextendo's live service, used only as
observed wire behaviour.

## Identity

| Item | Value | Source |
|------|-------|--------|
| Title ID | `01006F8002326000` | game code |
| NEX game server ID | `0x2EE2E300` | game code, public list |
| NEX access key | `v43a10em` | game code, public list |

## Hosts

| Host | What | Transport |
|------|------|-----------|
| `api.hac.lp1.acbaa.srv.nintendo.net` | ACNH's own API (MessagePack over HTTPS) | TLS 443 |
| `g2ee2e300-lp1.s.n.srv.nintendo.net` | NEX auth server | WebSocket over TLS 443, path `/` |
| secure station URL from the ticket (`port=60007` seen) | NEX secure server | WebSocket over TLS on that port, path `/` |
| `nncs1-lp1.n.n.srv.nintendo.net`, `nncs2-lp1…` (different IPs) | NAT check | UDP 10025 |
| `2ee2e300.lp1.p.srv.nintendo.net` | Pia support (likely relay); UDP 33334, 33335, 34343 | UDP |
| `api-lp1.znc.srv.nintendo.net` | Nintendo Switch Online app token service | TLS 443 |
| `web.sd.lp1.acbaa.srv.nintendo.net` | NookLink web service (JSON under `/api/sd/v1`); Rustendo Companion talks to it | TLS 443 |

## NEX transport: PRUDP Lite over WebSocket (confirmed)

- Upgrade request: `GET /`, `Sec-WebSocket-Protocol: NEX`, `Sec-WebSocket-Key: NEX` (literally
  `NEX`, not random), version 13. The server answers `101` with the matching accept value.
- One PRUDP Lite packet per binary frame; client frames are masked.
- Header (little endian): `0x80`, options length, payload size (u16), stream types `0xAA`,
  source port, destination port, fragment id, type|flags<<4 (u16), sequence id (u16).
- Ports: game uses port 31 to the auth server and port 30 to the secure server; the server
  side is port 1 on both connections.
- Handshake:
  - game `SYN [NEED_ACK]` seq 0, option 0 (supported functions) = 6
  - server `SYN [ACK|HAS_SIZE]` seq 0, option 0 = 5 (auth) / 0 (secure), option 1 = 16-byte
    connection signature
  - game `CONNECT [RELIABLE|NEED_ACK]` seq 1, option 0, option `0x80` = Lite signature; payload
    empty on auth, ticket data on secure
  - server `CONNECT [ACK|HAS_SIZE]` seq 1, option 0; payload on secure = `Buffer(u32 check+1)`
- Data: game DATA seq counts on from 2; server DATA seq starts at 1. The server ACKs each game
  DATA with `DATA [ACK]` (same seq, no payload); the game acknowledges server DATA with
  `DATA [MULTI_ACK]` seq 0. No RC4, no per-packet signature, no compression.
- Keep-alive: game sends `PING [NEED_ACK]` about every 9 s; server answers `PING [ACK]`.
- Leaving the auth server: game `DISCONNECT [RELIABLE|NEED_ACK]` (sent twice), server ACKs.

## NEX calls seen (confirmed)

| Protocol / method | Name | Notes |
|---|---|---|
| 10 / 6 | TicketGranting ValidateAndRequestTicketWithParam | param structure: u32 platform 3, string pid in decimal, AnyDataHolder AuthenticationInfo holding the account id_token (JWT) |
| 11 / 1 | SecureConnection Register | 2 local URLs; answer: result `0x00010001`, connection id, public URL `prudp:/address=…;port=…;Pl=3;Tpt=2;natf=0;natm=0;pmp=0;sid=30;upnp=0;PID=…;RVCID=…;type=11;Pa=…` |
| 11 / 7 | SecureConnection ReplaceURL | |
| 3 / 5 | NATTraversal ReportNATProperties | (mapping 1, filtering 2, rtt) |
| 109 / 13 | MatchmakeExtension GetlstFriendNotificationData | list of types (`[101]`); answer: empty list |
| 109 / 9 | MatchmakeExtension UpdateNotificationData | (u32 type 101, u64 p1, u64 p2, string) — friend status for best friends |
| 109 / 38 | CreateMatchmakeSessionWithParam | layout matches `crates/nex` exactly |
| 109 / 44 | UpdateMatchmakeSessionPart | UpdateMatchmakeSessionParam, see below |
| 21 / 2 | MatchMaking UnregisterGathering | gid → `true`; closing the gates |
| 14 / 1 (server → game) | NotificationEvents ProcessNotificationEvent | 3001 joined (sent before the create answer), 109000 gathering unregistered |

Auth answer (struct v1): pid, ticket (148 bytes), secure station URL (a hostname), server time,
server name, source key as **64 hex digits**. The ticket opens with RC4 + HMAC-MD5 keyed by the
raw 32 source-key bytes: 32-byte session key, target pid 2, `Buffer(server ticket)`. The secure
CONNECT payload is `Buffer(server ticket) + Buffer(Kerberos(session key){pid u64, cid u32,
check u32})`. All match `crates/nex` (`kerberos.rs`, `secure.rs`) except the source key length,
which must be 32 bytes.

Session created on opening the gates: max 8, participation policy 95, flags `0x0A00`, game
mode 2, 6 attributes, matchmake system type 1, 272-byte application buffer, progress 100, closed
to start; the server fills id, owner, host, participation count 1, a 32-byte session key and the
start time.

### Dodo codes

The game picks the Dodo code itself and stores it in the session's **codeword** with
UpdateMatchmakeSessionPart: param structure = gid, modification flags `0x4002`, attributes,
open participation, application buffer, progress, matchmake param, start time, user password,
game mode, description, min, max (`0xFFFF` = unchanged), system type, policy, policy argument,
codeword. Flag `0x0002` = open participation, `0x4000` = codeword. A visitor presumably searches
by codeword (not captured: no visitor in this run).

## ACNH API (`api.hac.lp1.acbaa.srv.nintendo.net`, confirmed)

- Bodies are **MessagePack** (`application/x-msgpack`); `Authorization: Bearer <token>` (the
  first `auth_token` call uses another credential).
- Each call often opens a fresh TLS connection.

| Call | Request | Response |
|---|---|---|
| `POST /api/v1/lands` (id_token) | `{name, display_id, in_app_id, region, hemisphere}` | `{id, password}` |
| `POST /api/v1/users` (id_token) | `{name, birth_month, birth_date}` | `{id, password}` |
| `POST /api/v1/auth_token` (id_token) | `{id: int, password: str}` | `{token: str, expire_at: int ms}` |
| `PUT /api/v1/users/{id}/land` | `{id, password}` of the island | `{}` |
| `POST /api/v1/emigrations` (id_token) | `{land_id, my_user_id, user_ids: [int]}` | `{land: {id, password}, users: [{id, password}]}`: new passwords, same ids (Rustendo still takes the older ones from the account that owns them, so a restored Island Backup signs in) |
| `PUT /api/v1/users/{id}/profile`, `/lands/{id}/profile` | binary | `{id, digest, created_at}` |
| `POST /api/v1/notification_tokens` | `{token: str}` | `{}` |
| `GET /api/v1/friend_requests?type=send\|receive` | | `{count, friend_requests: [{id, user_id, sent_at, meta: bin}]}` |
| `POST /api/v1/friend_requests?target_user_id` | | `{id, approved}` |
| `PUT /api/v1/friend_requests/{id}` | `{action: approve\|reject\|cancel}` | `{}` |
| `GET /api/v1/friends` | | `{count, friends: [{user_id}]}` |
| `GET /api/v1/message_cards?offset&limit` | | `{total, count, headers: [{id, user_id, sent_at, digest, meta}]}` |
| `GET /api/v1/message_cards/{id}` | | `{id, body}` |
| `POST /api/v1/message_cards` | `{target_id, body: bin, meta: bin}` | `{id}` |
| `POST /api/v1/message_cards/delete` | `{id_list: [int], reason: str}` (signed ints; sent by the receiver right after it reads each body) | `{}` |
| `GET /api/v1/rewards?limit` | | `{count, total, rewards: [{id, body}]}` |
| `POST /api/v1/lands/updated_addresses` | `{user_ids: [int], since: int}` | `{accessed_at, addresses: []}` |
| `GET /api/v1/users/{id}/profile_status` | | `{user_profile: "ok", land_profile: "ok"}` |
| `PUT /api/v1/web_service_resources/catalog` | `{data: bin}` | `{id, digest: str, created_at}` |
| `GET /api/v2/designs?offset&limit&with_binaries&q[player_id]` | | `{total, count, headers: [{id}]}` |
| `GET /api/v2/designs?offset&limit&q[name]&q[pro]` | | same list shape |
| `GET /api/v2/designs?offset&limit&q[design_id]` | | same list shape: that design, or none (Design ID search) |
| `GET /api/v1/designs/{id}/meta`, `/body` | **no auth** | raw `application/octet-stream` (144 / ~900 bytes) |
| `POST /api/v1/design_players` | `{name}` | `{id}` (Creator ID, 12 digits) |
| `POST /api/v1/designs` | `{body, meta, net_image, preview_image}` | `{id}` |
| `GET /api/v1/designs/{id}` | | `{id, body}` |
| `PUT /api/v1/designs/{id}` | `{meta}` | |
| `GET /api/v1/dream_lands?offset&limit&q[search_type]=recommend&q[lang]` | | `{count, total, dreams: [{id, meta: str, content_id, digest, created_at, official_flag, contents: [{purpose, number, url, size}]}]}` |
| `GET /api/v1/dream_lands/{id}/meta`, `/contents/1` | **no auth** | raw binary (480 B / ~6 MB) |

Rows not seen in the capture take their response keys from the game's own parser (the `$.key`
paths next to each call in the recompiled code). Other paths in the game: `designs` (upload),
`dream_lands` (upload, feedback, storage), `resorts`, `resort_planners`, `legacy_designs`,
`rewards/delete`, `dream_land_histories/{id}`.

## Nintendo Switch Online app token (`znc`)

`POST /v1/NX/getToken`, JSON `{requestId: int, parameter: {nsaIdToken: str}}` → `100 Continue`,
then `{errorMessage, status}`. Called right after the gates open (voice chat via the NSO app).
Served by `dauth` (`crates/rustendo/src/znc.rs`), not `acnh-api`: Mario Kart 8 Deluxe's friend rooms ask it too.

## NookLink (`web.sd.lp1.acbaa.srv.nintendo.net`, not checked against a capture)

JSON, served by `acnh-api` (`crates/datastore/src/acnh/nooklink.rs`). Rustendo Companion loads NookLink's web app
from Nintendo and sends these calls here. Shapes come from public notes on the web app's API and
from what its own code reads. Tested end to end with the web app (v2.2.0) against a real save.

- Account calls carry the Rustendo id_token (`/api/game/id-token`) as the `_gtoken` cookie.
- User calls carry `Authorization: Bearer <token from auth_token>`. These tokens are NookLink's
  own; the game's tokens are refused.
- Pictures are plain `<img>` loads, so they go by the cookie: the account's own users and their
  best friends.
- Errors must carry `{code}`. The web app sorts them by code, not HTTP status, and treats a body
  without one as a server error (full-page "9006-3999"). Rustendo answers 1001 (sign in again),
  3005 (not found; the page shows its own empty state) or 2999/3999. Paths not built yet answer
  3005 and are logged as `nooklink: not built`.

### Data comes from the game's uploads (confirmed)

The game's `PUT users/{id}/profile`, `lands/{id}/profile` and `web_service_resources/{name}`
bodies are MessagePack maps with NookLink's own keys:

| Upload | Keys used |
|--------|-----------|
| `profile` | `mPNm`, `mPId` (u64), `mBirth: {Month, Day}`, `mIsLandMaster`, `mTimeStamp: {Year, Month, Day}`, `mJpeg` (bin, JPEG), `mMyDesignAuthorId`, `mResortPlannerId`, `mIsDisclose…` |
| `land_profile` | `mVNm`, `mVRuby`, `mFruit` (item id), `mNormalNpc: [{mId, mLabel}]`, `mVillager: [{mPNm, mPId, mJpeg, mBirthMonth, mBirthDay, mIsLandMaster}]`, `mDreamAddress` |
| `resort_unlock` | `mHasAoc`, `mIsUnlockedResortAppNet`, `mIsInstalledResortApp` |
| `emoticon`, `life_support`, `catalog`, `reward_unlock` | `mEmoticonList`; `mTips`; `mNewItem: {Uid, Rid}`; `mUnlock: {Uid, Flag}` |
| `user_memory`, `land_memory` | per-day events (turnip prices, outfits, villagers): the newspaper's source |

### Calls

| Call | Answer |
|------|--------|
| `GET users` (cookie) | `{users: [{id: str, name, image, land: {id: str, name, displayId}}]}` |
| `POST auth_token` (cookie) `{userId: str}` | `{token, expireAt}` (seconds, a guess) |
| `GET users/{id}/profile?language` | the `profile` upload: `{mPNm, mBirth: {month, day}, mIsLandMaster, mTimeStamp, mJpeg: url, mDreamAddress, landName, …}` |
| `GET lands/{id}/profile?language` | the newest `land_profile` upload: `{mVNm, mVRuby, mFruit: {id, name}, mVillager: [{…, mJpeg: url, userId}]}` |
| `GET users/{id}/image`, `lands/{id}/villagers/{n}/image` (cookie) | `image/jpeg` from the uploads |
| `GET flags` | `{hasAoc, isUnlockedResortAppNet, isDisplayEmoticon, isDisplayLifeSupport}` |
| `GET friends`, `friends/presences` | `{friends: [{userId, name, image, land, screening}]}`; `{presences: [{userId, state}]}` (1, 2 = online) |
| `GET fortunes?date`, `fortunes/point` | `{point_factor, current_point, today?: {base, number}}`; `today` once the fortune of that `date` is drawn |
| `POST fortunes` `{date}` | the same, with `today`: draws the day's fortune once and adds `base × point_factor` points. `number` picks the text (`advice_` + `(number - 1) % 120 + 1`, 3 digits) |
| `GET reward_items?language` | `{items: [{unique_id, remake_id, label, icon, point}]}` (Rustendo: NookLink's 12 items and costs, named from the game data; `icon` is the item's picture name for `/resources/catalog/icon/{icon}`) |
| `POST rewards` `{date, item_unique_id, item_remake_id}` | `{current_point}` (not built) |
| `GET rewards/histories?language` | `{total_used_point, total_got_point, item_histories}` |
| `GET life_supports?language` | `{tips: [{tipSerialNum, speaker, ...}]}` (Rustendo: empty) |
| `GET users/{id}/dream_land` | dream address; "not found" (3005) means none (Rustendo: always 3005) |
| `GET users/{id}/dream_land_history` | `{histories: [...]}`, sorted by `visitedAt` (Rustendo: empty) |
| `GET legacy_designs` | `{legacy_designs: [{id, data}]}` |
| `POST legacy_designs` `{body: [qrText]}` | saves a design from QR codes (1, or 4 for Pro): each code's data codewords in base64, 627 or 563 bytes; `data` above is them comma separated (Rustendo: one per user, the game cannot download it yet) |
| `DELETE legacy_designs/{id}` | 204; 1201 when there is no such design |
| `GET resorts/me?language`, `resorts?resortPlannerId&language` | `{userProfile: {name, image, screening}, resortPlannerProfile: {resortPlannerId, resortPlannerGrade, resortPlannerPromotionColor, resortPlannerPromotionDeco}, resorts: [{resortId, createdAt, structureKind, resortImages, freeTheme, npcs, gardenId, gardenImage, roomNum, season, facilityId}], lastResortUpdatedAt}` (Rustendo: the homes' pictures only, their details are in the unparsed body) |
| `GET resorts/{id}/image` (cookie) | a home's picture (Rustendo's address, the game's `web_image1`) |
| `GET resort_planner_follows/{userId}` | `{resortPlanners: [...]}` (Rustendo: empty); `POST` `{id}` and `DELETE ?id=` follow and unfollow (not built) |
| `GET resort_planner_histories/{userId}` | recently viewed designers, `{resortPlanners: [...]}` (Rustendo: empty, visits are not stored); `DELETE ?id=` removes one (204) |
| `GET emoticons` | `{language, emoticons: [{label, name, url}]}`: every reaction in the game |
| `GET catalog_items`, `catalog_items/latest` | `{items: [{unique_id, label, kind_id, ui_category, small_genre, color1, color2, price, can_sell, catalog_type, icon}], is_…}`; `{items: [{unique_id}], updated_at}` |
| `GET /resources/catalog/icon/{model}` (cookie) | the item's picture (the web app builds this address itself) |
| `POST messages` `{type, body, userId?}` | `{}`; 409 (code 2999) when no receiver is in the game. Types `keyboard`, `friend`, `all_friend`; see "NookLink chat" |
| `GET newspapers`, `newspapers/{latest\|YYYY-MM-DD}` | weeks (Monday to Sunday) with kept days; one week's `{user, land, findKey, body: {articles, mainArticleIndexes, stockLog}}` |

### Catalog (confirmed against the game's data)

Owned items: every `Uid` in the `catalog` upload's `mItemList`. Their details come from
`Bcsv/ItemParam.bcsv`: rows of fixed size, columns named by hash. The names behind the hashes
are not known, so the columns were found by content: unique id `54706054` (u16), kind
`5270eb75`, UI category `28297660`, genre `a812e496`, colors `a6b1a7fd`/`b7cccd84`, catalog
type `daf0238c` (`Sale`/`NotForSale`/`NotSee`), price `718b024d` (the buy price; the sell
value is a quarter), model name `3febc642`, clothing group `690e3379`. Enum values are the
CRC32 of their text. Clothes take their group's name: `690e3379` is the CRC32 of the group's
model name in `Bcsv/ItemClothGroup.bcsv` (`13ab5198`), whose id (`54706054`) is the label in
`STR_OutfitGroupName_*`. Item pictures are `Layout_FtrIcon_<model>`; remakeable furniture only
has `<model>_Remake_<body>_<fabric>`.

### Newspaper

The game uploads only the last day of `user_memory` and `land_memory` each time; Rustendo keeps
62 days of them (`<user>/<name>_days.json`). Articles come from what a day states outright:
`mBuyStock` (turnips bought), `mGetMilePoint`, `mAmountMarketSell`, an outfit change from the
day before (`ChangeEquip-1..3`) and arrival anniversaries (`Achievement_PlayDays_N`, from the
profile's `mTimeStamp`). The turnip log is the week's `mStockPrice` (Monday AM to Saturday PM).
The game's event list (`mEvent: [{mUniqueId, mParam | mPopId}]`) holds most of the news, but
its ids are not mapped to article labels yet: the labels are in the game binary only as strings,
not as a table.

### Names and pictures from the game (`rustendo acnh-extract`)

Item, villager, fruit and reaction names and pictures are in the game, not in the uploads.
`acnh-api` never reads a RomFS. Run once, on any machine with your own dump:

```bash
rustendo acnh-extract <romfs folder> [output folder]
```

It writes only what `acnh-api` uses (default `$RUSTENDO_DATA_DIR/acnh/game`, or
`ACNH_GAME_DATA`): `tables.json` (item table, villager birthdays), `texts/<region>.json` (names
in every language the dump has) and `icons/<Npc|Manpu|Ftr|Closet>/<label>.png` (every picture,
decoded once). Copy that folder to the server and restart `acnh-api`; the dump itself can stay
off the server. Re-run it after a game update (an extract from an older format is refused with a
warning). Nothing from the game is stored in this repository. Without the folder, names stay
empty and pictures are not found. The NookLink app itself never reads game files: it gets
everything from these calls. The parsers (`crates/datastore/src/acnh/game_data.rs`) read these RomFS files:

- Text: `Message/String_<region>.sarc.zs` (zstd, SARC, MSBT): `Item/STR_ItemName_*`
  (`<Kind>_<id>` labels: `Fruit_02285` is the fruit id 2285), `Npc/STR_NNpcName` (`ant00`),
  `Sp/STR_Emoticon` (`Smiling`). Titles: `System_<region>` `NookMilage_Keyword_Modifier`
  (`010_04`) and `_Noun` (`077_02_0`); the save's ids do not always match these keys.
- Pictures: `Model/Layout_<Kind>Icon_<label>.Nin_NX_NVN.zs`, a SARC with a BFRES whose BNTX
  holds a 128x128 ASTC 4x4 texture (block linear). Written as PNG by the extract, served at
  `GET /api/sd/v1/game/icons/{Npc|Manpu|Ftr|Closet}/{label}` (cookie).
- Presence: `presences` asks the account service's `GET /internal/presence/{pid}` (`{state}`)
  with `RUSTENDO_INTERNAL_KEY` and `NEX_ACCOUNT_URL`.

- Message card designs: `Bcsv/MessageCardDesignParam.bcsv`, one row per design: label
  `4b9c4229` (`MsgChristmas00`), id `54706054`, source `7a6965c5` (0 player stationery, 1 from a
  special character, 2 shopping, 3 Kapp'n's tours), group `aa738fed` (0 all year, 1-4 spring to
  winter, 5 dated event, 6 dated per hemisphere), offered windows as MMDD: north `953983b4`-`ada3644a`,
  south `d299f964`-`ea031e9a` (0: as north). Found by matching known event dates (Valentine's
  1/16-2/14, Halloween 9/30-10/31, Christmas 11/20-1/10). Seasons (groups 1-4) use calendar
  seasons, not yet the game's own table. Names: `String_<region>` `STR_MailDesign` by label.
  Pictures: `Model/Layout_MessageCard_<label>[_s]` (ASTC 4x4, 1230x780 and 566x359;
  `MsgWherearen00_s` is BC1). `MessageCardSelectDesign` lists what villagers send (by personality
  and occasion). Not extracted: server-sent cards were dropped (see below).
- Who a game accepts cards from (tested 2026-11-16): only players its own save has met online.
  It answers `message_cards/delete` with `reason: "REJECTED"` (else `"RECEIVED"`) and checks the
  header's `user_id` and `meta` (before reading the body) and the body's `mMeta`/`mFromP` against
  that record. acnh-api's best-friend list does not count. So a server cannot send cards from a
  system sender; an admin card broadcast was built and removed for this reason.
- A message card's body (captured 2026-11-16, game 2.0.x): gzip'd MessagePack
  `{mMeta, mCommon, mText}`. `mMeta` (also uploaded alone as the card's `meta`):
  `{mMtVer: 516, mAppReleaseVersion: 34, mMtVNm: island, mMtPNm: player, mMtPGn, mMtItm: has a
  gift, mMtNsaId: the sender's account pid, mMtLang}`. `mCommon`: `mDesignId` (the design id
  above, `54706054`; 389 is `MsgBirthday00`), `mItem {mId, mSysParam, mAddParam, mFreeParam}`
  (the gift: item id and the game's usual item parameters), `mMelodyId` (65534: none),
  `mSendDate {mYear, mMonth, mDay}`, `mFromP {mVId, mVRuby, mPId}` (sender's island and player
  ids). `mText {mHeader, mBody, mFooter}`. Without a gift: `mItem.mId` 65534 and `mMtItm`
  false (captured too). `mFromP` stays the same for a sender across cards.
- Villager birthdays: `Bcsv/NmlNpcParam.bcsv`, label `2f1b930d` (string, `ant00`), birthday
  day `919ea52a` and month `9456b6a3` (u8). Found by matching known birthdays; the land
  profile's `mNormalNpc[].birthMonth/birthDay` come from it.

### Nook Points

The daily fortune is kept per user (`fortunes` in `api.json`): the app's `date`, `base`,
`number`, the points held and every point drawn. `base` is 10 to 50 and `point_factor` is 1:
Nintendo's amounts are not known. The date is the app's own and not checked.

What points buy, and how a bought item reaches the game, is not known yet:
- The game fetches `GET /api/v1/rewards` and keeps each entry in a 0x410-byte slot: u64 id,
  then `body` (at most 0x400 bytes, length at +0x408); main+0x5a4f20 reads them. The code that
  turns a body into an item has not been found.
- So `reward_items` lists the items, but exchanging them (`POST rewards`) is not built yet.

Notices: Rustendo Companion adds Rustendo's own notices to NookLink's notification list. Admins
write them on the website (Admin, Content, Notices); the account service serves the ones up now at
`GET /api/notices`, and Companion patches NookLink 2.2.0's minified code to show them as a
`rustendo` item type. A NookLink update that moves the patched spots turns them off.

Not built (answer 3005): reactions into the game (`POST messages` type `emoticon`, below), catalog
favorites (`POST`/`DELETE`), remake and color variants, exchanging Nook Points, life supports,
following designers and keeping viewed designers.

## NookLink chat (read from the game's code, 3.0.3)

The app sends `POST /api/sd/v1/messages` with `{type, body, userId?}`: `keyboard` (the chat
page: the player speaks in their own game), `friend` (to the best friend `userId`),
`all_friend` (to every best friend) and `emoticon` (a reaction; `body` is its label).

### How a message reaches the game: NEX, not push notifications

The game has two server-to-console channels. Only one of them carries chat.

- **`nn::npns` push notifications.** The game's receive loop (main+0x598be0) calls npns
  Receive into a 0x10a0-byte record until the result is 0x69a (module 154, nothing left). The
  payload is base64 text at +0xa0, with its length (u16) at +0x6. Decoded, it is a MessagePack
  map with `type`, `action`, `receiver_user_id` and `target_user_id`. The only handler
  (main+0x1b8fc10) acts on `type` = `message_card`, `friend` (`add`/`delete`),
  `sent_friend_request`, `received_friend_request` and `reward`. It has no chat type and no
  text field. ACNHRecomp's `network-tests` branch serves `npns:u` this way for best-friend
  updates (`hle_npns.cpp`).
- **NEX MessageDelivery (protocol 27).** On NEX sign-in the game creates a `MessagingClient`
  and registers its own `MessagingNotificationHandler` (main+0x1c80d90). The server calls
  `DeliverMessage` (method 1) with an `AnyDataHolder`. The game's handler (main+0x1c75fa4)
  takes only a `BinaryMessage` whose body is exactly 0x58 bytes. It ignores anything else. The
  body becomes a chat log entry (main+0x1c8424c), and the game shows it like typed chat.

So chat needs a NEX secure connection. The game has one while it is online: gates open, or
visiting. That matches NookLink, where chat works only while the player is online.

### The message (structures as the game's NEX serializer writes them)

Every structure is a version byte (0) plus a u32 length, then its fields:

- AnyDataHolder: name `"BinaryMessage"`, u32 (length + 4), Buffer
  - Data: no fields
  - UserMessage: u32 id, u32 parent id, u64 sender pid, u64 reception time (NEX DateTime),
    u32 lifetime, u32 flags, String subject, String sender name, MessageRecipient
    (structure: u32 type, u64 pid, u32 gathering id)
  - BinaryMessage: qBuffer body (u16 length)

The 0x58-byte body (little endian):

| Offset | Size | Field |
|---|---|---|
| 0x00 | u64 | sender's ACNH user id (`POST /api/v1/users` id); must not be 0 |
| 0x08 | u64 | receiver's ACNH user id: the game checks it against its local players |
| 0x10 | 0x48 | text, UTF-16LE, zero-terminated (at most 35 units), zero-padded |

Sender = receiver means the player is speaking from their own phone. The game then shows the
message as that local player's speech.

### What each side does

- **Rustendo** (`acnh-api`, `nooklink.rs`): it resolves receivers. `keyboard` goes to the
  player. `friend` and `all_friend` go only to best friends. It builds the BinaryMessage
  (`rustendo_nex::messaging`) for each receiver's NEX pid and posts it to `nex-secure`. Messages
  are not stored: a player who is not online gets nothing, and the app is told so (409).
- **Rustendo** (`nex-secure`): with `RUSTENDO_INTERNAL_KEY` set, it serves
  `POST /internal/messages/{pid}` on `NEX_SECURE_INTERNAL_LISTEN` (default `127.0.0.1:60081`).
  The body is the DeliverMessage parameters in base64. It pushes the request to the player's
  connection: 204 sent, 409 not online. `acnh-api` finds it at `NEX_SECURE_INTERNAL_URL`
  (default `http://127.0.0.1:60081`).
- **ACNHRecomp**: nothing more. The message arrives on the NEX connection the game already
  has, and the recompiled game code handles it. `npns` is not involved.

### Not built

- Reactions (`emoticon`): no game path for them was found. The messaging handler has no
  reaction variant, and the npns handler has no such type. They answer 3005.
- Messages to players who are offline are dropped, not queued.

## UDP (confirmed)

- NAT check, 16 bytes each way: request `00 00 00 TT` + 12 zero bytes; reply `00 00 00 TT | 00 00
  | client port (BE) | client IPv4 (BE) | answering server's IPv4 (BE)`. TT `0x65` and `0x66` go to
  nncs1, `0x67` to nncs2. `0x66` got no reply (likely the "answer from another port" test).
- `p.srv`: 5 × 16 zero bytes to port 33334, then Pia packets (magic `32 ab 98 64`) to 33335 and
  34343. Nothing answered and the session still worked. `npln` listens on both and does not answer: a refused
  packet (closed port on the same PC, or a firewall that rejects) ends the session in 2618-0006 on Eden for Windows.

## Running Rustendo's NEX servers for ACNH

```bash
export NEX_GAME=acnh NEX_SECURE_KEY=<16+ random chars> NEX_CERT_FILE=… NEX_KEY_FILE=…
NEX_SECURE_URL="prudps:/address=g2ee2e300-lp1.s.n.srv.nintendo.net;port=60001;CID=1;PID=2;sid=1;stream=10;type=2" \
  rustendo nex-auth      # wss on 60000, reached through sni-router (*.s.n.srv.nintendo.net)
rustendo nex-secure      # wss on 60001, the game connects to the secure URL directly
```

Implemented from the capture: the Lite handshake, data, ping and disconnect, Register and
ReplaceURL, ReportNATProperties, CreateMatchmakeSessionWithParam, UpdateMatchmakeSessionPart
(open + Dodo code), UnregisterGathering, UpdateNotificationData, GetlstFriendNotificationData
(empty list), and notifications sent before the reply that caused them.

`rustendo datastore-api` (`crates/datastore`, formerly `acnh-api`) serves the ACNH API on 8004
(TLS from `ACNH_API_CERT_FILE`/`_KEY_FILE`; `sni-router` sends `api.hac.lp1.acbaa.srv.nintendo.net`
there). The same host also carries the NEX DataStore file transfers nex-secure signs: Slumber
Islands at `/datastore/{id}/{version}/{sig}`, other games' objects (MK8 Deluxe ghosts) at
`/datastore/{game}/{id}/{version}/{sig}`. Their code is shared (`crates/datastore/src/lib.rs`);
ACNH's part (the `acnh.slumber` upload restriction) is `acnh/slumber.rs`:

- A save going online for the first time calls `POST lands` and `POST users` with the bearer
  BaaS id_token (Rustendo-signed); Rustendo makes the ids and passwords and ties both to the
  account. `auth_token` checks the id_token and the user's password. A save that already has
  an id and password (from another server) is registered on its first `auth_token`. A save that
  signs in with another Rustendo account keeps its ids: the right password moves the player (and
  `PUT users/{id}/land` the island) to that account. Refusing it made the game register a new id.
- The island's first player is not linked with `PUT users/{id}/land`: the save posts the island,
  then the player. Rustendo gives a new user the island its account created last.
- Best friends: a request to someone who already asked you is approved at once.
- Message cards are listed for their receiver and readable by them only.
- Implemented as captured: notification tokens, friend requests (send/receive lists, POST),
  rewards, land addresses, profile status, web service resources (stored, SHA-1 digest),
  message card upload (stored), receipt (`GET message_cards/{id}`, then `message_cards/delete`).
- A card goes to the ACNH user id the sender's save remembers for that player. If that is an old
  registration of an island that has since signed in as a newer one (same in-game island id,
  same player name when both are known), the card goes to the newer one.
- Reports (`POST reports`, captured): `{type, category, reason, language, image: JPEG,
  ugc_data, context}`. A message card's `ugc_data` is `{id, digest, created_at}` (`context.subject`
  5); a dream's is `{id: 1, digest, created_at, players: [{name, comment}]}` (`subject` 8), found
  by `digest` (the body's SHA-1). `context` is `{subject, player_name, land_name}`. The game itself
  refuses a report of a dream uploaded by the same account (`mMtNsaId` = the reporter's pid). The answer's `report_id` must be a string (the game
  reads it into 40 bytes of text). `acnh-api` stores each report in the account service (admin
  API in the README) with a snapshot of what was reported: a card's text, read from its gzip'd
  MessagePack body (`mText {mHeader, mBody, mFooter}`); a dream's address, island and uploader. Received cards are therefore kept,
  hidden from the receiver, after `message_cards/delete`.
- Custom designs: Creator ID, upload, update, delete, lists (ids only with
  `with_binaries=false`, full headers otherwise) and
  unauthenticated meta/body downloads.
- Design IDs: the game shows and reads a design's 12-digit id in base 30, digits
  `0123456789BCDFGHJKLMNPQRSTVWXY` (3.0.3 main+0x3f80b86): 632585696716 is MO-0000-XWQ9-YVBJ
  (`util::design_code`). Creator IDs (MA-) and dream addresses (DA-) are decimal.
- Design search: `q[name]` matches the design name as a case-insensitive substring and
  `q[pro]` the Pro flag; both are kept in the store from the uploaded meta.
- Imported designs: `rustendo acnh-import-designs <folder>` publishes every NHSE `.nhd` and
  Pro `.nhpd` under the folder (for example the `files` folder of the
  [ACNH Pattern Dump Index](https://github.com/vectorcmdr/ACNH-Pattern-Dump-Index)) as the
  system player "Rustendo" of the island "Network" (Creator ID MA-1000-0000-0000, user and
  island id 1). Stop acnh-api first; files already imported are skipped. The design keeps its creator's island name and
  ids. Not built: tags (the portal's tag numbers are not mapped). The dump's pictures
  (`<name>.png`, `<name>.QR.png`) are copied next to each design as `preview.png` and `qr.png`,
  also for designs imported before (run the import again to add them).
- Creator ID parts: the game asks for at most 5 pages of 40 per search (offsets 0 to 160, seen
  in the game's trace), so a Creator ID shows 200 designs of each kind at most. Rustendo's
  designs are also searchable in parts: part `k` (MA-1000-0000-00kk, from 1) holds its `k`-th
  200 normal and `k`-th 200 Pro designs in catalog order, and a Rustendo design in any search
  answers with its part's Creator ID. MA-1000-0000-0000 still finds the newest 200.
- Website catalog: `GET /internal/designs?offset&limit&q&pro&use` (`use`: the design type, `mMtUse`) and
  `/internal/designs/{id}/preview|qr` (`X-Internal-Key`), served to the website by the account
  service as `GET /api/acnh/designs` and `/api/acnh/designs/{id}/preview|qr` (public).
  Signed-in players report a design with `POST /api/acnh/designs/{id}/report` `{category,
  details}` (website session only); it joins the admin report queue as kind `design`.
- Design takedown: admins delete a design from a report (`POST /api/admin/designs/delete`
  `{design_id, report_id}`, logged on the report as "delete design"), which calls acnh-api's
  `DELETE /internal/designs/{id}`. The design is marked `removed`: hidden from the portal, the
  catalog and downloads, its files deleted. The record stays, so Rustendo's Creator ID parts keep
  their designs and an import does not bring it back. In-game reports of a design are matched
  by `ugc_data.id` (taken to be the design id, as a card's; not captured yet).
- ACPatterns exports: players send their own ACNL patterns from acpatterns.com (see
  `docs/acpatterns.md`). acnh-api converts them (`crates/datastore/src/acnh/acnl.rs`) and publishes them under the
  system player "ACPatterns" (user and island 2, Creator ID MA-2000-0000-0000, split into parts
  like Rustendo's), recording the exporting account. Every design keeps a `fingerprint` (colours,
  pixels and type, not the name); an export matching a live design is refused. Each export gets
  `preview.png` and `qr.png` the way New Leaf shows it (what NookLink scans): the 620 ACNL bytes
  as one byte-mode, ECC M code. (`acnl::qr_png` also draws clothing as four structured-append
  codes, 540 bytes each, parity = XOR of all 2160, but clothing is not exported; see below.)
- New Leaf types: Pro designs of type 0x12-0x19 or 0x1E (`mMtUse` 115-122, 127; the clothing,
  hats and standee NookLink brings from New Leaf) are not taken from the dump or ACPatterns
  (`design_import::new_leaf`): only ACNH's own designs. Every ACNL clothing pattern converts to
  one, so ACPatterns exports are normal patterns only. acnh-api removes any the system players
  already have at startup (marked removed, files deleted). Player uploads from the game are not
  affected.
- Design body (MessagePack, as uploaded): `{mMeta, mData: {mPalette: {0..14: 0xRRGGBBAA},
  mData: {0: 512 bytes, 4-bit pixels}, mAuthor: {mVId, mPId, mGender}, mFlg, mClSet}}`; `meta`
  is `mMeta` alone: `mMtVer, mAppReleaseVersion, mMtVNm` (island), `mMtVRuby, mMtDNm` (name),
  `mMtUse, mMtTag` (3 numbers), `mMtPro, mMtNsaId, mMtLang, mPHash, mShareUrl`.
  Map keys are strings (the palette's too) and integers take the smallest signed form; the
  game shows designs encoded otherwise as blank squares. A Pro design has `mMtPro` true,
  `mFlg` 1, `mMtUse` = its type (`.nhpd` byte 0x77) + 97 (normal designs: 99) and four pixel
  blocks "0".."3".
- The portal has no creator picture: its design list carries none (`user_icon` is read only
  for Happy Home Paradise listings) and the game asks for none.
- Dreams (Dream Suite): `digest` is the SHA-1 of the island body (confirmed); `created_at` is
  seconds. The meta (480 B) is MessagePack: `mMtVer, mAppReleaseVersion, mMtVNm, mMtVRuby,
  mMtPlayerVillagersNum, mMtNpcVillagersNum, mMtPlayerVillagers: [{mName, mIsOnlinePlayer}],
  mMtNpcVillagers: [label], mMtFirstUploadTime, mMtCurUploadTime: {mYear, mMonth, mDay, mHour,
  mMin}, mMtTimeFrame, mMtWeatherArea, mMtIsDiscloseMyDesign, mMtNsaId, mMtGameRegion,
  mMtSysRegion, mMtLang, mShareUrl, mMtLandReputation, mMtIsDiscloseRecommend`. Rustendo lists
  dreams with `mMtIsDiscloseRecommend` true. Upload, as the game does it against Rustendo
  (request shapes seen; answers are Rustendo's, which the game accepted):
  1. `POST dream_lands {land_id}` -> `{id}`: the dream address (one per island, kept on re-upload).
  2. `POST dream_lands/{id}/storage {count: 1, endpoint: "auto"}` -> `{urls: [str]}`.
  3. `PUT <url>`: the raw island body (6,209,344 bytes from 3.0.3).
  4. `POST dream_lands/{id} {meta: bin(503), contents: [{purpose: "BodyData", number, url, size}]}`.
  5. Later meta updates: `PUT dream_lands/{id} {meta}`.
- `rustendo acnh-import-dream <folder | dream address>` makes a dream the system player's, at
  DA-1000-0000-0000: a dump (`dream_land.dat`, `dream_land_meta.json`; meta renamed "Network" /
  "Rustendo"), or a dream uploaded from the game. The game refuses a body whose names were edited
  (names are 20-byte UTF-16 fields after the owner's 4-byte id; no murmur3 or CRC32 region hash was
  found guarding them), so rename the island in a save and upload it from the game instead.
- An old dream body (`mAppReleaseVersion` 27, 5,760,384 bytes) visits fine on 3.0.3.
- The game keeps its dream address in the save. Updates skip step 1 and go straight to
  `dream_lands/<saved id>/storage`, even after Luna's delete (`DELETE dream_lands/{id}` -> 200),
  and a new upload after a delete waits 2 days (not the console clock: 3 days of time travel did
  not skip it). So moving an island's dream to another address (`acnh-import-dream <address>`)
  leaves the save pointing at the old one, whose updates then fail with 404. Open: map the old
  address to the new one, or hand out the wanted address on the island's first upload.
- Answer the empty list shape until uploads are built: rewards. Profile,
  island profile and icon uploads are stored raw.
- Any other call is logged as `acnh-api: not implemented: <method> <path>`.

Not built yet: the visitor's join path (needs a capture), uploads, `p.srv`.

## BCAT events

Seasonal events (Bunny Day, Wedding Season, Festivale, Toy Day and others) and some Nook Shopping
items come from BCAT: files the console's servers put in the game's delivery cache (directories
`EventDeli` and `ItemDeli`). Without them the game skips those events, whatever its clock says.

Rustendo's website serves a delivery cache at `/api/bcat/<title id>` (a JSON list: directory,
name, size, digest) and `/api/bcat/<title id>/<directory>/<file>` (the bytes). No sign-in is
needed. It is not Nintendo's BCAT protocol: ACNHRecomp emulates `nn::bcat` itself and fetches
these files, so the console's encrypted format and passphrase are not involved.

No BCAT files ship with Rustendo. The operator places dumps under `BCAT_DIR`
(default `$RUSTENDO_DATA_DIR/bcat`), one dated folder per dump:

```text
bcat/01006f8002326000/2021-03-19/directories/EventDeli/files/...
bcat/01006f8002326000/2021-04-28/directories/...
```

A dated folder holds a JKSV BCAT dump's `directories` folder (`directories/` and `files/` may be
left out). The server serves the newest folder whose date is not after its own date (UTC). Events
therefore arrive on the server's date, and a player who changes their clock does not get later
events early. The game still checks its own clock against each event's dates.

ACNHRecomp syncs the cache once per boot, when the game first mounts it, and keeps the last
synced files for offline play (`<data root>/bcat/<title id>/`, with `index.txt`).

Each file's digest is the console's own, from the dump's `files.meta` (a u32 version, then
128-byte entries: name 32 bytes, u64 id, u64 size, digest 16 bytes). It is not a hash of the
dumped file; files without one get their MD5. Tested with the v1.11.1a dump: the game opens
`EventDeli` at the title screen and reads `BCAT_EventFlag_000.ASIA/.EU/.US` and `_001`-`_012`.
Unverified: the `DeliveryCacheDirectoryEntry` layout (name 32 bytes, size at 0x20, digest at
0x28) comes from public SDK headers, not a capture.

## Playing ACNHRecomp on Rustendo

The recomp signs in to Rustendo in the browser (OAuth with PKCE, loopback redirect) and gets the
game's id_token from `GET /api/game/id-token`. Start it with
`RUSTENDO_API=http://<website>` (or config `online.rustendo_api`); Nintendo names then resolve to
`RUSTENDO_SERVER_IP` (default `127.0.0.1`) and the second NAT check to `RUSTENDO_NAT_IP`
(default `127.0.0.2`). In game: Online settings, **Sign in**, then **Allow** on the website.

## Capturing traffic from the recomp

The recomp records every network payload (decrypted TLS, TCP, UDP) when `NX_NET_CAPTURE` is set
before it starts:

```powershell
$env:NX_NET_CAPTURE = "1"   # writes <data folder>\net_capture.jsonl; or give a file path
```

Start the game from the same window (the launcher passes `NX_DATA_ROOT`). The file holds tokens
and passwords: keep it private, never commit it. Make a shareable report (secrets redacted):

```bash
python -I tools/acnh_capture.py "%LOCALAPPDATA%/ACNHRecomp/net_capture.jsonl" capture_report.md
```

## Open questions

1. A visitor's side: how a Dodo code is searched (codeword criteria?) and the join flow.
2. The body of `rewards/delete`.
3. Dreams: the answers Nintendo gave to the upload calls, `dream_lands/{id}` (address search), `/feedback`.
4. The `p.srv` service: whether answering it matters.
