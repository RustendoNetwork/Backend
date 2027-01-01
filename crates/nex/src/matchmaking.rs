//! Matchmaking: game sessions ("gatherings") that players create, search for, join and leave.
//!
//! Wire types follow the NEX 4 layouts from public protocol notes. shortcut: none of these
//! layouts (field order, which fields exist, structure versions) has been checked against a
//! Switch capture yet; fix them here once one is available.

use crate::stream::{Error, Reader, Result, Writer};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Protocol ids and the methods implemented so far.
/// shortcut: method numbers from public protocol notes; unchecked against a capture.
pub mod protocol {
    pub const MATCHMAKING: u16 = 21;
    pub const MATCHMAKING_EXT: u16 = 50;
    pub const MATCHMAKE_EXTENSION: u16 = 109;
}

pub mod method {
    /// MatchMaking (21). UnregisterGathering is confirmed by an ACNH capture (closing the gates).
    pub const UNREGISTER_GATHERING: u32 = 2;
    /// List of gids -> true.
    pub const UNREGISTER_GATHERINGS: u32 = 3;
    /// gid only: UPDATE_SESSION_HOST without "migrate owner too".
    pub const UPDATE_SESSION_HOST_V1: u32 = 40;
    pub const GET_SESSION_URLS: u32 = 41;
    pub const UPDATE_SESSION_HOST: u32 = 42;
    /// Mario Kart 8 Deluxe: (gid, url) -> true, and handing a session to another player as owner:
    /// (gid, keep participants) -> true and (gid, candidate pids, participants only) -> nothing.
    pub const UPDATE_SESSION_URL: u32 = 27;
    pub const UPDATE_GATHERING_OWNERSHIP: u32 = 43;
    pub const MIGRATE_GATHERING_OWNERSHIP: u32 = 44;
    /// MatchMakingExt (50).
    pub const END_PARTICIPATION: u32 = 1;
    /// MatchmakeExtension (109).
    pub const CLOSE_PARTICIPATION: u32 = 1;
    pub const OPEN_PARTICIPATION: u32 = 2;
    pub const BROWSE_MATCHMAKE_SESSION: u32 = 4;
    /// The criteria carry their own result range; the answer is a plain session list. ACNH
    /// searches a Dodo code (the codeword) with it.
    pub const BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE: u32 = 52;
    /// (participants, result option, block list param) -> each one's sessions. ACNH's "Search for a
    /// friend" names the friend by console id (baasUserID), not by NEX pid.
    pub const FIND_MATCHMAKE_SESSION_BY_PARTICIPANT: u32 = 51;
    pub const CREATE_MATCHMAKE_SESSION: u32 = 6;
    pub const JOIN_MATCHMAKE_SESSION: u32 = 7;
    pub const AUTO_MATCHMAKE_WITH_SEARCH_CRITERIA_POSTPONE: u32 = 15;
    /// Confirmed by an ACNH capture: best-friend status (9, 13) and opening the gates (44).
    pub const UPDATE_NOTIFICATION_DATA: u32 = 9;
    /// (gid, buffer): ACNH's host rewrites the session's application buffer when a visitor joins.
    pub const UPDATE_APPLICATION_BUFFER: u32 = 11;
    pub const GET_LST_FRIEND_NOTIFICATION_DATA: u32 = 13;
    pub const UPDATE_MATCHMAKE_SESSION_PART: u32 = 44;
    pub const CREATE_MATCHMAKE_SESSION_WITH_PARAM: u32 = 38;
    pub const JOIN_MATCHMAKE_SESSION_WITH_PARAM: u32 = 39;
    pub const AUTO_MATCHMAKE_WITH_PARAM_POSTPONE: u32 = 40;
    /// Mario Kart 8 Deluxe in a lobby: (gid, attribute index, value) -> nothing; (gid, score u8)
    /// -> nothing; gid -> that session; (pids, include self) -> where each one plays.
    pub const MODIFY_CURRENT_GAME_ATTRIBUTE: u32 = 8;
    pub const UPDATE_PROGRESS_SCORE: u32 = 34;
    pub const FIND_MATCHMAKE_SESSION_BY_SINGLE_ID: u32 = 49;
    pub const CUSTOM_GET_SIMPLE_PLAYING_SESSION: u32 = 60;
    /// Mario Kart 8 Deluxe's saved tournaments -> list of tournament objects.
    /// shortcut: always empty; tournaments (methods 54-58, 61-64) are not kept yet.
    pub const GET_FAVORITE_COMPETITION: u32 = 65;
    /// Mario Kart 8 Deluxe's Room ID, 5 digits (as DeluxeKartMP serves them): gid -> {code, DateTime}; and back,
    /// {code, DateTime} -> gid. (The docs name neither; the shapes are theirs.)
    pub const GET_ROOM_CODE: u32 = 68;
    pub const FIND_ROOM_BY_CODE: u32 = 69;
    /// Super Smash Bros. Ultimate: (gid, attributes) -> nothing; gid -> that session, with its key for
    /// those in it; and the same as CUSTOM_GET_SIMPLE_PLAYING_SESSION.
    pub const UPDATE_MATCHMAKE_SESSION_ATTRIBUTE: u32 = 12;
    pub const FIND_MATCHMAKE_SESSION_BY_GATHERING_ID_DETAIL: u32 = 41;
    pub const GET_SIMPLE_PLAYING_SESSION: u32 = 31;
    /// Only under [`Rules::arenas`](super::Rules::arenas): Mario Kart 8 Deluxe uses these numbers for
    /// tournaments. gid -> {arena ID, u64}; {arena ID, u64} -> sessions; and u32 queue mode (7 seen) -> the
    /// u32 queue group, the same number or 2 for none, as OpenPak answers. (The docs name none of them.)
    pub const GET_ARENA_ID: u32 = 55;
    pub const FIND_BY_ARENA_ID: u32 = 56;
    pub const GET_QUEUE_GROUP: u32 = 58;
}

/// The MatchmakeParam a new session carries when the game sent none: the two entries Nintendo's
/// servers add (Map<String, Variant>; Variant = type byte + value: 1 Int64, 3 Bool).
/// shortcut: their meaning is not documented; matched to what servers are known to send.
pub fn created_session_params() -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(2);
    w.string("@GIR").u8(1).u64(3);
    w.string("@SR").u8(3).bool(true);
    w.0
}

/// RendezVous error codes (error bit set).
/// shortcut: values from public error lists; check which ones retail returns where.
pub mod code {
    pub const INVALID_OPERATION: u32 = 0x8003_00D3;
    pub const NOT_PARTICIPATED: u32 = 0x8003_00D4;
    pub const PASSWORD_MISMATCH: u32 = 0x8003_00D5;
    pub const SYSTEM_PASSWORD_MISMATCH: u32 = 0x8003_00D6;
    pub const PERMISSION_DENIED: u32 = 0x8003_00D9;
    pub const SESSION_CLOSED: u32 = 0x8003_00DB;
    pub const SESSION_FULL: u32 = 0x8003_00C8;
    pub const SESSION_VOID: u32 = 0x8003_0073;
}

/// A structure kept as raw bytes and sent back unchanged (MatchmakeParam: a map of variants
/// the server never needs to look inside).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawStructure {
    pub version: u8,
    pub body: Vec<u8>,
}

impl Default for RawStructure {
    fn default() -> Self {
        RawStructure { version: 0, body: vec![0; 4] } // empty map: u32 count 0
    }
}

impl RawStructure {
    fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, version| Ok(RawStructure { version, body: r.remaining().to_vec() }))
    }
    fn write(&self, w: &mut Writer) {
        w.structure(self.version, |w| {
            w.bytes(&self.body);
        });
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gathering {
    pub id: u32,
    pub owner_pid: u64,
    pub host_pid: u64,
    pub min_participants: u16,
    pub max_participants: u16,
    pub participation_policy: u32,
    pub policy_argument: u32,
    pub flags: u32,
    pub state: u32,
    pub description: String,
}

/// A game session. Sent as an AnyDataHolder of Data -> Gathering -> MatchmakeSession.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatchmakeSession {
    pub gathering: Gathering,
    pub game_mode: u32,
    pub attributes: Vec<u32>,
    pub open_participation: bool,
    pub matchmake_system_type: u32,
    pub application_buffer: Vec<u8>,
    pub participation_count: u32,
    pub progress_score: u8,
    pub session_key: Vec<u8>,
    pub option0: u32,
    pub matchmake_param: RawStructure,
    /// NEX DateTime.
    pub started_time: u64,
    pub user_password: String,
    pub refer_gid: u32,
    pub user_password_enabled: bool,
    pub system_password_enabled: bool,
    pub codeword: String,
}

const HOLDER_NAME: &str = "MatchmakeSession";

impl MatchmakeSession {
    /// Gathering and MatchmakeSession structures (the part after the Data header).
    pub fn read(r: &mut Reader) -> Result<Self> {
        let gathering = r.structure(|r, _| {
            Ok(Gathering {
                id: r.u32()?,
                owner_pid: r.u64()?,
                host_pid: r.u64()?,
                min_participants: r.u16()?,
                max_participants: r.u16()?,
                participation_policy: r.u32()?,
                policy_argument: r.u32()?,
                flags: r.u32()?,
                state: r.u32()?,
                description: r.string()?,
            })
        })?;
        r.structure(|r, _| {
            Ok(MatchmakeSession {
                gathering,
                game_mode: r.u32()?,
                attributes: r.list(|r| r.u32())?,
                open_participation: r.bool()?,
                matchmake_system_type: r.u32()?,
                application_buffer: r.buffer()?.to_vec(),
                participation_count: r.u32()?,
                progress_score: r.u8()?,
                session_key: r.buffer()?.to_vec(),
                option0: r.u32()?,
                matchmake_param: RawStructure::read(r)?,
                started_time: r.u64()?,
                user_password: r.string()?,
                refer_gid: r.u32()?,
                user_password_enabled: r.bool()?,
                system_password_enabled: r.bool()?,
                codeword: r.string()?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        let g = &self.gathering;
        // shortcut: structure versions written as 0.
        w.structure(0, |w| {
            w.u32(g.id).u64(g.owner_pid).u64(g.host_pid).u16(g.min_participants).u16(g.max_participants);
            w.u32(g.participation_policy).u32(g.policy_argument).u32(g.flags).u32(g.state).string(&g.description);
        });
        w.structure(0, |w| {
            w.u32(self.game_mode).list(&self.attributes, |w, a| {
                w.u32(*a);
            });
            w.bool(self.open_participation).u32(self.matchmake_system_type).buffer(&self.application_buffer);
            w.u32(self.participation_count).u8(self.progress_score).buffer(&self.session_key).u32(self.option0);
            self.matchmake_param.write(w);
            w.u64(self.started_time).string(&self.user_password).u32(self.refer_gid);
            w.bool(self.user_password_enabled).bool(self.system_password_enabled).string(&self.codeword);
        });
    }

    /// From an AnyDataHolder; only MatchmakeSession contents are accepted.
    pub fn read_holder(r: &mut Reader) -> Result<Self> {
        if r.string()? != HOLDER_NAME {
            return Err(Error::Invalid("AnyDataHolder does not hold a MatchmakeSession"));
        }
        let _len_plus_4 = r.u32()?;
        let mut inner = Reader::new(r.buffer()?);
        inner.structure(|_, _| Ok(()))?; // Data: no fields
        Self::read(&mut inner)
    }

    pub fn write_holder(&self, w: &mut Writer) {
        let mut body = Writer::new();
        body.structure(0, |_| {});
        self.write(&mut body);
        w.string(HOLDER_NAME).u32(body.0.len() as u32 + 4).buffer(&body.0);
    }
}

/// What a player looks for. Numeric fields are strings: "" = any, "5" = exactly 5,
/// "2,8" = 2 to 8 (either bound may be empty).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchCriteria {
    pub attributes: Vec<String>,
    pub game_mode: String,
    pub min_participants: String,
    pub max_participants: String,
    pub matchmake_system_type: String,
    pub vacant_only: bool,
    pub exclude_locked: bool,
    pub exclude_non_host_pid: bool,
    pub selection_method: u32,
    pub vacant_participants: u16,
    pub matchmake_param: RawStructure,
    pub exclude_user_password_set: bool,
    pub exclude_system_password_set: bool,
    pub refer_gid: u32,
    pub codeword: String,
    /// ResultRange (offset, length).
    pub result_range: (u32, u32),
}

impl SearchCriteria {
    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(SearchCriteria {
                attributes: r.list(|r| r.string())?,
                game_mode: r.string()?,
                min_participants: r.string()?,
                max_participants: r.string()?,
                matchmake_system_type: r.string()?,
                vacant_only: r.bool()?,
                exclude_locked: r.bool()?,
                exclude_non_host_pid: r.bool()?,
                selection_method: r.u32()?,
                vacant_participants: r.u16()?,
                matchmake_param: RawStructure::read(r)?,
                exclude_user_password_set: r.bool()?,
                exclude_system_password_set: r.bool()?,
                refer_gid: r.u32()?,
                codeword: r.string()?,
                result_range: r.structure(|r, _| Ok((r.u32()?, r.u32()?)))?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            w.list(&self.attributes, |w, a| {
                w.string(a);
            });
            w.string(&self.game_mode).string(&self.min_participants).string(&self.max_participants);
            w.string(&self.matchmake_system_type).bool(self.vacant_only).bool(self.exclude_locked);
            w.bool(self.exclude_non_host_pid).u32(self.selection_method).u16(self.vacant_participants);
            self.matchmake_param.write(w);
            w.bool(self.exclude_user_password_set).bool(self.exclude_system_password_set);
            w.u32(self.refer_gid).string(&self.codeword);
            w.structure(0, |w| {
                w.u32(self.result_range.0).u32(self.result_range.1);
            });
        });
    }

    /// shortcut: `selection_method`, `exclude_non_host_pid` and the matchmake param are not used yet,
    /// and `exclude_locked` only under [`Rules::join_locked`].
    pub fn matches(&self, s: &MatchmakeSession) -> bool {
        self.mismatch(s, Rules::default()).is_none()
    }

    /// The first reason `s` does not match under `rules` (also for the matchmaking log); None when it matches.
    pub fn mismatch(&self, s: &MatchmakeSession, rules: Rules) -> Option<String> {
        let space = s.gathering.max_participants as u32 - s.participation_count.min(s.gathering.max_participants as u32);
        let needed = if self.vacant_only { self.vacant_participants.max(1) as u32 } else { 1 };
        if !s.open_participation && (self.exclude_locked || !rules.join_locked) {
            return Some("closed".into());
        }
        if space < needed {
            return Some(format!("space {space} < {needed}"));
        }
        if !in_range(&self.game_mode, s.game_mode) {
            return Some(format!("game mode {} not {:?}", s.game_mode, self.game_mode));
        }
        if !in_range(&self.min_participants, s.gathering.min_participants as u32)
            || !in_range(&self.max_participants, s.gathering.max_participants as u32)
        {
            return Some("participant limits".into());
        }
        if !in_range(&self.matchmake_system_type, s.matchmake_system_type) {
            return Some(format!("system type {} not {:?}", s.matchmake_system_type, self.matchmake_system_type));
        }
        for (i, spec) in self.attributes.iter().enumerate() {
            let ok = match s.attributes.get(i) {
                Some(v) => in_range(spec, *v),
                None => spec.is_empty(),
            };
            if !ok {
                return Some(format!("attribute {i} {:?} not {spec:?}", s.attributes.get(i)));
            }
        }
        if self.exclude_user_password_set && s.user_password_enabled || self.exclude_system_password_set && s.system_password_enabled {
            return Some("password".into());
        }
        if self.refer_gid != 0 && self.refer_gid != s.refer_gid {
            return Some("refer gid".into());
        }
        if !self.codeword.is_empty() && self.codeword != s.codeword {
            return Some("codeword".into());
        }
        None
    }
}

/// How one game's auto-matchmaking differs from the plain criteria. All off by default (ACNH).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// Search criteria are ignored (Mario Kart 8 Deluxe): a search takes the oldest room of its own
    /// game mode with space, skipping rooms with a member its NAT likely cannot reach, and one whose
    /// owner is online before one whose owner dropped.
    pub by_game_mode: bool,
    /// A search may join a room closed for a match in progress, unless it sets `exclude_locked`.
    pub join_locked: bool,
    /// A search first takes the player out of the rooms it is still in (all but the group it
    /// brings along), so it leaves no ghost holding a place there.
    pub leave_before_search: bool,
    /// Super Smash Bros. Ultimate's Battle Arenas: the server names each session with an arena ID
    /// (its codeword) and keeps searched-for rooms (Quickplay) and created ones (arenas) apart.
    /// Also turns on the answers only that game gets (`secure.rs`). Adapted from SmashNet
    /// (<https://github.com/lofyisback-web/citron-nextendo-android>, Copyright (C) 2026 SmashNet
    /// contributors, AGPL-3.0-or-later), whose arenas work with real players.
    pub arenas: bool,
}

fn read_pids(r: &mut Reader) -> Result<Vec<u64>> {
    r.list(|r| r.u64())
}

fn write_pids(w: &mut Writer, pids: &[u64]) {
    w.list(pids, |w, p| {
        w.u64(*p);
    });
}

/// MatchmakeBlockListParam: only an option flag.
/// shortcut: its values are not documented (ACNH sends 3 when it looks for a friend's session), so
/// it is not acted on: every automatic search keeps blocked players apart, whatever it says.
fn read_block_list(r: &mut Reader) -> Result<u32> {
    r.structure(|r, _| r.u32())
}

fn write_block_list(w: &mut Writer, flags: u32) {
    w.structure(0, |w| {
        w.u32(flags);
    });
}

/// CreateMatchmakeSessionWithParam's parameter.
/// shortcut: `additional_participants` (party members) and `gid_for_participation_check` are
/// read but not acted on yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateParam {
    pub session: MatchmakeSession,
    pub additional_participants: Vec<u64>,
    pub gid_for_participation_check: u32,
    pub option: u32,
    pub join_message: String,
    pub participation_count: u16,
}

impl CreateParam {
    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(CreateParam {
                session: MatchmakeSession::read(r)?,
                additional_participants: read_pids(r)?,
                gid_for_participation_check: r.u32()?,
                option: r.u32()?,
                join_message: r.string()?,
                participation_count: r.u16()?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            self.session.write(w);
            write_pids(w, &self.additional_participants);
            w.u32(self.gid_for_participation_check).u32(self.option).string(&self.join_message).u16(self.participation_count);
        });
    }
}

/// JoinMatchmakeSessionWithParam's parameter.
/// shortcut: participation check and behavior are not acted on. Nor is the block list: a player who
/// names the session (a code, a friend, a pick from a list) chose it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinParam {
    pub gid: u32,
    pub additional_participants: Vec<u64>,
    pub gid_for_participation_check: u32,
    pub option: u32,
    pub behavior: u8,
    pub user_password: String,
    pub system_password: String,
    pub join_message: String,
    pub participation_count: u16,
    pub extra_participants: u16,
    pub block_list_flags: u32,
}

impl JoinParam {
    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(JoinParam {
                gid: r.u32()?,
                additional_participants: read_pids(r)?,
                gid_for_participation_check: r.u32()?,
                option: r.u32()?,
                behavior: r.u8()?,
                user_password: r.string()?,
                system_password: r.string()?,
                join_message: r.string()?,
                participation_count: r.u16()?,
                extra_participants: r.u16()?,
                block_list_flags: read_block_list(r)?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            w.u32(self.gid);
            write_pids(w, &self.additional_participants);
            w.u32(self.gid_for_participation_check).u32(self.option).u8(self.behavior);
            w.string(&self.user_password).string(&self.system_password).string(&self.join_message);
            w.u16(self.participation_count).u16(self.extra_participants);
            write_block_list(w, self.block_list_flags);
        });
    }
}

/// AutoMatchmakeWithParam_Postpone's parameter.
/// shortcut: `block_list_flags` is not acted on, see [`read_block_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoParam {
    pub session: MatchmakeSession,
    pub additional_participants: Vec<u64>,
    pub gid_for_participation_check: u32,
    pub option: u32,
    pub join_message: String,
    pub participation_count: u16,
    pub criteria: Vec<SearchCriteria>,
    /// When set, only these sessions are considered.
    pub target_gids: Vec<u32>,
    pub block_list_flags: u32,
}

impl AutoParam {
    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(AutoParam {
                session: MatchmakeSession::read(r)?,
                additional_participants: read_pids(r)?,
                gid_for_participation_check: r.u32()?,
                option: r.u32()?,
                join_message: r.string()?,
                participation_count: r.u16()?,
                criteria: r.list(SearchCriteria::read)?,
                target_gids: r.list(|r| r.u32())?,
                block_list_flags: read_block_list(r)?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            self.session.write(w);
            write_pids(w, &self.additional_participants);
            w.u32(self.gid_for_participation_check).u32(self.option).string(&self.join_message).u16(self.participation_count);
            w.list(&self.criteria, |w, c| c.write(w));
            w.list(&self.target_gids, |w, g| {
                w.u32(*g);
            });
            write_block_list(w, self.block_list_flags);
        });
    }
}

/// UpdateMatchmakeSessionPart's parameter; layout confirmed by an ACNH capture. Only fields whose
/// bit is set in `modification_flags` change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateParam {
    pub gid: u32,
    pub modification_flags: u32,
    pub attributes: Vec<u32>,
    pub open_participation: bool,
    pub application_buffer: Vec<u8>,
    pub progress_score: u8,
    pub matchmake_param: RawStructure,
    pub started_time: u64,
    pub user_password: String,
    pub game_mode: u32,
    pub description: String,
    pub min_participants: u16,
    pub max_participants: u16,
    pub matchmake_system_type: u32,
    pub participation_policy: u32,
    pub policy_argument: u32,
    pub codeword: String,
}

/// Bits of [`UpdateParam::modification_flags`].
/// shortcut: only OPEN_PARTICIPATION and CODEWORD are confirmed by our own capture (ACNH sends
/// 0x4002 when opening the gates). The others are used by SmashNet's server and act only under
/// [`Rules::arenas`]; let other games use them once they are seen sending them.
pub mod update_flag {
    pub const ATTRIBUTES: u32 = 0x0001;
    pub const OPEN_PARTICIPATION: u32 = 0x0002;
    pub const APPLICATION_BUFFER: u32 = 0x0004;
    pub const PROGRESS_SCORE: u32 = 0x0008;
    pub const MATCHMAKE_PARAM: u32 = 0x0020;
    pub const STARTED_TIME: u32 = 0x0080;
    pub const USER_PASSWORD: u32 = 0x0100;
    pub const GAME_MODE: u32 = 0x0200;
    pub const DESCRIPTION: u32 = 0x0400;
    pub const MIN_PARTICIPANTS: u32 = 0x0800;
    pub const MAX_PARTICIPANTS: u32 = 0x1000;
    pub const MATCHMAKE_SYSTEM_TYPE: u32 = 0x2000;
    pub const CODEWORD: u32 = 0x4000;
}

impl UpdateParam {
    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(UpdateParam {
                gid: r.u32()?,
                modification_flags: r.u32()?,
                attributes: r.list(|r| r.u32())?,
                open_participation: r.bool()?,
                application_buffer: r.buffer()?.to_vec(),
                progress_score: r.u8()?,
                matchmake_param: RawStructure::read(r)?,
                started_time: r.u64()?,
                user_password: r.string()?,
                game_mode: r.u32()?,
                description: r.string()?,
                min_participants: r.u16()?,
                max_participants: r.u16()?,
                matchmake_system_type: r.u32()?,
                participation_policy: r.u32()?,
                policy_argument: r.u32()?,
                codeword: r.string()?,
            })
        })
    }

    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            w.u32(self.gid).u32(self.modification_flags).list(&self.attributes, |w, a| {
                w.u32(*a);
            });
            w.bool(self.open_participation).buffer(&self.application_buffer).u8(self.progress_score);
            self.matchmake_param.write(w);
            w.u64(self.started_time).string(&self.user_password).u32(self.game_mode).string(&self.description);
            w.u16(self.min_participants).u16(self.max_participants).u32(self.matchmake_system_type);
            w.u32(self.participation_policy).u32(self.policy_argument).string(&self.codeword);
        });
    }
}

/// "" matches anything, "n" matches n, "a,b" matches a..=b with open ends allowed.
fn in_range(spec: &str, v: u32) -> bool {
    let spec = spec.trim();
    if spec.is_empty() {
        return true;
    }
    let bound = |s: &str, open: u32| if s.trim().is_empty() { Some(open) } else { s.trim().parse().ok() };
    match spec.split_once(',') {
        Some((lo, hi)) => matches!((bound(lo, 0), bound(hi, u32::MAX)), (Some(lo), Some(hi)) if (lo..=hi).contains(&v)),
        None => spec.parse() == Ok(v),
    }
}

/// What the secure server knows of a player: None when not online, else the NAT it reported as
/// (mapping, filtering), 0 meaning unknown.
pub type Seen<'a> = &'a dyn Fn(u64) -> Option<(u32, u32)>;

/// Whether two consoles behind these NATs (mapping, filtering: 1 independent, 2 dependent, 0
/// unknown) can likely open a path to each other. A mapping that changes port per destination
/// defeats a peer whose mapping does too or that filters by port. Unknown counts as reachable.
fn punchable(a: (u32, u32), b: (u32, u32)) -> bool {
    let known = |n: (u32, u32)| n != (0, 0);
    let moving = |n: (u32, u32)| n.0 == 2;
    let picky = |n: (u32, u32)| moving(n) || n.1 == 2;
    !known(a) || !known(b) || !(moving(a) && picky(b) || moving(b) && picky(a))
}

/// The fields [`Matchmaker::update_part`] changes only under [`Rules::arenas`].
fn update_arena(s: &mut MatchmakeSession, p: &UpdateParam) -> std::result::Result<(), u32> {
    use update_flag as f;
    let has = |flag| p.modification_flags & flag != 0;
    let min = if has(f::MIN_PARTICIPANTS) { p.min_participants } else { s.gathering.min_participants };
    let max = if has(f::MAX_PARTICIPANTS) { p.max_participants } else { s.gathering.max_participants };
    if max == 0 || max > MAX_PARTICIPANTS || min > max || (max as u32) < s.participation_count {
        return Err(code::INVALID_OPERATION);
    }
    (s.gathering.min_participants, s.gathering.max_participants) = (min, max);
    if has(f::ATTRIBUTES) {
        s.attributes = p.attributes.clone();
    }
    if has(f::APPLICATION_BUFFER) {
        s.application_buffer = p.application_buffer.clone();
    }
    if has(f::PROGRESS_SCORE) {
        s.progress_score = p.progress_score;
    }
    if has(f::MATCHMAKE_PARAM) {
        s.matchmake_param = p.matchmake_param.clone();
    }
    if has(f::STARTED_TIME) {
        s.started_time = p.started_time;
    }
    if has(f::USER_PASSWORD) {
        s.user_password = p.user_password.clone();
        s.user_password_enabled = !s.user_password.is_empty();
    }
    if has(f::GAME_MODE) {
        s.game_mode = p.game_mode;
    }
    if has(f::DESCRIPTION) {
        s.gathering.description = p.description.clone();
    }
    if has(f::MATCHMAKE_SYSTEM_TYPE) {
        s.matchmake_system_type = p.matchmake_system_type;
    }
    Ok(())
}

/// Most players a session may hold, and most sessions one player may own at once.
const MAX_PARTICIPANTS: u16 = 64;
const MAX_OWNED: usize = 16;

pub struct Entry {
    pub session: MatchmakeSession,
    pub participants: Vec<u64>,
    /// Its Room ID, once a player in it asked for one.
    pub room_code: Option<u32>,
    /// Made by a search that found no room, not by a player's own create call.
    pub from_search: bool,
    /// The participants who entered no other session since: a player is in at most one session's.
    entered: BTreeSet<u64>,
    /// Creation order: searches list (and auto-matchmaking joins) the oldest first.
    seq: u64,
}

impl Entry {
    fn has_any(&self, pids: &HashSet<u64>) -> bool {
        self.participants.iter().any(|p| pids.contains(p))
    }
}

/// Public summary of a live matchmaking session for lobby tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LobbySnapshot {
    pub gid: u32,
    pub host_pid: u64,
    pub members: Vec<u64>,
    pub max_players: u32,
    pub joinable: bool,
    pub code: Option<String>,
}

/// All live sessions on one secure server.
#[derive(Default)]
pub struct Matchmaker {
    sessions: BTreeMap<u32, Entry>,
    created: u64,
    pub rules: Rules,
    /// Matchmaking log lines not yet printed: the caller takes them with [`Matchmaker::take_log`]
    /// and prints them once the matchmaker lock is let go, so a slow log never holds the lock.
    log: Vec<String>,
}

/// A gathering id not in use. Random, not counted from 1: ACNH derives the Dodo code from the
/// gid, so a counter would hand out the same codes again after every server restart. 24 bits,
/// near the sizes official servers use.
fn new_gid(taken: &BTreeMap<u32, Entry>) -> u32 {
    loop {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).expect("OS random source unavailable");
        let id = u32::from_le_bytes(b) & 0x00FF_FFFF;
        if id != 0 && !taken.contains_key(&id) {
            return id;
        }
    }
}

/// MK8 Deluxe's Room IDs: 5 digits, typed in by players (no leading zero).
const ROOM_CODES: std::ops::Range<u32> = 10_000..100_000;

fn without_secrets(s: &MatchmakeSession) -> MatchmakeSession {
    MatchmakeSession { session_key: Vec::new(), user_password: String::new(), ..s.clone() }
}

/// Characters of an arena ID: digits and capitals without I, O and Z.
const ARENA_ID_CHARS: &[u8; 33] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXY";

impl Matchmaker {
    /// An arena ID no live session has.
    fn new_arena_id(&self) -> String {
        loop {
            let mut b = [0u8; 5];
            getrandom::getrandom(&mut b).expect("OS random source unavailable");
            let id: String = b.iter().map(|&c| ARENA_ID_CHARS[c as usize % ARENA_ID_CHARS.len()] as char).collect();
            if self.sessions.values().all(|e| e.session.codeword != id) {
                return id;
            }
        }
    }

    pub fn get(&self, gid: u32) -> Option<&Entry> {
        self.sessions.get(&gid)
    }

    /// Snapshots of all live sessions, oldest first, for lobby reporting.
    pub fn lobby_snapshots(&self) -> Vec<LobbySnapshot> {
        self.oldest_first()
            .into_iter()
            .map(|(gid, e)| {
                let s = &e.session;
                let max_players = u32::from(s.gathering.max_participants);
                let joinable = s.open_participation && (e.participants.len() as u32) < max_players;
                let code = if let Some(c) = e.room_code {
                    Some(c.to_string())
                } else if !s.codeword.is_empty() && s.codeword.chars().count() <= 32 && !s.codeword.chars().any(char::is_control) {
                    Some(s.codeword.clone())
                } else {
                    None
                };
                LobbySnapshot {
                    gid: *gid,
                    host_pid: s.gathering.host_pid,
                    members: e.participants.clone(),
                    max_players,
                    joinable,
                    code,
                }
            })
            .collect()
    }

    /// Who is together in each session, two or more. A player counts only in the session they entered last:
    /// a game may move on to another one without leaving the first, and is then no longer there.
    pub fn together(&self) -> Vec<(u32, BTreeSet<u64>)> {
        self.sessions.iter().filter(|(_, e)| e.entered.len() > 1).map(|(gid, e)| (*gid, e.entered.clone())).collect()
    }

    /// `pid` entered `gid`. Leaving it again does not put them back in an earlier session: only entering that one does.
    fn enter(&mut self, gid: u32, pid: u64) {
        self.reconnected(pid);
        if let Some(e) = self.sessions.get_mut(&gid) {
            e.entered.insert(pid);
        }
    }

    /// `pid` came back on a new connection: they count in no session of the old one ([`Matchmaker::together`])
    /// until they enter one again.
    pub fn reconnected(&mut self, pid: u64) {
        for e in self.sessions.values_mut() {
            e.entered.remove(&pid);
        }
    }

    /// The Room ID of `gid` for `pid`, who must be in it; made on first ask, kept while the session lives.
    pub fn room_code(&mut self, gid: u32, pid: u64) -> std::result::Result<u32, u32> {
        let e = self.sessions.get(&gid).ok_or(code::SESSION_VOID)?;
        if !e.participants.contains(&pid) {
            return Err(code::NOT_PARTICIPATED);
        }
        if let Some(c) = e.room_code {
            return Ok(c);
        }
        let span = ROOM_CODES.end - ROOM_CODES.start;
        // shortcut: retries until free; with at most 90 000 codes, fine until rooms number in the tens of thousands.
        let c = loop {
            let mut b = [0u8; 4];
            getrandom::getrandom(&mut b).expect("OS random source unavailable");
            let c = ROOM_CODES.start + u32::from_le_bytes(b) % span;
            if self.room_by_code(&c.to_string()).is_none() {
                break c;
            }
        };
        self.sessions.get_mut(&gid).unwrap().room_code = Some(c);
        Ok(c)
    }

    /// The session a Room ID names (spaces forgiven).
    pub fn room_by_code(&self, typed: &str) -> Option<u32> {
        let c: u32 = typed.split_whitespace().collect::<String>().parse().ok()?;
        self.sessions.iter().find(|(_, e)| e.room_code == Some(c)).map(|(gid, _)| *gid)
    }

    /// Creates a session from the client's template, owned and hosted by `owner`.
    pub fn create(&mut self, owner: u64, template: MatchmakeSession, session_key: Vec<u8>) -> std::result::Result<&MatchmakeSession, u32> {
        let max = template.gathering.max_participants;
        if max == 0 || max > MAX_PARTICIPANTS || template.gathering.min_participants > max {
            return Err(code::INVALID_OPERATION);
        }
        if self.sessions.values().filter(|e| e.session.gathering.owner_pid == owner).count() >= MAX_OWNED {
            return Err(code::INVALID_OPERATION);
        }
        let id = new_gid(&self.sessions);
        let mut s = template;
        s.gathering.id = id;
        s.gathering.owner_pid = owner;
        s.gathering.host_pid = owner;
        s.participation_count = 1;
        s.session_key = session_key;
        if self.rules.arenas {
            s.codeword = self.new_arena_id();
            s.user_password_enabled = !s.user_password.is_empty();
            s.system_password_enabled = false;
        }
        self.created += 1;
        self.sessions.insert(id, Entry { session: s, participants: vec![owner], room_code: None, from_search: false, entered: BTreeSet::new(), seq: self.created });
        self.enter(id, owner);
        Ok(&self.sessions[&id].session)
    }

    /// Pass "" for passwords the caller did not give; a session that has one then refuses.
    pub fn join(&mut self, gid: u32, pid: u64, user_password: &str, system_password: &str) -> std::result::Result<&MatchmakeSession, u32> {
        self.join_as(gid, pid, user_password, system_password, false)
    }

    /// [`Matchmaker::join`]; `even_closed` lets a search in a room closed for a match in progress.
    fn join_as(&mut self, gid: u32, pid: u64, user_password: &str, system_password: &str, even_closed: bool) -> std::result::Result<&MatchmakeSession, u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        if !e.participants.contains(&pid) {
            let s = &e.session;
            if !s.open_participation && !even_closed {
                return Err(code::SESSION_CLOSED);
            }
            if s.user_password_enabled && s.user_password != user_password {
                return Err(code::PASSWORD_MISMATCH);
            }
            // shortcut: the system password is set by a separate method not implemented yet, so
            // there is nothing to compare against: such sessions refuse every join for now.
            let _ = system_password;
            if s.system_password_enabled {
                return Err(code::SYSTEM_PASSWORD_MISMATCH);
            }
            if e.participants.len() >= s.gathering.max_participants as usize {
                return Err(code::SESSION_FULL);
            }
            e.participants.push(pid);
            e.session.participation_count = e.participants.len() as u32;
        }
        self.enter(gid, pid);
        Ok(&self.sessions[&gid].session)
    }

    /// Removes `pid`; hands owner and host to the next player, and deletes an empty session.
    pub fn leave(&mut self, gid: u32, pid: u64) -> bool {
        let Some(e) = self.sessions.get_mut(&gid) else { return false };
        let Some(i) = e.participants.iter().position(|&p| p == pid) else { return false };
        e.participants.remove(i);
        e.entered.remove(&pid);
        let Some(&next) = e.participants.first() else {
            self.sessions.remove(&gid);
            return true;
        };
        let g = &mut e.session.gathering;
        if g.owner_pid == pid {
            g.owner_pid = next;
        }
        if g.host_pid == pid {
            g.host_pid = next;
        }
        e.session.participation_count = e.participants.len() as u32;
        true
    }

    /// Sessions matching `criteria`, oldest first, paged by (offset, count); count capped at 100.
    /// Live sessions, oldest first.
    fn oldest_first(&self) -> Vec<(&u32, &Entry)> {
        let mut all: Vec<_> = self.sessions.iter().collect();
        all.sort_by_key(|(_, e)| e.seq);
        all
    }

    /// Sessions matching `criteria`, oldest first. Under [`Rules::arenas`]: the arenas `pid` could
    /// join now, without their keys and passwords.
    /// shortcut: for arenas only the arena ID and "no password" of the criteria count, as on SmashNet,
    /// where real players find each other this way; apply the rest once their meaning is known.
    pub fn browse(&self, pid: u64, criteria: &SearchCriteria, range: (u32, u32)) -> Vec<MatchmakeSession> {
        let arenas = self.rules.arenas;
        let id = criteria.codeword.trim();
        self.oldest_first()
            .into_iter()
            .map(|(_, e)| e)
            .filter(|e| {
                let s = &e.session;
                if !arenas {
                    return criteria.matches(s);
                }
                !e.from_search
                    && s.open_participation
                    && e.participants.len() < s.gathering.max_participants as usize
                    && !e.participants.contains(&pid)
                    && (id.is_empty() || s.codeword.eq_ignore_ascii_case(id))
                    && !(criteria.exclude_user_password_set && s.user_password_enabled)
            })
            .skip(range.0 as usize)
            .take(if arenas && range.1 == 0 { 100 } else { range.1.min(100) as usize })
            .map(|e| if arenas { without_secrets(&e.session) } else { e.session.clone() })
            .collect()
    }

    /// Brings party members along: each of `members` who shares the party session
    /// `party_gid` with `leader` joins `gid` too, skipping the open and password checks the
    /// leader already passed. Returns who was added.
    pub fn add_party(&mut self, gid: u32, leader: u64, party_gid: u32, members: &[u64]) -> Vec<u64> {
        let party: Vec<u64> = match self.sessions.get(&party_gid) {
            Some(p) if p.participants.contains(&leader) => p.participants.clone(),
            _ => return Vec::new(),
        };
        let Some(e) = self.sessions.get_mut(&gid) else { return Vec::new() };
        let mut added = Vec::new();
        for &m in members {
            if m != leader && party.contains(&m) && !e.participants.contains(&m) && e.participants.len() < e.session.gathering.max_participants as usize {
                e.participants.push(m);
                added.push(m);
            }
        }
        e.session.participation_count = e.participants.len() as u32;
        for &m in &added {
            self.enter(gid, m);
        }
        added
    }

    /// Sessions `pid` is in.
    pub fn sessions_of(&self, pid: u64) -> Vec<u32> {
        self.sessions.iter().filter(|(_, e)| e.participants.contains(&pid)).map(|(g, _)| *g).collect()
    }

    /// Owner or host sets one of the session's attributes, growing the list if needed.
    pub fn set_attribute(&mut self, gid: u32, pid: u64, index: u32, value: u32) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        let g = &e.session.gathering;
        if g.owner_pid != pid && g.host_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        // Sessions carry a handful of attributes; a far index is not a real one.
        if index >= 32 {
            return Err(crate::auth::code::INVALID_ARGUMENT);
        }
        let a = &mut e.session.attributes;
        if a.len() <= index as usize {
            a.resize(index as usize + 1, 0);
        }
        a[index as usize] = value;
        Ok(())
    }

    /// A participant reports how far the session's race or round has got.
    pub fn set_progress(&mut self, gid: u32, pid: u64, score: u8) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        if !e.participants.contains(&pid) {
            return Err(code::NOT_PARTICIPATED);
        }
        e.session.progress_score = score;
        Ok(())
    }

    /// The session as anyone may see it: without its key or password.
    pub fn public_view(&self, gid: u32) -> std::result::Result<MatchmakeSession, u32> {
        Ok(without_secrets(&self.sessions.get(&gid).ok_or(code::SESSION_VOID)?.session))
    }

    /// The first of `candidates` taking part becomes the owner. A participant asks. Returns the
    /// new owner and everyone in the session, or None when no candidate takes part.
    pub fn migrate_owner(&mut self, gid: u32, pid: u64, candidates: &[u64]) -> std::result::Result<Option<(u64, Vec<u64>)>, u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        if !e.participants.contains(&pid) {
            return Err(code::NOT_PARTICIPATED);
        }
        let Some(&owner) = candidates.iter().find(|c| e.participants.contains(c)) else { return Ok(None) };
        e.session.gathering.owner_pid = owner;
        Ok(Some((owner, e.participants.clone())))
    }

    /// Owner or host replaces all of the session's attributes.
    pub fn set_attributes(&mut self, gid: u32, pid: u64, attributes: Vec<u32>) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        let g = &e.session.gathering;
        if g.owner_pid != pid && g.host_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        if attributes.len() > 32 {
            return Err(crate::auth::code::INVALID_ARGUMENT);
        }
        e.session.attributes = attributes;
        Ok(())
    }

    /// Owner or host only.
    pub fn set_open(&mut self, gid: u32, pid: u64, open: bool) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        let g = &e.session.gathering;
        if g.owner_pid != pid && g.host_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        e.session.open_participation = open;
        Ok(())
    }

    /// Owner or host replaces the session's application buffer.
    pub fn set_application_buffer(&mut self, gid: u32, pid: u64, buffer: Vec<u8>) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        let g = &e.session.gathering;
        if g.owner_pid != pid && g.host_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        e.session.application_buffer = buffer;
        Ok(())
    }

    /// Owner or host changes the fields `p` marks as modified.
    pub fn update_part(&mut self, pid: u64, p: &UpdateParam) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&p.gid).ok_or(code::SESSION_VOID)?;
        let s = &mut e.session;
        if s.gathering.owner_pid != pid && s.gathering.host_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        if self.rules.arenas {
            update_arena(s, p)?;
        }
        if p.modification_flags & update_flag::OPEN_PARTICIPATION != 0 {
            s.open_participation = p.open_participation;
        }
        // An arena's codeword is the ID the server gave out.
        if !self.rules.arenas && p.modification_flags & update_flag::CODEWORD != 0 {
            s.codeword = p.codeword.clone();
        }
        Ok(())
    }

    /// The owner ends the session. Returns who was in it (to notify).
    pub fn unregister(&mut self, gid: u32, pid: u64) -> std::result::Result<Vec<u64>, u32> {
        let e = self.sessions.get(&gid).ok_or(code::SESSION_VOID)?;
        if e.session.gathering.owner_pid != pid {
            return Err(code::PERMISSION_DENIED);
        }
        Ok(self.sessions.remove(&gid).unwrap().participants)
    }

    /// A participant takes over as host (and owner if `migrate_owner`).
    pub fn update_host(&mut self, gid: u32, pid: u64, migrate_owner: bool) -> std::result::Result<(), u32> {
        let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
        if !e.participants.contains(&pid) {
            return Err(code::NOT_PARTICIPATED);
        }
        e.session.gathering.host_pid = pid;
        if migrate_owner {
            e.session.gathering.owner_pid = pid;
        }
        Ok(())
    }

    /// Joins the oldest session matching any of `criteria` (tried in order), or under
    /// [`Rules::by_game_mode`] the oldest of `template`'s game mode; creates one from `template`
    /// when none fits. Non-empty `targets` limits the search to those gids. Password-protected
    /// sessions are never auto-joined, nor is one with a player in `avoid` (blocked either way).
    #[allow(clippy::too_many_arguments)]
    pub fn auto_matchmake(
        &mut self,
        pid: u64,
        criteria: &[SearchCriteria],
        targets: &[u32],
        template: MatchmakeSession,
        session_key: Vec<u8>,
        seen: Seen,
        avoid: &HashSet<u64>,
    ) -> std::result::Result<&MatchmakeSession, u32> {
        let rules = self.rules;
        let found = if rules.by_game_mode {
            let fits: Vec<(u32, bool)> = self
                .oldest_first()
                .into_iter()
                .filter(|(gid, e)| self.why_not(pid, **gid, e, criteria, targets, template.game_mode, seen, avoid).is_none())
                .map(|(gid, e)| (*gid, seen(e.session.gathering.owner_pid).is_some()))
                .collect();
            fits.iter().find(|(_, owner_online)| *owner_online).or(fits.first()).map(|(gid, _)| *gid)
        } else {
            criteria.iter().find_map(|c| {
                self.oldest_first()
                    .into_iter()
                    .find(|(gid, e)| {
                        let s = &e.session;
                        (targets.is_empty() || targets.contains(gid))
                            && !e.participants.contains(&pid)
                            && !e.has_any(avoid)
                            && !s.user_password_enabled
                            && !s.system_password_enabled
                            && c.mismatch(s, rules).is_none()
                    })
                    .map(|(gid, _)| *gid)
            })
        };
        self.log_search(pid, criteria, targets, template.game_mode, seen, avoid, found);
        match found {
            Some(gid) => self.join_as(gid, pid, "", "", rules.join_locked),
            None => {
                let gid = self.create(pid, template, session_key)?.gathering.id;
                let e = self.sessions.get_mut(&gid).ok_or(code::SESSION_VOID)?;
                e.from_search = true;
                Ok(&e.session)
            }
        }
    }

    /// Why `pid`'s search under [`Rules::by_game_mode`] passes over session `gid`; None when it fits.
    #[allow(clippy::too_many_arguments)]
    fn why_not(&self, pid: u64, gid: u32, e: &Entry, criteria: &[SearchCriteria], targets: &[u32], mode: u32, seen: Seen, avoid: &HashSet<u64>) -> Option<String> {
        let s = &e.session;
        if !targets.is_empty() && !targets.contains(&gid) {
            return Some("not a target".into());
        }
        if e.participants.contains(&pid) {
            return Some("already in".into());
        }
        if e.has_any(avoid) {
            return Some("blocked player".into());
        }
        if self.rules.arenas && !e.from_search {
            return Some("an arena".into());
        }
        if s.user_password_enabled || s.system_password_enabled {
            return Some("password".into());
        }
        if s.game_mode != mode {
            return Some(format!("game mode {}", s.game_mode));
        }
        if e.participants.len() >= s.gathering.max_participants as usize {
            return Some("full".into());
        }
        // A room in a race takes a search that does not exclude locked rooms (DeluxeKartMP).
        if !s.open_participation && !(self.rules.join_locked && !criteria.iter().any(|c| c.exclude_locked)) {
            return Some("closed".into());
        }
        let mine = seen(pid).unwrap_or_default();
        if let Some(p) = e.participants.iter().find(|&&p| !punchable(mine, seen(p).unwrap_or_default())) {
            return Some(format!("NAT {mine:?} vs {p} {:?}", seen(*p).unwrap_or_default()));
        }
        None
    }

    /// One line per auto-matchmake: what was asked and, when no room was taken, why each live one was skipped.
    #[allow(clippy::too_many_arguments)]
    fn log_search(&mut self, pid: u64, criteria: &[SearchCriteria], targets: &[u32], mode: u32, seen: Seen, avoid: &HashSet<u64>, found: Option<u32>) {
        let asked: Vec<String> = criteria
            .iter()
            .map(|c| {
                format!(
                    "{{mode {:?} attrs {:?} sys {:?} part {:?}..{:?} vacant {}/{} locked {} sel {}}}",
                    c.game_mode, c.attributes, c.matchmake_system_type, c.min_participants, c.max_participants,
                    c.vacant_only, c.vacant_participants, c.exclude_locked, c.selection_method
                )
            })
            .collect();
        let outcome = match found {
            Some(gid) => format!("joins {gid}"),
            None => {
                let skipped: Vec<String> = self
                    .oldest_first()
                    .into_iter()
                    .take(20)
                    .map(|(gid, e)| {
                        let s = &e.session;
                        let why = if self.rules.by_game_mode {
                            self.why_not(pid, *gid, e, criteria, targets, mode, seen, avoid).unwrap_or_default()
                        } else if !targets.is_empty() && !targets.contains(gid) {
                            "not a target".to_string()
                        } else if e.participants.contains(&pid) {
                            "already in".to_string()
                        } else if e.has_any(avoid) {
                            "blocked player".to_string()
                        } else if s.user_password_enabled || s.system_password_enabled {
                            "password".to_string()
                        } else {
                            criteria.iter().filter_map(|c| c.mismatch(s, self.rules)).collect::<Vec<_>>().join(" / ")
                        };
                        format!("{gid} ({}/{} mode {} attrs {:?}): {why}", s.participation_count, s.gathering.max_participants, s.game_mode, s.attributes)
                    })
                    .collect();
                format!("creates; skipped [{}]", skipped.join("; "))
            }
        };
        self.log.push(format!("nex: matchmake pid {pid} asks {} targets {targets:?}: {outcome}", asked.join(" ")));
    }

    /// The log lines written since the last call, to print outside the lock.
    pub fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn session(max: u16, game_mode: u32, attributes: Vec<u32>) -> MatchmakeSession {
        MatchmakeSession {
            gathering: Gathering { min_participants: 1, max_participants: max, description: "race".into(), ..Default::default() },
            game_mode,
            attributes,
            open_participation: true,
            application_buffer: vec![1, 2, 3],
            ..Default::default()
        }
    }

    #[test]
    fn holder_round_trip() {
        let mut s = session(12, 3, vec![1, 2, 3, 4, 5, 6]);
        s.codeword = "abc".into();
        s.session_key = vec![9; 32];
        let mut w = Writer::new();
        s.write_holder(&mut w);
        w.u8(0xEE); // following data must stay aligned
        let mut r = Reader::new(&w.0);
        assert_eq!(MatchmakeSession::read_holder(&mut r).unwrap(), s);
        assert_eq!(r.u8().unwrap(), 0xEE);

        let mut w = Writer::new();
        w.string("AuthenticationInfo").u32(4).buffer(&[]);
        assert!(MatchmakeSession::read_holder(&mut Reader::new(&w.0)).is_err());
    }

    #[test]
    fn criteria_round_trip_and_ranges() {
        let c = SearchCriteria { attributes: vec!["".into(), "2,4".into()], game_mode: "3".into(), result_range: (0, 10), ..Default::default() };
        let mut w = Writer::new();
        c.write(&mut w);
        assert_eq!(SearchCriteria::read(&mut Reader::new(&w.0)).unwrap(), c);

        assert!(c.matches(&session(4, 3, vec![99, 3])));
        assert!(!c.matches(&session(4, 3, vec![99, 5])), "attribute out of range");
        assert!(!c.matches(&session(4, 2, vec![99, 3])), "other game mode");
        assert!(!c.matches(&session(4, 3, vec![99])), "missing attribute with a filter");
        assert_eq!(c.mismatch(&session(4, 3, vec![99, 5]), Rules::default()).unwrap(), "attribute 1 Some(5) not \"2,4\"");
        for (spec, v, ok) in [("", 7, true), ("7", 7, true), ("7", 8, false), (",5", 0, true), ("5,", 9, true), ("x", 1, false), ("1,x", 1, false)] {
            assert_eq!(in_range(spec, v), ok, "{spec:?} {v}");
        }
    }

    #[test]
    fn room_codes_are_five_digits_for_members() {
        let mut mm = Matchmaker::default();
        let mut t = MatchmakeSession::default();
        t.gathering.max_participants = 12;
        let gid = mm.create(1, t, vec![0; 32]).unwrap().gathering.id;
        assert_eq!(mm.room_code(gid, 2), Err(code::NOT_PARTICIPATED));
        let c = mm.room_code(gid, 1).unwrap();
        assert!((10_000..100_000).contains(&c));
        assert_eq!(mm.room_code(gid, 1), Ok(c), "the same code each time");
        assert_eq!(mm.room_by_code(&format!(" {c} ")), Some(gid));
        assert_eq!(mm.room_by_code("abcde"), None);
    }

    #[test]
    fn create_join_leave_and_host_handover() {
        let mut m = Matchmaker::default();
        let gid = m.create(1, session(2, 0, vec![]), vec![7; 32]).unwrap().gathering.id;
        assert_eq!(m.join(gid, 2, "", "").unwrap().participation_count, 2);
        assert_eq!(m.join(gid, 2, "", "").unwrap().participation_count, 2, "joining twice is harmless");
        assert_eq!(m.join(gid, 3, "", "").unwrap_err(), code::SESSION_FULL);
        assert_eq!(m.set_open(gid, 2, false).unwrap_err(), code::PERMISSION_DENIED);

        assert!(m.leave(gid, 1));
        let g = &m.get(gid).unwrap().session.gathering;
        assert_eq!((g.owner_pid, g.host_pid), (2, 2), "owner and host pass to the next player");
        m.set_open(gid, 2, false).unwrap();
        assert_eq!(m.join(gid, 3, "", "").unwrap_err(), code::SESSION_CLOSED);

        assert_eq!(m.sessions_of(2), [gid]);
        m.leave(gid, 2);
        assert!(m.get(gid).is_none(), "empty session deleted");
        assert_eq!(m.join(gid, 3, "", "").unwrap_err(), code::SESSION_VOID);
        assert!(m.create(1, session(0, 0, vec![]), vec![]).is_err());
        assert!(m.create(1, session(65, 0, vec![]), vec![]).is_err());
    }

    #[test]
    fn a_player_is_together_only_with_those_in_the_session_entered_last() {
        let mut m = Matchmaker::default();
        let old = m.create(1, session(4, 1, vec![]), vec![]).unwrap().gathering.id;
        assert!(m.together().is_empty(), "alone");
        m.join(old, 2, "", "").unwrap();
        assert_eq!(m.together(), [(old, [1, 2].into())]);

        // 1 moves on without leaving; 3 comes into the old room and is not with them.
        let new = m.create(1, session(4, 1, vec![]), vec![]).unwrap().gathering.id;
        m.join(old, 3, "", "").unwrap();
        assert_eq!(m.together(), [(old, [2, 3].into())]);
        // Out of the new one, they are back in the old only once they join it again.
        m.leave(new, 1);
        assert_eq!(m.together(), [(old, [2, 3].into())]);
        m.join(old, 1, "", "").unwrap();
        assert_eq!(m.together(), [(old, [1, 2, 3].into())]);

        m.reconnected(1);
        assert_eq!(m.together(), [(old, [2, 3].into())]);
        m.join(old, 1, "", "").unwrap();
        assert_eq!(m.together(), [(old, [1, 2, 3].into())]);

        // A party brought along is together in the new session.
        let race = m.create(1, session(4, 1, vec![]), vec![]).unwrap().gathering.id;
        assert_eq!(m.add_party(race, 1, old, &[2]), [2]);
        assert_eq!(m.together(), [(race, [1, 2].into())]);
    }

    #[test]
    fn auto_matchmake_joins_or_creates() {
        let mut m = Matchmaker::default();
        let any = SearchCriteria { game_mode: "1".into(), ..Default::default() };
        let a = m.auto_matchmake(10, std::slice::from_ref(&any), &[], session(2, 1, vec![]), vec![], &|_| None, &HashSet::new()).unwrap().gathering.id;
        let b = m.auto_matchmake(11, std::slice::from_ref(&any), &[], session(2, 1, vec![]), vec![], &|_| None, &HashSet::new()).unwrap().gathering.id;
        assert_eq!(a, b, "second player joins the first one's session");
        let c = m.auto_matchmake(12, std::slice::from_ref(&any), &[], session(2, 1, vec![]), vec![], &|_| None, &HashSet::new()).unwrap();
        assert_ne!(c.gathering.id, a, "full session: a new one is made");
        assert_eq!(c.gathering.owner_pid, 12);
    }

    #[test]
    fn mk8_rules_match_by_game_mode_reachable_rooms_and_races() {
        let mk8 = Rules { by_game_mode: true, join_locked: true, ..Default::default() };
        let mut m = Matchmaker { rules: mk8, ..Default::default() };
        // Worldwide asks its own VR in attribute 1: ignored.
        let ask = |vr: &str| SearchCriteria { game_mode: "1".into(), attributes: vec!["0".into(), vr.into()], ..Default::default() };
        let strict = |p: u64| Some(if p == 13 || p == 10 { (2, 2) } else { (1, 1) });
        let everyone = |_| Some((1, 1));
        let first = m.auto_matchmake(10, &[ask("1000")], &[], session(12, 1, vec![0, 1000]), vec![], &everyone, &HashSet::new()).unwrap().gathering.id;
        let got = m.auto_matchmake(11, &[ask("4800")], &[], session(12, 1, vec![0, 4800]), vec![], &everyone, &HashSet::new()).unwrap().gathering.id;
        assert_eq!(got, first, "any VR joins");
        let regional = m.auto_matchmake(12, &[ask("0")], &[], session(12, 3, vec![0, 0]), vec![], &everyone, &HashSet::new()).unwrap().gathering.id;
        assert_ne!(regional, first, "another game mode keeps apart");
        let got = m.auto_matchmake(13, &[ask("1000")], &[], session(12, 1, vec![0, 1000]), vec![], &strict, &HashSet::new()).unwrap().gathering.id;
        assert_ne!(got, first, "a strict NAT skips a room with a strict member");
        m.leave(got, 13);
        m.set_open(first, 10, false).unwrap();
        let got = m.auto_matchmake(14, &[ask("1000")], &[], session(12, 1, vec![0, 1000]), vec![], &everyone, &HashSet::new()).unwrap().gathering.id;
        assert_eq!(got, first, "a room in a race takes a search that allows it");
        let locked = SearchCriteria { exclude_locked: true, ..ask("1000") };
        let got = m.auto_matchmake(15, &[locked], &[], session(12, 1, vec![0, 1000]), vec![], &everyone, &HashSet::new()).unwrap().gathering.id;
        assert_ne!(got, first, "exclude_locked keeps closed rooms out");
        // An online owner's room comes before an older one whose owner dropped.
        let mut m = Matchmaker { rules: mk8, ..Default::default() };
        let dropped = m.create(20, session(12, 1, vec![]), vec![]).unwrap().gathering.id;
        let live = m.create(21, session(12, 1, vec![]), vec![]).unwrap().gathering.id;
        let online = |p: u64| (p != 20).then_some((1, 1));
        assert_eq!(m.auto_matchmake(22, &[ask("1000")], &[], session(12, 1, vec![]), vec![], &online, &HashSet::new()).unwrap().gathering.id, live);
        assert!(m.get(dropped).is_some());
    }

    #[test]
    fn nat_pairs() {
        assert!(punchable((0, 0), (2, 2)), "unknown counts as reachable");
        assert!(punchable((1, 1), (2, 2)));
        assert!(!punchable((2, 1), (2, 2)), "both change ports");
        assert!(!punchable((2, 2), (1, 2)), "port-changing vs port filter");
        assert!(punchable((1, 2), (1, 2)));
    }

    #[test]
    fn owned_session_limit() {
        let mut m = Matchmaker::default();
        for _ in 0..MAX_OWNED {
            m.create(1, session(4, 0, vec![]), vec![]).unwrap();
        }
        assert_eq!(m.create(1, session(4, 0, vec![]), vec![]).unwrap_err(), code::INVALID_OPERATION);
    }

    #[test]
    fn passwords_and_target_gids() {
        let mut m = Matchmaker::default();
        let mut locked = session(4, 1, vec![]);
        locked.user_password_enabled = true;
        locked.user_password = "1234".into();
        let gid = m.create(1, locked, vec![]).unwrap().gathering.id;
        assert_eq!(m.join(gid, 2, "", "").unwrap_err(), code::PASSWORD_MISMATCH);
        assert_eq!(m.join(gid, 2, "9999", "").unwrap_err(), code::PASSWORD_MISMATCH);
        assert_eq!(m.join(gid, 2, "1234", "").unwrap().participation_count, 2);

        let mut sys = session(4, 1, vec![]);
        sys.system_password_enabled = true;
        let sys_gid = m.create(1, sys, vec![]).unwrap().gathering.id;
        assert_eq!(m.join(sys_gid, 3, "", "x").unwrap_err(), code::SYSTEM_PASSWORD_MISMATCH);

        let any = SearchCriteria { game_mode: "1".into(), ..Default::default() };
        let open = m.create(5, session(4, 1, vec![]), vec![]).unwrap().gathering.id;
        let other = m.create(6, session(4, 1, vec![]), vec![]).unwrap().gathering.id;
        let got = m.auto_matchmake(7, std::slice::from_ref(&any), &[other], session(4, 1, vec![]), vec![], &|_| None, &HashSet::new()).unwrap().gathering.id;
        assert_eq!(got, other, "target gids restrict the search");
        let got = m.auto_matchmake(8, std::slice::from_ref(&any), &[], session(4, 1, vec![]), vec![], &|_| None, &HashSet::new()).unwrap().gathering.id;
        assert_eq!(got, open, "password sessions skipped; oldest open one joined");
    }

    #[test]
    fn browse_and_party() {
        let mut m = Matchmaker::default();
        let party = m.create(1, session(4, 9, vec![]), vec![]).unwrap().gathering.id; // 1's party
        m.join(party, 2, "", "").unwrap();
        let ids: Vec<u32> = (0..5).map(|_| m.create(7, session(8, 1, vec![]), vec![]).unwrap().gathering.id).collect();

        let any = SearchCriteria { game_mode: "1".into(), ..Default::default() };
        let page: Vec<u32> = m.browse(9, &any, (1, 2)).iter().map(|s| s.gathering.id).collect();
        assert_eq!(page, ids[1..3]);

        let room = ids[0];
        m.join(room, 1, "", "").unwrap();
        let added = m.add_party(room, 1, party, &[2, 3, 1]);
        assert_eq!(added, [2], "3 is not in the party; the leader is already in");
        assert_eq!(m.get(room).unwrap().session.participation_count, 3);
        assert!(m.add_party(room, 5, party, &[2]).is_empty(), "only a party member can bring the party");
    }

    /// UpdateMatchmakeSessionPart bytes from an ACNH capture (opening the gates, Dodo code set).
    #[test]
    fn update_part_from_acnh_capture() {
        let hex = "005d000000670200000240000006000000000000000000000000000000000000000000000000000000010000000000000400000000000000000000000000000001000000000000010000ffffffff010000005f000000000000000600383651463100";
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let mut r = Reader::new(&bytes);
        let p = UpdateParam::read(&mut r).unwrap();
        assert!(r.remaining().is_empty());
        assert_eq!((p.gid, p.modification_flags, p.open_participation, p.codeword.as_str()), (615, 0x4002, true, "86QF1"));
        let mut w = Writer::new();
        p.write(&mut w);
        assert_eq!(w.0, bytes, "writes back byte for byte");

        let mut m = Matchmaker::default();
        let gid = m.create(1, session(8, 2, vec![]), vec![]).unwrap().gathering.id;
        m.set_open(gid, 1, false).unwrap();
        let p = UpdateParam { gid, ..p };
        assert_eq!(m.update_part(2, &p).unwrap_err(), code::PERMISSION_DENIED);
        m.update_part(1, &p).unwrap();
        let s = &m.get(gid).unwrap().session;
        assert!(s.open_participation);
        assert_eq!(s.codeword, "86QF1");
        assert_eq!(s.gathering.max_participants, 8, "unflagged fields untouched");

        // A visitor finds it by Dodo code.
        let by_code = SearchCriteria { codeword: "86QF1".into(), ..Default::default() };
        assert_eq!(m.browse(9, &by_code, (0, 10)).len(), 1);

        m.join(gid, 2, "", "").unwrap();
        assert_eq!(m.unregister(gid, 2).unwrap_err(), code::PERMISSION_DENIED);
        assert_eq!(m.unregister(gid, 1).unwrap(), [1, 2]);
        assert!(m.get(gid).is_none());
    }

    #[test]
    fn with_param_round_trips() {
        let s = session(8, 2, vec![1, 2]);
        let create = CreateParam { session: s.clone(), additional_participants: vec![5], join_message: "hi".into(), participation_count: 1, ..Default::default() };
        let join = JoinParam { gid: 9, user_password: "pw".into(), join_message: "yo".into(), block_list_flags: 1, ..Default::default() };
        let auto = AutoParam {
            session: s,
            criteria: vec![SearchCriteria { game_mode: "2".into(), ..Default::default() }],
            target_gids: vec![3, 4],
            ..Default::default()
        };
        let mut w = Writer::new();
        create.write(&mut w);
        join.write(&mut w);
        auto.write(&mut w);
        let mut r = Reader::new(&w.0);
        assert_eq!(CreateParam::read(&mut r).unwrap(), create);
        assert_eq!(JoinParam::read(&mut r).unwrap(), join);
        assert_eq!(AutoParam::read(&mut r).unwrap(), auto);
        assert!(r.remaining().is_empty());
    }

    #[test]
    fn lobby_snapshots_capture_room_state_and_codes() {
        let mut m = Matchmaker::default();
        let mut first = session(2, 1, vec![]);
        first.codeword = "86QF1".into();
        let gid1 = m.create(10, first, vec![]).unwrap().gathering.id;
        m.join(gid1, 11, "", "").unwrap();

        let gid2 = m.create(20, session(8, 2, vec![]), vec![]).unwrap().gathering.id;
        let room_code = m.room_code(gid2, 20).unwrap();

        let snaps = m.lobby_snapshots();
        assert_eq!(snaps.len(), 2);
        assert_eq!(
            snaps[0],
            LobbySnapshot {
                gid: gid1,
                host_pid: 10,
                members: vec![10, 11],
                max_players: 2,
                joinable: false,
                code: Some("86QF1".into()),
            }
        );
        assert_eq!(
            snaps[1],
            LobbySnapshot {
                gid: gid2,
                host_pid: 20,
                members: vec![20],
                max_players: 8,
                joinable: true,
                code: Some(room_code.to_string()),
            }
        );

        m.leave(gid1, 10);
        let after = m.lobby_snapshots();
        assert_eq!(after[0].host_pid, 11);
        assert_eq!(after[0].members, vec![11]);
        assert!(after[0].joinable);
    }
}
