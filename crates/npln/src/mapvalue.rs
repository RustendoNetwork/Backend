//! nn.npln.common.MapValue, the typed values in game session attributes and Gamesync documents. A oneof: 1 int32,
//! 2 bool, 3 int64, 4 fixed32, 5 fixed64, 6 Timestamp, 7 and 11 string, 8 bytes, 9 list {1 repeated MapValue},
//! 10 map; a map is repeated {1 key, 2 MapValue}. Field numbers from Reservoir's notes (read, not copied).
//!
//! Integers come back as int64 (3) whatever they were written as: the game's getters read type 3 (Reservoir's
//! finding). fixed32 and fixed64 stay as their bits (Mario Kart World keeps doubles in fixed64), bytes stay bytes.

use super::pb::{decode, Out, Val};
use std::collections::BTreeMap;

pub type Map = BTreeMap<String, Value>;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    Bool(bool),
    Fixed32(u32),
    Fixed64(u64),
    Time(u64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(Map),
    Null,
    /// A value kept as its wire bytes ([`exact`]).
    Raw(Vec<u8>),
}

/// An explicit null (null_value, field 1). Splatoon 3 aborts on a value with no type, which is what [`Value::Null`] is.
pub fn null() -> Value {
    Value::Raw(vec![0x08, 0])
}

impl Value {
    pub fn int(&self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(*v),
            Value::Fixed32(v) => Some(i64::from(*v)),
            _ => None,
        }
    }
    /// The value as text, for grouping keys (an attribute that is a string or a number).
    pub fn text(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Int(v) => v.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => String::new(),
        }
    }
}

pub fn value(m: &[u8]) -> Value {
    read(m, false, 0)
}

/// [`value`] for Splatoon 3, which reads field 1 as null, not an int32: nulls, timestamps (with their nanoseconds)
/// and references stay as they came.
pub fn exact(m: &[u8]) -> Value {
    read(m, true, 0)
}

/// Deeper values read as null: a message nested without end would overflow the stack and end the server.
const MAX_DEPTH: usize = 64;

fn read(m: &[u8], exact: bool, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return if exact { null() } else { Value::Null };
    }
    for (n, v) in decode(m).unwrap_or_default() {
        return match (n, v) {
            (1 | 6 | 11, _) if exact => Value::Raw(m.to_vec()),
            (1 | 3, Val::Varint(x)) => Value::Int(x as i64),
            (2, Val::Varint(x)) => Value::Bool(x != 0),
            (4, Val::I32(x)) => Value::Fixed32(x),
            (5, Val::I64(x)) => Value::Fixed64(x),
            (6, Val::Len(b)) => Value::Time(super::pb::uint(b, 1).unwrap_or(0)),
            (7 | 11, Val::Len(b)) => Value::Str(String::from_utf8_lossy(b).into_owned()),
            (8, Val::Len(b)) => Value::Bytes(b.to_vec()),
            (9, Val::Len(b)) => Value::List(super::pb::all(b, 1).into_iter().map(|x| read(x, exact, depth + 1)).collect()),
            (10, Val::Len(b)) => Value::Map(read_map(b, exact, depth + 1)),
            _ => continue,
        };
    }
    if exact { null() } else { Value::Null }
}

/// A map body (repeated {1 key, 2 MapValue}).
pub fn map(body: &[u8]) -> Map {
    read_map(body, false, 0)
}

pub fn exact_map(body: &[u8]) -> Map {
    read_map(body, true, 0)
}

fn read_map(body: &[u8], exact: bool, depth: usize) -> Map {
    super::pb::all(body, 1)
        .into_iter()
        .map(|e| (super::pb::string(e, 1), read(super::pb::first(e, 2).unwrap_or_default(), exact, depth)))
        .collect()
}

/// The value as JSON, for the admin tools: fixed32/fixed64 as the float they hold (MKW keeps doubles there), bytes as
/// their length.
pub fn to_json(v: &Value) -> serde_json::Value {
    use serde_json::json;
    match v {
        Value::Int(x) => json!(x),
        Value::Bool(b) => json!(b),
        Value::Fixed32(x) => json!(f32::from_bits(*x)),
        Value::Fixed64(x) => json!(f64::from_bits(*x)),
        Value::Time(s) => json!(s),
        Value::Str(s) => json!(s),
        Value::Bytes(b) => json!(format!("{} bytes", b.len())),
        Value::List(items) => items.iter().map(to_json).collect(),
        Value::Map(m) => map_json(m),
        Value::Null | Value::Raw(_) => serde_json::Value::Null,
    }
}

pub fn map_json(m: &Map) -> serde_json::Value {
    serde_json::Value::Object(m.iter().map(|(k, v)| (k.clone(), to_json(v))).collect())
}

pub fn encode(v: &Value) -> Out {
    match v {
        Value::Int(x) => Out::new().varint(3, *x as u64),
        Value::Bool(b) => Out::new().varint(2, u64::from(*b)),
        Value::Fixed32(x) => Out::new().fixed32(4, *x),
        Value::Fixed64(x) => Out::new().fixed64(5, *x),
        Value::Time(s) => Out::new().msg(6, &super::pb::seconds(*s)),
        Value::Str(s) => Out::new().str(7, s),
        Value::Bytes(b) => Out::new().bytes(8, b),
        Value::List(items) => {
            let list = items.iter().fold(Out::new(), |o, x| o.msg(1, &encode(x)));
            Out::new().msg(9, &list)
        }
        Value::Map(m) => Out::new().msg(10, &encode_map(m)),
        Value::Null => Out::new(),
        Value::Raw(b) => Out(b.clone()),
    }
}

pub fn encode_map(m: &Map) -> Out {
    m.iter().fold(Out::new(), |o, (k, v)| o.msg(1, &Out::new().str(1, k).msg(2, &encode(v))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endless_nesting_does_not_end_the_server() {
        // a list in a list in a list..., written backwards from the innermost
        let mut backwards = vec![1u8, 0x18];
        for _ in 0..150_000 {
            for key in [0x0a, 0x4a] {
                let (mut len, mut n) = (Vec::new(), backwards.len());
                while n >= 128 {
                    len.push(n as u8 | 128);
                    n >>= 7;
                }
                len.push(n as u8);
                backwards.extend(len.iter().rev());
                backwards.push(key);
            }
        }
        backwards.reverse();
        assert!(matches!(exact(&backwards), Value::List(_)));
    }

    #[test]
    fn round_trips_a_map() {
        let mut inner = Map::new();
        inner.insert("x".into(), Value::Fixed64(0x4097_7000_0000_0000));
        let mut m = Map::new();
        m.insert("cp".into(), Value::Bool(true));
        m.insert("ussid".into(), Value::Int(2));
        m.insert("rs".into(), Value::Bytes(vec![1, 2]));
        m.insert("l".into(), Value::List(vec![Value::Int(0), Value::Str("a".into())]));
        m.insert("in".into(), Value::Map(inner));
        assert_eq!(map(&encode_map(&m).0), m);
        // an int32 (1) reads as an Int and goes back as int64 (3)
        assert_eq!(value(&[0x08, 5]), Value::Int(5));
        assert_eq!(encode(&Value::Int(5)).0, vec![0x18, 5]);
        // Splatoon 3: a null and a timestamp's nanoseconds survive, a value with no type becomes a null
        for wire in [&[0x08, 0][..], &[0x32, 4, 0x08, 9, 0x10, 7]] {
            assert_eq!(encode(&exact(wire)).0, wire);
        }
        assert_eq!(encode(&exact(&[])).0, vec![0x08, 0]);
    }
}
