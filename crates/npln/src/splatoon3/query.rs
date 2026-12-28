//! Ugcstore's RunQuery: a Firestore query {1 fields wanted, 2 collections, 3 filter, 4 order, 5 limit, 6 offset,
//! 7 start, 8 end} over the documents the caller may list.
//!
//! Behaviour adapted from OpenPak's npln server (`titles/splatoon-3/npln/ugcquery.go`), Copyright the OpenPak
//! contributors, AGPL-3.0-only.

use super::store::{self, Doc, get_path, nanos, number, set_path};
use super::{Fail, TENANT};
use crate::INVALID_ARGUMENT;
use crate::gamesync::field_path;
use crate::mapvalue::{self, Map, Value};
use crate::pb::{self, Out};
use std::cmp::Ordering;

const MAX_RESULTS: usize = 300;
/// How deep filters may nest.
const MAX_DEPTH: usize = 16;

/// Values of different types sort by type.
fn rank(v: &Value) -> u8 {
    match v {
        Value::Raw(b) => match b.first().map(|k| k >> 3) {
            Some(6) => 3,
            Some(11) => 6,
            _ => 0,
        },
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Int(_) | Value::Fixed32(_) | Value::Fixed64(_) => 2,
        Value::Time(_) => 3,
        Value::Str(_) => 4,
        Value::Bytes(_) => 5,
        Value::List(_) => 7,
        Value::Map(_) => 8,
    }
}

fn compare(a: &Value, b: &Value) -> Ordering {
    rank(a).cmp(&rank(b)).then_with(|| match (a, b) {
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Int(a), Value::Int(b)) => a.cmp(b),
        (Value::Str(a), Value::Str(b)) => a.cmp(b),
        (Value::Bytes(a), Value::Bytes(b)) => a.cmp(b),
        (Value::List(a), Value::List(b)) => {
            a.iter().zip(b).map(|(a, b)| compare(a, b)).find(|o| o.is_ne()).unwrap_or(a.len().cmp(&b.len()))
        }
        (Value::Raw(a), Value::Raw(b)) => match (pb::first(a, 6), pb::first(b, 6)) {
            (Some(a), Some(b)) => nanos(a).cmp(&nanos(b)),
            _ => a.cmp(b),
        },
        _ => match (number(Some(a)), number(Some(b))) {
            // not a number comes first
            (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or_else(|| b.is_nan().cmp(&a.is_nan())),
            _ => mapvalue::encode(a).0.cmp(&mapvalue::encode(b).0),
        },
    })
}

fn has(list: &Value, v: &Value) -> bool {
    matches!(list, Value::List(l) if l.iter().any(|x| compare(x, v).is_eq()))
}

/// The field a reference {2 path} names.
fn field(reference: Option<&[u8]>) -> String {
    reference.map(|r| pb::string(r, 2)).unwrap_or_default()
}

/// {1 all of {2 filters} | 2 {1 field, 2 operator, 3 value} | 3 {1 operator, 2 field}}; an empty one passes all.
fn passes(filter: &[u8], fields: &Map, depth: usize) -> Result<bool, Fail> {
    if depth > MAX_DEPTH {
        return Err(Fail::Status(INVALID_ARGUMENT, "filters nested too deep"));
    }
    if let Some(all) = pb::first(filter, 1) {
        for f in pb::all(all, 2) {
            if !passes(f, fields, depth + 1)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if let Some(f) = pb::first(filter, 3) {
        let v = get_path(fields, &field_path(&field(pb::first(f, 2))));
        return Ok(match pb::uint(f, 1) {
            Some(2) => number(v).is_some_and(f64::is_nan),
            Some(3) => v.is_some_and(|v| rank(v) == 0),
            _ => false,
        });
    }
    let Some(f) = pb::first(filter, 2) else { return Ok(true) };
    let Some(v) = get_path(fields, &field_path(&field(pb::first(f, 1)))) else { return Ok(false) };
    let want = mapvalue::exact(pb::first(f, 3).unwrap_or_default());
    let (order, same_type) = (compare(v, &want), rank(v) == rank(&want));
    Ok(match pb::uint(f, 2) {
        Some(1) => same_type && order.is_lt(),
        Some(2) => same_type && order.is_le(),
        Some(3) => same_type && order.is_gt(),
        Some(4) => same_type && order.is_ge(),
        Some(5) => order.is_eq(),
        Some(6) => order.is_ne(),
        Some(7) => has(v, &want),
        Some(8) => has(&want, v),
        Some(9) => matches!(&want, Value::List(l) if l.iter().any(|w| has(v, w))),
        Some(10) => !has(&want, v),
        _ => false,
    })
}

/// Whether a document is in a collection {2 id, 3 at any depth} under `parent`.
fn within(path: &str, parent: &str, collection: &[u8]) -> bool {
    let rest = if parent.is_empty() { Some(path) } else { path.strip_prefix(parent).and_then(|r| r.strip_prefix('/')) };
    let seg: Vec<&str> = rest.unwrap_or_default().split('/').collect();
    let deep = pb::uint(collection, 3) == Some(1);
    seg.len() >= 2 && seg.len() % 2 == 0 && (deep || seg.len() == 2) && seg[seg.len() - 2] == pb::string(collection, 2)
}

type Found = (String, Doc);

fn select(query: &[u8], parent: &str, all: Vec<Found>) -> Result<(Vec<Found>, usize), Fail> {
    let filter = pb::first(query, 3).unwrap_or_default();
    let orders: Vec<(String, bool)> =
        pb::all(query, 4).into_iter().map(|o| (field(pb::first(o, 1)), pb::uint(o, 2) == Some(2))).collect();
    let key = |(path, d): &Found, by: &str| match by {
        "__name__" => Some(Value::Str(format!("{parent}\0{path}"))),
        _ => get_path(&d.fields, &field_path(by)).cloned(),
    };
    let mut found = Vec::new();
    for d in all {
        if passes(filter, &d.1.fields, 0)? && orders.iter().all(|(by, _)| key(&d, by).is_some()) {
            found.push(d);
        }
    }
    let turned = |o: Ordering, down: bool| if down { o.reverse() } else { o };
    let by_order = |a: &Found, b: &Found| {
        let each = orders.iter().map(|(by, down)| turned(key(a, by).as_ref().zip(key(b, by).as_ref()).map_or(Ordering::Equal, |(a, b)| compare(a, b)), *down));
        each.into_iter().find(|o| o.is_ne()).unwrap_or_else(|| a.0.cmp(&b.0))
    };
    found.sort_by(by_order);
    // a cursor {1 a value per order, 2 before}
    let against = |d: &Found, cursor: &[u8]| {
        let values = pb::all(cursor, 1);
        let each = orders.iter().zip(values).filter_map(|((by, down), v)| {
            let v = match mapvalue::exact(v) {
                // a document is named whole, or by a reference
                v if by == "__name__" => {
                    let name = if let Value::Raw(r) = &v { pb::string(r, 11) } else { v.text() };
                    Value::Str(format!("{parent}\0{}", name.split_once("/documents/").map_or(name.as_str(), |n| n.1)))
                }
                v => v,
            };
            Some(turned(compare(&key(d, by)?, &v), *down))
        });
        each.into_iter().find(|o| o.is_ne()).unwrap_or(Ordering::Equal)
    };
    let before = |c: &[u8]| pb::uint(c, 2) == Some(1);
    if let Some(c) = pb::first(query, 7) {
        found.retain(|d| against(d, c).is_gt() || before(c) && against(d, c).is_eq());
    }
    if let Some(c) = pb::first(query, 8) {
        found.retain(|d| against(d, c).is_lt() || !before(c) && against(d, c).is_eq());
    }
    let skipped = (pb::uint(query, 6).unwrap_or(0).min(i32::MAX as u64) as usize).min(found.len());
    found.drain(..skipped);
    // the limit is a message {1 number}: an empty one is 0
    found.truncate(pb::first(query, 5).map_or(MAX_RESULTS, |l| (pb::uint(l, 1).unwrap_or(0) as usize).min(MAX_RESULTS)));
    if let Some(wanted) = pb::first(query, 1) {
        for (_, d) in &mut found {
            let whole = std::mem::take(&mut d.fields);
            for f in pb::all(wanted, 1) {
                let keys = field_path(&field(Some(f)));
                if let Some(v) = get_path(&whole, &keys) {
                    set_path(&mut d.fields, &keys, Some(v.clone()));
                }
            }
        }
    }
    Ok((found, skipped))
}

/// RunQuery {1 parent, 2 query}, a stream of {1 document, 3 read time, 4 how many the offset skipped}; one without a
/// document when nothing is found.
pub fn run(request: &[u8], uid: &str) -> Result<Vec<Vec<u8>>, Fail> {
    let name = pb::string(request, 1);
    let (tenant, parent) = name.split_once("/documents").unwrap_or(("", ""));
    let tenant = if tenant.is_empty() { format!("tenants/{TENANT}") } else { tenant.to_owned() };
    let parent = parent.trim_matches('/');
    let query = pb::first(request, 2).unwrap_or_default();
    let from = pb::all(query, 2);
    let all = store::listed(uid, |path| !query.is_empty() && (from.is_empty() || from.iter().any(|c| within(path, parent, c))));
    let (found, skipped) = select(query, parent, all)?;
    let read = store::stamp(store::now());
    if found.is_empty() {
        return Ok(vec![Out::new().msg(3, &read).varint(4, skipped as u64).0]);
    }
    let answer = |(i, (path, d)): (usize, &Found)| {
        let found = Out::new().msg(1, &store::document(&format!("{tenant}/documents/{path}"), d)).msg(3, &read);
        if i == 0 { found.varint(4, skipped as u64).0 } else { found.0 }
    };
    Ok(found.iter().enumerate().map(answer).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by(path: &str) -> Out {
        Out::new().str(2, path)
    }

    fn is(path: &str, op: u64, v: Value) -> Out {
        Out::new().msg(2, &Out::new().msg(1, &by(path)).varint(2, op).msg(3, &mapvalue::encode(&v)))
    }

    #[test]
    fn filters_orders_and_pages() {
        let doc = |n: i64, tag: &str| {
            let m = Value::Map([("n".to_owned(), Value::Int(n))].into());
            Doc { fields: [("m".to_owned(), m), ("tags".to_owned(), Value::List(vec![Value::Str(tag.into())]))].into(), ..Doc::default() }
        };
        let all = || vec![("c/1".to_owned(), doc(1, "a")), ("c/2".to_owned(), doc(2, "b")), ("c/3".to_owned(), doc(3, "a")), ("c/4".to_owned(), Doc::default())];
        let ask = |q: Out| {
            let (found, skipped) = select(&q.0, "", all()).unwrap();
            (found.iter().map(|d| d.0.as_str().trim_start_matches("c/").to_owned()).collect::<String>(), skipped)
        };
        let down = Out::new().msg(1, &by("m.n")).varint(2, 2);
        assert_eq!(ask(Out::new()).0, "1234");
        assert_eq!(ask(Out::new().msg(3, &is("m.n", 4, Value::Int(2)))).0, "23");
        assert_eq!(ask(Out::new().msg(3, &is("m.n", 3, Value::Str("0".into())))).0, "", "another type is not greater");
        assert_eq!(ask(Out::new().msg(3, &is("tags", 7, Value::Str("a".into())))).0, "13");
        let both = Out::new().msg(1, &Out::new().varint(1, 1).msg(2, &is("tags", 7, Value::Str("a".into()))).msg(2, &is("m.n", 6, Value::Int(1))));
        assert_eq!(ask(Out::new().msg(3, &both)).0, "3");
        assert_eq!(ask(Out::new().msg(4, &down)).0, "321", "without the field there is no place in the order");
        let limit = |n| Out::new().varint(1, n);
        assert_eq!(ask(Out::new().msg(4, &down).msg(5, &limit(1)).varint(6, 1)), ("2".into(), 1));
        let after = Out::new().msg(1, &mapvalue::encode(&Value::Int(3)));
        assert_eq!(ask(Out::new().msg(4, &down).msg(7, &after)).0, "21");
        let from = Out::new().msg(1, &mapvalue::encode(&Value::Str("tenants/x/documents/c/3".into())));
        assert_eq!(ask(Out::new().msg(4, &Out::new().msg(1, &by("__name__"))).msg(7, &from)).0, "4");
        let (found, _) = select(&Out::new().msg(1, &Out::new().msg(1, &by("m.n"))).0, "", all()).unwrap();
        assert!(found[0].1.fields.contains_key("m") && !found[0].1.fields.contains_key("tags"));
        let deep = (0..100).fold(is("m.n", 5, Value::Int(1)), |f, _| Out::new().msg(1, &Out::new().msg(2, &f)));
        assert!(select(&Out::new().msg(3, &deep).0, "", all()).is_err());
        let in_c = |path, parent, deep| within(path, parent, &Out::new().str(2, "c").varint(3, deep).0);
        assert!(in_c("c/1", "", 0) && in_c("u/1/c/2", "u/1", 0) && !in_c("u/1/c/2", "", 0) && in_c("u/1/c/2", "", 1) && !in_c("cc/1", "", 1));
    }
}
