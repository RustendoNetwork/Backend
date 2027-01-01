//! Shared by the Rustendo services (crates/rustendo) and the game servers in their own crates
//! (crates/datastore): environment config, HTTP serving and errors, the token signing key, the
//! document store, the NEX DataStore's files, and calls to another service's `/internal/*` API.

pub mod datastore;
pub mod http;
pub mod internal;
pub mod keys;
pub mod net;
pub mod privacy;
pub mod store;
pub mod util;
