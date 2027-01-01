//! Rustendo: one binary, one subcommand per service. Every service is configured through
//! environment variables (see README.md), so each can run on its own host or all together.
//!
//! Public build: the account service (account.rs) has its own sign-in page and SQLite storage
//! instead of the Rustendo website.

mod account;
mod dauth;
mod nex_auth;
mod nex_secure;
mod nncs;
mod npln;
mod presence;
mod scsi;
mod sni_router;
mod znc;

// Shared with the game server crates; `crate::util` and friends resolve here.
use rustendo_common::{datastore, http, keys, net, store, util};
use rustendo_datastore as datastore_api; // crates/datastore

const USAGE: &str = "usage: rustendo <sni-router|nncs|dauth|account|scsi|all|nex-auth|nex-secure|datastore-api|npln|acnh-import-designs <folder>|acnh-import-dream <folder>|acnh-extract <romfs> [out]>";

/// `tracing_subscriber::fmt::init()`, `RUST_LOG` included, with personal data masked in every line.
fn start_logs() {
    use tracing_subscriber::{filter::{LevelFilter, Targets}, layer::SubscriberExt, util::SubscriberInitExt};
    let levels = match std::env::var("RUST_LOG") {
        Ok(v) => v.parse().unwrap_or_else(|e| {
            eprintln!("Ignoring `RUST_LOG={v:?}`: {e}");
            Targets::new().with_default(LevelFilter::INFO)
        }),
        Err(_) => Targets::new().with_default(LevelFilter::INFO),
    };
    let lines = tracing_subscriber::fmt().with_max_level(LevelFilter::TRACE).with_writer(|| rustendo_common::privacy::MaskedStdout);
    lines.finish().with(levels).init();
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    start_logs();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("rustls crypto provider already installed"))?;

    match std::env::args().nth(1).as_deref() {
        Some("sni-router") => sni_router::run().await,
        Some("nncs") => nncs::run().await,
        Some("dauth") => dauth::run().await,
        Some("account") => account::run().await,
        Some("scsi") => scsi::run().await,
        // Not part of `all`: it runs once per title, each with its own keys.
        Some("nex-auth") => nex_auth::run().await,
        Some("nex-secure") => nex_secure::run().await,
        // The game APIs and NEX DataStore transfers; `acnh-api` is its name from before.
        Some("datastore-api" | "acnh-api") => datastore_api::run().await,
        // Not part of `all`: it needs its own certificate (NPLN_CERT_FILE/KEY_FILE).
        Some("npln") => npln::run().await,
        Some("acnh-import-designs") => datastore_api::acnh::import_designs().await,
        Some("acnh-import-dream") => datastore_api::acnh::import_dream().await,
        Some("acnh-extract") => datastore_api::acnh::extract_game_data().await,
        Some("all") => {
            tokio::try_join!(
                sni_router::run(),
                nncs::run(),
                dauth::run(),
                account::run(),
                scsi::run()
            )?;
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}
