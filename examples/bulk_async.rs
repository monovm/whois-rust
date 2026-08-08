//! Check many names concurrently, with one shared rate limiter and cache.
//!
//! ```sh
//! cargo run --example bulk_async --features async -- monovm example.com
//! ```
//!
//! The point of sharing one client is the rate limiter. A hundred tasks each holding
//! their own client have no shared budget, and a registry will stop answering all of
//! them.

use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use monovm_whois::{AsyncChecker, AsyncWhoisClient};

#[tokio::main]
async fn main() -> ExitCode {
    let names: Vec<String> = env::args().skip(1).collect();
    if names.is_empty() {
        eprintln!("usage: bulk_async <name|domain> [more…]");
        eprintln!("       a name with no suffix is checked under com, net, ir and co.uk");
        return ExitCode::FAILURE;
    }

    let client = match AsyncWhoisClient::builder()
        .concurrency(16)
        .memory_cache(Duration::from_secs(300))
        .throttle_per_host(Duration::from_millis(750))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            eprintln!("could not build a client: {error}");
            return ExitCode::FAILURE;
        }
    };

    let checker = match AsyncChecker::new(client).with_popular_tlds(["com", "net", "ir", "co.uk"]) {
        Ok(checker) => checker,
        Err(error) => {
            eprintln!("bad suffix list: {error}");
            return ExitCode::FAILURE;
        }
    };

    let started = Instant::now();
    let report = checker.check(&names).await;

    println!("{report}");
    println!("\n{} checked in {:.1?}", report.len(), started.elapsed());

    let available = report.available();
    if !available.is_empty() {
        println!("free to register: {}", available.join(", "));
    }

    let failures = report.failures();
    if !failures.is_empty() {
        eprintln!("\n{} lookups were not answered:", failures.len());
        for (domain, error) in &failures {
            eprintln!("  {domain}: {error}");
        }
    }

    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
