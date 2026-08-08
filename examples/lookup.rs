//! Look one domain up and print what came back.
//!
//! ```sh
//! cargo run --example lookup -- example.com
//! ```

use std::env;
use std::process::ExitCode;

use monovm_whois::WhoisClient;

fn main() -> ExitCode {
    let domain = match env::args().nth(1) {
        Some(domain) => domain,
        None => {
            eprintln!("usage: lookup <domain>");
            return ExitCode::FAILURE;
        }
    };

    let client = match WhoisClient::new() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("could not build a client: {error}");
            return ExitCode::FAILURE;
        }
    };

    match client.lookup(&domain) {
        Ok(lookup) => {
            println!("domain:      {}", lookup.domain);
            println!("suffix:      .{}", lookup.tld);
            println!("verdict:     {}", lookup.availability());
            println!("confidence:  {}", lookup.verdict.confidence);
            println!(
                "decided by:  {} — {}",
                lookup.verdict.rule, lookup.verdict.because
            );
            println!(
                "consulted:   {}",
                lookup
                    .consulted()
                    .iter()
                    .map(|endpoint| endpoint.address())
                    .collect::<Vec<_>>()
                    .join(" → ")
            );

            #[cfg(feature = "parser")]
            if let Some(record) = &lookup.record {
                println!("\n--- record ---");
                println!("{record}");

                if let Some(days) = record.days_until_expiry() {
                    println!("expires in:  {days} days");
                }
                if record.is_transfer_locked() {
                    println!("transfer:    locked");
                }
                if let Some(registrant) = &record.registrant {
                    println!(
                        "registrant:  {}{}",
                        registrant.display_name().unwrap_or("(not published)"),
                        if registrant.is_redacted() {
                            " (redacted)"
                        } else {
                            ""
                        }
                    );
                }
            }

            ExitCode::SUCCESS
        }
        Err(error) => {
            // A failure here means the question was not answered — which is not the
            // same as the domain being taken, and is why this exits non-zero.
            eprintln!("{domain}: {error}");
            if error.is_transient() {
                eprintln!("(transient — worth retrying)");
            }
            ExitCode::FAILURE
        }
    }
}
