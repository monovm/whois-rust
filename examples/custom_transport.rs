//! Replace the transport entirely — the Dependency Inversion the crate is built for.
//!
//! ```sh
//! cargo run --example custom_transport
//! ```
//!
//! `WhoisClient` depends on `dyn Transport`, never on a socket. So a transport that
//! reads from a file, from a corporate proxy, from a recorded fixture, or from an
//! in-memory table slots in without the client knowing. This example uses the last of
//! those, which is also how this crate's own tests run without a network.

use std::time::Duration;

use monovm_whois::error::Result;
use monovm_whois::registry::{Endpoint, JsonRegistry};
use monovm_whois::transport::{Query, RawResponse, ResponseKind, Transport};
use monovm_whois::WhoisClient;

/// A transport that answers from a table instead of a socket.
#[derive(Debug)]
struct CannedTransport {
    records: Vec<(&'static str, &'static str)>,
}

impl Transport for CannedTransport {
    fn supports(&self, endpoint: &Endpoint) -> bool {
        // This one only speaks port 43. A router would fall through to another
        // transport for RDAP endpoints.
        endpoint.is_whois()
    }

    fn fetch(&self, query: &Query) -> Result<RawResponse> {
        let text = self
            .records
            .iter()
            .find(|(name, _)| *name == query.wire_name)
            .map(|(_, record)| *record)
            // Anything not in the table is treated as unregistered, in the wording
            // the registry definition below declares as its availability marker.
            .unwrap_or("No match for that name.");

        Ok(RawResponse::new(
            query.endpoint.clone(),
            ResponseKind::WhoisText,
            text,
            Duration::from_micros(1),
        ))
    }

    fn name(&self) -> String {
        "canned".to_string()
    }
}

const TAKEN: &str = "\
Domain Name: TAKEN.EXAMPLE
Registrar: Example Registrar, LLC
Creation Date: 2001-01-01T00:00:00Z
Registry Expiry Date: 2027-01-01T00:00:00Z
Domain Status: clientTransferProhibited
Name Server: NS1.EXAMPLE
Name Server: NS2.EXAMPLE
";

fn main() -> Result<()> {
    // A registry definition is just data, so a private suffix is as easy as a real one.
    let registry = JsonRegistry::from_json(
        r#"{"registries":[{
            "tlds": ["example"],
            "whois": "whois.nic.example",
            "available": ["No match for"]
        }]}"#,
        "in-memory",
    )?;

    let client = WhoisClient::builder()
        .registry(registry)
        .transport(CannedTransport {
            records: vec![("taken.example", TAKEN)],
        })
        .build()?;

    println!("transport: {}\n", client.transport_name());

    for domain in ["taken.example", "free.example"] {
        let lookup = client.lookup(domain)?;
        println!("{domain:<16} {}", lookup.availability());
        println!(
            "  decided by {} ({})",
            lookup.verdict.rule, lookup.verdict.confidence
        );

        #[cfg(feature = "parser")]
        if let Some(record) = &lookup.record {
            println!("  registrar: {:?}", record.registrar);
            println!(
                "  expires:   {:?}",
                record.expires.map(|when| when.date_naive())
            );
            println!("  servers:   {}", record.name_servers.join(", "));
        }
        println!();
    }

    Ok(())
}
