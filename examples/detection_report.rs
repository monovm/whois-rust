//! Run the detection engine over responses without touching the network.
//!
//! ```sh
//! cargo run --example detection_report
//! ```
//!
//! Detection is the part of a WHOIS library most likely to be quietly wrong, so it is
//! built to be inspected. Each case below is a response that a naive implementation
//! reads as "available" — and the report shows which rule catches it instead.

use monovm_whois::detect::{DetectionEngine, Evidence};
use monovm_whois::registry::Registry;
use monovm_whois::transport::ResponseKind;
use monovm_whois::Tld;

/// Responses that look like availability and are not.
const TRAPS: &[(&str, &str, &str)] = &[
    (
        "rate limited",
        "com",
        "%% queries limit exceeded. Please try again later.",
    ),
    (
        "wrong server: an IP registry",
        "example",
        "% This is the RIPE Database query service.\n%ERROR:101: no entries found\n",
    ),
    (
        "port 43 retired",
        "shop",
        "The WHOIS service has been retired. Queries are now served via RDAP.",
    ),
    (
        "registry reservation",
        "sx",
        "Error code: 01044\nThis domain name has usage restrictions applied.\n",
    ),
    (
        "status says NOT available",
        "example",
        "Domain: EXAMPLE.EXAMPLE\nStatus: not available\n",
    ),
    (
        "a disclaimer mentioning 'free'",
        "co.uk",
        "    Domain name:\n        example.co.uk\n\n    Registrar:\n        Example Ltd\n\
         --\nThis WHOIS information is provided for free by Nominet UK.\n",
    ),
    (
        "DENIC: invalid, not free",
        "de",
        "Domain: beispiel.de\nStatus: invalid\n",
    ),
];

/// Responses that genuinely are availability.
const GENUINE: &[(&str, &str, &str)] = &[
    ("verisign", "com", "No match for \"NOTHERE.COM\"."),
    ("nominet", "co.uk", "No match for \"NOTHERE.CO.UK\"."),
    ("jprs", "jp", "No match!! / nothere.jp"),
    (
        "rdap 404",
        "com",
        r#"{"errorCode":404,"title":"Not Found","description":["The domain does not exist"]}"#,
    ),
];

fn main() {
    let engine = DetectionEngine::standard();
    println!("chain: {}\n", engine.rule_names().join(" → "));

    println!("== responses that must NOT read as available ==\n");
    for (label, tld, response) in TRAPS {
        report(&engine, label, tld, response, false);
    }

    println!("\n== responses that genuinely are available ==\n");
    for (label, tld, response) in GENUINE {
        report(&engine, label, tld, response, true);
    }
}

fn report(engine: &DetectionEngine, label: &str, tld: &str, response: &str, expect_free: bool) {
    let tld = Tld::parse(tld).expect("the example suffixes are valid");

    // A registry definition supplies the curated wording; RDAP JSON is detected from
    // the response kind rather than from the endpoint.
    let registry = Registry::builder([tld.clone()]).build();
    let kind = if response.trim_start().starts_with('{') {
        ResponseKind::RdapJson
    } else {
        ResponseKind::WhoisText
    };
    let evidence = Evidence::new(response, kind, &tld, Some(&registry));

    let outcome = match engine.decide(&evidence) {
        Ok(verdict) => format!(
            "{} [{}] via {}",
            verdict.availability, verdict.confidence, verdict.rule
        ),
        Err(error) => format!("no verdict — {error}"),
    };

    let free = engine
        .decide(&evidence)
        .map(|verdict| verdict.availability.is_available())
        .unwrap_or(false);
    let mark = if free == expect_free { "ok " } else { "!! " };

    println!("{mark}{label}");
    println!("    {outcome}\n");
}
