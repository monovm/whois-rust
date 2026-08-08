//! Live lookups against real registries. Opt-in.
//!
//! ```sh
//! cargo test --test network -- --ignored --test-threads=1
//! ```
//!
//! Every test here is `#[ignore]`, and that is a deliberate position rather than
//! laziness. These tests fail when a registry is having a bad afternoon, when the
//! machine running them is behind a firewall that blocks port 43, and when a registrar
//! transfers a domain. A red build that teaches nobody anything trains people to
//! ignore red builds.
//!
//! They are still worth having: they are the only check that the bundled server data
//! still points at servers that answer, and the assertions are chosen to hold for as
//! long as the internet does — `example.com` is reserved by RFC 2606 and will not be
//! deregistered.
//!
//! `--test-threads=1` matters. Running these in parallel means several queries to one
//! registry at once, which is exactly the traffic pattern the rate limiter exists to
//! prevent.

#![cfg(feature = "blocking")]

use std::time::Duration;

use monovm_whois::client::Preference;
use monovm_whois::{Availability, WhoisClient};

/// A client configured to be a good citizen: slow, patient, and cached.
fn client() -> WhoisClient {
    WhoisClient::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(20))
        .throttle_per_host(Duration::from_secs(2))
        .memory_cache(Duration::from_secs(600))
        .build()
        .expect("building a client should not fail")
}

/// RFC 2606 reserves this name in perpetuity, so it will be registered forever.
#[test]
#[ignore = "requires network access"]
fn example_com_is_registered() {
    let lookup = client().lookup("example.com").unwrap();

    assert_eq!(lookup.availability(), Availability::Registered);
    assert!(!lookup.responses.is_empty());

    #[cfg(feature = "parser")]
    {
        let record = lookup.record.as_ref().expect("a registration should parse");
        assert!(record.registrar.is_some(), "{record:?}");
        assert!(record.created.is_some(), "{record:?}");
        assert!(!record.name_servers.is_empty(), "{record:?}");
    }
}

/// A name long and arbitrary enough that nobody will have taken it.
const UNLIKELY: &str = "monovm-whois-rs-probe-9f3a71c4d2e8";

#[test]
#[ignore = "requires network access"]
fn an_unregistered_name_is_available() {
    let client = client();

    for tld in ["com", "net", "org"] {
        let domain = format!("{UNLIKELY}.{tld}");
        let lookup = client
            .lookup(&domain)
            .unwrap_or_else(|error| panic!("{domain}: {error}"));

        assert_eq!(
            lookup.availability(),
            Availability::Available,
            "{domain} was decided by {} ({})",
            lookup.verdict.rule,
            lookup.verdict.because
        );
    }
}

#[test]
#[ignore = "requires network access"]
fn rdap_and_port_43_agree() {
    let via_whois = WhoisClient::builder()
        .prefer(Preference::WhoisOnly)
        .read_timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let via_rdap = WhoisClient::builder()
        .prefer(Preference::RdapOnly)
        .read_timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    let domains = ["example.com".to_string(), format!("{UNLIKELY}.com")];
    for domain in &domains {
        let whois = via_whois.lookup(domain);
        let rdap = via_rdap.lookup(domain);

        // Either may fail on the day; only compare when both answered.
        if let (Ok(whois), Ok(rdap)) = (&whois, &rdap) {
            assert_eq!(
                whois.availability(),
                rdap.availability(),
                "{domain}: port 43 said {} but RDAP said {}",
                whois.availability(),
                rdap.availability()
            );
        }
    }
}

#[test]
#[ignore = "requires network access"]
fn a_thin_registry_referral_is_followed_for_real() {
    let lookup = client().lookup("google.com").unwrap();

    assert!(lookup.is_registered());
    assert!(
        lookup.followed_referral(),
        "Verisign is a thin registry; a referral to the registrar was expected. \
         Consulted: {:?}",
        lookup.consulted()
    );
}

#[test]
#[ignore = "requires network access"]
fn an_internationalised_name_resolves() {
    // Punycode and Unicode input must reach the same answer.
    let client = client();

    let from_unicode = client.lookup("bücher.de");
    let from_ace = client.lookup("xn--bcher-kva.de");

    if let (Ok(unicode), Ok(ace)) = (&from_unicode, &from_ace) {
        assert_eq!(unicode.domain, ace.domain);
        assert_eq!(unicode.availability(), ace.availability());
    }
}

/// A broad sweep over the suffixes people actually query.
///
/// Not an assertion that every registry answers — many will not, from any given
/// network — but a report of which do, which is the only practical way to find data
/// that has gone stale.
#[test]
#[ignore = "requires network access; slow"]
fn survey_the_popular_suffixes() {
    let client = client();
    let suffixes = [
        "com", "net", "org", "info", "biz", "io", "co", "dev", "app", "de", "uk", "co.uk", "fr",
        "nl", "it", "es", "se", "no", "dk", "fi", "pl", "cz", "ru", "ir", "in", "jp", "cn", "au",
        "com.au", "ca", "br", "mx", "za", "tr", "ch", "at", "be", "eu", "us", "nz",
    ];

    let mut answered = Vec::new();
    let mut failed = Vec::new();

    for suffix in suffixes {
        let domain = format!("{UNLIKELY}.{suffix}");
        match client.lookup(&domain) {
            Ok(lookup) => answered.push((suffix, lookup.availability(), lookup.verdict.rule)),
            Err(error) => failed.push((suffix, error.to_string())),
        }
    }

    println!("\nanswered ({}):", answered.len());
    for (suffix, availability, rule) in &answered {
        println!("  .{suffix:<10} {availability:<11} via {rule}");
    }

    println!("\nno answer ({}):", failed.len());
    for (suffix, error) in &failed {
        println!("  .{suffix:<10} {error}");
    }

    // A wrong answer is a bug; a missing answer usually is not. Only the first is
    // worth failing on.
    let wrong: Vec<_> = answered
        .iter()
        .filter(|(_, availability, _)| *availability == Availability::Registered)
        .collect();
    assert!(
        wrong.is_empty(),
        "an unregistered probe name was reported as registered: {wrong:?}"
    );

    assert!(
        answered.len() >= suffixes.len() / 2,
        "only {} of {} suffixes answered — the network may be blocking port 43",
        answered.len(),
        suffixes.len()
    );
}

#[cfg(feature = "iana-bootstrap")]
#[test]
#[ignore = "requires network access"]
fn the_live_iana_bootstrap_registry_loads() {
    use monovm_whois::registry::{BootstrapRegistry, RegistryProvider};

    let live = BootstrapRegistry::fetch().unwrap();
    let bundled = BootstrapRegistry::bundled();

    println!(
        "live:    {} suffixes, published {:?}",
        live.len(),
        live.publication()
    );
    println!(
        "bundled: {} suffixes, published {:?}",
        bundled.len(),
        bundled.publication()
    );

    assert!(live.len() > 1000);
    assert!(live
        .get(&monovm_whois::Tld::parse("com").unwrap())
        .is_some());
}
