//! End-to-end lookups over a scripted transport.
//!
//! Everything the client does — endpoint ordering, fallback, referral chasing, record
//! merging, subdomain trimming, IDN handling — is exercised here without a socket.

#![cfg(feature = "blocking")]

mod fixtures;

use std::time::Duration;

use fixtures::*;
use monovm_whois::client::Preference;
use monovm_whois::registry::RegistryProvider;
use monovm_whois::{Availability, Error, ReferralPolicy, WhoisClient};

fn routes(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(host, body)| (host.to_string(), body.to_string()))
        .collect()
}

#[test]
fn an_available_domain_is_reported_available() {
    let client = client_answering(COM_AVAILABLE);
    let lookup = client
        .lookup("this-name-is-not-registered-12345.com")
        .unwrap();

    assert_eq!(lookup.availability(), Availability::Available);
    assert!(lookup.is_available());
    assert!(!lookup.is_registered());
}

#[test]
fn a_registered_domain_is_reported_registered_with_its_record() {
    let client = client_with(routes(&[
        ("whois.verisign.test", COM_REGISTERED_THIN),
        ("whois.example-registrar.test", REGISTRAR_THICK),
    ]));

    let lookup = client.lookup("example.com").unwrap();
    assert!(lookup.is_registered());

    #[cfg(feature = "parser")]
    {
        let record = lookup.record.as_ref().expect("a registration should parse");
        assert_eq!(record.registrar.as_deref(), Some("Example Registrar, LLC"));
        assert!(record.expires.is_some());
    }
}

#[test]
fn a_thin_registrys_referral_is_followed_and_merged() {
    let transport = ScriptedTransport::routed(routes(&[
        ("whois.verisign.test", COM_REGISTERED_THIN),
        ("whois.example-registrar.test", REGISTRAR_THICK),
    ]));
    let client = client_over(transport.clone());

    let lookup = client.lookup("example.com").unwrap();

    assert!(lookup.followed_referral());
    assert_eq!(
        transport.contacted(),
        ["whois.verisign.test", "whois.example-registrar.test"]
    );
    assert!(lookup.raw_text().contains("whois.example-registrar.test"));

    #[cfg(feature = "parser")]
    {
        let registrant = lookup.record.as_ref().unwrap().registrant.as_ref().unwrap();
        assert_eq!(
            registrant.organization.as_deref(),
            Some("Example Organisation"),
            "the registrar's contacts should have been merged in"
        );
    }
}

#[test]
fn referral_chasing_can_be_switched_off() {
    let transport = ScriptedTransport::routed(routes(&[
        ("whois.verisign.test", COM_REGISTERED_THIN),
        ("whois.example-registrar.test", REGISTRAR_THICK),
    ]));
    let client = WhoisClient::builder()
        .registry(test_registry())
        .transport(transport.clone())
        .referrals(ReferralPolicy::NONE)
        .build()
        .unwrap();

    let lookup = client.lookup("example.com").unwrap();

    assert!(!lookup.followed_referral());
    assert_eq!(transport.contacted().len(), 1);
    assert!(
        lookup.is_registered(),
        "the verdict does not depend on the referral"
    );
}

#[test]
fn no_referral_is_chased_for_an_available_name() {
    let transport = ScriptedTransport::answering(COM_AVAILABLE);
    let client = client_over(transport.clone());

    client.lookup("nothere.com").unwrap();
    assert_eq!(
        transport.call_count(),
        1,
        "a free name has no record to fetch"
    );
}

#[test]
fn a_rate_limited_port_43_falls_through_to_rdap() {
    let transport = ScriptedTransport::routed(routes(&[
        ("whois.verisign.test", RATE_LIMITED),
        ("https://rdap.verisign.test/com/v1/", RDAP_REGISTERED),
    ]));
    let client = client_over(transport.clone());

    let lookup = client.lookup("example.com").unwrap();

    assert_eq!(lookup.availability(), Availability::Registered);
    assert_eq!(lookup.verdict.rule, "rdap");
    assert_eq!(
        transport.contacted().len(),
        2,
        "both endpoints should be tried"
    );
}

#[test]
fn a_refusal_from_every_endpoint_is_an_error() {
    let client = client_answering(RATE_LIMITED);

    match client.lookup("example.com").unwrap_err() {
        Error::Refused { .. } => {}
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn rdap_can_be_required_and_says_so_when_unavailable() {
    let transport = ScriptedTransport::answering(RDAP_AVAILABLE);
    let client = WhoisClient::builder()
        .registry(test_registry())
        .transport(transport.clone())
        .prefer(Preference::RdapOnly)
        .build()
        .unwrap();

    // `.com` has an RDAP endpoint in the fixture registry.
    let lookup = client.lookup("nothere.com").unwrap();
    assert_eq!(lookup.availability(), Availability::Available);
    assert!(transport.contacted()[0].starts_with("https://"));

    // `.fi` does not, so there is nowhere to go — and the error says why.
    match client.lookup("example.fi").unwrap_err() {
        Error::NoEndpoint { detail, .. } => assert!(detail.contains("RdapOnly"), "{detail}"),
        other => panic!("got {other:?}"),
    }
}

#[test]
fn a_subdomain_is_trimmed_to_the_registrable_name() {
    let transport = ScriptedTransport::answering(CO_UK_AVAILABLE);
    let client = client_over(transport.clone());

    let lookup = client.lookup("www.mail.example.co.uk").unwrap();

    assert_eq!(lookup.queried.as_ascii(), "www.mail.example.co.uk");
    assert_eq!(lookup.domain.as_ascii(), "example.co.uk");
    assert_eq!(lookup.tld.ascii(), "co.uk");
    assert_eq!(transport.wire_names(), ["example.co.uk"]);
}

#[test]
fn the_longest_matching_suffix_wins() {
    let client = client_answering(CO_UK_AVAILABLE);
    let lookup = client.lookup("example.co.uk").unwrap();
    assert_eq!(lookup.tld.ascii(), "co.uk", "co.uk must beat uk");
}

#[test]
fn denic_is_queried_in_unicode_and_everyone_else_in_punycode() {
    let transport = ScriptedTransport::answering(DE_AVAILABLE);
    let client = client_over(transport.clone());

    // DENIC answers `Status: invalid` for the punycode spelling of a name it resolves
    // fine in Unicode, so `.de` is queried in Unicode.
    client.lookup("münchen.de").unwrap();
    assert_eq!(transport.wire_names(), ["münchen.de"]);

    // Everywhere else, punycode: Verisign answers "No match" to a Unicode query,
    // which would look like availability.
    let transport = ScriptedTransport::answering(COM_AVAILABLE);
    let client = client_over(transport.clone());

    client.lookup("münchen.com").unwrap();
    assert_eq!(transport.wire_names(), ["xn--mnchen-3ya.com"]);
}

#[test]
fn urls_and_stray_input_are_normalised() {
    let transport = ScriptedTransport::answering(COM_AVAILABLE);
    let client = client_over(transport.clone());

    for input in [
        "  HTTPS://user@WWW.Example.COM:8443/path?q=1  ",
        "example.com.",
        "EXAMPLE.COM",
    ] {
        client.lookup(input).unwrap();
    }

    assert_eq!(
        transport.wire_names(),
        ["example.com", "example.com", "example.com"]
    );
}

#[test]
fn unusable_input_is_rejected_before_any_query() {
    let transport = ScriptedTransport::answering(COM_AVAILABLE);
    let client = client_over(transport.clone());

    for input in [
        "",
        "   ",
        "localhost",
        "192.0.2.1",
        "::1",
        "-bad.com",
        "a..b.com",
    ] {
        assert!(
            matches!(
                client.lookup(input).unwrap_err(),
                Error::InvalidDomain { .. }
            ),
            "accepted {input:?}"
        );
    }
    assert!(matches!(
        client.lookup("example.nosuchtld").unwrap_err(),
        Error::UnsupportedTld { .. }
    ));

    assert_eq!(transport.call_count(), 0, "no query should have been sent");
}

#[test]
fn caching_means_a_repeat_lookup_costs_nothing() {
    let transport = ScriptedTransport::answering(COM_AVAILABLE);
    let client = WhoisClient::builder()
        .registry(test_registry())
        .shared_transport(std::sync::Arc::new(
            monovm_whois::transport::CachingTransport::new(
                transport.clone(),
                monovm_whois::cache::MemoryCache::with_ttl(Duration::from_secs(60)),
            ),
        ))
        .build()
        .unwrap();

    let first = client.lookup("example.com").unwrap();
    let second = client.lookup("example.com").unwrap();

    assert_eq!(transport.call_count(), 1);
    assert!(!first.was_cached());
    assert!(second.was_cached());
    assert_eq!(first.availability(), second.availability());
}

#[test]
fn explain_reports_every_rules_opinion() {
    let client = client_answering(COM_REGISTERED_THIN);
    let explanation = client.explain("example.com").unwrap();

    assert_eq!(explanation.report.judgements.len(), 9);
    assert!(explanation.report.outcome.is_ok());

    let rendered = explanation.to_string();
    assert!(rendered.contains("example.com"), "{rendered}");
    assert!(rendered.contains("consulted:"), "{rendered}");
}

#[test]
fn the_default_client_covers_the_documented_suffix_count() {
    let client = WhoisClient::new().unwrap();

    assert!(client.supported_tlds().len() > 1600);
    assert!(client.can_lookup("example.com"));
    assert!(client.can_lookup("example.co.uk"));
    assert!(client.can_lookup("example.ir"));
    assert!(!client.can_lookup("example.nosuchtld"));
}

#[test]
fn the_default_registry_resolves_the_suffixes_that_matter() {
    let registry = monovm_whois::registry::default_provider();

    for (input, expected_tld) in [
        ("example.com", "com"),
        ("example.co.uk", "co.uk"),
        ("example.com.au", "com.au"),
        ("example.ir", "ir"),
        ("example.de", "de"),
        // A single-label `.com` sibling that is *not* a registry suffix.
        ("co.com", "com"),
    ] {
        let name = monovm_whois::DomainName::parse(input).unwrap();
        let resolved = registry.resolve(&name).unwrap();
        assert_eq!(resolved.tld.ascii(), expected_tld, "for {input}");
    }
}

#[cfg(feature = "parser")]
#[test]
fn record_of_an_available_name_is_an_error_not_an_empty_struct() {
    let client = client_answering(COM_AVAILABLE);

    match client.record("nothere.com").unwrap_err() {
        Error::Inconclusive { detail, .. } => assert!(detail.contains("available"), "{detail}"),
        other => panic!("got {other:?}"),
    }
}
