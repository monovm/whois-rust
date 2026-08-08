//! Detection against recorded registry responses.
//!
//! The tests that matter most are the negative ones. Reporting a registered domain as
//! available is the failure mode with a real cost attached, and every response in
//! [`must_not_read_as_available`] is one that a naive "not a record, therefore free"
//! implementation gets wrong.

mod fixtures;

use fixtures::*;
use monovm_whois::detect::{Confidence, DetectionEngine, Evidence};
use monovm_whois::registry::{Registry, RegistryProvider};
use monovm_whois::transport::ResponseKind;
use monovm_whois::{Availability, Error, Refusal, Tld};

/// Decide, with the fixture registry's definition for that suffix in play.
fn decide(text: &str, tld: &str) -> Result<(Availability, Confidence, &'static str), Error> {
    let tld = Tld::parse(tld).unwrap();
    let registry = test_registry()
        .get(&tld)
        .unwrap_or_else(|| std::sync::Arc::new(Registry::builder([tld.clone()]).build()));

    let kind = if text.trim_start().starts_with('{') {
        ResponseKind::RdapJson
    } else {
        ResponseKind::WhoisText
    };
    let evidence = Evidence::new(text, kind, &tld, Some(registry.as_ref()));

    DetectionEngine::standard()
        .decide(&evidence)
        .map(|verdict| (verdict.availability, verdict.confidence, verdict.rule))
}

#[test]
fn genuine_availability_is_recognised() {
    let cases = [
        (COM_AVAILABLE, "com"),
        (CO_UK_AVAILABLE, "co.uk"),
        (JP_AVAILABLE, "jp"),
        (DE_AVAILABLE, "de"),
        (RDAP_AVAILABLE, "com"),
    ];

    for (response, tld) in cases {
        let (availability, _, rule) = decide(response, tld)
            .unwrap_or_else(|error| panic!(".{tld}: expected a verdict, got {error}"));
        assert_eq!(
            availability,
            Availability::Available,
            ".{tld} was decided by {rule}"
        );
    }
}

#[test]
fn registrations_are_recognised() {
    let cases = [
        (COM_REGISTERED_THIN, "com"),
        (CO_UK_REGISTERED, "co.uk"),
        (DE_REGISTERED, "de"),
        (FI_REGISTERED, "fi"),
        (RU_REGISTERED, "ru"),
        (RDAP_REGISTERED, "com"),
    ];

    for (response, tld) in cases {
        let (availability, _, rule) = decide(response, tld)
            .unwrap_or_else(|error| panic!(".{tld}: expected a verdict, got {error}"));
        assert_eq!(
            availability,
            Availability::Registered,
            ".{tld} was decided by {rule}"
        );
    }
}

/// The regression suite that justifies the whole design.
#[test]
fn must_not_read_as_available() {
    let cases: &[(&str, &str, &str)] = &[
        ("rate limited", RATE_LIMITED, "com"),
        ("wrong server (RIR banner)", WRONG_SERVER_RIR, "com"),
        ("port 43 retired", PORT_RETIRED, "com"),
        ("blocked client", BLOCKED, "com"),
        ("reserved by the registry", RESERVED, "com"),
        (
            "status says NOT available",
            "Status: not available\n",
            "com",
        ),
        ("DENIC invalid", "Domain: x.de\nStatus: invalid\n", "de"),
    ];

    for (label, response, tld) in cases {
        match decide(response, tld) {
            // An error is the right outcome for a non-answer.
            Err(_) => {}
            Ok((availability, _, rule)) => assert_ne!(
                availability,
                Availability::Available,
                "{label}: reported as AVAILABLE by rule {rule} — this is the bug this crate exists to avoid"
            ),
        }
    }
}

/// Registries whose answer this crate got wrong until a live survey found them.
///
/// Every response here was captured from the real server. Three of them put the
/// verdict inside a comment line, which the general rules deliberately ignore; the
/// other two use wording no general table had.
#[test]
fn availability_stated_in_ways_the_general_tables_miss() {
    let cases = [
        // AFNIC: `%% NOT FOUND`.
        ("fr", FR_AVAILABLE),
        // IRNIC: `%ERROR:101: no entries found`, under a banner that says "Available".
        ("ir", IR_AVAILABLE),
        // NIC.AT: `% nothing found`, after fourteen lines of copyright.
        ("at", AT_AVAILABLE),
        // SWITCH: "can be registered".
        ("ch", CH_AVAILABLE),
        // auDA: the whole response is the word "Available".
        ("com.au", COM_AU_AVAILABLE),
    ];

    for (tld, response) in cases {
        let (availability, _, rule) = decide(response, tld)
            .unwrap_or_else(|error| panic!(".{tld}: expected a verdict, got {error}"));
        assert_eq!(
            availability,
            Availability::Available,
            ".{tld} was decided by {rule}"
        );
    }
}

#[test]
fn a_banner_listing_other_servers_is_not_the_wrong_server() {
    // JPRS closes its `.jp` response with a list of every regional IP registry's WHOIS
    // host. Matching `whois.arin.net` anywhere made the crate conclude it had reached
    // ARIN and discard a perfectly good record.
    let (availability, _, rule) = decide(JP_BANNER_MENTIONS_RIRS, "jp")
        .expect("a JPRS record should produce a verdict, not a wrong-server error");

    assert_eq!(availability, Availability::Registered, "decided by {rule}");
}

#[test]
fn an_irnic_banner_advertising_its_web_lookup_is_not_availability() {
    // `% Available on web at http://whois.nic.ir/` sits in the banner of *every* IRNIC
    // response, registered ones included. Reading it as a verdict would report the
    // whole zone as free.
    let registered = "\
% This is the IRNIC Whois server v2.0.0.
% Available on web at http://whois.nic.ir/
%
domain:\texample.ir
ascii:\texample.ir
remarks:\t(Domain Holder) Example Organisation
holder-c:\tex123-irnic
nserver:\tns1.example.ir
last-updated:\t2026-01-01
expire-date:\t2027-01-01
";

    let (availability, _, rule) = decide(registered, "ir").expect("a verdict");
    assert_eq!(availability, Availability::Registered, "decided by {rule}");
}

#[test]
fn refusals_carry_their_reason() {
    let cases = [
        (RATE_LIMITED, Refusal::RateLimited),
        (PORT_RETIRED, Refusal::PortRetired),
        (BLOCKED, Refusal::Blocked),
    ];

    for (response, expected) in cases {
        match decide(response, "com") {
            Err(Error::Refused { reason, .. }) => assert_eq!(reason, expected),
            other => panic!("expected {expected:?}, got {other:?}"),
        }
    }
}

#[test]
fn the_wrong_server_is_reported_as_such_not_as_a_refusal() {
    match decide(WRONG_SERVER_RIR, "com") {
        Err(Error::NoEndpoint { detail, .. }) => {
            assert!(detail.contains("namespace"), "{detail}")
        }
        other => panic!("got {other:?}"),
    }
}

#[test]
fn a_reserved_name_is_neither_available_nor_registered() {
    let (availability, _, _) = decide(RESERVED, "com").unwrap();
    assert_eq!(availability, Availability::Reserved);
    assert!(!availability.is_available());
    assert!(!availability.is_registered());
    assert!(!availability.is_obtainable());
}

#[test]
fn rdap_answers_are_definitive_and_text_answers_are_not() {
    let (_, rdap_confidence, rule) = decide(RDAP_AVAILABLE, "com").unwrap();
    assert_eq!(rdap_confidence, Confidence::Definitive);
    assert_eq!(rule, "rdap");

    let (_, text_confidence, _) = decide(COM_AVAILABLE, "com").unwrap();
    assert!(
        text_confidence < Confidence::Definitive,
        "text detection is inference and should not claim to be a fact"
    );
}

#[test]
fn a_curated_marker_outranks_the_generic_tables() {
    // `.com` has "No match for" as its curated marker, so that rule should decide.
    let (_, confidence, rule) = decide(COM_AVAILABLE, "com").unwrap();
    assert_eq!(rule, "registry-marker");
    assert_eq!(confidence, Confidence::High);
}

#[test]
fn an_unrecognisable_response_is_inconclusive_not_available() {
    match decide("something no registry has ever written\n", "com") {
        Err(Error::Inconclusive { .. }) => {}
        other => panic!("got {other:?}"),
    }
}

#[test]
fn an_empty_response_is_inconclusive() {
    for response in ["", "   \n\n  "] {
        assert!(
            decide(response, "com").is_err(),
            "an empty response is not evidence of anything"
        );
    }
}

#[test]
fn recordless_availability_needs_the_registry_to_opt_in() {
    // `.mc` opts in via `available_when_empty`; `.com` does not.
    let banner = "% NIC test whois server\n";

    let (availability, confidence, rule) = decide(banner, "mc").unwrap();
    assert_eq!(availability, Availability::Available);
    assert_eq!(
        confidence,
        Confidence::Low,
        "a guess must not claim confidence"
    );
    assert_eq!(rule, "recordless");

    assert!(
        decide(banner, "com").is_err(),
        "silence from a registry that does not answer this way proves nothing"
    );
}

#[test]
fn a_report_shows_every_rules_opinion() {
    let tld = Tld::parse("com").unwrap();
    let registry = test_registry().get(&tld).unwrap();
    let evidence = Evidence::new(
        COM_REGISTERED_THIN,
        ResponseKind::WhoisText,
        &tld,
        Some(registry.as_ref()),
    );

    let report = DetectionEngine::standard().report(&evidence);

    assert_eq!(report.judgements.len(), 9);
    assert!(report.outcome.is_ok());
    assert!(report.response_len > 0);
    assert!(!report.preview.is_empty());

    let rendered = report.to_string();
    assert!(rendered.contains("registered"), "{rendered}");
    assert!(rendered.contains("abstained"), "{rendered}");
}

#[test]
fn every_fixture_produces_a_definite_outcome() {
    // Nothing in the corpus should land in "no rule had an opinion" territory
    // unnoticed: either a verdict, or a named reason there is none.
    let corpus: &[(&str, &str, &str)] = &[
        ("com available", COM_AVAILABLE, "com"),
        ("co.uk available", CO_UK_AVAILABLE, "co.uk"),
        ("jp available", JP_AVAILABLE, "jp"),
        ("de available", DE_AVAILABLE, "de"),
        ("rdap available", RDAP_AVAILABLE, "com"),
        ("com registered", COM_REGISTERED_THIN, "com"),
        ("registrar thick", REGISTRAR_THICK, "com"),
        ("co.uk registered", CO_UK_REGISTERED, "co.uk"),
        ("de registered", DE_REGISTERED, "de"),
        ("fi registered", FI_REGISTERED, "fi"),
        ("ru registered", RU_REGISTERED, "ru"),
        ("rdap registered", RDAP_REGISTERED, "com"),
        ("rate limited", RATE_LIMITED, "com"),
        ("wrong server", WRONG_SERVER_RIR, "com"),
        ("port retired", PORT_RETIRED, "com"),
        ("reserved", RESERVED, "com"),
        ("blocked", BLOCKED, "com"),
    ];

    for (label, response, tld) in corpus {
        match decide(response, tld) {
            Ok(_) => {}
            Err(Error::Inconclusive { .. }) => {
                panic!("{label}: no rule recognised a fixture that should be classifiable")
            }
            Err(_) => {}
        }
    }
}
