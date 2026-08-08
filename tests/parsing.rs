//! Record parsing against recorded registry responses.
//!
//! The value of real fixtures is that they contain the layouts nobody would invent:
//! Nominet putting values on the next line, Traficom padding keys with dots, TCI
//! writing `paid-till` instead of an expiry date, and glue addresses sharing a line
//! with the host name they belong to.

#![cfg(feature = "parser")]

mod fixtures;

use fixtures::*;
use monovm_whois::parser::{CompositeParser, RecordParser, WhoisRecord};

fn parse_whois(text: &str) -> WhoisRecord {
    CompositeParser::standard()
        .parse(&whois_response(text))
        .expect("a WHOIS text response is always parseable")
}

fn year(date: Option<chrono::DateTime<chrono::Utc>>) -> Option<String> {
    date.map(|when| when.format("%Y-%m-%d").to_string())
}

#[test]
fn parses_a_thin_gtld_record() {
    let record = parse_whois(COM_REGISTERED_THIN);

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "example.com");
    assert_eq!(record.registrar.as_deref(), Some("Example Registrar, LLC"));
    assert_eq!(record.registrar_iana_id.as_deref(), Some("376"));
    assert_eq!(
        record.registrar_whois_server.as_deref(),
        Some("whois.example-registrar.test")
    );
    assert_eq!(
        record.abuse_contact_email.as_deref(),
        Some("abuse@example-registrar.test")
    );
    assert_eq!(year(record.created).as_deref(), Some("1995-08-14"));
    assert_eq!(year(record.expires).as_deref(), Some("2027-08-13"));
    assert_eq!(record.dnssec, Some(true));
    assert_eq!(
        record.name_servers,
        ["a.iana-servers.net", "b.iana-servers.net"]
    );
    assert!(record.is_transfer_locked());
    assert!(!record.is_pending_delete());
}

#[test]
fn parses_nominets_value_on_the_next_line_layout() {
    let record = parse_whois(CO_UK_REGISTERED);

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "example.co.uk");
    assert_eq!(
        record.registrar.as_deref(),
        Some("Example Registrar Ltd [Tag = EXAMPLE]")
    );
    assert_eq!(year(record.created).as_deref(), Some("2001-01-01"));
    assert_eq!(year(record.expires).as_deref(), Some("2027-01-01"));
    assert_eq!(
        record.name_servers,
        ["ns1.example.co.uk", "ns2.example.co.uk"]
    );
    assert_eq!(
        record.registrant.as_ref().unwrap().name.as_deref(),
        Some("Example Organisation")
    );
}

#[test]
fn parses_padded_keys() {
    let record = parse_whois(FI_REGISTERED);

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "example.fi");
    assert_eq!(record.statuses, ["registered"]);
    assert_eq!(year(record.created).as_deref(), Some("2001-01-01"));
    assert_eq!(year(record.expires).as_deref(), Some("2027-01-01"));
    assert_eq!(record.name_servers, ["ns1.example.fi", "ns2.example.fi"]);
    assert_eq!(record.dnssec, Some(false));
    assert_eq!(
        record.registrant.as_ref().unwrap().name.as_deref(),
        Some("Example Organisation")
    );
    assert_eq!(
        record.registrant.as_ref().unwrap().country.as_deref(),
        Some("FI")
    );
}

#[test]
fn parses_paid_till_as_an_expiry_date() {
    let record = parse_whois(RU_REGISTERED);

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "example.ru");
    assert_eq!(year(record.expires).as_deref(), Some("2027-01-01"));
    assert_eq!(year(record.created).as_deref(), Some("2001-01-01"));
    assert_eq!(record.registrar.as_deref(), Some("EXAMPLE-RU"));
    assert_eq!(
        record.name_servers,
        ["ns1.example.ru", "ns2.example.ru"],
        "the glue address on the nserver line is not a host name"
    );
}

#[test]
fn parses_denics_minimal_record() {
    let record = parse_whois(DE_REGISTERED);

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "beispiel.de");
    assert_eq!(record.statuses, ["connect"]);
    assert_eq!(year(record.updated).as_deref(), Some("2026-08-05"));
}

#[cfg(feature = "rdap")]
#[test]
fn parses_an_rdap_domain_object() {
    let record = CompositeParser::standard()
        .parse(&rdap_response(RDAP_REGISTERED))
        .unwrap();

    assert_eq!(record.domain.as_ref().unwrap().as_ascii(), "example.com");
    assert_eq!(record.registrar.as_deref(), Some("Example Registrar, LLC"));
    assert_eq!(record.registrar_iana_id.as_deref(), Some("376"));
    assert_eq!(
        record.abuse_contact_email.as_deref(),
        Some("abuse@example-registrar.test")
    );
    assert_eq!(record.abuse_contact_phone.as_deref(), Some("+1.5555555555"));
    assert_eq!(year(record.created).as_deref(), Some("1995-08-14"));
    assert_eq!(year(record.expires).as_deref(), Some("2027-08-13"));
    assert_eq!(record.dnssec, Some(true));
    assert!(record.is_transfer_locked());
}

#[cfg(feature = "rdap")]
#[test]
fn whois_and_rdap_agree_on_the_same_registration() {
    let from_text = parse_whois(COM_REGISTERED_THIN);
    let from_json = CompositeParser::standard()
        .parse(&rdap_response(RDAP_REGISTERED))
        .unwrap();

    // The point of mapping both protocols onto one type: a caller should not have to
    // care which answered.
    assert_eq!(from_text.domain, from_json.domain);
    assert_eq!(from_text.registrar, from_json.registrar);
    assert_eq!(from_text.registrar_iana_id, from_json.registrar_iana_id);
    assert_eq!(from_text.created, from_json.created);
    assert_eq!(from_text.expires, from_json.expires);
    assert_eq!(from_text.dnssec, from_json.dnssec);
    assert_eq!(from_text.name_servers, from_json.name_servers);
    assert_eq!(
        from_text.is_transfer_locked(),
        from_json.is_transfer_locked()
    );
}

#[test]
fn a_thin_record_and_its_referral_merge_into_one() {
    let merged = CompositeParser::standard()
        .parse_all(&[
            whois_response(COM_REGISTERED_THIN),
            whois_response(REGISTRAR_THICK),
        ])
        .unwrap();

    // From the registry.
    assert_eq!(merged.registrar_iana_id.as_deref(), Some("376"));
    assert_eq!(
        year(merged.expires).as_deref(),
        Some("2027-08-13"),
        "the registry's date is authoritative and must survive the merge"
    );
    // From the registrar.
    let registrant = merged.registrant.as_ref().unwrap();
    assert_eq!(
        registrant.organization.as_deref(),
        Some("Example Organisation")
    );
    assert_eq!(registrant.country.as_deref(), Some("US"));
    assert!(registrant.is_redacted());
}

#[test]
fn availability_responses_carry_no_registration_data() {
    // Not "parse to nothing": DENIC names the domain it is answering about even when
    // that domain is free, and `Status: free` is a real field. What must be absent is
    // anything that only a *registration* has.
    for (label, response) in [
        ("com", COM_AVAILABLE),
        ("co.uk", CO_UK_AVAILABLE),
        ("jp", JP_AVAILABLE),
        ("de", DE_AVAILABLE),
    ] {
        let record = parse_whois(response);

        assert!(record.registrar.is_none(), "{label}: {record:?}");
        assert!(record.created.is_none(), "{label}: {record:?}");
        assert!(record.expires.is_none(), "{label}: {record:?}");
        assert!(record.name_servers.is_empty(), "{label}: {record:?}");
        assert!(record.registrant.is_none(), "{label}: {record:?}");
        assert!(!record.is_transfer_locked(), "{label}: {record:?}");
    }

    // The three that publish nothing at all really do parse to nothing.
    for (label, response) in [
        ("com", COM_AVAILABLE),
        ("co.uk", CO_UK_AVAILABLE),
        ("jp", JP_AVAILABLE),
    ] {
        let record = parse_whois(response);
        assert!(record.is_empty(), "{label}: {record:?}");
    }
}

#[test]
fn non_answers_parse_to_nothing() {
    for (label, response) in [
        ("rate limited", RATE_LIMITED),
        ("wrong server", WRONG_SERVER_RIR),
        ("port retired", PORT_RETIRED),
        ("blocked", BLOCKED),
    ] {
        let record = parse_whois(response);
        assert!(
            record.domain.is_none() && record.registrar.is_none(),
            "{label}: a non-answer produced registration data: {record:?}"
        );
    }
}

#[test]
fn a_disclaimer_is_not_parsed_into_fields() {
    // The Verisign availability response has three paragraphs of legal text with
    // colons in them. None of it is a field.
    let record = parse_whois(COM_AVAILABLE);
    assert!(
        record.extra.len() <= 2,
        "prose was parsed as fields: {:?}",
        record.extra
    );
}

#[test]
fn unrecognised_registry_fields_are_kept_not_dropped() {
    let record = parse_whois(CO_UK_REGISTERED);

    // Nominet publishes fields this crate has no typed home for; losing them would be
    // worse than not understanding them.
    assert!(
        record.extra_field("registrant type").is_some(),
        "extra fields: {:?}",
        record.extra
    );
}

#[test]
fn records_round_trip_through_json() {
    for response in [
        COM_REGISTERED_THIN,
        CO_UK_REGISTERED,
        FI_REGISTERED,
        RU_REGISTERED,
    ] {
        let record = parse_whois(response);
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(
            serde_json::from_str::<WhoisRecord>(&json).unwrap(),
            record,
            "a record did not survive a JSON round trip"
        );
    }
}
