//! Recorded registry responses, and the wiring to replay them.
//!
//! Every fixture is real text from a real server, edited only to replace registrant
//! details with obvious placeholders. Synthetic fixtures would test the parser against
//! this crate's own idea of what a record looks like, which is the one thing worth
//! not assuming.

#![allow(dead_code)]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use monovm_whois::error::{Error, Result};
use monovm_whois::registry::{Endpoint, JsonRegistry};
use monovm_whois::transport::{Query, RawResponse, ResponseKind, Transport};
use monovm_whois::WhoisClient;

// ---------------------------------------------------------------- available

/// Verisign, `.com`, unregistered.
pub const COM_AVAILABLE: &str = "\
No match for \"THIS-NAME-IS-NOT-REGISTERED-12345.COM\".
>>> Last update of whois database: 2026-08-05T12:00:00Z <<<

NOTICE: The expiration date displayed in this record is the date the
registrar's sponsorship of the domain name registration in the registry is
currently set to expire.

TERMS OF USE: You are not authorized to access or query our WHOIS database
through the use of electronic processes that are high-volume and automated.
";

/// Nominet, `.co.uk`, unregistered. Prose, and the word Registrar in it.
pub const CO_UK_AVAILABLE: &str = "\
    No match for \"this-name-is-not-registered-12345.co.uk\".

    This domain name has not been registered.

    WHOIS lookup made at 12:00:00 05-Aug-2026

--
This WHOIS information is provided for free by Nominet UK, the central registry
for .uk domain names. You may now contact a Registrar to register this domain
name. This information is provided on an 'as is' basis.
";

/// JPRS, `.jp`, unregistered. The double exclamation is JPRS-specific.
pub const JP_AVAILABLE: &str = "\
No match!! / nothere.jp

/以下のとおり、ドメイン名は登録されていません。
";

/// DENIC, `.de`, unregistered.
pub const DE_AVAILABLE: &str = "\
% Restricted rights.
Domain: nichtregistriert-12345.de
Status: free
";

/// AFNIC, `.fr`, unregistered. The verdict is inside a comment.
pub const FR_AVAILABLE: &str = "\
%%
%% This is the AFNIC Whois server.
%%
%% complete date format: YYYY-MM-DDThh:mm:ssZ
%%
%% Rights restricted by copyright.
%%

%% NOT FOUND

>>> Last update of WHOIS database: 2026-08-06T06:13:08Z <<<
";

/// IRNIC, `.ir`, unregistered.
///
/// Two traps in one response: the verdict is in a comment, and the banner advertises
/// the registry's web lookup with the word "Available".
pub const IR_AVAILABLE: &str = "\
% This is the IRNIC Whois server v2.0.0.
% Available on web at http://whois.nic.ir/
% Find the terms and conditions of use on http://www.nic.ir/
%
% This server uses UTF-8 as the encoding for requests and responses.

% NOTE: This output has been filtered.

% Information related to 'notregistered-12345.ir'

%ERROR:101: no entries found
%
% No entries found in the selected source(s).
";

/// NIC.AT, `.at`, unregistered. Fourteen lines of copyright, then the answer — in a
/// comment, at the very bottom.
pub const AT_AVAILABLE: &str = "\
% Copyright (c)2026 by NIC.AT (1)
%
% Restricted rights.
%
% Except  for  agreed Internet  operational  purposes, no  part  of this
% information  may  be reproduced,  stored  in  a  retrieval  system, or
% transmitted, in  any  form  or by  any means,  electronic, mechanical,
% recording, or otherwise, without prior  permission of NIC.AT on behalf
% of itself and/or the copyright  holders.  Any use of this  material to
% target advertising  or similar activities is explicitly  forbidden and
% can be prosecuted.
%
% nothing found
";

/// SWITCH, `.ch`, unregistered. The entire response, on port 4343.
pub const CH_AVAILABLE: &str = "1: This domain name can be registered.";

/// auDA, `.com.au`, unregistered. The entire response is one word.
pub const COM_AU_AVAILABLE: &str = "Available";

/// JPRS, `.jp`, whose banner lists every regional IP registry's WHOIS host.
///
/// Not an availability fixture — a *wrong-server* fixture. Matching an ARIN or APNIC
/// mention anywhere in a response made every `.jp` lookup conclude it had reached an
/// IP registry rather than JPRS.
pub const JP_BANNER_MENTIONS_RIRS: &str = "\
[ JPRS database provides information on network administration. ]

Domain Information:
a. [Domain Name]                EXAMPLE.JP
g. [Organization]               Example Organisation
[Registered Date]               2001/01/01
[Expires on]                    2027/01/31

For more information, see https://jprs.jp/about/dom-search/jprs-whois/
Reference: WHOIS servers for IP addresses
   - JPNIC WHOIS(whois.nic.ad.jp)
   - APNIC WHOIS(whois.apnic.net)
   - ARIN WHOIS(whois.arin.net)
   - RIPE WHOIS(whois.ripe.net)
   - LACNIC WHOIS(whois.lacnic.net)
   - AfriNIC WHOIS(whois.afrinic.net)
";

/// An RDAP 404: the protocol saying outright that a domain does not exist.
pub const RDAP_AVAILABLE: &str = r#"{
  "errorCode": 404,
  "title": "Not Found",
  "description": ["The domain object does not exist"],
  "rdapConformance": ["rdap_level_0"]
}"#;

// --------------------------------------------------------------- registered

/// Verisign, `.com`, registered — thin, with a referral to the registrar.
pub const COM_REGISTERED_THIN: &str = "\
   Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.example-registrar.test
   Registrar URL: http://www.example-registrar.test
   Updated Date: 2026-08-14T07:01:44Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2027-08-13T04:00:00Z
   Registrar: Example Registrar, LLC
   Registrar IANA ID: 376
   Registrar Abuse Contact Email: abuse@example-registrar.test
   Registrar Abuse Contact Phone: +1.5555555555
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Name Server: A.IANA-SERVERS.NET
   Name Server: B.IANA-SERVERS.NET
   DNSSEC: signedDelegation
>>> Last update of whois database: 2026-08-05T12:00:00Z <<<
";

/// The registrar's own answer for the same name: contacts the registry does not hold.
pub const REGISTRAR_THICK: &str = "\
Domain Name: EXAMPLE.COM
Registrar: Example Registrar, LLC
Registrant Name: REDACTED FOR PRIVACY
Registrant Organization: Example Organisation
Registrant Street: REDACTED FOR PRIVACY
Registrant City: REDACTED FOR PRIVACY
Registrant State/Province: CA
Registrant Postal Code: REDACTED FOR PRIVACY
Registrant Country: US
Registrant Email: https://example-registrar.test/contact/example.com
Admin Name: REDACTED FOR PRIVACY
Tech Name: REDACTED FOR PRIVACY
Expiry Date: 2027-08-13T04:00:00Z
";

/// Nominet, `.co.uk`, registered. Values on the line *after* the key.
pub const CO_UK_REGISTERED: &str = "\
    Domain name:
        example.co.uk

    Registrant:
        Example Organisation

    Registrant type:
        UK Limited Company, (Company number: 01234567)

    Registrar:
        Example Registrar Ltd [Tag = EXAMPLE]
        URL: https://example-registrar.test

    Relevant dates:
        Registered on: 01-Jan-2001
        Expiry date:  01-Jan-2027
        Last updated:  05-Aug-2026

    Registration status:
        Registered until expiry date.

    Name servers:
        ns1.example.co.uk
        ns2.example.co.uk

    WHOIS lookup made at 12:00:00 05-Aug-2026
";

/// DENIC, `.de`, registered. `connect` is DENIC's word for it.
pub const DE_REGISTERED: &str = "\
% Restricted rights.
Domain: beispiel.de
Status: connect
Changed: 2026-08-05T12:00:00+02:00
";

/// Traficom, `.fi`, registered. Keys padded out with dots.
pub const FI_REGISTERED: &str = "\
domain.............: example.fi
status.............: Registered
created............: 1.1.2001 00:00:00
expires............: 1.1.2027 00:00:00
available..........: 1.2.2027
modified...........: 5.8.2026 12:00:00
holder name........: Example Organisation
holder country.....: FI
nserver............: ns1.example.fi
nserver............: ns2.example.fi
dnssec.............: no
";

/// TCI, `.ru`, registered. `paid-till` rather than an expiry date.
pub const RU_REGISTERED: &str = "\
% TCI Whois Service
domain:        EXAMPLE.RU
nserver:       ns1.example.ru.
nserver:       ns2.example.ru. 192.0.2.1
state:         REGISTERED, DELEGATED, VERIFIED
org:           Example Organisation
registrar:     EXAMPLE-RU
admin-contact: https://example-registrar.test/contact
created:       2001-01-01T00:00:00Z
paid-till:     2027-01-01T00:00:00Z
free-date:     2027-02-01
source:        TCI
";

/// An RDAP domain object, with a nested abuse contact.
pub const RDAP_REGISTERED: &str = r#"{
  "objectClassName": "domain",
  "handle": "2336799_DOMAIN_COM-VRSN",
  "ldhName": "EXAMPLE.COM",
  "status": ["client delete prohibited", "client transfer prohibited"],
  "events": [
    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
    {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:44Z"}
  ],
  "nameservers": [
    {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
    {"objectClassName": "nameserver", "ldhName": "B.IANA-SERVERS.NET"}
  ],
  "secureDNS": {"delegationSigned": true},
  "entities": [{
    "objectClassName": "entity",
    "handle": "376",
    "roles": ["registrar"],
    "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
    "vcardArray": ["vcard", [
      ["version", {}, "text", "4.0"],
      ["fn", {}, "text", "Example Registrar, LLC"]
    ]],
    "entities": [{
      "objectClassName": "entity",
      "roles": ["abuse"],
      "vcardArray": ["vcard", [
        ["version", {}, "text", "4.0"],
        ["fn", {}, "text", "Abuse Desk"],
        ["email", {}, "text", "abuse@example-registrar.test"],
        ["tel", {}, "uri", "tel:+1.5555555555"]
      ]]
    }]
  }],
  "rdapConformance": ["rdap_level_0", "icann_rdap_response_profile_0"]
}"#;

// ------------------------------------------------------------ not an answer

/// Rate limiting. Reads as availability to a naive implementation.
pub const RATE_LIMITED: &str = "\
%% Too many queries from your IP address.
%% queries limit exceeded. Please try again later.
";

/// A query that reached a regional IP registry through a stale server mapping.
///
/// This one is the whole reason [`monovm_whois::detect::WrongServerRule`] runs first:
/// every availability table in existence matches `no entries found`.
pub const WRONG_SERVER_RIR: &str = "\
% This is the RIPE Database query service.
% The objects are in RPSL format.
%ERROR:101: no entries found
%
% No entries found in source RIPE.
";

/// A registry that retired port 43 in favour of RDAP.
pub const PORT_RETIRED: &str = "\
The WHOIS service has been retired for this TLD.
Queries are now served via RDAP: https://rdap.example.test/
";

/// A registry withholding a reserved name. Neither registered nor available.
pub const RESERVED: &str = "\
Error code: 01044
This domain name has usage restrictions applied. Please contact the registry.
";

/// A blocked client.
pub const BLOCKED: &str = "Requests of this client are not permitted.\n";

// ------------------------------------------------------------------ wiring

/// A transport that answers from a table instead of a socket.
///
/// Deliberately not `monovm_whois::transport::MockTransport`, which lives behind the
/// `mock` feature — these tests should run under a plain `cargo test`. Writing it
/// against the public [`Transport`] trait also proves the extension point works from
/// outside the crate, which is the more useful thing to know.
#[derive(Debug, Clone, Default)]
pub struct ScriptedTransport {
    routes: Vec<(String, String)>,
    fallback: Option<String>,
    log: Arc<Mutex<Vec<Query>>>,
}

impl ScriptedTransport {
    /// Answer per endpoint address; anything unrouted fails to connect.
    pub fn routed(routes: impl IntoIterator<Item = (String, String)>) -> Self {
        ScriptedTransport {
            routes: routes.into_iter().collect(),
            fallback: None,
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Answer every query with the same text.
    pub fn answering(text: &str) -> Self {
        ScriptedTransport {
            routes: Vec::new(),
            fallback: Some(text.to_string()),
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// How many queries were made.
    pub fn call_count(&self) -> usize {
        self.log.lock().expect("test lock poisoned").len()
    }

    /// The endpoint addresses contacted, in order.
    pub fn contacted(&self) -> Vec<String> {
        self.log
            .lock()
            .expect("test lock poisoned")
            .iter()
            .map(|query| query.endpoint.address())
            .collect()
    }

    /// The wire names sent, in order. Proves punycode and IDN handling.
    pub fn wire_names(&self) -> Vec<String> {
        self.log
            .lock()
            .expect("test lock poisoned")
            .iter()
            .map(|query| query.wire_name.clone())
            .collect()
    }
}

impl Transport for ScriptedTransport {
    fn supports(&self, _endpoint: &Endpoint) -> bool {
        true
    }

    fn fetch(&self, query: &Query) -> Result<RawResponse> {
        self.log
            .lock()
            .expect("test lock poisoned")
            .push(query.clone());

        let address = query.endpoint.address();
        let body = self
            .routes
            .iter()
            .find(|(route, _)| *route == address)
            .map(|(_, body)| body.clone())
            .or_else(|| self.fallback.clone());

        match body {
            Some(text) => {
                let kind = if query.endpoint.is_rdap() {
                    ResponseKind::RdapJson
                } else {
                    ResponseKind::WhoisText
                };
                Ok(RawResponse::new(
                    query.endpoint.clone(),
                    kind,
                    text,
                    Duration::from_millis(1),
                ))
            }
            None => Err(Error::Connect {
                server: address,
                source: io::Error::other("no scripted route"),
            }),
        }
    }

    fn name(&self) -> String {
        "scripted".to_string()
    }
}

/// A registry definition covering every suffix the fixtures use.
///
/// Deliberately not the bundled data: a test asserting on `.com` should fail when the
/// *code* changes, not when Verisign moves a host.
pub fn test_registry() -> JsonRegistry {
    JsonRegistry::from_json(
        r#"{"registries":[
            {"tlds":["com","net"],"whois":"whois.verisign.test",
             "rdap":["https://rdap.verisign.test/com/v1/"],
             "available":["No match for"],"thin":true},
            {"tlds":["co.uk","uk"],"whois":"whois.nominet.test","available":["No match for"]},
            {"tlds":["jp"],"whois":"whois.jprs.test","available":["No match!!"]},
            {"tlds":["fr"],"whois":"whois.afnic.test"},
            {"tlds":["ir"],"whois":"whois.irnic.test"},
            {"tlds":["at"],"whois":"whois.nicat.test"},
            {"tlds":["ch"],"whois":"whois.switch.test:4343"},
            {"tlds":["com.au","au"],"whois":"whois.auda.test"},
            {"tlds":["de"],"whois":"whois.denic.test","available":["Status: free"],"idn":"unicode"},
            {"tlds":["fi"],"whois":"whois.traficom.test"},
            {"tlds":["ru"],"whois":"whois.tci.test","available":["No entries found"]},
            {"tlds":["rdaponly"],"rdap":["https://rdap.only.test/"]},
            {"tlds":["mc"],"whois":"whois.nic.test","available_when_empty":true}
        ]}"#,
        "test fixtures",
    )
    .expect("the fixture registry definition is valid")
}

/// A client that answers from a table of `endpoint address → response`.
pub fn client_with(routes: impl IntoIterator<Item = (String, String)>) -> WhoisClient {
    client_over(ScriptedTransport::routed(routes))
}

/// A client that answers every query with the same text.
pub fn client_answering(text: &str) -> WhoisClient {
    client_over(ScriptedTransport::answering(text))
}

/// A client over a transport the caller keeps a handle to, for assertions.
pub fn client_over(transport: ScriptedTransport) -> WhoisClient {
    WhoisClient::builder()
        .registry(test_registry())
        .transport(transport)
        .build()
        .expect("building a client over a scripted transport cannot fail")
}

/// Wrap fixture text as a WHOIS response, for testing a parser directly.
pub fn whois_response(text: &str) -> RawResponse {
    RawResponse::new(
        Endpoint::whois("whois.test"),
        ResponseKind::WhoisText,
        text,
        Duration::from_millis(1),
    )
}

/// Wrap fixture text as an RDAP response.
pub fn rdap_response(json: &str) -> RawResponse {
    RawResponse::new(
        Endpoint::rdap("https://rdap.test/"),
        ResponseKind::RdapJson,
        json,
        Duration::from_millis(1),
    )
}
