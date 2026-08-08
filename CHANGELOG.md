# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-08-05

First release. A ground-up Rust design descended from
[`monovm/whois-php`](https://github.com/monovm/whois-php), sharing its registry data
and going considerably further.

### Added

**Lookups**

- `WhoisClient` and `AsyncWhoisClient`, both cheap to clone and safe to share, so one
  cache and one rate limiter serve a whole process.
- `Checker` and `AsyncChecker` for bulk availability, including the PHP original's
  most useful behaviour: a name given without a suffix is checked under a list of
  popular ones.
- `AsyncWhoisClient::lookup_many`, bounded by a configurable concurrency limit,
  returning results in input order.

**Protocols**

- WHOIS over TCP port 43 (RFC 3912), sync and async.
- RDAP over HTTPS (RFC 7482/9082/9083) with a full typed response model, including
  jCard contact parsing (RFC 7095), used as a fallback when port 43 refuses and
  preferred when asked. RDAP's `404` makes availability a fact rather than an
  inference.
- Referral chasing: a thin registry's pointer to the registrar is followed and both
  records merged, with loop detection and a hop budget.

**Registry data**

- 288 curated registry definitions covering 872 suffixes, converted from the upstream
  PHP list, with WHOIS hosts, per-registry availability wording and behaviour flags.
- A snapshot of IANA's RDAP bootstrap registry (RFC 9224), covering about 1200
  suffixes — over 1600 in total when layered with the curated list.
- `RegistryProvider` implementations for bundled JSON, an arbitrary file, the IANA
  bootstrap format, the `whois.nic.<tld>` naming convention, and any stack of those.
- With `iana-bootstrap`, the live IANA file can be loaded at runtime instead of
  shipping a snapshot that ages.

**Detection**

- A `DetectionEngine` of ordered `AvailabilityRule`s. Every verdict names the rule
  that produced it, why, and a `Confidence` from `Low` to `Definitive`.
- `WhoisClient::explain` reports what every rule made of a response, including the
  ones the winner shadowed.
- Responses that are not answers — rate limiting, a blocked client, a retired port 43
  service, a query that reached the wrong server — produce `Error::Refused` or
  `Error::NoEndpoint` rather than an availability. This is the crate's central
  correctness property, and its regression suite is `tests/detection.rs`.

**Record parsing**

- `WhoisRecord` with typed dates, EPP statuses, name servers, DNSSEC state and
  contacts, plus `extra` for the registry-specific fields it does not recognise.
- A key/value parser handling both layouts registries use, including Nominet's
  value-on-the-next-line format and keys padded out with dots.
- Date parsing across the dialects registries actually emit, refusing ambiguous
  numeric forms such as `03/14/2027` rather than guessing.
- `Contact::is_redacted`, telling GDPR redaction apart from a registry that never
  published contacts.

**Transport policy**

- `RetryTransport` with exponential backoff, applied only to failures worth retrying.
- `ThrottleTransport` pacing queries per host, with reservations that hold under
  concurrency.
- `CachingTransport` over a pluggable `ResponseCache`; bundled `MemoryCache` with TTL
  and LRU eviction, and `NullCache` as the Null Object.
- `MockTransport` behind the `mock` feature, for testing without a network.

**Tooling**

- `monovm-whois` command line tool behind the `cli` feature, with `--record`, `--raw`,
  `--explain`, `--json` and `--list-tlds`. Exit status reflects whether queries were
  *answered*, not what the answers were.

### Notable differences from the PHP original

Each of these is a case where following the original would produce a wrong answer:

- **A non-answer is never availability.** The original classifies rate limiting, a
  blocked client and a retired port 43 service as available, so a throttled registry
  reports its whole zone as free to register.
- **Regional IP registry banners are rejected.** A stale server mapping that sends a
  domain query to RIPE or APNIC gets `%ERROR:101: no entries found` back, which every
  availability pattern in existence matches.
- **`Status: invalid` from DENIC means the name cannot be registered as spelled.** The
  original reads it as availability.
- **Registration fields are matched at the start of a line.** The original counts them
  as substrings anywhere, so the word "Registrar" in a paragraph of Nominet's terms of
  service makes a free domain look taken.
- **A bare `free` and a bare `404` are no longer availability markers.** They match
  "provided for free" in a disclaimer and a street number in an address respectively.
- **"Fewer than two registration fields" is not availability.** The original's
  inference holds for a "no match" response and equally for a legal preamble, a
  truncated read, and every error page ever served. Absence of a record is only read
  as availability for registries that are known to answer that way, opted into per
  registry.
- **Premium and reserved names are distinct from available.** A caller treating them
  as available quotes a price that does not exist.
- **An empty response is an error.** The original treats it as a lookup result.

### Found by surveying live registries

A sweep over 40 popular suffixes turned up cases no amount of reading the PHP source
would have; each is fixed and pinned by a fixture recorded from the real server.

- **Three registries put the verdict inside a comment line.** AFNIC answers
  `%% NOT FOUND`, IRNIC `%ERROR:101: no entries found`, NIC.AT `% nothing found`.
  Comment lines are filtered out of the general rules on purpose — IRNIC's banner reads
  `% Available on web at http://whois.nic.ir/` on *every* response, registered ones
  included — so these are matched against a separate anchored table that cannot match
  advertising copy.
- **JPRS lists every regional IP registry in its `.jp` banner.** Matching
  `whois.arin.net` anywhere in a response made every `.jp` lookup conclude it had
  reached ARIN. Those banners now only count as identification when they appear in the
  first few lines, where a server identifies itself.
- **JPRS and KRNIC bracket their field keys** — `a. [Domain Name]  EXAMPLE.JP`, no colon
  anywhere — so a `.jp` record had no recognisable field on it.
- **`.ch` answers "This domain name can be registered"** and **`.com.au` answers with
  the single word `Available`**; neither wording was in any table.
- **`.com` pointed at `whois.crsnic.net`**, a legacy alias inherited from upstream, now
  the host IANA publishes.
- **`.tr` was missing entirely.** It moved to TRABIS in 2022 and upstream never
  followed.

The survey now answers 35 of 40 suffixes, up from 28, and — the part that matters — got
zero answers wrong in either run. The five that do not answer are reported as errors:
two rate-limited, one refusing connections, and `.za`, for which no server could be
verified from here.

[Unreleased]: https://github.com/monovm/whois-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/monovm/whois-rs/releases/tag/v0.1.0
