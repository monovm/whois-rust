#!/usr/bin/env python3
"""Regenerate ``data/registries.json`` from the upstream MonoVM definition list.

The upstream file (``monovm/whois-php``, ``dist.whois.json``) is a flat list of
``{extensions, uri, available, premium}`` objects. This crate needs a richer
shape: a WHOIS host and an RDAP endpoint are two different transports for the
same registry rather than one ``uri`` field, markers are lists, and a few
registries need per-TLD behaviour flags.

Run with any Python 3.8+:

    python data/build_registries.py path/to/dist.whois.json
"""

from __future__ import annotations

import collections
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent

SOCKET_PREFIX = "socket://"

# Registries whose port 43 service answers with a referral to the registrar
# rather than the full record. Following that referral is what turns a thin
# answer into a complete one.
THIN_REGISTRIES = {"com", "net", "jobs", "cc", "tv"}

# Registries that want the Unicode form of an internationalised name over
# port 43. DENIC answers "Status: invalid" for the punycode form of a name it
# resolves fine in Unicode; every other registry we know of is the reverse, so
# punycode stays the default.
UNICODE_QUERY = {"de"}

# Registries that answer an unregistered name with their banner and nothing
# else, leaving the absence of a record as the only available signal.
AVAILABLE_WHEN_EMPTY = {"mc"}

# Hosts the upstream list has left behind, keyed by any extension in the entry.
# Values are the servers IANA currently publishes.
#
# The old names mostly still resolve — `whois.crsnic.net` is an alias for Verisign's
# current server — but pointing at a legacy alias means a lookup breaks on the day the
# registry retires it, and that is not a day anyone gets notice of.
HOST_OVERRIDES = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
}

# Registries the upstream list does not cover at all.
#
# Every entry here was verified by querying the server: the host is the one IANA
# publishes, and the marker is wording that server actually sent for a name known to be
# unregistered. Nothing goes in on the strength of documentation alone — a plausible
# guess that turns out wrong is worse than an honest "no server known for .x".
EXTRA_REGISTRIES = [
    {
        "tlds": ["tr", "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "web.tr"],
        "whois": "whois.trabis.gov.tr",
        "available": ["No match found for"],
        "note": "TRABIS took .tr over from Middle East Technical University in 2022.",
    },
]


def normalise_tld(raw: str) -> str:
    return raw.strip().lstrip(".").lower()


def split_host_port(authority: str) -> tuple[str, int]:
    authority = authority.strip().strip("/")
    if ":" in authority:
        host, _, port = authority.rpartition(":")
        if port.isdigit():
            return host, int(port)
    return authority, 43


def entry_tlds(entry: dict) -> list[str]:
    """Extensions of one upstream entry, deduped, order preserved.

    Upstream repeats a few extensions inside a single entry (".ne.kr" appears
    twice in the ``.kr`` record).
    """
    return list(
        dict.fromkeys(
            tld
            for tld in (
                normalise_tld(part) for part in entry.get("extensions", "").split(",")
            )
            if tld
        )
    )


def convert(upstream: list[dict]) -> dict:
    registries: list[dict] = []
    overridden: list[tuple[str, str, str]] = []
    added: list[tuple[str, int]] = []

    # Upstream carries a handful of TLDs defined by two different entries
    # (".co.id" under both the Indonesian and a generic record). The PHP loader
    # builds a dictionary keyed by extension, so the last definition silently
    # wins; keep that resolution but surface it instead of hiding it.
    owner: dict[str, int] = {}
    conflicts: list[tuple[str, int, int]] = []
    for index, entry in enumerate(upstream):
        for tld in entry_tlds(entry):
            if tld in owner:
                conflicts.append((tld, owner[tld], index))
            owner[tld] = index

    for index, entry in enumerate(upstream):
        tlds = [tld for tld in entry_tlds(entry) if owner[tld] == index]
        if not tlds:
            continue

        record: dict = {"tlds": tlds}

        uri = (entry.get("uri") or "").strip()
        if uri.startswith(SOCKET_PREFIX):
            host, port = split_host_port(uri[len(SOCKET_PREFIX) :])
            override = next((HOST_OVERRIDES[tld] for tld in tlds if tld in HOST_OVERRIDES), None)
            if override and override != host:
                overridden.append((tlds[0], host, override))
                host = override
            record["whois"] = host if port == 43 else f"{host}:{port}"
        elif uri:
            record["rdap"] = [uri]

        available = (entry.get("available") or "").strip()
        if available:
            record["available"] = [available]

        premium = (entry.get("premium") or "").strip()
        if premium:
            record["premium"] = [premium]

        if any(tld in THIN_REGISTRIES for tld in tlds):
            record["thin"] = True
        if any(tld in UNICODE_QUERY for tld in tlds):
            record["idn"] = "unicode"
        if entry.get("available_when_empty") or any(
            tld in AVAILABLE_WHEN_EMPTY for tld in tlds
        ):
            record["available_when_empty"] = True

        note = (entry.get("comment") or "").strip()
        if note:
            record["note"] = note

        registries.append(record)

    # Added after the upstream pass so a later upstream entry cannot silently shadow a
    # verified addition.
    claimed = {tld for record in registries for tld in record["tlds"]}
    for extra in EXTRA_REGISTRIES:
        fresh = [tld for tld in extra["tlds"] if tld not in claimed]
        if not fresh:
            continue
        registries.append({**extra, "tlds": fresh})
        claimed.update(fresh)
        added.append((fresh[0], len(fresh)))

    registries.sort(key=lambda record: record["tlds"][0])
    return {
        "schema": 1,
        "registries": registries,
        "_conflicts": conflicts,
        "_overridden": overridden,
        "_added": added,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2

    upstream = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    converted = convert(upstream)

    conflicts = converted.pop("_conflicts")
    for tld, first, second in conflicts:
        print(f"  note: {tld!r} defined by entries {first} and {second}; {second} wins")

    for tld, old, new in converted.pop("_overridden"):
        print(f"  host: .{tld} {old} -> {new} (upstream value is a legacy alias)")

    for tld, count in converted.pop("_added"):
        print(f"  added: .{tld} and {count - 1} sibling suffixes (absent upstream)")

    out = HERE / "registries.json"
    out.write_text(
        json.dumps(converted, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )

    transports = collections.Counter(
        "rdap" if "rdap" in record else "whois" if "whois" in record else "none"
        for record in converted["registries"]
    )
    tlds = sum(len(record["tlds"]) for record in converted["registries"])
    print(f"wrote {out} — {len(converted['registries'])} registries, {tlds} tlds")
    print(f"  transports: {dict(transports)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
