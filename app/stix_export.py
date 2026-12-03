"""STIX 2.1 export with the OASIS 'stix2' library (pattern syntax per OASIS examples)."""

from __future__ import annotations

from stix2.v21 import AttackPattern, Bundle, ExternalReference, Indicator, Relationship


def _lit(v: str) -> str:  # STIX string literal escaping
    return v.replace("\\", "\\\\").replace("'", "\\'")


def _pattern(kind: str, value: str) -> str | None:
    if kind == "sha256":
        return f"[file:hashes.'SHA-256' = '{_lit(value)}']"
    if kind == "url":
        return f"[url:value = '{_lit(value)}']"
    if kind == "ip":
        return f"[ipv4-addr:value = '{_lit(value)}']"
    return None  # cmd_fingerprint is internal, not a shareable IOC


def incident_to_stix(incident: dict) -> str:
    objs, aps = [], {}
    for h in incident["rule_hits"]:
        if h["attack_id"] not in aps:
            aps[h["attack_id"]] = AttackPattern(
                name=h["name"],
                external_references=[
                    ExternalReference(
                        source_name="mitre-attack",
                        external_id=h["attack_id"],
                        url="https://attack.mitre.org/techniques/"
                        + h["attack_id"].replace(".", "/")
                        + "/",
                    )
                ],
            )
    objs += list(aps.values())
    for ioc in incident["iocs"]:
        p = _pattern(ioc["kind"], ioc["value"])
        if not p:
            continue
        ind = Indicator(
            name=f"{ioc['kind']}: {ioc['value'][:60]}",
            pattern=p,
            pattern_type="stix",
            indicator_types=["malicious-activity"],
            description=(
                f"Observed by ThreatLens honeypot, incident {incident['id']}. "
                f"Analyst decision: {incident.get('review', 'pending')}."
            ),
        )
        objs.append(ind)
        for ap in aps.values():
            objs.append(Relationship(ind, "indicates", ap))
    return Bundle(objects=objs).serialize(pretty=True)
