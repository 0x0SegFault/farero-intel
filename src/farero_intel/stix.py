# SPDX-License-Identifier: EUPL-1.2
"""IOC bundle -> STIX 2.1 bundle that farero-detect scripts/import_stix.py reads.

By default only exact indicators become STIX indicators: the APK SHA-256 and the signing
certificate SHA-256. A package name or a host becomes an indicator only when the analyst
asks (--package, --host, --all-hosts), because a fake app often uses the package name of a
real app, and an app calls many hosts that are not bad.
"""
from __future__ import annotations

import uuid

from .analyze import NAMESPACE

PATTERNS = {
    "file-sha256": "[file:hashes.'SHA-256' = '{v}']",
    "cert-sha256": "[x509-certificate:hashes.'SHA-256' = '{v}']",
    "package": "[app:id = '{v}']",
    "domain-name": "[domain-name:value = '{v}']",
    "ipv4-addr": "[ipv4-addr:value = '{v}']",
    "ipv6-addr": "[ipv6-addr:value = '{v}']",
}
EXACT = {"file-sha256", "cert-sha256"}


def _id(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, kind + '|' + value)}"


def to_stix(bundle: dict, family: str | None = None, package: bool = False,
            hosts: set[str] | None = None, all_hosts: bool = False) -> dict:
    created = bundle["created"]
    if created.endswith("Z") and "." not in created:
        created = created[:-1] + ".000Z"
    name = family or bundle["identity"].get("package") or bundle["sample"]["sha256"][:12]
    malware = {
        "type": "malware", "spec_version": "2.1", "id": _id("malware", "sample|" + bundle["sample"]["sha256"]),
        "created": created, "modified": created, "name": name, "is_family": False,
        "description": f"Android app {bundle['identity'].get('package')} (static analysis by farero-intel)",
        "x_farero_analysis_id": bundle["analysis_id"],
        "x_farero_attack": bundle.get("attack", []),
    }
    objects = [malware]
    hosts = {h.lower() for h in (hosts or set())}
    for ioc in bundle["iocs"]:
        t, v = ioc["type"], ioc["value"]
        if t not in PATTERNS or "'" in v or "\\" in v:
            continue
        take = t in EXACT or (t == "package" and package) or \
            (t in ("domain-name", "ipv4-addr", "ipv6-addr") and (all_hosts or v in hosts))
        if not take:
            continue
        ind = {
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{ioc['id']}",
            "created": created, "modified": created, "valid_from": created,
            "name": f"{name}: {t} {v}", "pattern": PATTERNS[t].format(v=v), "pattern_type": "stix",
            "indicator_types": ["malicious-activity"], "x_farero_role": ioc.get("role"),
        }
        objects.append(ind)
        objects.append({
            "type": "relationship", "spec_version": "2.1", "id": _id("relationship", ind["id"] + "|" + malware["id"]),
            "created": created, "modified": created, "relationship_type": "indicates",
            "source_ref": ind["id"], "target_ref": malware["id"],
        })
    return {"type": "bundle", "id": _id("bundle", bundle["analysis_id"] + "|" + ",".join(sorted(o["id"] for o in objects))),
            "objects": objects}
