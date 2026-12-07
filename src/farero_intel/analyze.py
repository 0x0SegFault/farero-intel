# SPDX-License-Identifier: EUPL-1.2
"""Static analysis of one APK into an IOC bundle (schema farero-intel/ioc-bundle/0.1).

Reads the file only. It never resolves or contacts a host it finds (see netguard.py).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import uuid
import xml.etree.ElementTree as ET
import zipfile

from . import __version__, axml, dex, signing

SCHEMA = "farero-intel/ioc-bundle/0.1"
# Fixed namespace for stable ids: the same value gives the same id in every bundle.
NAMESPACE = uuid.UUID("6f0d6a43-55d4-4b0e-9d8a-3f6a1c2e7b10")

MAX_ENTRY = 64 * 1024 * 1024   # bytes read from one zip entry
MAX_TOTAL = 512 * 1024 * 1024  # bytes read from one APK
MAX_ENTRIES = 20_000

A = "android:"

# Manifest powers -> plain name and ATT&CK for Mobile technique ids.
PERMISSION_SIGNALS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("accessibility", ["T1453"]),
    "android.permission.BIND_DEVICE_ADMIN": ("device_admin", ["T1626.001"]),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": ("notification_listener", ["T1517"]),
    "android.permission.BIND_VPN_SERVICE": ("vpn_service", ["T1638"]),
    "android.permission.BIND_NFC_SERVICE": ("hce_service", []),
}
USES_SIGNALS = {
    "android.permission.QUERY_ALL_PACKAGES": ("query_all_packages", ["T1418"]),
    "android.permission.SYSTEM_ALERT_WINDOW": ("overlay", ["T1417.002"]),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("install_packages", ["T1407"]),
    "android.permission.RECEIVE_SMS": ("receive_sms", ["T1636.004"]),
    "android.permission.READ_SMS": ("read_sms", ["T1636.004"]),
    "android.permission.READ_CALL_LOG": ("read_call_log", ["T1636.002"]),
    "android.permission.READ_CONTACTS": ("read_contacts", ["T1636.003"]),
    "android.permission.RECORD_AUDIO": ("record_audio", ["T1429"]),
    "android.permission.CAMERA": ("camera", ["T1512"]),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("background_location", ["T1430"]),
    "android.permission.PACKAGE_USAGE_STATS": ("usage_stats", ["T1418"]),
}
DANGEROUS = {
    "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_MMS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE",
    "ANSWER_PHONE_CALLS", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "RECORD_AUDIO",
    "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "READ_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "BODY_SENSORS", "PACKAGE_USAGE_STATS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
    "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "READ_CALENDAR",
}
ACTION_SIGNALS = {
    "android.provider.Telephony.SMS_RECEIVED": ("sms_receiver", ["T1636.004"]),
    "android.provider.Telephony.SMS_DELIVER": ("default_sms_app", ["T1636.004"]),
    "android.intent.action.BOOT_COMPLETED": ("starts_at_boot", ["T1624.001"]),
    "android.net.VpnService": ("vpn_service", ["T1638"]),
    "android.nfc.cardemulation.action.HOST_APDU_SERVICE": ("hce_service", []),
    "android.accessibilityservice.AccessibilityService": ("accessibility", ["T1453"]),
    "android.app.action.DEVICE_ADMIN_ENABLED": ("device_admin", ["T1626.001"]),
}

URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::\d{1,5})?[^\s\"'<>\\]*")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
# Hosts that are names in XML or docs, not places an app talks to. Not indicators.
COMMON_HOSTS = {
    "schemas.android.com", "www.w3.org", "w3.org", "xmlpull.org", "www.xmlpull.org",
    "ns.adobe.com", "xml.org", "www.apache.org", "apache.org", "json-schema.org",
    "developer.android.com", "www.example.com", "example.com", "localhost", "xml.apache.org",
    "purl.org", "schemas.xmlsoap.org", "schemas.microsoft.com",
}
TEXT_EXT = (".json", ".xml", ".txt", ".properties", ".js", ".html", ".htm", ".cfg", ".conf", ".yml", ".yaml", ".ini")


def stable_id(kind: str, value: str) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{kind}|{value}"))


def _read_limited(z: zipfile.ZipFile, info: zipfile.ZipInfo, budget: list[int]) -> bytes | None:
    if info.file_size > MAX_ENTRY or info.file_size > budget[0]:
        return None
    with z.open(info) as f:
        data = f.read(MAX_ENTRY + 1)
    if len(data) > MAX_ENTRY:
        return None
    budget[0] -= len(data)
    return data


def manifest_info(root: ET.Element) -> dict:
    app = root.find("application")
    uses = sorted({u.get(A + "name", "") for u in root.iter("uses-permission")} - {""})
    sdk = root.find("uses-sdk")
    signals: dict[str, list[str]] = {}
    attack: set[str] = set()

    def flag(name: str, component: str, techs: list[str]) -> None:
        signals.setdefault(name, [])
        if component and component not in signals[name]:
            signals[name].append(component)
        attack.update(techs)

    for p in uses:
        if p in USES_SIGNALS:
            name, techs = USES_SIGNALS[p]
            flag(name, "", techs)
    launcher = False
    exported_unguarded = []
    pkg = root.get("package", "")
    if app is not None:
        for comp in app:
            cname = comp.get(A + "name", "")
            if cname.startswith("."):
                cname = pkg + cname
            perm = comp.get(A + "permission", "")
            if perm in PERMISSION_SIGNALS:
                name, techs = PERMISSION_SIGNALS[perm]
                flag(name, cname, techs)
            actions = [a.get(A + "name", "") for f in comp.iter("intent-filter") for a in f.iter("action")]
            cats = [c.get(A + "name", "") for f in comp.iter("intent-filter") for c in f.iter("category")]
            for act in actions:
                if act in ACTION_SIGNALS:
                    name, techs = ACTION_SIGNALS[act]
                    flag(name, cname, techs)
            if comp.tag in ("activity", "activity-alias") and "android.intent.action.MAIN" in actions \
                    and "android.intent.category.LAUNCHER" in cats and comp.get(A + "enabled") != "false":
                launcher = True
            exported = comp.get(A + "exported")
            if comp.tag in ("service", "receiver", "provider") and not perm and \
                    (exported == "true" or (exported is None and actions)):
                exported_unguarded.append(cname)
    if not launcher:
        flag("hidden_launcher", "", ["T1628.001"])
    return {
        "identity": {
            "package": pkg,
            "versionName": root.get(A + "versionName"),
            "versionCode": _int(root.get(A + "versionCode")),
            "minSdk": _int(sdk.get(A + "minSdkVersion")) if sdk is not None else None,
            "targetSdk": _int(sdk.get(A + "targetSdkVersion")) if sdk is not None else None,
            "label": app.get(A + "label") if app is not None else None,
        },
        "permissions": uses,
        "signals": {
            **{k: sorted(v) if v else True for k, v in sorted(signals.items())},
            "dangerous_permissions": sorted(p.rsplit(".", 1)[-1] for p in uses if p.rsplit(".", 1)[-1] in DANGEROUS),
            "exported_unguarded": sorted(exported_unguarded),
        },
        "attack": sorted(attack),
    }


def _int(v: str | None) -> int | None:
    try:
        return int(v, 0) if v is not None else None
    except ValueError:
        return None


def hosts_in(text: str) -> list[tuple[str, str]]:
    """(host, url) for each URL in the text."""
    out = []
    for m in URL_RE.finditer(text):
        host = m.group(1).strip("[]").lower().rstrip(".")
        if host:
            out.append((host, m.group(0)))
    return out


def nsc_domains(root: ET.Element) -> list[str]:
    return sorted({(d.text or "").strip().lower() for d in root.iter("domain") if (d.text or "").strip()})


def _kind(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
        return "ipv4-addr" if ip.version == 4 else "ipv6-addr"
    except ValueError:
        return "domain-name"


def analyze(path: str, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    h256, h1 = hashlib.sha256(), hashlib.sha1()  # noqa: S324 (SHA-1 is a name for old feeds)
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h256.update(chunk)
            h1.update(chunk)
            size += len(chunk)
    apk_sha256 = h256.hexdigest()
    coverage_reasons: list[str] = []
    found: dict[str, dict] = {}

    def add_host(host: str, url: str | None, location: str) -> None:
        kind = _kind(host)
        if host in COMMON_HOSTS or (kind == "domain-name" and "." not in host):
            return
        if kind != "domain-name" and not _valid_public_ip(host):
            return  # private, local and documentation addresses are not indicators
        e = found.setdefault(host, {"type": kind, "value": host, "urls": [], "locations": []})
        if url and url not in e["urls"] and len(e["urls"]) < 20:
            e["urls"].append(url)
        if location not in e["locations"]:
            e["locations"].append(location)

    budget = [MAX_TOTAL]
    dex_hashes = []
    info: dict = {}
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError("too many entries in the APK")
        names = {e.filename for e in entries}
        man = z.getinfo("AndroidManifest.xml") if "AndroidManifest.xml" in names else None
        if man is None:
            raise ValueError("no AndroidManifest.xml: not an APK")
        info = manifest_info(axml.parse(_read_limited(z, man, budget) or b""))
        for e in entries:
            n = e.filename
            if n.endswith(".dex") and "/" not in n:
                data = _read_limited(z, e, budget)
                if data is None:
                    coverage_reasons.append(f"{n} too big")
                    continue
                dex_hashes.append({"name": n, "sha256": hashlib.sha256(data).hexdigest()})
                try:
                    for s in dex.strings(data):
                        for host, url in hosts_in(s):
                            add_host(host, url, n)
                        if IPV4_RE.match(s) and _valid_public_ip(s):
                            add_host(s, None, n)
                except dex.DexError:
                    coverage_reasons.append(f"{n} not readable")
            elif n.startswith("res/xml/") and n.endswith(".xml"):
                data = _read_limited(z, e, budget)
                try:
                    root = axml.parse(data or b"")
                except axml.AxmlError:
                    continue
                if root.tag == "network-security-config":
                    for d in nsc_domains(root):
                        add_host(d, None, n)
            elif n.startswith("assets/") and n.lower().endswith(TEXT_EXT):
                data = _read_limited(z, e, budget)
                if data:
                    for host, url in hosts_in(data.decode("utf-8", "replace")):
                        add_host(host, url, n)
            elif n.startswith("assets/") and n.lower().endswith((".dex", ".apk", ".jar")):
                coverage_reasons.append(f"embedded code not read: {n}")
            elif n.startswith("lib/") and n.endswith(".so"):
                if "native code not read" not in coverage_reasons:
                    coverage_reasons.append("native code not read")
    scheme, certs = signing.certificates(path)
    analysis_id = str(uuid.uuid5(NAMESPACE, f"apk|{apk_sha256}"))
    iocs = [
        {"id": stable_id("file-sha256", apk_sha256), "type": "file-sha256", "value": apk_sha256,
         "role": "sample", "provenance": {"location": "file"}},
    ]
    signing_info = None
    if certs:
        signing_info = signing.describe(certs[0]) | {"scheme": scheme}
        iocs.append({"id": stable_id("cert-sha256", signing_info["cert_sha256"]), "type": "cert-sha256",
                     "value": signing_info["cert_sha256"], "role": "signer", "provenance": {"location": scheme}})
    if info["identity"]["package"]:
        iocs.append({"id": stable_id("package", info["identity"]["package"]), "type": "package",
                     "value": info["identity"]["package"], "role": "identity", "provenance": {"location": "AndroidManifest.xml"},
                     "note": "A fake app can use the package name of a real one: check before you use it as an indicator."})
    for host in sorted(found):
        e = found[host]
        iocs.append({"id": stable_id(e["type"], host), "type": e["type"], "value": host, "role": "unknown",
                     "urls": e["urls"], "provenance": {"location": ", ".join(e["locations"])}})
    return {
        "schema": SCHEMA,
        "analysis_id": analysis_id,
        "created": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "tool_versions": {"farero-intel": __version__},
        "coverage": {"level": "partial" if coverage_reasons else "full", "reasons": sorted(set(coverage_reasons)),
                     "not_done": ["resources.arsc strings", "packer detection", "role labels", "family match"]},
        "sample": {"sha256": apk_sha256, "sha1": h1.hexdigest(), "size": size, "dex": dex_hashes},
        "identity": info["identity"],
        "signing": signing_info,
        "permissions": info["permissions"],
        "signals": info["signals"],
        "attack": info["attack"],
        "iocs": iocs,
        "probed": False,
    }


def _valid_public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global
