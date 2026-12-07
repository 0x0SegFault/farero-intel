# SPDX-License-Identifier: EUPL-1.2
import json
import os
import pathlib
import socket
import subprocess
import sys

import pytest

from builders import apk, axml, cert, dex, manifest
from farero_intel import analyze as an
from farero_intel import axml as ax
from farero_intel import dex as dx
from farero_intel import netguard
from farero_intel.stix import to_stix

NSC = axml(("network-security-config", {}, [("domain-config", {}, [("domain", {"includeSubdomains": True}, [], "cdn.example.net")])]))
DEX = dex(["Lcom/example/spy/Net;", "https://c2.example.org:8443/api/cmd?id=", "wss://ws.example.com/s",
           "http://schemas.android.com/apk/res/android", "203.0.113.9", "192.0.2.10", "8.8.8.8",
           "https://192.168.1.10/x", "not a url"])


@pytest.fixture
def sample(tmp_path):
    c, k = cert()
    p = tmp_path / "s.apk"
    p.write_bytes(apk({"AndroidManifest.xml": manifest(), "classes.dex": DEX, "res/xml/nsc.xml": NSC,
                       "assets/config.json": b'{"u": "https://api.example.net/v1"}', "lib/arm64-v8a/libx.so": b"\x7fELF"}, c))
    return p, c


def test_axml_round_trip():
    root = ax.parse(manifest(launcher=True))
    assert root.tag == "manifest" and root.get("package") == "com.example.spy"
    assert root.get("android:versionCode") == "7"
    assert root.find("application").get("android:label") == "Example"
    assert ax.parse(NSC).find("domain-config/domain").text == "cdn.example.net"


def test_axml_rejects_other_files():
    with pytest.raises(ax.AxmlError):
        ax.parse(b"<manifest/>")


def test_dex_strings():
    s = dx.strings(DEX)
    assert s[1] == "https://c2.example.org:8443/api/cmd?id="
    with pytest.raises(dx.DexError):
        dx.strings(b"PK" + b"\0" * 200)


def test_analyze_finds_identity_powers_signer_and_hosts(sample):
    p, c = sample
    b = an.analyze(str(p))
    assert b["schema"] == an.SCHEMA and b["probed"] is False
    assert b["identity"]["package"] == "com.example.spy" and b["identity"]["targetSdk"] == 34
    sig = b["signals"]
    assert sig["accessibility"] == ["com.example.spy.Spy"]
    assert sig["sms_receiver"] == ["com.example.spy.SmsIn"]
    assert sig["hidden_launcher"] is True
    assert sig["exported_unguarded"] == ["com.example.spy.SmsIn"]
    assert {"T1453", "T1636.004", "T1628.001"} <= set(b["attack"])
    assert b["signing"]["scheme"] == "v2" and b["signing"]["serial"] == "1234"
    from cryptography.hazmat.primitives import hashes
    assert b["signing"]["cert_sha256"] == c.fingerprint(hashes.SHA256()).hex()
    hosts = {i["value"]: i for i in b["iocs"] if i["type"] in ("domain-name", "ipv4-addr")}
    # Hosts in URLs, the network security config and assets; public IP literals. Not XML
    # names, not private or documentation addresses, not class names.
    assert set(hosts) == {"c2.example.org", "ws.example.com", "cdn.example.net", "api.example.net", "8.8.8.8"}
    assert hosts["c2.example.org"]["urls"] == ["https://c2.example.org:8443/api/cmd?id="]
    assert b["coverage"]["level"] == "partial" and "native code not read" in b["coverage"]["reasons"]


def test_stable_ids(sample):
    p, _ = sample
    a, b = an.analyze(str(p)), an.analyze(str(p))
    assert a["analysis_id"] == b["analysis_id"]
    assert [i["id"] for i in a["iocs"]] == [i["id"] for i in b["iocs"]]


def test_v1_signature_fallback(tmp_path):
    c, k = cert()
    p = tmp_path / "v1.apk"
    p.write_bytes(apk({"AndroidManifest.xml": manifest(launcher=True), "classes.dex": dex([])}, c, k, scheme="v1"))
    b = an.analyze(str(p))
    assert b["signing"]["scheme"] == "v1" and "hidden_launcher" not in b["signals"]


def test_not_an_apk(tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(apk({"readme.txt": b"hi"}))
    with pytest.raises(ValueError):
        an.analyze(str(p))


def test_stix_has_only_exact_indicators_by_default(sample):
    p, _ = sample
    b = an.analyze(str(p))
    s = to_stix(b, family="Example RAT")
    pats = sorted(o["pattern"] for o in s["objects"] if o["type"] == "indicator")
    assert len(pats) == 2 and pats[0].startswith("[file:hashes.'SHA-256'") and pats[1].startswith("[x509-certificate:hashes.'SHA-256'")
    mal = [o for o in s["objects"] if o["type"] == "malware"][0]
    assert mal["name"] == "Example RAT"
    rel = [o for o in s["objects"] if o["type"] == "relationship"]
    assert len(rel) == 2 and all(r["relationship_type"] == "indicates" and r["target_ref"] == mal["id"] for r in rel)
    s2 = to_stix(b, package=True, hosts={"c2.example.org"})
    pats2 = {o["pattern"] for o in s2["objects"] if o["type"] == "indicator"}
    assert "[app:id = 'com.example.spy']" in pats2 and "[domain-name:value = 'c2.example.org']" in pats2
    assert len(pats2) == 4


def test_netguard_blocks_the_network():
    code = "from farero_intel import netguard; netguard.block()\nimport socket\n" \
           "try:\n socket.create_connection(('192.0.2.1', 80), timeout=1)\nexcept netguard.NetworkBlocked:\n print('blocked')"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": str(pathlib.Path(__file__).parent.parent / "src")})
    assert out.stdout.strip() == "blocked"


def test_cli(sample, tmp_path):
    p, _ = sample
    env = {**os.environ, "PYTHONPATH": str(pathlib.Path(__file__).parent.parent / "src")}
    out = subprocess.run([sys.executable, "-m", "farero_intel", "analyze", str(p), "-o", str(tmp_path / "b.json"),
                          "--stix", str(tmp_path / "b.stix2"), "--host", "c2.example.org"], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stderr
    assert json.loads((tmp_path / "b.json").read_text())["identity"]["package"] == "com.example.spy"
    assert "3 indicators" in out.stderr


PROBES = os.environ.get("FARERO_PROBE_APKS")


@pytest.mark.skipif(not PROBES, reason="set FARERO_PROBE_APKS to a folder with the probe APKs")
def test_probe_apks():
    apks = sorted(pathlib.Path(PROBES).rglob("*.apk"))
    assert apks
    for a in apks:
        b = an.analyze(str(a))
        assert b["identity"]["package"].startswith("org.example.fareroprobe")
        assert b["signing"]["cert_sha256"]
