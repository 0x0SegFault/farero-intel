# SPDX-License-Identifier: EUPL-1.2
"""Builds small APKs for the tests: binary manifest, dex string table, signing block.
Written from the format specs, so the tests do not trust the readers they check."""
from __future__ import annotations

import datetime as dt
import io
import struct
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _pool(strings: list[str]) -> bytes:
    data = b""
    offs = []
    for s in strings:
        offs.append(len(data))
        enc = s.encode("utf-16-le")
        data += struct.pack("<H", len(enc) // 2) + enc + b"\x00\x00"
    data += b"\x00" * (-len(data) % 4)
    head = 28 + 4 * len(strings)
    return struct.pack("<HHIIIIII", 1, 28, head + len(data), len(strings), 0, 0, head, 0) + \
        struct.pack(f"<{len(strings)}I", *offs) + data


def axml(tree: tuple) -> bytes:
    """tree = (tag, {attr: value}, [children], text). "android:x" attributes use the android ns."""
    strings: list[str] = [ANDROID_NS]

    def s(x: str) -> int:
        if x not in strings:
            strings.append(x)
        return strings.index(x)

    body = b""

    def walk(node: tuple) -> None:
        nonlocal body
        tag, attrs, children, text = (list(node) + [None] * 4)[:4]
        attrs = attrs or {}
        packed = b""
        for k, v in attrs.items():
            ns = 0 if k.startswith("android:") else 0xFFFFFFFF
            name = s(k.split(":", 1)[1] if k.startswith("android:") else k)
            if isinstance(v, bool):
                packed += struct.pack("<IIIHBBI", ns, name, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF if v else 0)
            elif isinstance(v, int):
                packed += struct.pack("<IIIHBBI", ns, name, 0xFFFFFFFF, 8, 0, 0x10, v)
            else:
                i = s(v)
                packed += struct.pack("<IIIHBBI", ns, name, i, 8, 0, 0x03, i)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, s(tag), 20, 20, len(attrs), 0, 0, 0)
        body += struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(packed), 1, 0xFFFFFFFF) + ext + packed
        if text:
            i = s(text)
            body += struct.pack("<HHIIII", 0x0104, 16, 28, 1, 0xFFFFFFFF, i) + struct.pack("<HBBI", 8, 0, 3, i)
        for c in children or []:
            walk(c)
        body += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, s(tag))

    walk(tree)
    pool = _pool(strings)
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(body)) + pool + body


def dex(strings: list[str]) -> bytes:
    head = bytearray(0x70)
    head[0:8] = b"dex\n035\x00"
    ids_off = 0x70
    data_off = ids_off + 4 * len(strings)
    ids, data = b"", b""
    for st in strings:
        ids += struct.pack("<I", data_off + len(data))
        enc = st.encode("utf-8")
        n = len(st)
        uleb = b""
        while True:
            b = n & 0x7F
            n >>= 7
            uleb += bytes([b | (0x80 if n else 0)])
            if not n:
                break
        data += uleb + enc + b"\x00"
    struct.pack_into("<II", head, 56, len(strings), ids_off)
    return bytes(head) + ids + data


def cert() -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Signer")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(0x1234).not_valid_before(now).not_valid_after(now + dt.timedelta(days=9000))
         .sign(key, hashes.SHA256()))
    return c, key


def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def _signing_block(cert_der: bytes, pid: int = 0x7109871A) -> bytes:
    signed_data = _lp(b"") + _lp(_lp(cert_der)) + _lp(b"")
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    value = _lp(_lp(signer))
    pair = struct.pack("<QI", 4 + len(value), pid) + value
    size = len(pair) + 8 + 16
    return struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"


def apk(files: dict[str, bytes], signer: x509.Certificate | None = None, key=None, scheme: str = "v2") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
        if signer is not None and scheme == "v1":
            sig = pkcs7.PKCS7SignatureBuilder().set_data(b"manifest").add_signer(signer, key, hashes.SHA256()) \
                .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
            z.writestr("META-INF/CERT.EC", sig)
    data = buf.getvalue()
    if signer is None or scheme == "v1":
        return data
    block = _signing_block(signer.public_bytes(serialization.Encoding.DER))
    eocd = data.rfind(b"PK\x05\x06")
    (cd,) = struct.unpack_from("<I", data, eocd + 16)
    out = bytearray(data[:cd] + block + data[cd:])
    struct.pack_into("<I", out, eocd + len(block) + 16, cd + len(block))
    return bytes(out)


def manifest(package="com.example.spy", launcher=False, extra_components=()) -> bytes:
    comps = [
        ("service", {"android:name": ".Spy", "android:permission": "android.permission.BIND_ACCESSIBILITY_SERVICE",
                     "android:exported": True},
         [("intent-filter", {}, [("action", {"android:name": "android.accessibilityservice.AccessibilityService"})])]),
        ("receiver", {"android:name": ".SmsIn", "android:exported": True},
         [("intent-filter", {}, [("action", {"android:name": "android.provider.Telephony.SMS_RECEIVED"})])]),
        ("activity", {"android:name": ".Main", "android:exported": True},
         [("intent-filter", {}, [("action", {"android:name": "android.intent.action.MAIN"}),
                                  ("category", {"android:name": "android.intent.category.LAUNCHER" if launcher else "android.intent.category.DEFAULT"})])]),
        *extra_components,
    ]
    return axml(("manifest", {"package": package, "android:versionCode": 7, "android:versionName": "1.2"}, [
        ("uses-sdk", {"android:minSdkVersion": 26, "android:targetSdkVersion": 34}),
        ("uses-permission", {"android:name": "android.permission.RECEIVE_SMS"}),
        ("uses-permission", {"android:name": "android.permission.RECORD_AUDIO"}),
        ("uses-permission", {"android:name": "android.permission.INTERNET"}),
        ("application", {"android:label": "Example"}, comps),
    ]))
