# SPDX-License-Identifier: EUPL-1.2
"""The signing certificates of an APK: APK Signature Scheme v3/v2 block, else v1 (META-INF).

This reads the certificates. It does not check the signatures: a sample can be signed
badly on purpose, and we want its certificate anyway.
Format: https://source.android.com/docs/security/features/apksigning/v2
"""
from __future__ import annotations

import hashlib
import struct
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7

MAGIC = b"APK Sig Block 42"
V2 = 0x7109871A
V3 = 0xF05368C0
V31 = 0x1B93AD61


def _lp(b: bytes, p: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from("<I", b, p)
    if p + 4 + n > len(b):
        raise ValueError("length runs past the end")
    return b[p + 4:p + 4 + n], p + 4 + n


def _seq(b: bytes) -> list[bytes]:
    out, p = [], 0
    while p < len(b):
        item, p = _lp(b, p)
        out.append(item)
    return out


def signing_block(data: bytes) -> dict[int, bytes]:
    """id -> value of the APK Signing Block, or {} when there is none."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if eocd < 0:
        return {}
    (cd,) = struct.unpack_from("<I", data, eocd + 16)
    if cd < 32 or data[cd - 16:cd] != MAGIC:
        return {}
    (size,) = struct.unpack_from("<Q", data, cd - 24)
    start = cd - size - 8
    if start < 0:
        return {}
    out, p, end = {}, start + 8, cd - 24
    while p + 12 <= end:
        (n,) = struct.unpack_from("<Q", data, p)
        if n < 4 or p + 8 + n > end:
            break
        (pid,) = struct.unpack_from("<I", data, p + 8)
        out[pid] = data[p + 12:p + 8 + n]
        p += 8 + n
    return out


def _v2_certs(value: bytes) -> list[bytes]:
    certs = []
    signers, _ = _lp(value, 0)
    for signer in _seq(signers):
        signed_data, _ = _lp(signer, 0)
        _digests, p = _lp(signed_data, 0)
        cert_seq, _ = _lp(signed_data, p)
        certs += _seq(cert_seq)[:1]  # the first one is the signer
    return certs


def certificates(path: str) -> tuple[str, list[x509.Certificate]]:
    """-> (scheme, certificates). scheme is "v3", "v2", "v1" or "none"."""
    with open(path, "rb") as f:
        data = f.read()
    block = signing_block(data)
    for pid, name in ((V31, "v3.1"), (V3, "v3"), (V2, "v2")):
        if pid in block:
            try:
                ders = _v2_certs(block[pid])
                if ders:
                    return name, [x509.load_der_x509_certificate(d) for d in ders]
            except (ValueError, struct.error):
                pass
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            up = n.upper()
            if up.startswith("META-INF/") and up.endswith((".RSA", ".DSA", ".EC")):
                try:
                    return "v1", pkcs7.load_der_pkcs7_certificates(z.read(n))[:1]
                except ValueError:
                    continue
    return "none", []


def describe(cert: x509.Certificate) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {
        "cert_sha256": hashlib.sha256(der).hexdigest(),
        "cert_sha1": hashlib.sha1(der).hexdigest(),  # noqa: S324 (a name, for feeds that use SHA-1)
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "pubkey_sha256": hashlib.sha256(spki).hexdigest(),
        "debug_cert": "CN=Android Debug" in cert.subject.rfc4514_string(),
    }
