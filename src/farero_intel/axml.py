# SPDX-License-Identifier: EUPL-1.2
"""Android binary XML (AXML) to an ElementTree, for AndroidManifest.xml.

Format: frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h (ResXMLTree).
Attribute names from the android namespace get the prefix "android:". References stay as
"@0x7f0b0001": this reader does not resolve resources.
"""
from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
UTF8_FLAG = 0x100

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Attribute resource ids, for manifests where the name strings were removed (obfuscation).
ATTR_IDS = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission", 0x0101000E: "enabled",
    0x01010010: "exported", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion",
    0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010002: "icon",
}

MAX_STRINGS = 500_000


class AxmlError(ValueError):
    pass


def _string_pool(b: bytes, at: int) -> list[str]:
    _t, hsize, size, count, _styles, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", b, at)
    if count > MAX_STRINGS or at + size > len(b):
        raise AxmlError("string pool too big")
    utf8 = bool(flags & UTF8_FLAG)
    offs = struct.unpack_from(f"<{count}I", b, at + hsize)
    base = at + strings_start
    out = []
    for o in offs:
        p = base + o
        try:
            if utf8:
                n = b[p]
                p += 2 if n & 0x80 else 1  # length in UTF-16 units, skipped
                n = b[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | b[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(b[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", b, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", b, p)[0]
                    p += 2
                out.append(b[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def parse(b: bytes) -> ET.Element:
    """Parse binary XML. Raises AxmlError on a file that is not AXML."""
    if len(b) < 8:
        raise AxmlError("too short")
    t, hsize, _size = struct.unpack_from("<HHI", b, 0)
    if t != RES_XML_TYPE:
        raise AxmlError("not binary XML")
    strings: list[str] = []
    res_ids: list[int] = []
    root: ET.Element | None = None
    stack: list[ET.Element] = []
    p = hsize
    while p + 8 <= len(b):
        ctype, chsize, csize = struct.unpack_from("<HHI", b, p)
        if csize < 8 or p + csize > len(b):
            break
        if ctype == RES_STRING_POOL_TYPE:
            strings = _string_pool(b, p)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            res_ids = list(struct.unpack_from(f"<{(csize - chsize) // 4}I", b, p + chsize))
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ext = p + chsize
            _ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", b, ext)
            el = ET.Element(_s(strings, name))
            for i in range(acount):
                a = ext + astart + i * asize
                ans, aname, raw, _vs, _r0, vtype, data = struct.unpack_from("<IIIHBBI", b, a)
                key = _s(strings, aname)
                if not key and aname < len(res_ids):
                    key = ATTR_IDS.get(res_ids[aname], f"attr_{res_ids[aname]:08x}")
                if ans != 0xFFFFFFFF and _s(strings, ans) == ANDROID_NS:
                    key = "android:" + key
                el.set(key, _value(strings, raw, vtype, data))
            if stack:
                stack[-1].append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == RES_XML_CDATA_TYPE:
            (data,) = struct.unpack_from("<I", b, p + chsize)
            if stack:
                stack[-1].text = (stack[-1].text or "") + _s(strings, data)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        p += csize
    if root is None:
        raise AxmlError("no element")
    return root


def _s(strings: list[str], i: int) -> str:
    return strings[i] if 0 <= i < len(strings) else ""


def _value(strings: list[str], raw: int, vtype: int, data: int) -> str:
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    if vtype == TYPE_STRING:
        return _s(strings, data)
    if vtype == TYPE_INT_BOOLEAN:
        return "true" if data else "false"
    if vtype == TYPE_INT_DEC:
        return str(struct.unpack("<i", struct.pack("<I", data))[0])
    if vtype == TYPE_INT_HEX:
        return f"0x{data:x}"
    if vtype == TYPE_REFERENCE:
        return f"@0x{data:08x}"
    return f"0x{data:x}"
