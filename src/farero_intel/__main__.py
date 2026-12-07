# SPDX-License-Identifier: EUPL-1.2
"""farero-intel command line.

    python -m farero_intel analyze app.apk -o app.ioc.json
    python -m farero_intel analyze app.apk --stix app.stix2 --family "Example RAT" --host c2.example.org
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import netguard


def main(argv: list[str] | None = None) -> int:
    netguard.block()  # before any analysis code runs
    from .analyze import analyze
    from .stix import to_stix

    ap = argparse.ArgumentParser(prog="farero_intel", description="Static analysis of Android apps into indicators")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyse one APK")
    a.add_argument("apk", type=pathlib.Path)
    a.add_argument("-o", "--out", type=pathlib.Path, help="IOC bundle JSON (default: print)")
    a.add_argument("--stix", type=pathlib.Path, help="also write a STIX 2.1 bundle")
    a.add_argument("--family", help="family name for the STIX malware object")
    a.add_argument("--package", action="store_true", help="make the package name an indicator (check it is not a real app's)")
    a.add_argument("--host", action="append", default=[], help="make this host an indicator (after review); can repeat")
    a.add_argument("--all-hosts", action="store_true", help="make every host found an indicator")
    args = ap.parse_args(argv)

    try:
        bundle = analyze(str(args.apk))
    except (OSError, ValueError) as e:
        print(f"Cannot analyse {args.apk}: {e}", file=sys.stderr)
        return 2
    text = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.stix:
        stix = to_stix(bundle, args.family, args.package, set(args.host), args.all_hosts)
        args.stix.write_text(json.dumps(stix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        n = sum(1 for o in stix["objects"] if o["type"] == "indicator")
        print(f"STIX: {n} indicators in {args.stix}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
