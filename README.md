# farero-intel

<p align="center"><img src="docs/banner.png" alt="Farero: a lighthouse at night with its beam lit, and the name FARERO" width="720"></p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: EUPL-1.2" src="https://img.shields.io/badge/licence-EUPL--1.2-1E2A3A?style=flat-square"></a>
  <img alt="Static analysis only" src="https://img.shields.io/badge/analysis-static%20only-C9A15A?style=flat-square">
  <img alt="Output: STIX 2.1 and MISP" src="https://img.shields.io/badge/output-STIX%202.1%20%C2%B7%20MISP-C9A15A?style=flat-square">
  <img alt="ATT&CK for Mobile" src="https://img.shields.io/badge/ATT%26CK-Mobile-1E2A3A?style=flat-square">
  <img alt="Status: design stage" src="https://img.shields.io/badge/status-design%20stage-A8382C?style=flat-square">
  <a href="https://farero.org"><img alt="Website: farero.org" src="https://img.shields.io/badge/web-farero.org-1E2A3A?style=flat-square"></a>
</p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

farero-intel will turn suspect Android apps (stalkerware, spyware, RATs) into indicators:
package names, signing certificates, APK hashes, and the domains and addresses they call.
It uses static analysis only. The indicators go to
[farero-detect](https://github.com/0x0SegFault/farero-detect), which ships them to the
phone and to the SIEM. Built by CabaneLab (`0x0SegFault`).

**Status: design stage.** There is no code yet. The design is in [`docs/design/`](docs/design/).

## The Farero project

| Repository | What it is |
|---|---|
| [farero-collector](https://github.com/0x0SegFault/farero-collector) | The Android app: logs, rules and indicators on the phone, forwarding to a SIEM, reports |
| [farero-detect](https://github.com/0x0SegFault/farero-detect) | The event model, the Sigma rules, the pySigma pipelines, the indicator pack and the feed importers |
| **farero-intel** (this one) | Static analysis of malicious APKs into indicators |
| [farero-atomics](https://github.com/0x0SegFault/farero-atomics) | Tests of the rules with real actions on a test phone, like Atomic Red Team (plan) |
| [farero.org](https://farero.org) | The website |

## How it will work

```mermaid
flowchart LR
  apk["Suspect APK<br/>(public sources, partners)"] --> ingest["Safe ingest<br/>hash · scrub victim data"]
  ingest --> static["Static analysis<br/>manifest · signer · dex strings · packer"]
  static --> roles["Role labels<br/>C2 · telemetry · update · tracker"]
  roles --> ioc["Indicators<br/>STIX 2.1 · MISP · ATT&CK Mobile"]
  ioc --> detect["farero-detect<br/>IOC pack + feeds"]
  detect --> phone["farero-collector<br/>on the phone"]
  detect --> siem["Your SIEM"]
```

| Step | Design |
|---|---|
| Find and take in samples safely | [collection-and-c2.md](docs/design/collection-and-c2.md), sections 1 and 2 |
| Extract identity, capabilities and network indicators | [apk-ioc-extraction.md](docs/design/apk-ioc-extraction.md), sections 1 to 3 |
| Group samples into families from static data only | [collection-and-c2.md](docs/design/collection-and-c2.md), section 3 |
| Emit STIX 2.1 and MISP, feed farero-detect | [apk-ioc-extraction.md](docs/design/apk-ioc-extraction.md), sections 4 to 7 |

It reuses open tools instead of writing new ones: androguard, APKiD, Quark-Engine, the
Exodus Privacy tracker list, Echap's stalkerware indicators and the MVT indicator format.

## Rules that do not change

- **Static only.** Farero never connects to, resolves, probes or scans attacker
  infrastructure, even when it looks open.
- **No victim data.** Victim data found in a sample is destroyed, not stored. There is no
  list of affected people.
- **Hashes and indicators are public; samples are not.** Samples are shared only through
  vetted channels.
- **Open standards:** STIX 2.1, MISP, Sigma, ATT&CK for Mobile.
- **Responsible disclosure** to hosts, CERTs and journalists.

## Contributing

Design review is the most useful help now: read the two design documents and open an
issue with what is wrong, missing or unsafe. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first. Never attach a sample, a victim's data or an indicator from a private case to an
issue.

Security problems: see [SECURITY.md](SECURITY.md).

## Contact

- Email: [lacabanelab@farero.org](mailto:lacabanelab@farero.org): questions, deployment in an organisation, helplines and
  NGOs that want to test Farero, press.
- Bugs and ideas: a GitHub issue. Security problems: see [SECURITY.md](SECURITY.md).
- If you are at risk, we cannot check your phone. Contact a support service such as the
  [Access Now Digital Security Helpline](https://www.accessnow.org/help/). Do not put
  personal details in an issue or an email about a case.
- Website: [farero.org](https://farero.org/#contact).

## Licence

Code: EUPL-1.2. See [`LICENSE`](LICENSE).

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
