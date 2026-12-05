# Farero

<p align="center"><img src="docs/banner.png" alt="Farero: a lighthouse at night with its beam lit, and the name FARERO" width="720"></p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

Farero is a set of free, open-source tools to find Android spyware and to detect it
on managed phones. Built by CabaneLab (GitHub `0x0SegFault`).

**Three repositories**, coupled only by two shared data models — not by code.

---

## The three repos

### 1. farero-collector — the agent (Android app)

A Device Owner Android app that:

- collects the logging Android exposes,
- runs **low-signal detection / correlation on-device** ("this already looks weird"),
- normalizes events to the shared **event data model**,
- ships them to a SIEM (Splunk).

Telemetry + light detection, **not full EDR** — Android gives an agent little room
to *respond* (mostly uninstall or lock).

### 2. farero-detect — data models, Sigma, rules, IOC feeds

The canonical:

- **event data model** → the Android **Sigma logsource taxonomy**, proposed upstream to SigmaHQ,
- **IOC data model** → maps to **STIX 2.1** and **MISP**,
- **pySigma backend / pipeline** for the Android logsource (target: Splunk, and others),
- **detection rules**, tagged to **MITRE ATT&CK for Mobile**,
- **curated IOC feeds** (fed by farero-intel).

### 3. farero-intel — APK / infra / IOC analysis  ← this repo

Static analysis of suspect Android apps (stalkerware, spyware, RATs, trackers).
Produces IOCs in the shared IOC data model that **feed farero-detect**. Also covers
safe **collection** of suspect APKs and static **mapping of their C2 infrastructure**.

---

## Data flow

```
farero-intel            farero-detect                    farero-collector            SIEM
analyze APKs    -->   IOC feeds + rules + models  --> on-device detection  -->  cross-device
produce IOCs          (STIX/MISP, Sigma)             + ship events (Splunk)     correlation
```

## The two shared data models

- **Event model** — normalized Android security events. Basis for the Sigma
  logsource. Emitted by farero-collector, defined in farero-detect.
- **IOC model** — indicators from APK analysis. Maps to STIX 2.1 / MISP. Emitted by
  farero-intel, curated in farero-detect.

## Available Android logging (basis for the event model)

- **DevicePolicyManager security logs** (managed devices): app process start,
  package install / update / uninstall, CA certificate install, adb commands,
  keyguard events, and more.
- **logcat** (`READ_LOGS`, granted via adb).
- **Intrusion Logging / MVT JSON** (forensic, after the fact; consumer phones).

---

## Principles

- **Standards first:** STIX 2.1, MISP, Sigma, ATT&CK Mobile. Give back; no private formats.
- **Static only.** No probing of attacker infrastructure.
- **No victim telemetry.** No central list of affected people.
- **Responsible disclosure** to hosts, CERTs and journalists.
- **Privacy-first, offline, no accounts** — the CabaneLab way.

---

## Status

Early design. See [`docs/design/`](docs/design/).

## Proposed repo names

`farero-collector` (Android app) · `farero-detect` (models + Sigma + rules + IOC feeds) ·
`farero-intel` (this repo — APK/infra/IOC analysis)

## License

Code: **EUPL-1.2** (European Union Public Licence) — copyleft, EU-native, and
compatible with GPL/AGPL. Detection rules (farero-detect) follow SigmaHQ norms
(Detection Rule License / CC-BY). See `LICENSE`.

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
