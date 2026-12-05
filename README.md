# Faro

**FARO — Forensic Android Rule & Observability.**

Faro is a set of free, open-source tools to find Android spyware and to detect it
on managed phones. Built by CabaneLab (GitHub `0x0SegFault`).

**Three repositories**, coupled only by two shared data models — not by code.

---

## The three repos

### 1. faro-collector — the agent (Android app)

A Device Owner Android app that:

- collects the logging Android exposes,
- runs **low-signal detection / correlation on-device** ("this already looks weird"),
- normalizes events to the shared **event data model**,
- ships them to a SIEM (Splunk).

Telemetry + light detection, **not full EDR** — Android gives an agent little room
to *respond* (mostly uninstall or lock).

### 2. faro-detect — data models, Sigma, rules, IOC feeds

The canonical:

- **event data model** → the Android **Sigma logsource taxonomy**, proposed upstream to SigmaHQ,
- **IOC data model** → maps to **STIX 2.1** and **MISP**,
- **pySigma backend / pipeline** for the Android logsource (target: Splunk, and others),
- **detection rules**, tagged to **MITRE ATT&CK for Mobile**,
- **curated IOC feeds** (fed by faro-intel).

### 3. faro-intel — APK / infra / IOC analysis  ← this repo

Static analysis of suspect Android apps (stalkerware, spyware, RATs, trackers).
Produces IOCs in the shared IOC data model that **feed faro-detect**. Also covers
safe **collection** of suspect APKs and static **mapping of their C2 infrastructure**.

---

## Data flow

```
faro-intel            faro-detect                    faro-collector            SIEM
analyze APKs    -->   IOC feeds + rules + models  --> on-device detection  -->  cross-device
produce IOCs          (STIX/MISP, Sigma)             + ship events (Splunk)     correlation
```

## The two shared data models

- **Event model** — normalized Android security events. Basis for the Sigma
  logsource. Emitted by faro-collector, defined in faro-detect.
- **IOC model** — indicators from APK analysis. Maps to STIX 2.1 / MISP. Emitted by
  faro-intel, curated in faro-detect.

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

`faro-collector` (Android app) · `faro-detect` (models + Sigma + rules + IOC feeds) ·
`faro-intel` (this repo — APK/infra/IOC analysis)

## License

Code: **EUPL-1.2** (European Union Public Licence) — copyleft, EU-native, and
compatible with GPL/AGPL. Detection rules (faro-detect) follow SigmaHQ norms
(Detection Rule License / CC-BY). See `LICENSE`.

## How this was made

Faro is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
