# APK Static IOC Extraction (farero-intel)

Design document. Status: draft. Scope: the subsystem of **farero-intel** that takes a suspect Android app (APK/XAPK/split APKs) and emits a structured IOC bundle for **farero-detect**.

## 0. Constraints (binding)

- **Static analysis only.** The subsystem parses files on disk. It MUST NOT connect to, resolve, probe, ping or query any extracted domain, host, IP, URL or backend. Farero produces intelligence; actors with a legal mandate act on it. No DNS, no HTTP, no WHOIS, no cert fetch, no sandbox detonation.
- **Hashes and IOCs are public; samples are not.** Output (hashes, domains, cert fingerprints, rule input) is shareable. Raw APKs and unpacked payloads stay in a local, access-controlled sample store and are never published.
- **Privacy-first, offline, no telemetry, FOSS (EUPL-1.2).** Runs air-gapped. No analytics, no phone-home, no vendor cloud. All third-party data (tracker DB, indicator lists) is vendored and version-pinned.

A single egress guard enforces constraint 1: the analysis process runs with no network namespace (e.g. `unshare -rn` / container with `--network=none`), so a buggy or malicious dependency cannot reach out.

## 1. Extraction targets

### 1.1 Identity
- **Package name, versionCode/versionName, min/target/compile SDK** — from the decoded `AndroidManifest.xml` and `apktool`/`androguard` apk object (`a.get_package()`, `a.get_androidversion_*()`, `uses-sdk`). For split/XAPK, use the base APK; record the split set.
- **APK SHA-256** — hash of the file on disk (also keep SHA-1/MD5 for cross-referencing legacy feeds and VT lookups done out-of-band by others).
- **Signing certificate SHA-256** — from the v2/v3 signing block (preferred) falling back to the v1 `META-INF` PKCS#7. Use androguard `get_certificates_der_v2()` then hash the DER; also capture subject, issuer, serial, validity, and the public-key SHA-256. The cert hash is the strongest cheap pivot between apps of one author.
- **DEX hashes** — per-dex SHA-256, useful for dedup across repackaged variants.

### 1.2 Manifest signals (capability fingerprint)
Parsed from the decoded manifest; each maps to a boolean/enum signal plus the declaring component name:
- **AccessibilityService** — `<service>` with `BIND_ACCESSIBILITY_SERVICE` + `accessibilityservice` meta-data. Top stalkerware/RAT signal (screen scraping, keylogging, auto-grant).
- **Device Admin receiver** — `<receiver>` with `BIND_DEVICE_ADMIN` and `device_admin` policy xml (lock, wipe, password reset).
- **NotificationListenerService** — `BIND_NOTIFICATION_LISTENER_SERVICE` (reads message notifications = covert exfil).
- **QUERY_ALL_PACKAGES** — installed-app enumeration (surveillance / anti-analysis).
- **Hidden / aliased launcher** — no `LAUNCHER` category, or `activity-alias` + `setComponentEnabledSetting` pattern, or launcher icon disabled post-install. Flag "no visible icon".
- **Dangerous permissions** — SMS, CALL_LOG, CONTACTS, RECORD_AUDIO, CAMERA, FINE/BACKGROUND_LOCATION, READ_MEDIA_*, PACKAGE_USAGE_STATS, SYSTEM_ALERT_WINDOW, FOREGROUND_SERVICE types. Keep the full list; score the surveillance-relevant subset.
- **Exported components** — `exported="true"` (or implicit via intent-filter) activities/services/receivers/providers, and any with no permission guard (attack surface + C2 trigger receivers such as `BOOT_COMPLETED`, SMS_RECEIVED).

### 1.3 Network IOCs and their location
Collected from every layer, with provenance (which file/offset) retained on each candidate:
- **DEX strings** — iterate `androguard` string pool across all dex; regex for FQDN, IPv4 (and bracketed IPv6), URL (`scheme://`), email. Keep the enclosing class/method when resolvable for role inference.
- **Resources** — `resources.arsc` string entries and `res/values/strings.xml` (API base URLs, Firebase config keys).
- **Assets** — `assets/**` (config JSON/XML/.properties, embedded secondary dex/APK, `google-services.json`).
- **`res/xml/network_security_config.xml`** — `<domain>` pins and cleartext allowances leak backend hostnames directly and reliably.
- **Native libs** — `lib/**/*.so` string scan (see limits §5). Candidate only, lower confidence.

Each raw hit is normalised (lowercase host, strip port/path for the domain-name object but keep the full URL object) and defanged in all human-facing output.

### 1.4 Role labelling: C2 vs telemetry vs update vs candidate-infra
Role is a *heuristic label with confidence*, never ground truth. Signals:
- **Telemetry/ad/analytics** — host matches the vendored **Exodus Privacy** tracker DB or a curated ad/analytics suffix list → role `telemetry`, usually benign-origin.
- **Update** — URL path/host hints (`/update`, `/apk`, `.apk`, known app-store/CDN hosts) and referenced from an updater class → role `update`.
- **C2** — host reached from code paths that also touch AccessibilityService/exfil APIs, SMS/contacts collectors, command dispatch (`switch` on a string from the endpoint), hardcoded IP, dynamic DNS / raw-IP + non-standard port, or strings near command keywords → role `c2` (highest analyst priority).
- **Candidate-infra** — Firebase (`*.firebaseio.com`, `*.firebasedatabase.app`, FCM sender id, `google-services.json`), cloud buckets (`*.s3*.amazonaws.com`, `*.appspot.com`, `*.blob.core.windows.net`, `storage.googleapis.com`), and backend API bases. **Flagged for responsible disclosure only — never probed.** Bucket name / project id is recorded so a mandated party can act.

Labelling is a classifier over these features; output carries `role`, `role_confidence`, and the `evidence[]` that produced it.

## 2. Tooling: reuse vs build

| Need | Reuse (vendored, pinned) | We write |
|---|---|---|
| APK/dex/manifest parsing, cert, strings | **androguard** (APy) | thin wrapper + provenance capture |
| Packer/obfuscator/compiler ID | **APKiD** (yara-based) | signal normaliser |
| Behaviour/permission-flow scoring | **Quark-Engine** (threat score, API call graph) | role-inference features |
| Prior full-analysis platform / reference UX | **Pithus** (Defensive Lab Agency, Esther Onfroy) | not embedded; align output so results are comparable |
| Tracker identification | **Exodus Privacy** tracker DB (offline snapshot) | matcher |
| Stalkerware indicators | **Echap stalkerware-indicators** (apps/C2/certs lists) | importer → our family DB |
| Known-bad cross-ref format | **Amnesty MVT** indicator (STIX) conventions | compatible exporter |

We do **not** rewrite a disassembler, a yara engine, or a tracker corpus. We write: the orchestration pipeline, provenance tracking, the role classifier, the family-match/dedup/confidence layer, and the STIX/MISP emitter. All reused tools run offline; their rule/DB snapshots live under `third_party/` with version + source-commit recorded in each bundle for reproducibility.

**v0.1 (what is built).** v0.1 does not use androguard yet. It has three small readers
that need only the Python standard library and `cryptography`: binary XML for the manifest
and `res/xml` (`axml.py`), the dex string table (`dex.py`) and the APK Signing Block v2/v3
with a v1 fallback (`signing.py`). They read only what §1 needs and are easy to audit.
androguard, APKiD, Quark and Exodus come with the later steps (resources, packers, roles).

## 3. Classification, family matching, confidence

**Matching keys (in pivot strength order):**
1. **Signing cert SHA-256** — same author across repackages. Strongest.
2. **Package name** (incl. known-alias patterns, e.g. stalkerware that shuffles suffixes).
3. **Dex / native-lib hash** of shared payload.
4. **String & structure heuristics** — distinctive endpoint templates, command keyword sets, APKiD packer signature, Quark behaviour fingerprint.

**Family DB:** a local YAML/JSON keyed by cluster id, seeded from Echap, MVT and our own curation: `{family, aliases, type, cert_hashes[], package_patterns[], indicator_hosts[], references[]}`.

**Category** (not mutually exclusive, each scored): `stalkerware` (consumer spyware, device-admin + hidden icon + accessibility + contact/SMS/location exfil, often side-loaded), `ad-tracker` (analytics SDKs, benign-origin PII leakage), `rat` (command dispatch, remote shell/stream, dynamic payload), plus `spyware`, `trojan`.

**Confidence scoring:** weighted evidence sum per claim (family match, category, each IOC role), normalised to 0–1 with a documented rubric: exact cert/family-DB hit = high; single-string heuristic = low. Confidence is emitted per object, never collapsed to one apk-level number only.

**Dedup & stable IDs:** IOCs are deduped by canonical value (normalised host, lowercase hex hash). **Stable IOC id** = deterministic UUIDv5 over `(namespace, type, canonical_value)` with a fixed farero namespace UUID, so the same domain from two APKs yields one id and bundles merge cleanly in farero-detect. The APK-analysis record id is UUIDv5 over the APK SHA-256.

## 4. Emitted IOC fields → STIX 2.1 / MISP / ATT&CK

The canonical model lives in **farero-detect**; farero-intel proposes these producer fields. Core record: `analysis_id`, `tool_versions{}`, `created`, `sample{sha256, sha1, size}` (hashes only in public output), `identity{package, versionName, versionCode, minSdk, targetSdk}`, `signing{cert_sha256, subject, issuer, serial, not_before, not_after, pubkey_sha256}`, `signals{...§1.2...}`, `classification{families[], categories[], confidence}`, `iocs[]`, `candidate_infra[]`, `evidence[]`.

Per IOC: `id` (UUIDv5), `type`, `value`, `role`, `role_confidence`, `first_seen_in` (analysis_id), `provenance{location, detail}`, `attack[]`.

**STIX 2.1 mapping:**
- APK → **file** SCO (`hashes.SHA-256`, `name`), plus **malware** SDO (`is_family=false` per sample; family-level malware SDO linked separately) with `malware_types` from category.
- Signing cert → **x509-certificate** SCO (`hashes`, `subject`, `issuer`, `serial_number`, validity).
- Domain/host → **domain-name** SCO; IP → **ipv4-addr**; URL → **url** SCO; email → **email-addr**.
- Each actionable IOC → **indicator** SDO with a STIX pattern (e.g. `[domain-name:value = 'bad.example']`), `labels`/`indicator_types`, `confidence` (0–100), and `x_farero_role`.
- **relationship** SDOs: indicator `indicates` malware; malware `uses` infrastructure/cert (`consists-of`/`related-to`); file `related-to` x509. Candidate-infra emitted as `x-farero-candidate-infra` custom SCO or `infrastructure` SDO tagged `disclosure_pending`, **with no indicator asserting malice until reviewed**.

**MISP mapping:** one event per family/campaign; attributes `sha256`, `filename`, `domain`, `hostname`, `ip-dst`, `url`, `email-src`, `x509-fingerprint-sha256`; objects `android-app`, `file`, `x509`. `to_ids` set true only for high-confidence `c2`/`malware` IOCs, false for telemetry/candidate-infra. Galaxy tags for family + MITRE.

**ATT&CK Mobile tagging:** each signal/IOC carries technique ids, e.g. Accessibility abuse → **T1626** (Abuse Elevation Control) / **T1517** (Access Notifications) / **T1513** (Screen Capture); Device Admin → **T1626**; hidden icon → **T1628** (Hide Artifacts); SMS/contacts/location exfil → **T1636.\*** (Protected User Data); QUERY_ALL_PACKAGES → **T1418** (Software Discovery); C2 → **T1437** (App Layer Protocol). Stored as `attack[]` on each object and copied into STIX `kill_chain_phases`/labels and MISP galaxy tags.

## 5. False positives and limits

- **Shared SDKs / ad & analytics domains** — benign origin; the Exodus match forces `telemetry` role and suppresses `to_ids`. Never promoted to `c2` without code-path evidence. Documented allow-context, not a blind drop.
- **Legitimate CAs / Play signing** — Play App Signing and well-known CA certs are tagged `common_infra`; a legit CA never raises confidence, and a self-signed long-lived debug cert is a (weak) signal, not proof.
- **Obfuscation / packing** — APKiD flags packers (e.g. runtime decryptors loading secondary dex from assets). We record "packed", extract what static unpacking is safe (e.g. plain-text secondary dex in assets) and mark coverage `partial`; we do not execute unpackers.
- **Native code** — `.so` strings are candidate-only, lower confidence; no emulation. Endpoints seen only in native are flagged `native_only`.
- **String encryption** — encrypted/encoded endpoints are missed by design (no execution). We note `obfuscation: string_encryption_suspected` so absence of network IOCs is not read as "clean".
- **General rule:** missing evidence never asserts innocence; every bundle carries a `coverage` block (`full` / `partial` / `limited`) and the reasons.

## 6. Feeding farero-detect

Two products, both offline artifacts:
1. **STIX 2.1 bundle + MISP event JSON** — the IOC feed. farero-detect ingests indicators/malware/infrastructure, merging by the stable IOC ids (§3) so repeated analyses accrete rather than duplicate.
2. **Rule input** — high-confidence IOCs with `role=c2`/`malware` and ATT&CK tags are shaped for the pySigma pipeline: domain/host/ip/url values become Sigma detection fields against the Android event logsource, carrying the ATT&CK tag and a back-reference to the originating `analysis_id` and family. Telemetry and candidate-infra are published as context only and do not generate blocking rules.

Transport is file drop (signed bundle in a watched directory / git feed repo), never a live callback — consistent with the offline constraint.

## 7. Pipeline and bundle shape

```
APK/XAPK in
  └─ 0. intake: hash, store sample (private), spawn net-less worker
  └─ 1. unpack/decode: androguard + apktool (manifest, arsc, dex, assets, lib)
  └─ 2. identity + signing cert extraction
  └─ 3. manifest signal fingerprint (§1.2)
  └─ 4. string/resource/asset/nsc/native harvest → normalise + provenance (§1.3)
  └─ 5. enrich: APKiD (packers), Quark (behaviour/score), Exodus (trackers)
  └─ 6. classify: family match, category, role labelling, confidence (§1.4, §3)
  └─ 7. dedup + stable ids
  └─ 8. emit: internal JSON bundle → STIX 2.1 + MISP + Sigma rule input
IOC bundle out (public: hashes+IOCs; private: sample path ref only)
```

Internal bundle (abridged):

```json
{
  "schema": "farero-intel/ioc-bundle/0.1",
  "analysis_id": "uuid5(apk_sha256)",
  "created": "2026-12-04T00:00:00Z",
  "tool_versions": {"androguard": "4.1.x", "apkid": "...", "quark": "...", "exodus_db": "2026-11"},
  "coverage": {"level": "partial", "reasons": ["packed", "string_encryption_suspected"]},
  "sample": {"sha256": "…", "sha1": "…", "size": 10485760},
  "identity": {"package": "com.example.track", "versionName": "3.2", "versionCode": 320, "minSdk": 23, "targetSdk": 34},
  "signing": {"cert_sha256": "…", "subject": "CN=…", "issuer": "CN=…", "serial": "…", "not_before": "…", "not_after": "…"},
  "signals": {"accessibility": true, "device_admin": true, "notification_listener": true,
              "query_all_packages": true, "hidden_launcher": true,
              "dangerous_permissions": ["RECORD_AUDIO", "READ_SMS", "ACCESS_BACKGROUND_LOCATION"],
              "exported_unguarded": ["com.example.track.SmsRx"]},
  "classification": {"families": [{"id": "fam:spynote", "name": "SpyNote", "confidence": 0.9}],
                     "categories": [{"name": "rat", "confidence": 0.85}, {"name": "stalkerware", "confidence": 0.4}],
                     "confidence": 0.88},
  "iocs": [
    {"id": "uuid5(domain|bad.example)", "type": "domain-name", "value": "bad.example",
     "role": "c2", "role_confidence": 0.8,
     "provenance": {"location": "classes2.dex", "detail": "Lcom/example/track/Net;->cmd"},
     "attack": ["T1437", "T1636.004"]}
  ],
  "candidate_infra": [
    {"type": "firebase", "value": "proj-id.firebaseio.com", "detail": "google-services.json",
     "status": "disclosure_pending", "probed": false}
  ],
  "evidence": [
    {"claim": "role=c2:bad.example", "signals": ["ip_literal_near_cmd_switch", "accessibility+exfil_path"]}
  ]
}
```

`probed` is hardcoded `false` across the subsystem and asserted in tests; any code path capable of network egress is a release blocker.
