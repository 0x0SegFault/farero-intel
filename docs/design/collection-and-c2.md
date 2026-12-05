# farero-intel: Collection and C2 / Infrastructure Mapping

Status: design. Part of **farero-intel** (static analysis of suspect Android apps → IOCs for **farero-detect**).
Scope: how Farero **sources** suspect APKs and **maps their infrastructure** from static artifacts, without ever touching that infrastructure. IOC schema/field design is deferred to the sibling doc `apk-ioc-extraction.md`.

## 0. Absolute constraints

These bind every part of this subsystem. Code that violates them does not merge.

1. **Static analysis only.** We NEVER connect to, resolve, probe, scan or query attacker infrastructure or backends. Even a backend that looks open is off-limits: touching it is likely unauthorized access (US CFAA, UK Computer Misuse Act 1990, EU equivalents). Farero produces intelligence; CERTs, hosts, platforms and law enforcement act on it.
2. **No victim data, ever.** We do not collect, store or forward victim identifiers, device data, location, exfiltrated content or account credentials found in a sample. We keep no central list of affected people. If a sample ships embedded victim data, that data is destroyed, not catalogued.
3. **Hashes and IOCs are public; samples are not.** We publish file hashes, signing-cert hashes and infrastructure IOCs openly. We share the binary samples themselves only through controlled, vetted channels.

Stalkerware / intimate-partner-violence (IPV) context sharpens all three: the adversary is often a co-located person with device access, victims are identifiable, and careless disclosure can escalate real-world danger.

## 1. Sourcing suspect APKs

| Source | What it gives | Legality / ToS | Fit for stalkerware / IPV | Verdict |
|---|---|---|---|---|
| **Vendor sites** (stalkerware distributed direct, e.g. hidden "family/employee monitor" sites) | Freshest builds, install flow, pricing/infra hints | Download for research generally OK; respect robots/ToS, do not create accounts under false victim identity | High — this is the primary stalkerware distribution channel | **Rely on**, manual + archived |
| **Third-party stores** (APKPure, APKMirror, Aptoide) | Repackaged / sideloaded variants, version history | Grey ToS; these mirror without author consent. Fine to download, cite provenance | Medium — catches sideloaded consumer spyware | **Use** as secondary |
| **Telegram channels / forums** | Cracked builds, operator chatter, new families early | No ToS barrier; high OPSEC and malware risk; join read-only, never engage operators | Medium–High for emerging families | **Use cautiously**, OPSEC-heavy |
| **AndroZoo** (Univ. Luxembourg) | Massive labelled APK corpus with metadata, API-key access | Academic/research agreement required; redistribution restricted | Medium — research scale, lags on fresh IPV spyware | **Rely on** for corpus/baseline if we hold access |
| **abuse.ch MalwareBazaar** | Live malware samples + hashes, YARA, tags, API | Free, research-friendly ToS; sample access controlled, hashes open | High — real mobile malware, good disclosure norms | **Rely on** (primary controlled sample exchange) |
| **abuse.ch ThreatFox** | IOCs (domains/IPs/hashes) with confidence/attribution | Free, open IOC feed | High for infra IOCs (consume + publish back) | **Rely on** (IOC I/O) |
| **VirusShare** | Large historical sample archive | Invite/registration; research use | Medium — depth, not freshness | **Use** supplementary |
| **Koodous** | Android-specific samples, community rules, analysis | Free account; Android focus | High — Android-native, stalkerware rules exist | **Rely on** (Android-specific) |
| **Partner / helpline submissions** (Echap, Refuge, Clinic to End Tech Abuse, NNEDV Safety Net) | Real-world IPV samples from survivor devices | Needs a strict intake MOU; **highest victim-data risk** | Highest relevance, highest sensitivity | **Rely on**, via scrubbed intake only |

**Reliance summary.** Backbone for routine corpus: **MalwareBazaar + ThreatFox + Koodous + AndroZoo**. Freshest stalkerware: **vendor sites** (manual) and **partner/helpline** channels. Telegram/forums and VirusShare/APKPure fill gaps. Partner submissions give the best IPV signal but carry the worst victim-data risk, so they pass through a scrubbing intake (section 2.1) before anything else.

## 2. Safe ingest pipeline

Every download is untrusted code. We never let a sample run and never let it reach a network.

Per-sample steps:
1. **Isolate.** Each download lands in its own new, empty directory (`samples/<sha256>/`). Nothing else shares that dir. Our own scripts live elsewhere and receive the sample path as an argument; we never run an interpreter or tool from inside the sample dir (a planted `json.py` would load on import). Python runs with `-I`.
2. **Never execute.** No install, no emulator boot, no dynamic/sandbox run in this subsystem. farero-intel is static only. (Dynamic analysis, if ever added, is a separate air-gapped project, out of scope.)
3. **No network for the sample.** Ingest and extraction run with network egress denied for the handling process (container with `--network none` / seccomp / firewall default-deny). The sample's own strings/URLs are data to parse, never to fetch.
4. **Hash.** Compute `sha256` (and keep `sha1`/`md5` only for cross-referencing legacy feeds). The sha256 is the sample's primary key and directory name.
5. **Provenance metadata.** Record: source, source URL/channel, collection timestamp (UTC), collector handle, original filename, stated version, submitter class (never submitter identity for helpline cases — a coarse class only), and a free-text acquisition note. Stored beside the sample as signed JSON.
6. **Dedup.** Two keys:
   - **File-hash dedup** (sha256): identical binaries collapse to one record with multiple provenance entries.
   - **Signing-cert-hash dedup**: extract the APK v2/v3 signing certificate, hash it (SHA-256 of the DER cert). Different builds signed by the same cert are flagged as the same author/family even when file hashes differ. This is the single most powerful stalkerware clustering key.

### 2.1 Partner / helpline intake scrubbing

Samples from survivor devices are scrubbed **before** entering the normal pipeline: strip and discard any bundled victim data (contacts DB, captured media, location logs, account tokens), keep only the application binary and manifest. The submitter is recorded as a class (e.g. "EU IPV helpline"), never as a person. No victim identifier is ever written to disk.

## 3. C2 / infrastructure mapping from static IOCs only

Input is strictly the IOCs the extractor (`apk-ioc-extraction.md`) pulls from the binary: hostnames, URLs, IP literals, embedded certs/pins, Firebase/cloud project IDs, API endpoints, bundle/package IDs, SDK keys, hardcoded tokens, signing cert, and notable strings. We correlate these; we do not visit them.

### 3.1 Clustering → family / campaign grouping

We group samples using static features only:
- **Signing-cert hash** (strongest): shared cert ⇒ same author.
- **Shared infrastructure strings**: common hostnames, URL templates, Firebase/GCP/AWS project IDs, bucket names, hardcoded API paths.
- **Package / namespace patterns**: `com.<brand>.*` lineage, reused class names, obfuscation-map fingerprints, reused native `.so` hashes.
- **Resource/asset hashes**: shared icons, dashboards, license strings.

Agreement across several of these promotes a **family** (same product line) or **campaign** (same operator run) label.

### 3.2 Passive enrichment — the allowed / forbidden line

The rule: **we read records that already exist in public/passive datasets; we never cause a new interaction with attacker systems.**

**ALLOWED (passive — someone else already observed it):**
- Passive DNS archives (Farsight/DNSDB, SecurityTrails, Circl.lu pDNS, Mnemonic) — historical resolutions others logged.
- Certificate Transparency logs (crt.sh, Censys CT, Cert Spotter) — issued-cert records.
- Historical / archived WHOIS and RDAP snapshots (WhoisXML history, DomainTools history).
- Shodan / Censys / ZoomEye **historical** records — banners those services already scanned and cached.
- abuse.ch (ThreatFox/URLhaus), VirusTotal **relations/passive** data, and public ASN/BGP/GeoIP databases (Team Cymru, MaxMind, RIR data).
- Internet archives (Wayback) for a C2 panel's past appearance.

**FORBIDDEN (active — Farero would be the one touching it):**
- Live DNS resolution we trigger against attacker domains (including "just an `A` lookup").
- Any connection to a host or endpoint: HTTP(S), TCP, TLS handshake, ping.
- Port scans, service fingerprinting, directory brute-forcing, running `nmap`/`masscan`/`nuclei` against the infra.
- Submitting attacker URLs to scanners that **fetch** them live (urlscan.io "public scan", Hybrid Analysis URL detonation) — that outsources the probe but still causes a hit. We may read **existing** urlscan results; we do not trigger new scans of attacker infra.
- Registering/sinkholing/sending to the C2.

Grey zone, treated as forbidden by default: on-demand passive lookups that a vendor fulfils by active scanning. When unsure whether a dataset is cached vs. live, assume live and stop.

### 3.3 Infrastructure relationship graph

We build a graph (stored in the shared IOC model, exported as STIX 2.1 relationships / MISP objects).

**Nodes:** sample (sha256), signing cert, domain/FQDN, IP, netblock/ASN, TLS certificate (by SHA-256), email/registrant (from historical WHOIS), cloud project ID / bucket, URL/endpoint, family, campaign.

**Edges (all provenance-stamped with the passive source and observation date):**
- sample —`signed-by`→ cert
- sample —`contacts (static)`→ domain/URL/IP  (static reference only, not an observed callback)
- domain —`resolved-to (pDNS, historical)`→ IP
- IP —`announced-by`→ ASN
- domain/IP —`presented-cert (CT/historical)`→ TLS cert
- domain —`registered-with (historical WHOIS)`→ registrant/email
- sample —`member-of`→ family —`part-of`→ campaign

Every edge carries confidence and the dataset it came from, so a reader can tell "statically referenced in binary" from "passively observed in the wild."

## 4. Legal and ethical guardrails

- **Unauthorized-access law** (CFAA, CMA 1990, Budapest Convention transpositions) is the hard boundary: section 3.2's forbidden list is how we stay inside it. No "it looked open" exception.
- **Responsible disclosure workflow:**
  1. Confirm family/infra statically.
  2. Notify the **hosting provider / registrar / cloud platform** (abuse contacts from RDAP) so they can act.
  3. Notify the relevant **national CERT/CSIRT** (e.g. CERT-FR, NCSC-UK, CISA) and, for app-store takedown, Google Play / the store.
  4. For public-interest exposure, brief trusted **journalists** (e.g. TechCrunch's Zack Whittaker, long-time stalkerware reporter) — hashes and findings, never victim data.
  5. Coordinate timing so takedowns do not tip off an abuser before victims are safe (IPV-specific: a sudden app removal can trigger retaliation — loop in the submitting helpline on timing).
- **Output destinations:** Echap's **stalkerware-indicators** (DIVD/Echap list — the de facto open home for stalkerware IOCs), **abuse.ch ThreatFox**, and relevant **MISP communities / the Coalition Against Stalkerware**. IOCs public; samples not.
- **Sample-sharing norms:** publish hashes and IOCs openly; share binaries only via MalwareBazaar-style vetted channels (MalwareBazaar, Koodous, VirusTotal for registered researchers) or direct trusted-researcher transfer. Never post a live sample to an open channel.
- **Citizen Lab and Amnesty Tech do NOT run open IOC intake.** They are approached per-case, researcher-to-researcher, for specific high-severity findings — not treated as a submission endpoint. Do not auto-forward anything to them.
- **No victim data leaves the pipeline**, in any disclosure, ever (restates constraint 2).

## 5. Researcher operational security

- Handle samples only in isolated, network-denied VMs/containers on dedicated hardware; never on a daily-driver device.
- Separate identity for sourcing: dedicated research accounts/handles, dedicated email, no personal identifiers, no reuse of personal usernames — especially on Telegram/forums where operators watch.
- Route sourcing traffic through VPN/Tor as appropriate; never let a research host's real IP touch a vendor or channel in a way that links to a person or to CabaneLab infrastructure carelessly.
- Treat vendor sites as potentially instrumented: visit via archived copies or isolated browser profiles; never register with a victim's or a real person's identity.
- Encrypt sample stores at rest; access-control provenance that contains any submitter class detail.
- Assume adversary counter-surveillance for IPV cases; protect submitting helplines and survivors above protecting research convenience.
- Log researcher actions for accountability, but keep those logs free of victim data.

## 6. Output and hand-offs

- **Everything is expressed in the shared IOC data model defined in farero-detect** (IOC model mapping to STIX 2.1 / MISP). Collection emits: sample records (sha256, cert hash, provenance), extracted IOCs, and the section 3.3 infrastructure graph as STIX relationships / MISP objects. No bespoke formats.
- **Feed into extraction:** the ingest pipeline (section 2) hands each isolated, hashed, deduped sample to the extractor subsystem (`apk-ioc-extraction.md`), which does the actual static IOC extraction. This doc owns sourcing + safe handling + correlation; the sibling doc owns the field-level schema and extraction logic.
- **Feed into disclosure:** clustered families and the infra graph flow to the section 4 disclosure workflow and to farero-detect's curated IOC feeds and detection rules (tagged to MITRE ATT&CK for Mobile).

**One-line boundary restated:** Farero reads the binary and the public record, builds the map, and hands it to people who are allowed to act. Farero never touches the target.
