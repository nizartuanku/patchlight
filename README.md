# Patchlight

**Self-hosted CVE prioritisation — patch what's exploited and yours, not what's loudest.**

40,000 CVEs a year. Five of them matter to you this week. Patchlight finds those
five. Tell it what you run — type it, paste CPEs, or upload an SBOM — and it
matches every CVE to your real inventory, then ranks the matches by whether
they're actually being exploited (**CISA KEV**), likely to be (**FIRST EPSS**),
and how severe (**CVSS**). You get a short, explained, ranked list — not a wall
of scores.

- **Matches CVEs to your stack** — a CVSS-9.8 in software you don't run is noise; Patchlight filters it out.
- **Ranks by real-world risk** — CISA Known-Exploited + EPSS probability + CVSS, with the numbers shown behind every ranking.
- **The daily diff** — a new CVE that now hits your stack, or one newly added to KEV, surfaces as a change; patched ones auto-resolve.
- **Three ways to load inventory** — product+version (auto-resolved to CPE), raw CPE, or a CycloneDX/SPDX SBOM.
- **Every finding is actionable** — "patch to ≥ x.y.z", with the exploit evidence attached.

> *CVSS tells you how bad a CVE could be. Patchlight tells you which of your CVEs are actually being exploited right now.*

## Self-hosted by design

Runs as a single binary or container on your infrastructure. **Your inventory
never leaves your network** — only CPE queries go to the public feeds (NVD, CISA
KEV, FIRST EPSS), never to us, and you can point them at a local mirror. No
telemetry. License validation is offline cryptography — no phone-home, ever.

**See the actual output** — [a real match against two named releases](docs/samples/): Apache httpd 2.4.49 and Log4j 2.14.1, checked for real against live NVD/CISA KEV/FIRST EPSS feeds, findings reported exactly as the API returned them.

## Quick start

```bash
# Docker — build the image from this repo first; there is no published patchlight image
docker build -t patchlight .
docker run -d -p 127.0.0.1:8425:8425 -v patchlight-data:/data patchlight

# Or the bare binary
./patchlight
```

Open `http://127.0.0.1:8425`, add what you run (product+version, a raw CPE, or an
SBOM), and see the CVEs that matter — ranked by exploitation, worst first.

## Feed access

Patchlight reads public vulnerability intelligence and needs outbound access to
it (or a local mirror):

- A free **NVD API key** (https://nvd.nist.gov/developers/request-an-api-key)
  raises the rate limit — pass it with `-nvd-api-key`.
- **Air-gapped?** Point Patchlight at local mirrors:
  `-nvd-cve-url … -nvd-cpe-url … -kev-url … -epss-url …` (each serving the same
  JSON shape as upstream). Only CPE queries are ever sent — never your inventory.

## Editions

| | Free (this repo) | Pro | Team |
|---|---|---|---|
| Inventory items | 150 | 500 | Unlimited |
| Manual + CPE input | ✅ | ✅ | ✅ |
| SBOM import (CycloneDX/SPDX) | ✅ (to the item cap) | ✅ | ✅ |
| KEV + EPSS + CVSS ranking | ✅ | ✅ | ✅ |
| Scan interval | Every 12 hours (fixed) | Custom + scan-now | Custom + scan-now |
| Alert channels | Webhook, syslog | + Email, Slack, Telegram | + PagerDuty, MS Teams |
| Offline / air-gapped mirror | ✅ | ✅ | ✅ |
| Support | Community | Email | Priority |

**Email, Slack, Telegram, PagerDuty and MS Teams are not available.** No current Patchlight build, free or paid, has a setting for them: every edition sends alerts by webhook and syslog, plus the SIEM export. Do not buy Pro or Team for those channels today.

**A custom scan interval is not available.** No current Patchlight build, free or paid, has a setting for it: every edition scans every 12 hours. Pro and Team add **Scan now** to the dashboard. Do not buy Pro or Team for a custom interval today.

**History is the same in every edition.** No current Patchlight build, free or paid, deletes old findings: resolved findings stay in the local database. Earlier versions of this table listed 30 days for Free, one year for Pro and unlimited history for Team; those limits were never built. Do not buy Pro or Team for longer history.

**Whop sells paid licences only.** Free: github.com/nizartuanku/patchlight — this repository is the free edition, Apache-2.0, no time limit; nothing on Whop is free, so try it here first.

Pro ($29/mo) and Team ($99/mo) licenses, each with a 14-day free trial:
**https://whop.com/nizar-tuanku/patchlight-cve-prioritizer?utm_source=github**

A license key activates instantly and validates **offline**. An expired key
returns to free limits.

The item limit and refresh interval of every edition are unchanged. Reports follow the same table in every Hexward tool:

| Reports | Free | Pro | Team |
|---|---|---|---|
| See results in the CLI and web UI | ✅ | ✅ | ✅ |
| Export a report as PDF or HTML | ✅ with "Free edition · hexwardlabs.com" in the header and footer of every page | ✅ no watermark | ✅ no watermark |
| Export raw data (JSON or NDJSON) | ✅ | ✅ | ✅ |
| Scheduled reports (built-in scheduler, written to a folder) | ❌ | ✅ | ✅ |
| Comparison reports (what changed between two runs) | ❌ | ✅ | ✅ |
| White-label (your client's logo and company name, no Hexward branding) | ❌ | ❌ | ✅ |

## Reports

The vulnerability report lists every tracked item, every CVE that needs attention with what to do about it (known-exploited first, then by EPSS), and what was resolved in the last 30 days. Open it from the dashboard (**HTML report**, **PDF report**), fetch `GET /api/report?format=pdf`, or write it from a shell next to the running server:

```sh
./patchlight report export -db patchlight.db -out reports              # PDF; add -format html for HTML
./patchlight report schedule -every weekly -hour 7 -out reports      # Pro and Team
./patchlight report compare -out reports                             # Pro and Team
```

A Free report is complete. It carries "Free edition · hexwardlabs.com" in the header and footer of every page and nothing is cut from it. In the Free edition `report schedule` and `report compare` print one line with the upgrade link and exit; scanning, the dashboard and `report export` are not affected.

`report schedule` writes the schedule next to the database (`patchlight.db.report-schedule.json`), and a running `patchlight` started with the same `-db` picks it up within a minute: daily, weekly on Monday or monthly on the 1st, at the hour you chose. Each run leaves the report and a JSON snapshot in the folder, and the last 12 runs are kept. `report compare` reads the two most recent snapshots and lists the items and findings that were added, removed or changed. `-off` turns the schedule off.

White-label (Team): add `-report-company "Acme Networks" -report-logo logo.png` to `patchlight` and to `patchlight report export`. The report then shows that name and logo and no Patchlight or Hexward branding.

Scheduled reports are written to a folder. Patchlight does not e-mail them. The findings as raw data are in `GET /api/findings` (JSON) and `GET /api/findings/export` (NDJSON) in every edition; there is no CSV export. The PDF uses the built-in Helvetica face, so text outside Latin-1 prints as `?` there, while the HTML report has no such limit.

## Working with the other Hexward tools

Every tool in the line can emit its findings as syslog, which is how they feed
each other:

```bash
patchlight -syslog loglight.internal:5514        # udp by default
patchlight -syslog loglight.internal:5514 -syslog-network tcp
```

One RFC 3164 frame per finding, severity mapped onto the syslog severity so
your collector's existing routing rules still work, and the source address
carried in `src=` when the finding has one.

Point it at [Loglight](https://github.com/nizartuanku/loglight) and its findings
land next to Loglight's own detections: a Decoy trip from an address Loglight
already saw port-scanning is raised as one critical incident with the timeline
attached, rather than two alerts you have to join up yourself. Any other syslog
collector works too — there is nothing Hexward-specific about the format.

Available on every tier, free included.

## Send findings to your SIEM (Wazuh, Splunk, Elastic)

Every finding Patchlight opens or resolves can leave as one
[Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md)
event (`hexward.finding/1`), the same shape every Hexward tool emits. Write a
SIEM rule once and it covers the whole line. **Available in every edition,
Free included.**

```bash
# NDJSON file for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent
patchlight -export-file /var/log/hexward/patchlight.ndjson

# Splunk HTTP Event Collector (token read from a file, never a flag)
patchlight -hec-url https://splunk.example:8088 -hec-token-file /etc/hexward/hec.token

# Syslog as HFS JSON or CEF, RFC 5424 by default, over udp, tcp or tls
patchlight -syslog wazuh.example:5514 -syslog-format json -syslog-network tcp
patchlight -syslog siem.example:6514 -syslog-format cef -syslog-network tls -syslog-ca-file ca.pem

# Webhook with the same events, authenticated with a shared secret
patchlight -webhook https://hooks.example/hexward -webhook-format v2 -webhook-secret-file secret.txt
```

Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh)
(decoder and rules, tested on Wazuh 4.14.9) and
[TA-hexward](https://github.com/nizartuanku/TA-hexward) (Splunk add-on).

| Flag | Default | Meaning |
|---|---|---|
| `-export-file` | off | Append HFS NDJSON to this file |
| `-hec-url`, `-hec-token-file`, `-hec-index`, `-hec-ca-file` | off | Splunk HEC; sourcetype `hexward:finding` |
| `-syslog-format` | `kv` | `kv` (original key=value line), `json` (HFS) or `cef` |
| `-syslog-network` | `udp` | `udp`, `tcp`, or `tls` (json/cef only; certificates are always verified) |
| `-syslog-rfc` | `5424` | Header for json/cef: `5424` or `3164` |
| `-webhook-format` | `v1` | `v1` (original digest) or `v2` (HFS events) |
| `-webhook-secret-file` | off | Shared secret sent as `X-Hexward-Token` (v1 and v2) |
| `-export-evidence` | `redacted` | `redacted` drops secret-like evidence keys; `none` sends no evidence |

Live export carries changes (`opened`, `resolved`). To load what already
exists, pull a snapshot once:
`curl -s http://127.0.0.1:8425/api/findings/export`.

## AI Assist (optional)

Patchlight can explain a finding in plain language with a small language model that runs on
your own hardware. It is off by default. Turn it on by starting a
[hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar and pointing Patchlight at it:

```sh
patchlight -ai-assist-url http://127.0.0.1:8435
```

Each finding then gets an **✨ Explain** button. The model writes what the finding means and
what to verify before you act. It also gets a fixed disclaimer.

- **The engine still decides.** The model receives one finding after Patchlight has produced it.
  It cannot add, remove, re-score or close a finding. If the sidecar is off, slow or broken,
  the button shows a short note and nothing else changes.
- **What leaves the process.** One finding: its check, title, target, severity, status,
  remediation and a sanitised copy of its evidence. Keys that look like secrets (password,
  token, secret, private, credential, cookie, session, signature and similar) are dropped
  first. Nothing goes to the internet. The sidecar runs where you run it.
- **Editions.** The free edition works with a sidecar on the same host. That is the `lab`
  profile, SmolLM3-3B. Pro and Team can also use one dedicated AI host for several products,
  or your own OpenAI-compatible endpoint, through `-ai-assist-key-file`. The recommended
  profile there is `smb` (Phi-4-mini-instruct). Enterprise uses Qwen3.5 (9B, or 35B-A3B as the benchmark tier) or your own endpoint.
- **Language.** English is the supported language in this release. `-ai-assist-lang id`
  (Bahasa Indonesia) remains as an unsupported preview. More languages will be added based on
  demand.
- **Honest limit.** Small local models sometimes add general background that is not in the
  evidence. For example, they may name a well-known attack, and that background can be wrong.
  Treat the explanation as a starting point. The finding, its evidence and its fix text remain
  the record, which is why every explanation carries the "verify against raw findings" line.
- **Speed.** On a CPU-only machine an explanation takes about 15–50 seconds, depending on the
  model. Measurements are in hexward-ai's `docs/TIERS.md`.

Environment equivalents: `PATCHLIGHT_AI_ASSIST_URL`, `PATCHLIGHT_AI_ASSIST_KEY_FILE`,
`PATCHLIGHT_AI_ASSIST_LANG`, `PATCHLIGHT_AI_ASSIST_NO_THINKING=1`.

## Honest limits

- Patchlight **prioritises** vulnerabilities; it does not **scan** hosts to
  discover what's installed — you supply inventory (manually, by CPE, or via
  SBOM). Pair it with an SBOM generator for automatic inventory.
- If the CISA KEV catalogue cannot be loaded from www.cisa.gov or from CISA's
  GitHub mirror, findings are still ranked, by EPSS and CVSS only. Each one
  then says "KEV not checked" and the report counts them; treat that ranking
  as incomplete until the feed is back.
- Accuracy depends on NVD's CPE data and your inventory's precision — every
  finding shows the matched CPE and version range so you can sanity-check.
- **A name Patchlight has never seen may still resolve to the wrong CPE.**
  Product names are resolved to the token NVD indexes (which is not always the
  name on the box: "Apache HTTP Server" is `http_server`, an operating system is
  part `o`, not `a`). Known-awkward names are handled from a built-in table so
  this works with no network; anything else falls back to a normalised token,
  and a token NVD does not use finds nothing. The same is true of the version
  string: NVD indexes distribution releases with an explicit minor, so `Debian
  12` is stored as `debian_linux 12.0` (Patchlight adds the `.0` for operating
  systems, but no rule covers every product). **A target with zero findings is
  the case to check first** — open it and confirm the CPE is the one NVD uses.
- The vendor field is left wildcarded on purpose. Measured against NVD, a
  wildcard vendor matched the vendor-specific CVE count everywhere it was tried
  and found more in two cases; a guessed vendor can only narrow the search, and
  narrowing on a guess is how a scanner reports "nothing found" for a product
  that has thousands of CVEs.
- KEV is curated (not exhaustive); EPSS is a probability. Both are shown as
  numbers, not black-box verdicts.
- Not a patch-deployment tool, and not a replacement for a host vuln scanner — a
  high-signal prioritiser that complements one.
- **Some matches are about an add-on, not about the item itself.** When NVD
  names your software only as the platform for another product, for example
  Apache httpd for the ModSecurity module, Patchlight still writes "affects
  apache http_server". Measured on 31 December 2026 with release 0.2.2: 12 of
  the 99 findings for httpd 2.4.49. The evidence of such a finding has an empty
  `matched_cpe`; it matters only if you run that add-on.
- **An item whose lookup fails is listed as "not scanned", with the reason**, and is tried again within 15 minutes. Patchlight does not send an alert for this: look at the dashboard, the report or the service log. Releases up to 0.2.1 showed such an item as one without CVEs.
- **Removing an item leaves its open findings behind in this release.** Nothing scans the item any more, so they cannot resolve on their own: they stay open and keep counting in the dashboard and the vulnerability report, also after a restart. Press **Suppress** on each of them, before or after you remove the item.

## Built by

Nizar Tuanku — Cybersecurity Tools + AI. Part of the Hexward line of
self-hosted security tools:
[CertLight](https://whop.com/nizar-tuanku/certlight-tls-monitor?utm_source=github) (certs),
[Attack Surface Monitor](https://whop.com/nizar-tuanku/attack-surface-monitor?utm_source=github) (exposure),
[Decoy](https://whop.com/nizar-tuanku/decoy-canary-honeypots?utm_source=github) (intrusion) — and
Patchlight tells you what to patch first.
