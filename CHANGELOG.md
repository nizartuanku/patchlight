# Changelog

## Unreleased

- Docs: the README says plainly that history is the same in every edition. No current build deletes old findings; the per-edition history limits in the edition table were never built.
- Docs: `docs/samples/` is a new run of the 0.2.2 release: 109 findings, 6 of them on CISA KEV. The previous sample came from 0.1.3 and advised patching Log4j 2.14.1 "to ≥ 2.3.1", an older release; the current release names the right branch.
- Docs: Honest limits says that some CVEs are listed for the platform of another product (Apache httpd for ModSecurity, for example), and how to recognise them.

## 0.2.2 — 2026-12-30

- **Items that cannot be scanned no longer look clean.** When a scan failed (NVD or your mirror could not be reached or answered with an error), Patchlight said nothing: the dashboard showed the item with 0 findings, exactly like one that was scanned and had none. Now the dashboard opens with the items that were not scanned and why, each row shows when it was last scanned, and "All clear" appears only when every item was scanned.
- **A failed scan is tried again after 30 seconds**, then with growing pauses of up to 15 minutes, instead of at the next scheduled scan. The service log names the item and the reason.
- `GET /api/targets` has new fields: `scan` (`ok`, `failed` or `pending`), `scan_error`, `last_success`, `last_attempt`, `next_try` and `failures`. `GET /api/summary` has `not_scanned` and `pending`. Existing fields are unchanged.
- **The report names what was not scanned.** It has a "Not scanned" count and table, a warning at the top, and "not scanned" instead of "none" in the item table. This applies to exported, scheduled and comparison reports too.
- The database gains one table, `scan_status`. Nothing needs to be migrated, and an older release ignores it.
- Docs: the README says plainly that the custom scan interval in the edition table is not in any current build.
- Docs: Honest limits in the README now says that removing an item leaves its open findings behind, and how to clear them.
- Docs: the README says plainly that the email, Slack, Telegram, PagerDuty and MS Teams channels in the edition table are not in any current build. Webhook, syslog and the SIEM export are.

## 0.2.1 — 2026-12-23

- **Fixed: findings for the wrong version, and missing findings.** Patchlight asked NVD with `virtualMatchString`, which compares CPE match strings and ignores version ranges. Measured on 23 December 2026 for Apache httpd 2.4.49: 165 CVEs came back, 150 of them for other versions (CVE-2011-3368, matched on http_server 1.3, among them), and 84 CVEs that do affect 2.4.49 were missing. Patchlight now asks by `cpeName` whenever the item has a vendor, product and version, and keeps a CVE only when one of its matches for that product covers the item's version. The same item now returns 99 findings. `virtualMatchString` remains the fallback for an item without a vendor or version, with the same version filter applied to the answer.
- **Fixed: the known-exploited check could be missing without a word.** `www.cisa.gov` refuses some networks with HTTP 403. When that happened every finding was ranked without KEV and nothing said so: CVE-2021-41773 came out as P2. Patchlight now falls back to CISA's own mirror of the catalogue (`github.com/cisagov/kev-data`), and treats an empty or non-JSON answer as a failure rather than as an empty catalogue.
- **If KEV still cannot be loaded, the finding says so.** The title carries "KEV not checked", the evidence has `kev_checked: false`, the report adds a "Ranked without the KEV check" count and a line under the title, and the server logs the failure once (and once more when the feed is back). A `-kev-url` you set yourself is used as given, with no fallback.
- After upgrading, findings created by 0.2.0 or earlier for another version of an item resolve on the next refresh, and the missing ones appear.

## 0.2.0 — 2026-12-23

- **Reports: free edition now watermarked; scheduled and comparison reports in Pro; white-label in Team.** Patchlight had no report before this release, so nothing that worked in 0.1.6 is taken away. The item limit, refresh interval and history of every edition are unchanged.
- **New: the vulnerability report**, as PDF or HTML. It lists every tracked item, every CVE that needs attention with what to do about it (known-exploited first, then by EPSS), and what was resolved in the last 30 days. Dashboard links, `GET /api/report?format=html|pdf`, and `patchlight report export`.
- **Free.** The report is complete and carries "Free edition · hexwardlabs.com" in the header and footer of every page.
- **Pro and Team.** No watermark. `patchlight report schedule -every daily|weekly|monthly` writes the report to a folder on a schedule; a running server picks the schedule up within a minute. `patchlight report compare` (and `GET /api/report/compare`) shows the items and findings added, removed or changed between the two most recent stored runs.
- **Team.** White-label: `-report-company` and `-report-logo` replace Patchlight and Hexward branding with your client's name and logo.
- In the Free edition `report schedule` and `report compare` print one line with the upgrade link and exit with status 2. Nothing else is blocked.
- Reports are rendered by `internal/reportkit` (hexward-report-kit 0.1.1), the renderer shared by the Hexward tools.

### Documentation
- `docs/CONCEPTS.md`: the download commands now point at a release tag (`v0.2.0` in this release) instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.1.6 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- Docs: the README byline now reads "Nizar Tuanku — Cybersecurity Tools + AI."

## 0.1.5 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.1.4 — 2026-10-28

- **Send findings to your SIEM, in every edition.** Findings now leave Patchlight as [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md) events (`hexward.finding/1`), the shape every Hexward tool shares. New outputs: an NDJSON file (`-export-file`) for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent; Splunk HTTP Event Collector (`-hec-url`, `-hec-token-file`); syslog as HFS JSON or CEF (`-syslog-format json|cef`), RFC 5424 by default or 3164, over udp, tcp or tls with verified certificates; and webhook v2 (`-webhook-format v2`). Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and [TA-hexward](https://github.com/nizartuanku/TA-hexward).
- **New `GET /api/findings/export`** returns the current findings as HFS `snapshot` events (NDJSON), so a SIEM can load existing state before it follows changes.
- **Evidence leaves redacted.** Secret-like evidence keys (password, token, secret, session, …) are dropped at every level before any export; `-export-evidence none` sends no evidence at all.
- **Fix: the webhook secret is now actually sent.** `-webhook-secret-file` sets the `X-Hexward-Token` header for webhook v1 and v2; before, the command line had no way to set it.
- Defaults are unchanged: `-syslog` still sends the original key=value lines (`-syslog-format kv`) and `-webhook` the original digest (`-webhook-format v1`), so Loglight and existing receivers keep working untouched.
- Docs: `docs/samples/` added — a real match against two named CVEs (Apache httpd 2.4.49, Apache Log4j 2.14.1) run on the free edition against live NVD/CISA KEV/FIRST EPSS feeds, findings exported as the API returned them.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.1.3 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding.** When Patchlight is started
  with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar
  explains a finding in plain language and lists what to verify. The engine remains the only
  source of findings and severity. Only one sanitised finding is sent (secret-like evidence keys
  are dropped). Any AI failure shows a quiet note and changes nothing. Free edition: a sidecar on
  the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai` and `POST /api/findings/explain`, covered by tests for: AI off, bad config,
  sanitising, tier gating, sidecar down, and bad requests.
- **The CONCEPTS install block and the free-edition cap now say what the binary does.** `docs/CONCEPTS.md` carried an install block that had never been run and a free-edition figure that predated the change to 150 items. Both are corrected against the released archive and the tier table in the code.
- **`scripts/first-run.sh` — one command from a clean machine to a working dashboard.** It resolves the latest release at run time rather than pinning a tag, verifies the download against `SHA256SUMS` with no `--ignore-missing`, extracts, starts the binary and polls the dashboard until it answers. If the port is already taken it says so instead of letting the binary exit a second later and read like a broken product (`FIRST_RUN_PORT` overrides).
- **The first-run script names the GitHub API rate limit.** Step 1 resolves the latest release through the unauthenticated GitHub API, capped at 60 calls per hour per address. When that budget is gone the script used to report "cannot reach api.github.com", which reads like a network fault or a dead product; it now reports the rate limit and when it resets.

## 0.1.2 — 2026-09-07

### The free edition now holds 150 inventory items

The free tier carried a 25-item cap inherited from an earlier product, well
below the size of the estate most people want to point it at first. Free now
holds **150 items**. Pro stays at 500, Team stays unlimited.

The edition table in the README had drifted from the code in three other rows,
and the code was right every time: the free scan interval is every 12 hours and
fixed, free alert channels are webhook **and** syslog, and the offline /
air-gapped mirror flags were never gated by tier at all. The table now says what
the binary does. The tests that pinned the free limit read the tier table instead
of a hardcoded number, so the next change to a cap cannot quietly break them.

### Verification identifiers renamed to Hexward

The HTTP header, DNS TXT label and well-known file used to prove domain
ownership still carried the pre-rename brand. They are now `X-Hexward-Token`,
`_hexward-verify.<domain>` and `/.well-known/hexward-verify.txt`.

Nothing already installed breaks. Verification accepts either the old or the new
name, and the webhook sends both headers, so a receiver written against the old
one keeps working with no change at either end. The old names are removed on
**1 March 2027**. New installations, the wizard and the documentation show only
the new names.

### Where the paid editions are, from inside the product

The licence panel, the footer, and the message you get when a free-edition limit
is reached now all point at the product page. No banner, no modal, no countdown —
the free edition is meant to be useful on its own.

### docs/CONCEPTS.md

A new document on what Patchlight is reasoning about: CPE, KEV, EPSS, and why a
target that returns no findings is the first thing to check rather than the last.

## 0.1.1 — 2026-09-06

### Targets that returned no findings at all

Free-text product names were turned into CPEs by lowercasing them, replacing
spaces with underscores, and always saying part `a`. Measured against the live
NVD API, that is right for most application packages and returns *exactly zero*
for the rest — and zero looks identical to "you have no vulnerabilities":

| target | old CPE | old | correct |
|---|---|---|---|
| nginx 1.24.0 | `a:*:nginx` | 2 | 2 |
| OpenSSH 9.6 | `a:*:openssh` | 19 | 19 |
| OpenSSL 3.0.11 | `a:*:openssl` | 32 | 31 |
| MySQL 8.0.35 | `a:*:mysql` | 87 | 87 |
| Apache HTTP Server 2.4.57 | `a:*:apache_http_server` | **0** | 53 |
| Linux Kernel 6.8 | `a:*:linux_kernel` | **0** | 6,582 |
| Ubuntu Linux 22.04 | `a:*:ubuntu_linux` | **0** | 59 |
| Windows Server 2019 | `a:*:windows_server_2019` | **0** | 5,255 |
| Debian 12 | `a:*:debian_linux:12` | **0** | 294 |

Three causes, all now fixed:

- **The part field.** NVD indexes an operating system under `o`. A query that
  says `a` cannot see it, so every OS target reported a clean bill of health.
  The Linux kernel alone accounts for 6,582 CVEs that were invisible.
- **The product token.** "Apache HTTP Server" is indexed as product
  `http_server`; gluing the vendor word into the product finds nothing.
- **The version string.** NVD stores distribution releases with an explicit
  minor. `debian_linux 12` returns 0 CVEs and `12.0` returns 294;
  `enterprise_linux 9` returns 3 and `9.0` returns 595; `centos 7` returns 0 and
  `7.0` returns 2. A bare major version on an operating system now gets its
  `.0`. The rule is confined to operating systems on purpose — `tomcat 9` and
  `tomcat 9.0` both return 14, so applications neither need it nor should be
  disturbed by it.

Names are now resolved through a built-in table plus part inference, so it works
with no network — which matters for an air-gapped install, where the NVD
dictionary resolver is not reachable at all.

**What was *not* the cause, despite being the prime suspect: the wildcard
vendor.** `cpe:2.3:a:*:http_server` returns 53 CVEs against 51 for
`cpe:2.3:a:apache:http_server`, and `o:*:linux_kernel` matches
`o:linux:linux_kernel` exactly at 6,582. The wildcard never lost a CVE and twice
found more, so it stays: a guessed vendor can only narrow the search.

The NVD dictionary resolver had the same two faults at its own layer — it
required a `cpe:2.3:a:` prefix (so no operating system could ever be resolved)
and took whichever entry the keyword search returned first (so a search for a
product could resolve to a plugin for it). It now scores candidates against the
normalised product token and accepts any part.

Measured on the same 25-target estate afterwards: **24 of 25 targets returned
findings, and the 25th was Debian**, whose `.0` rule was written from that
result — so 25 of 25 once it landed. Before, 4 of the 12 targets checked in
detail returned nothing at all.

### Findings no longer carry another product's fix version

A CVE that requires two products present at once lists both in one
configuration — CVE-2019-0190 is the real case, an AND of Apache httpd and
OpenSSL. Version evidence was taken from the first vulnerable `cpeMatch` in the
configuration, so an OpenSSL owner was told their fix version was an httpd
release number. The CVE was right; the evidence was another product's, which is
worse, because the evidence is what someone acts on.

Version evidence now comes only from a `cpeMatch` that names the target's own
product. When a configuration never names it, no version evidence is reported at
all — an empty field is honest, a borrowed one is not.
