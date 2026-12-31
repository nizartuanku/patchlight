# Sample run

This is real Patchlight output, not a mockup. Two well-known vulnerable
releases — Apache HTTP Server 2.4.49 and Apache Log4j 2.14.1 — were registered on a lab
instance of the free edition as CPE targets, matched for real against the
live NVD, CISA KEV, and FIRST EPSS feeds, and the findings exported exactly
as the API returned them — nothing in
[`sample-findings.json`](sample-findings.json) or
[`sample-summary.json`](sample-summary.json) was hand-edited.

**Source:** the public release archive of Patchlight 0.2.2, free edition, run
on 31 December 2026 with AI Assist turned off so this sample shows the matching engine on its own, not a
model's narration. The two releases carry some of the best-documented
CVEs in CISA's Known Exploited Vulnerabilities (KEV) catalog — chosen precisely because anyone can verify the matches
independently against NVD. No customer inventory is reproduced here.

## What was registered

| Target (CPE 2.3) | What it's built to demonstrate |
|---|---|
| `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` | the 2021 path-traversal/RCE pair (CVE-2021-41773 / CVE-2021-42013) that put Apache httpd 2.4.49 on CISA's KEV catalog within days of disclosure |
| `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*` | Log4Shell (CVE-2021-44228) — the single most consequential Java CVE of the decade |

Free tier allows 150 inventory items — this sample uses 2, confirmed by
`GET /api/summary` in `sample-summary.json` (`"targets":2,"max_targets":150`).
Both targets got their first scan immediately on registration — free tier's
fixed 12-hour interval governs *re*-scans, not the first one ("five minutes
to first value", per `sched.Scheduler.AddTarget`).

## What Patchlight found

**109 open findings total: 6 critical, 13 high, 60 medium, 30 low** — the
exact counts in `GET /api/summary`.

| Target | CVE | Priority | KEV | EPSS | CVSS | Severity |
|---|---|---|---|---|---|---|
| `apache:http_server:2.4.49` | CVE-2021-41773 | P1 | ✅ 2021-11-03 | 1.00 | 9.8 | **critical** |
| `apache:http_server:2.4.49` | CVE-2021-42013 | P1 | ✅ 2021-11-03 | 1.00 | 9.8 | **critical** |
| `apache:http_server:2.4.49` | CVE-2024-38475 | P1 | ✅ 2025-05-01 | 1.00 | 9.1 | **critical** |
| `apache:http_server:2.4.49` | CVE-2024-38474 | P1 | ✅ 2026-12-16 | 0.05 | 9.8 | **critical** |
| `apache:log4j:2.14.1` | CVE-2021-44228 (Log4Shell) | P1 | ✅ 2021-12-10 | 1.00 | 10.0 | **critical** |
| `apache:log4j:2.14.1` | CVE-2021-45046 (Log4Shell follow-up) | P1 | ✅ 2023-05-01 | 1.00 | 9.0 | **critical** |
| `apache:http_server:2.4.49` | CVE-2021-41524 | P3 | — | 0.25 | 7.5 | medium |

All 6 critical findings are on CISA KEV (confirmed exploited in the wild),
which is exactly why Patchlight ranks them P1 ahead of the other 103 — see
`sample-findings.json` for all 109 rows with full evidence.

CVE-2024-38474 shows why the KEV check matters. Its EPSS is only 0.05, so by
probability alone it would not stand out. CISA added it to KEV on 16 December
2026, and that puts it in P1.

httpd 2.4.49 alone carries 99 of the 109 findings and log4j 2.14.1 the other
10 — both are genuinely old, unpatched point releases, so the real NVD
dataset returns every CVE it lists for that version, not a curated handful.

**12 of httpd's 99 findings are not about httpd itself.** They are CVEs from
2007 to 2013 in software that runs on top of it, such as ModSecurity,
mod_perl and mod_pagespeed. NVD lists httpd there as the platform, not as the
vulnerable product, and Patchlight 0.2.2 still words them as "affects apache
http_server 2.4.49". You recognise them by an empty `matched_cpe` in the
evidence. All 12 are P3 or P4. They matter only if you run that add-on.

Most of a list this long can wait, and the ranking says which part cannot: of
httpd's 99, only 4 are on
CISA KEV; of log4j's 10, only 2 are (Log4Shell itself and its incomplete-fix
follow-up, CVE-2021-45046). All 6 KEV hits are ranked P1, strictly ahead of
the other 103 findings regardless of raw CVSS score.

Log4Shell's finding carries `"fixed_version":"2.15.0"` and
`"version_range":"≥ 2.13.0, < 2.15.0"`, taken from the NVD range that covers
2.14.1. Patchlight's remediation text (`"Patch apache log4j 2.14.1 to ≥ 2.15.0."`)
is generated from that same field, not written by hand. Each finding speaks for
one CVE only: the follow-up, CVE-2021-45046, asks for 2.16.0, so patch to the
highest version named for an item.

**If you saw this sample before 31 December 2026:** the previous run, made with
0.1.3, told you to patch Log4j 2.14.1 "to ≥ 2.3.1", which is an older release.
Patchlight had picked the range of a different branch. The current release
picks the one that covers your version.

## Reading the evidence honestly

Every finding carries the advisory text NVD actually returned for that
match — CVE ID, CVSS vector, the live EPSS probability, the KEV listing date
when present, and the fixed-version range — in `evidence` in
`sample-findings.json`. Nothing is summarized away.

This sample does not show SBOM import (CycloneDX/SPDX), the "daily diff"
feature (a new CVE or a newly-patched one surfacing as a *change* needs two
scans over time — this is one point in time), on-demand scan-now, or
notifications (webhook and syslog, in every edition) — those exist and are
covered by the engine's own unit tests (`sched/scheduler_test.go`, `patchlight/patchlight_test.go`);
this sample is a real run against two real releases, not a tour of every
feature.
