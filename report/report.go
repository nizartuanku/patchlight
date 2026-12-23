// Package report turns Patchlight's findings into the report a manager, a
// client or an auditor reads. It only shapes the data; rendering, the Free
// watermark and white-label live in internal/reportkit, shared by every
// Hexward tool.
package report

import (
	"fmt"
	"sort"
	"time"

	"github.com/nizartuanku/patchlight/core"
	"github.com/nizartuanku/patchlight/cpe"
	"github.com/nizartuanku/patchlight/internal/reportkit"
	"github.com/nizartuanku/patchlight/license"
	"github.com/nizartuanku/patchlight/store"
)

// Slug is Patchlight's product path on Whop, used in upgrade links.
const Slug = "patchlight-cve-prioritizer"

// Base is the file-name stem of stored report runs.
const Base = "patchlight-report"

// Options maps the running licence to how a report is rendered.
func Options(tier license.Tier, b reportkit.Branding) reportkit.Options {
	return reportkit.Options{Edition: reportkit.ParseEdition(string(tier)), Branding: b}
}

func rank(s core.Severity) int {
	switch s {
	case core.SeverityCritical:
		return 4
	case core.SeverityHigh:
		return 3
	case core.SeverityMedium:
		return 2
	case core.SeverityLow:
		return 1
	}
	return 0
}

// Build assembles the certificate report: one row per monitored item, every
// finding that still needs attention with what to do about it, and what was
// resolved in the last 30 days. targets are the canonical target names
// being monitored, so one with nothing wrong still appears.
func Build(product, scope string, recs []store.Record, targets []string, now time.Time) reportkit.Data {
	d := reportkit.Data{Product: product, Title: "Vulnerability and patch report", Subtitle: scope, Generated: now}

	type hostRow struct {
		open  int
		worst core.Severity
	}
	hosts := map[string]*hostRow{}
	for _, t := range targets {
		hosts[t] = &hostRow{}
	}
	var active, resolved []store.Record
	counts := map[core.Severity]int{}
	for _, r := range recs {
		switch r.Status {
		case core.StatusResolved:
			if r.ResolvedAt != nil && now.Sub(*r.ResolvedAt) <= 30*24*time.Hour {
				resolved = append(resolved, r)
			}
			continue
		case core.StatusOpen:
			h := hosts[r.Target]
			if h == nil {
				h = &hostRow{}
				hosts[r.Target] = h
			}
			h.open++
			if rank(r.Severity) > rank(h.worst) || h.worst == "" {
				h.worst = r.Severity
			}
			counts[r.Severity]++
		}
		active = append(active, r)
	}
	open := 0
	for _, n := range counts {
		open += n
	}
	d.KPIs = []reportkit.KPI{
		{Label: "Items tracked", Value: fmt.Sprint(len(hosts))},
		{Label: "Open findings", Value: fmt.Sprint(open)},
		{Label: "Critical", Value: fmt.Sprint(counts[core.SeverityCritical])},
		{Label: "High", Value: fmt.Sprint(counts[core.SeverityHigh])},
		{Label: "Resolved, last 30 days", Value: fmt.Sprint(len(resolved))},
	}

	ht := reportkit.Table{Key: "hosts", Title: "Items", Cols: []string{"Item", "Open findings", "Worst severity"}}
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := hosts[names[i]], hosts[names[j]]
		if rank(a.worst) != rank(b.worst) {
			return rank(a.worst) > rank(b.worst)
		}
		if a.open != b.open {
			return a.open > b.open
		}
		return names[i] < names[j]
	})
	for _, n := range names {
		h := hosts[n]
		worst := string(h.worst)
		if h.open == 0 {
			worst = "none"
		}
		ht.Rows = append(ht.Rows, []string{itemName(n), fmt.Sprint(h.open), worst})
	}
	if len(ht.Rows) == 0 {
		ht.Note = "No software or hardware items are being tracked yet."
	}

	ft := reportkit.Table{Key: "findings", Title: "Findings that need attention", Cols: []string{"Finding", "Severity", "Status", "What was found", "What to do", "First seen"}}
	sort.Slice(active, func(i, j int) bool {
		a, b := active[i], active[j]
		if rank(a.Severity) != rank(b.Severity) {
			return rank(a.Severity) > rank(b.Severity)
		}
		if x, y := urgency(a), urgency(b); x != y {
			return x > y
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return label(a) < label(b)
	})
	for _, r := range active {
		ft.Rows = append(ft.Rows, []string{label(r), string(r.Severity), string(r.Status), r.Title, r.Remediation, day(r.FirstSeen)})
	}
	if len(ft.Rows) == 0 {
		ft.Note = "No open, acknowledged or suppressed findings."
	}

	rt := reportkit.Table{Key: "resolved", Title: "Resolved in the last 30 days", Cols: []string{"Finding", "Severity", "What was found", "Resolved"}}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].ResolvedAt.After(*resolved[j].ResolvedAt) })
	for _, r := range resolved {
		rt.Rows = append(rt.Rows, []string{label(r), string(r.Severity), r.Title, day(*r.ResolvedAt)})
	}
	unchecked := 0
	for _, x := range active {
		if c, ok := x.Evidence["kev_checked"].(bool); ok && !c {
			unchecked++
		}
	}
	if unchecked > 0 {
		d.KPIs = append(d.KPIs, reportkit.KPI{Label: "Ranked without the KEV check", Value: fmt.Sprint(unchecked)})
		if d.Subtitle != "" {
			d.Subtitle += " · "
		}
		d.Subtitle += fmt.Sprintf("the CISA KEV feed could not be loaded for %d finding(s); their ranking has no known-exploited check", unchecked)
	}
	d.Tables = []reportkit.Table{ht, ft, rt}
	return d
}

func day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2 Jan 2006")
}

// itemName is the short name of a tracked item ("apache http_server 2.4.49")
// when the target is a CPE, and the target itself otherwise.
func itemName(target string) string {
	if p, err := cpe.Parse(target); err == nil {
		return p.Label()
	}
	return target
}

// label names one finding in the report: the item and the CVE that affects it.
func label(r store.Record) string {
	id := r.Check
	if v, ok := r.Evidence["cve"].(string); ok && v != "" {
		id = v
	}
	return itemName(r.Target) + " · " + id
}

// urgency orders findings of one severity: known-exploited first, then by the
// probability of exploitation (EPSS).
func urgency(r store.Record) float64 {
	u := 0.0
	if kev, _ := r.Evidence["kev"].(bool); kev {
		u = 2
	}
	if e, ok := r.Evidence["epss"].(float64); ok {
		u += e
	}
	return u
}
