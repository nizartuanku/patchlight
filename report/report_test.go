package report

import (
	"testing"
	"time"

	"github.com/nizartuanku/patchlight/core"
	"github.com/nizartuanku/patchlight/store"
)

func TestBuildNamesItemsAndPutsExploitedFirst(t *testing.T) {
	const item = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	rec := func(cve string, kev bool, epss float64) store.Record {
		return store.Record{Finding: core.Finding{Target: item, Check: "cve", Title: cve + " affects apache http_server 2.4.49",
			Severity: core.SeverityHigh, Remediation: "Upgrade.", Status: core.StatusOpen, FirstSeen: now,
			Evidence: map[string]any{"cve": cve, "kev": kev, "epss": epss}}}
	}
	d := Build("Patchlight", "host", []store.Record{rec("CVE-2020-0001", false, 0.10), rec("CVE-2021-41773", true, 0.05), rec("CVE-2019-0002", false, 0.90)}, []string{item}, now)
	if got := d.Tables[0].Rows[0][0]; got != "apache http_server 2.4.49" {
		t.Fatalf("item name: %q", got)
	}
	want := []string{"apache http_server 2.4.49 · CVE-2021-41773", "apache http_server 2.4.49 · CVE-2019-0002", "apache http_server 2.4.49 · CVE-2020-0001"}
	for i, w := range want {
		if got := d.Tables[1].Rows[i][0]; got != w {
			t.Errorf("row %d: got %q, want %q", i, got, w)
		}
	}
}
