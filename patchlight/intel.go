package patchlight

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/nizartuanku/patchlight/cpe"
	"github.com/nizartuanku/patchlight/epss"
	"github.com/nizartuanku/patchlight/kev"
	"github.com/nizartuanku/patchlight/nvd"
)

// LiveIntel is the production Intel: it asks NVD which CVEs affect a CPE, then
// enriches each with CISA KEV membership and FIRST EPSS probability. KEV and
// EPSS are best-effort — if a feed is unavailable the CVEs still surface with
// their CVSS, just without that enrichment, rather than the whole scan failing.
// The providers cache internally, so a CVE affecting many inventory items is
// enriched once, not once per item.
type LiveIntel struct {
	NVD  *nvd.Client
	KEV  *kev.Provider
	EPSS *epss.Provider

	mu      sync.Mutex
	kevDown string // last KEV error that was logged; "" while the feed loads
}

// noteKEV logs a change in KEV availability once, not on every target.
func (l *LiveIntel) noteKEV(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	l.mu.Lock()
	changed := msg != l.kevDown
	l.kevDown = msg
	l.mu.Unlock()
	if !changed {
		return
	}
	if msg == "" {
		fmt.Fprintln(os.Stderr, "patchlight: CISA KEV feed loaded again; new scans carry the known-exploited check")
		return
	}
	fmt.Fprintln(os.Stderr, "patchlight: CISA KEV feed could not be loaded ("+msg+"); findings are ranked without the known-exploited check and say so")
}

// CVEsFor implements Intel.
func (l *LiveIntel) CVEsFor(ctx context.Context, target cpe.CPE) ([]Vuln, error) {
	raw, err := l.NVD.CVEsFor(ctx, target)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}

	ids := make([]string, 0, len(raw))
	for _, c := range raw {
		ids = append(ids, c.ID)
	}

	var cat kev.Catalog
	kevUnknown := l.KEV == nil
	if l.KEV != nil {
		var kerr error
		cat, kerr = l.KEV.Get(ctx) // tolerated, but never silently: see KEVUnknown
		kevUnknown = kerr != nil
		l.noteKEV(kerr)
	}
	var scores map[string]float64
	if l.EPSS != nil {
		scores, _ = l.EPSS.Scores(ctx, ids) // tolerate: EPSS defaults to 0
	}

	out := make([]Vuln, 0, len(raw))
	for _, c := range raw {
		out = append(out, Vuln{
			ID:           c.ID,
			Summary:      c.Summary,
			CVSS:         c.CVSS,
			CVSSVector:   c.CVSSVector,
			EPSS:         scores[c.ID],
			KEV:          cat.Has(c.ID),
			KEVDateAdded: cat.DateAdded(c.ID),
			KEVUnknown:   kevUnknown,
			FixedVersion: c.FixedVersion,
			MatchedCPE:   c.MatchedCPE,
			VersionRange: c.VersionRange,
			URL:          c.URL,
		})
	}
	return out, nil
}
