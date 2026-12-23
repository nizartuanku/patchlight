// Package nvd queries the NIST National Vulnerability Database: the CVEs that
// affect a given CPE (letting NVD do the version-range matching), and a
// best-effort resolver from a free-text product+version to a CPE. HTTP is
// injected so tests run offline; responses are cached per query with a TTL to
// respect NVD's rate limits.
package nvd

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nizartuanku/patchlight/cpe"
)

const (
	DefaultCVEBase = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultCPEBase = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
)

// Fetcher retrieves the bytes at a URL. Injected so tests run offline.
type Fetcher func(ctx context.Context, url string) ([]byte, error)

// CVE is the subset of an NVD record Patchlight needs.
type CVE struct {
	ID           string
	Summary      string
	CVSS         float64
	CVSSVector   string
	FixedVersion string // versionEndExcluding, when NVD gives one
	VersionRange string // human hint, e.g. ">= 1.20.0, < 1.24.1"
	MatchedCPE   string
	URL          string
}

// Client queries NVD.
type Client struct {
	Fetch   Fetcher
	CVEBase string
	CPEBase string
	APIKey  string // optional; raises the rate limit
	TTL     time.Duration
	Now     func() time.Time

	mu    sync.Mutex
	cache map[string]cveCacheEntry
}

type cveCacheEntry struct {
	cves    []CVE
	fetched time.Time
}

// CVEsFor returns the CVEs affecting a CPE. NVD selects them (by cpeName when
// the target is a full product version); parseCVEs then keeps a CVE only when
// one of its matches for this product covers the target's version (see
// versionApplies), so a loose answer from NVD cannot become a finding.
func (c *Client) CVEsFor(ctx context.Context, target cpe.CPE) ([]CVE, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	key := target.Canonical()

	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]cveCacheEntry{}
	}
	if e, ok := c.cache[key]; ok && now().Sub(e.fetched) < ttl {
		c.mu.Unlock()
		return e.cves, nil
	}
	c.mu.Unlock()

	base := c.CVEBase
	if base == "" {
		base = DefaultCVEBase
	}
	// cpeName asks NVD "which CVEs apply to exactly this product version" and
	// honours version ranges. virtualMatchString compares match strings and
	// ignores the ranges: for httpd 2.4.49 on 23 December 2026 it returned 165
	// CVEs, 150 of them for other versions, and missed 84 that do apply. It
	// stays only as the fallback for a target NVD cannot take as a CPE name
	// (no vendor or no version), with parseCVEs filtering what comes back.
	var body []byte
	var err error
	if concrete(target) {
		body, err = c.Fetch(ctx, base+"?cpeName="+url.QueryEscape(target.Canonical()))
	}
	if !concrete(target) || err != nil {
		body, err = c.Fetch(ctx, base+"?virtualMatchString="+url.QueryEscape(target.Canonical()))
	}
	if err != nil {
		return nil, err
	}
	cves, err := parseCVEs(body, target)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.cache[key] = cveCacheEntry{cves: cves, fetched: now()}
	c.mu.Unlock()
	return cves, nil
}

// concrete reports whether the target names one vendor, product and version,
// which is what NVD's cpeName parameter requires.
func concrete(t cpe.CPE) bool {
	for _, f := range []string{t.Vendor, t.Product, t.Version} {
		if f == "" || f == "*" || f == "-" {
			return false
		}
	}
	return true
}

// Resolve turns a free-text product (and version) into a CPE, best-effort, via
// the NVD CPE dictionary. If nothing matches, it falls back to a wildcard-vendor
// CPE so matching still works through NVD's own logic.
func (c *Client) Resolve(ctx context.Context, product, version string) (cpe.CPE, error) {
	base := c.CPEBase
	if base == "" {
		base = DefaultCPEBase
	}
	u := base + "?keywordSearch=" + url.QueryEscape(product)
	body, err := c.Fetch(ctx, u)
	if err != nil {
		return cpe.FromProductVersion(product, version)
	}
	_, want := cpe.Normalize(product)
	name, ok := parseTopCPE(body, want)
	if !ok {
		return cpe.FromProductVersion(product, version)
	}
	base23, err := cpe.Parse(name)
	if err != nil {
		return cpe.FromProductVersion(product, version)
	}
	base23.Version = normalizeVersion(version)
	// Clear fields below version so the name stays a clean product+version key.
	base23.Update, base23.Edition, base23.Language = "*", "*", "*"
	base23.SWEdition, base23.TargetSW, base23.TargetHW, base23.Other = "*", "*", "*", "*"
	return base23, nil
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "*"
	}
	return v
}

// --- NVD JSON shapes --------------------------------------------------------

type cveFeed struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []metric `json:"cvssMetricV31"`
				V30 []metric `json:"cvssMetricV30"`
				V2  []metric `json:"cvssMetricV2"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CpeMatch []struct {
						Vulnerable            bool   `json:"vulnerable"`
						Criteria              string `json:"criteria"`
						VersionStartIncluding string `json:"versionStartIncluding"`
						VersionStartExcluding string `json:"versionStartExcluding"`
						VersionEndExcluding   string `json:"versionEndExcluding"`
						VersionEndIncluding   string `json:"versionEndIncluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type metric struct {
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

func parseCVEs(body []byte, target cpe.CPE) ([]CVE, error) {
	var f cveFeed
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, err
	}
	out := make([]CVE, 0, len(f.Vulnerabilities))
	for _, item := range f.Vulnerabilities {
		v := item.CVE
		c := CVE{ID: v.ID, URL: "https://nvd.nist.gov/vuln/detail/" + v.ID}
		for _, d := range v.Descriptions {
			if d.Lang == "en" {
				c.Summary = d.Value
				break
			}
		}
		c.CVSS, c.CVSSVector = bestCVSS(v.Metrics.V31, v.Metrics.V30, v.Metrics.V2)
		c.FixedVersion, c.VersionRange, c.MatchedCPE = versionInfo(v.Configurations, target)
		if c.MatchedCPE == "" && namesTarget(v.Configurations, target) {
			// NVD returned the CVE for this product, but every match that names
			// the product is for another version or a range this version is
			// outside of. It does not affect the item being tracked.
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func bestCVSS(groups ...[]metric) (float64, string) {
	for _, g := range groups {
		if len(g) > 0 {
			return g[0].CvssData.BaseScore, g[0].CvssData.VectorString
		}
	}
	return 0, ""
}

func versionInfo(configs []struct {
	Nodes []struct {
		CpeMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}, target cpe.CPE) (fixed, rng, matched string) {
	// The first vulnerable cpeMatch in a configuration is not necessarily the
	// one this target is. A CVE that needs two products present at once — the
	// classic case is CVE-2019-0190, an AND of Apache httpd and OpenSSL — lists
	// both, and taking the first one told an OpenSSL owner their fix version
	// was an httpd release number. The finding was not wrong about the CVE; it
	// was wrong about the evidence, which is worse, because the evidence is
	// what someone acts on.
	//
	// So: only a cpeMatch naming this target's product counts. If the
	// configuration never names it, no version evidence is reported at all —
	// an empty field is honest, a borrowed one is not.
	for _, cfg := range configs {
		for _, node := range cfg.Nodes {
			for _, m := range node.CpeMatch {
				if !m.Vulnerable || !criteriaIsTarget(m.Criteria, target) {
					continue
				}
				if !versionApplies(m.Criteria, m.VersionStartIncluding, m.VersionStartExcluding, m.VersionEndExcluding, m.VersionEndIncluding, target) {
					continue
				}
				matched = m.Criteria
				var parts []string
				if m.VersionStartIncluding != "" {
					parts = append(parts, "≥ "+m.VersionStartIncluding)
				} else if m.VersionStartExcluding != "" {
					parts = append(parts, "> "+m.VersionStartExcluding)
				}
				if m.VersionEndExcluding != "" {
					parts = append(parts, "< "+m.VersionEndExcluding)
					fixed = m.VersionEndExcluding
				} else if m.VersionEndIncluding != "" {
					parts = append(parts, "≤ "+m.VersionEndIncluding)
				}
				if len(parts) > 0 {
					rng = strings.Join(parts, ", ")
				}
				return fixed, rng, matched
			}
		}
	}
	return "", "", ""
}

// namesTarget reports whether any vulnerable cpeMatch in the configurations is
// about the target's product, whatever its version.
func namesTarget(configs []struct {
	Nodes []struct {
		CpeMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}, target cpe.CPE) bool {
	for _, cfg := range configs {
		for _, node := range cfg.Nodes {
			for _, m := range node.CpeMatch {
				if m.Vulnerable && criteriaIsTarget(m.Criteria, target) {
					return true
				}
			}
		}
	}
	return false
}

// versionApplies reports whether one cpeMatch covers the target's version.
// NVD's virtualMatchString is not trusted for this: on 23 December 2026 it
// returned CVE-2011-3368, matched on http_server 1.3, for an inventory item
// at 2.4.49. A target without a version, or a bound that cannot be compared,
// is kept: an extra finding is visible and can be dismissed, a dropped one
// cannot.
func versionApplies(criteria, startIncl, startExcl, endExcl, endIncl string, target cpe.CPE) bool {
	tv := target.Version
	if tv == "" || tv == "*" || tv == "-" {
		return true
	}
	c, err := cpe.Parse(criteria)
	if err != nil {
		return true
	}
	if c.Version != "" && c.Version != "*" && c.Version != "-" {
		return strings.EqualFold(c.Version, tv)
	}
	if startIncl != "" {
		if d, ok := compareVersions(tv, startIncl); ok && d < 0 {
			return false
		}
	}
	if startExcl != "" {
		if d, ok := compareVersions(tv, startExcl); ok && d <= 0 {
			return false
		}
	}
	if endExcl != "" {
		if d, ok := compareVersions(tv, endExcl); ok && d >= 0 {
			return false
		}
	}
	if endIncl != "" {
		if d, ok := compareVersions(tv, endIncl); ok && d > 0 {
			return false
		}
	}
	return true
}

// compareVersions orders two dotted version strings: negative when a is older
// than b. Each segment compares by its leading number, then by what follows
// ("1.1.1k" is newer than "1.1.1", "2.0rc1" older than "2.0"). ok is false
// when a segment on either side does not start with a digit, so the caller
// can decline to judge.
func compareVersions(a, b string) (int, bool) {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := "0", "0"
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xn, xr, xok := splitSegment(x)
		yn, yr, yok := splitSegment(y)
		if !xok || !yok {
			return 0, false
		}
		if xn != yn {
			if xn < yn {
				return -1, true
			}
			return 1, true
		}
		if xr == yr {
			continue
		}
		xp, yp := preRelease(xr), preRelease(yr)
		switch {
		case xr == "":
			if yp {
				return 1, true
			}
			return -1, true
		case yr == "":
			if xp {
				return -1, true
			}
			return 1, true
		case xr < yr:
			return -1, true
		default:
			return 1, true
		}
	}
	return 0, true
}

func splitSegment(s string) (n int, rest string, ok bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i > 9 {
		return 0, "", false
	}
	for _, ch := range s[:i] {
		n = n*10 + int(ch-'0')
	}
	return n, strings.ToLower(s[i:]), true
}

func preRelease(rest string) bool {
	rest = strings.TrimLeft(rest, "-_")
	for _, p := range []string{"rc", "beta", "alpha", "pre", "dev", "b", "a"} {
		if strings.HasPrefix(rest, p) {
			return true
		}
	}
	return false
}

// criteriaIsTarget reports whether an NVD cpeMatch criteria string describes
// the product being scanned. Product must agree; part and vendor must agree
// unless the target left them wildcarded, which is the normal case for a
// target derived from a package name.
func criteriaIsTarget(criteria string, target cpe.CPE) bool {
	c, err := cpe.Parse(criteria)
	if err != nil {
		return false
	}
	if !eqField(c.Product, target.Product) {
		return false
	}
	if !eqField(c.Part, target.Part) {
		return false
	}
	return eqField(c.Vendor, target.Vendor)
}

// eqField compares one CPE field, treating "*" and "-" on either side as
// "unspecified, so it cannot disagree".
func eqField(a, b string) bool {
	if a == "" || a == "*" || a == "-" || b == "" || b == "*" || b == "-" {
		return true
	}
	return strings.EqualFold(a, b)
}

// parseTopCPE picks the dictionary entry that best answers a keyword search.
//
// It used to take the first non-deprecated name starting with "cpe:2.3:a:",
// which is wrong twice over: it silently refuses every operating system, and
// among applications it takes whatever the search happened to return first
// rather than the one whose product is actually the thing being asked about.
// want is the normalised product token; an entry whose product equals it wins,
// then one that contains it, and only then the first non-deprecated entry.
func parseTopCPE(body []byte, want string) (string, bool) {
	var r struct {
		Products []struct {
			CPE struct {
				CpeName    string `json:"cpeName"`
				Deprecated bool   `json:"deprecated"`
			} `json:"cpe"`
		} `json:"products"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", false
	}
	var exact, contains, any string
	for _, p := range r.Products {
		name := p.CPE.CpeName
		if name == "" {
			continue
		}
		if any == "" {
			any = name
		}
		if p.CPE.Deprecated {
			continue
		}
		parsed, err := cpe.Parse(name)
		if err != nil {
			continue
		}
		switch {
		case want != "" && strings.EqualFold(parsed.Product, want):
			if exact == "" {
				exact = name
			}
		case want != "" && strings.Contains(strings.ToLower(parsed.Product), strings.ToLower(want)):
			if contains == "" {
				contains = name
			}
		default:
			if contains == "" && exact == "" && any == "" {
				any = name
			}
		}
	}
	for _, cand := range []string{exact, contains} {
		if cand != "" {
			return cand, true
		}
	}
	// Nothing named the product. Prefer a non-deprecated entry over the first
	// one in the response.
	for _, p := range r.Products {
		if !p.CPE.Deprecated && p.CPE.CpeName != "" {
			return p.CPE.CpeName, true
		}
	}
	if any != "" {
		return any, true
	}
	return "", false
}
