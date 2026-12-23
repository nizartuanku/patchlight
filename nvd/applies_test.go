package nvd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nizartuanku/patchlight/cpe"
)

// The shape NVD returned on 23 December 2026 for an inventory item at httpd
// 2.4.49: CVEs whose only httpd match is another version came back too.
const feedForHTTPD = `{"vulnerabilities":[
 {"cve":{"id":"CVE-OTHER-VERSION","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:1.3:*:*:*:*:*:*:*"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:2.2.21:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-RANGE-BELOW","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionEndIncluding":"2.2.21"}]}]}]}},
 {"cve":{"id":"CVE-EXACT","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:2.4.48:*:*:*:*:*:*:*"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-RANGE-IN","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionStartIncluding":"2.4.0","versionEndExcluding":"2.4.51"}]}]}]}},
 {"cve":{"id":"CVE-START-EXCLUDED","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionStartExcluding":"2.4.49","versionEndExcluding":"2.4.60"}]}]}]}},
 {"cve":{"id":"CVE-ALL-VERSIONS","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-NAMES-ANOTHER-PRODUCT","configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*"}]}]}]}}
]}`

func TestParseCVEs_KeepsOnlyWhatCoversTheTargetVersion(t *testing.T) {
	target, err := cpe.Parse("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseCVEs([]byte(feedForHTTPD), target)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]CVE{}
	for _, c := range got {
		ids[c.ID] = c
	}
	for _, drop := range []string{"CVE-OTHER-VERSION", "CVE-RANGE-BELOW", "CVE-START-EXCLUDED"} {
		if _, ok := ids[drop]; ok {
			t.Errorf("%s does not cover 2.4.49 and must not become a finding", drop)
		}
	}
	for _, keep := range []string{"CVE-EXACT", "CVE-RANGE-IN", "CVE-ALL-VERSIONS", "CVE-NAMES-ANOTHER-PRODUCT"} {
		if _, ok := ids[keep]; !ok {
			t.Errorf("%s must be kept", keep)
		}
	}
	if m := ids["CVE-EXACT"].MatchedCPE; m != "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" {
		t.Errorf("evidence must be the match for this version, got %q", m)
	}
	if c := ids["CVE-RANGE-IN"]; c.FixedVersion != "2.4.51" || c.VersionRange != "≥ 2.4.0, < 2.4.51" {
		t.Errorf("range evidence: fixed %q range %q", c.FixedVersion, c.VersionRange)
	}
}

func TestParseCVEs_TargetWithoutVersionKeepsEverything(t *testing.T) {
	target, _ := cpe.Parse("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
	got, err := parseCVEs([]byte(feedForHTTPD), target)
	if err != nil || len(got) != 7 {
		t.Fatalf("want all 7, got %d (%v)", len(got), err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.50", -1}, {"2.4.49", "2.4.49", 0}, {"2.4.9", "2.4.49", -1}, {"2.10", "2.9", 1},
		{"2.4", "2.4.0", 0}, {"1.1.1k", "1.1.1", 1}, {"1.1.1a", "1.1.1k", -1}, {"2.0rc1", "2.0", -1}, {"2.0", "2.0-beta2", 1},
	} {
		got, ok := compareVersions(c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d ok=%v, want %d", c.a, c.b, got, ok, c.want)
		}
	}
	if _, ok := compareVersions("2.4.49", "sp1"); ok {
		t.Error("a segment without a number cannot be ordered")
	}
}

func TestCVEsFor_AsksByCPENameAndFallsBack(t *testing.T) {
	full, _ := cpe.Parse("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	loose, _ := cpe.Parse("cpe:2.3:a:*:http_server:2.4.49:*:*:*:*:*:*:*")
	var asked []string
	c := &Client{Fetch: func(_ context.Context, u string) ([]byte, error) {
		asked = append(asked, u)
		if strings.Contains(u, "cpeName=") && strings.Contains(u, "refused") {
			return nil, errors.New("HTTP 404")
		}
		return []byte(`{"vulnerabilities":[]}`), nil
	}}
	c.CVEsFor(context.Background(), full)
	c.CVEsFor(context.Background(), loose)
	if len(asked) != 2 || !strings.Contains(asked[0], "?cpeName=") || !strings.Contains(asked[1], "?virtualMatchString=") {
		t.Fatalf("asked %v", asked)
	}
	asked = nil
	refused, _ := cpe.Parse("cpe:2.3:a:acme:refused:1.0:*:*:*:*:*:*:*")
	if _, err := c.CVEsFor(context.Background(), refused); err != nil || len(asked) != 2 || !strings.Contains(asked[1], "?virtualMatchString=") {
		t.Fatalf("no fallback: err=%v asked=%v", err, asked)
	}
}
