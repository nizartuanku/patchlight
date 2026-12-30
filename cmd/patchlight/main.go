// patchlight is the Patchlight product binary: CVE prioritisation on Sentinel
// Core.
//
//	patchlight                      # dashboard on 127.0.0.1:8425
//	patchlight -nvd-api-key <key>   # higher NVD rate limit
//	patchlight -kev-url file://...  # air-gapped: point feeds at local mirrors
//
// Add what you run (product+version, raw CPE, or an SBOM), and Patchlight ranks
// the CVEs that affect it by CISA KEV + EPSS + CVSS.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // dev driver; release swaps to modernc.org/sqlite

	"github.com/nizartuanku/hexward-core/hfs"
	"github.com/nizartuanku/patchlight/epss"
	"github.com/nizartuanku/patchlight/internal/reportkit"
	"github.com/nizartuanku/patchlight/kev"
	"github.com/nizartuanku/patchlight/license"
	"github.com/nizartuanku/patchlight/notify"
	"github.com/nizartuanku/patchlight/nvd"
	"github.com/nizartuanku/patchlight/patchlight"
	"github.com/nizartuanku/patchlight/report"
	"github.com/nizartuanku/patchlight/sched"
	"github.com/nizartuanku/patchlight/store"
	"github.com/nizartuanku/patchlight/web"
)

// issuerPublicKeyB64 is baked in at build time by the release process.
// Empty → every key invalid → permanent free edition (this open-source build).
var issuerPublicKeyB64 = ""

// patchlightTierLimits: free = 150 inventory items, Pro = 500, Team = unlimited.
// 150 is the size of a small estate's real inventory — enough that the free
// edition answers the question it was built for, rather than sampling it.
var patchlightTierLimits = map[license.Tier]license.Limits{
	license.TierFree: {MaxTargets: 150, RetentionDays: 30, Channels: []string{"webhook", "syslog", "file", "splunk-hec"}},
	license.TierPro: {MaxTargets: 500, RetentionDays: 365,
		Channels: []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram"}, CustomInterval: true, ScanNow: true},
	license.TierTeam: {MaxTargets: 0, RetentionDays: 0,
		Channels:  []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram", "pagerduty", "teams"},
		MultiUser: true, CustomInterval: true, ScanNow: true},
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "report" {
		os.Exit(reportMain(os.Args[2:], os.Stdout, os.Stderr))
	}
	listen := flag.String("listen", "127.0.0.1:8425", "dashboard listen address")
	dbPath := flag.String("db", "patchlight.db", "SQLite database path")
	licFile := flag.String("license", "patchlight-license.key", "license key file")
	repCompany := flag.String("report-company", os.Getenv("PATCHLIGHT_REPORT_COMPANY"), "white-label reports: company name shown in place of Patchlight (Team)")
	repLogo := flag.String("report-logo", os.Getenv("PATCHLIGHT_REPORT_LOGO"), "white-label reports: PNG or JPEG logo file (Team)")
	chf := registerChannelFlags(flag.CommandLine)
	nvdKey := flag.String("nvd-api-key", "", "NVD API key (raises the rate limit)")
	nvdCVEURL := flag.String("nvd-cve-url", "", "override NVD CVE API base (air-gapped mirror)")
	nvdCPEURL := flag.String("nvd-cpe-url", "", "override NVD CPE dictionary base (air-gapped mirror)")
	kevURL := flag.String("kev-url", "", "override CISA KEV feed URL (air-gapped mirror)")
	epssURL := flag.String("epss-url", "", "override FIRST EPSS API base (air-gapped mirror)")
	aiURL := flag.String("ai-assist-url", os.Getenv("PATCHLIGHT_AI_ASSIST_URL"), "optional hexward-ai sidecar URL for AI-narrated explanations, e.g. http://127.0.0.1:8435 (off when empty)")
	aiKeyFile := flag.String("ai-assist-key-file", os.Getenv("PATCHLIGHT_AI_ASSIST_KEY_FILE"), "API key file for a dedicated AI host or your own OpenAI-compatible endpoint (Pro/Team)")
	aiLang := flag.String("ai-assist-lang", os.Getenv("PATCHLIGHT_AI_ASSIST_LANG"), "language of AI explanations: en (default) or id")
	aiNoThinking := flag.Bool("ai-assist-no-thinking", os.Getenv("PATCHLIGHT_AI_ASSIST_NO_THINKING") == "1", "disable reasoning mode (Qwen3 enterprise profiles)")
	flag.Parse()

	db, err := sql.Open("sqlite3", *dbPath)
	if err != nil {
		fatal("open database: " + err.Error())
	}
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		fatal(err.Error())
	}
	engine := store.NewEngine(st)

	fetch := httpFetcher(*nvdKey)
	nvdClient := &nvd.Client{Fetch: fetch, APIKey: *nvdKey, CVEBase: *nvdCVEURL, CPEBase: *nvdCPEURL}
	kevProv := &kev.Provider{Fetch: fetch, FeedURL: *kevURL}
	epssProv := &epss.Provider{Fetch: fetch, APIBase: *epssURL}
	intel := &patchlight.LiveIntel{NVD: nvdClient, KEV: kevProv, EPSS: epssProv}

	module := patchlight.New(intel)
	scheduler := sched.New(engine, sched.Config{})
	// A scan that fails is said out loud: on the dashboard, in the report, and
	// here for whoever reads the service log.
	scheduler.OnError = func(e sched.ScanError) {
		if e.WorthLogging() {
			fmt.Fprintln(os.Stderr, "patchlight: "+e.String())
		}
	}
	if err := scheduler.Register(module); err != nil {
		fatal(err.Error())
	}
	modID := module.Describe().ID

	// Restore saved inventory (CPEs) before Start.
	if saved, err := st.ListSavedTargets(modID); err == nil {
		for _, raw := range saved {
			if _, err := scheduler.AddTarget(modID, raw); err != nil {
				fmt.Fprintf(os.Stderr, "patchlight: skipping saved item %q: %v\n", raw, err)
			}
		}
	}

	server := web.NewServer(module.Describe(), st, scheduler, issuerPub(), *licFile)
	server.ReportScope = hostname()
	schedFile := schedulePath(*dbPath)
	server.ReportDir = func() string {
		s, _, _ := reportkit.LoadSchedule(schedFile)
		return s.Dir
	}
	brand, brandErr := loadBranding(*repCompany, *repLogo)
	if brandErr != nil {
		fatal(brandErr.Error())
	}
	server.ReportBranding = brand
	if !brand.Empty() && !reportkit.Allowed(server.ReportOptions().Edition, reportkit.FeatureWhiteLabel) {
		// not fatal: reports still render, under the running edition's own header
		fmt.Fprintln(os.Stderr, "patchlight: "+reportkit.UpgradeLine(report.Slug, reportkit.FeatureWhiteLabel))
	}
	server.ExportMeta = hfs.Meta{Product: module.Describe().ID, Version: module.Describe().Version, Host: hostname()}
	server.ExportEvidence = chf.evidenceMode()

	aiAssist, aiErr := web.NewAIAssist(web.AIConfig{URL: *aiURL, KeyFile: *aiKeyFile, Language: *aiLang, NoThinking: *aiNoThinking})
	if aiErr != nil {
		fmt.Fprintln(os.Stderr, "patchlight: "+aiErr.Error())
		os.Exit(2)
	}
	server.AI = aiAssist
	if aiAssist != nil {
		fmt.Fprintf(os.Stderr, "patchlight: AI Assist on — explanations from %s (language %s)\n", aiAssist.Endpoint, aiAssist.Language)
	}
	server.Targets = st
	server.TierLimits = patchlightTierLimits

	console := &patchlight.Console{
		Resolver: nvdClient.Resolve,
		Add: func(canonical, _ string) error {
			saved, _ := st.ListSavedTargets(modID)
			lim := server.EffectiveLimits()
			if lim.MaxTargets != 0 && len(saved) >= lim.MaxTargets {
				return fmt.Errorf("inventory limit reached (%d items) for your tier — upgrade to add more", lim.MaxTargets)
			}
			if _, err := scheduler.AddTarget(modID, canonical); err != nil {
				return err
			}
			return st.SaveTarget(modID, canonical, canonical)
		},
	}
	server.ExtraRoutes = console.Register

	channels, chErr := chf.build(hfs.Meta{Product: module.Describe().ID, Version: module.Describe().Version, Host: hostname()})
	if chErr != nil {
		fmt.Fprintln(os.Stderr, "patchlight: "+chErr.Error())
		os.Exit(2)
	}
	if len(channels) > 0 {
		disp := notify.NewDispatcher(notify.Config{}, channels...)
		notify.BindScheduler(scheduler, disp)
		defer disp.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := scheduler.Start(ctx); err != nil {
		fatal(err.Error())
	}
	go reportLoop(ctx, server, schedFile, time.Minute)

	httpSrv := &http.Server{Addr: *listen, Handler: server.Handler()}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpSrv.Shutdown(sc)
		scheduler.Stop()
	}()

	fmt.Printf("Patchlight %s — %s edition\n", module.Describe().Version, server.Activation().Tier)
	fmt.Printf("Dashboard: http://%s\n", *listen)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal(err.Error())
	}
}

// httpFetcher returns a Fetcher that GETs a URL, sending the NVD API key header
// when set. Shared by all three feed clients.
func httpFetcher(nvdKey string) func(ctx context.Context, url string) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	return func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Patchlight (self-hosted)")
		if nvdKey != "" {
			req.Header.Set("apiKey", nvdKey)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 24<<20))
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "patchlight: "+msg)
	os.Exit(1)
}
