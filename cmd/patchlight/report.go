package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nizartuanku/patchlight/internal/reportkit"
	"github.com/nizartuanku/patchlight/license"
	"github.com/nizartuanku/patchlight/patchlight"
	"github.com/nizartuanku/patchlight/report"
	"github.com/nizartuanku/patchlight/store"
	"github.com/nizartuanku/patchlight/web"
)

const reportUsage = `usage: patchlight report <command> [flags]

  export     write the vulnerability report to a folder, as PDF or HTML (every edition)
  schedule   write it daily, weekly or monthly (Pro and Team)
  compare    what changed between the two most recent stored reports (Pro and Team)

Common flags:
  -db        SQLite database of the running Patchlight (default patchlight.db)
  -license   license key file (default patchlight-license.key)
  -out       folder the reports are written to (default reports)
  -format    pdf or html (default pdf)

schedule:
  -every     daily, weekly (Monday) or monthly (1st)
  -hour      local hour the report is written, 0-23 (default 7)
  -off       turn the scheduled report off

Team (white-label):
  -report-company   company name shown in place of Patchlight
  -report-logo      PNG or JPEG logo file
`

// issuerPub decodes the issuer key baked into the build. nil in the free build.
func issuerPub() ed25519.PublicKey {
	if issuerPublicKeyB64 == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(issuerPublicKeyB64)
	if err != nil {
		return nil
	}
	return ed25519.PublicKey(b)
}

// schedulePath is where the report schedule for a database lives. The CLI
// writes it and the running server reads it, so the two meet on the database
// path they are both given.
func schedulePath(db string) string {
	if db == "" || db == ":memory:" {
		return "patchlight.report-schedule.json"
	}
	return db + ".report-schedule.json"
}

func loadBranding(company, logo string) (reportkit.Branding, error) {
	b := reportkit.Branding{Company: strings.TrimSpace(company)}
	if logo != "" {
		raw, err := os.ReadFile(logo)
		if err != nil {
			return b, fmt.Errorf("-report-logo: %w", err)
		}
		b.Logo = raw
	}
	return b, nil
}

func activationFromFile(path string) license.Activation {
	key := ""
	if b, err := os.ReadFile(path); err == nil {
		key = strings.TrimSpace(string(b))
	}
	return license.Activate(issuerPub(), patchlight.New(nil).Describe().ID, key, time.Now())
}

// reportMain implements "patchlight report ...". It returns the exit code.
func reportMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, reportUsage)
		return 2
	}
	fs := flag.NewFlagSet("patchlight report "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, reportUsage) }
	var (
		dbPath  = fs.String("db", "patchlight.db", "")
		licFile = fs.String("license", "patchlight-license.key", "")
		out     = fs.String("out", "reports", "")
		format  = fs.String("format", "pdf", "")
		every   = fs.String("every", "", "")
		hour    = fs.Int("hour", 7, "")
		off     = fs.Bool("off", false, "")
		company = fs.String("report-company", os.Getenv("PATCHLIGHT_REPORT_COMPANY"), "")
		logo    = fs.String("report-logo", os.Getenv("PATCHLIGHT_REPORT_LOGO"), "")
	)
	switch args[0] {
	case "export", "schedule", "compare":
	default:
		fmt.Fprint(stderr, reportUsage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "patchlight: "+msg)
		return 1
	}
	act := activationFromFile(*licFile)
	brand, err := loadBranding(*company, *logo)
	if err != nil {
		return fail(err.Error())
	}
	opts := report.Options(act.Tier, brand)
	// The edition is checked before anything else, so a Free install gets the
	// one line it needs and nothing more.
	need := map[string]reportkit.Feature{"schedule": reportkit.FeatureSchedule, "compare": reportkit.FeatureCompare}
	if f, gated := need[args[0]]; gated && !reportkit.Allowed(opts.Edition, f) {
		fmt.Fprintln(stderr, reportkit.UpgradeLine(report.Slug, f))
		return 2
	}
	if !brand.Empty() && !reportkit.Allowed(opts.Edition, reportkit.FeatureWhiteLabel) {
		fmt.Fprintln(stderr, reportkit.UpgradeLine(report.Slug, reportkit.FeatureWhiteLabel))
	}
	now := time.Now()

	switch args[0] {
	case "export":
		d, err := reportFromDB(*dbPath, now)
		if err != nil {
			return fail(err.Error())
		}
		file, err := reportkit.RunStore{Dir: *out}.Write(report.Base, now, d, opts, *format)
		if err != nil {
			return fail(err.Error())
		}
		fmt.Fprintln(stdout, "Report written: "+file)

	case "schedule":
		path := schedulePath(*dbPath)
		if *off {
			if _, ok, _ := reportkit.LoadSchedule(path); !ok {
				fmt.Fprintln(stdout, "No report is scheduled.")
				return 0
			}
			if err := os.Rename(path, path+".off"); err != nil {
				return fail(err.Error())
			}
			fmt.Fprintln(stdout, "Scheduled report turned off.")
			return 0
		}
		dir, err := filepath.Abs(*out)
		if err != nil {
			return fail(err.Error())
		}
		s := reportkit.Schedule{Every: *every, Hour: *hour, Format: *format, Dir: dir}
		if err := s.Normalize(); err != nil {
			fmt.Fprintln(stderr, "patchlight: "+err.Error())
			return 2
		}
		if err := reportkit.SaveSchedule(path, s); err != nil {
			return fail(err.Error())
		}
		fmt.Fprintf(stdout, "Scheduled: %s at %02d:00, %s, written to %s. A running patchlight started with -db %s picks this up within a minute.\n", s.Every, s.Hour, s.Format, s.Dir, *dbPath)

	case "compare":
		prev, cur, ok, err := reportkit.RunStore{Dir: *out}.LastTwo(report.Base)
		if err != nil {
			return fail(err.Error())
		}
		if !ok {
			return fail("a comparison needs two stored reports in " + *out + ": run `patchlight report export` twice, or wait for two scheduled runs")
		}
		body, ext, _, err := reportkit.Render(reportkit.Compare(prev, cur), opts, *format)
		if err != nil {
			return fail(err.Error())
		}
		file := filepath.Join(*out, "patchlight-comparison-"+now.UTC().Format("20060102T150405Z")+"."+ext)
		if err := os.WriteFile(file, body, 0o600); err != nil {
			return fail(err.Error())
		}
		fmt.Fprintln(stdout, "Comparison written: "+file)
	}
	return 0
}

// reportFromDB builds the report straight from a Patchlight database. It only
// reads, so it is safe next to a running server.
func reportFromDB(path string, now time.Time) (reportkit.Data, error) {
	if _, err := os.Stat(path); err != nil {
		return reportkit.Data{}, fmt.Errorf("no database at %s: start patchlight first, or pass -db", path)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return reportkit.Data{}, err
	}
	defer db.Close()
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		return reportkit.Data{}, err
	}
	cw := patchlight.New(nil)
	mod := cw.Describe()
	recs, err := st.ListAll(mod.ID)
	if err != nil {
		return reportkit.Data{}, err
	}
	saved, err := st.ListSavedTargets(mod.ID)
	if err != nil {
		return reportkit.Data{}, err
	}
	var targets []string
	for _, raw := range saved {
		if t, err := cw.ValidateTarget(raw); err == nil {
			targets = append(targets, t.Canonical)
		} else {
			targets = append(targets, raw)
		}
	}
	scans, err := st.ListScanStatus(mod.ID)
	if err != nil {
		return reportkit.Data{}, err
	}
	return report.WithScans(report.Build(mod.Name, hostname(), recs, targets, now), targets, scans), nil
}

// reportLoop checks once per tick whether the scheduled report is due.
func reportLoop(ctx context.Context, srv *web.Server, schedFile string, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if msg := runDueReport(srv, schedFile, now); msg != "" {
				fmt.Fprintln(os.Stderr, "patchlight: "+msg)
			}
		}
	}
}

// runDueReport writes the scheduled report when it is due and returns a line
// for the log ("" when there was nothing to do). A schedule left over from a
// paid licence does not fire in the Free edition: the upgrade line is logged
// and stored once, and scanning carries on untouched.
func runDueReport(srv *web.Server, schedFile string, now time.Time) string {
	s, ok, err := reportkit.LoadSchedule(schedFile)
	if err != nil {
		return err.Error()
	}
	if !ok || !s.Due(now) {
		return ""
	}
	opts := srv.ReportOptions()
	if !reportkit.Allowed(opts.Edition, reportkit.FeatureSchedule) {
		line := reportkit.UpgradeLine(report.Slug, reportkit.FeatureSchedule)
		if s.LastErr == line {
			return ""
		}
		s.LastErr = line
		_ = reportkit.SaveSchedule(schedFile, s)
		return line
	}
	file := ""
	d, err := srv.ReportData(now)
	if err == nil {
		file, err = reportkit.RunStore{Dir: s.Dir}.Write(report.Base, now, d, opts, s.Format)
	}
	s.LastRun, s.LastErr = now, ""
	if err != nil {
		s.LastErr = err.Error()
	}
	_ = reportkit.SaveSchedule(schedFile, s)
	if err != nil {
		return "scheduled report failed: " + err.Error()
	}
	return "scheduled report written: " + file
}
