package kev

import (
	"context"
	"errors"
	"testing"
)

const catalogue = `{"vulnerabilities":[{"cveID":"CVE-2021-41773","dateAdded":"2021-11-03"}]}`

func TestGet_FallsBackToTheMirrorWhenTheDefaultFeedRefuses(t *testing.T) {
	var asked []string
	p := &Provider{Fetch: func(_ context.Context, url string) ([]byte, error) {
		asked = append(asked, url)
		if url == DefaultFeedURL {
			return nil, errors.New("HTTP 403")
		}
		return []byte(catalogue), nil
	}}
	cat, err := p.Get(context.Background())
	if err != nil || !cat.Has("CVE-2021-41773") {
		t.Fatalf("mirror not used: err=%v", err)
	}
	if len(asked) != 2 || asked[1] != MirrorFeedURL {
		t.Fatalf("asked %v", asked)
	}
}

func TestGet_NoMirrorForAnOperatorsOwnFeed(t *testing.T) {
	n := 0
	p := &Provider{FeedURL: "http://mirror.internal/kev.json", Fetch: func(_ context.Context, url string) ([]byte, error) {
		n++
		return nil, errors.New("down")
	}}
	if _, err := p.Get(context.Background()); err == nil || n != 1 {
		t.Fatalf("want one attempt and an error, got %d attempts err=%v", n, err)
	}
}

func TestGet_AnEmptyOrBlockedAnswerIsAnError(t *testing.T) {
	for _, body := range []string{`{"vulnerabilities":[]}`, `<html>Access Denied</html>`} {
		p := &Provider{Fetch: func(_ context.Context, _ string) ([]byte, error) { return []byte(body), nil }}
		if _, err := p.Get(context.Background()); err == nil {
			t.Errorf("%q must not count as a loaded catalogue", body)
		}
	}
}
