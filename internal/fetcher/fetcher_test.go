package fetcher

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFetchLocalPathAndFileURL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sums")
	if err := os.WriteFile(p, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{p, "file://" + p} {
		got, err := Fetch(context.Background(), ref)
		if err != nil {
			t.Fatalf("Fetch(%q): %v", ref, err)
		}
		if string(got) != "hello" {
			t.Fatalf("Fetch(%q) = %q", ref, got)
		}
	}
}

func TestFetchHTTPRejectedByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("remote-sums"))
	}))
	defer srv.Close()

	if _, err := Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("expected http:// fetch to be rejected by default")
	}

	got, err := FetchWithOptions(context.Background(), srv.URL, Options{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "remote-sums" {
		t.Fatalf("got %q", got)
	}
}

func TestFetchHTTPSAndDowngradeBlocked(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer httpSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			http.Redirect(w, r, httpSrv.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("secure-sums"))
	}))
	defer tlsSrv.Close()

	got, err := FetchWithOptions(context.Background(), tlsSrv.URL+"/ok", Options{HTTPClient: tlsSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secure-sums" {
		t.Fatalf("got %q", got)
	}

	// Even with AllowHTTP: true, https -> http redirect must be blocked.
	if _, err := FetchWithOptions(context.Background(), tlsSrv.URL+"/downgrade", Options{
		AllowHTTP:  true,
		HTTPClient: tlsSrv.Client(),
	}); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade redirect error, got %v", err)
	}
}

func TestFetchHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()
	if _, err := FetchWithOptions(context.Background(), srv.URL, Options{AllowHTTP: true}); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestReadFileSizeCap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "big")
	if err := os.WriteFile(p, bytes.Repeat([]byte("a"), 64), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(p, 32); err == nil {
		t.Fatal("expected size cap error")
	}
}

func TestLocalPath(t *testing.T) {
	if p, ok := LocalPath("/tmp/x"); !ok || p != "/tmp/x" {
		t.Errorf("plain path: %q,%v", p, ok)
	}
	if p, ok := LocalPath("file:///tmp/x"); !ok || p != "/tmp/x" {
		t.Errorf("file url: %q,%v", p, ok)
	}
	if _, ok := LocalPath("https://example.com/x"); ok {
		t.Error("https should not be a local path")
	}
}
