// Package fetcher retrieves bytes for a reference that is either a local path,
// a file:// URL, or an https:// URL. It is pure I/O with sane limits; it makes
// no trust decisions.
package fetcher

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MaxBytes caps any single fetch. Sums files, signatures and keys are tiny;
// this guards against a hostile endpoint streaming forever.
const MaxBytes = 32 << 20 // 32 MiB

// DefaultTimeout bounds network fetches.
const DefaultTimeout = 30 * time.Second

// Options controls network fetching behavior.
type Options struct {
	AllowHTTP  bool
	HTTPClient *http.Client // optional override (e.g. for tests); nil uses hardened defaults
}

// Fetch returns the contents of ref using secure defaults (HTTPS required for
// remote URLs). Plain paths and file:// URLs read from disk.
func Fetch(ctx context.Context, ref string) ([]byte, error) {
	return FetchWithOptions(ctx, ref, Options{})
}

// FetchWithOptions returns the contents of ref with explicit options.
func FetchWithOptions(ctx context.Context, ref string, opts Options) ([]byte, error) {
	switch scheme(ref) {
	case "http":
		if !opts.AllowHTTP {
			return nil, fmt.Errorf("refusing insecure http:// URL %q (use https://, or pass --allow-http to override)", ref)
		}
		return fetchHTTP(ctx, ref, opts)
	case "https":
		return fetchHTTP(ctx, ref, opts)
	case "file":
		u, err := url.Parse(ref)
		if err != nil {
			return nil, err
		}
		return readFile(u.Path, MaxBytes)
	default: // treat as a local path
		return readFile(ref, MaxBytes)
	}
}

// LocalPath resolves ref to a local filesystem path when it denotes one
// (plain path or file:// URL), reporting false for remote references. Used for
// the artifact being verified, which must exist locally.
func LocalPath(ref string) (string, bool) {
	switch scheme(ref) {
	case "file":
		if u, err := url.Parse(ref); err == nil {
			return u.Path, true
		}
		return "", false
	case "http", "https":
		return "", false
	default:
		return ref, true
	}
}

func fetchHTTP(ctx context.Context, ref string, opts Options) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return nil, err
	}
	client := buildHTTPClient(opts)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", ref, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: http %d", ref, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("fetching %s: response exceeds %d bytes", ref, MaxBytes)
	}
	return data, nil
}

func buildHTTPClient(opts Options) *http.Client {
	redirectPolicy := func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing https to %s downgrade redirect", req.URL.Scheme)
		}
		if !opts.AllowHTTP && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing redirect to non-https URL %q", req.URL.String())
		}
		return nil
	}

	if opts.HTTPClient != nil {
		cp := *opts.HTTPClient
		orig := cp.CheckRedirect
		cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := redirectPolicy(req, via); err != nil {
				return err
			}
			if orig != nil {
				return orig(req, via)
			}
			return nil
		}
		return &cp
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: redirectPolicy,
	}
}

func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), max)
	}
	return data, nil
}

func scheme(ref string) string {
	i := strings.Index(ref, "://")
	if i <= 0 {
		return ""
	}
	return strings.ToLower(ref[:i])
}
