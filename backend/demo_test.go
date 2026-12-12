package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
)

func scanRowCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestScanAllowlist(t *testing.T) {
	useFakeScanner(t, "ok")
	t.Setenv("QS_SCAN_ALLOWLIST", "example.com:443, Cloudflare.com:443")
	r := setupRouter()
	tok := login(t, r, "viewer", viewerPW)

	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"allowed", "GET", "/scan?target=example.com:443", "", http.StatusOK},
		{"allowed, other case", "GET", "/scan?target=cloudflare.com:443", "", http.StatusOK},
		{"not on the list", "GET", "/scan?target=internal.corp:443", "", http.StatusForbidden},
		{"allowed host, other port", "GET", "/scan?target=example.com:22", "", http.StatusForbidden},
		{"bulk, all allowed", "POST", "/scan/bulk", `{"targets":["example.com:443"]}`, http.StatusOK},
		{"bulk, one not allowed", "POST", "/scan/bulk", `{"targets":["example.com:443","10.0.0.1:443"]}`, http.StatusForbidden},
	}
	for _, c := range cases {
		if w := doRequest(t, r, c.method, c.path, tok, c.body); w.Code != c.want {
			t.Errorf("%s: status %d, want %d (%s)", c.name, w.Code, c.want, w.Body)
		}
	}
}

func TestNoAllowlistMeansAnyTarget(t *testing.T) {
	t.Setenv("QS_SCAN_ALLOWLIST", "")
	if err := checkAllowed("anything.example:8443"); err != nil {
		t.Errorf("checkAllowed with no allowlist = %v, want nil", err)
	}
}

func TestScanRateLimit(t *testing.T) {
	useFakeScanner(t, "ok")
	t.Setenv("QS_SCAN_RATE_PER_MIN", "3")
	r := setupRouter()
	tok := login(t, r, "viewer", viewerPW)
	admin := login(t, r, "admin", adminPW)

	// A bulk scan of 4 targets needs 4 tokens: more than the bucket holds.
	w := doRequest(t, r, "POST", "/scan/bulk", tok, `{"targets":["a.example:443","b.example:443","c.example:443","d.example:443"]}`)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("bulk of 4 with limit 3: status %d, want 429", w.Code)
	}
	for i := 1; i <= 3; i++ {
		if w := doRequest(t, r, "GET", "/scan?target=example.com:443", tok, ""); w.Code != http.StatusOK {
			t.Fatalf("scan %d: status %d, want 200", i, w.Code)
		}
	}
	if w := doRequest(t, r, "GET", "/scan?target=example.com:443", tok, ""); w.Code != http.StatusTooManyRequests {
		t.Errorf("4th scan in a minute: status %d, want 429", w.Code)
	}
	// Buckets are per user: the viewer's limit doesn't block the admin.
	if w := doRequest(t, r, "GET", "/scan?target=example.com:443", admin, ""); w.Code != http.StatusOK {
		t.Errorf("admin scan: status %d, want 200", w.Code)
	}
}

func TestDemoAccountIsReadOnlyViewer(t *testing.T) {
	r := setupRouter()
	tok := login(t, r, "demo", demoPW)

	for path, want := range map[string]int{
		"/stats":        http.StatusOK,
		"/posture":      http.StatusOK,
		"/cyber-rating": http.StatusOK,
		"/history":      http.StatusForbidden,
		"/audit":        http.StatusForbidden,
	} {
		if w := doRequest(t, r, "GET", path, tok, ""); w.Code != want {
			t.Errorf("demo GET %s: status %d, want %d", path, w.Code, want)
		}
	}
}

func TestSeedDemoScans(t *testing.T) {
	useFakeScanner(t, "ok")
	t.Setenv("QS_SCAN_ALLOWLIST", "example.com:443,cloudflare.com:443")
	before := scanRowCount(t)
	seedDemoScans()
	if got := scanRowCount(t) - before; got != 2 {
		t.Errorf("seedDemoScans stored %d scans, want 2", got)
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":             true,
		"140.82.114.3":        true,
		"2606:4700::1111":     true,
		"127.0.0.1":           false,
		"10.1.2.3":            false,
		"172.16.0.1":          false,
		"192.168.1.1":         false,
		"169.254.169.254":     false, // cloud metadata service
		"100.64.0.1":          false, // carrier-grade NAT
		"0.0.0.0":             false,
		"255.255.255.255":     false,
		"224.0.0.1":           false, // multicast
		"::1":                 false,
		"fe80::1":             false,
		"fd00::1":             false,
		"::ffff:10.0.0.1":     false, // IPv4-mapped private
		"64:ff9b::a00:1":      false, // NAT64 of 10.0.0.1
		"2001:db8::1":         false,
		"::ffff:140.82.114.3": true,
	}
	for ip, want := range cases {
		if got := isPublicIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestResolvePublic(t *testing.T) {
	t.Setenv("QS_SCAN_PUBLIC_ONLY", "true")
	orig := lookupIPs
	defer func() { lookupIPs = orig }()
	lookupIPs = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "public.test":
			return []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("1.1.1.1")}, nil
		case "v6only.test":
			return []netip.Addr{netip.MustParseAddr("2606:4700::1111")}, nil
		case "internal.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		case "mixed.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")}, nil
		}
		return nil, errors.New("no such host")
	}

	ok := map[string]string{
		"public.test:443": "1.1.1.1", // IPv4 preferred
		"v6only.test:443": "2606:4700::1111",
		"mixed.test:443":  "8.8.8.8", // only the public address is ever dialled
		"8.8.8.8:443":     "8.8.8.8",
	}
	for target, want := range ok {
		if got, err := resolvePublic(target); err != nil || got != want {
			t.Errorf("resolvePublic(%s) = %q, %v; want %q", target, got, err, want)
		}
	}
	for _, target := range []string{
		"internal.test:443", "127.0.0.1:443", "169.254.169.254:443",
		"localhost.invalid:443", "public.test:22", "public.test:8443",
	} {
		if got, err := resolvePublic(target); err == nil {
			t.Errorf("resolvePublic(%s) = %q, want an error", target, got)
		}
	}
}

func TestResolvePublicOffByDefault(t *testing.T) {
	t.Setenv("QS_SCAN_PUBLIC_ONLY", "")
	if got, err := resolvePublic("127.0.0.1:22"); err != nil || got != "" {
		t.Errorf("resolvePublic with the mode off = %q, %v; want \"\", nil", got, err)
	}
}
