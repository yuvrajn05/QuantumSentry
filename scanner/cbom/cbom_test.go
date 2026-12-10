package cbom

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func names(algos []Algorithm) []string {
	var out []string
	for _, a := range algos {
		out = append(out, a.Name)
	}
	return out
}

func TestExtractAlgorithms(t *testing.T) {
	cases := []struct {
		cipher string
		want   []string
	}{
		// TLS 1.3 suites name only the AEAD and the hash.
		{"TLS_AES_128_GCM_SHA256", []string{"AES-128-GCM"}},
		{"TLS_CHACHA20_POLY1305_SHA256", []string{"ChaCha20-Poly1305"}},
		// TLS 1.2 suites also name the key exchange and authentication.
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", []string{"AES-256-GCM", "ECDHE", "RSA"}},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", []string{"AES-CBC", "ECDHE", "ECDSA"}},
		{"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", []string{"AES-128-GCM", "DHE", "RSA"}},
		{"", nil},
	}
	for _, c := range cases {
		got := names(ExtractAlgorithms(c.cipher))
		// Every suite with SHA in its name also yields a hash entry; check the
		// named algorithms first, then that the hash is there when expected.
		gotNoHash := slices.DeleteFunc(slices.Clone(got), func(n string) bool {
			return strings.HasPrefix(n, "SHA") || strings.HasPrefix(n, "HMAC")
		})
		if !slices.Equal(gotNoHash, c.want) {
			t.Errorf("ExtractAlgorithms(%q) = %v, want %v (+ hash)", c.cipher, got, c.want)
		}
		if c.cipher != "" && len(got) == len(gotNoHash) {
			t.Errorf("ExtractAlgorithms(%q) = %v, missing the hash algorithm", c.cipher, got)
		}
	}
}

func TestExtractAlgorithmsIsCaseInsensitive(t *testing.T) {
	upper := names(ExtractAlgorithms("TLS_AES_256_GCM_SHA384"))
	lower := names(ExtractAlgorithms("tls_aes_256_gcm_sha384"))
	if !slices.Equal(upper, lower) {
		t.Errorf("upper %v != lower %v", upper, lower)
	}
}

func TestOIDLookups(t *testing.T) {
	if got := AlgorithmOIDForSigAlgo("SHA256-RSA"); got != "1.2.840.113549.1.1.11" {
		t.Errorf("SHA256-RSA OID = %q", got)
	}
	if got := AlgorithmOIDForSigAlgo("made-up"); got != "" {
		t.Errorf("unknown sig algo OID = %q, want empty", got)
	}
	if got := TLSProtocolOID("not a version"); got != "" {
		t.Errorf("unknown TLS version OID = %q, want empty", got)
	}
}

func TestDeriveKeyState(t *testing.T) {
	now := time.Now()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	day := 24 * time.Hour

	cases := []struct {
		name, from, to, want string
	}{
		{"active", ts(-day), ts(day), "active"},
		{"expired", ts(-2 * day), ts(-day), "expired"},
		{"not yet valid", ts(day), ts(2 * day), "pending"},
		{"bad dates", "x", "y", "unknown"},
	}
	for _, c := range cases {
		if got := deriveKeyState(c.from, c.to); got != c.want {
			t.Errorf("%s: deriveKeyState = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestExtractCN(t *testing.T) {
	cases := map[string]string{
		"CN=*.google.com,O=Google LLC,C=US": "*.google.com",
		"O=Example, CN=example.com":         "example.com",
		"O=No Common Name":                  "",
		"":                                  "",
	}
	for dn, want := range cases {
		if got := extractCN(dn); got != want {
			t.Errorf("extractCN(%q) = %q, want %q", dn, got, want)
		}
	}
}

func TestGenerateScanIDIsUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := GenerateScanID("example.com:443")
		if !strings.HasPrefix(id, "example.com:443-") {
			t.Fatalf("scan ID %q does not start with the host", id)
		}
		if seen[id] {
			t.Fatalf("duplicate scan ID %q", id)
		}
		seen[id] = true
	}
}
