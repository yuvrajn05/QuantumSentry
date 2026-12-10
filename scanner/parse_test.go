package main

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"
)

// realClientHello runs a crypto/tls client against one end of an in-memory
// pipe and returns the first TLS record it writes: a genuine ClientHello, the
// same bytes the scanner sees in a captured TCP payload.
func realClientHello(t testing.TB, serverName string, curves []tls.CurveID) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()

	go func() {
		conn := tls.Client(client, &tls.Config{
			ServerName:         serverName,
			CurvePreferences:   curves,
			InsecureSkipVerify: true, // never completes: we only want the hello
		})
		conn.Handshake() // fails once the server side closes
		client.Close()
	}()

	buf := make([]byte, 16*1024)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("reading ClientHello: %v", err)
	}
	return buf[:n]
}

func TestExtractFromRealClientHello(t *testing.T) {
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	hello := realClientHello(t, "example.com", curves)

	if got := extractSNI(hello); got != "example.com" {
		t.Errorf("extractSNI = %q, want %q", got, "example.com")
	}

	groups := extractSupportedGroups(hello)
	want := []string{"X25519MLKEM768", "X25519", "secp256r1"}
	if !slices.Equal(groups, want) {
		t.Errorf("extractSupportedGroups = %v, want %v", groups, want)
	}
}

func TestExtractWithoutSNI(t *testing.T) {
	// An IP address is never sent as SNI (RFC 6066).
	hello := realClientHello(t, "127.0.0.1", nil)
	if got := extractSNI(hello); got != "" {
		t.Errorf("extractSNI = %q, want empty", got)
	}
	if len(extractSupportedGroups(hello)) == 0 {
		t.Error("expected the default supported_groups to be parsed")
	}
}

func TestExtractIgnoresNonClientHello(t *testing.T) {
	hello := realClientHello(t, "example.com", nil)
	notHello := slices.Clone(hello)
	notHello[5] = 0x02 // ServerHello

	for name, p := range map[string][]byte{"nil": nil, "short": hello[:20], "server hello": notHello} {
		if got := extractSNI(p); got != "" {
			t.Errorf("%s: extractSNI = %q, want empty", name, got)
		}
		if got := extractSupportedGroups(p); len(got) != 0 {
			t.Errorf("%s: extractSupportedGroups = %v, want none", name, got)
		}
	}
}

// Captured packets can be cut anywhere (snaplen, TCP segmentation), so the
// parsers must never panic on a truncated hello.
func TestExtractTruncatedNeverPanics(t *testing.T) {
	hello := realClientHello(t, "example.com", nil)
	for i := range len(hello) {
		extractSNI(hello[:i])
		extractSupportedGroups(hello[:i])
	}
}

func TestGroupNames(t *testing.T) {
	cases := map[uint16]string{
		0x001d: "X25519", 0x0017: "secp256r1", 0x11ec: "X25519MLKEM768",
		0x0201: "MLKEM768", 0xabcd: "Unknown(0xabcd)",
	}
	for id, want := range cases {
		if got := getGroupName(id); got != want {
			t.Errorf("getGroupName(%#04x) = %q, want %q", id, got, want)
		}
	}
	if got := getCurveName(tls.X25519MLKEM768); got != "X25519MLKEM768" {
		t.Errorf("getCurveName(X25519MLKEM768) = %q", got)
	}
}

func TestDecodeTLSVersion(t *testing.T) {
	cases := map[uint16]string{tls.VersionTLS13: "TLS 1.3", tls.VersionTLS12: "TLS 1.2"}
	for v, want := range cases {
		if got := decodeTLSVersion(v); got != want {
			t.Errorf("decodeTLSVersion(%#x) = %q, want %q", v, got, want)
		}
	}
}

// FuzzExtract feeds random and mutated hellos to both parsers. Run it for
// longer with: go test -fuzz=FuzzExtract -fuzztime=30s
func FuzzExtract(f *testing.F) {
	f.Add(realClientHello(f, "example.com", nil))
	f.Add(realClientHello(f, "127.0.0.1", []tls.CurveID{tls.X25519MLKEM768}))
	f.Fuzz(func(t *testing.T, p []byte) {
		extractSNI(p)
		extractSupportedGroups(p)
	})
}
