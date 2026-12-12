package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// fakeResolver answers from fixed maps; anything else is "no such host".
type fakeResolver struct {
	ips map[string][]string
	ns  map[string][]string
	mx  map[string][]string
}

var errNoHost = errors.New("no such host")

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, s := range f.ips[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	if out == nil {
		return nil, errNoHost
	}
	return out, nil
}

func (f fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	var out []*net.NS
	for _, s := range f.ns[name] {
		out = append(out, &net.NS{Host: s + "."})
	}
	if out == nil {
		return nil, errNoHost
	}
	return out, nil
}

func (f fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	var out []*net.MX
	for _, s := range f.mx[name] {
		out = append(out, &net.MX{Host: s + "."})
	}
	if out == nil {
		return nil, errNoHost
	}
	return out, nil
}

func useFakeResolver(t *testing.T, f fakeResolver) {
	orig := resolver
	resolver = f
	t.Cleanup(func() { resolver = orig })
}

// NS and MX are looked up at the zone apex, found by walking up the labels.
func TestDiscoverWalksUpToZone(t *testing.T) {
	useFakeResolver(t, fakeResolver{
		ips: map[string][]string{"www.example.org": {"93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}},
		ns:  map[string][]string{"example.org": {"a.iana-servers.net", "b.iana-servers.net"}},
		mx:  map[string][]string{"example.org": {"mail.example.org"}},
	})
	got := discover("www.example.org", "", "443")
	want := Discovery{
		IPv4:        []string{"93.184.215.14"},
		IPv6:        []string{"2606:2800:21f:cb07:6820:80da:af6b:8b2c"},
		Zone:        "example.org",
		Nameservers: []string{"a.iana-servers.net", "b.iana-servers.net"},
		MailServers: []string{"mail.example.org"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("discover = %+v\nwant %+v", got, want)
	}
}

func TestDiscoverIPLiteralSkipsDNS(t *testing.T) {
	useFakeResolver(t, fakeResolver{})
	got := discover("8.8.8.8", "", "443")
	if len(got.IPv4)+len(got.Nameservers)+len(got.MailServers) != 0 || got.Zone != "" {
		t.Errorf("discover(IP) = %+v, want no DNS data", got)
	}
}

// The Server header is fetched from the given IP, whatever the host resolves to.
func TestServerHeaderUsesGivenIP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The request must keep the real hostname (Host header and SNI).
		if r.Method != http.MethodHead || !strings.HasPrefix(r.Host, "unresolvable.invalid:") {
			w.WriteHeader(http.StatusBadRequest)
		}
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.3")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	server, powered := serverHeader(context.Background(), "unresolvable.invalid", "127.0.0.1", port)
	if server != "nginx/1.25.3" || powered != "PHP/8.3" {
		t.Errorf("serverHeader = %q, %q; want nginx/1.25.3, PHP/8.3", server, powered)
	}
}

func TestAssetsEndpoint(t *testing.T) {
	t.Setenv("QS_DEMO_SESSIONS", "true")
	useFakeScanner(t, "ok")
	useFakeResolver(t, fakeResolver{
		ips: map[string][]string{"shop.example.net": {"203.0.114.7"}},
		ns:  map[string][]string{"example.net": {"ns1.example.net"}},
	})
	r := setupRouter()
	visitor := demoSession(t, r)

	for _, target := range []string{"shop.example.net:443", "shop.example.net:443"} { // scanned twice
		if w := doRequest(t, r, "GET", "/scan?target="+target, visitor, ""); w.Code != http.StatusOK {
			t.Fatalf("scan: status %d body %s", w.Code, w.Body)
		}
	}
	w := doRequest(t, r, "GET", "/assets", visitor, "")
	var resp struct{ Assets []AssetView }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
		t.Fatalf("assets: status %d body %s", w.Code, w.Body)
	}
	if len(resp.Assets) != 1 {
		t.Fatalf("got %d assets, want 1 (latest scan per target): %s", len(resp.Assets), w.Body)
	}
	a := resp.Assets[0]
	if a.Target != "shop.example.net:443" || a.Tier != "Standard" || a.KEMGroup != "X25519MLKEM768" {
		t.Errorf("asset = %+v", a)
	}
	if a.Discovery == nil || a.Discovery.Zone != "example.net" || len(a.Discovery.IPv4) != 1 {
		t.Errorf("discovery = %+v, want zone example.net and one IPv4", a.Discovery)
	}
	// Another visitor sees none of it.
	w = doRequest(t, r, "GET", "/assets", demoSession(t, r), "")
	if !strings.Contains(w.Body.String(), `"assets":[]`) {
		t.Errorf("second visitor got %s, want no assets", w.Body)
	}
}

func TestCBOMEndpointIsScopedToOwner(t *testing.T) {
	t.Setenv("QS_DEMO_SESSIONS", "true")
	useFakeScanner(t, "ok")
	r := setupRouter()
	owner, other := demoSession(t, r), demoSession(t, r)
	admin := login(t, r, "admin", adminPW)

	doRequest(t, r, "GET", "/scan?target=owned.example.com:443", owner, "")
	var resp struct{ Assets []AssetView }
	_ = json.Unmarshal(doRequest(t, r, "GET", "/assets", owner, "").Body.Bytes(), &resp)
	if len(resp.Assets) != 1 || resp.Assets[0].ID == "" {
		t.Fatalf("assets = %+v, want one with an id", resp.Assets)
	}
	path := "/cbom/" + resp.Assets[0].ID
	for _, tc := range []struct {
		who   string
		token string
		want  int
	}{{"owner", owner, 200}, {"other visitor", other, 404}, {"admin", admin, 200}} {
		if w := doRequest(t, r, "GET", path, tc.token, ""); w.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.who, w.Code, tc.want)
		}
	}
	if w := doRequest(t, r, "GET", "/cbom/no-such-id", admin, ""); w.Code != 404 {
		t.Errorf("unknown id: status %d, want 404", w.Code)
	}
}
