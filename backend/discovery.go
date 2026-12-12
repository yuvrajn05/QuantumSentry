package main

// Asset discovery: facts about a scanned host that the TLS handshake does not
// give, collected right after each scan and stored with it.
//
//   - DNS: A/AAAA addresses, and the NS and MX records of the host's zone
//   - Software: the HTTPS Server header, fetched from the IP the scanner
//     connected to (never re-resolved, so it cannot be pointed elsewhere)

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// Discovery is stored as JSON in scans.discovery_json.
type Discovery struct {
	IPv4        []string `json:"ipv4"`
	IPv6        []string `json:"ipv6"`
	Zone        string   `json:"zone,omitempty"` // domain the NS/MX records belong to
	Nameservers []string `json:"nameservers"`
	MailServers []string `json:"mail_servers"`
	Server      string   `json:"server,omitempty"`     // HTTP Server header
	PoweredBy   string   `json:"powered_by,omitempty"` // HTTP X-Powered-By header
}

const discoveryTimeout = 5 * time.Second

// Resolver used by discover; tests replace it.
var resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
} = net.DefaultResolver

// discover collects DNS records for host and the Server header from ip:port.
// Every step is best effort: a failed lookup leaves its field empty.
func discover(host, ip, port string) Discovery {
	ctx, cancel := context.WithTimeout(context.Background(), discoveryTimeout)
	defer cancel()

	d := Discovery{IPv4: []string{}, IPv6: []string{}, Nameservers: []string{}, MailServers: []string{}}
	if net.ParseIP(host) == nil {
		if addrs, err := resolver.LookupIPAddr(ctx, host); err == nil {
			for _, a := range addrs {
				if a.IP.To4() != nil {
					d.IPv4 = append(d.IPv4, a.IP.String())
				} else {
					d.IPv6 = append(d.IPv6, a.IP.String())
				}
			}
		}
		// NS records live at the zone apex (example.com, not www.example.com):
		// walk up the labels until a lookup answers.
		for zone := host; strings.Count(zone, ".") >= 1; zone = zone[strings.Index(zone, ".")+1:] {
			ns, err := resolver.LookupNS(ctx, zone)
			if err != nil || len(ns) == 0 {
				continue
			}
			d.Zone = zone
			for _, n := range ns {
				d.Nameservers = append(d.Nameservers, strings.TrimSuffix(n.Host, "."))
			}
			if mx, err := resolver.LookupMX(ctx, zone); err == nil {
				for _, m := range mx {
					if h := strings.TrimSuffix(m.Host, "."); h != "" {
						d.MailServers = append(d.MailServers, h)
					}
				}
			}
			break
		}
	}
	if ip != "" {
		d.Server, d.PoweredBy = serverHeader(ctx, host, ip, port)
	}
	return d
}

// serverHeader sends HEAD https://host/ to ip:port and returns the Server and
// X-Powered-By headers. Redirects are not followed.
func serverHeader(ctx context.Context, host, ip, port string) (string, string) {
	dialer := &net.Dialer{}
	client := &http.Client{
		Transport: &http.Transport{
			// Always connect to the address the scanner used.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			},
			TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}, // we inspect, not trust
			Proxy:           nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+net.JoinHostPort(host, port)+"/", nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", "QuantumSentry/1.0 (TLS posture scanner)")
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	resp.Body.Close()
	return truncate(resp.Header.Get("Server"), 100), truncate(resp.Header.Get("X-Powered-By"), 100)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// AssetView is one row of GET /assets: the newest scan of a target, with the
// fields the dashboard's inventory and discovery pages show.
type AssetView struct {
	ID           string     `json:"id"` // scan id, for GET /cbom/:id
	Target       string     `json:"target"`
	Timestamp    string     `json:"timestamp"`
	Verdict      string     `json:"verdict"`
	VerdictLabel string     `json:"verdict_label"`
	Tier         string     `json:"tier"`
	Score        int        `json:"score"`
	TLSVersion   string     `json:"tls_version"`
	CipherSuite  string     `json:"cipher_suite"`
	KEMGroup     string     `json:"kem_group"`
	ALPN         string     `json:"alpn"`
	IP           string     `json:"ip"`
	Cert         *CertView  `json:"cert"`
	Discovery    *Discovery `json:"discovery"`
}

// CertView is the leaf certificate the server presented.
type CertView struct {
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	ValidFrom          string   `json:"valid_from"`
	ValidTo            string   `json:"valid_to"`
	SerialNumber       string   `json:"serial_number"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	PublicKeySize      int      `json:"public_key_size"`
	DNSNames           []string `json:"dns_names"`
}

func handleAssets(c *gin.Context) {
	records, err := GetLatestScans(scanScope(c), 500)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	assets := []AssetView{}
	for _, r := range records {
		var cb struct {
			Assets []struct {
				Network struct {
					DestinationIP string `json:"destination_ip"`
				} `json:"network"`
				Protocols []struct {
					CipherSuite string `json:"cipher_suite"`
					ALPN        string `json:"alpn"`
				} `json:"protocols"`
				Certificates []CertView `json:"certificates"`
			} `json:"assets"`
		}
		_ = json.Unmarshal([]byte(r.CBOMJson), &cb)
		tier, score := verdictToTier(r.Verdict, r.TLSVersion, r.SelectedGroup)
		a := AssetView{
			ID: r.ID, Target: r.Target, Timestamp: r.Timestamp, Verdict: r.Verdict, VerdictLabel: r.VerdictLabel,
			Tier: tier, Score: score, TLSVersion: r.TLSVersion, KEMGroup: r.SelectedGroup,
		}
		if len(cb.Assets) > 0 {
			as := cb.Assets[0]
			a.IP = as.Network.DestinationIP
			if len(as.Protocols) > 0 {
				a.CipherSuite, a.ALPN = as.Protocols[0].CipherSuite, as.Protocols[0].ALPN
			}
			if len(as.Certificates) > 0 {
				a.Cert = &as.Certificates[0]
			}
		}
		if r.DiscoveryJSON != "" {
			var d Discovery
			if json.Unmarshal([]byte(r.DiscoveryJSON), &d) == nil {
				a.Discovery = &d
			}
		}
		assets = append(assets, a)
	}
	c.JSON(http.StatusOK, gin.H{"assets": assets})
}

// handleCBOM returns the full CBOM of one scan. A demo session may only read
// its own scans; a scan it does not own is reported as not found, so scan ids
// cannot be probed.
func handleCBOM(c *gin.Context) {
	r, err := GetScanByID(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if r == nil || (scanScope(c) != "" && r.Owner != scanScope(c)) {
		c.JSON(http.StatusNotFound, gin.H{"error": "scan not found"})
		return
	}
	c.Data(http.StatusOK, "application/json", []byte(r.CBOMJson))
}
