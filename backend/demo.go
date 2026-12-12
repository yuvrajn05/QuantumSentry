package main

// Safeguards for a public demo deployment. Each one is off unless its
// environment variable is set, so a normal deployment behaves as before.
//
//	QS_SCAN_ALLOWLIST     comma-separated host:port list; only these targets
//	                      may be scanned (stops the demo being used to probe
//	                      arbitrary hosts)
//	QS_SCAN_RATE_PER_MIN  scans allowed per user per minute; a bulk scan
//	                      counts one per target
//	QS_DEMO_PASSWORD      seeds a "demo" account with the viewer role
//	                      (see initUsersTable)
//	QS_DEMO_SEED_SCANS    "true": scan every allowlisted target once at
//	                      startup, so the dashboard has real data to show
//	QS_DEMO_SESSIONS      "true": POST /auth/demo gives each visitor a
//	                      throwaway viewer account that sees only its own
//	                      scans (no shared password, no shared data)
//	QS_SCAN_PUBLIC_ONLY   "true": any host may be scanned, but only on port
//	                      443 and only at a public IP address (blocks SSRF:
//	                      probing localhost, the private network or the
//	                      cloud metadata service through the scanner)

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// scanAllowlist returns the allowed targets in the order given, or nil when
// every target is allowed.
func scanAllowlist() []string {
	var list []string
	for _, t := range strings.Split(os.Getenv("QS_SCAN_ALLOWLIST"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			list = append(list, strings.ToLower(t))
		}
	}
	return list
}

// checkAllowed rejects targets outside QS_SCAN_ALLOWLIST, when it is set.
func checkAllowed(target string) error {
	list := scanAllowlist()
	if list == nil {
		return nil
	}
	for _, t := range list {
		if strings.EqualFold(t, target) {
			return nil
		}
	}
	return errors.New("this deployment only scans: " + strings.Join(list, ", "))
}

// scanLimiters holds one token bucket per user. A bucket holds up to
// QS_SCAN_RATE_PER_MIN tokens and refills at that many per minute; each scan
// takes one token.
var scanLimiters = struct {
	sync.Mutex
	m map[string]*rate.Limiter
}{m: map[string]*rate.Limiter{}}

// allowScans reports whether user may run n more scans now, and takes the
// tokens if so. Always true when QS_SCAN_RATE_PER_MIN is unset or not positive.
func allowScans(user string, n int) bool {
	perMin, _ := strconv.Atoi(os.Getenv("QS_SCAN_RATE_PER_MIN"))
	if perMin <= 0 {
		return true
	}
	key := fmt.Sprintf("%s/%d", user, perMin)

	scanLimiters.Lock()
	lim, ok := scanLimiters.m[key]
	if !ok {
		lim = rate.NewLimiter(rate.Limit(float64(perMin)/60), perMin)
		scanLimiters.m[key] = lim
	}
	scanLimiters.Unlock()

	return lim.AllowN(time.Now(), n)
}

// seedDemoScans scans each allowlisted target once, one at a time, and
// stores the results. Started in the background when QS_DEMO_SEED_SCANS=true.
func seedDemoScans() {
	for _, target := range scanAllowlist() {
		cbom, err := runScan(target, "")
		if err != nil {
			log.Printf("demo seed: %s: %v", target, err)
			continue
		}
		persistScan(target, cbom, "")
		log.Printf("demo seed: scanned %s", target)
	}
}

// Address ranges that are not on the public internet, beyond what netip's
// IsPrivate/IsLoopback/IsLinkLocal* already cover.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64: can map to private IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
}

// isPublicIP reports whether addr is a globally routable unicast address.
// The cloud metadata address 169.254.169.254 is link-local, so it is refused.
func isPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
		addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func publicOnly() bool { return os.Getenv("QS_SCAN_PUBLIC_ONLY") == "true" }

// lookupIPs is the DNS lookup used by resolvePublic; tests replace it.
var lookupIPs = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// resolvePublic checks a host:port target when QS_SCAN_PUBLIC_ONLY is on and
// returns the IP the scanner must dial (passed as --connect, so DNS cannot
// change between this check and the scan). It returns "" when the mode is off.
func resolvePublic(target string) (string, error) {
	if !publicOnly() {
		return "", nil
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", errors.New("target must be host:port")
	}
	if port != "443" {
		return "", errors.New("this deployment only scans port 443")
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if addrs, err = lookupIPs(ctx, host); err != nil || len(addrs) == 0 {
			return "", fmt.Errorf("could not resolve %s", host)
		}
	}
	// Prefer IPv4: free hosts often have no IPv6 route.
	var v6 string
	for _, a := range addrs {
		if !isPublicIP(a) {
			continue
		}
		if a.Unmap().Is4() {
			return a.Unmap().String(), nil
		}
		if v6 == "" {
			v6 = a.String()
		}
	}
	if v6 != "" {
		return v6, nil
	}
	return "", fmt.Errorf("%s does not resolve to a public IP address", host)
}

// demoPrefix starts every demo-session username; no seeded account uses it.
const demoPrefix = "demo-"

// scanScope returns the owner that the request's scans are stored under and
// filtered by: the demo session's username, or "" (all scans) for regular
// accounts.
func scanScope(c *gin.Context) string {
	if u := currentUser(c); strings.HasPrefix(u, demoPrefix) {
		return u
	}
	return ""
}

// demoSessionLimiter caps new demo sessions across all visitors. It is global
// rather than per IP because the client IP behind a hosting proxy can be
// forged through X-Forwarded-For.
var demoSessionLimiter = rate.NewLimiter(rate.Limit(30.0/60), 30)

// handleDemoSession issues a token for a new throwaway viewer account, when
// QS_DEMO_SESSIONS=true. The account exists only in the token: nothing is
// written to the users table.
func handleDemoSession(c *gin.Context) {
	if os.Getenv("QS_DEMO_SESSIONS") != "true" {
		c.JSON(http.StatusNotFound, gin.H{"error": "demo sessions are disabled"})
		return
	}
	if !demoSessionLimiter.Allow() {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many new demo sessions, try again in a minute"})
		return
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create session"})
		return
	}
	u := &User{Username: demoPrefix + hex.EncodeToString(b), Role: "viewer"}
	token, err := generateToken(u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create session"})
		return
	}
	LogAudit("DEMO_SESSION", u.Username, "OK", "")
	c.JSON(http.StatusOK, gin.H{"token": token, "username": u.Username, "role": u.Role})
}
