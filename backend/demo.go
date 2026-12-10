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

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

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
		cbom, err := runScan(target)
		if err != nil {
			log.Printf("demo seed: %s: %v", target, err)
			continue
		}
		persistScan(target, cbom)
		log.Printf("demo seed: scanned %s", target)
	}
}
