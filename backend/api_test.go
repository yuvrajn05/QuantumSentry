package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHealthz(t *testing.T) {
	w := doRequest(t, setupRouter(), "GET", "/healthz", "", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok"`) {
		t.Errorf("status %d body %s, want 200 ok", w.Code, w.Body)
	}
}

// TestRBACMatrix checks every protected endpoint against every role.
// 401 = not logged in, 403 = logged in with the wrong role.
func TestRBACMatrix(t *testing.T) {
	useFakeScanner(t, "ok") // so allowed scan requests succeed without a network
	r := setupRouter()
	tokens := map[string]string{
		"none":    "",
		"admin":   login(t, r, "admin", adminPW),
		"auditor": login(t, r, "auditor", auditorPW),
		"viewer":  login(t, r, "viewer", viewerPW),
	}

	const ok, denied, unauth = http.StatusOK, http.StatusForbidden, http.StatusUnauthorized
	tests := []struct {
		method, path, body string
		want               map[string]int
	}{
		{"GET", "/scan?target=example.com:443", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": denied, "viewer": ok}},
		// Regression test: /scan/bulk used to be reachable without logging in.
		{"POST", "/scan/bulk", `{"targets":["example.com:443"]}`,
			map[string]int{"none": unauth, "admin": ok, "auditor": denied, "viewer": ok}},
		{"GET", "/history", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": ok, "viewer": denied}},
		{"GET", "/audit", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": ok, "viewer": denied}},
		{"GET", "/stats", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": ok, "viewer": ok}},
		{"GET", "/cyber-rating", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": ok, "viewer": ok}},
		{"GET", "/auth/me", "",
			map[string]int{"none": unauth, "admin": ok, "auditor": ok, "viewer": ok}},
	}
	for _, tc := range tests {
		for _, role := range []string{"none", "admin", "auditor", "viewer"} {
			t.Run(tc.method+" "+tc.path+" as "+role, func(t *testing.T) {
				w := doRequest(t, r, tc.method, tc.path, tokens[role], tc.body)
				if w.Code != tc.want[role] {
					t.Errorf("status %d, want %d (body %s)", w.Code, tc.want[role], w.Body)
				}
			})
		}
	}
}

func TestScanTargetValidation(t *testing.T) {
	useFakeScanner(t, "ok")
	r := setupRouter()
	admin := login(t, r, "admin", adminPW)

	for _, target := range []string{
		"",                  // missing
		"example.com",       // no port
		"example.com:0",     // port out of range
		"example.com:70000", // port out of range
		"example.com:https", // non-numeric port
		"-iface=eth0:443",   // would be parsed as a scanner flag
		"a%20b:443",         // whitespace in host
	} {
		t.Run(target, func(t *testing.T) {
			w := doRequest(t, r, "GET", "/scan?target="+target, admin, "")
			if w.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400 (body %s)", w.Code, w.Body)
			}
		})
	}

	w := doRequest(t, r, "POST", "/scan/bulk", admin, `{"targets":["ok.example:443","-bad:443"]}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bulk with one bad target: status %d, want 400", w.Code)
	}
}

func TestScanPersistsOnlyRealResults(t *testing.T) {
	r := setupRouter()
	admin := login(t, r, "admin", adminPW)

	// Success: stored in history, and the target is passed after "--" so
	// the scanner can never read it as a flag.
	useFakeScanner(t, "ok")
	before := historyCount(t, r, admin)
	w := doRequest(t, r, "GET", "/scan?target=example.com:443", admin, "")
	if w.Code != http.StatusOK {
		t.Fatalf("scan: status %d (body %s)", w.Code, w.Body)
	}
	var cbom struct {
		Args string `json:"target"` // the fake scanner echoes its arguments here
	}
	json.Unmarshal(w.Body.Bytes(), &cbom)
	if cbom.Args != "-- example.com:443" {
		t.Errorf("scanner args = %q, want %q", cbom.Args, "-- example.com:443")
	}
	if got := historyCount(t, r, admin); got != before+1 {
		t.Errorf("history %d, want %d", got, before+1)
	}

	// Scanner failure and non-CBOM output: error returned, nothing stored.
	for _, mode := range []string{"fail", "garbage"} {
		t.Run(mode, func(t *testing.T) {
			useFakeScanner(t, mode)
			n := historyCount(t, r, admin)
			w := doRequest(t, r, "GET", "/scan?target=example.com:443", admin, "")
			if w.Code != http.StatusInternalServerError {
				t.Errorf("status %d, want 500 (body %s)", w.Code, w.Body)
			}
			if got := historyCount(t, r, admin); got != n {
				t.Errorf("history grew from %d to %d on a failed scan", n, got)
			}
		})
	}

	// Bulk: a failing target is reported as an error, not "ok".
	useFakeScanner(t, "fail")
	w = doRequest(t, r, "POST", "/scan/bulk", admin, `{"targets":["a.example:443","b.example:443"]}`)
	var bulk struct {
		Total   int
		Results []struct{ Status string }
	}
	json.Unmarshal(w.Body.Bytes(), &bulk)
	if bulk.Total != 2 {
		t.Fatalf("bulk total %d, want 2 (body %s)", bulk.Total, w.Body)
	}
	for i, res := range bulk.Results {
		if res.Status != "error" {
			t.Errorf("result %d status %q, want error", i, res.Status)
		}
	}
}

func TestBulkScanCapsAndDeduplicates(t *testing.T) {
	useFakeScanner(t, "ok")
	r := setupRouter()
	admin := login(t, r, "admin", adminPW)

	var targets []string
	for i := 0; i < 30; i++ {
		targets = append(targets, `"host`+string(rune('a'+i%26))+string(rune('a'+i/26))+`.example:443"`)
	}
	targets = append(targets, `"hostaa.example:443"`) // duplicate
	body := `{"targets":[` + strings.Join(targets, ",") + `]}`

	w := doRequest(t, r, "POST", "/scan/bulk", admin, body)
	var bulk struct{ Total int }
	json.Unmarshal(w.Body.Bytes(), &bulk)
	if bulk.Total != 20 {
		t.Errorf("bulk total %d, want 20 (cap)", bulk.Total)
	}
}

func TestStatsCountsRecentScans(t *testing.T) {
	r := setupRouter()
	admin := login(t, r, "admin", adminPW)

	type stats struct {
		Total  int `json:"total_scans"`
		Recent int `json:"recent_scans"`
	}
	get := func() stats {
		var st stats
		w := doRequest(t, r, "GET", "/stats", admin, "")
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	before := get()
	// One scan from an hour ago and one from 30 days ago, stored directly.
	now := time.Now().UTC()
	for _, rec := range []ScanRecord{
		{ID: "recent-" + now.Format(time.RFC3339Nano), Timestamp: now.Add(-time.Hour).Format(time.RFC3339), Target: "a.example:443", Verdict: "hybrid", TLSVersion: "TLS 1.3", CBOMJson: "{}"},
		{ID: "old-" + now.Format(time.RFC3339Nano), Timestamp: now.AddDate(0, 0, -30).Format(time.RFC3339), Target: "b.example:443", Verdict: "vuln", TLSVersion: "TLS 1.2", CBOMJson: "{}"},
	} {
		if err := SaveScan(rec); err != nil {
			t.Fatal(err)
		}
	}
	after := get()

	if d := after.Total - before.Total; d != 2 {
		t.Errorf("total_scans grew by %d, want 2", d)
	}
	if d := after.Recent - before.Recent; d != 1 {
		t.Errorf("recent_scans grew by %d, want 1 (only the scan from the last 7 days)", d)
	}
}

func TestAuditActionUsesRoutePattern(t *testing.T) {
	r := setupRouter()
	admin := login(t, r, "admin", adminPW)

	cases := []struct{ path, action, target string }{
		{"/history/some-scan-id", "HISTORY", "some-scan-id"},
		{"/history", "HISTORY", ""},
		{"/scan?target=bad", "SCAN", "bad"},
	}
	for _, c := range cases {
		doRequest(t, r, "GET", c.path, admin, "")
		entries, err := GetAuditLog(1)
		if err != nil || len(entries) != 1 {
			t.Fatalf("GetAuditLog: %v (%d entries)", err, len(entries))
		}
		if e := entries[0]; e.Action != c.action || e.Target != c.target {
			t.Errorf("GET %s logged action=%q target=%q, want %q %q", c.path, e.Action, e.Target, c.action, c.target)
		}
	}
}
