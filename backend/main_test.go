package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// Test passwords for the seeded accounts. They exist only inside the
// temporary test database.
const (
	adminPW   = "test-admin-pw"
	auditorPW = "test-auditor-pw"
	viewerPW  = "test-viewer-pw"
	demoPW    = "test-demo-pw"
)

// TestMain prepares a throwaway SQLite database with the three seeded users.
//
// It also lets this test binary act as a FAKE SCANNER: runScan executes
// QS_SCANNER_PATH, and the tests point that at os.Args[0] (this binary) with
// QS_FAKE_SCANNER set. The fake prints a canned result and exits before any
// test runs. This is the standard Go "helper process" pattern and works on
// every OS, with no real network or packet capture.
func TestMain(m *testing.M) {
	if mode := os.Getenv("QS_FAKE_SCANNER"); mode != "" {
		os.Exit(fakeScanner(mode, os.Args[1:]))
	}

	dir, err := os.MkdirTemp("", "qs-test-")
	if err != nil {
		log.Fatal(err)
	}
	os.Setenv("QS_DB_PATH", filepath.Join(dir, "test.db"))
	os.Setenv("QS_ADMIN_PASSWORD", adminPW)
	os.Setenv("QS_AUDITOR_PASSWORD", auditorPW)
	os.Setenv("QS_VIEWER_PASSWORD", viewerPW)
	os.Setenv("QS_DEMO_PASSWORD", demoPW)

	resolver = fakeResolver{} // tests never touch real DNS
	gin.SetMode(gin.TestMode)
	InitDB()
	initUsersTable()

	code := m.Run()
	DB.Close()
	os.RemoveAll(dir)
	os.Exit(code)
}

// fakeScanner imitates the scanner binary. The "target" field echoes the
// arguments it received, so tests can check how runScan calls the scanner.
// scan_id is unique per run (real scan IDs are "host:port-<unix seconds>-<random>").
func fakeScanner(mode string, args []string) int {
	switch mode {
	case "ok":
		fmt.Printf(`{"scan_id":"fake-%d","timestamp":"2026-01-01T00:00:00Z","target":%q,"assets":[{"protocols":[{"version":"TLS 1.3","selected_group":"X25519MLKEM768"}]}]}`,
			time.Now().UnixNano(), strings.Join(args, " "))
		return 0
	case "fail":
		fmt.Fprintln(os.Stderr, "TLS error: connection refused")
		return 1
	case "garbage":
		fmt.Println("not a cbom")
		return 0
	}
	return 2
}

// useFakeScanner points runScan at this test binary in the given mode.
func useFakeScanner(t *testing.T, mode string) {
	t.Setenv("QS_SCANNER_PATH", os.Args[0])
	t.Setenv("QS_FAKE_SCANNER", mode)
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

func doRequest(t *testing.T, r http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func login(t *testing.T, r http.Handler, user, pw string) string {
	t.Helper()
	w := doRequest(t, r, "POST", "/auth/login", "", fmt.Sprintf(`{"username":%q,"password":%q}`, user, pw))
	if w.Code != http.StatusOK {
		t.Fatalf("login %s: status %d, body %s", user, w.Code, w.Body)
	}
	var resp struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("login %s: no token in %s", user, w.Body)
	}
	return resp.Token
}

func historyCount(t *testing.T, r http.Handler, adminToken string) int {
	t.Helper()
	w := doRequest(t, r, "GET", "/history", adminToken, "")
	var resp struct{ Scans []json.RawMessage }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("history: %v (%s)", err, w.Body)
	}
	return len(resp.Scans)
}

func TestStaticFilesAreRevalidated(t *testing.T) {
	w := httptest.NewRecorder()
	setupRouter().ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if got := w.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
}
