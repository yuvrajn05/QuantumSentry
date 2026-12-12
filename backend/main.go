// Package main implements the QuantumSentry backend API server.
//
// It serves the frontend dashboard as static files and exposes a JWT-protected
// REST API for PQC scanning, history retrieval, and compliance audit logging.
//
// Startup sequence:
//  1. InitDB() — open/create quantumsentry.db and run schema migrations
//  2. initUsersTable() — seed admin/auditor/viewer from QS_*_PASSWORD env vars
//  3. Register Gin routes (public auth routes + protected API routes)
//  4. Listen on :$PORT (default 8080)
//
// Directory layout expected at runtime:
//
//	backend/          ← cwd when running the server
//	  server(.exe)
//	  quantumsentry.db  (created automatically)
//	../scanner/
//	  scanner(.exe)   ← invoked as subprocess per scan (override: QS_SCANNER_PATH)
//	../frontend/
//	  index.html · script.js · style.css
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func main() {
	InitDB()
	initUsersTable() // seed admin/auditor/viewer/demo from QS_*_PASSWORD env vars
	if os.Getenv("QS_DEMO_SEED_SCANS") == "true" {
		go seedDemoScans() // background: the server starts serving right away
	}

	r := setupRouter()

	// PORT is the convention used by hosting platforms (Render, Fly.io, ...).
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	if err := r.Run(":" + port); err != nil {
		log.Fatal(err)
	}
}

// setupRouter builds the Gin engine with all middleware and routes.
// It is separate from main so tests can exercise the API with httptest.
func setupRouter() *gin.Engine {
	r := gin.Default()
	r.Use(cors.Default())
	// Browsers must revalidate (a cheap 304 via Last-Modified), so a deploy never
	// leaves visitors running an old script.js against a new API.
	r.Use(func(c *gin.Context) { c.Header("Cache-Control", "no-cache"); c.Next() })

	// ── Audit middleware ───────────────────────────────────────────────────
	r.Use(func(c *gin.Context) {
		c.Next()
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/scan") ||
			strings.HasPrefix(path, "/history") ||
			strings.HasPrefix(path, "/audit") {
			status := "OK"
			if c.Writer.Status() >= 400 {
				status = "ERROR"
			}
			target := c.Query("target")
			if target == "" {
				target = c.Param("id")
			}
			// Name the action after the route pattern, not the raw URL, so
			// "/history/<scan id>" is logged as HISTORY with the id as target.
			action := c.FullPath() // e.g. "/history/:id"; "" if no route matched
			if action == "" {
				action = path
			}
			action = strings.TrimSuffix(action, "/:id")
			LogAudit(strings.ToUpper(strings.TrimPrefix(action, "/")), target, status, "")
		}
	})

	// ── Static files ───────────────────────────────────────────────────────
	// QS_FRONTEND_DIR overrides the dashboard location (default ../frontend).
	frontendDir := os.Getenv("QS_FRONTEND_DIR")
	if frontendDir == "" {
		frontendDir = "../frontend"
	}
	// "/" is the story page that explains the project; "/app" is the dashboard.
	r.StaticFile("/", filepath.Join(frontendDir, "index.html"))
	r.StaticFile("/app", filepath.Join(frontendDir, "app.html"))
	for _, f := range []string{"script.js", "style.css", "story.js", "story.css"} {
		r.StaticFile("/"+f, filepath.Join(frontendDir, f))
	}

	// ── Health check (public) ──────────────────────────────────────────────
	// Used by Docker HEALTHCHECK and Kubernetes probes: 200 if the server is
	// up and the database answers, 503 otherwise.
	r.GET("/healthz", func(c *gin.Context) {
		if err := DB.Ping(); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unhealthy", "error": "database unreachable"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// ── Auth routes (public) ───────────────────────────────────────────────
	r.POST("/auth/login", handleLogin)
	r.POST("/auth/demo", handleDemoSession)
	r.GET("/auth/me", AuthMiddleware(), handleMe)

	// ── Protected routes ──────────────────────────────────────────────────
	protected := r.Group("/", AuthMiddleware())
	{
		// ── GET /scan?target=<host:port> ──────────────────────────────────────
		protected.GET("/scan", RequireRole("admin", "viewer"), func(c *gin.Context) {
			target := c.Query("target")
			if err := validateTarget(target); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			if err := checkAllowed(target); err != nil {
				c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
				return
			}
			if !allowScans(currentUser(c), 1) {
				c.JSON(http.StatusTooManyRequests, gin.H{"error": "scan rate limit reached, try again in a minute"})
				return
			}
			connectIP, err := resolvePublic(target)
			if err != nil {
				c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
				return
			}
			cbomBytes, err := runScan(target, connectIP)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			persistScan(target, cbomBytes, scanScope(c))
			c.Data(http.StatusOK, "application/json", cbomBytes)
		})

		// ── POST /scan/bulk ────────────────────────────────────────────────────
		// Body: { "targets": ["google.com:443", "cloudflare.com:443", ...] }
		// Runs up to 3 scans concurrently; returns array of CBOM results.
		protected.POST("/scan/bulk", RequireRole("admin", "viewer"), func(c *gin.Context) {
			var req struct {
				Targets []string `json:"targets"`
			}
			if err := c.ShouldBindJSON(&req); err != nil || len(req.Targets) == 0 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "body must be {\"targets\":[\"host:port\",...]}"})
				return
			}

			// Deduplicate and cap at 20 targets per request
			seen := map[string]bool{}
			var targets []string
			for _, t := range req.Targets {
				t = strings.TrimSpace(t)
				if t == "" || seen[t] {
					continue
				}
				if err := validateTarget(t); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": t + ": " + err.Error()})
					return
				}
				if err := checkAllowed(t); err != nil {
					c.JSON(http.StatusForbidden, gin.H{"error": t + ": " + err.Error()})
					return
				}
				seen[t] = true
				targets = append(targets, t)
				if len(targets) >= 20 {
					break
				}
			}

			if !allowScans(currentUser(c), len(targets)) {
				c.JSON(http.StatusTooManyRequests, gin.H{"error": "scan rate limit reached, try again in a minute"})
				return
			}

			type Result struct {
				Target string          `json:"target"`
				Status string          `json:"status"` // "ok" | "error"
				Error  string          `json:"error,omitempty"`
				CBOM   json.RawMessage `json:"cbom,omitempty"`
			}

			results := make([]Result, len(targets))
			owner := scanScope(c)

			// Semaphore to cap concurrency at 3 simultaneous scans
			sem := make(chan struct{}, 3)
			var wg sync.WaitGroup

			for i, target := range targets {
				wg.Add(1)
				go func(idx int, tgt string) {
					defer wg.Done()
					sem <- struct{}{}        // acquire
					defer func() { <-sem }() // release

					connectIP, err := resolvePublic(tgt)
					if err != nil {
						results[idx] = Result{Target: tgt, Status: "error", Error: err.Error()}
						return
					}
					cbomBytes, err := runScan(tgt, connectIP)
					if err != nil {
						results[idx] = Result{Target: tgt, Status: "error", Error: err.Error()}
						return
					}
					persistScan(tgt, cbomBytes, owner)
					results[idx] = Result{Target: tgt, Status: "ok", CBOM: json.RawMessage(cbomBytes)}
				}(i, target)
			}

			wg.Wait()
			c.JSON(http.StatusOK, gin.H{
				"total":   len(targets),
				"results": results,
			})
		})

		// ── GET /history ─────────────────────────────────────────────────────
		protected.GET("/history", RequireRole("admin", "auditor"), func(c *gin.Context) {
			records, err := GetHistory("", 50)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			if records == nil {
				records = []ScanRecord{}
			}
			c.JSON(http.StatusOK, gin.H{"scans": records})
		})

		// ── GET /history/:id ─────────────────────────────────────────────────
		protected.GET("/history/:id", RequireRole("admin", "auditor"), func(c *gin.Context) {
			rec, err := GetScanByID(c.Param("id"))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			if rec == nil {
				c.JSON(http.StatusNotFound, gin.H{"error": "scan not found"})
				return
			}
			c.Data(http.StatusOK, "application/json", []byte(rec.CBOMJson))
		})

		// ── GET /audit ───────────────────────────────────────────────────────
		protected.GET("/audit", RequireRole("admin", "auditor"), func(c *gin.Context) {
			entries, err := GetAuditLog(200)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			if entries == nil {
				entries = []AuditRecord{}
			}
			c.JSON(http.StatusOK, gin.H{"entries": entries})
		})

		// ── GET /stats ──────────────────────────────────────────────────────
		// Returns high-level KPI counters for the Home dashboard.
		protected.GET("/stats", RequireRole("admin", "auditor", "viewer"), handleStats)

		// ── GET /assets ─────────────────────────────────────────────────────
		// Newest scan per target with certificate and DNS/HTTP discovery.
		protected.GET("/assets", RequireRole("admin", "auditor", "viewer"), handleAssets)
		protected.GET("/cbom/:id", RequireRole("admin", "auditor", "viewer"), handleCBOM)

		// ── GET /cbom/summary ───────────────────────────────────────────────
		// Returns aggregated cipher, key-length, CA, and TLS version data.
		protected.GET("/cbom/summary", RequireRole("admin", "auditor", "viewer"), handleCBOMSummary)

		// ── GET /posture ────────────────────────────────────────────────────
		// Returns PQC compliance tier breakdown across all scanned assets.
		protected.GET("/posture", RequireRole("admin", "auditor", "viewer"), handlePosture)

		// ── GET /cyber-rating ───────────────────────────────────────────────
		// Returns enterprise-level 0-1000 cyber rating + per-target scores.
		protected.GET("/cyber-rating", RequireRole("admin", "auditor", "viewer"), handleCyberRating)
	} // end protected group

	return r
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// scannerPath returns the scanner binary to run: QS_SCANNER_PATH if set,
// otherwise ../scanner/scanner (scanner.exe on Windows).
func scannerPath() string {
	if p := os.Getenv("QS_SCANNER_PATH"); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		return "../scanner/scanner.exe"
	}
	return "../scanner/scanner"
}

// scanTimeout bounds a single scanner run so a stuck scan cannot hold a
// request (or a bulk-scan worker) forever.
const scanTimeout = 20 * time.Second

// scanSlots limits how many scanner processes run at once.
var scanSlots = make(chan struct{}, 4)

// runScan invokes the scanner binary for a single target and returns its CBOM JSON.
//
// Optional settings:
//
//	QS_CAPTURE_IFACE=<device>    capture interface (default: scanner auto-detects)
//	QS_SCANNER_NO_CAPTURE=true   TLS-only scan, no packet capture privileges needed
func runScan(target, connectIP string) ([]byte, error) {
	// Cap scanner processes across all requests, so many visitors at once
	// cannot exhaust a small host's memory.
	select {
	case scanSlots <- struct{}{}:
		defer func() { <-scanSlots }()
	case <-time.After(scanTimeout):
		return nil, errors.New("server busy, try again shortly")
	}

	args := []string{}
	if connectIP != "" {
		args = append(args, "--connect", connectIP)
	}
	if iface := os.Getenv("QS_CAPTURE_IFACE"); iface != "" {
		args = append(args, "--iface", iface)
	}
	if os.Getenv("QS_SCANNER_NO_CAPTURE") == "true" {
		args = append(args, "--no-capture")
	}
	args = append(args, "--", target) // "--": target is never parsed as a flag

	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, scannerPath(), args...)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("scan timed out after %s", scanTimeout)
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("scanner failed: %s", msg)
		}
		return nil, fmt.Errorf("scanner failed: %w", err)
	}
	// Only accept output that is a CBOM; never store garbage as a scan.
	var meta cbomMeta
	if err := json.Unmarshal(out.Bytes(), &meta); err != nil || meta.ScanID == "" || len(meta.Assets) == 0 {
		return nil, errors.New("scanner returned no CBOM")
	}
	return out.Bytes(), nil
}

// validateTarget checks that a scan target is a plain "host:port".
// It rejects values that the scanner's flag parser would treat as options
// (a leading "-"), and anything with whitespace or a non-numeric port.
func validateTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return errors.New("target must be host:port (e.g. example.com:443)")
	}
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n/") {
		return errors.New("invalid host in target")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("invalid port in target")
	}
	return nil
}

// cbomMeta is the minimal CBOM shape needed for DB persistence.
type cbomMeta struct {
	ScanID    string `json:"scan_id"`
	Timestamp string `json:"timestamp"`
	Assets    []struct {
		Network struct {
			DestinationIP string `json:"destination_ip"`
		} `json:"network"`
		Protocols []struct {
			Version       string `json:"version"`
			SelectedGroup string `json:"selected_group"`
		} `json:"protocols"`
	} `json:"assets"`
}

// persistScan parses the CBOM bytes and saves a record to SQLite.
func persistScan(target string, cbomBytes []byte, owner string) {
	var meta cbomMeta
	if err := json.Unmarshal(cbomBytes, &meta); err != nil || meta.ScanID == "" {
		return
	}
	verdict, label := verdictFromMeta(meta)
	tlsVersion, group := meta.firstProtocol()
	var discoveryJSON string
	if host, port, err := net.SplitHostPort(target); err == nil {
		// Use the IP the scanner actually connected to.
		ip := ""
		if len(meta.Assets) > 0 {
			ip = meta.Assets[0].Network.DestinationIP
		}
		if b, err := json.Marshal(discover(host, ip, port)); err == nil {
			discoveryJSON = string(b)
		}
	}
	_ = SaveScan(ScanRecord{
		ID:            meta.ScanID,
		Timestamp:     meta.Timestamp,
		Target:        target,
		Verdict:       verdict,
		VerdictLabel:  label,
		TLSVersion:    tlsVersion,
		SelectedGroup: group,
		CBOMJson:      string(cbomBytes),
		Owner:         owner,
		DiscoveryJSON: discoveryJSON,
	})
}

// verdictFromMeta determines the PQC verdict from minimal CBOM metadata.
func verdictFromMeta(meta cbomMeta) (string, string) {
	if len(meta.Assets) == 0 || len(meta.Assets[0].Protocols) == 0 {
		return "unknown", "Unknown"
	}
	group := meta.Assets[0].Protocols[0].SelectedGroup
	purePQ := []string{"MLKEM512", "MLKEM768", "MLKEM1024"}
	hybrid := []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
	for _, g := range purePQ {
		if group == g {
			return "safe", "Post-Quantum Safe"
		}
	}
	for _, g := range hybrid {
		if group == g {
			return "hybrid", "Hybrid PQ — Partially Safe"
		}
	}
	return "vuln", "Quantum Vulnerable"
}

// firstProtocol returns the TLS version and key-exchange group of the first
// asset's first protocol, or empty strings if the CBOM has none.
func (m cbomMeta) firstProtocol() (version, group string) {
	if len(m.Assets) > 0 && len(m.Assets[0].Protocols) > 0 {
		p := m.Assets[0].Protocols[0]
		return p.Version, p.SelectedGroup
	}
	return "", ""
}
