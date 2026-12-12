// Package main — db.go
//
// Implements the SQLite persistence layer for QuantumSentry.
// The database file (quantumsentry.db) is auto-created in the backend
// working directory on first startup.
//
// Schema
// ──────
//
//	┌─────────────────────────────────────────────────────────────┐
//	│  TABLE: scans                                               │
//	│  ─────────────────────────────────────────────────────────  │
//	│  id         INTEGER  PK AUTOINCREMENT                       │
//	│  target     TEXT     "host:port" (e.g. "google.com:443")    │
//	│  verdict    TEXT     "Post-Quantum Safe" | "Hybrid PQ …"   │
//	│             …        | "Quantum Vulnerable"                 │
//	│  tls_ver    TEXT     "TLS 1.3" | "TLS 1.2" | …            │
//	│  cbom_json  TEXT     Full CBOM as a JSON string             │
//	│  scanned_at TEXT     ISO-8601 timestamp (UTC)               │
//	└─────────────────────────────────────────────────────────────┘
//
//	┌─────────────────────────────────────────────────────────────┐
//	│  TABLE: audit_log                                           │
//	│  ─────────────────────────────────────────────────────────  │
//	│  id         INTEGER  PK AUTOINCREMENT                       │
//	│  action     TEXT     "SCAN" | "BULK_SCAN" | "LOGIN" | …   │
//	│  target     TEXT     Scan target or username                │
//	│  status     TEXT     "OK" | "ERROR"                         │
//	│  detail     TEXT     Extra context (role, error message)    │
//	│  timestamp  TEXT     ISO-8601 (UTC)                         │
//	└─────────────────────────────────────────────────────────────┘
//
//	┌─────────────────────────────────────────────────────────────┐
//	│  TABLE: users  (see auth.go for schema)                     │
//	│  id / username / password_hash / role                       │
//	└─────────────────────────────────────────────────────────────┘
//
// Exported helpers
// ────────────────
//   - InitDB()                — open DB, run schema migrations
//   - LogAudit(action, …)     — append to audit_log (non-blocking)
//   - SaveScan(scan)          — insert into scans
//   - GetScans(limit)         — fetch latest N scan summaries (no cbom_json)
//   - GetScanByID(id)         — fetch one full scan including cbom_json
//   - GetAuditLog(limit)      — fetch latest N audit entries
//
// Retention
// ─────────
//
//	No automatic pruning. For production deployments, implement a scheduled
//	DELETE WHERE scanned_at < (NOW - 90 days) for GDPR/data-minimisation.
package main

import (
	"database/sql"
	"log"
	"os"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver — no CGo/DLL required
)

// DB is the package-level database handle shared across all handlers.
var DB *sql.DB

// InitDB opens (or creates) the SQLite database file and runs migrations.
// The path comes from QS_DB_PATH (default ./quantumsentry.db in the working
// directory). In Docker it points at a mounted volume so data survives restarts.
func InitDB() {
	dbPath := os.Getenv("QS_DB_PATH")
	if dbPath == "" {
		dbPath = "./quantumsentry.db"
	}
	var err error
	// Pragmas applied to every connection in the pool:
	//   busy_timeout(5000) — wait up to 5 s for a lock instead of failing
	//                        at once with "database is locked" (SQLITE_BUSY)
	//   journal_mode(WAL)  — readers and the writer don't block each other
	// The dashboard sends several requests at once and each audited request
	// writes a row, so without these, concurrent requests failed.
	dsn := dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	DB, err = sql.Open("sqlite", dsn)
	if err != nil {
		log.Fatal("Failed to open database:", err)
	}

	// Verify the connection is alive.
	if err = DB.Ping(); err != nil {
		log.Fatal("Failed to ping database:", err)
	}

	// Apply schema migrations (idempotent — safe to run every startup).
	runMigrations()
	log.Println("Database initialised:", dbPath)
}

// runMigrations creates tables if they do not already exist.
func runMigrations() {
	schema := `
	-- Stores one completed scan result per row.
	CREATE TABLE IF NOT EXISTS scans (
		id          TEXT    PRIMARY KEY,   -- scan_id from CBOM (e.g. "google.com:443-1711623001-9f3a2c1b")
		timestamp   TEXT    NOT NULL,      -- ISO-8601 scan timestamp
		target      TEXT    NOT NULL,      -- host:port that was scanned
		verdict     TEXT    NOT NULL,      -- "safe" | "hybrid" | "vuln"
		verdict_label TEXT  NOT NULL,      -- human-readable label
		tls_version TEXT    NOT NULL DEFAULT '',
		selected_group TEXT NOT NULL DEFAULT '',
		cbom_json   TEXT    NOT NULL       -- full CBOM JSON blob
	);

	-- Immutable audit trail for all API actions.
	CREATE TABLE IF NOT EXISTS audit_log (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT    NOT NULL,        -- ISO-8601
		action    TEXT    NOT NULL,        -- "SCAN" | "GET_HISTORY" | etc.
		target    TEXT    NOT NULL DEFAULT '',
		status    TEXT    NOT NULL,        -- "OK" | "ERROR"
		detail    TEXT    NOT NULL DEFAULT '' -- error message or extra context
	);`

	if _, err := DB.Exec(schema); err != nil {
		log.Fatal("Migration failed:", err)
	}

	// owner: the demo session that ran the scan ("" for regular accounts).
	// discovery_json: DNS and HTTP facts collected after the scan (discovery.go).
	// Both were added after the first release, so older databases get them here.
	for _, col := range []string{"owner", "discovery_json"} {
		var n int
		_ = DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('scans') WHERE name = ?`, col).Scan(&n)
		if n == 0 {
			if _, err := DB.Exec(`ALTER TABLE scans ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				log.Fatal("Migration failed:", err)
			}
		}
	}
}

// ── Scan operations ──────────────────────────────────────────────────────────

// ScanRecord is a single row from the scans table.
type ScanRecord struct {
	ID            string `json:"id"`
	Timestamp     string `json:"timestamp"`
	Target        string `json:"target"`
	Verdict       string `json:"verdict"`
	VerdictLabel  string `json:"verdict_label"`
	TLSVersion    string `json:"tls_version"`
	SelectedGroup string `json:"selected_group"`
	CBOMJson      string `json:"cbom_json,omitempty"` // omitted in list views
	Owner         string `json:"-"`                   // demo session that ran it, or ""
	DiscoveryJSON string `json:"-"`                   // Discovery as JSON, or ""
}

// SaveScan persists a completed scan result.
// If a scan with the same ID already exists it is replaced (upsert).
func SaveScan(r ScanRecord) error {
	_, err := DB.Exec(`
		INSERT OR REPLACE INTO scans
			(id, timestamp, target, verdict, verdict_label, tls_version, selected_group, cbom_json, owner, discovery_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Timestamp, r.Target,
		r.Verdict, r.VerdictLabel,
		r.TLSVersion, r.SelectedGroup,
		r.CBOMJson, r.Owner, r.DiscoveryJSON,
	)
	return err
}

// GetHistory returns the last `limit` scans ordered newest-first. A non-empty
// owner limits it to that demo session's scans; "" returns every scan.
// The cbom_json column is intentionally excluded for list performance.
func GetHistory(owner string, limit int) ([]ScanRecord, error) {
	rows, err := DB.Query(`
		SELECT id, timestamp, target, verdict, verdict_label, tls_version, selected_group
		FROM scans
		WHERE ? = '' OR owner = ?
		ORDER BY timestamp DESC
		LIMIT ?`, owner, owner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []ScanRecord
	for rows.Next() {
		var r ScanRecord
		if err := rows.Scan(
			&r.ID, &r.Timestamp, &r.Target,
			&r.Verdict, &r.VerdictLabel,
			&r.TLSVersion, &r.SelectedGroup,
		); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// GetScanByID returns the full CBOM JSON for a specific scan ID.
func GetScanByID(id string) (*ScanRecord, error) {
	row := DB.QueryRow(`
		SELECT id, timestamp, target, verdict, verdict_label, tls_version, selected_group, cbom_json, owner
		FROM scans WHERE id = ?`, id)

	var r ScanRecord
	err := row.Scan(
		&r.ID, &r.Timestamp, &r.Target,
		&r.Verdict, &r.VerdictLabel,
		&r.TLSVersion, &r.SelectedGroup,
		&r.CBOMJson, &r.Owner,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &r, err
}

// ── Audit log operations ─────────────────────────────────────────────────────

// AuditRecord is a single row from the audit_log table.
type AuditRecord struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
}

// LogAudit appends a record to the audit trail.
func LogAudit(action, target, status, detail string) {
	if err := insertAudit(action, target, status, detail); err != nil {
		log.Println("Audit log write failed:", err)
	}
}

// insertAudit writes one audit row and returns any error.
func insertAudit(action, target, status, detail string) error {
	_, err := DB.Exec(`
		INSERT INTO audit_log (timestamp, action, target, status, detail)
		VALUES (?, ?, ?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339),
		action, target, status, detail,
	)
	return err
}

// GetAuditLog returns the last `limit` audit entries ordered newest-first.
func GetAuditLog(limit int) ([]AuditRecord, error) {
	rows, err := DB.Query(`
		SELECT id, timestamp, action, target, status, detail
		FROM audit_log
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []AuditRecord
	for rows.Next() {
		var r AuditRecord
		if err := rows.Scan(&r.ID, &r.Timestamp, &r.Action, &r.Target, &r.Status, &r.Detail); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// GetLatestScans returns the newest scan of each target, with its CBOM and
// discovery JSON, newest first. owner works as in GetHistory.
func GetLatestScans(owner string, limit int) ([]ScanRecord, error) {
	rows, err := DB.Query(`
		SELECT id, timestamp, target, verdict, verdict_label, tls_version, selected_group, cbom_json, discovery_json
		FROM scans
		WHERE ? = '' OR owner = ?
		ORDER BY timestamp DESC
		LIMIT ?`, owner, owner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	var records []ScanRecord
	for rows.Next() {
		var r ScanRecord
		if err := rows.Scan(&r.ID, &r.Timestamp, &r.Target, &r.Verdict, &r.VerdictLabel,
			&r.TLSVersion, &r.SelectedGroup, &r.CBOMJson, &r.DiscoveryJSON); err != nil {
			return nil, err
		}
		if !seen[r.Target] {
			seen[r.Target] = true
			records = append(records, r)
		}
	}
	return records, rows.Err()
}
