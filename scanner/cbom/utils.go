package cbom

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// GenerateScanID creates a unique scan identifier from the host, the current
// Unix timestamp and a random suffix, e.g. "google.com:443-1711623001-9f3a2c1b".
// The backend stores scans keyed by this ID, so two scans of the same host in
// the same second (a bulk scan, a double click) must still get different IDs.
func GenerateScanID(host string) string {
	suffix := make([]byte, 4)
	rand.Read(suffix) // crypto/rand.Read never returns an error (Go 1.24+)
	return fmt.Sprintf("%s-%d-%s", host, time.Now().Unix(), hex.EncodeToString(suffix))
}
