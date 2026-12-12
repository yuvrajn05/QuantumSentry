package main

import (
	"fmt"
	"sync"
	"testing"
)

// The dashboard sends several requests at once, and every audited request
// writes a row. Concurrent writes must wait for the lock, not fail with
// "database is locked" (SQLITE_BUSY).
func TestConcurrentDBAccess(t *testing.T) {
	const workers = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for i := range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := insertAudit("TEST", fmt.Sprintf("worker-%d", i), "OK", ""); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := GetHistory("", 50); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
