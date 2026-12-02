package statestore

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Against a real database: PGAUTHZD_TEST_STATE_DSN names one the test may
// create the pgauthzd_state schema in (the dev stack:
// postgres://authz:authz@localhost:55433/authz).
func TestSeenProofAcrossInstances(t *testing.T) {
	dsn := os.Getenv("PGAUTHZD_TEST_STATE_DSN")
	if dsn == "" {
		t.Skip("PGAUTHZD_TEST_STATE_DSN not set")
	}
	ctx := context.Background()

	// Two instances starting at the same moment both run the DDL.
	var a, b *Store
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a, errA = Open(ctx, dsn) }()
	go func() { defer wg.Done(); b, errB = Open(ctx, dsn) }()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("open: %v / %v", errA, errB)
	}
	defer a.Close()
	defer b.Close()

	key := fmt.Sprintf("jkt\x00jti-%d", time.Now().UnixNano())
	exp := time.Now().Add(time.Minute)
	if seen, err := a.SeenProof(ctx, key, exp); err != nil || seen {
		t.Fatalf("first sighting on a: seen=%v err=%v", seen, err)
	}
	// The other instance knows.
	if seen, err := b.SeenProof(ctx, key, exp); err != nil || !seen {
		t.Fatalf("second sighting on b: seen=%v err=%v", seen, err)
	}
	if seen, err := a.SeenProof(ctx, key, exp); err != nil || !seen {
		t.Fatalf("second sighting on a: seen=%v err=%v", seen, err)
	}

	// A race for one proof across both instances has exactly one winner.
	raced := key + "-raced"
	var fresh atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		s := a
		if i%2 == 1 {
			s = b
		}
		go func() {
			defer wg.Done()
			if seen, err := s.SeenProof(ctx, raced, exp); err == nil && !seen {
				fresh.Add(1)
			}
		}()
	}
	wg.Wait()
	if fresh.Load() != 1 {
		t.Fatalf("%d of 20 concurrent uses were accepted, want exactly 1", fresh.Load())
	}
	if err := a.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	// Expired rows are what the sweeper deletes.
	old := key + "-old"
	if _, err := a.SeenProof(ctx, old, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.pool.Exec(ctx, `DELETE FROM pgauthzd_state.dpop_proofs WHERE expires_at < now()`); err != nil {
		t.Fatal(err)
	}
	if seen, _ := a.SeenProof(ctx, old, exp); seen {
		t.Fatal("an expired proof row must be gone after the sweep")
	}
}
