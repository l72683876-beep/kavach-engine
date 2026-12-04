//go:build postgres

package main

// The Postgres write-behind sink can only be exercised against a live
// Postgres: this test runs in CI (job postgres-sink, service postgres) and
// skips anywhere KAVACH_TEST_PG_DSN is not set. It covers the success path
// end to end: schema creation, first-boot full-history shipping, the shipped
// counter, cursor advance, and the cursor-resume boot that ships only the
// newly appended lines.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func pgSinkDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("KAVACH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KAVACH_TEST_PG_DSN not set: the live Postgres sink test runs only in CI")
	}
	return dsn
}

func waitShipped(t *testing.T, n *int64, want int64, what string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(n) >= want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: shipped=%d want>=%d within 20s (failed=%d)", what, atomic.LoadInt64(n), want, atomic.LoadInt64(&failedProbe))
}

var failedProbe int64

func TestPgSinkLiveShipAndCursor(t *testing.T) {
	dsn := pgSinkDSN(t)
	nodeID := fmt.Sprintf("sink-live-%d", time.Now().UnixNano())
	dir := t.TempDir()
	path := filepath.Join(dir, "bookings.log")
	write := func(lines ...string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			if _, err := f.WriteString(l + "\n"); err != nil {
				t.Fatal(err)
			}
		}
		f.Close()
	}
	write(`{"event":"book","seats":2}`, `{"event":"confirm","id":1}`)

	var shipped int64
	sink, err := NewPgSink(dsn, nodeID, []string{path}, &shipped, &failedProbe)
	if err != nil {
		t.Fatalf("NewPgSink: %v", err)
	}
	waitShipped(t, &shipped, 2, "first-boot full-history ship")
	defer sink.cancel()

	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)

	var count int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM kavach_events WHERE node_id=$1`, nodeID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("kavach_events rows for %s = %d, want 2", nodeID, count)
	}
	var off int64
	if err := conn.QueryRow(ctx, `SELECT byte_offset FROM kavach_ship_state WHERE node_id=$1`, nodeID).Scan(&off); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if off != st.Size() {
		t.Fatalf("cursor byte_offset = %d, want %d (file size)", off, st.Size())
	}

	// Reboot on the same node: the stored cursor resumes, so only NEW lines ship.
	sink.cancel()
	time.Sleep(300 * time.Millisecond)
	var shipped2 int64
	write(`{"event":"book","seats":5}`)
	sink2, err := NewPgSink(dsn, nodeID, []string{path}, &shipped2, &failedProbe)
	if err != nil {
		t.Fatalf("NewPgSink resume: %v", err)
	}
	defer sink2.cancel()
	waitShipped(t, &shipped2, 1, "cursor-resume boot ships only the new line")
	var count2 int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM kavach_events WHERE node_id=$1`, nodeID).Scan(&count2); err != nil {
		t.Fatal(err)
	}
	if count2 != 3 {
		t.Fatalf("kavach_events rows after resume = %d, want 3 (no re-ship of history)", count2)
	}
}

func TestPgSinkLiveBadDSN(t *testing.T) {
	pgSinkDSN(t) // skip with the profile, even though this test needs no live DB
	var shipped, failed int64
	// port 1 on loopback refuses fast, so this exercises the connect-error path
	if _, err := NewPgSink("postgres://kavach@127.0.0.1:1/none?sslmode=disable", "n", nil, &shipped, &failed); err == nil {
		t.Fatal("NewPgSink accepted a dead DSN, want an error")
	}
}
