package main

// The last surface: /metrics itself, status forwarding across the ring,
// recovery's tolerance of damaged logs, and the config validator's rules.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCovMetricsEndpoint(t *testing.T) {
	e := newCovEngine(t, 10)
	w := covServe(t, e, "GET", "/metrics", "")
	if w.Code != 200 {
		t.Fatalf("metrics: %d", w.Code)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("metrics json: %v", err)
	}
	for _, k := range []string{"received", "role", "uptime_seconds", "latency_ms", "waitlist_queued"} {
		if _, ok := out[k]; !ok {
			t.Fatalf("metrics is missing %q: %v", k, out)
		}
	}
	if out["role"] != "leader" {
		t.Fatalf("role: %v", out["role"])
	}
	// a follower that has not promoted reports itself honestly
	e2 := newCovEngine(t, 10, func(x *Engine) { x.replFrom = "http://leader:1" })
	w = covServe(t, e2, "GET", "/metrics", "")
	var out2 map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out2)
	if out2["role"] != "follower" {
		t.Fatalf("follower role: %v", out2["role"])
	}
}

func TestCovStatusForwardsToTheRing(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("idempotency_key") == "found" {
			w.Write([]byte(`{"status":"confirmed","booking_id":"BKpeer"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"status":"not_found"}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 10, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
	})
	// the key lives on the peer: its answer comes straight back
	w := covServe(t, e, "GET", "/status?idempotency_key=found", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "BKpeer") {
		t.Fatalf("status forward: %d %s", w.Code, w.Body.String())
	}
	// and a miss there is a miss everywhere
	w = covServe(t, e, "GET", "/status?idempotency_key=ghost", "")
	if w.Code != 404 {
		t.Fatalf("status forward miss: %d", w.Code)
	}
}

func TestCovRecoverySurvivesDamagedLogs(t *testing.T) {
	dir := t.TempDir()
	bookPath := filepath.Join(dir, "bookings.jsonl")
	holdPath := filepath.Join(dir, "holds.jsonl")
	// good line, then garbage, then a real hold: recovery keeps the good parts
	good := `{"ts":10,"booking_id":"BK00000001","key":"k1","user":"u1","tenant":"t","seats":[0,1],"fp":"f1"}`
	os.WriteFile(bookPath, []byte(good+"\nnot json at all\n{\"ts\":5,\"event\":\"reserved\",\"reservation_id\":\"RSV00000004\",\"user\":\"u2\",\"tenant\":\"t\",\"seats\":[2]}\n"), 0o600)
	inv := NewInventory(10, 0)
	res := NewReservationStore()
	wl := NewWaitlist()
	idem := NewIdemStore()
	var bid, rid, wq uint64
	// a snapshot offset skips the prefix, so only the hold replays
	b, r, w, lines := replayLogsPaths([]string{bookPath, holdPath}, inv, res, wl, idem, time.Minute, &bid, &rid, &wq, map[string]int64{bookPath: int64(len(good) + 1)}, func(string) *Inventory { return inv })
	if lines != 2 {
		t.Fatalf("lines read from the offset: %d, want 2 (the snapshot prefix is skipped)", lines)
	}
	if b != 0 || r != 1 || w != 0 {
		t.Fatalf("replay: bookings=%d reservations=%d queued=%d, want 0/1/0", b, r, w)
	}
	// without the offset, both lines apply
	b, r, w, _ = replayLogsPaths([]string{bookPath, holdPath}, NewInventory(10, 0), NewReservationStore(), NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64), nil, func(string) *Inventory { return inv })
	if b != 1 || r != 1 {
		t.Fatalf("full replay: bookings=%d reservations=%d, want 1/1", b, r)
	}
	// a missing log file is a first boot, not an error
	b, r, w, lines = replayLogsPaths([]string{filepath.Join(dir, "none.jsonl")}, NewInventory(10, 0), NewReservationStore(), NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64), nil, func(string) *Inventory { return inv })
	if b != 0 || r != 0 || w != 0 || lines != 0 {
		t.Fatalf("first boot replay: %d/%d/%d/%d", b, r, w, lines)
	}
	b, r, w = replayLogs(bookPath, holdPath, NewInventory(10, 0), NewReservationStore(), NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64))
	if b != 1 || r != 1 || w != 0 {
		t.Fatalf("replayLogs wrapper: %d/%d/%d, want 1/1/0", b, r, w)
	}
}
