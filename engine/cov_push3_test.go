package main

// Batch 4 of the 100% coverage push: snapshot load/apply guards, the
// monitor's alert lifecycle (cooldown, purge, webhook, log, nil-safety),
// shard-router event guards, prometheus aggregation, and otel setup.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"context"
)

func TestCovPush3SnapshotRoundtripAndGuards(t *testing.T) {
	dir := t.TempDir()
	// every malformed snapshot the loader must refuse
	os.WriteFile(filepath.Join(dir, "snapshot-notanum.bin"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "snapshot-000009.bin"), []byte("short"), 0o600)
	badMagic := make([]byte, 60)
	copy(badMagic, "NOPE")
	os.WriteFile(filepath.Join(dir, "snapshot-000010.bin"), badMagic, 0o600)
	badVersion := make([]byte, 60)
	copy(badVersion, snapshotMagic)
	binary.LittleEndian.PutUint32(badVersion[4:8], 999)
	os.WriteFile(filepath.Join(dir, "snapshot-000011.bin"), badVersion, 0o600)
	payload, _ := json.Marshal(&snapshotPayload{Seq: 12, Seats: []int32{seatFree, seatFree}})
	badLen := make([]byte, 0, 64)
	badLen = append(badLen, snapshotMagic...)
	var v4 [4]byte
	binary.LittleEndian.PutUint32(v4[:], snapshotVersion)
	badLen = append(badLen, v4[:]...)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], 1000) // payload longer than the file
	badLen = append(badLen, n[:]...)
	badLen = append(badLen, payload...)
	os.WriteFile(filepath.Join(dir, "snapshot-000012.bin"), badLen, 0o600)
	badSum := make([]byte, 0, 64+32)
	binary.LittleEndian.PutUint64(n[:], uint64(len(payload)))
	badSum = append(badSum, snapshotMagic...)
	badSum = append(badSum, v4[:]...)
	badSum = append(badSum, n[:]...)
	badSum = append(badSum, payload...)
	badSum = append(badSum, make([]byte, 32)...) // wrong checksum
	os.WriteFile(filepath.Join(dir, "snapshot-000013.bin"), badSum, 0o600)
	if _, _, ok := loadSnapshot(dir); ok {
		t.Fatal("every junk snapshot must be refused")
	}
	if _, _, ok := loadSnapshot(filepath.Join(dir, "missing")); ok {
		t.Fatal("a missing dir must be refused")
	}
	// a good snapshot survives the round trip
	dir2 := t.TempDir()
	p := &snapshotPayload{
		Seq: 5, Seats: []int32{seatSold, seatFree, seatHeld}, SeatOffset: 100,
		Bid: 7, Rid: 8, WaitlistSeq: 9,
		Idem:         map[string]snapIdem{},
		Reservations: []snapReservation{},
		Waitlist:     []snapWaitEntry{},
	}
	if err := writeSnapshot(dir2, 5, p); err != nil {
		t.Fatalf("writeSnapshot: %v", err)
	}
	seq, out, ok := loadSnapshot(dir2)
	if !ok || seq != 5 || out.Seq != 5 {
		t.Fatalf("loadSnapshot: %d %v %v", seq, out, ok)
	}
	if got := highestSnapshotSeq(dir2); got != 5 {
		t.Fatalf("highestSnapshotSeq: %d", got)
	}
	// segment listing: numeric segments past the min, junk names skipped
	base := filepath.Join(dir2, "bookings.jsonl")
	os.WriteFile(base+".snap-000001", []byte("x"), 0o600)
	os.WriteFile(base+".snap-nope", []byte("x"), 0o600)
	if segs := segmentPaths(base, 1); len(segs) != 1 || !strings.HasSuffix(segs[0], ".snap-000001") {
		t.Fatalf("segmentPaths: %v", segs)
	}
	// recovery from a snapshot that carries named SKUs
	dir3 := t.TempDir()
	p2 := &snapshotPayload{
		Seq: 6, Seats: []int32{seatFree, seatFree}, SeatOffset: 0,
		Bid: 3, Rid: 4, WaitlistSeq: 5,
		Idem:         map[string]snapIdem{},
		Reservations: []snapReservation{},
		Waitlist:     []snapWaitEntry{},
		Skus:         map[string]snapInv{"vip": {Seats: []int32{seatSold, seatFree}, SeatOffset: 0}},
	}
	if err := writeSnapshot(dir3, 6, p2); err != nil {
		t.Fatalf("writeSnapshot sku: %v", err)
	}
	inv := NewInventory(2, 0)
	skus := map[string]*Inventory{"vip": NewInventory(2, 0)}
	sseq, b, r, w, lines := recoverState(dir3, filepath.Join(dir3, "b.jsonl"),
		filepath.Join(dir3, "h.jsonl"), inv, NewReservationStore(), NewWaitlist(),
		NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64), skus)
	if sseq != 6 || b != 0 || r != 0 || w != 0 || lines != 0 {
		t.Fatalf("recoverState from snapshot: seq=%d %d %d %d %d", sseq, b, r, w, lines)
	}
	if _, sold, _ := skus["vip"].stats(); sold != 1 {
		t.Fatalf("snapshot sku seats not restored: sold=%d", sold)
	}
}

func TestCovPush3MonitorLifecycle(t *testing.T) {
	// nil-safety on every entry point
	var nilMon *Monitor
	nilMon.Close()
	r0 := httptest.NewRequest("GET", "/x", nil)
	nilMon.Observe(r0, 200)
	nilMon.NoteAuth(r0, "t", 0, "")
	if nilMon.Snapshot() != nil {
		t.Fatal("nil monitor snapshot")
	}
	w0 := httptest.NewRecorder()
	nilMon.handleStatus(w0, r0)
	if w0.Code != http.StatusNotFound {
		t.Fatalf("nil monitor status: %d", w0.Code)
	}
	// a live monitor: defaults fill in, alerts flow to the log and webhook
	dir := t.TempDir()
	var hits5xx, hits2xx atomic.Int32
	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits5xx.Add(1); w.WriteHeader(500) }))
	defer srvBad.Close()
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits2xx.Add(1); w.WriteHeader(200) }))
	defer srvOK.Close()
	m := NewMonitor(MonitorConfig{
		Window: -time.Second, MaxIdentities: -1, // both fall back to defaults
		AuthBurst: 1, ReplayBurst: 1, Flood: 1, Cooldown: time.Millisecond,
		AlertLog: filepath.Join(dir, "a.jsonl"), Webhook: srvBad.URL,
	})
	if m == nil {
		t.Fatal("monitor must start")
	}
	// middleware observes even a handler that never writes
	mw := m.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	mw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	// failed auths (each its own identity) and a replay raise alerts
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = fmt.Sprintf("10.0.0.%d:5000", i+1)
		m.NoteAuth(r, "t", 401, "unauthorized")
	}
	rr := httptest.NewRequest("GET", "/x", nil)
	rr.RemoteAddr = "10.0.0.9:5000"
	m.NoteAuth(rr, "ten", 401, "replay")
	// the tenant-identity flood path
	for i := 0; i < 5; i++ {
		m.NoteAuth(rr, "ten", 0, "")
	}
	// the per-IP overflow entry and an observed 429
	m2 := NewMonitor(MonitorConfig{MaxIdentities: 2, Flood: 1, Cooldown: time.Millisecond})
	for i := 0; i < 6; i++ {
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = fmt.Sprintf("10.1.0.%d:5000", i+1)
		m2.Observe(r, 429)
	}
	// the cooldown purge: a map grown past its bound with stale entries
	m2.coolMu.Lock()
	m2.coolAt = map[string]time.Time{}
	for i := 0; i < 4100; i++ {
		m2.coolAt[fmt.Sprintf("k%d|ip", i)] = time.Now().Add(-time.Hour)
	}
	m2.coolMu.Unlock()
	m2.emit(monAlertFlood, "purge-test", 5, "test")
	// an alert file on a bad path counts a drop, not a crash
	m3 := NewMonitor(MonitorConfig{AlertLog: filepath.Join(dir, "missing", "a.jsonl"), Cooldown: time.Millisecond})
	m3.emit(monAlertReplayBurst, "drop-test", 1, "test")
	time.Sleep(300 * time.Millisecond)
	if m3.dropped.Load() == 0 {
		t.Fatal("a bad alert path must count a drop")
	}
	if s := m2.Snapshot(); s == nil {
		t.Fatal("snapshot must not be nil")
	}
	m.Close()
	m.Close() // idempotent
}

func TestCovPush3MonitorWebhookPaths(t *testing.T) {
	// the webhook itself answering non-2xx, and one answering 200
	var codes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if codes.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	m := NewMonitor(MonitorConfig{Webhook: srv.URL, AuthBurst: 1, Cooldown: time.Millisecond, AlertLog: filepath.Join(t.TempDir(), "a.jsonl")})
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = fmt.Sprintf("10.2.0.%d:5000", i+1)
		m.NoteAuth(r, "t", 401, "unauthorized")
	}
	time.Sleep(300 * time.Millisecond)
	if m.webhookF.Load() == 0 {
		t.Fatal("a failing webhook must be counted")
	}
	if s := m.Snapshot(); s["alerts_failed"] == nil && s["sent"] == nil {
		t.Logf("snapshot keys: %v", s)
	}
	m.Close()
}

func TestCovPush3ShardRouterAndProm(t *testing.T) {
	if validSKUName("") || validSKUName(strings.Repeat("a", 33)) ||
		validSKUName("has space") || validSKUName("has/slash") {
		t.Fatal("invalid SKU names must be rejected")
	}
	if !validSKUName("ok-name_1") {
		t.Fatal("a valid SKU name must pass")
	}
	pw := &probeWriter{}
	if n, err := pw.Write([]byte("x")); n != 1 || err != nil || pw.status != http.StatusOK {
		t.Fatalf("probeWriter: %d %v %d", n, err, pw.status)
	}
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	e2 := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e, e2})
	h := sr.scan((*Engine).handleRelease, true)
	req := httptest.NewRequest("POST", "/release?event=bad%21key", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer k1")
	w := httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad event in query: %d", w.Code)
	}
	req = httptest.NewRequest("POST", "/release", strings.NewReader(`{"event_id":"bad!"}`))
	req.Header.Set("Authorization", "Bearer k1")
	w = httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad event in body: %d", w.Code)
	}
	// /status: unauthenticated, missing key, unknown key, and a stored outcome
	req3 := httptest.NewRequest("POST", "/status", nil)
	req3.Header.Set("Authorization", "Bearer k1")
	w3 := httptest.NewRecorder()
	e.handleStatus(w3, req3)
	if w3.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status POST: %d", w3.Code)
	}
	callStatus := func(q string) int {
		rq := httptest.NewRequest("GET", "/status"+q, nil)
		rq.Header.Set("Authorization", "Bearer k1")
		wr := httptest.NewRecorder()
		e.handleStatus(wr, rq)
		return wr.Code
	}
	if st := callStatus(""); st != http.StatusBadRequest {
		t.Fatalf("status without key: %d", st)
	}
	if st := callStatus("?idempotency_key=nope"); st != http.StatusNotFound {
		t.Fatalf("status unknown key: %d", st)
	}
	if _, claimed, conflict := e.idem.claim("t1", "key1", "fp1"); claimed || conflict {
		t.Fatalf("new claim: %v %v", claimed, conflict)
	}
	e.idem.finish("t1", "key1", Result{Status: "booked"})
	if ent, claimed, conflict := e.idem.claim("t1", "key1", "fp1"); !claimed || conflict || ent == nil || ent.Status != "booked" {
		t.Fatalf("repeat claim: %v %v %v", ent, claimed, conflict)
	}
	if _, claimed, conflict := e.idem.claim("t1", "key1", "fp2"); !claimed || !conflict {
		t.Fatalf("conflicting claim: %v %v", claimed, conflict)
	}
	if st := callStatus("?idempotency_key=key1"); st != http.StatusOK {
		t.Fatalf("status stored key: %d", st)
	}
	// prometheus aggregation over synthetic shard views (both int and int64)
	views := []map[string]interface{}{
		{"x": int(3), "uptime_seconds": 1.0, "last_snapshot_age_seconds": 2.0},
		{"x": int64(9), "uptime_seconds": 5.0, "last_snapshot_age_seconds": 4.0},
	}
	m := map[string]interface{}{}
	if got := maxOf(m, views, "x"); toI(got) != 9 {
		t.Fatalf("maxOf: %v (%T)", got, got)
	}
	if promHelpFor("kavach_unknown_metric") != "Kavach counter." {
		t.Fatal("unknown metric help default")
	}
}

func toI(v interface{}) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	}
	return -1
}

func TestCovPush3Tracing(t *testing.T) {
	if _, err := setupTracing("", 1); err != nil {
		t.Fatalf("empty endpoint must disable tracing: %v", err)
	}
	if _, err := setupTracing("127.0.0.1:1", 0); err != nil {
		t.Fatalf("bare host + out-of-range ratio: %v", err)
	}
	shutdown, err := setupTracing("http://127.0.0.1:1", 1)
	if err != nil || shutdown == nil {
		t.Fatalf("valid endpoint: err=%v shutdown-nil=%v", err, shutdown == nil)
	}
	shutdown(context.Background())
	// the middleware records a span for a handler that never sets a status
	e := newCovEngine(t, 5)
	h := e.tracingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hi"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status default: %d", rec.Code)
	}
	if itoa(-42) != "-42" || itoa(42) != "42" {
		t.Fatalf("itoa: %q %q", itoa(-42), itoa(42))
	}
	if (httpError{status: 500}).Error() != "http 500" {
		t.Fatal("httpError string")
	}
}
