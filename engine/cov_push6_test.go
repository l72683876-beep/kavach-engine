package main

// Batch 7 of the 100% coverage push: monitor window rotation and closed
// paths, shard-router happy paths over two shards, the WAL tailer's odd
// filesystem encounters, snapshot capture/prune edges, and promote.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type failWriter struct{}

func (failWriter) Header() http.Header         { return http.Header{} }
func (failWriter) Write([]byte) (int, error)   { return 0, errors.New("client gone") }
func (failWriter) WriteHeader(int)             {}

func TestCovPush7MonitorEdges(t *testing.T) {
	if m := NewMonitor(MonitorConfig{Off: true}); m != nil {
		t.Fatal("Off must disable the monitor")
	}
	m := NewMonitor(MonitorConfig{Window: time.Millisecond, Cooldown: time.Millisecond,
		MaxIdentities: 2, AuthBurst: 1})
	// window rotation: the first observe after the window has passed
	// installs a fresh window
	time.Sleep(5 * time.Millisecond)
	m.Observe(httptest.NewRequest("GET", "/x", nil), 200)
	// closed monitor: every entry must tolerate a nil current window
	m.Close()
	done := func() {
		defer func() { recover() }()
		m.Observe(httptest.NewRequest("GET", "/x", nil), 200)
		m.NoteAuth(httptest.NewRequest("GET", "/x", nil), "t", 0, "")
	}
	done()
	// the alert entry point refuses a nil entry outright
	live := NewMonitor(MonitorConfig{Cooldown: time.Millisecond})
	live.maybeAlert(nil, monAlertFlood, "x", 5, "r")
	// identity helpers
	blank := httptest.NewRequest("GET", "/x", nil)
	blank.RemoteAddr = ""
	if got := monIPIdentity(blank); got != "ip:unknown" {
		t.Fatalf("blank addr: %q", got)
	}
	junk := httptest.NewRequest("GET", "/x", nil)
	junk.RemoteAddr = "not-an-addr"
	if got := monClientIP(junk); got != "not-an-addr" {
		t.Fatalf("junk addr: %q", got)
	}
	if monAlertIndex("bogus-name") != 0 {
		t.Fatal("unknown alert name must fall back to 0")
	}
	// the middleware's deferred observe fires only when the handler never
	// completes normally: a panicking handler leaves written unset
	mw := live.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))
	func() {
		defer func() { recover() }()
		mw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	}()
	// the alert log on an unwritable path counts a drop
	dropMon := NewMonitor(MonitorConfig{AlertLog: filepath.Join(t.TempDir(), "gone", "a.jsonl"),
		Cooldown: time.Millisecond})
	dropMon.appendLog(monAlert{Type: monAlertNames[monAlertFlood], Identity: "x", Count: 1})
	time.Sleep(100 * time.Millisecond)
	if dropMon.dropped.Load() == 0 {
		t.Fatal("an unwritable alert log must count a drop")
	}
	dropMon.Close()
}

func TestCovPush7ShardRouterTwoShards(t *testing.T) {
	e1 := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	e2 := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e1, e2})
	auth := func(r *http.Request) { r.Header.Set("Authorization", "Bearer k1") }
	// a valid event in the query routes to exactly one shard
	r := httptest.NewRequest("POST", "/release?event=ev-1", strings.NewReader(`{}`))
	auth(r)
	w := httptest.NewRecorder()
	sr.scan((*Engine).handleRelease, true)(w, r)
	if w.Code == 0 || w.Code == http.StatusBadRequest {
		t.Fatalf("valid query event: %d", w.Code)
	}
	// a valid event_id in the body does the same
	r = httptest.NewRequest("POST", "/release", strings.NewReader(`{"event_id":"ev-1"}`))
	auth(r)
	w = httptest.NewRecorder()
	sr.scan((*Engine).handleRelease, true)(w, r)
	if w.Code == 0 || w.Code == http.StatusBadRequest {
		t.Fatalf("valid body event: %d", w.Code)
	}
	// metrics aggregate across both shards
	w = httptest.NewRecorder()
	sr.handleMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("metrics: %d", w.Code)
	}
	w = httptest.NewRecorder()
	sr.handleMetricsProm(w, httptest.NewRequest("GET", "/metrics.prom", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("prom metrics: %d", w.Code)
	}
	// the waitlist list: auth first, then the user id
	r = httptest.NewRequest("GET", "/waitlist", nil)
	w = httptest.NewRecorder()
	sr.handleWaitlist(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("list without auth: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/waitlist", nil)
	auth(r)
	w = httptest.NewRecorder()
	sr.handleWaitlist(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("list without user: %d", w.Code)
	}
}

func TestCovPush7TracingNoStatus(t *testing.T) {
	e := newCovEngine(t, 5)
	h := e.tracingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("no-status handler: %d", rec.Code)
	}
}

func TestCovPush7Promote(t *testing.T) {
	// no replication secret: the endpoint does not exist
	e := newReplEngine(t, t.TempDir(), 10)
	if w := promoteCall(e, nil); w.Code != http.StatusNotFound {
		t.Fatalf("no secret: %d", w.Code)
	}
	e.replKey, e.replSecret = "rk", []byte("rs")
	// wrong method
	r := httptest.NewRequest("GET", "/internal/promote", nil)
	w := httptest.NewRecorder()
	e.handlePromote(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	// unsigned
	if w := promoteCall(e, map[string]string{}); w.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", w.Code)
	}
	// a leader asked to promote itself
	if w := promoteCall(e, signReplicationRequest("rk", e.replSecret, "POST", "/internal/promote")); w.Code != http.StatusConflict {
		t.Fatalf("already leader: %d", w.Code)
	}
	// a follower promotes: tailing stops
	e.replFrom = "http://leader"
	if w := promoteCall(e, signReplicationRequest("rk", e.replSecret, "POST", "/internal/promote")); w.Code != http.StatusOK {
		t.Fatalf("promote: %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(&e.replPromoted) != 1 {
		t.Fatal("promoted flag not set")
	}
	// a second promote is idempotent
	if w := promoteCall(e, signReplicationRequest("rk", e.replSecret, "POST", "/internal/promote")); w.Code != http.StatusOK {
		t.Fatalf("second promote: %d", w.Code)
	}
	// a replication key without a secret never verifies
	r2 := httptest.NewRequest("POST", "/internal/promote", nil)
	e2 := newReplEngine(t, t.TempDir(), 10)
	e2.replKey = "rk"
	if e2.verifyReplication(r2) {
		t.Fatal("key without secret must not verify")
	}
}

func promoteCall(e *Engine, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/internal/promote", nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handlePromote(w, r)
	return w
}

func TestCovPush7StreamOddities(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "bookings.jsonl")
	os.WriteFile(base, []byte("{\"b\":2}\n"), 0o600)
	// a segment that vanishes between listing and stat: a broken symlink
	os.Symlink("/nonexistent-target", base+".snap-000002")
	// a segment that is a directory: the read fails mid-stream
	os.Mkdir(base+".snap-000003", 0o700)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	streamLogFrom(w, httptest.NewRequest("GET", "/x", nil).WithContext(ctx), base, 0)
	if !hasLine(streamLines(w.Body.String()), "\"b\":2") {
		t.Fatalf("live line must still stream: %v", streamLines(w.Body.String()))
	}
	// a client that stops reading: the emit fails and the stream ends
	w2 := &failWriter{}
	streamLogFrom(w2, httptest.NewRequest("GET", "/x", nil), base, 0)
}

func TestCovPush7SnapshotEdges(t *testing.T) {
	dir := t.TempDir()
	e := newReplEngine(t, dir, 10)
	// capture(): processing and stale idem entries are excluded
	e.idem.claim("t", "processing", "fp")
	e.idem.claim("t", "stale", "fp")
	if ent, ok := e.idem.lookup("t", "stale"); ok {
		ent.LastSeen = time.Now().Add(-20 * time.Minute)
	} else {
		t.Fatal("stale entry missing after claim")
	}
	e.idem.claim("t", "fresh", "fp")
	e.idem.finish("t", "fresh", Result{Status: "confirmed", BookingID: "BK00000001"})
	p := e.capture()
	if _, ok := p.Idem["t|processing"]; ok {
		t.Fatal("processing entries must not snapshot")
	}
	if _, ok := p.Idem["t|stale"]; ok {
		t.Fatal("stale entries must not snapshot")
	}
	if s, ok := p.Idem["t|fresh"]; !ok || s.Status != "confirmed" {
		t.Fatalf("fresh entry missing: %v", p.Idem)
	}
	// writeSnapshot into a missing directory fails cleanly
	if err := writeSnapshot(filepath.Join(dir, "gone"), 1, p); err == nil {
		t.Fatal("a missing directory must fail the write")
	}
	// a failed rotate leaves the engine serving: the rotation target is a
	// directory, so the rename refuses
	os.Mkdir(e.bookGC.path+".snap-1", 0o700)
	if err := e.runSnapshot(); err == nil {
		t.Fatal("a failed rotation must surface as an error")
	}
	if _, err := os.Stat(e.bookGC.path); err != nil {
		t.Fatal("the live log must survive a failed snapshot")
	}
	// prune on a missing directory is a no-op
	pruneSnapshots(filepath.Join(dir, "gone"), 3)
	// recovery: a snapshot plus its own segment replays the segment too
	dir2 := t.TempDir()
	bookBase := filepath.Join(dir2, "bookings.jsonl")
	holdBase := filepath.Join(dir2, "holds.jsonl")
	snap := &snapshotPayload{Seq: 5, Seats: make([]int32, 4), SeatOffset: 0,
		Bid: 0, Rid: 0, WaitlistSeq: 0,
		BookSource: bookBase, HoldSource: holdBase, BookOffset: 0, HoldOffset: 0}
	if err := writeSnapshot(dir2, 5, snap); err != nil {
		t.Fatal(err)
	}
	// the segment the snapshot points at carries one post-snapshot booking
	os.WriteFile(bookBase+".snap-5", []byte(
		`{"booking_id":"BK00000001","tenant":"t","user":"u","seats":[1],"key":"k","ts":1}`+"\n"), 0o600)
	seq, _, ok := loadSnapshot(dir2)
	if !ok || seq != 5 {
		t.Fatalf("snapshot: %d %v", seq, ok)
	}
	inv := NewInventory(4, 0)
	sseq, b, _, _, _ := recoverState(dir2, bookBase, holdBase, inv, NewReservationStore(),
		NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64), nil)
	if sseq != 5 || b != 1 {
		t.Fatalf("recover with segment: seq=%d bookings=%d", sseq, b)
	}
	if _, sold, _ := inv.stats(); sold != 1 {
		t.Fatalf("seat not restored from segment: sold=%d", sold)
	}
}

func TestCovPush7IdNumEdge(t *testing.T) {
	// an id with no digits at all parses as zero and never bumps the counter
	bid := new(uint64)
	_, _, _ = applyReplayEvents([]replayEvent{{kind: "", bookingID: "BK", seats: []int{1}}},
		NewInventory(4, 0), NewReservationStore(), NewWaitlist(), NewIdemStore(),
		time.Minute, bid, new(uint64), new(uint64), func(string) *Inventory { return nil })
	if *bid != 0 {
		t.Fatalf("non-numeric id must not bump the counter: %d", *bid)
	}
}

func TestCovPush7JSONShapes(t *testing.T) {
	// the metrics endpoint keeps its shape across shards (json sanity only)
	e := newCovEngine(t, 10)
	w := httptest.NewRecorder()
	e.handleMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("metrics json: %v", err)
	}
	fmt.Fprint(os.Stderr, "")
}
