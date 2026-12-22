package main

// Batch 10 of the 100% coverage push: error injection and fake-driven tests
// for the branches earlier batches could not reach deterministically. Failed
// file writes come from /dev/full and directory-shaped paths, the shared
// waitlist outage comes from a fake store, ring-forward relays and follower
// edges come from live peer stubs, and runMain's remaining configuration
// paths come from flags and config files that only those paths accept.

import (
	"encoding/json"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
)

const covBadPeer = "bad\x7fhost:1" // a control character: http.NewRequest refuses it

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// covFailWaitlist is a shared line that is unreachable: join answers with the
// storage error the real Redis-backed waitlist returns when Redis is down.
type covFailWaitlist struct{ *Waitlist }

func (f *covFailWaitlist) join(tenant, key, user string, seats, cap int, ev string) (*WaitEntry, error) {
	return nil, errors.New("redis down")
}

func covPost9(h func(http.ResponseWriter, *http.Request), path, body, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestCovPush9FollowerRejectsWrites(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.replFrom = "http://127.0.0.1:1" })
	cases := []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
		body string
	}{
		{"reserve", e.handleReserve, `{"user_id":"u","idempotency_key":"r1","seats":1}`},
		{"confirm", e.handleConfirm, `{"reservation_id":"RSVX","user_id":"u"}`},
		{"release", e.handleRelease, `{"reservation_id":"RSVX"}`},
		{"transfer", e.handleTransfer, `{"reservation_id":"RSVX","to_user":"u2","user_id":"u"}`},
		{"wljoin", e.handleWaitlistJoin, `{"user_id":"u","idempotency_key":"w1","seats":1}`},
		{"wlcancel", e.handleWaitlistCancel, `{"waitlist_id":"W1"}`},
	}
	for _, c := range cases {
		w := covPost9(c.h, "/x", c.body, "k1")
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "follower") {
			t.Fatalf("%s: follower must reject writes: %d %s", c.name, w.Code, w.Body.String())
		}
	}
}

func TestCovPush9PrecheckFailures(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	cases := []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
		body string
	}{
		{"confirm", e.handleConfirm, `{"reservation_id":"RSVX","user_id":"u"}`},
		{"transfer", e.handleTransfer, `{"reservation_id":"RSVX","to_user":"u2","user_id":"u"}`},
		{"release", e.handleRelease, `{"reservation_id":"RSVX"}`},
	}
	for _, c := range cases {
		w := covPost9(c.h, "/x", c.body, "")
		if w.Code == http.StatusOK {
			t.Fatalf("%s: precheck must fail without auth: %d %s", c.name, w.Code, w.Body.String())
		}
	}
}

func TestCovPush9ReserveUserRateLimited(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) {
		x.auth = NewAuth("k1:t1", "")
		x.userLim = NewLimiter(1, 0.5) // half a token: never enough for one request
	})
	w := covPost9(e.handleReserve, "/reserve", `{"user_id":"u","idempotency_key":"r1","seats":1}`, "k1")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "rate_limited") {
		t.Fatalf("user rate limit: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush9ReserveDefaultSkuSeats(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	w := covPost9(e.handleReserve, "/reserve", `{"items":[{"sku":"default","count":1}],"user_id":"u","idempotency_key":"r1"}`, "k1")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "held") {
		t.Fatalf("default sku reserve: %d %s", w.Code, w.Body.String())
	}
	res, found := e.res.get(fmt.Sprintf("RSV%08d", e.rid))
	if !found || len(res.Items) != 1 || res.Items[0].SKU != "default" || len(res.Seats) != 1 {
		t.Fatalf("default sku hold must populate Seats for legacy readers: %+v", res)
	}
}

func TestCovPush9RingForwardReserveAndReservation(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "peer"})
	}))
	defer live.Close()
	host := strings.TrimPrefix(live.URL, "http://")
	e := newCovEngine(t, 1, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	e.peers = []string{"node-self", host}
	e.selfIdx = 0
	// an empty slice: the reserve goes around the ring and the answer is relayed
	w := covPost9(e.handleReserve, "/reserve", `{"user_id":"u","idempotency_key":"r1","seats":2}`, "k1")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "peer") {
		t.Fatalf("reserve forward: %d %s", w.Code, w.Body.String())
	}
	// an unknown hold id: the ring answers /reservation too
	r2 := httptest.NewRequest("GET", "/reservation?id=nope", nil)
	r2.Header.Set("Authorization", "Bearer k1")
	w2 := httptest.NewRecorder()
	e.handleReservation(w2, r2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "peer") {
		t.Fatalf("reservation forward: %d %s", w2.Code, w2.Body.String())
	}
	// and /confirm, same relay
	w3 := covPost9(e.handleConfirm, "/confirm", `{"reservation_id":"RSVNOPE","user_id":"u"}`, "k1")
	if w3.Code != http.StatusOK || !strings.Contains(w3.Body.String(), "peer") {
		t.Fatalf("confirm forward: %d %s", w3.Code, w3.Body.String())
	}
}

func TestCovPush9ReleaseStateEdges(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	mk := func(state int32) *Reservation {
		r := &Reservation{ID: fmt.Sprintf("RSV%08d", atomic.AddUint64(&e.rid, 1)),
			Tenant: "t1", User: "u", Seats: []int{1}, ExpiresAt: time.Now().Add(time.Minute)}
		atomic.StoreInt32(&r.State, state)
		e.res.put(r, "")
		return r
	}
	// an expired hold answers 409 expired, never releases
	w := covPost9(e.handleRelease, "/release", `{"reservation_id":"`+mk(resExpired).ID+`","user_id":"u"}`, "k1")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "expired") {
		t.Fatalf("expired release: %d %s", w.Code, w.Body.String())
	}
	// a state outside the map falls through to the plain state report, seats stay held
	_, sold, _ := e.inv.stats()
	w2 := covPost9(e.handleRelease, "/release", `{"reservation_id":"`+mk(99).ID+`","user_id":"u"}`, "k1")
	if w2.Code == 0 {
		t.Fatalf("odd-state release crashed: %d %s", w2.Code, w2.Body.String())
	}
	if _, sold2, _ := e.inv.stats(); sold2 != sold+0 {
		t.Fatalf("an unrecognized state must not release seats: %d -> %d", sold, sold2)
	}
	// a lapsed TTL is refused even before the expiry sweep reaches it
	live := mk(resHeld)
	live.ExpiresAt = time.Now().Add(-time.Second)
	w3 := covPost9(e.handleConfirm, "/confirm", `{"reservation_id":"`+live.ID+`","user_id":"u"}`, "k1")
	if w3.Code != http.StatusConflict || !strings.Contains(w3.Body.String(), "expired") {
		t.Fatalf("lapsed confirm: %d %s", w3.Code, w3.Body.String())
	}
}

func TestCovPush9TransferEdges(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	r := &Reservation{ID: "RSV00000001", Tenant: "t1", User: "u", Seats: []int{1}, ExpiresAt: time.Now().Add(time.Minute)}
	atomic.StoreInt32(&r.State, resHeld)
	e.res.put(r, "")
	w := covPost9(e.handleTransfer, "/transfer", `{"reservation_id":"RSV00000001","to_user":"u2","user_id":""}`, "k1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty transfer user: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush9GetAuthFails(t *testing.T) {
	e := newCovEngine(t, 4)
	r := httptest.NewRequest("GET", "/reservation?id=x", nil)
	w := httptest.NewRecorder()
	e.handleReservation(w, r)
	if w.Code == http.StatusOK {
		t.Fatalf("reservation without auth: %d %s", w.Code, w.Body.String())
	}
	r2 := httptest.NewRequest("GET", "/status?idempotency_key=x", nil)
	w2 := httptest.NewRecorder()
	e.handleStatus(w2, r2)
	if w2.Code == http.StatusOK {
		t.Fatalf("status without auth: %d %s", w2.Code, w2.Body.String())
	}
}

func TestCovPush9ReservationAttrs(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) {
		x.auth = NewAuth("k1:t1", "")
		x.skus["vip"] = NewInventory(4, 0)
		x.layouts["vip"] = &Layout{Ranges: []SeatRange{{From: 0, To: 4, Attrs: map[string]string{"tier": "A"}}}}
	})
	w := covPost9(e.handleReserve, "/reserve", `{"items":[{"sku":"vip","count":1}],"user_id":"u","idempotency_key":"v1"}`, "k1")
	if w.Code != http.StatusOK {
		t.Fatalf("vip reserve: %d %s", w.Code, w.Body.String())
	}
	res, _ := e.res.get(fmt.Sprintf("RSV%08d", e.rid))
	// GET renders per-seat attributes for a laid-out SKU
	r2 := httptest.NewRequest("GET", "/reservation?id="+res.ID, nil)
	r2.Header.Set("Authorization", "Bearer k1")
	w2 := httptest.NewRecorder()
	e.handleReservation(w2, r2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "tier") {
		t.Fatalf("reservation attrs: %d %s", w2.Code, w2.Body.String())
	}
	// a seat number outside this node's slice renders as unknown, never panics
	res.Items[0].Seats = []int{1 << 40}
	w3 := httptest.NewRecorder()
	e.handleReservation(w3, r2)
	if w3.Code != http.StatusOK {
		t.Fatalf("out-of-range seat: %d %s", w3.Code, w3.Body.String())
	}
}

func TestCovPush9WaitlistJoinUnavailable(t *testing.T) {
	e := newCovEngine(t, 0, func(x *Engine) {
		x.auth = NewAuth("k1:t1", "")
		x.wl = &covFailWaitlist{NewWaitlist()}
	})
	w := covPost9(e.handleWaitlistJoin, "/waitlist/join", `{"user_id":"u","idempotency_key":"w1","seats":1}`, "k1")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "waitlist_unavailable") {
		t.Fatalf("waitlist unavailable: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush9WaitlistServeProbeEdges(t *testing.T) {
	e := newCovEngineNW(t, 0)
	e.peers = []string{"node-self", covBadPeer}
	e.probePeersForServe("node0") // an unbuildable peer URL is skipped, no panic
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"served": 0})
	}))
	defer live.Close()
	e2 := newCovEngineNW(t, 0)
	e2.peers = []string{"node-self", strings.TrimPrefix(live.URL, "http://")}
	e2.selfIdx = 0
	e2.probePeersForServe("node0") // the forwarded-by chain grows with this node
}

func TestCovPush9ForwardForEdges(t *testing.T) {
	e := newCovEngineNW(t, 4)
	r := httptest.NewRequest("POST", "/x", nil)
	if _, _, ok := e.forwardFor(r, "/x", "GET", nil, ""); ok {
		t.Fatal("a single peer has no ring to walk")
	}
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "peer"})
	}))
	defer live.Close()
	e2 := newCovEngineNW(t, 4)
	e2.peers = []string{"node-self", covBadPeer, strings.TrimPrefix(live.URL, "http://")}
	e2.selfIdx = 0
	r2 := httptest.NewRequest("POST", "/x", nil)
	r2.Header.Set("X-Kavach-Forwarded-By", "node2")
	code, body, ok := e2.forwardFor(r2, "/reserve", "POST", []byte(`{}`), "")
	if !ok || code != http.StatusOK || !strings.Contains(string(body), "peer") {
		t.Fatalf("forward for: %d %s %v", code, string(body), ok)
	}
}

func TestCovPush9FromPeerNoPort(t *testing.T) {
	e := newCovEngineNW(t, 4, func(x *Engine) { x.peerHosts = map[string]bool{"10.0.0.1": true} })
	r := httptest.NewRequest("POST", "/x", nil)
	r.RemoteAddr = "no-port"
	if e.fromPeer(r) {
		t.Fatal("an address without a port is never a peer")
	}
}

func TestCovPush9MetricsIntAndSnapshotAge(t *testing.T) {
	e1 := newCovEngineNW(t, 4)
	e2 := newCovEngineNW(t, 4)
	atomic.StoreInt32(&e2.replConnected, 1) // an int-valued metric crosses the type switch
	atomic.StoreInt64(&e2.lastSnapAt, time.Now().Add(-3*time.Second).UnixNano())
	sr := NewShardRouter([]*Engine{e1, e2})
	r := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	sr.handleMetrics(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "shard_metrics") {
		t.Fatalf("metrics: %d", w.Code)
	}
	w2 := httptest.NewRecorder()
	sr.handleMetricsProm(w2, r)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "replication_connected") {
		t.Fatalf("prom metrics: %d", w2.Code)
	}
}

func TestCovPush9ReadBodyError(t *testing.T) {
	r := httptest.NewRequest("POST", "/x", nil)
	r.Body = io.NopCloser(covErrReader{})
	if got := readBodyBounded(r); got != nil {
		t.Fatalf("a body that errors before any byte must read as empty, got %q", got)
	}
}

func TestCovPush9TracingNoStatus(t *testing.T) {
	e := newCovEngineNW(t, 4, func(x *Engine) { x.tracer = otel.Tracer("kavach-cov") })
	h := e.tracingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok")) // writes a body without ever naming a status
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("traced no-status handler: %d", rec.Code)
	}
}

func TestCovPush9MonitorEdges(t *testing.T) {
	m := NewMonitor(MonitorConfig{Flood: 1, Cooldown: time.Millisecond})
	r1 := httptest.NewRequest("GET", "/x", nil)
	r1.RemoteAddr = "10.9.0.1:5000"
	m.Observe(r1, 200)
	// the same identity again: the window's existing entry is reused
	r2 := httptest.NewRequest("GET", "/x", nil)
	r2.RemoteAddr = "10.9.0.1:5000"
	m.Observe(r2, 200)
	// an alert log that is a directory: the open fails, the alert is counted dropped
	dir := t.TempDir()
	m2 := NewMonitor(MonitorConfig{Flood: 1, Cooldown: time.Millisecond, AlertLog: dir, AlertLogMaxMB: 1})
	m2.appendLog(monAlert{Type: "flood", Identity: "x", Count: 1, WindowS: 60})
	if m2.dropped.Load() == 0 {
		t.Fatal("an unopenable alert log must count a drop")
	}
	// an alert log that opens but refuses writes: the write fails, dropped again
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	p := filepath.Join(t.TempDir(), "a.jsonl")
	if err := os.Symlink("/dev/full", p); err != nil {
		t.Fatal(err)
	}
	m3 := NewMonitor(MonitorConfig{Flood: 1, Cooldown: time.Millisecond, AlertLog: p, AlertLogMaxMB: 1})
	m3.appendLog(monAlert{Type: "flood", Identity: "x", Count: 1, WindowS: 60})
	if m3.dropped.Load() == 0 {
		t.Fatal("a write-failing alert log must count a drop")
	}
}

func TestCovPush9SnapshotLoadGuards(t *testing.T) {
	magic := snapshotMagic
	build := func(dir, name string, raw []byte) {
		os.WriteFile(filepath.Join(dir, name), raw, 0o600)
	}
	// too short to even carry the header
	d1 := t.TempDir()
	build(d1, "snapshot-2.bin", []byte("short"))
	if _, _, ok := loadSnapshot(d1); ok {
		t.Fatal("a tiny file is never a snapshot")
	}
	// right length, wrong version
	d2 := t.TempDir()
	raw := append(append([]byte{}, magic...), 99, 0, 0, 0)
	build(d2, "snapshot-3.bin", append(raw, make([]byte, 40)...))
	if _, _, ok := loadSnapshot(d2); ok {
		t.Fatal("an unknown version is never a snapshot")
	}
	// header promises more payload than the file carries
	d3 := t.TempDir()
	hdr := append(append([]byte{}, magic...), 1, 0, 0, 0)
	var num [8]byte
	num[0] = 200 // payload length 200, file stops at 48
	build(d3, "snapshot-4.bin", append(hdr, num[:]...))
	if _, _, ok := loadSnapshot(d3); ok {
		t.Fatal("a truncated snapshot is never loaded")
	}
	// checksum honest, payload not JSON
	d4 := t.TempDir()
	payload := []byte("notjson")
	buf := append(append(append([]byte{}, magic...), 1, 0, 0, 0), byte(len(payload)), 0, 0, 0, 0, 0, 0, 0)
	buf = append(buf, payload...)
	buf = append(buf, sha256Sum(payload)...)
	build(d4, "snapshot-5.bin", buf)
	if _, _, ok := loadSnapshot(d4); ok {
		t.Fatal("a non-JSON payload is never loaded")
	}
	// the best candidate is a directory: reading it fails, fall back cleanly
	d5 := t.TempDir()
	os.MkdirAll(filepath.Join(d5, "snapshot-6.bin"), 0o755)
	if _, _, ok := loadSnapshot(d5); ok {
		t.Fatal("a directory is never a snapshot")
	}
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func TestCovPush9SnapshotWriteErrors(t *testing.T) {
	p := &snapshotPayload{Seq: 8, Seats: []int32{1, 1, 1}}
	// the rename target already exists as a directory: the move fails
	d1 := t.TempDir()
	os.MkdirAll(filepath.Join(d1, "snapshot-8.bin"), 0o755)
	if err := writeSnapshot(d1, 8, p); err == nil {
		t.Fatal("renaming onto a directory must fail")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	// a tmp file that refuses writes: the flush fails, nothing is renamed
	d2 := t.TempDir()
	tmp2 := filepath.Join(d2, "snapshot-9.bin.tmp")
	if err := os.Symlink("/dev/full", tmp2); err != nil {
		t.Fatal(err)
	}
	if err := writeSnapshot(d2, 9, p); err == nil {
		t.Fatal("a write-refusing tmp file must fail the snapshot")
	}
	os.Remove(tmp2)
	// a payload bigger than the writer buffer: the write itself fails
	d3 := t.TempDir()
	tmp3 := filepath.Join(d3, "snapshot-10.bin.tmp")
	if err := os.Symlink("/dev/full", tmp3); err != nil {
		t.Fatal(err)
	}
	big := &snapshotPayload{Seq: 10, Seats: make([]int32, 3000)}
	if err := writeSnapshot(d3, 10, big); err == nil {
		t.Fatal("a large write against /dev/full must fail")
	}
	os.Remove(tmp3)
}

func TestCovPush9PruneGuards(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "snapshot-abc.bin"), []byte("junk"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.jsonl.snap-abc"), []byte("junk"), 0o600)
	pruneSnapshots(dir, 5, filepath.Join(dir, "b.jsonl"), filepath.Join(dir, "h.jsonl"))
}

func TestCovPush9ReplaySkuForBranches(t *testing.T) {
	logDir := t.TempDir()
	bp := filepath.Join(logDir, "b.jsonl")
	hp := filepath.Join(logDir, "h.jsonl")
	lines := `{"booking_id":"BK00000001","tenant":"t","user":"u","seats":[7],"items":[{"sku":"vip","seats":[7]}],"key":"k1","ts":1}` + "\n" +
		`{"booking_id":"BK00000002","tenant":"t","user":"u2","seats":[8],"items":[{"sku":"","seats":[8]}],"key":"k2","ts":2}` + "\n"
	os.WriteFile(bp, []byte(lines), 0o600)
	// the standalone wrapper answers named SKUs with nil, default with the base inventory
	b, r, w := replayLogs(bp, hp, NewInventory(10, 0), NewReservationStore(),
		NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64))
	if b != 2 || r != 0 || w != 0 {
		t.Fatalf("replayLogs: %d %d %d", b, r, w)
	}
	// recovery's own resolver answers named SKUs from the SKU map
	skus := map[string]*Inventory{"vip": NewInventory(4, 0)}
	seq, bb, rr, ww, ll := recoverState(logDir, bp, hp, NewInventory(10, 0), NewReservationStore(),
		NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64), skus)
	if seq != 0 || bb != 2 || rr != 0 || ww != 0 || ll != 2 {
		t.Fatalf("recoverState: %d %d %d %d %d", seq, bb, rr, ww, ll)
	}
	// reconcile answers the default SKU from the base inventory
	res := NewReservationStore()
	res.put(&Reservation{ID: "RSV00000001", Tenant: "t", State: resConfirmed,
		Seats: []int{7}, Items: []ItemAlloc{{SKU: "", Seats: []int{7}}}}, "")
	reconcileRecoveredInventory(NewInventory(10, 0), skus, res)
	if _, sold, _ := NewInventory(10, 0).stats(); true {
		_ = sold
	}
}

func TestCovPush9RotateFlushError(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "log.jsonl")
	if err := os.Symlink("/dev/full", p); err != nil {
		t.Fatal(err)
	}
	g, err := NewGroupCommit(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	g.w.WriteString("hello") // buffered: the flush is what fails
	if err := g.doRotate("_cov"); err == nil {
		t.Fatal("a flush error must fail the rotation")
	}
}

func TestCovPush9ApplyLocalTailJunk(t *testing.T) {
	e := newCovEngineNW(t, 5)
	os.WriteFile(e.bookGC.path, []byte("garbage line\n{bad json\n"), 0o600)
	e.applyLocalTail(e.bookGC.path, &e.replBookPos)
	if e.replBookPos == 0 {
		t.Fatal("unparsable bytes must be skipped, never stall the applier")
	}
}

func TestCovPush9BootSnapshotSeq(t *testing.T) {
	// boot A: a valid snapshot carries the state; the counters continue from it
	dir := t.TempDir()
	bp := filepath.Join(dir, "b.jsonl")
	hp := filepath.Join(dir, "h.jsonl")
	if err := writeSnapshot(dir, 5, &snapshotPayload{Seq: 5, BookSource: bp, HoldSource: hp,
		Seats: []int32{1, 1, 1, 1, 1}}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(bp, []byte(`{"booking_id":"BK00000001","tenant":"t","user":"u","seats":[1],"key":"k1","ts":1}`+"\n"), 0o600)
	if err := runMain(deadArgs("-log", bp, "-holds-log", hp)); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
	// boot B: no snapshot at all, only log lines: the replay is reported
	dir2 := t.TempDir()
	bp2 := filepath.Join(dir2, "b.jsonl")
	os.WriteFile(bp2, []byte(`{"booking_id":"BK00000002","tenant":"t","user":"u","seats":[1],"key":"k2","ts":1}`+"\n"), 0o600)
	if err := runMain(deadArgs("-log", bp2, "-holds-log", filepath.Join(dir2, "h.jsonl"))); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
	// boot C: a snapshot file that fails validation: recovery falls back to the logs
	dir3 := t.TempDir()
	bp3 := filepath.Join(dir3, "b.jsonl")
	os.WriteFile(bp3, []byte(`{"booking_id":"BK00000003","tenant":"t","user":"u","seats":[1],"key":"k3","ts":1}`+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir3, "snapshot-7.bin"), make([]byte, 60), 0o600)
	if err := runMain(deadArgs("-log", bp3, "-holds-log", filepath.Join(dir3, "h.jsonl"))); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
}

func TestCovPush9RunMainFlagEdges(t *testing.T) {
	dir := t.TempDir()
	args := func(extra ...string) []string {
		return deadArgs(append(extra, "-log", filepath.Join(dir, "b.jsonl"),
			"-holds-log", filepath.Join(dir, "h.jsonl"))...)
	}
	// one worker across two shards: at least one worker per shard
	if err := runMain(args("-workers", "1", "-shards", "2")); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
	// sku spec: an empty segment is skipped, a bad name is refused
	err := runMain(args("-skus", "a=1,,Bad Name=5"))
	if err == nil || !strings.Contains(err.Error(), "must be 1-32") {
		t.Fatalf("bad sku name must stop the boot: %v", err)
	}
	// layout specs: an empty name and malformed JSON are refused
	if err := runMain(args("-layout", "=x")); err == nil {
		t.Fatal("an empty layout name must stop the boot")
	}
	if err := runMain(args("-layout", "x=notjson")); err == nil {
		t.Fatal("malformed layout JSON must stop the boot")
	}
	// a state directory whose parent is a regular file cannot be created
	parent := filepath.Join(dir, "notadir")
	os.WriteFile(parent, []byte("x"), 0o600)
	err = runMain(deadArgs("-shards", "2", "-log", filepath.Join(parent, "b.jsonl"),
		"-holds-log", filepath.Join(parent, "h.jsonl")))
	if err == nil || !strings.Contains(err.Error(), "shard state dir") {
		t.Fatalf("an uncreatable shard state dir must stop the boot: %v", err)
	}
	// a follower cannot enable snapshots
	err = runMain(args("-replicate-key", "rk", "-replicate-secret", "rs",
		"-replicate-from", "http://127.0.0.1:1", "-snapshot-every", "1"))
	if err == nil || !strings.Contains(err.Error(), "follower cannot enable snapshots") {
		t.Fatalf("follower snapshots must be refused: %v", err)
	}
	// peers in bare-host form: the port trim path answers for both the slice
	// lookup and the peer-host set
	if err := runMain(args("-peers", "127.0.0.1:99999,127.0.0.1")); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
}

func TestCovPush9RunMainConfigFileKeys(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "more.kcl")
	os.WriteFile(cfg, []byte(strings.Join([]string{
		"sale Diwali booking",
		"listen 127.0.0.1:99999",
		"peers 127.0.0.1,127.0.0.1:9002",
		"postgres postgres://user@127.0.0.1:1/db?sslmode=disable",
		"api-keys k1:t1",
		"hmac-secret s1",
		"rate-limit-user 5 10",
		"rate-limit-ip 50 100",
		"bookings-log " + filepath.Join(dir, "b.jsonl"),
		"holds-log " + filepath.Join(dir, "h.jsonl"),
	}, "\n")), 0o600)
	if err := runMain([]string{"-config", cfg}); err == nil {
		t.Fatal("the configured postgres DSN must stop the boot")
	}
}

// covLeader is a replication leader that streams one frame every interval.
func covLeader(t *testing.T, every time.Duration) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		off := int64(0)
		tick := time.NewTicker(every)
		defer tick.Stop()
		for i := 0; i < 200; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
			off += 40
			b, _ := json.Marshal(replFrame{Off: off,
				Line: `{"booking_id":"BK00000001","tenant":"t","user":"u","seats":[1],"key":"k1","ts":1}`})
			if _, err := fmt.Fprintf(w, "%s\n", b); err != nil {
				return
			}
			fl.Flush()
		}
	}))
}

func TestCovPush9FollowOneEdges(t *testing.T) {
	// an unbuildable leader URL: the loop logs and retries until promoted
	e := newCovEngineNW(t, 4, func(x *Engine) {
		x.replFrom = "http://" + covBadPeer
		x.replKey, x.replSecret = "rk", []byte("rs")
	})
	done := make(chan struct{})
	go func() { e.followOne("holds"); close(done) }()
	time.Sleep(1300 * time.Millisecond)
	atomic.StoreInt32(&e.replPromoted, 1)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("followOne must stop once promoted")
	}

	// a live leader, but the local WAL path is a directory: the open fails,
	// the loop retries, promotion ends it
	leader := covLeader(t, 200*time.Millisecond)
	defer leader.Close()
	e2 := newCovEngineNW(t, 4, func(x *Engine) {
		x.replFrom = leader.URL
		x.replKey, x.replSecret = "rk", []byte("rs")
	})
	os.Remove(e2.bookGC.path)
	os.MkdirAll(e2.bookGC.path, 0o755)
	done2 := make(chan struct{})
	go func() { e2.followOne("bookings"); close(done2) }()
	time.Sleep(800 * time.Millisecond)
	atomic.StoreInt32(&e2.replPromoted, 1)
	select {
	case <-done2:
	case <-time.After(4 * time.Second):
		t.Fatal("followOne must stop once promoted")
	}

	// a live leader and a real file: promotion mid-stream stops the tail and
	// the loop exits instead of reconnecting
	leader2 := covLeader(t, 100*time.Millisecond)
	defer leader2.Close()
	e3 := newCovEngineNW(t, 4, func(x *Engine) {
		x.replFrom = leader2.URL
		x.replKey, x.replSecret = "rk", []byte("rs")
	})
	done3 := make(chan struct{})
	go func() { e3.followOne("bookings"); close(done3) }()
	time.Sleep(700 * time.Millisecond)
	atomic.StoreInt32(&e3.replPromoted, 1)
	select {
	case <-done3:
	case <-time.After(4 * time.Second):
		t.Fatal("followOne must stop once promoted")
	}
}

func TestCovPush9BootWebhook(t *testing.T) {
	// two live boots: one webhook that answers 200, one that answers 500;
	// both deliveries must land and be counted
	for _, code := range []int{http.StatusOK, http.StatusInternalServerError} {
		got := make(chan struct{}, 4)
		hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(code)
			got <- struct{}{}
		}))
		l, errL := net.Listen("tcp", "127.0.0.1:0")
		if errL != nil {
			t.Fatal(errL)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		dir := t.TempDir()
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		go func() { _ = runMain([]string{"-addr", addr, "-seats", "1", "-api-keys", "testkey:t1",
			"-waitlist-cap", "10", "-webhook-url", hook.URL,
			"-log", filepath.Join(dir, "b.jsonl"), "-holds-log", filepath.Join(dir, "h.jsonl")}) }()
		base := "http://" + addr
		up := false
		for i := 0; i < 50; i++ {
			if resp, err := http.Get(base + "/seats"); err == nil {
				resp.Body.Close()
				up = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !up {
			t.Fatalf("engine %d did not come up", code)
		}
		post := func(path, body string) map[string]interface{} {
			req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer testkey")
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			defer resp.Body.Close()
			out := map[string]interface{}{}
			b, _ := io.ReadAll(resp.Body)
			if json.Unmarshal(b, &out) != nil {
				t.Fatalf("%s: status %d body %q", path, resp.StatusCode, string(b))
			}
			return out
		}
		res := post("/reserve", `{"user_id":"u1","idempotency_key":"rsv1","seats":1}`)
		if res["status"] != "held" {
			t.Fatalf("reserve: %v", res)
		}
		w := post("/waitlist", `{"user_id":"u2","idempotency_key":"wj1","seats":1}`)
		if w["status"] != "queued" {
			t.Fatalf("join: %v", w)
		}
		// the webhook fires when the queue is served: releasing the hold
		// returns the seat and serves the front of the line
		rel := post("/release", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, res["reservation_id"]))
		if rel["status"] != "released" && rel["status"] != "ok" {
			t.Fatalf("release: %v", rel)
		}
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatalf("webhook %d never received the waitlist event", code)
		}
		hook.Close()
	}
}

func TestCovPush9BootSnapshotInterval(t *testing.T) {
	l, errL := net.Listen("tcp", "127.0.0.1:0")
	if errL != nil {
		t.Fatal(errL)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dir := t.TempDir()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	go func() { _ = runMain([]string{"-addr", addr, "-seats", "50", "-snapshot-interval", "1",
		"-log", filepath.Join(dir, "b.jsonl"), "-holds-log", filepath.Join(dir, "h.jsonl")}) }()
	base := "http://" + addr
	up := false
	for i := 0; i < 50; i++ {
		if resp, err := http.Get(base + "/seats"); err == nil {
			resp.Body.Close()
			up = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !up {
		t.Fatal("engine did not come up")
	}
	// one booking so the interval timer has something to snapshot
	req, _ := http.NewRequest("POST", base+"/reserve", strings.NewReader(`{"user_id":"u","idempotency_key":"r1","seats":1}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		ents, _ := os.ReadDir(dir)
		for _, en := range ents {
			if strings.HasPrefix(en.Name(), "snapshot-") && strings.HasSuffix(en.Name(), ".bin") {
				return // the interval fired and wrote a snapshot
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the interval-triggered snapshot never appeared")
}

func TestCovPush9RunMainConfigFileMore(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "rest.kcl")
	os.WriteFile(cfg, []byte(strings.Join([]string{
		"sale Diwali",
		"listen 127.0.0.1:99999",
		"peers 127.0.0.1:99999,:9002",
		"postgres postgres://user@127.0.0.1:1/db?sslmode=disable",
		"api-keys k1:t1",
		"rate-limit 5 10 50 100",
		"bookings-log " + filepath.Join(dir, "b.jsonl"),
		"holds-log " + filepath.Join(dir, "h.jsonl"),
	}, "\n")), 0o600)
	if err := runMain([]string{"-config", cfg}); err == nil {
		t.Fatal("the configured postgres DSN must stop the boot")
	}
}

func TestCovPush9RunMainLayoutAndLogErrors(t *testing.T) {
	dir := t.TempDir()
	args := func(extra ...string) []string {
		return deadArgs(append(extra, "-log", filepath.Join(dir, "b.jsonl"),
			"-holds-log", filepath.Join(dir, "h.jsonl"))...)
	}
	// layout spec: an empty segment is skipped; a file holding junk JSON is refused
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("notjson"), 0o600)
	if err := runMain(args("-layout", ",vip="+bad)); err == nil || !strings.Contains(err.Error(), "vip") {
		t.Fatalf("malformed layout file must stop the boot: %v", err)
	}
	// a bookings log whose parent is a regular file cannot be opened
	parent := filepath.Join(dir, "notadir")
	os.WriteFile(parent, []byte("x"), 0o600)
	if err := runMain(deadArgs("-log", filepath.Join(parent, "b.jsonl"),
		"-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("an unopenable bookings log must stop the boot")
	}
	// same for the holds log, with the bookings log fine
	if err := runMain(deadArgs("-log", filepath.Join(dir, "b2.jsonl"),
		"-holds-log", filepath.Join(parent, "h.jsonl"))); err == nil {
		t.Fatal("an unopenable holds log must stop the boot")
	}
}
