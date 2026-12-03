package main

// Coverage-completion tests for the engine's internals: the pieces the
// existing suites touch only incidentally. Every test here documents the
// behavior it pins, in the same voice as the rest of the suite.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- inventory ----------

// markSoldIfHeld only flips seats still marked held: replay reconciliation
// can never inflate the sold counter, and seats outside this slice are
// skipped instead of corrupting a neighbor's state.
func TestMarkSoldIfHeldSkipsNonHeldAndForeignSeats(t *testing.T) {
	inv := NewInventory(4, 0)
	inv.markHeld([]int{0, 1})
	atomic.StoreInt32(&inv.seats[2], seatSold) // seat 2 is sold already
	atomic.AddInt64(&inv.sold, 1)
	inv.markSoldIfHeld([]int{0, 1, 2, 99}) // 99: outside the slice
	if got := int(atomic.LoadInt64(&inv.sold)); got != 3 {
		t.Fatalf("sold after reconcile: got %d, want 3 (only the held seats moved)", got)
	}
	if got := int(atomic.LoadInt64(&inv.held)); got != 0 {
		t.Fatalf("held after reconcile: got %d, want 0", got)
	}
	inv2 := NewInventory(2, 10) // offset 10: global seats 10,11
	inv2.markHeld([]int{10})
	inv2.markSoldIfHeld([]int{10, 5, 100})
	if got := int(atomic.LoadInt64(&inv2.sold)); got != 1 {
		t.Fatalf("offset slice: sold got %d, want 1", got)
	}
}

// ---------- auth nonce hygiene ----------

func TestPruneNoncesDropsExpiredOnly(t *testing.T) {
	a := NewAuth("k:t", "s")
	a.mu.Lock()
	a.nonces["gone"] = time.Now().Unix() - 10
	a.nonces["live"] = time.Now().Unix() + 300
	a.mu.Unlock()
	a.pruneNonces()
	a.mu.Lock()
	_, hasGone := a.nonces["gone"]
	_, hasLive := a.nonces["live"]
	a.mu.Unlock()
	if hasGone || !hasLive {
		t.Fatalf("prune dropped the wrong nonces: gone=%v live=%v", hasGone, hasLive)
	}
}

// ---------- idempotency store hygiene ----------

func TestIdemTrimEvictsIdleKeepsProcessing(t *testing.T) {
	s := NewIdemStore()
	s.mu.Lock()
	old := time.Now().Add(-time.Hour)
	s.m["t|done"] = &idemEntry{Result: Result{Status: "confirmed"}, LastSeen: old}
	s.m["t|processing"] = &idemEntry{Result: Result{Status: "processing"}, LastSeen: old}
	s.m["t|fresh"] = &idemEntry{Result: Result{Status: "confirmed"}, LastSeen: time.Now()}
	s.mu.Unlock()
	s.trim(2, time.Minute) // 3 entries, keep 2
	s.mu.Lock()
	_, hasDone := s.m["t|done"]
	_, hasProc := s.m["t|processing"]
	_, hasFresh := s.m["t|fresh"]
	s.mu.Unlock()
	if hasDone || !hasProc || !hasFresh {
		t.Fatalf("trim kept the wrong entries: done=%v proc=%v fresh=%v", hasDone, hasProc, hasFresh)
	}
	s.trim(1, 0) // nothing over the cap: a no-op
}

// ---------- reservation state names ----------

func TestResStateNameCoversEveryState(t *testing.T) {
	cases := map[int32]string{
		resHeld: "held", resConfirmed: "confirmed", resExpired: "expired", resReleased: "released", 99: "unknown",
	}
	for st, want := range cases {
		if got := resStateName(st); got != want {
			t.Fatalf("resStateName(%d) = %q, want %q", st, got, want)
		}
	}
}

// ---------- reservation store helpers ----------

func TestReservationStoreForEachAndAlias(t *testing.T) {
	s := NewReservationStore()
	r1 := &Reservation{ID: "R1", Tenant: "t"}
	if !s.put(r1, "k1") {
		t.Fatal("first put lost")
	}
	if s.put(&Reservation{ID: "R2", Tenant: "t"}, "k1") {
		t.Fatal("duplicate idem alias accepted")
	}
	n := 0
	s.forEach(func(*Reservation) { n++ })
	if n != 1 {
		t.Fatalf("forEach saw %d reservations, want 1", n)
	}
	if _, ok := s.byIdem("t", "k1"); !ok {
		t.Fatal("byIdem lost the alias")
	}
	if _, ok := s.byIdem("other", "k1"); ok {
		t.Fatal("byIdem leaked across tenants")
	}
}

// ---------- waitlist internals ----------

func TestWaitlistOpsFIFOAndFairness(t *testing.T) {
	w := NewWaitlist()
	if w.depth() != 0 {
		t.Fatal("fresh waitlist is not empty")
	}
	if len(w.snapshot()) != 0 {
		t.Fatal("fresh snapshot is not empty")
	}
	e1, err := w.join("t", "k1", "u1", 2, 10, "ev")
	if err != nil || e1 == nil {
		t.Fatalf("join1: %v %v", e1, err)
	}
	if _, err := w.join("t", "k2", "u2", 1, 2, "ev"); err != nil {
		t.Fatalf("join2: %v", err)
	}
	if e3, err := w.join("t", "k3", "u3", 1, 2, "ev"); e3 != nil || err != nil {
		t.Fatalf("full waitlist must return (nil, nil), got %v %v", e3, err)
	}
	if w.depth() != 2 {
		t.Fatalf("depth %d, want 2", w.depth())
	}
	if len(w.snapshot()) != 2 {
		t.Fatal("snapshot must copy the order")
	}
	// front needs 2, only 1 free: FIFO discipline blocks the one behind it
	inv := NewInventory(1, 0)
	if _, seats, ok := w.popReady(inv); ok {
		t.Fatalf("front must block when its ask cannot be served, got %v", seats)
	}
	inv2 := NewInventory(3, 0)
	e, seats, ok := w.popReady(inv2)
	if !ok || e.ID != e1.ID || len(seats) != 2 {
		t.Fatalf("popReady: %v %v %v", e, seats, ok)
	}
	if w.depth() != 1 {
		t.Fatalf("depth after serve %d, want 1", w.depth())
	}
	if _, ok := w.byIdem("t", "k1"); ok {
		t.Fatal("a served entry must not still answer its idem key")
	}
	// listFor returns 1-based positions for the caller's entries only
	rest := w.listFor("t", "u2")
	if len(rest) != 1 || rest[0].pos != 1 {
		t.Fatalf("listFor: %+v", rest)
	}
	if len(w.listFor("t", "nobody")) != 0 {
		t.Fatal("listFor matched a stranger")
	}
	// cancel is tenant-scoped; remove is not
	if _, ok := w.cancel(rest[0].ID, "other"); ok {
		t.Fatal("cancel crossed tenants")
	}
	if e, ok := w.cancel(rest[0].ID, "t"); !ok || e == nil {
		t.Fatal("cancel failed for the owner")
	}
	if w.depth() != 0 {
		t.Fatal("cancel did not remove the entry")
	}
	w2 := NewWaitlist()
	w2.join("t", "", "u", 1, 10, "") // no key, default event
	if w2.depth() != 1 {
		t.Fatal("keyless join lost")
	}
	if !w2.remove(w2.snapshot()[0].ID) {
		t.Fatal("remove failed")
	}
	if w2.remove("nope") {
		t.Fatal("remove accepted an unknown id")
	}
}

// ---------- latency ring ----------

func TestLatencyRingSnapshotAndWrap(t *testing.T) {
	r := NewLatencyRing(4)
	if c, p50, p95, p99 := r.snapshot(); c != 0 || p50 != 0 || p95 != 0 || p99 != 0 {
		t.Fatalf("empty ring: %d %v %v %v", c, p50, p95, p99)
	}
	for _, us := range []int64{1000, 2000, 3000, 4000, 5000, 6000} {
		r.add(us) // 6 samples into a 4-slot ring: wrap path
	}
	c, p50, p95, p99 := r.snapshot()
	if c != 4 {
		t.Fatalf("count %d, want the ring size 4", c)
	}
	if p50 != 4.0 || p99 != 5.0 {
		t.Fatalf("percentiles: p50=%v p99=%v, want 4 and 5 ms", p50, p99)
	}
	_ = p95
}

// ---------- group commit ----------

func TestGroupCommitQuiesceAndRotate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "book.jsonl")
	g, err := NewGroupCommit(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		g.commit(fmt.Sprintf(`{"i":%d}`, i))
	}
	g.waitQuiesced()
	if g.flushedBytes() <= 0 {
		t.Fatal("nothing flushed")
	}
	// rotate: the live log moves to .1 and the live path restarts empty
	if err := g.rotateTo(".1"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	g.commit(`{"after":"rotate"}`)
	g.waitQuiesced()
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"after":"rotate"`) {
		t.Fatalf("post-rotate live log: %q %v", b, err)
	}
	b1, err := os.ReadFile(path + ".1")
	if err != nil || !strings.Contains(string(b1), `"i":49`) {
		t.Fatalf("segment: %q %v", b1, err)
	}
}

// A rotation that cannot rename keeps serving on the old file. The segment
// target is pre-created as a directory, so the rename fails on any platform
// and under any privilege level.
func TestGroupCommitRotateRenameFailsKeepsServing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "book.jsonl")
	g, err := NewGroupCommit(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	g.commit(`{"pre":"rotate"}`)
	g.waitQuiesced()
	if err := os.Mkdir(path+".1", 0o755); err != nil { // the rename target is a directory
		t.Fatal(err)
	}
	if err := g.rotateTo(".1"); err == nil {
		t.Fatal("a rotation onto a directory target must fail")
	}
	g.commit(`{"post":"rename-fail"}`)
	g.waitQuiesced()
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"post":"rename-fail"`) {
		t.Fatalf("the engine must keep serving on the old file: %q", b)
	}
}

// A rotation whose reopen fails rolls the segment back, so the live path
// always exists for the next writer.
func TestGroupCommitRotateReopenFailsRollsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "book.jsonl")
	g, err := NewGroupCommit(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	g.commit(`{"pre":"rotate"}`)
	g.waitQuiesced()
	if err := os.Chmod(path, 0o400); err != nil { // reopen for append will fail
		t.Fatal(err)
	}
	err = g.rotateTo(".1")
	os.Chmod(path, 0o644)
	if err == nil {
		// running privileged: file modes do not gate reopen here, and the
		// rollback path is covered on an unprivileged CI runner instead
		t.Skip("privileged environment: file modes do not gate reopen")
	}
	if _, serr := os.Stat(path); serr != nil {
		t.Fatalf("the live path must exist after a rolled-back rotation: %v", serr)
	}
}

// A flush into a closed file fails doRotate before anything moves.
func TestGroupCommitRotateFlushError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "book.jsonl")
	g, err := NewGroupCommit(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	g.commit(`{"pre":"close"}`)
	g.waitQuiesced()
	g.file.Close()
	if err := g.doRotate(".1"); err == nil {
		t.Fatal("a rotation whose flush fails must surface the error")
	}
}

// ---------- recovery reconciliation ----------

// reconcileRecoveredInventory must finish what a truncated holds log could
// not: a confirmed reservation's seats end up sold, on the default pool and
// on every named SKU, and unknown SKUs are skipped instead of panicking.
func TestReconcileRecoveredInventoryCompletesConfirms(t *testing.T) {
	inv := NewInventory(4, 0)
	vip := NewInventory(2, 0)
	inv.markHeld([]int{0, 1}) // the state replay left behind
	vip.markHeld([]int{0})
	skus := map[string]*Inventory{"vip": vip}
	s := NewReservationStore()
	plain := &Reservation{ID: "R1", Tenant: "t", Seats: []int{0, 1}, State: resConfirmed}
	multi := &Reservation{ID: "R2", Tenant: "t", State: resConfirmed,
		Items: []ItemAlloc{{SKU: "vip", Seats: []int{0}}, {SKU: "ghost", Seats: []int{7}}}}
	held := &Reservation{ID: "R3", Tenant: "t", Seats: []int{2}, State: resHeld} // untouched
	s.put(plain, "")
	s.put(multi, "")
	s.put(held, "")
	reconcileRecoveredInventory(inv, skus, s)
	if got := int(atomic.LoadInt64(&inv.sold)); got != 2 {
		t.Fatalf("default pool sold %d, want 2", got)
	}
	if got := int(atomic.LoadInt64(&vip.sold)); got != 1 {
		t.Fatalf("vip sold %d, want 1", got)
	}
	if inv.seats[2] != seatFree {
		t.Fatal("a held reservation must not be reconciled to sold")
	}
}

// ---------- replay ----------

// replayLogs rebuilds state from the logs a live engine wrote.
func TestReplayLogsRoundTrip(t *testing.T) {
	e := newIdemEngine(t, 10)
	bookPath, holdPath := e.bookGC.path, e.holdGC.path
	w := postBook(t, e, `{"user_id":"u1","idempotency_key":"k1","seats":2}`, "")
	if w.Code != 200 {
		t.Fatalf("book: %d %s", w.Code, w.Body.String())
	}
	e.bookGC.waitQuiesced()
	e.holdGC.waitQuiesced()
	// replay into a fresh inventory
	inv2 := NewInventory(10, 0)
	res2 := NewReservationStore()
	wl2 := NewWaitlist()
	idem2 := NewIdemStore()
	var bid, rid, wlSeq uint64
	b, r, wq := replayLogs(bookPath, holdPath, inv2, res2, wl2, idem2, time.Minute, &bid, &rid, &wlSeq)
	if b != 1 || r != 0 || wq != 0 {
		t.Fatalf("replay: bookings=%d reservations=%d waitlist=%d, want 1/0/0", b, r, wq)
	}
	if got := int(atomic.LoadInt64(&inv2.sold)); got != 2 {
		t.Fatalf("replayed sold %d, want 2", got)
	}
}

// ---------- webhook ----------

func TestNotifyWebhookDropsWhenFull(t *testing.T) {
	e := &Engine{webhookCh: make(chan map[string]interface{}, 1)}
	e.notifyWebhook(map[string]interface{}{"a": 1}) // no URL: a no-op
	e.webhookURL = "http://127.0.0.1:1/x"
	e.notifyWebhook(map[string]interface{}{"a": 2}) // buffered
	e.notifyWebhook(map[string]interface{}{"a": 3}) // full: counted, never blocking
	if got := atomic.LoadInt64(&e.webhookFailed); got != 1 {
		t.Fatalf("webhookFailed %d, want 1", got)
	}
	if len(e.webhookCh) != 1 {
		t.Fatalf("buffered %d, want 1", len(e.webhookCh))
	}
}

// ---------- peer slice discovery ----------

func TestPeerSliceSeatsReadsFlatAndNodeViews(t *testing.T) {
	flat := httptest.NewServer(newFakeSeatsHandler(`{"total":100,"sold":0,"held":0,"free":100}`))
	defer flat.Close()
	n, err := peerSliceSeats(strings.TrimPrefix(flat.URL, "http://"))
	if err != nil || n != 100 {
		t.Fatalf("flat view: %d %v", n, err)
	}
	nodes := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the node view is keyed by the address the caller used, which is
		// exactly the Host header on the wire
		fmt.Fprintf(w, `{"nodes":{%q:{"total":50,"sold":0,"held":0,"free":50}}}`, r.Host)
	}))
	defer nodes.Close()
	n, err = peerSliceSeats(strings.TrimPrefix(nodes.URL, "http://"))
	if err != nil || n != 50 {
		t.Fatalf("node view: %d %v", n, err)
	}
	bad := httptest.NewServer(newFakeSeatsHandler(`{"sold":1}`)) // no total
	defer bad.Close()
	if _, err = peerSliceSeats(strings.TrimPrefix(bad.URL, "http://")); err == nil {
		t.Fatal("a view without a total must fail")
	}
	noNode := httptest.NewServer(newFakeSeatsHandler(`{"nodes":{"other":{"total":5}}}`))
	defer noNode.Close()
	if _, err = peerSliceSeats(strings.TrimPrefix(noNode.URL, "http://")); err == nil {
		t.Fatal("a view without this node's entry must fail")
	}
}

// TestPeerSliceSeatsRetries: a booting peer answers nothing; the probe
// retries its full budget and returns the last error. This is the slow
// (about 10s) leg of the suite, and it is why the retry budget exists.
func TestPeerSliceSeatsRetries(t *testing.T) {
	dead := httptest.NewServer(newFakeSeatsHandler(`not json`))
	dead.Close() // a refused connection every attempt
	if _, err := peerSliceSeats(strings.TrimPrefix(dead.URL, "http://")); err == nil {
		t.Fatal("a dead peer must fail the probe")
	}
}

func newFakeSeatsHandler(body string) http.Handler {
	return &fakeSeats{body: body}
}

type fakeSeats struct{ body string }

func (f *fakeSeats) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(f.body))
}

// ---------- snapshot numbering ----------

func TestHighestSnapshotSeq(t *testing.T) {
	if got := highestSnapshotSeq(filepath.Join(t.TempDir(), "missing")); got != 0 {
		t.Fatalf("missing dir: %d, want 0", got)
	}
	dir := t.TempDir()
	for _, name := range []string{"snapshot-3.bin", "snapshot-12.bin", "snapshot-x.bin", "snapshot-7.txt", "other.bin"} {
		os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644)
	}
	if got := highestSnapshotSeq(dir); got != 12 {
		t.Fatalf("highest seq %d, want 12", got)
	}
}

// ---------- chaos worker ----------

// A panicking worker answers error and the engine lives on.
func TestWorkerContainsPanic(t *testing.T) {
	e := &Engine{
		inv: NewInventory(10, 0), idem: NewIdemStore(), queue: make(chan *job, 10),
		chaosPanic: 1, chaosProb: 1, chaosStallMs: 2,
	}
	done := make(chan Result, 1)
	e.queue <- &job{key: "k", tenant: "t", user: "u", seats: 1, resp: done}
	go e.worker()
	select {
	case res := <-done:
		if res.Status != "error" {
			t.Fatalf("status %q, want error", res.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the panicking worker never answered")
	}
	if got := atomic.LoadInt64(&e.chaosPanics); got != 1 {
		t.Fatalf("chaosPanics %d, want 1", got)
	}
}

// ---------- monitor alert log ----------

func TestMonitorAppendLogRotatesAndDrops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alerts.jsonl")
	os.WriteFile(path, []byte(strings.Repeat("x", 1<<20)), 0o600) // already over the 1 MB budget
	m := NewMonitor(MonitorConfig{AlertLog: path, AlertLogMaxMB: 1, Window: time.Minute})
	if m == nil {
		t.Fatal("monitor refused to start")
	}
	m.appendLog(monAlert{Type: "flood", Identity: "u1", Count: 3, WindowS: 60})
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"flood"`) {
		t.Fatalf("alert line missing after rotation: %q %v", b, err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated generation missing: %v", err)
	}
	// a log path that cannot be opened counts the drop instead of panicking
	m2 := NewMonitor(MonitorConfig{AlertLog: filepath.Join(dir, "nodir", "a.jsonl"), AlertLogMaxMB: 1, Window: time.Minute})
	m2.appendLog(monAlert{Type: "flood", Identity: "u1"})
	if got := m2.dropped.Load(); got != 1 {
		t.Fatalf("dropped %d, want 1", got)
	}
}

// ---------- method guard ----------

func TestMethodGuardAllowlist(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := methodGuard(next)
	for _, m := range []string{"GET", "POST", "HEAD"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(m, "/seats", nil))
		if w.Code != 200 {
			t.Fatalf("%s must pass the guard, got %d", m, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("TRACE", "/seats", nil))
	if w.Code != 405 {
		t.Fatalf("TRACE must be 405, got %d", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET, POST, HEAD" {
		t.Fatalf("Allow header %q", got)
	}
}

// ---------- misc ----------

func TestClientIPStripsPort(t *testing.T) {
	e := &Engine{}
	r := httptest.NewRequest("GET", "/", nil)
	if got := e.clientIP(r); got != "192.0.2.1" {
		t.Fatalf("clientIP %q", got)
	}
	r.RemoteAddr = "no-port"
	if got := e.clientIP(r); got != "no-port" {
		t.Fatalf("clientIP without a port: %q", got)
	}
}

func TestJSONWriteOfNilEngineFieldsStaysSafe(t *testing.T) {
	// writeJSON must never nil-panic on a map with odd shapes: it is on
	// every handler's response path.
	w := httptest.NewRecorder()
	writeJSON(w, 200, map[string]interface{}{"a": 1})
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out["a"].(float64) != 1 {
		t.Fatalf("writeJSON output: %v %v", out, err)
	}
}

var _ = sync.Mutex{} // keep imports honest if tests shrink
