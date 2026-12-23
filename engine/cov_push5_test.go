package main

// Batch 6 of the 100% coverage push: GroupCommit rotation and its rollback,
// recovery reconciliation, the waitlist join/cancel/serve handlers, precheck's
// rejection branches, reserve validation, and ring forwarding.

import (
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
)

func TestCovPush5GroupCommitRotate(t *testing.T) {
	dir := t.TempDir()
	g, err := NewGroupCommit(filepath.Join(dir, "b.jsonl"), 1000)
	if err != nil {
		t.Fatal(err)
	}

	g.commit("line1\n")
	// a valid rotation renames the live log and keeps serving
	if err := g.rotateTo(".snap-000001"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.jsonl.snap-000001")); err != nil {
		t.Fatal("segment missing after rotate")
	}
	g.commit("line2\n")
	// a rename that fails: the suffix names a directory, so os.Rename
	// refuses and the live log keeps serving (the reopen path)
	os.Mkdir(filepath.Join(dir, "b.jsonl.snap-bad"), 0o700)
	if err := g.rotateTo(".snap-bad"); err == nil {
		t.Fatal("a rename onto a directory must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "b.jsonl")); err != nil {
		t.Fatal("the live log must survive a failed rename")
	}
	g.commit("line3\n")
}

func TestCovPush5ReconcileRecoveredInventory(t *testing.T) {
	inv := NewInventory(10, 0)
	skus := map[string]*Inventory{"vip": NewInventory(10, 0)}
	res := NewReservationStore()
	// a confirmed reservation holding SKU seats that were never marked sold
	r1 := &Reservation{ID: "RSV00000001", Tenant: "t", User: "u",
		Items: []ItemAlloc{{SKU: "vip", Seats: []int{1}}}, State: resConfirmed}
	res.put(r1, "")
	// a confirmed plain-seat reservation and a held one that must not move
	r2 := &Reservation{ID: "RSV00000002", Tenant: "t", User: "u", Seats: []int{5}, State: resConfirmed}
	r3 := &Reservation{ID: "RSV00000003", Tenant: "t", User: "u", Seats: []int{6}, State: resHeld}
	res.put(r2, "")
	res.put(r3, "")
	atomic.StoreInt32(&skus["vip"].seats[1], seatHeld)
	atomic.StoreInt64(&skus["vip"].held, 1)
	atomic.StoreInt32(&inv.seats[5], seatHeld)
	atomic.StoreInt64(&inv.held, 1)
	reconcileRecoveredInventory(inv, skus, res)
	if _, sold, _ := skus["vip"].stats(); sold != 1 {
		t.Fatalf("vip sold after reconcile: %d", sold)
	}
	if _, sold, _ := inv.stats(); sold != 1 {
		t.Fatalf("default sold after reconcile: %d", sold)
	}
	// the replayLogs wrapper over a real bookings log
	logDir := t.TempDir()
	bp := filepath.Join(logDir, "bookings.jsonl")
	os.WriteFile(bp, []byte(`{"booking_id":"BK00000001","tenant":"t","user":"u","seats":[7],"key":"k","ts":1}`+"\n"), 0o600)
	hp := filepath.Join(logDir, "holds.jsonl")
	os.WriteFile(hp, []byte(""), 0o600)
	b, r, w := replayLogs(bp, hp, NewInventory(10, 0), NewReservationStore(),
		NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64))
	if b != 1 || r != 0 || w != 0 {
		t.Fatalf("replayLogs: %d %d %d", b, r, w)
	}
}

func TestCovPush5WaitlistJoinAndCancel(t *testing.T) {
	e := newCovEngine(t, 2, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	e.inv.markSold([]int{0, 1}) // sold out so the queue accepts
	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		w := httptest.NewRecorder()
		sr.handleWaitlist(w, r)
		return w
	}
	// GET is the list endpoint
	gr := httptest.NewRequest("GET", "/waitlist?user_id=u1", nil)
	gr.Header.Set("Authorization", "Bearer k1")
	gw := httptest.NewRecorder()
	sr.handleWaitlist(gw, gr)
	if gw.Code != http.StatusOK {
		t.Fatalf("list: %d", gw.Code)
	}
	// a join missing its user id
	if w := post("/waitlist", `{"idempotency_key":"wk1","seats":1}`); w.Code != http.StatusBadRequest {
		t.Fatalf("missing user: %d", w.Code)
	}
	// a rate-limited user: the second join by the SAME user trips the cap
	e.userLim = NewLimiter(1, 1)
	if w := post("/waitlist", `{"user_id":"u1","idempotency_key":"wk1","seats":1}`); w.Code != http.StatusOK {
		t.Fatalf("first join: %d %s", w.Code, w.Body.String())
	}
	if w := post("/waitlist", `{"user_id":"u1","idempotency_key":"wk3","seats":1}`); w.Code != http.StatusTooManyRequests {
		t.Fatalf("limited join: %d", w.Code)
	}
	e.userLim = NewLimiter(1e9, 1e9)
	// a full queue: waitCap zero accepts nobody
	e.waitCap = 0
	if w := post("/waitlist", `{"user_id":"u2","idempotency_key":"wk2","seats":1}`); w.Code != http.StatusConflict {
		t.Fatalf("full queue: %d %s", w.Code, w.Body.String())
	}
	e.waitCap = 100
	// a second user joins, then cancels; a cancel of an unknown id is 404
	if w := post("/waitlist", `{"user_id":"u2","idempotency_key":"wk2","seats":1}`); w.Code != http.StatusOK {
		t.Fatalf("second join: %d", w.Code)
	}
	cancelCall := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/waitlist/cancel", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		w := httptest.NewRecorder()
		sr.scan((*Engine).handleWaitlistCancel, true)(w, r)
		return w
	}
	if w := cancelCall(`{"waitlist_id":"NOPE","user_id":"u1"}`); w.Code != http.StatusNotFound {
		t.Fatalf("cancel unknown: %d", w.Code)
	}
	// cancel every queued entry for real
	e.wl.(*Waitlist).mu.Lock()
	type wlIDUser struct{ id, user string }
	var ids []wlIDUser
	for _, en := range e.wl.(*Waitlist).order {
		ids = append(ids, wlIDUser{en.ID, en.User})
	}
	e.wl.(*Waitlist).mu.Unlock()
	if len(ids) != 2 {
		t.Fatalf("expected two queued entries, got %d", len(ids))
	}
	for _, iu := range ids {
		if w := cancelCall(fmt.Sprintf(`{"waitlist_id":%q,"user_id":%q}`, iu.id, iu.user)); w.Code != http.StatusOK {
			t.Fatalf("cancel %s: %d %s", iu.id, w.Code, w.Body.String())
		}
	}
	if n := len(e.wl.(*Waitlist).order); n != 0 {
		t.Fatalf("cancel must drain, %d left", n)
	}
}

func TestCovPush5PrecheckBranches(t *testing.T) {
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	// a GET on a POST-only endpoint
	r := httptest.NewRequest("GET", "/waitlist", nil)
	r.Header.Set("Authorization", "Bearer k1")
	w := httptest.NewRecorder()
	e.handleWaitlistJoin(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET to join: %d", w.Code)
	}
	// an oversized body
	r = httptest.NewRequest("POST", "/waitlist", strings.NewReader(strings.Repeat("x", 20000)))
	r.Header.Set("Authorization", "Bearer k1")
	w = httptest.NewRecorder()
	e.handleWaitlistJoin(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", w.Code)
	}
	// a Content-Length that disagrees with the body actually read
	r = httptest.NewRequest("POST", "/waitlist", strings.NewReader(`{"a":1}`))
	r.ContentLength = 3 // the client claims fewer bytes than arrive
	r.Header.Set("Authorization", "Bearer k1")
	w = httptest.NewRecorder()
	e.handleWaitlistJoin(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("length mismatch: %d", w.Code)
	}
	// unauthenticated
	r = httptest.NewRequest("POST", "/waitlist", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	e.handleWaitlistJoin(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no auth: %d", w.Code)
	}
	// clientIP and fromPeer guards
	if ip := e.clientIP(httptest.NewRequest("GET", "/", nil)); ip == "" {
		t.Fatal("clientIP empty")
	}
	if e.fromPeer(httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("no peers configured: fromPeer must be false")
	}
	bad := httptest.NewRequest("GET", "/", nil)
	bad.RemoteAddr = "not-an-addr"
	if ip := e.clientIP(bad); ip == "" {
		t.Fatal("clientIP must fall back to RemoteAddr")
	}
}

func TestCovPush5ReserveValidation(t *testing.T) {
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	h := sr.route((*Engine).handleReserve, true)
	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/reserve", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"seats and items mix", `{"user_id":"u","idempotency_key":"k1","seats":1,"items":[{"sku":"vip","count":1}]}`, http.StatusBadRequest},
		{"nine skus", `{"user_id":"u","idempotency_key":"k1","items":[{"sku":"s1","count":1},{"sku":"s2","count":1},{"sku":"s3","count":1},{"sku":"s4","count":1},{"sku":"s5","count":1},{"sku":"s6","count":1},{"sku":"s7","count":1},{"sku":"s8","count":1},{"sku":"s9","count":1}]}`, http.StatusBadRequest},
		{"bad sku name", `{"user_id":"u","idempotency_key":"k1","items":[{"sku":"BAD NAME","count":1}]}`, http.StatusBadRequest},
		{"count out of range", `{"user_id":"u","idempotency_key":"k1","items":[{"sku":"vip","count":9}]}`, http.StatusBadRequest},
		{"duplicate sku", `{"user_id":"u","idempotency_key":"k1","items":[{"sku":"vip","count":1},{"sku":"vip","count":1}]}`, http.StatusBadRequest},
		{"unknown sku", `{"user_id":"u","idempotency_key":"k1","items":[{"sku":"ghost","count":1}]}`, http.StatusBadRequest},
		{"no seats", `{"user_id":"u","idempotency_key":"k1","seats":0}`, http.StatusBadRequest},
		{"too many seats", `{"user_id":"u","idempotency_key":"k1","seats":9}`, http.StatusBadRequest},
	} {
		e.skus["vip"] = NewInventory(4, 0)
		if w := call(tc.body); w.Code != tc.want {
			t.Fatalf("%s: got %d want %d (%s)", tc.name, w.Code, tc.want, w.Body.String())
		}
	}
	// the same key with a different payload is a conflict
	if w := call(`{"user_id":"u","idempotency_key":"kk","seats":1}`); w.Code != http.StatusOK {
		t.Fatalf("first reserve: %d", w.Code)
	}
	if w := call(`{"user_id":"u","idempotency_key":"kk","seats":2}`); w.Code != http.StatusConflict {
		t.Fatalf("conflicting payload: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush5ForwardRing(t *testing.T) {
	// a live peer answers through the ring; a dead peer is skipped
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, Result{Status: "peer"})
	}))
	defer live.Close()
	host := strings.TrimPrefix(live.URL, "http://")
	e := newCovEngine(t, 10)
	e.peers = []string{"node-self", host}
	e.selfIdx = 0
	r := httptest.NewRequest("POST", "/book", strings.NewReader(`{}`))
	code, body, ok := e.forwardFor(r, "/book", "POST", []byte(`{}`), "")
	if !ok || code != http.StatusOK || !strings.Contains(string(body), "peer") {
		t.Fatalf("forward to live peer: %d %s %v", code, body, ok)
	}
	if atomic.LoadInt64(&e.forwarded) != 1 {
		t.Fatal("forwarded counter")
	}
	// the dead peer comes first: the ring exhausts and gives up cleanly
	e2 := newCovEngine(t, 10)
	e2.peers = []string{"node-self", "127.0.0.1:1"}
	e2.selfIdx = 0
	r2 := httptest.NewRequest("POST", "/book", strings.NewReader(`{}`))
	if code, _, ok := e2.forwardFor(r2, "/book", "POST", []byte(`{}`), ""); ok || code != 0 {
		t.Fatalf("dead peer must exhaust: %d %v", code, ok)
	}
	// the ring-loop guard: a request that already visited this node
	e3 := newCovEngine(t, 10)
	e3.peers = []string{"node-self", host}
	e3.selfIdx = 0
	r3 := httptest.NewRequest("POST", "/book", nil)
	r3.Header.Set("X-Kavach-Forwarded-By", "node9,node0")
	if code, _, ok := e3.forwardFor(r3, "/book", "GET", nil, ""); ok || code != 0 {
		t.Fatalf("visited guard: %d %v", code, ok)
	}
}

func TestCovPush5WaitlistServeHandler(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	// a request from a host that is not a configured peer is forbidden
	r := httptest.NewRequest("POST", "/internal/waitlist-serve", nil)
	w := httptest.NewRecorder()
	e.handleWaitlistServe(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-peer: %d", w.Code)
	}
	// from a peer host the handler serves what it can and answers 200
	e.peerHosts = map[string]bool{"192.0.2.1": true}
	w = httptest.NewRecorder()
	e.handleWaitlistServe(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "served") {
		t.Fatalf("peer serve: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush5WorkerConflictPaths(t *testing.T) {
	// the worker's idem conflict branch, driven through the real /book path
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	book := func(seats int, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/book", strings.NewReader(
			fmt.Sprintf(`{"event_id":"ev-1","user_id":"u1","seats":%d,"idempotency_key":%q}`, seats, key)))
		r.Header.Set("Authorization", "Bearer k1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		sr.route((*Engine).handleBook, true)(w, r)
		return w
	}
	if w := book(1, "bk"); w.Code != http.StatusOK {
		t.Fatalf("first book: %d %s", w.Code, w.Body.String())
	}
	if w := book(2, "bk"); w.Code != http.StatusConflict {
		t.Fatalf("conflicting book: %d %s", w.Code, w.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(book(1, "bk").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "confirmed" || out["booking_id"] == "" {
		t.Fatalf("replayed book must return the stored outcome: %v", out)
	}
}
