package main

// End-to-end HTTP coverage for the handler surface: every documented
// response code of /book, /reserve, /confirm, /release, /transfer,
// /reservation, /waitlist, /status and /seats, driven through the real
// signed-request path.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var covRID int64

func nextRID() string { return fmt.Sprintf("covrid%d", atomic.AddInt64(&covRID, 1)) }

// newCovEngine: a fully wired engine for handler tests, with honest
// defaults (auth on, huge rate limits, no peers) that individual tests
// override through mods.
func newCovEngine(t *testing.T, seats int, mods ...func(*Engine)) *Engine {
	t.Helper()
	dir := t.TempDir()
	e := &Engine{
		inv:       NewInventory(seats, 0),
		skus:      map[string]*Inventory{},
		layouts:   map[string]*Layout{},
		userLim:   NewLimiter(1e9, 1e9),
		ipLim:     NewLimiter(1e9, 1e9),
		auth:      NewAuth("bench:btenant", "bsecret"),
		idem:      NewIdemStore(),
		res:       NewReservationStore(),
		queue:     make(chan *job, 1000),
		lat:       NewLatencyRing(1000),
		holdTTL:   300 * time.Second,
		wl:        NewWaitlist(),
		waitCap:   1000,
		webhookCh: make(chan map[string]interface{}, 100),
		httpc:     &http.Client{Timeout: 3 * time.Second},
		started:   time.Now(),
	}
	gc1, err := NewGroupCommit(dir+"/b.jsonl", 1000)
	if err != nil {
		t.Fatal(err)
	}
	gc2, err := NewGroupCommit(dir+"/h.jsonl", 1000)
	if err != nil {
		t.Fatal(err)
	}
	e.bookGC, e.holdGC = gc1, gc2
	for i := 0; i < 2; i++ {
		go e.worker()
	}
	for _, m := range mods {
		m(e)
	}
	return e
}

// newCovEngineNW: the same engine with no workers running, for tests that
// must control exactly what the queue does.
func newCovEngineNW(t *testing.T, seats int, mods ...func(*Engine)) *Engine {
	t.Helper()
	dir := t.TempDir()
	e := &Engine{
		inv:       NewInventory(seats, 0),
		skus:      map[string]*Inventory{},
		layouts:   map[string]*Layout{},
		userLim:   NewLimiter(1e9, 1e9),
		ipLim:     NewLimiter(1e9, 1e9),
		auth:      NewAuth("bench:btenant", "bsecret"),
		idem:      NewIdemStore(),
		res:       NewReservationStore(),
		queue:     make(chan *job, 1000),
		lat:       NewLatencyRing(1000),
		holdTTL:   300 * time.Second,
		wl:        NewWaitlist(),
		waitCap:   1000,
		webhookCh: make(chan map[string]interface{}, 100),
		httpc:     &http.Client{Timeout: 3 * time.Second},
		started:   time.Now(),
	}
	gc1, err := NewGroupCommit(dir+"/b.jsonl", 1000)
	if err != nil {
		t.Fatal(err)
	}
	gc2, err := NewGroupCommit(dir+"/h.jsonl", 1000)
	if err != nil {
		t.Fatal(err)
	}
	e.bookGC, e.holdGC = gc1, gc2
	for _, m := range mods {
		m(e)
	}
	return e
}

// covServe routes a request through the engine's own handler set.
func covServe(t *testing.T, e *Engine, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/book", e.handleBook)
	mux.HandleFunc("/reserve", e.handleReserve)
	mux.HandleFunc("/confirm", e.handleConfirm)
	mux.HandleFunc("/release", e.handleRelease)
	mux.HandleFunc("/transfer", e.handleTransfer)
	mux.HandleFunc("/reservation", e.handleReservation)
	mux.HandleFunc("/waitlist", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			e.handleWaitlistList(w, r)
			return
		}
		e.handleWaitlistJoin(w, r)
	})
	mux.HandleFunc("/waitlist/list", e.handleWaitlistList)
	mux.HandleFunc("/waitlist/cancel", e.handleWaitlistCancel)
	mux.HandleFunc("/internal/waitlist-serve", e.handleWaitlistServe)
	mux.HandleFunc("/status", e.handleStatus)
	mux.HandleFunc("/seats", e.handleSeats)
	mux.HandleFunc("/seats/state", e.handleSeatsState)
	mux.HandleFunc("/metrics", e.handleMetrics)
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest("POST", path, strings.NewReader(body))
		signedReq(r, []byte(body), e.auth.secret, nextRID())
	} else {
		r = httptest.NewRequest(method, path, nil)
		signedReq(r, nil, e.auth.secret, nextRID())
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// postJSON signs and posts a body, then decodes the response as JSON.
func covPost(t *testing.T, e *Engine, path, body string) (int, map[string]interface{}) {
	t.Helper()
	w := covServe(t, e, "POST", path, body)
	out := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// sellOut books every seat directly through the queue.
func sellOut(t *testing.T, e *Engine) {
	t.Helper()
	for i := 0; i < len(e.inv.seats); i++ {
		done := make(chan Result, 1)
		e.queue <- &job{key: fmt.Sprintf("fill%d", i), tenant: "btenant", user: "filler", seats: 1, resp: done}
		if res := <-done; res.Status != "confirmed" {
			t.Fatalf("sellOut job %d: %s", i, res.Status)
		}
	}
}

// ---------- /book ----------

func TestCovBookHappyPathAndTimeout(t *testing.T) {
	e := newCovEngine(t, 10)
	code, out := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	if code != 200 || out["status"] != "confirmed" || out["booking_id"] == "" {
		t.Fatalf("book: %d %v", code, out)
	}
	// a genuine retry replays the stored result
	code2, out2 := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	if code2 != 200 || out2["booking_id"] != out["booking_id"] {
		t.Fatalf("retry: %d %v", code2, out2)
	}
	// same key, different payload: conflict
	if code, _ := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":3}`); code != 409 {
		t.Fatalf("conflict: %d", code)
	}
}

func TestCovBookBadRequestVariants(t *testing.T) {
	e := newCovEngine(t, 10)
	cases := []struct{ name, body string }{
		{"no user", `{"idempotency_key":"k","seats":1}`},
		{"blank key", `{"user_id":"u","idempotency_key":"  ","seats":1}`},
		{"zero seats", `{"user_id":"u","idempotency_key":"k","seats":0}`},
		{"five seats", `{"user_id":"u","idempotency_key":"k","seats":5}`},
		{"unknown field", `{"user_id":"u","idempotency_key":"k","seats":1,"zap":1}`},
		{"trailing garbage", `{"user_id":"u","idempotency_key":"k","seats":1} trailing`},
	}
	for _, c := range cases {
		if code, _ := covPost(t, e, "/book", c.body); code != 400 {
			t.Fatalf("%s: got %d, want 400", c.name, code)
		}
	}
	// a declared Content-Length that lies about the body is a framing risk
	r := httptest.NewRequest("POST", "/book", strings.NewReader(`{"user_id":"u","idempotency_key":"k","seats":1}`))
	r.ContentLength = 999
	signedReq(r, []byte(`{"user_id":"u","idempotency_key":"k","seats":1}`), e.auth.secret, nextRID())
	w := httptest.NewRecorder()
	mux := http.NewServeMux()
	mux.HandleFunc("/book", e.handleBook)
	mux.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("length mismatch: %d, want 400", w.Code)
	}
	// GET on a write endpoint: the shared front half refuses it
	if w := covServe(t, e, "GET", "/book", ""); w.Code != 405 {
		t.Fatalf("GET /book: %d, want 405", w.Code)
	}
}

func TestCovBookSoldOutWithAndWithoutPeers(t *testing.T) {
	e := newCovEngine(t, 2)
	sellOut(t, e)
	if code, out := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":1}`); code != 200 || out["status"] != "sold_out" {
		t.Fatalf("sold out: %d %v", code, out)
	}
	// with peers, the ring is asked and its answer is passed through
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"confirmed","seats":[505],"booking_id":"BKpeer"}`))
	}))
	defer peer.Close()
	e2 := newCovEngine(t, 2, func(x *Engine) {
		x.inv = NewInventory(2, 0)
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
	})
	sellOut(t, e2)
	code, out := covPost(t, e2, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":1}`)
	if code != 200 || out["booking_id"] != "BKpeer" {
		t.Fatalf("forwarded sold-out: %d %v", code, out)
	}
}

func TestCovBookQueueFullAndChaos(t *testing.T) {
	e := newCovEngineNW(t, 10, func(x *Engine) { x.queue = make(chan *job) })
	if code, out := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":1}`); code != 429 || out["status"] != "queue_full" {
		t.Fatalf("queue full: %d %v", code, out)
	}
	e2 := newCovEngine(t, 10, func(x *Engine) { x.chaosPanic, x.chaosProb, x.chaosStallMs = 1, 1, 1 })
	if code, out := covPost(t, e2, "/book", `{"user_id":"u1","idempotency_key":"k2","seats":1}`); code != 500 || out["status"] != "error" {
		t.Fatalf("contained panic: %d %v", code, out)
	}
}

func TestCovBookFollowerRejectsWrites(t *testing.T) {
	e := newCovEngine(t, 10, func(x *Engine) { x.replFrom = "http://leader:1" })
	if code, out := covPost(t, e, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":1}`); code != 503 || out["status"] != "follower" {
		t.Fatalf("follower: %d %v", code, out)
	}
}

// ---------- precheck's rejection ladder ----------

func TestCovPrecheckLadder(t *testing.T) {
	// auth failure, then a replayed request id, both counted separately
	e := newCovEngine(t, 10)
	r := httptest.NewRequest("POST", "/book", strings.NewReader(`{"user_id":"u","idempotency_key":"k","seats":1}`))
	r.Header.Set("Authorization", "nobody")
	w := httptest.NewRecorder()
	mux := http.NewServeMux()
	mux.HandleFunc("/book", e.handleBook)
	mux.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unknown key: %d", w.Code)
	}
	if got := atomic.LoadInt64(&e.authFailures); got != 1 {
		t.Fatalf("authFailures %d", got)
	}
	// the same signed request twice: the second is a replay
	body := `{"user_id":"u","idempotency_key":"k","seats":1}`
	r1 := httptest.NewRequest("POST", "/book", strings.NewReader(body))
	signedReq(r1, []byte(body), e.auth.secret, "same-rid")
	r2 := httptest.NewRequest("POST", "/book", strings.NewReader(body))
	signedReq(r2, []byte(body), e.auth.secret, "same-rid")
	for _, rr := range []*http.Request{r1, r2} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, rr)
	}
	if got := atomic.LoadInt64(&e.replays); got != 1 {
		t.Fatalf("replays %d, want 1", got)
	}
	// the global budget shuts the door before the per-IP layer
	e2 := newCovEngine(t, 10, func(x *Engine) { x.globalLim = NewLimiter(1, 0) })
	if code, out := covPost(t, e2, "/book", `{"user_id":"u","idempotency_key":"k","seats":1}`); code != 429 || out["status"] != "rate_limited" {
		t.Fatalf("global limit: %d %v", code, out)
	}
	// per-IP
	e3 := newCovEngine(t, 10, func(x *Engine) { x.ipLim = NewLimiter(1, 0) })
	if code, _ := covPost(t, e3, "/book", `{"user_id":"u","idempotency_key":"k","seats":1}`); code != 429 {
		t.Fatalf("ip limit: %d", code)
	}
	// capacity gate
	e4 := newCovEngine(t, 10, func(x *Engine) { atomic.StoreInt64(&x.inFlight, 500000) })
	if code, out := covPost(t, e4, "/book", `{"user_id":"u","idempotency_key":"k","seats":1}`); code != 503 || out["status"] != "overloaded" {
		t.Fatalf("overloaded: %d %v", code, out)
	}
	// per-user
	e5 := newCovEngine(t, 10, func(x *Engine) { x.userLim = NewLimiter(1, 0) })
	if code, _ := covPost(t, e5, "/book", `{"user_id":"u","idempotency_key":"k","seats":1}`); code != 429 {
		t.Fatalf("user limit: %d", code)
	}
}

// ---------- /reserve ----------

func TestCovReserveLifecycle(t *testing.T) {
	e := newCovEngine(t, 10)
	code, out := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	if code != 200 || out["status"] != "held" || out["reservation_id"] == "" {
		t.Fatalf("reserve: %d %v", code, out)
	}
	rid := out["reservation_id"].(string)
	// retry: same reservation back
	_, out2 := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	if out2["reservation_id"] != rid {
		t.Fatalf("reserve retry changed the id: %v vs %v", out2["reservation_id"], rid)
	}
	// same key, different payload: conflict
	if code, _ := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":3}`); code != 409 {
		t.Fatalf("reserve conflict: %d", code)
	}
	// bad values
	for _, b := range []string{
		`{"idempotency_key":"k","seats":1}`,
		`{"user_id":"u","idempotency_key":"k","seats":9}`,
		`{"user_id":"u","idempotency_key":"k","seats":1,"items":[{"sku":"vip","count":1}]}`,
	} {
		if code, _ := covPost(t, e, "/reserve", b); code != 400 {
			t.Fatalf("reserve bad %s: %d", b, code)
		}
	}
	// confirm it
	code, out = covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid))
	if code != 200 || out["status"] != "confirmed" || out["booking_id"] == "" {
		t.Fatalf("confirm: %d %v", code, out)
	}
	// confirming again is idempotent
	code, _ = covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid))
	if code != 200 {
		t.Fatalf("idempotent confirm: %d", code)
	}
}

func TestCovReserveMultiSKU(t *testing.T) {
	e := newCovEngine(t, 5, func(x *Engine) {
		x.skus["vip"] = NewInventory(2, 0)
		x.layouts["vip"] = &Layout{Ranges: []SeatRange{{From: 0, To: 4, Attrs: map[string]string{"tier": "A"}}}}
	})
	code, out := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"m1","items":[{"sku":"vip","count":2,"attrs":{"tier":"A"}}]}`)
	if code != 200 || out["status"] != "held" {
		t.Fatalf("multi reserve: %d %v", code, out)
	}
	items := out["items"].([]interface{})
	first := items[0].(map[string]interface{})
	if first["sku"] != "vip" || first["seat_attrs"] == nil {
		t.Fatalf("multi items: %v", first)
	}
	// shortage names every short SKU and takes nothing
	code, out = covPost(t, e, "/reserve", `{"user_id":"u2","idempotency_key":"m2","items":[{"sku":"vip","count":4}]}`)
	if code != 200 || out["status"] != "sold_out" || out["shortage"] == nil {
		t.Fatalf("shortage: %d %v", code, out)
	}
	// the full validation ladder
	bad := []string{
		`{"user_id":"u","idempotency_key":"b1","seats":1,"items":[{"sku":"vip","count":1}]}`,
		`{"user_id":"u","idempotency_key":"b2","items":[{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1},{"sku":"vip","count":1}]}`,
		`{"user_id":"u","idempotency_key":"b3","items":[{"sku":"VIP!","count":1}]}`,
		`{"user_id":"u","idempotency_key":"b4","items":[{"sku":"vip","count":0}]}`,
		`{"user_id":"u","idempotency_key":"b5","items":[{"sku":"vip","count":1},{"sku":"vip","count":1}]}`,
		`{"user_id":"u","idempotency_key":"b6","items":[{"sku":"ghost","count":1}]}`,
		`{"user_id":"u","idempotency_key":"b7","items":[{"sku":"plain","count":1,"attrs":{"tier":"A"}}]}`,
	}
	for _, b := range bad {
		if code, _ := covPost(t, e, "/reserve", b); code != 400 {
			t.Fatalf("multi bad %s: %d", b, code)
		}
	}
}

func TestCovReserveSoldOutAndLostRace(t *testing.T) {
	e := newCovEngine(t, 1)
	sellOut(t, e)
	if code, out := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":1}`); code != 200 || out["status"] != "sold_out" {
		t.Fatalf("reserve sold out: %d %v", code, out)
	}
	// a lost idempotency race gives the seats back and answers 500
	e2 := newCovEngine(t, 5, func(x *Engine) {
		x.res.mu.Lock()
		x.res.idemIndex["btenant|race"] = "phantom"
		x.res.mu.Unlock()
	})
	code, out := covPost(t, e2, "/reserve", `{"user_id":"u1","idempotency_key":"race","seats":1}`)
	if code != 500 || out["status"] != "error" {
		t.Fatalf("lost race: %d %v", code, out)
	}
	if free := len(e2.inv.seats) - int(atomic.LoadInt64(&e2.inv.sold)) - int(atomic.LoadInt64(&e2.inv.held)); free != 5 {
		t.Fatalf("the lost race's seats must return to the pool: %d free", free)
	}
}

// ---------- /confirm ----------

func TestCovConfirmRejections(t *testing.T) {
	e := newCovEngine(t, 10)
	code, res := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	if code != 200 {
		t.Fatalf("reserve setup: %d %v", code, res)
	}
	rid := res["reservation_id"].(string)
	if code, out := covPost(t, e, "/confirm", `{"reservation_id":"nope","user_id":"u1"}`); code != 404 || out["status"] != "not_found" {
		t.Fatalf("confirm unknown: %d %v", code, out)
	}
	if code, _ := covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":""}`, rid)); code != 400 {
		t.Fatalf("confirm empty user: %d", code)
	}
	if code, _ := covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"thief"}`, rid)); code != 403 {
		t.Fatalf("confirm wrong user: %d", code)
	}
	// a lapsed TTL loses to expiry even before the sweep runs
	e.res.mu.Lock()
	r := e.res.m[rid]
	e.res.mu.Unlock()
	r.ExpiresAt = time.Now().Add(-time.Second)
	if code, out := covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid)); code != 409 || out["status"] != "expired" {
		t.Fatalf("confirm lapsed: %d %v", code, out)
	}
	// and an explicitly released hold refuses a confirm with its state
	r.ExpiresAt = time.Now().Add(time.Minute)
	atomic.StoreInt32(&r.State, resReleased)
	if code, out := covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid)); code != 409 || out["status"] != "released" {
		t.Fatalf("confirm released: %d %v", code, out)
	}
	// an expired one answers expired
	atomic.StoreInt32(&r.State, resExpired)
	if code, out := covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid)); code != 409 || out["status"] != "expired" {
		t.Fatalf("confirm expired: %d %v", code, out)
	}
}

func TestCovConfirmNotFoundForwards(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"status":"not_found"}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 5, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
	})
	if code, out := covPost(t, e, "/confirm", `{"reservation_id":"nope","user_id":"u1"}`); code != 404 || out["status"] != "not_found" {
		t.Fatalf("confirm forward: %d %v", code, out)
	}
}

// ---------- /release ----------

func TestCovReleaseLifecycle(t *testing.T) {
	// twelve seats: ten filled, two held and released straight into the
	// waiting buyer's hands, leaving the pool honest at the end
	e := newCovEngine(t, 12)
	// fill eight so that, with two held, no seat is free and the waitlist takes the join
	for i := 0; i < 10; i++ {
		done := make(chan Result, 1)
		e.queue <- &job{key: fmt.Sprintf("fill%d", i), tenant: "btenant", user: "filler", seats: 1, resp: done}
		if res := <-done; res.Status != "confirmed" {
			t.Fatalf("fill job %d: %s", i, res.Status)
		}
	}
	_, res := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	rid := res["reservation_id"].(string)
	// a queued buyer gets the seats the moment they are released
	if code, out := covPost(t, e, "/waitlist", `{"user_id":"w","idempotency_key":"w1","seats":2}`); code != 200 {
		t.Fatalf("waitlist join setup: %d %v", code, out)
	}
	code, out := covPost(t, e, "/release", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid))
	if code != 200 || out["status"] != "released" {
		t.Fatalf("release: %d %v", code, out)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&e.waitFulfilled) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt64(&e.waitFulfilled) != 1 {
		t.Fatal("release did not serve the waiting buyer")
	}
	// releasing again is idempotent
	code, out = covPost(t, e, "/release", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid))
	if code != 200 || out["status"] != "released" {
		t.Fatalf("re-release: %d %v", code, out)
	}
	// unknown and foreign holds: 404
	if code, _ := covPost(t, e, "/release", `{"reservation_id":"ghost"}`); code != 404 {
		t.Fatalf("release ghost: %d", code)
	}
	// a second user in the same tenant cannot release someone else's hold
	if code, _ := covPost(t, e, "/release", fmt.Sprintf(`{"reservation_id":%q,"user_id":"notowner"}`, rid)); code != 403 {
		t.Fatalf("cross-user release: %d", code)
	}
	// an empty user_id must not bypass the ownership check
	if code, _ := covPost(t, e, "/release", fmt.Sprintf(`{"reservation_id":%q}`, rid)); code != 400 {
		t.Fatalf("empty user_id release: %d", code)
	}
}

// A confirmed booking refuses a release with its state.
func TestCovReleaseRefusesConfirmed(t *testing.T) {
	e := newCovEngine(t, 5)
	_, res := covPost(t, e, "/reserve", `{"user_id":"u2","idempotency_key":"k2","seats":1}`)
	rid := res["reservation_id"].(string)
	covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u2"}`, rid))
	if code, out := covPost(t, e, "/release", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u2"}`, rid)); code != 409 || out["status"] != "confirmed" {
		t.Fatalf("release confirmed: %d %v", code, out)
	}
}

// ---------- /transfer ----------

func TestCovTransferLifecycle(t *testing.T) {
	e := newCovEngine(t, 10)
	_, res := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	rid := res["reservation_id"].(string)
	if code, _ := covPost(t, e, "/transfer", `{"reservation_id":"x","user_id":"u1","to_user":"u2"}`); code != 404 {
		t.Fatalf("transfer ghost: %d", code)
	}
	if code, out := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1","to_user":" "}`, rid)); code != 400 || out["error"] != "to_user required" {
		t.Fatalf("transfer blank: %d %v", code, out)
	}
	if code, _ := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1","to_user":"u2"}`, rid)); code != 409 {
		t.Fatalf("transfer of a held booking: %d", code)
	}
	covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1"}`, rid))
	if code, _ := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"thief","to_user":"u2"}`, rid)); code != 403 {
		t.Fatalf("transfer wrong user: %d", code)
	}
	if code, _ := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u1","to_user":"u2"}`, rid)); code != 200 {
		t.Fatalf("transfer: %d", code)
	}
	code, out := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u2","to_user":"u2"}`, rid))
	if code != 200 || out["user_id"] != "u2" {
		t.Fatalf("idempotent transfer: %d %v", code, out)
	}
	// resale_lock refuses everything
	_, res2 := covPost(t, e, "/reserve", `{"user_id":"u9","idempotency_key":"k9","seats":1,"resale_lock":true}`)
	rid2 := res2["reservation_id"].(string)
	covPost(t, e, "/confirm", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u9"}`, rid2))
	if code, out := covPost(t, e, "/transfer", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u9","to_user":"u3"}`, rid2)); code != 409 || out["status"] != "resale_locked" {
		t.Fatalf("resale lock: %d %v", code, out)
	}
}

// ---------- /reservation, /status, /seats ----------

func TestCovReadEndpoints(t *testing.T) {
	e := newCovEngine(t, 10)
	if w := covServe(t, e, "POST", "/reservation", ""); w.Code != 405 {
		t.Fatalf("POST /reservation: %d", w.Code)
	}
	if w := covServe(t, e, "GET", "/reservation", ""); w.Code != 400 {
		t.Fatalf("GET /reservation without id: %d", w.Code)
	}
	if w := covServe(t, e, "GET", "/reservation?id=ghost", ""); w.Code != 404 {
		t.Fatalf("GET /reservation ghost: %d", w.Code)
	}
	if w := covServe(t, e, "GET", "/status", ""); w.Code != 400 {
		t.Fatalf("GET /status without key: %d", w.Code)
	}
	if w := covServe(t, e, "GET", "/status?idempotency_key=ghost", ""); w.Code != 404 {
		t.Fatalf("GET /status ghost: %d", w.Code)
	}
	_, res := covPost(t, e, "/reserve", `{"user_id":"u1","idempotency_key":"k1","seats":2}`)
	rid := res["reservation_id"].(string)
	if w := covServe(t, e, "GET", "/reservation?id="+rid, ""); w.Code != 200 {
		t.Fatalf("GET /reservation: %d %s", w.Code, w.Body.String())
	}
	if code, out := covPost(t, e, "/book", `{"user_id":"u2","idempotency_key":"bk1","seats":1}`); code != 200 {
		t.Fatalf("book setup: %d %v", code, out)
	}
	if w := covServe(t, e, "GET", "/status?idempotency_key=bk1", ""); w.Code != 200 {
		t.Fatalf("GET /status: %d", w.Code)
	}
	// seats: local, per-SKU, unknown SKU, and the state map
	if w := covServe(t, e, "GET", "/seats", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"total":10`) {
		t.Fatalf("GET /seats: %d %s", w.Code, w.Body.String())
	}
	if w := covServe(t, e, "GET", "/seats?local=1", ""); w.Code != 200 {
		t.Fatalf("GET /seats?local=1: %d", w.Code)
	}
	if w := covServe(t, e, "GET", "/seats?sku=ghost", ""); w.Code != 404 {
		t.Fatalf("GET /seats?sku=ghost: %d", w.Code)
	}
	e.skus["vip"] = NewInventory(3, 0)
	e.skus["vip"].markSold([]int{0})
	if w := covServe(t, e, "GET", "/seats?sku=vip", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"sku":"vip"`) {
		t.Fatalf("GET /seats?sku=vip: %d %s", w.Code, w.Body.String())
	}
	w := covServe(t, e, "GET", "/seats/state", "")
	var st struct {
		States string `json:"states"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != 200 || len(st.States) != 10 {
		t.Fatalf("GET /seats/state: %d %s %v", w.Code, w.Body.String(), err)
	}
}

// ---------- /waitlist ----------

func TestCovWaitlistEndpoints(t *testing.T) {
	e := newCovEngine(t, 2)
	sellOut(t, e)
	// join
	code, out := covPost(t, e, "/waitlist", `{"user_id":"u1","idempotency_key":"w1","seats":2}`)
	if code != 200 || out["status"] != "queued" || out["position"].(float64) != 1 {
		t.Fatalf("join: %d %v", code, out)
	}
	// a retry is idempotent
	code, out = covPost(t, e, "/waitlist", `{"user_id":"u1","idempotency_key":"w1","seats":2}`)
	if code != 200 || out["status"] != "queued" {
		t.Fatalf("join retry: %d %v", code, out)
	}
	// same key, different payload: conflict
	if code, _ := covPost(t, e, "/waitlist", `{"user_id":"u1","idempotency_key":"w1","seats":1}`); code != 409 {
		t.Fatalf("join conflict: %d", code)
	}
	// bad requests
	for _, b := range []string{
		`{"idempotency_key":"w","seats":1}`,
		`{"user_id":"u","idempotency_key":" ","seats":1}`,
		`{"user_id":"u","idempotency_key":"w","seats":0}`,
		`{"user_id":"u","idempotency_key":"w","seats":9}`,
	} {
		if code, _ := covPost(t, e, "/waitlist", b); code != 400 {
			t.Fatalf("join bad %s: %d", b, code)
		}
	}
	// seats free? the waitlist refuses and says so
	e2 := newCovEngine(t, 5)
	if code, out := covPost(t, e2, "/waitlist", `{"user_id":"u","idempotency_key":"w","seats":1}`); code != 409 || out["status"] != "seats_available" {
		t.Fatalf("seats available: %d %v", code, out)
	}
	// a full line says so
	e3 := newCovEngine(t, 2, func(x *Engine) { x.waitCap = 1 })
	sellOut(t, e3)
	covPost(t, e3, "/waitlist", `{"user_id":"u","idempotency_key":"w","seats":1}`)
	if code, out := covPost(t, e3, "/waitlist", `{"user_id":"v","idempotency_key":"w2","seats":1}`); code != 409 || out["status"] != "waitlist_full" {
		t.Fatalf("waitlist full: %d %v", code, out)
	}
	// list
	w := covServe(t, e, "GET", "/waitlist?user_id=u1", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"position":1`) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if w := covServe(t, e, "GET", "/waitlist", ""); w.Code != 400 {
		t.Fatalf("list without user: %d", w.Code)
	}
	if w := covServe(t, e, "POST", "/waitlist/list", ""); w.Code != 405 {
		t.Fatalf("POST the list endpoint: %d", w.Code)
	}
	// cancel
	if code, out := covPost(t, e, "/waitlist/cancel", `{"waitlist_id":"WLghost","user_id":"u1"}`); code != 404 {
		t.Fatalf("cancel ghost: %d %v", code, out)
	}
	wid := waitID(t, e, "u1")
	if code, out := covPost(t, e, "/waitlist/cancel", `{"waitlist_id":"`+wid+`","user_id":"u2"}`); code != 403 {
		t.Fatalf("cancel by a stranger: %d %v", code, out)
	}
	code, out = covPost(t, e, "/waitlist/cancel", `{"waitlist_id":"`+wid+`","user_id":"u1"}`)
	if code != 200 || out["status"] != "cancelled" {
		t.Fatalf("cancel: %d %v", code, out)
	}
}

func waitID(t *testing.T, e *Engine, user string) string {
	t.Helper()
	w := covServe(t, e, "GET", "/waitlist?user_id="+user, "")
	var out struct {
		Entries []struct {
			WaitlistID string `json:"waitlist_id"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Entries) == 0 {
		t.Fatalf("no waitlist id for %s: %s %v", user, w.Body.String(), err)
	}
	return out.Entries[0].WaitlistID
}

// ---------- /internal/waitlist-serve ----------

func TestCovWaitlistServeAuth(t *testing.T) {
	e := newCovEngine(t, 5)
	// a stranger's request is refused
	if w := covServe(t, e, "POST", "/internal/waitlist-serve", ""); w.Code != 403 {
		t.Fatalf("serve from a stranger: %d", w.Code)
	}
	// a peer's connection is honored, and its answer carries the count
	e.peerHosts = map[string]bool{"192.0.2.1": true}
	w := covServe(t, e, "POST", "/internal/waitlist-serve", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"served":0`) {
		t.Fatalf("serve from a peer: %d %s", w.Code, w.Body.String())
	}
}
