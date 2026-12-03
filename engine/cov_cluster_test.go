package main

// Cluster behavior under test: shard routing, the peer ring, replication
// failover, tracing, and the build-tag stubs. These pin the promises the
// README makes about multi-node operation.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- shard routing ----------

func TestCovShardOfIsStable(t *testing.T) {
	if ShardOf("default", 1) != 0 {
		t.Fatal("a single shard takes every event")
	}
	for _, ev := range []string{"a", "concert-mumbai", "event.9", "x:y:z"} {
		first := ShardOf(ev, 4)
		if first < 0 || first > 3 {
			t.Fatalf("ShardOf(%q) out of range: %d", ev, first)
		}
		if ShardOf(ev, 4) != first {
			t.Fatalf("ShardOf(%q) is not stable", ev)
		}
	}
}

func newShard(t *testing.T, seats int) *Engine {
	t.Helper()
	return newCovEngine(t, seats)
}

func TestCovShardRoutesByEvent(t *testing.T) {
	a, b := newShard(t, 50), newShard(t, 50)
	sr := NewShardRouter([]*Engine{a, b})
	mux := http.NewServeMux()
	mux.HandleFunc("/book", sr.route((*Engine).handleBook, true))
	// the same event always lands on the same shard
	target := ShardOf("ev1", 2)
	code, out := covPostShard(t, sr, mux, "/book", `{"user_id":"u1","idempotency_key":"k1","seats":2,"event_id":"ev1"}`)
	if code != 200 || out["status"] != "confirmed" {
		t.Fatalf("book via shard router: %d %v", code, out)
	}
	if ShardOf("ev1", 2) != target {
		t.Fatal("the routing moved between calls")
	}
	if got := atomic.LoadInt64(&sr.shards[target].received); got != 1 {
		t.Fatalf("the booking landed on shard %d (received=%d), want shard %d", atomic.LoadInt64(&sr.shards[1-target].received), got, target)
	}
}

// covPostShard posts a signed request through the given mux.
func covPostShard(t *testing.T, sr *ShardRouter, mux *http.ServeMux, path, body string) (int, map[string]interface{}) {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	signedReq(r, []byte(body), sr.shards[0].auth.secret, nextRID())
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	out := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestCovShardScanFindsTheOwner(t *testing.T) {
	a, b := newShard(t, 50), newShard(t, 50)
	sr := NewShardRouter([]*Engine{a, b})
	// a reservation lives on shard b; a scan must find it there
	b.res.put(&Reservation{ID: "RSV00000099", Tenant: "btenant", User: "u9", Seats: []int{0}, State: resHeld}, "")
	mux := http.NewServeMux()
	mux.HandleFunc("/reservation", sr.scan((*Engine).handleReservation, false))
	w := covGetShard(t, sr, mux, "/reservation?id=RSV00000099")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "RSV00000099") {
		t.Fatalf("scan found nothing: %d %s", w.Code, w.Body.String())
	}
	// no shard holds it: not_found, from the router, not a shard
	w = covGetShard(t, sr, mux, "/reservation?id=RSV00000000")
	if w.Code != 404 {
		t.Fatalf("scan miss: %d", w.Code)
	}
	// a malformed event key is a bad_request before any shard is touched
	if w := covGetShard(t, sr, mux, "/reservation?event=bad%21key"); w.Code != 400 {
		t.Fatalf("bad event key: %d", w.Code)
	}
}

func covGetShard(t *testing.T, sr *ShardRouter, mux *http.ServeMux, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	signedReq(r, nil, sr.shards[0].auth.secret, nextRID())
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestCovShardScanFromBodyAndSingleShard(t *testing.T) {
	one, other := newShard(t, 50), newShard(t, 50)
	sr := NewShardRouter([]*Engine{one, other})
	// one shard holds the reservation; a scan with no event in the body
	// probes every shard and replays the first non-404 answer
	one.res.put(&Reservation{ID: "RSV00000042", Tenant: "btenant", User: "u4", Seats: []int{0}, State: resHeld}, "")
	mux := http.NewServeMux()
	mux.HandleFunc("/release", sr.scan((*Engine).handleRelease, true))
	code, out := covPostShard(t, sr, mux, "/release", `{"reservation_id":"RSV00000042"}`)
	if code != 200 || out["status"] != "released" {
		t.Fatalf("release through scan: %d %v", code, out)
	}
	// a body event_id that is malformed is refused up front
	if code, _ := covPostShard(t, sr, mux, "/release", `{"event_id":"bad!"}`); code != 400 {
		t.Fatalf("malformed body event: %d", code)
	}
	// a single shard passes the request through unchanged, body intact
	only := newShard(t, 50)
	only.res.put(&Reservation{ID: "RSV00000043", Tenant: "btenant", User: "u5", Seats: []int{0}, State: resHeld}, "")
	sr1 := NewShardRouter([]*Engine{only})
	mux1 := http.NewServeMux()
	mux1.HandleFunc("/release", sr1.scan((*Engine).handleRelease, true))
	code, out = covPostShard(t, sr1, mux1, "/release", `{"reservation_id":"RSV00000043"}`)
	if code != 200 || out["status"] != "released" {
		t.Fatalf("single-shard release through scan: %d %v", code, out)
	}
}

func TestCovShardWaitlistRouter(t *testing.T) {
	a, b := newShard(t, 2), newShard(t, 2)
	for _, s := range []*Engine{a, b} {
		// sell both shards out so the joins queue instead of refusing
		atomic.StoreInt32(&s.inv.seats[0], seatSold)
		atomic.StoreInt32(&s.inv.seats[1], seatSold)
		atomic.StoreInt64(&s.inv.sold, 2)
	}
	sr := NewShardRouter([]*Engine{a, b})
	mux := http.NewServeMux()
	mux.HandleFunc("/waitlist", sr.handleWaitlist)
	code, out := covPostShard(t, sr, mux, "/waitlist", `{"user_id":"u1","idempotency_key":"w1","seats":1,"event_id":"e1"}`)
	if code != 200 || out["status"] != "queued" {
		t.Fatalf("routed join: %d %v", code, out)
	}
	code, out = covPostShard(t, sr, mux, "/waitlist", `{"user_id":"u2","idempotency_key":"w2","seats":1,"event_id":"e2"}`)
	if code != 200 || out["status"] != "queued" {
		t.Fatalf("second routed join: %d %v", code, out)
	}
	// the list spans every shard, so both entries answer one caller
	w := covGetShard(t, sr, mux, "/waitlist?user_id=u1")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"entries":[`) {
		t.Fatalf("cross-shard list for u1: %d %s", w.Code, w.Body.String())
	}
	// and a bad body event on the join path is refused before any shard runs
	r := httptest.NewRequest("POST", "/waitlist", strings.NewReader(`{"user_id":"u","idempotency_key":"w","seats":1,"event_id":"no good"}`))
	signedReq(r, []byte(`{"user_id":"u","idempotency_key":"w","seats":1,"event_id":"no good"}`), sr.shards[0].auth.secret, nextRID())
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, r)
	if w2.Code != 400 {
		t.Fatalf("malformed join event: %d", w2.Code)
	}
}

func TestCovShardMetricsSum(t *testing.T) {
	a, b := newShard(t, 50), newShard(t, 50)
	atomic.StoreInt64(&a.received, 3)
	atomic.StoreInt64(&b.received, 4)
	sr := NewShardRouter([]*Engine{a, b})
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", sr.handleMetrics)
	w := covGetShard(t, sr, mux, "/metrics")
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("shard metrics: %d %v", w.Code, err)
	}
	if int(out["received"].(float64)) != 7 || int(out["shards"].(float64)) != 2 || out["role"] != "leader" {
		t.Fatalf("summed metrics: %v", out)
	}
	if _, ok := out["shard_metrics"].([]interface{}); !ok {
		t.Fatal("the per-shard breakdown is missing")
	}
}

// ---------- the peer ring ----------

func TestCovProbePeersForServeWalksTheRing(t *testing.T) {
	var hitsA, hitsB int64
	var seenByB string
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hitsA, 1)
		w.Write([]byte(`{"served":0}`))
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hitsB, 1)
		seenByB = r.Header.Get("X-Kavach-Forwarded-By")
		w.Write([]byte(`{"served":0}`))
	}))
	defer b.Close()
	e := newCovEngine(t, 10, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(a.URL, "http://"), strings.TrimPrefix(b.URL, "http://")}
		x.selfIdx = 0
		x.wlShared = true
	})
	e.wl.join("btenant", "wk", "wu", 1, 10, "")
	e.probePeersForServe("") // walks node1 then node2
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (atomic.LoadInt64(&hitsA) < 1 || atomic.LoadInt64(&hitsB) < 1) {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt64(&hitsA) != 1 || atomic.LoadInt64(&hitsB) != 1 {
		t.Fatalf("ring walk: node1 %d node2 %d hits", atomic.LoadInt64(&hitsA), atomic.LoadInt64(&hitsB))
	}
	if seenByB != "node0" {
		t.Fatalf("forwarded-by on the probe: %q", seenByB)
	}
	// a second release whose ring was already walked never re-asks node1
	e.probePeersForServe("node1,node0")
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(&hitsB) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt64(&hitsA) != 1 {
		t.Fatal("a node already asked was asked again")
	}
}

func TestCovWaitlistServeFromPeerServesAndForwards(t *testing.T) {
	var forwarded int64
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&forwarded, 1)
		w.Write([]byte(`{"served":0}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 10, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
		x.wlShared = true
		x.peerHosts = map[string]bool{"192.0.2.1": true}
	})
	// one free seat and one queued buyer: the peer's nudge serves them here
	atomic.StoreInt32(&e.inv.seats[0], seatSold)
	atomic.StoreInt32(&e.inv.seats[1], seatSold)
	atomic.StoreInt64(&e.inv.sold, 2)
	if _, err := e.wl.join("btenant", "wk", "wu", 1, 10, ""); err != nil {
		t.Fatalf("join: %v", err)
	}
	r := httptest.NewRequest("POST", "/internal/waitlist-serve", nil)
	r.RemoteAddr = "192.0.2.1:5000"
	w := httptest.NewRecorder()
	e.handleWaitlistServe(w, r)
	if w.Code != 200 {
		t.Fatalf("serve: %d", w.Code)
	}
	var out struct {
		Served int `json:"served"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Served != 1 || atomic.LoadInt64(&e.waitFulfilled) != 1 {
		t.Fatalf("the peer's ask must serve the local front: %+v", out)
	}
	// with nothing to serve locally, the ask moves on down the ring
	e2 := newCovEngine(t, 10, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
		x.wlShared = true
		x.peerHosts = map[string]bool{"192.0.2.1": true}
	})
	// nothing free here: every seat is sold, so the ask must move on
	for i := range e2.inv.seats {
		atomic.StoreInt32(&e2.inv.seats[i], seatSold)
	}
	atomic.StoreInt64(&e2.inv.sold, 10)
	if _, err := e2.wl.join("btenant", "wk", "wu", 5, 10, ""); err != nil {
		t.Fatalf("join: %v", err)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/internal/waitlist-serve", nil)
	r.RemoteAddr = "192.0.2.1:5000"
	e2.handleWaitlistServe(w, r)
	if w.Code != 200 {
		t.Fatalf("serve: %d", w.Code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(&forwarded) < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt64(&forwarded) < 1 {
		t.Fatal("the ask was not passed on when no seat was free")
	}
}

func TestCovSeatsClusterView(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"total":5,"sold":2,"held":0,"free":3}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 4, func(x *Engine) {
		x.peers = []string{"self:1", strings.TrimPrefix(peer.URL, "http://")}
		x.selfIdx = 0
	})
	atomic.StoreInt32(&e.inv.seats[0], seatSold)
	atomic.StoreInt64(&e.inv.sold, 1)
	w := covServe(t, e, "GET", "/seats", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cluster":true`) || !strings.Contains(w.Body.String(), `"total":9`) {
		t.Fatalf("cluster seats: %d %s", w.Code, w.Body.String())
	}
	// a dead peer drops out of the sum instead of failing the view
	e2 := newCovEngine(t, 4, func(x *Engine) {
		x.peers = []string{"self:1", "127.0.0.1:1"}
		x.selfIdx = 0
	})
	w = covServe(t, e2, "GET", "/seats", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":4`) {
		t.Fatalf("cluster seats with a dead peer: %d %s", w.Code, w.Body.String())
	}
}

// ---------- replication failover ----------

func TestCovHandlePromote(t *testing.T) {
	// no replication secret: the endpoint does not exist here
	plain := newCovEngine(t, 5)
	if w := covServe(t, plain, "POST", "/internal/promote", ""); w.Code != 404 {
		t.Fatalf("promote without replication: %d", w.Code)
	}
	e := newCovEngine(t, 5, func(x *Engine) {
		x.replKey = "replkey"
		x.replSecret = []byte("replsecret")
		x.replFrom = "http://leader:1"
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/promote", e.handlePromote)
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/internal/promote", nil)
		for k, v := range signReplicationRequest("replkey", e.replSecret, "POST", "/internal/promote") {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := call(); w.Code != 200 || !strings.Contains(w.Body.String(), "promoted") {
		t.Fatalf("promote: %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(&e.replPromoted) != 1 || atomic.LoadInt32(&e.replConnected) != 0 {
		t.Fatal("promotion must stop the follower tail")
	}
	// promoting again is safe and idempotent
	if w := call(); w.Code != 200 {
		t.Fatalf("second promote: %d", w.Code)
	}
	// a bad signature is refused
	r := httptest.NewRequest("POST", "/internal/promote", nil)
	r.Header.Set("Authorization", "Bearer replkey")
	r.Header.Set("X-Kavach-Timestamp", fmt.Sprintf("%d", time.Now().Unix()))
	r.Header.Set("X-Kavach-Request-Id", "bad")
	r.Header.Set("X-Kavach-Signature", "deadbeef")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("bad promote signature: %d", w.Code)
	}
	// a leader that is asked to promote says so with a conflict
	e2 := newCovEngine(t, 5, func(x *Engine) {
		x.replKey = "replkey"
		x.replSecret = []byte("replsecret")
	})
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/internal/promote", e2.handlePromote)
	r = httptest.NewRequest("POST", "/internal/promote", nil)
	for k, v := range signReplicationRequest("replkey", e2.replSecret, "POST", "/internal/promote") {
		r.Header.Set(k, v)
	}
	w = httptest.NewRecorder()
	mux2.ServeHTTP(w, r)
	if w.Code != 409 {
		t.Fatalf("promote a leader: %d", w.Code)
	}
}

// ---------- tracing ----------

func TestCovTracing(t *testing.T) {
	shutdown, err := setupTracing("", 1)
	if shutdown != nil || err != nil {
		t.Fatalf("tracing off by default: %v %v", shutdown != nil, err)
	}
	shutdown, err = setupTracing("localhost:4318", 1)
	if err != nil || shutdown == nil {
		t.Fatalf("tracing setup: present=%v err=%v", shutdown != nil, err)
	}
	_ = shutdown(context.Background())
	// an out-of-range ratio clamps to 1 rather than failing
	if _, err := setupTracing("localhost:4318", 5); err != nil {
		t.Fatalf("ratio clamp: %v", err)
	}
	// the middleware is a pass-through when tracing is off
	e := newCovEngine(t, 5)
	var ran bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ran = true })
	e.tracingMiddleware(next).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/seats", nil))
	if !ran {
		t.Fatal("tracing off must leave the handler untouched")
	}
	// the status writer records what it served and keeps flushing
	sw := &statusWriter{ResponseWriter: httptest.NewRecorder()}
	sw.WriteHeader(503)
	if sw.status != 503 {
		t.Fatalf("statusWriter lost the status: %d", sw.status)
	}
	if n, _ := sw.Write([]byte("x")); n != 1 {
		t.Fatalf("statusWriter write: %d", n)
	}
	sw.Flush() // must not panic, and must reach the wrapped flusher
}

func TestCovHTTPErrorString(t *testing.T) {
	if got := (httpError{status: 500}).Error(); got != "http 500" {
		t.Fatalf("httpError: %q", got)
	}
	if got := (httpError{status: 0}).Error(); got != "http 0" {
		t.Fatalf("httpError zero: %q", got)
	}
}

// ---------- build-tag stubs ----------

func TestCovBuildTagStubsExplainThemselves(t *testing.T) {
	if _, err := NewPgSink("dsn", "node", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("pg stub: %v", err)
	}
	if _, err := newRedisLimiter("127.0.0.1:6379", "k", 1, 1); err != errRedisNotBuilt {
		t.Fatalf("redis limiter stub: %v", err)
	}
	if !(&RedisLimiter{}).Allow("u") {
		t.Fatal("the redis limiter stub must not block anyone")
	}
	if _, err := newRedisWaitlist("127.0.0.1:6379", "k"); err != errRedisNotBuilt {
		t.Fatalf("redis waitlist stub: %v", err)
	}
}
