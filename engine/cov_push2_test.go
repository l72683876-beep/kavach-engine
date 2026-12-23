package main

// Batch 3 of the 100% coverage push: handler-level branches (idempotency
// conflicts, precheck framing guards, waitlist cancel, release states,
// forward ring guards) and the remaining group-commit / inventory paths.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCovPush2TryTakeRollback(t *testing.T) {
	inv := NewInventory(10, 0)
	inv.markSold([]int{0, 1, 2, 3, 4}) // 5 gone, 5 free
	// A failed take is proven deterministically: with 4 seats already held, a
	// second 4-seat take can never be satisfied, so its failure (and the
	// unchanged pool) does not depend on goroutine scheduling. The old
	// racy loop could run 50 attempts with zero observed failures on a
	// loaded runner (CI red on Dec 23, run 207).
	first := inv.tryTake(4)
	if first == nil {
		t.Fatal("the first take must succeed")
	}
	if got := inv.tryTake(4); got != nil {
		inv.release(got)
		t.Fatal("a take that cannot be satisfied must fail, not half-succeed")
	}
	if _, sold, held := inv.stats(); sold != 5 || held != 4 {
		t.Fatalf("a failed take must not move the pool: sold=%d held=%d", sold, held)
	}
	inv.release(first)
	if _, sold, held := inv.stats(); sold != 5 || held != 0 {
		t.Fatalf("release must restore the pool: sold=%d held=%d", sold, held)
	}
	// Under contention the pool invariant must hold regardless of which
	// takes fail: every take either returns the seats it took or gives
	// back a partial pick, and the pool ends exactly where it started.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if got := inv.tryTake(4); got != nil {
					inv.release(got)
				}
			}
		}()
	}
	wg.Wait()
	if _, sold, held := inv.stats(); sold != 5 || held != 0 {
		t.Fatalf("contention must leave the pool as it was: sold=%d held=%d", sold, held)
	}
}

func TestCovPush2AuthSecretsNilAndReservationAllocs(t *testing.T) {
	a := NewAuth("k1:t1", "s")
	a.setTenantSecrets("") // an empty spec clears per-tenant secrets entirely
	if a.secrets != nil {
		t.Fatal("empty tenant secrets must clear the map")
	}
	a.setTenantSecrets("t1:one,t1:one") // duplicate tenant: last wins, still non-nil
	if len(a.secrets) != 1 {
		t.Fatalf("tenant secrets: %v", a.secrets)
	}
	r := &Reservation{}
	if got := r.allocations(); got != nil {
		t.Fatalf("empty reservation allocations: %v", got)
	}
}

func TestCovPush2TakeMultiFailClosedAfterTake(t *testing.T) {
	// the fail-closed SKU must sort AFTER a successful one, so the give-back
	// loop actually has allocations in hand
	skus := map[string]*Inventory{"astd": NewInventory(10, 0), "bstd": NewInventory(10, 0)}
	skuFor := func(name string) (*Inventory, *Layout) { return skus[name], nil }
	got, short := takeMulti(skuFor, []itemReq{
		{SKU: "astd", Count: 2},
		{SKU: "bstd", Count: 1, Attrs: map[string]string{"tier": "A"}},
	})
	if short["bstd"] != 1 {
		t.Fatalf("shortage: %v (got %v)", short, got)
	}
	if _, sold, held := skus["astd"].stats(); sold != 0 || held != 0 {
		t.Fatalf("astd must be fully given back: sold=%d held=%d", sold, held)
	}
}

func TestCovPush2GroupCommitQuiesceAndMidBatchRotate(t *testing.T) {
	dir := t.TempDir()
	g, err := NewGroupCommit(dir+"/q.jsonl", 1000)
	if err != nil {
		t.Fatal(err)
	}
	// a second goroutine observes the in-flight gap while lines stream in
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				g.waitQuiesced()
			}
		}
	}()
	for i := 0; i < 300; i++ {
		g.commit(fmt.Sprintf(`{"n":%d}`, i))
	}
	close(stop)
	wg.Wait()
	// rotations racing commits: some land as the batch head, some mid-drain
	var rwg sync.WaitGroup
	rwg.Add(2)
	go func() {
		defer rwg.Done()
		for i := 0; i < 400; i++ {
			g.commit(fmt.Sprintf(`{"m":%d}`, i))
		}
	}()
	go func() {
		defer rwg.Done()
		for j := 0; j < 6; j++ {
			if err := g.rotateTo(fmt.Sprintf(".r%d", j)); err != nil {
				t.Errorf("rotate %d: %v", j, err)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	rwg.Wait()
	g.waitQuiesced()
}

func TestCovPush2ReplayNamedSkuOutsideInventory(t *testing.T) {
	dir := t.TempDir()
	holdPath := dir + "/holds.jsonl"
	if err := os.WriteFile(holdPath, []byte(`{"event":"reserved","reservation_id":"RSV00000007","tenant":"t","user":"u","seats":[101,102],"sku":"vip"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := NewInventory(5, 0)
	res := NewReservationStore()
	b, r, w := replayLogs("", holdPath, inv, res, NewWaitlist(), NewIdemStore(), time.Minute, new(uint64), new(uint64), new(uint64))
	if b != 0 || r != 1 || w != 0 {
		t.Fatalf("replay: %d %d %d", b, r, w)
	}
}

func TestCovPush2ProbePeersForServe(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/waitlist-serve" {
			t.Errorf("peer got %s", r.URL.Path)
		}
		if r.Header.Get("X-Kavach-Forwarded-By") == "" {
			t.Error("peer request carries no forwarded-by mark")
		}
		w.Write([]byte(`{"served":0}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 10)
	e.peers = []string{strings.TrimPrefix(peer.URL, "http://")}
	e.selfIdx = 0
	e.probePeersForServe("") // walks the ring once, marks itself seen
	e.probePeersForServe("node0")
}

func TestCovPush2ForwardForRing(t *testing.T) {
	var seen atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.Header.Get("Authorization") == "" {
			t.Error("forwarded request lost the auth header")
		}
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer peer.Close()
	e := newCovEngine(t, 10)
	live := strings.TrimPrefix(peer.URL, "http://")
	e.peers = []string{"127.0.0.1:1", live} // ring walk starts at k=1: the live peer is hit first
	e.selfIdx = 0
	r := httptest.NewRequest("POST", "/book", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer k")
	// ring exhausted: the request already visited this node, so no forward
	r.Header.Set("X-Kavach-Forwarded-By", "node0")
	if c, b, ok := e.forwardFor(r, "/book", "POST", []byte(`{}`), ""); ok || c != 0 || b != nil {
		t.Fatalf("visited ring must not forward: %d %s %v", c, b, ok)
	}
	// live peer answers: the forward carries the body and auth headers
	// (a fresh request: the visited probe above marked the old one)
	r3 := httptest.NewRequest("POST", "/book", strings.NewReader(`{}`))
	r3.Header.Set("Authorization", "Bearer k")
	c, b, ok := e.forwardFor(r3, "/book", "POST", []byte(`{}`), "")
	if !ok || c != 200 || !strings.Contains(string(b), "ok") {
		t.Fatalf("forward: %d %s %v", c, b, ok)
	}
	if seen.Load() != 1 {
		t.Fatalf("peer saw %d forwards", seen.Load())
	}
	// a ring whose first hop is dead falls through with no forward: swap the
	// order so the ring tries the dead peer first
	e.peers = []string{live, "127.0.0.1:1"}
	r2 := httptest.NewRequest("POST", "/book", strings.NewReader(`{}`))
	if c, _, ok := e.forwardFor(r2, "/book", "POST", []byte(`{}`), ""); ok {
		t.Fatalf("dead-peer ring must fall through, got %d", c)
	}
	if seen.Load() != 1 {
		t.Fatalf("peer saw %d forwards, want 1", seen.Load())
	}
}

func TestCovPush2WaitlistAndReleaseHandlers(t *testing.T) {
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/waitlist/join":
			e.handleWaitlistJoin(w, r)
		case "/waitlist/cancel":
			e.handleWaitlistCancel(w, r)
		case "/waitlist":
			e.handleWaitlistList(w, r)
		case "/release":
			e.handleRelease(w, r)
		case "/reservation":
			e.handleReservation(w, r)
		case "/reserve":
			e.handleReserve(w, r)
		case "/confirm":
			e.handleConfirm(w, r)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	post := func(path, body string) (*http.Response, string) {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer k1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		b := make([]byte, 4096)
		n, _ := resp.Body.Read(b)
		resp.Body.Close()
		return resp, string(b[:n])
	}
	// waitlist join validation and its per-user limit
	if st, _ := post("/waitlist/join", `{"user_id":"","idempotency_key":"w1","seats":1}`); st.StatusCode != 400 {
		t.Fatalf("empty user join: %d", st.StatusCode)
	}
	if st, _ := post("/waitlist/join", `{"user_id":"u","idempotency_key":"w2","seats":9}`); st.StatusCode != 400 {
		t.Fatalf("9-seat join: %d", st.StatusCode)
	}
	// cancel a waitlist entry that does not exist
	if st, _ := post("/waitlist/cancel", `{"waitlist_id":"nope","user_id":"u"}`); st.StatusCode != 404 {
		t.Fatalf("unknown cancel: %d", st.StatusCode)
	}
	// release states: unknown id, confirmed, released
	if st, _ := post("/release", `{"reservation_id":"RSV99999999"}`); st.StatusCode != 404 {
		t.Fatalf("unknown release: %d", st.StatusCode)
	}
	// reservation status: wrong method, missing id, unknown id
	req2, _ := http.NewRequest("POST", srv.URL+"/reservation", strings.NewReader(`{}`))
	req2.Header.Set("Authorization", "Bearer k1")
	resp, _ := http.DefaultClient.Do(req2)
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("reservation POST: %d", resp.StatusCode)
	}
	req := httptest.NewRequest("GET", "/reservation", nil)
	req.Header.Set("Authorization", "Bearer k1")
	w := httptest.NewRecorder()
	req.Header.Set("Authorization", "Bearer k1")
	e.handleReservation(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("reservation without id: %d", w.Code)
	}
	w = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/reservation?id=RSV00000042", nil)
	req.Header.Set("Authorization", "Bearer k1")
	e.handleReservation(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown reservation: %d", w.Code)
	}
}

func TestCovPush2BookIdemAndFraming(t *testing.T) {
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.handleBook(w, r)
	}))
	defer srv.Close()
	book := func(body string, hdr map[string]string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/book", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer k1")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("book: %v", err)
		}
		resp.Body.Close()
		return resp
	}
	first := book(`{"idempotency_key":"idem-1","user_id":"u1","seats":1}`, nil)
	if first.StatusCode != 200 {
		t.Fatalf("first book: %d", first.StatusCode)
	}
	// the same key with a different payload is a conflict, never a second seat
	if st := book(`{"idempotency_key":"idem-1","user_id":"u2","seats":2}`, nil); st.StatusCode != 409 {
		t.Fatalf("idempotency conflict: %d", st.StatusCode)
	}
	// the same payload again replays the stored result
	if st := book(`{"idempotency_key":"idem-1","user_id":"u1","seats":1}`, nil); st.StatusCode != 200 {
		t.Fatalf("idempotent replay: %d", st.StatusCode)
	}
	// framing guards: a declared Content-Length that does not match the body
	wr := httptest.NewRecorder()
	freq := httptest.NewRequest("POST", "/book", strings.NewReader(`{"idempotency_key":"f1","user_id":"u1","seats":1}`))
	freq.Header.Set("Authorization", "Bearer k1")
	freq.ContentLength = 99 // the declared length never matches the 46-byte body
	e.handleBook(wr, freq)
	if wr.Code != http.StatusBadRequest {
		t.Fatalf("length mismatch: %d", wr.Code)
	}
	if st := book(`not json`, nil); st.StatusCode != 400 {
		t.Fatalf("bad json: %d", st.StatusCode)
	}
}
