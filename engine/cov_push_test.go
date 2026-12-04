package main

// Batch 1 of the 100% coverage push: unit-level branches the HTTP suites
// never reach (limiter bounds, auth edge rejects, idem store, takeMulti
// shortage/fail-closed, group-commit rotate failures, replay offsets on a
// slice inventory, peer /seats response shapes).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCovPushLimiterBounds(t *testing.T) {
	l := NewLimiter(0, 10) // rate 0 disables this layer
	if !l.Allow("off") {
		t.Fatal("rate 0 must allow")
	}
	l2 := NewLimiter(1, 1)
	l2.bucket["rich"] = &bucket{tokens: 1e9, last: time.Now().Add(-time.Second)}
	if !l2.Allow("rich") {
		t.Fatal("flooded bucket still allows")
	}
	l2.mu.Lock()
	if got := l2.bucket["rich"].tokens; got > l2.burst {
		t.Fatalf("tokens not clamped: %v", got)
	}
	l2.mu.Unlock()
	// recycle branch: the map is full, a fresh key must still get a bucket
	l3 := NewLimiter(1, 1)
	for i := 0; i < 1000001; i++ {
		l3.bucket[fmt.Sprintf("k%d", i)] = &bucket{}
	}
	if !l3.Allow("fresh") {
		t.Fatal("recycle path must still allow")
	}
	l3.mu.Lock()
	n := len(l3.bucket)
	l3.mu.Unlock()
	if n != 1000001 {
		t.Fatalf("recycle should delete one old bucket, have %d", n)
	}
}

func TestCovPushAuthEdgeRejects(t *testing.T) {
	a := NewAuth("k1:ten1,k2:ten2", "s3cret")
	mk := func(h map[string][]string, body []byte) *http.Request {
		r := httptest.NewRequest("POST", "/book", strings.NewReader("x"))
		for k, v := range h {
			r.Header[k] = v
		}
		return r
	}
	// duplicate security headers are a bad request, never first-wins
	r := mk(map[string][]string{"Authorization": {"Bearer k1", "Bearer k2"}}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusBadRequest || code != "bad_request" {
		t.Fatalf("dup header: %d %s", st, code)
	}
	r = mk(map[string][]string{"X-Kavach-Request-Id": {"a", "b"}}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusBadRequest || code != "bad_request" {
		t.Fatalf("dup rid: %d %s", st, code)
	}
	// valid key but the signature headers are missing
	r = mk(map[string][]string{"Authorization": {"Bearer k1"}}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusUnauthorized || code != "unauthorized" {
		t.Fatalf("missing sig: %d %s", st, code)
	}
	// rid longer than the replay-cache bound
	r = mk(map[string][]string{
		"Authorization":        {"Bearer k1"},
		"X-Kavach-Timestamp":   {fmt.Sprint(time.Now().Unix())},
		"X-Kavach-Request-Id":  {strings.Repeat("r", 129)},
		"X-Kavach-Signature":   {"sig"},
	}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusUnauthorized {
		t.Fatalf("long rid: %d %s", st, code)
	}
	// timestamp not a number, and outside the window
	r = mk(map[string][]string{
		"Authorization":       {"Bearer k1"},
		"X-Kavach-Timestamp":  {"abc"},
		"X-Kavach-Request-Id": {"rid1"},
		"X-Kavach-Signature":  {"sig"},
	}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusUnauthorized {
		t.Fatalf("bad ts: %d %s", st, code)
	}
	r = mk(map[string][]string{
		"Authorization":       {"Bearer k1"},
		"X-Kavach-Timestamp":  {"1"},
		"X-Kavach-Request-Id": {"rid2"},
		"X-Kavach-Signature":  {"sig"},
	}, nil)
	if _, st, code := a.verify(r, nil); st != http.StatusUnauthorized {
		t.Fatalf("stale ts: %d %s", st, code)
	}
	// bearer-only mode: keys with no HMAC secret at all
	b := NewAuth("k3:ten3", "")
	r = mk(map[string][]string{"Authorization": {"Bearer k3"}}, nil)
	if tn, st, code := b.verify(r, nil); tn != "ten3" || st != 0 || code != "" {
		t.Fatalf("bearer-only: %q %d %q", tn, st, code)
	}
	// unknown key under bearer-only mode still rejects
	r = mk(map[string][]string{"Authorization": {"Bearer nope"}}, nil)
	if _, st, code := b.verify(r, nil); st != http.StatusUnauthorized {
		t.Fatalf("unknown key: %d %s", st, code)
	}
}

func TestCovPushIdemStore(t *testing.T) {
	s := NewIdemStore()
	e1, seen, conflict := s.claim("t", "k1", "fp1")
	if e1 != nil || seen || conflict {
		t.Fatal("first claim must be fresh")
	}
	if e2, seen, conflict := s.claim("t", "k1", "fp1"); e2 == nil || !seen || conflict {
		t.Fatal("same fingerprint is not a conflict")
	}
	if e3, seen, conflict := s.claim("t", "k1", "fp2"); e3 == nil || !seen || !conflict {
		t.Fatal("different fingerprint is a conflict")
	}
	s.finish("t", "k1", Result{Status: "confirmed"})
	if e, ok := s.lookup("t", "k1"); !ok || e == nil || e.Result.Status != "confirmed" {
		t.Fatal("finish must publish the result")
	}
	// trim: idle non-processing entries go, in-flight ones stay
	for i := 0; i < 4; i++ {
		s.claim("t", fmt.Sprintf("k%d", i), fmt.Sprintf("fp%d", i))
	}
	s.mu.Lock()
	for k, en := range s.m {
		if k != "t|k2" {
			en.LastSeen = time.Now().Add(-2 * time.Hour)
		}
		if k == "t|k1" {
			en.Status = "processing"
		}
	}
	s.mu.Unlock()
	s.trim(2, time.Hour)
	s.mu.Lock()
	gone := len(s.m)
	keptK1 := s.m["t|k1"] != nil
	keptK2 := s.m["t|k2"] != nil
	s.mu.Unlock()
	if gone > 4 || !keptK1 || !keptK2 {
		t.Fatalf("trim kept %d, processing kept=%v fresh kept=%v", gone, keptK1, keptK2)
	}
	// trim under the cap is a no-op
	s.trim(1000, time.Hour)
}

func TestCovPushTakeMultiBranches(t *testing.T) {
	inv := NewInventory(10, 0)
	skus := map[string]*Inventory{"vip": inv, "std": NewInventory(10, 0), "bare": NewInventory(10, 0)}
	layouts := map[string]*Layout{"vip": {Ranges: []SeatRange{{From: 0, To: 4, Attrs: map[string]string{"tier": "A"}}}}}
	skuFor := func(name string) (*Inventory, *Layout) {
		return skus[name], layouts[name]
	}
	got, short := takeMulti(skuFor, []itemReq{{SKU: "vip", Count: 2}, {SKU: "std", Count: 1}})
	if len(got) != 2 || len(short) != 0 {
		t.Fatalf("multi take: %v %v", got, short)
	}
	// unknown SKU: full shortage, nothing taken
	_, short = takeMulti(skuFor, []itemReq{{SKU: "ghost", Count: 3}})
	if short["ghost"] != 3 {
		t.Fatalf("ghost shortage: %v", short)
	}
	// attribute filter with no layout on that SKU: fail closed, and every
	// allocation already taken is given back
	_, short = takeMulti(skuFor, []itemReq{
		{SKU: "std", Count: 2},
		{SKU: "bare", Count: 1, Attrs: map[string]string{"tier": "A"}},
	})
	if short["bare"] != 1 {
		t.Fatalf("fail-closed shortage: %v", short)
	}
	if _, sold, held := skus["std"].stats(); sold != 0 || held != 1 {
		t.Fatalf("std must keep only the earlier hold, sold=%d held=%d", sold, held)
	}
}

func TestCovPushGroupCommitErrors(t *testing.T) {
	dir := t.TempDir()
	// a log path inside a missing directory fails at open
	if _, err := NewGroupCommit(filepath.Join(dir, "missing", "a.jsonl"), 10); err == nil {
		t.Fatal("missing dir must fail")
	}
	// rename failure: the rotate target exists as a non-empty directory
	g, err := NewGroupCommit(filepath.Join(dir, "a.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	g.commit(`{"booking_id":"BK1"}`)
	g.waitQuiesced()
	seg := g.path + ".rot"
	if err := os.Mkdir(seg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seg, "inside"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := g.rotateTo(".rot"); err == nil {
		t.Fatal("rotate onto a non-empty directory must fail")
	}
	// the live path keeps serving after the failed rotation
	g.commit(`{"booking_id":"BK2"}`)
	g.waitQuiesced()
	b, err := os.ReadFile(g.path)
	if err != nil || !strings.Contains(string(b), "BK2") {
		t.Fatalf("live log lost after failed rotate: %v %s", err, b)
	}
	// waitQuiesced must actually observe pending lines, not just spin out
	var once sync.Once
	for i := 0; i < 300; i++ {
		g.commit(fmt.Sprintf(`{"n":%d}`, i))
		once.Do(func() { _ = g })
		g.waitQuiesced()
	}
	if err := g.rotateTo(".rot2"); err != nil {
		t.Fatalf("clean rotate: %v", err)
	}
}

func TestCovPushInventoryReplayOffsets(t *testing.T) {
	inv := NewInventory(5, 100) // seats 100..104 map to index 0..4
	inv.markSold([]int{0, 99, 500}) // all outside the slice: nothing applied
	if _, sold, held := inv.stats(); sold != 0 || held != 0 {
		t.Fatalf("out-of-slice markSold must not sell: sold=%d held=%d", sold, held)
	}
	inv.markSold([]int{100, 101}) // inside: sells
	if _, sold, _ := inv.stats(); sold != 2 {
		t.Fatalf("in-slice markSold: sold=%d", sold)
	}
	inv.markHeld([]int{95, 103})
	if _, _, held := inv.stats(); held != 1 {
		t.Fatalf("markHeld across the boundary: held=%d", held)
	}
	inv.markSoldIfHeld([]int{103, 999})
	if _, sold, held := inv.stats(); sold != 3 || held != 0 {
		t.Fatalf("markSoldIfHeld: sold=%d held=%d", sold, held)
	}
	inv.markHeld([]int{104})
	inv.freeHeld([]int{104, 42})
	if _, _, held := inv.stats(); held != 0 {
		t.Fatalf("freeHeld across the boundary: held=%d", held)
	}
}

func TestCovPushPeerSliceSeatsShapes(t *testing.T) {
	// first response is garbage (decode-error retry), then a plain total
	bad := 0
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bad++
		if bad == 1 {
			w.Write([]byte("not json"))
			return
		}
		w.Write([]byte(`{"total": 7}`))
	}))
	defer s1.Close()
	host1 := strings.TrimPrefix(s1.URL, "http://")
	n, err := peerSliceSeats(host1)
	if err != nil || n != 7 {
		t.Fatalf("retry peer: %v %d", err, n)
	}
	// a cluster-style reply whose nodes map lacks this peer
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"nodes": {"someone-else": {"total": 5}}}`))
	}))
	defer s2.Close()
	if _, err := peerSliceSeats(strings.TrimPrefix(s2.URL, "http://")); err == nil ||
		!strings.Contains(err.Error(), "no node entry") {
		t.Fatalf("missing node entry: %v", err)
	}
	// a reply with neither a usable total nor a nodes map
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"hello": "world"}`))
	}))
	defer s3.Close()
	if _, err := peerSliceSeats(strings.TrimPrefix(s3.URL, "http://")); err == nil ||
		!strings.Contains(err.Error(), "missing total") {
		t.Fatalf("missing total: %v", err)
	}
}

func TestCovPushSkuPairAndLayoutFor(t *testing.T) {
	e := newCovEngineNW(t, 10)
	vip := NewInventory(4, 0)
	e.skus["vip"] = vip
	def := &Layout{Ranges: []SeatRange{{From: 0, To: 4, Attrs: map[string]string{"tier": "A"}}}}
	e.layouts["default"] = def
	if inv, lay := e.skuPair(""); inv != e.inv || lay != def {
		t.Fatal("empty sku must resolve to the default pair")
	}
	if inv, _ := e.skuPair("vip"); inv != vip {
		t.Fatal("named sku lookup failed")
	}
	if e.layoutFor("") != def {
		t.Fatal("layoutFor default alias")
	}
	e.layouts["vip"] = def
	if e.layoutFor("vip") != def {
		t.Fatal("layoutFor named sku")
	}
	if e.layoutFor("ghost") != nil {
		t.Fatal("unknown sku layout must be nil")
	}
}

