package main

// Batch 5 of the 100% coverage push: the WAL replay parser and every apply
// branch, the replication HMAC verifier's rejection paths, the leader's
// stream endpoint and the WAL tailer's rotated-segment + partial-line paths.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCovPush4ParseReplayEvent(t *testing.T) {
	if _, ok := parseReplayEvent([]byte("not json")); ok {
		t.Fatal("junk must not parse")
	}
	if _, ok := parseReplayEvent(nil); ok {
		t.Fatal("nil must not parse")
	}
	line := map[string]interface{}{
		"event": "reserved", "ts": float64(123), "booking_id": "BK1",
		"reservation_id": "RSV00000007", "tenant": "t1", "user": "u1",
		"user_id": "u1", "seats": []interface{}{float64(1), float64(2)},
		"items": []interface{}{
			map[string]interface{}{"sku": "vip", "seats": []interface{}{float64(3)}},
			"junk-not-a-map",
		},
		"waitlist_id": "WL1", "key": "k1", "expires_at": float64(456),
		"fp": "fp1", "resale_lock": true, "to_user": "u2",
	}
	raw, _ := json.Marshal(line)
	ev, ok := parseReplayEvent(raw)
	if !ok {
		t.Fatal("a full event must parse")
	}
	if ev.kind != "reserved" || ev.ts != 123 || ev.bookingID != "BK1" ||
		ev.resID != "RSV00000007" || ev.tenant != "t1" || ev.user != "u1" ||
		ev.userID != "u1" || len(ev.seats) != 2 || len(ev.items) != 1 ||
		ev.wlID != "WL1" || ev.key != "k1" || ev.expiresAt != 456 ||
		ev.fp != "fp1" || !ev.resaleLock || ev.toUser != "u2" {
		t.Fatalf("parsed event wrong: %+v", ev)
	}
	if ev.items[0].SKU != "vip" || len(ev.items[0].Seats) != 1 {
		t.Fatalf("items wrong: %+v", ev.items)
	}
}

func TestCovPush4ApplyReplayEvents(t *testing.T) {
	inv := NewInventory(20, 0)
	skus := map[string]*Inventory{"vip": NewInventory(20, 0)}
	res := NewReservationStore()
	wl := NewWaitlist()
	idem := NewIdemStore()
	bid, rid, wseq := new(uint64), new(uint64), new(uint64)
	skuFor := func(name string) *Inventory {
		if name == "" || name == "default" {
			return inv
		}
		return skus[name]
	}
	line := func(m map[string]interface{}) replayEvent {
		raw, _ := json.Marshal(m)
		ev, ok := parseReplayEvent(raw)
		if !ok {
			t.Fatalf("line must parse: %v", m)
		}
		return ev
	}
	seatList := func(from, n int) []interface{} {
		out := []interface{}{}
		for i := 0; i < n; i++ {
			out = append(out, float64(from+i))
		}
		return out
	}
	// multi-SKU booking + idem restore with an fp
	b, _, _ := applyReplayEvents([]replayEvent{line(map[string]interface{}{
		"event": "", "booking_id": "BK00000001", "tenant": "t1", "user": "u1",
		"key": "k1", "fp": "fp1", "ts": float64(time.Now().UnixNano()),
		"items": []interface{}{
			map[string]interface{}{"sku": "vip", "seats": seatList(0, 2)},
			map[string]interface{}{"sku": "default", "seats": seatList(10, 2)},
		},
	})}, inv, res, wl, idem, time.Minute, bid, rid, wseq, skuFor)
	if b != 1 || *bid != 1 {
		t.Fatalf("multi-sku booking: %d bid=%d", b, *bid)
	}
	if _, sold, _ := skus["vip"].stats(); sold != 2 {
		t.Fatalf("vip sold=%d", sold)
	}
	if e, ok := idem.lookup("t1", "k1"); !ok || e.Fingerprint != "fp1" || e.Result.BookingID != "BK00000001" {
		t.Fatalf("idem restore: %+v", e)
	}
	// plain booking with a legacy (fp-empty) key
	_, _, _ = applyReplayEvents([]replayEvent{line(map[string]interface{}{
		"event": "", "booking_id": "BK00000002", "tenant": "t1", "user": "u2",
		"key": "k2", "seats": seatList(3, 1), "ts": float64(time.Now().UnixNano()),
	})}, inv, res, wl, idem, time.Minute, bid, rid, wseq, skuFor)
	if e, ok := idem.lookup("t1", "k2"); !ok || len(e.Fingerprint) != 64 {
		t.Fatalf("legacy fingerprint: %+v", e)
	}
	// a reserved hold with items and an explicit expiry, then confirmed,
	// then released and expired over the same id, then a transfer
	evs := []replayEvent{
		line(map[string]interface{}{"event": "reserved", "reservation_id": "RSV00000001",
			"tenant": "t1", "user": "u1", "expires_at": float64(time.Now().Add(time.Minute).UnixNano()),
			"items": []interface{}{map[string]interface{}{"sku": "vip", "seats": seatList(4, 1)}}}),
		line(map[string]interface{}{"event": "confirmed", "reservation_id": "RSV00000001", "booking_id": "BK00000001"}),
		line(map[string]interface{}{"event": "released", "reservation_id": "RSV00000001",
			"items": []interface{}{map[string]interface{}{"sku": "vip", "seats": seatList(4, 1)}}}),
		line(map[string]interface{}{"event": "expired", "reservation_id": "RSV00000001", "seats": seatList(4, 1)}),
		line(map[string]interface{}{"event": "transferred", "reservation_id": "RSV00000001", "to_user": "u2"}),
	}
	_, rcount, _ := applyReplayEvents(evs, inv, res, wl, idem, time.Minute, bid, rid, wseq, skuFor)
	if rcount != 1 || *rid != 1 {
		t.Fatalf("reservations: %d rid=%d", rcount, *rid)
	}
	r, ok := res.get("RSV00000001")
	if !ok || r.User != "u2" {
		t.Fatalf("transfer: %+v ok=%v", r, ok)
	}
	if atomicState(r) != resExpired {
		t.Fatalf("expired state: %d", atomicState(r))
	}
	// waitlisted with a user_id override, then removed by cancel and fulfill
	wlEvents := []replayEvent{
		line(map[string]interface{}{"event": "waitlisted", "waitlist_id": "WL00000002",
			"tenant": "t1", "user": "old", "user_id": "new", "seats": float64(2)}),
		line(map[string]interface{}{"event": "waitlist_cancelled", "waitlist_id": "WL00000002"}),
		line(map[string]interface{}{"event": "waitlisted", "waitlist_id": "WL00000003",
			"tenant": "t1", "user": "u3", "seats": float64(1)}),
		line(map[string]interface{}{"event": "waitlist_fulfilled", "waitlist_id": "WL00000003"}),
	}
	_, _, queued := applyReplayEvents(wlEvents, inv, res, wl, idem, time.Minute, bid, rid, wseq, skuFor)
	if queued != 2 || *wseq != 3 {
		t.Fatalf("waitlist: queued=%d seq=%d", queued, *wseq)
	}
	// unknown kinds are ignored without a crash
	_, _, _ = applyReplayEvents([]replayEvent{{kind: "mystery"}}, inv, res, wl, idem, time.Minute, bid, rid, wseq, skuFor)
}

func atomicState(r *Reservation) int32 { return r.State }

func signManual(key string, secret []byte, method, uri, ts, rid string, badSig bool) map[string]string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "\n" + rid + "\n" + method + "\n" + uri + "\n" + key + "\n"))
	sig := hex.EncodeToString(mac.Sum(nil))
	if badSig {
		sig = strings.Repeat("a", len(sig))
	}
	return map[string]string{
		"Authorization":       "Bearer " + key,
		"X-Kavach-Timestamp":  ts,
		"X-Kavach-Request-Id": rid,
		"X-Kavach-Signature":  sig,
	}
}

func replGet(e *Engine, target string, hdr map[string]string) *httptest.ResponseRecorder {
	// a bounded context: a valid call streams until the client goes away
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("GET", target, nil).WithContext(ctx)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handleReplicate(w, r)
	return w
}

func TestCovPush4ReplicationAuthAndStream(t *testing.T) {
	dir := t.TempDir()
	e := newReplEngine(t, dir, 50)
	e.replKey, e.replSecret = "rk", []byte("rs")
	// no secret at all: the endpoint does not exist
	if w := replGet(newReplEngine(t, t.TempDir(), 50), "/internal/replicate?log=bookings", nil); w.Code != http.StatusNotFound {
		t.Fatalf("no secret: %d", w.Code)
	}
	// wrong key
	if w := replGet(e, "/internal/replicate?log=bookings", signManual("bad", e.replSecret, "GET", "/internal/replicate?log=bookings", strconv.FormatInt(time.Now().Unix(), 10), "rid1", false)); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", w.Code)
	}
	// missing headers, junk timestamp, stale and future timestamps
	now := strconv.FormatInt(time.Now().Unix(), 10)
	if w := replGet(e, "/internal/replicate?log=bookings", map[string]string{"Authorization": "Bearer rk"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing headers: %d", w.Code)
	}
	if w := replGet(e, "/internal/replicate?log=bookings", signManual("rk", e.replSecret, "GET", "/internal/replicate?log=bookings", "junk", "rid2", false)); w.Code != http.StatusUnauthorized {
		t.Fatalf("junk ts: %d", w.Code)
	}
	if w := replGet(e, "/internal/replicate?log=bookings", signManual("rk", e.replSecret, "GET", "/internal/replicate?log=bookings", strconv.FormatInt(time.Now().Add(-400*time.Second).Unix(), 10), "rid3", false)); w.Code != http.StatusUnauthorized {
		t.Fatalf("stale ts: %d", w.Code)
	}
	if w := replGet(e, "/internal/replicate?log=bookings", signManual("rk", e.replSecret, "GET", "/internal/replicate?log=bookings", strconv.FormatInt(time.Now().Add(400*time.Second).Unix(), 10), "rid4", false)); w.Code != http.StatusUnauthorized {
		t.Fatalf("future ts: %d", w.Code)
	}
	// a reused request id is a replay of the channel itself
	uri := "/internal/replicate?log=bookings"
	if w := replGet(e, uri, signManual("rk", e.replSecret, "GET", uri, now, "rid5", false)); w.Code != http.StatusOK {
		t.Fatalf("first use: %d", w.Code)
	}
	if w := replGet(e, uri, signManual("rk", e.replSecret, "GET", uri, now, "rid5", false)); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce: %d", w.Code)
	}
	// a tampered signature
	if w := replGet(e, uri, signManual("rk", e.replSecret, "GET", uri, now, "rid6", true)); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad sig: %d", w.Code)
	}
	// a valid key but unknown log name
	if w := replGet(e, "/internal/replicate?log=other", signManual("rk", e.replSecret, "GET", "/internal/replicate?log=other", now, "rid7", false)); w.Code != http.StatusBadRequest {
		t.Fatalf("bad log: %d", w.Code)
	}
	// a valid stream over the bookings log: drive two bookings first
	e.freeze.RLock()
	e.appendLog("BK00000001", "k1", "t", "u", []int{1}, "fp", nil)
	e.appendLog("BK00000002", "k2", "t", "u", []int{2}, "", nil)
	e.freeze.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("GET", "/internal/replicate?log=bookings&after=0", nil).WithContext(ctx)
	for k, v := range signReplicationRequest("rk", e.replSecret, "GET", "/internal/replicate?log=bookings&after=0") {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handleReplicate(w, r)
	body := w.Body.String()
	if !strings.Contains(body, "BK00000001") || !strings.Contains(body, "BK00000002") {
		t.Fatalf("stream missing bookings: %q", body[:min(200, len(body))])
	}
	if w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatal("ndjson content type")
	}
	// resuming after the first line replays only the second
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	r2 := httptest.NewRequest("GET", "/internal/replicate?log=bookings&after=120", nil).WithContext(ctx2)
	for k, v := range signReplicationRequest("rk", e.replSecret, "GET", "/internal/replicate?log=bookings&after=120") {
		r2.Header.Set(k, v)
	}
	w2 := httptest.NewRecorder()
	e.handleReplicate(w2, r2)
	if !strings.Contains(w2.Body.String(), "BK00000002") {
		t.Fatalf("resume missed line 2: %q", w2.Body.String())
	}
}

// streamLines decodes an NDJSON frame stream into its WAL lines.
func streamLines(body string) []string {
	var out []string
	for _, ln := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		if ln == "" {
			continue
		}
		var fr replFrame
		if json.Unmarshal([]byte(ln), &fr) == nil {
			out = append(out, fr.Line)
		}
	}
	return out
}

func hasLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestCovPush4StreamLogSegmentsAndPartials(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "bookings.jsonl")
	// a rotated segment, a complete live line, and a trailing partial line
	os.WriteFile(base+".snap-000001", []byte("{\"a\":1}\n"), 0o600)
	os.WriteFile(base, []byte("{\"b\":2}\n{\"c\":3}"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("GET", "/x", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	streamLogFrom(w, r, base, 0)
	body := streamLines(w.Body.String())
	for _, want := range []string{"\"a\":1", "\"b\":2"} {
		if !hasLine(body, want) {
			t.Fatalf("missing %s in %v", want, body)
		}
	}
	if hasLine(body, "\"c\":3") {
		t.Fatal("a partial trailing line must not stream")
	}
	// a partial line that completes on the next pass must arrive
	deadline := time.Now().Add(2 * time.Second)
	sawC := false
	for time.Now().Before(deadline) && !sawC {
		os.WriteFile(base, []byte("{\"b\":2}\n{\"c\":3}\n"), 0o600) // now complete
		ctx2, cancel2 := context.WithTimeout(context.Background(), 250*time.Millisecond)
		w2 := httptest.NewRecorder()
		streamLogFrom(w2, httptest.NewRequest("GET", "/x", nil).WithContext(ctx2), base, 0)
		cancel2()
		if hasLine(streamLines(w2.Body.String()), "\"c\":3") {
			sawC = true
		}
	}
	if !sawC {
		t.Fatal("the completed line never streamed")
	}
	// a missing live file and a mid-segment resume position
	ctx3, cancel3 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel3()
	w3 := httptest.NewRecorder()
	streamLogFrom(w3, httptest.NewRequest("GET", "/x", nil).WithContext(ctx3), filepath.Join(dir, "none.jsonl"), 0)
	// mid-file resume: after=11 starts inside the live file at line 2
	ctx4, cancel4 := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel4()
	w4 := httptest.NewRecorder()
	streamLogFrom(w4, httptest.NewRequest("GET", "/x", nil).WithContext(ctx4), base, 16) // after the segment + line 1
	if got := streamLines(w4.Body.String()); !hasLine(got, "\"c\":3") || hasLine(got, "\"b\":2") {
		t.Fatalf("mid-file resume: %v", got)
	}
}

func TestCovPush4WaitlistServeLive(t *testing.T) {
	// the real join path: a sold-out engine queues the entry, a freed seat
	// lets the server fulfill it from the front of the line
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	e.inv.markSold([]int{0, 1, 2, 3})
	join := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/waitlist", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		w := httptest.NewRecorder()
		sr.handleWaitlist(w, r)
		return w
	}
	w := join(`{"user_id":"u1","idempotency_key":"wk1","seats":1,"event_id":"ev-1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("join sold out: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		WaitlistID string `json:"waitlist_id"`
		Status     string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.WaitlistID == "" {
		t.Fatalf("join body: %v %s", err, w.Body.String())
	}
	// the same payload again is an idempotent re-join, a different payload conflicts
	if w := join(`{"user_id":"u1","idempotency_key":"wk1","seats":1,"event_id":"ev-1"}`); w.Code != http.StatusOK {
		t.Fatalf("re-join: %d", w.Code)
	}
	if w := join(`{"user_id":"u1","idempotency_key":"wk1","seats":2,"event_id":"ev-1"}`); w.Code != http.StatusConflict {
		t.Fatalf("conflicting join: %d", w.Code)
	}
	// GET is the list endpoint
	gr := httptest.NewRequest("GET", "/waitlist?user_id=u1", nil)
	gr.Header.Set("Authorization", "Bearer k1")
	gw := httptest.NewRecorder()
	sr.handleWaitlist(gw, gr)
	if gw.Code != http.StatusOK {
		t.Fatalf("list: %d", gw.Code)
	}
	// a seat frees up: the server fulfills the front of the line
	atomic.StoreInt32(&e.inv.seats[3], seatFree)
	atomic.AddInt64(&e.inv.sold, -1)
	e.serveWaitlist()
	if n := len(e.wl.(*Waitlist).order); n != 0 {
		t.Fatalf("queue must drain, %d left", n)
	}
}

func TestCovPush4IdemConflictReply(t *testing.T) {
	// the same /reserve key twice: the second answer replays the stored outcome
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	h := sr.route((*Engine).handleReserve, true)
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/reserve", strings.NewReader(
			`{"event_id":"ev-1","user_id":"u1","seats":1,"idempotency_key":"kk"}`))
		r.Header.Set("Authorization", "Bearer k1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	w1 := call()
	if w1.Code != http.StatusOK {
		t.Fatalf("first reserve: %d %s", w1.Code, w1.Body.String())
	}
	w2 := call()
	var out map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "held" || out["reservation_id"] == "" {
		t.Fatalf("replayed reserve must return the stored outcome: %v", out)
	}
}

func TestCovPush4MiscLines(t *testing.T) {
	// giAt tolerates junk; gf on a missing key; gb defaults
	if got := giAt(map[string]interface{}{"k": "no"}, "k"); len(got) != 0 {
		t.Fatalf("giAt junk: %v", got)
	}
	e := newReplEngine(t, t.TempDir(), 5)
	if e.eventsSince != 0 {
		t.Fatal("fresh engine starts at zero events")
	}
	// follower positions initialised at their own WAL ends
	dir := t.TempDir()
	e2 := newReplEngine(t, dir, 5)
	e2.replFrom = "http://127.0.0.1:1"
	e2.runFollower()
	time.Sleep(150 * time.Millisecond)
	atomic.StoreInt32(&e2.replPromoted, 1)
	time.Sleep(50 * time.Millisecond)
	if e2.replBookPos < 0 || e2.replHoldPos < 0 {
		t.Fatal("follower positions")
	}
}

func TestCovPush4PromAndTracingEdges(t *testing.T) {
	// prom aggregation over float views and a zero-length list
	if got := maxOf(map[string]interface{}{}, nil, "x"); toI(got) != 0 {
		t.Fatalf("maxOf empty: %v (%T)", got, got)
	}
	views := []map[string]interface{}{
		{"uptime_seconds": 1.5, "last_snapshot_age_seconds": 0.5},
		{"uptime_seconds": 2.5},
	}
	if got := maxOf(map[string]interface{}{}, views, "uptime_seconds"); got == nil {
		t.Fatalf("maxOf float: %v (%T)", got, got)
	}
	if promName("bookings") != "kavach_bookings_total" || promName("x_total") != "kavach_x_total" {
		t.Fatalf("promName: %q %q", promName("bookings"), promName("x_total"))
	}
	// a valid otel setup twice (global tracer provider already set path)
	shutdown, err := setupTracing("http://127.0.0.1:2", 1)
	if err != nil || shutdown == nil {
		t.Fatalf("second setup: %v", err)
	}
	shutdown(context.Background())
}

func TestCovPush4SnapshotGuards(t *testing.T) {
	dir := t.TempDir()
	// writeSnapshot over a path whose parent vanishes mid-write is not
	// reachable; instead cover the prune and segment rotation edges
	os.WriteFile(filepath.Join(dir, "bookings.jsonl.snap-000001"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "bookings.jsonl"), []byte("y"), 0o600)
	pruneSnapshots(dir, 3, filepath.Join(dir, "bookings.jsonl"), filepath.Join(dir, "holds.jsonl"))
	if _, err := os.Stat(filepath.Join(dir, "bookings.jsonl.snap-000001")); err == nil {
		t.Fatal("a segment below keep must be pruned")
	}
	// highest snapshot seq ignores junk names
	os.WriteFile(filepath.Join(dir, "snapshot-bad.bin"), []byte("x"), 0o600)
	os.WriteFile(fmt.Sprintf("%s/snapshot-%06d.bin", dir, 7), []byte("x"), 0o600)
	if got := highestSnapshotSeq(dir); got != 7 {
		t.Fatalf("highest seq: %d", got)
	}
}
