package main

// Batch 9 of the 100% coverage push: the booking worker's idempotency
// branches driven directly, ring-forwarding call sites on the real
// handlers, the shared-waitlist peer probe, multi-SKU booking, and the
// snapshot apply path for reservations, the waitlist and idem entries.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCovPush8WorkerIdemBranches(t *testing.T) {
	e := newCovEngine(t, 10)
	call := func(key, fp string, seats int) Result {
		j := &job{key: key, tenant: "t", user: "u", fp: fp, seats: seats, resp: make(chan Result, 1)}
		e.queue <- j
		return <-j.resp
	}
	first := call("wk", "fp1", 2)
	if first.Status == "" {
		t.Fatalf("first job: %+v", first)
	}
	if first.BookingID == "" || len(first.Seats) != 2 {
		t.Fatalf("first job result incomplete: %+v", first)
	}
	// the same key with a different fingerprint is a conflict
	if got := call("wk", "fp2", 2); got.Status != "idempotency_conflict" {
		t.Fatalf("conflict: %+v", got)
	}
	// the same key with the same fingerprint replays the stored answer
	if got := call("wk", "fp1", 2); got.Status != first.Status {
		t.Fatalf("replay: %+v vs %+v", got, first)
	}
}

func TestCovPush8ForwardCallSites(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "peer"})
	}))
	defer live.Close()
	host := strings.TrimPrefix(live.URL, "http://")
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	e.peers = []string{"node-self", host}
	e.selfIdx = 0
	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		switch path {
		case "/transfer":
			NewShardRouter([]*Engine{e}).scan((*Engine).handleTransfer, true)(w, r)
		case "/release":
			NewShardRouter([]*Engine{e}).scan((*Engine).handleRelease, true)(w, r)
		}
		return w
	}
	// an id this node does not hold: the ring forwards and relays the answer
	if w := post("/transfer", `{"reservation_id":"RSVNOPE","to_user":"u2"}`); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "peer") {
		t.Fatalf("transfer forward: %d %s", w.Code, w.Body.String())
	}
	if w := post("/release", `{"reservation_id":"RSVNOPE"}`); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "peer") {
		t.Fatalf("release forward: %d %s", w.Code, w.Body.String())
	}
	// status forwards an unknown idempotency key around the ring
	r := httptest.NewRequest("GET", "/status?idempotency_key=nope", nil)
	r.Header.Set("Authorization", "Bearer k1")
	w := httptest.NewRecorder()
	e.handleStatus(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "peer") {
		t.Fatalf("status forward: %d %s", w.Code, w.Body.String())
	}
}

func TestCovPush8SharedWaitlistProbe(t *testing.T) {
	e := newCovEngine(t, 4, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	sr := NewShardRouter([]*Engine{e})
	e.inv.markSold([]int{0, 1, 2, 3})
	r := httptest.NewRequest("POST", "/waitlist", strings.NewReader(
		`{"user_id":"u1","idempotency_key":"wk1","seats":1,"event_id":"ev-1"}`))
	r.Header.Set("Authorization", "Bearer k1")
	w := httptest.NewRecorder()
	sr.handleWaitlist(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	// the shared line with peers: a serve that cannot fill locally probes
	// the ring once
	e.wlShared = true
	e.peers = []string{"node-self", "127.0.0.1:1"}
	e.serveWaitlist()
	time.Sleep(300 * time.Millisecond)
}

func TestCovPush8MultiSKUBook(t *testing.T) {
	// multi-SKU purchases run as a hold plus a confirm
	e := newCovEngine(t, 10, func(x *Engine) { x.auth = NewAuth("k1:t1", "") })
	e.skus["vip"] = NewInventory(4, 0)
	sr := NewShardRouter([]*Engine{e})
	call := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer k1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		sr.route((*Engine).handleReserve, true)(w, r)
		return w
	}
	w := call("/reserve", `{"items":[{"sku":"vip","count":1}],"user_id":"u1","idempotency_key":"mk1","event_id":"ev-1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("multi-sku reserve: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		ReservationID string `json:"reservation_id"`
		Status        string `json:"status"`
		Items         []struct {
			SKU   string `json:"sku"`
			Seats []int  `json:"seats"`
		} `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != "held" || out.ReservationID == "" || len(out.Items) != 1 || out.Items[0].SKU != "vip" {
		t.Fatalf("multi-sku reserve response: %+v", out)
	}
	// confirm it: the seats become sold, the response carries the items
	cr := httptest.NewRequest("POST", "/confirm", strings.NewReader(
		`{"reservation_id":"` + out.ReservationID + `","user_id":"u1"}`))
	cr.Header.Set("Authorization", "Bearer k1")
	cw := httptest.NewRecorder()
	sr.scan((*Engine).handleConfirm, true)(cw, cr)
	if cw.Code != http.StatusOK {
		t.Fatalf("multi-sku confirm: %d %s", cw.Code, cw.Body.String())
	}
	if _, sold, _ := e.skus["vip"].stats(); sold != 1 {
		t.Fatalf("vip sold: %d", sold)
	}
}

func TestCovPush8SnapshotApplyFullState(t *testing.T) {
	dir := t.TempDir()
	// a snapshot carrying reservations, waitlist entries and idem entries
	now := time.Now()
	p := &snapshotPayload{
		Seq: 9, Seats: []int32{seatSold, seatFree, seatHeld, seatFree}, SeatOffset: 0,
		Bid: 3, Rid: 2, WaitlistSeq: 7,
		Reservations: []snapReservation{{
			ID: "RSV00000001", Tenant: "t", User: "u", Seats: []int{2},
			State: resHeld, CreatedAt: now.Add(-time.Minute).UnixNano(),
			ExpiresAt: now.Add(time.Minute).UnixNano(),
		}},
		Waitlist: []snapWaitEntry{{ID: "WL00000001", Tenant: "t", User: "u", Seats: 2,
			QueuedAt: now.Add(-2 * time.Minute).UnixNano()}},
		Idem: map[string]snapIdem{"t|k1": {Status: "confirmed", Seats: []int{0},
			BookingID: "BK00000001", Fingerprint: "fp", LastSeen: now.UnixNano()}},
	}
	if err := writeSnapshot(dir, 9, p); err != nil {
		t.Fatal(err)
	}
	inv := NewInventory(4, 0)
	res := NewReservationStore()
	wl := NewWaitlist()
	idem := NewIdemStore()
	bid, rid, wseq := new(uint64), new(uint64), new(uint64)
	seq, b, r, wq, lines := recoverState(dir, filepath.Join(dir, "b.jsonl"),
		filepath.Join(dir, "h.jsonl"), inv, res, wl, idem, time.Minute,
		bid, rid, wseq, nil)
	if seq != 9 || b != 0 || r != 0 || wq != 0 || lines != 0 {
		t.Fatalf("recover from full snapshot: %d %d %d %d %d", seq, b, r, wq, lines)
	}
	if *bid != 3 || *rid != 2 || *wseq != 7 {
		t.Fatalf("counters: %d %d %d", *bid, *rid, *wseq)
	}
	if res2, ok := res.get("RSV00000001"); !ok || res2.User != "u" {
		t.Fatalf("reservation not restored: %v", ok)
	} else if res2.ExpiresAt.UnixNano() != p.Reservations[0].ExpiresAt {
		t.Fatal("expiry not restored")
	}
	found := false
	for _, w2 := range wl.snapshot() {
		if w2.ID == "WL00000001" && w2.Seats == 2 {
			found = true
		}
	}
	if !found {
		t.Fatal("waitlist entry not restored")
	}
	if ent, ok := idem.lookup("t", "k1"); !ok || ent.Status != "confirmed" {
		t.Fatalf("idem entry not restored: %v", ok)
	}
	// a seat state snapshot round trip too
	if _, sold, held := inv.stats(); sold != 1 || held != 1 {
		t.Fatalf("seat states: sold=%d held=%d", sold, held)
	}
}

func TestCovPush8RunSnapshotHoldRotateFail(t *testing.T) {
	dir := t.TempDir()
	e := newReplEngine(t, dir, 10)
	// the holds rotation target is a directory: the booking log rotates,
	// the hold rotation refuses, and the engine keeps its logs
	os.Mkdir(e.holdGC.path+".snap-1", 0o700)
	err := e.runSnapshot()
	if err == nil || !strings.Contains(err.Error(), "rotate holds") {
		t.Fatalf("hold rotate failure must surface: %v", err)
	}
}
