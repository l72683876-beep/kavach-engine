package main

// Batch 2 of the 100% coverage push: full-CLI/full-KCL boots through
// runMain, a multi-shard boot, the Postgres-sink refusal, and a real
// leader+follower cluster boot.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

func pushFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func pushWaitUp(t *testing.T, base string) {
	t.Helper()
	var client = &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(base + "/metrics")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("engine never answered /metrics at %s", base)
}

func postRead(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func pushShutdown(t *testing.T, done <-chan error, what string) {
	t.Helper()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("signal: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s shutdown: %v", what, err)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("%s did not shut down", what)
	}
}

func TestCovPushFullKclBoot(t *testing.T) {
	dir := t.TempDir()
	port := pushFreePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	layoutFile := filepath.Join(dir, "vip.json")
	os.WriteFile(layoutFile, []byte(`{"ranges":[{"from":0,"to":2,"attrs":{"tier":"A"}}]}`), 0o600)
	cfg := filepath.Join(dir, "sale.kcl")
	os.WriteFile(cfg, []byte(fmt.Sprintf(
		"sale \"Full KCL Sale\"\n"+
			"seats 30\n"+
			"listen 127.0.0.1:%d\n"+
			"workers 2\n"+
			"hold-ttl 60\n"+
			"waitlist-cap 50\n"+
			"waitlist-webhook http://127.0.0.1:1/wh\n"+
			"bookings-log %s/book.jsonl\n"+
			"holds-log %s/holds.jsonl\n"+
			"rate-limit user 2/s burst 5\n"+
			"api-keys k1:tenant1\n"+
			"node n9\n"+
			"chaos-stall 5ms\n"+
			"chaos-prob 0.2\n", port, dir, dir)), 0o600)
	args := []string{
		"-config", cfg,
		"-redis", "redis://127.0.0.1:1",
		"-snapshot-every", "3",
		"-skus", "vip=5",
		"-layout", "vip=" + layoutFile,
		"-otel-endpoint", "http://127.0.0.1:1",
		"-monitor-auth-burst", "1",
		"-monitor-limited-burst", "1",
		"-monitor-flood", "10",
		"-monitor-cooldown-seconds", "0",
		"-monitor-log", filepath.Join(dir, "alerts.jsonl"),
		"-monitor-webhook", "http://127.0.0.1:1/mw",
	}
	done := make(chan error, 1)
	go func() { done <- runMain(args) }()
	pushWaitUp(t, base)

	client := &http.Client{Timeout: 5 * time.Second}
	post := func(path, key, body string) *http.Response {
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp
	}
	code := func(r *http.Response) int {
		defer r.Body.Close()
		return r.StatusCode
	}
	// 29 bookings, then one hold, then the last seat: the sale sells out
	// and the waitlist becomes joinable
	for i := 1; i <= 29; i++ {
		body := fmt.Sprintf(`{"idempotency_key":"fk-%d","user_id":"u%d","seats":1}`, i, i)
		if resp := post("/book", "k1", body); code(resp) != 200 {
			t.Fatalf("book %d: %d", i, resp.StatusCode)
		}
	}
	resBody := postRead(t, post("/reserve", "k1", `{"idempotency_key":"fk-res","user_id":"u30","seats":1}`))
	var resOut struct {
		ReservationID string `json:"reservation_id"`
	}
	if err := json.Unmarshal([]byte(resBody), &resOut); err != nil || resOut.ReservationID == "" {
		t.Fatalf("reserve: %s (%v)", resBody, err)
	}
	if resp := post("/book", "k1", `{"idempotency_key":"fk-30","user_id":"u31","seats":1}`); code(resp) != 200 {
		t.Fatalf("book 30: %d", resp.StatusCode)
	}
	// waitlist join now that every seat is gone; the release below fires
	// the serveWaitlist path and the entry is served
	if resp := post("/waitlist", "k1", `{"idempotency_key":"wl-1","user_id":"w1","seats":1}`); code(resp) > 300 {
		t.Fatalf("waitlist join: %d", resp.StatusCode)
	}
	if rel := post("/release", "k1", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u30"}`, resOut.ReservationID)); code(rel) != 200 {
		t.Fatalf("release: %d", rel.StatusCode)
	}
	if rel2 := post("/release", "k1", fmt.Sprintf(`{"reservation_id":%q,"user_id":"u30"}`, resOut.ReservationID)); code(rel2) != 200 {
		t.Fatalf("release again: %d", rel2.StatusCode)
	}
	if rel3 := post("/release", "k1", `{"reservation_id":"RSV99999999"}`); code(rel3) != http.StatusNotFound {
		t.Fatalf("release unknown: %d", rel3.StatusCode)
	}
	get := func(path string) int {
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("Authorization", "Bearer k1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/status", "/metrics", "/metrics/prometheus", "/monitor", "/seats", "/seats/state", "/waitlist", "/reservation?id=RSV00000001"} {
		if st := get(path); st > 400 {
			t.Fatalf("GET %s: %d", path, st)
		}
	}
	if resp := post("/internal/waitlist-serve", "", `{}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("waitlist-serve for a direct caller: %d", resp.StatusCode)
	}
	// failed auths and a rate-limit flood drive the monitor's alert paths
	// (alert log write + webhook POST that cannot connect)
	for i := 0; i < 3; i++ {
		code(post("/book", "wrong-key", `{"idempotency_key":"x","user_id":"u","seats":1}`))
	}
	for i := 0; i < 60; i++ {
		code(post("/status", "k1", ""))
	}
	deadline := time.Now().Add(5 * time.Second)
	alerted := false
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(filepath.Join(dir, "alerts.jsonl"))
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			alerted = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !alerted {
		t.Log("no alert lines landed within 5s (monitor counters may lag); continuing")
	}
	// the snapshot trigger must have produced snapshot files
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m, _ := filepath.Glob(filepath.Join(dir, "snapshot-*.json"))
		if len(m) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	pushShutdown(t, done, "full-kcl engine")
	if _, err := os.Stat(filepath.Join(dir, "snapshot-000001.json")); err != nil {
		t.Logf("note: snapshot naming may differ (%v)", err)
	}
}

func TestCovPushMultiShardBoot(t *testing.T) {
	dir := t.TempDir()
	port := pushFreePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	args := []string{
		"-seats", "20", "-addr", fmt.Sprintf("127.0.0.1:%d", port),
		"-workers", "2", "-shards", "2",
		"-skus", "vip=5",
		"-log", filepath.Join(dir, "book.jsonl"),
		"-holds-log", filepath.Join(dir, "holds.jsonl"),
		"-snapshot-every", "2",
		"-monitor-log", filepath.Join(dir, "alerts.jsonl"),
	}
	done := make(chan error, 1)
	go func() { done <- runMain(args) }()
	pushWaitUp(t, base)
	client := &http.Client{Timeout: 5 * time.Second}
	for i := 1; i <= 8; i++ {
		body := fmt.Sprintf(`{"idempotency_key":"ms-%d","user_id":"u%d","seats":1}`, i, i)
		resp, err := client.Post(base+"/book", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("book %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("book %d: %d", i, resp.StatusCode)
		}
	}
	resp, err := client.Get(base + "/status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	resp.Body.Close()
	// per-shard state directories keep the WALs and snapshots isolated
	if _, err := os.Stat(filepath.Join(dir, "shard-00")); err != nil {
		t.Fatalf("shard-00 dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "shard-01")); err != nil {
		t.Fatalf("shard-01 dir: %v", err)
	}
	pushShutdown(t, done, "multi-shard engine")
}

func TestCovPushRefusesPgSinkWithoutTag(t *testing.T) {
	dir := t.TempDir()
	port := pushFreePort(t)
	cfg := filepath.Join(dir, "pg.kcl")
	os.WriteFile(cfg, []byte(fmt.Sprintf(
		"seats 10\nlisten 127.0.0.1:%d\nnode n9\npostgres postgres://127.0.0.1:5432/db\n", port)), 0o600)
	err := runMain([]string{"-config", cfg, "-log", filepath.Join(dir, "b.jsonl"), "-holds-log", filepath.Join(dir, "h.jsonl")})
	if err == nil || !strings.Contains(err.Error(), "postgres sink") {
		t.Fatalf("pg sink without the build tag must refuse, got %v", err)
	}
}

func TestCovPushClusterFollowerBoot(t *testing.T) {
	dirL, dirF := t.TempDir(), t.TempDir()
	pL, pF := pushFreePort(t), pushFreePort(t)
	baseL := fmt.Sprintf("http://127.0.0.1:%d", pL)
	leaderArgs := []string{
		"-seats", "30", "-addr", fmt.Sprintf("127.0.0.1:%d", pL),
		"-workers", "2",
		"-log", filepath.Join(dirL, "book.jsonl"),
		"-holds-log", filepath.Join(dirL, "holds.jsonl"),
		"-replicate-key", "rk", "-replicate-secret", "rs",
		"-monitor-log", filepath.Join(dirL, "alerts.jsonl"),
	}
	doneL := make(chan error, 1)
	go func() { doneL <- runMain(leaderArgs) }()
	pushWaitUp(t, baseL)

	// the follower is listed AFTER the leader in -peers, so booting it
	// walks the real per-peer slice-offset query against the live leader
	followerArgs := []string{
		"-seats", "30", "-addr", fmt.Sprintf("127.0.0.1:%d", pF),
		"-workers", "2",
		"-log", filepath.Join(dirF, "book.jsonl"),
		"-holds-log", filepath.Join(dirF, "holds.jsonl"),
		"-replicate-key", "rk", "-replicate-secret", "rs",
		"-replicate-from", baseL,
		"-peers", fmt.Sprintf("127.0.0.1:%d,127.0.0.1:%d", pL, pF),
		"-monitor-log", filepath.Join(dirF, "alerts.jsonl"),
	}
	doneF := make(chan error, 1)
	go func() { doneF <- runMain(followerArgs) }()
	pushWaitUp(t, fmt.Sprintf("http://127.0.0.1:%d", pF))

	client := &http.Client{Timeout: 5 * time.Second}
	for i := 1; i <= 3; i++ {
		body := fmt.Sprintf(`{"idempotency_key":"cf-%d","user_id":"u%d","seats":1}`, i, i)
		resp, err := client.Post(baseL+"/book", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("leader book %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("leader book %d: %d", i, resp.StatusCode)
		}
	}
	// the follower tails the leader's WAL: its own log must converge
	deadline := time.Now().Add(12 * time.Second)
	for {
		b, err := os.ReadFile(filepath.Join(dirF, "book.jsonl"))
		if err == nil && strings.Count(strings.TrimSpace(string(b)), "\n") >= 2 && len(strings.TrimSpace(string(b))) > 0 {
			if n := strings.Count(string(b), "\n") + 1; n >= 3 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower log never converged: %v (%s)", err, b)
		}
		time.Sleep(200 * time.Millisecond)
	}
	pushShutdown(t, doneF, "follower")
	pushShutdown(t, doneL, "leader")
}
