package main

// The engine boots for real here: flags, config file, recovery, routes and
// HTTP all run in process, and a booking goes through the whole pipeline.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCovRunMainRefusesBadStartups(t *testing.T) {
	dir := t.TempDir()
	dead := []string{"-addr", "127.0.0.1:1"} // port 1: even an unexpected pass dies at bind time
	if err := runMain(append(append([]string{}, dead...), "-no-such-flag")); err == nil {
		t.Fatal("an unknown flag must not boot the engine")
	}
	bad := filepath.Join(dir, "bad.kcl")
	os.WriteFile(bad, []byte("seats 0\n"), 0o600)
	if err := runMain(append(append([]string{}, dead...), "-config", bad)); err == nil || !strings.Contains(err.Error(), "seats") {
		t.Fatalf("a bad config file must stop the boot: %v", err)
	}
	if err := runMain(append(append([]string{}, dead...), "-config", filepath.Join(dir, "missing.kcl"))); err == nil {
		t.Fatal("a missing config file must stop the boot")
	}
	for _, spec := range []string{"vip", "default=5", "vip=zero", "vip=0"} {
		if err := runMain(append(append([]string{}, dead...), "-skus", spec)); err == nil {
			t.Fatalf("-skus %q must be refused", spec)
		}
	}
	if err := runMain(append(append([]string{}, dead...), "-layout", "vip")); err == nil {
		t.Fatal("a layout without a path must be refused")
	}
	if err := runMain(append(append([]string{}, dead...), "-layout", "vip="+filepath.Join(dir, "nope.json"))); err == nil {
		t.Fatal("a missing layout file must be refused")
	}
	badLayout := filepath.Join(dir, "bad.json")
	os.WriteFile(badLayout, []byte(`{"ranges":[{"from":5,"to":3}]}`), 0o600)
	if err := runMain(append(append([]string{}, dead...), "-layout", "vip="+badLayout)); err == nil {
		t.Fatal("an invalid layout must be refused")
	}
	if err := runMain([]string{"-addr", "127.0.0.1:1", "-peers", "127.0.0.1:2"}); err == nil || !strings.Contains(err.Error(), "not in -peers") {
		t.Fatalf("an addr outside -peers must stop the boot: %v", err)
	}
	if err := runMain(append(append([]string{}, dead...), "-shards", "65")); err == nil {
		t.Fatal("more than 64 shards must stop the boot")
	}
	if err := runMain(append(append([]string{}, dead...), "-shards", "2", "-peers", "127.0.0.1:1")); err == nil {
		t.Fatal("shards with peers must stop the boot")
	}
}

func TestCovEngineBootsAndServes(t *testing.T) {
	dir := t.TempDir()
	// take a free port, then use it for the engine
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "sale.kcl")
	os.WriteFile(cfg, []byte(fmt.Sprintf("seats 50\nlisten 127.0.0.1:%d\nworkers 2\nhold-ttl 60\n", port)), 0o600)
	args := []string{
		"-config", cfg,
		"-snapshot-every", "5",
		"-log", filepath.Join(dir, "bookings.jsonl"),
		"-holds-log", filepath.Join(dir, "holds.jsonl"),
		"-monitor-log", filepath.Join(dir, "alerts.jsonl"),
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	done := make(chan error, 1)
	go func() { done <- runMain(args) }()

	var client = &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(15 * time.Second)
	up := false
	for time.Now().Before(deadline) {
		resp, err := client.Get(base + "/metrics")
		if err == nil {
			resp.Body.Close()
			up = resp.StatusCode == 200
			if up {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		select {
		case err := <-done:
			t.Fatalf("engine never came up: %v", err)
		default:
			t.Fatal("engine never answered /metrics")
		}
	}
	// one booking through the whole stack
	resp, err := client.Post(base+"/book", "application/json", strings.NewReader(`{"idempotency_key":"boot-1","user_id":"boot-user","seats":1}`))
	if err != nil {
		t.Fatalf("book: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("book: %d", resp.StatusCode)
	}
	// graceful shutdown on SIGTERM: the boot returns cleanly
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("signal: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not shut down")
	}
}
