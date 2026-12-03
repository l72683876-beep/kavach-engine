package main

// Batch 8 of the 100% coverage push: runMain's setup branches, exercised
// through full boots that stop at an unusable bind address (every setup
// step before the bind has already run by then).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bootDead = "-addr-dead" // never used as a flag; see deadArgs

func deadArgs(extra ...string) []string {
	return append([]string{"-addr", "127.0.0.1:99999"}, extra...) // an invalid port: the bind refuses instantly
}

func TestCovPush7RunMainSetupBranches(t *testing.T) {
	dir := t.TempDir()
	// shared Redis buckets and the shared FIFO line both fall back cleanly
	if err := runMain(deadArgs("-redis", "redis://127.0.0.1:1", "-global-rate", "10",
		"-global-burst", "20", "-log", filepath.Join(dir, "b.jsonl"),
		"-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// the monitor off switch leaves no monitor to wire
	if err := runMain(deadArgs("-monitor-off", "-log", filepath.Join(dir, "b.jsonl"),
		"-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// chaos knobs and an otel endpoint wire up before the bind
	if err := runMain(deadArgs("-chaos-stall-ms", "5", "-chaos-prob", "0.5",
		"-otel-endpoint", "http://127.0.0.1:1", "-log", filepath.Join(dir, "b.jsonl"),
		"-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// per-tenant HMAC secrets parse
	if err := runMain(deadArgs("-api-keys", "k1:t1", "-hmac-secrets", "t1:s1,t2:s2",
		"-log", filepath.Join(dir, "b.jsonl"), "-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// a webhook and a snapshot trigger spawn with the engine
	if err := runMain(deadArgs("-webhook-url", "http://127.0.0.1:1", "-snapshot-every", "5",
		"-snapshot-interval", "60", "-log", filepath.Join(dir, "b.jsonl"),
		"-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// SKUs alongside peers: the node-local warning, and this node found in the list
	if err := runMain(deadArgs("-skus", "vip=5", "-peers", "127.0.0.1:99999,127.0.0.1:2",
		"-log", filepath.Join(dir, "b.jsonl"), "-holds-log", filepath.Join(dir, "h.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	// this node listed SECOND: the slice offset needs the preceding peer's
	// seat count, which no live peer answers, so the boot stops hard
	err := runMain([]string{"-addr", "127.0.0.1:1", "-peers", "127.0.0.1:2,127.0.0.1:1", // fails at the offset, never at the bind
		"-log", filepath.Join(dir, "b2.jsonl"), "-holds-log", filepath.Join(dir, "h2.jsonl")})
	if err == nil || !strings.Contains(err.Error(), "slice offset") {
		t.Fatalf("a second-listed peer must stop at the offset: %v", err)
	}
	// multi-shard boot: per-shard state directories get created
	if err := runMain(deadArgs("-shards", "3", "-log", filepath.Join(dir, "b3.jsonl"),
		"-holds-log", filepath.Join(dir, "h3.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
	if _, err := os.Stat(filepath.Join(dir, "shard-00")); err != nil {
		t.Fatal("per-shard state directories must exist after the boot attempt")
	}
	// the Postgres sink is refused before the bind when the DSN cannot dial
	err = runMain(deadArgs("-pg-dsn", "postgres://user@127.0.0.1:1/db?sslmode=disable",
		"-node-id", "n1", "-log", filepath.Join(dir, "b4.jsonl"),
		"-holds-log", filepath.Join(dir, "h4.jsonl")))
	if err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("a dead Postgres DSN must stop the boot: %v", err)
	}
	// a follower boots with the replication channel wired
	if err := runMain(deadArgs("-replicate-key", "rk", "-replicate-secret", "rs",
		"-replicate-from", "http://127.0.0.1:1", "-log", filepath.Join(dir, "b5.jsonl"),
		"-holds-log", filepath.Join(dir, "h5.jsonl"))); err == nil {
		t.Fatal("a dead bind must stop the boot")
	}
}

func TestCovPush7RunMainConfigFile(t *testing.T) {
	dir := t.TempDir()
	// every key the config file can carry; CLI flags stay unset so the
	// file's values flow through the apply path
	cfg := filepath.Join(dir, "full.kcl")
	os.WriteFile(cfg, []byte(strings.Join([]string{
		"sale Diwali booking",
		"seats 30",
		"listen 127.0.0.1:99999",
		"workers 4",
		"hold-ttl 45",
		"waitlist-cap 20",
		"waitlist-webhook http://127.0.0.1:1",
		"api-keys k1:t1",
		"hmac-secret s1",
		"chaos-stall 5",
		"chaos-prob 0.2",
		"node n1",
		"rate-limit-user 5 10",
		"rate-limit-ip 50 100",
		"bookings-log " + filepath.Join(dir, "b.jsonl"),
		"holds-log " + filepath.Join(dir, "h.jsonl"),
	}, "\n")), 0o600)
	if err := runMain([]string{"-config", cfg}); err == nil {
		t.Fatal("the configured dead bind must stop the boot")
	}
	// a config that the parser refuses
	bad := filepath.Join(dir, "junk.kcl")
	os.WriteFile(bad, []byte("nonsense-key 5\n"), 0o600)
	if err := runMain([]string{"-config", bad, "-addr", "127.0.0.1:1"}); err == nil {
		t.Fatal("an unknown config key must stop the boot")
	}
}
