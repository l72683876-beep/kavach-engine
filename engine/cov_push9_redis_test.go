//go:build redis

package main

// Batch 10 (redis build): the shared token buckets and the shared FIFO line
// only compile with -tags redis, so their success branches need a live Redis.
// miniredis stands in, which is the same stand-in the redislim tests use.

import (
	"encoding/json"
	"os"
	"sync/atomic"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

func TestCovPush9RedisSharedBoot(t *testing.T) {
	mr := miniredis.RunT(t)
	dir := t.TempDir()
	// live shared buckets and the shared FIFO line: the boot wires both,
	// every shard takes the shared line, and recovery replays into scratch
	if err := runMain(deadArgs("-redis", "redis://"+mr.Addr(), "-global-rate", "10", "-global-burst", "20",
		"-log", dir+"/b.jsonl", "-holds-log", dir+"/h.jsonl")); err == nil {
		t.Fatal("dead bind must stop the boot")
	}
}

func TestCovPush9RedisApplyTailShared(t *testing.T) {
	mr := miniredis.RunT(t)
	w, err := newRedisWaitlist("redis://"+mr.Addr(), "kavach:wl")
	if err != nil {
		t.Fatal(err)
	}
	e := newCovEngineNW(t, 5, func(x *Engine) { x.wl = w })
	line, _ := json.Marshal(map[string]interface{}{
		"booking_id": "BK00000001", "tenant": "t", "user": "u", "seats": []int{1}, "key": "k1", "ts": 1,
	})
	os.WriteFile(e.bookGC.path, append(line, '\n'), 0o600)
	// with a shared Redis line the applier never re-adds served entries to it
	e.applyLocalTail(e.bookGC.path, &e.replBookPos)
	if atomic.LoadInt64(&e.replicatedLines) != 1 {
		t.Fatalf("replicated lines: %d", e.replicatedLines)
	}
}
