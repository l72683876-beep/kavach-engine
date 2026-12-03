//go:build !redis

package main

import (
	"strings"
	"testing"
)

// The no-redis build ships self-explanatory stubs: a pg sink and a redis
// limiter/waitlist that say what they need instead of failing silently.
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
