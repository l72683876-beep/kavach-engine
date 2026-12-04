package kcl

// The 100% push: every reject branch of every KCL setting, the duration and
// rate unit tables, the validate() guards a parser can never trip directly,
// and the nil-Set mark on a hand-built Config.

import "testing"

func TestCovPushKclRejectsEveryBadValue(t *testing.T) {
	bad := []string{
		"sale",
		"sale a b",
		"seats",
		"seats abc",
		"seats 0",
		"listen",
		"listen a b",
		"workers",
		"workers 0",
		"hold-ttl",
		"hold-ttl 500ms",
		"hold-ttl abc",
		"waitlist-cap",
		"waitlist-cap -1",
		"waitlist-cap abc",
		"bookings-log",
		"holds-log",
		"waitlist-webhook",
		"rate-limit widget 2/s",
		"rate-limit user",
		"rate-limit user abc/s",
		"rate-limit user -1/s",
		"rate-limit user 2/s burst x",
		"rate-limit user 2/s twice 1",
		"api-keys",
		"api-keys key1shopA",
		"hmac-secret",
		"node",
		"peers",
		"peers localhost",
		"postgres",
		"postgres mysql://x",
		"chaos-stall",
		"chaos-stall abc",
		"chaos-prob",
		"chaos-prob abc",
		"chaos-prob 1",
		"frobnicate 1",
		`sale "unterminated`,
	}
	for _, line := range bad {
		if _, err := Parse(line); err == nil {
			t.Errorf("must reject: %q", line)
		}
	}
	if _, err := Parse("seats 10\nseats 20"); err == nil {
		t.Error("a repeated setting must be rejected")
	}
}

func TestCovPushKclAcceptsEverySetting(t *testing.T) {
	good := "sale \"Push Sale\"\n" +
		"seats 10\n" +
		"listen 127.0.0.1:8080\n" +
		"workers 4\n" +
		"hold-ttl 5m\n" +
		"waitlist-cap 5\n" +
		"bookings-log b.jsonl\n" +
		"holds-log h.jsonl\n" +
		"waitlist-webhook http://x/wh\n" +
		"rate-limit user 60/m burst 2\n" +
		"rate-limit ip 7200/h\n" +
		"api-keys k:t\n" +
		"hmac-secret s\n" +
		"node n1\n" +
		"peers 127.0.0.1:1,127.0.0.1:2\n" +
		"postgres postgresql://u@h:5432/d\n" +
		"chaos-stall 50ms\n" +
		"chaos-prob 0.1\n"
	cfg, err := Parse(good)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if cfg.SaleLabel != "Push Sale" || cfg.Seats != 10 || cfg.Workers != 4 ||
		cfg.HoldTTLSeconds != 300 || cfg.WaitlistCap != 5 || cfg.UserBurst != 2 ||
		cfg.UserRate != 1 || cfg.IPRate != 2 || cfg.NodeID != "n1" ||
		cfg.ChaosStallMs != 50 || cfg.ChaosProb != 0.1 {
		t.Fatalf("parsed values: %+v", cfg)
	}
	for _, name := range []string{"seats", "listen", "workers", "hold-ttl", "waitlist-cap",
		"bookings-log", "holds-log", "waitlist-webhook", "rate-limit-user", "rate-limit-ip",
		"api-keys", "hmac-secret", "node", "peers", "postgres", "chaos-stall", "chaos-prob"} {
		if !cfg.Set[name] {
			t.Errorf("setting %q not marked as set", name)
		}
	}
	// the unit tables, called directly so every branch is reachable
	for v, want := range map[string]float64{"5m": 300, "1h": 3600, "50ms": 0.05, "2": 2} {
		got, err := parseDuration(v)
		if err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v %v", v, got, err)
		}
	}
	if _, err := parseDuration("abc"); err == nil {
		t.Error("parseDuration must reject garbage")
	}
	for v, want := range map[string]float64{"5/s": 5, "60/m": 1, "7200/h": 2} {
		got, err := parseRate(v)
		if err != nil || got != want {
			t.Errorf("parseRate(%q) = %v %v", v, got, err)
		}
	}
	for _, v := range []string{"5", "5/x", "-1/s"} {
		if _, err := parseRate(v); err == nil {
			t.Errorf("parseRate must reject %q", v)
		}
	}
}

func TestCovPushKclValidateGuards(t *testing.T) {
	// these guards protect a hand-built Config (or a future parser change):
	// feed one directly
	mk := func(set []string) *Config {
		cfg := &Config{Set: map[string]bool{}}
		for _, name := range set {
			cfg.mark(name)
		}
		return cfg
	}
	cfg := mk([]string{"seats", "workers", "hold-ttl", "rate-limit-user", "rate-limit-ip"})
	if err := validate(cfg); err == nil {
		t.Fatal("an all-zero marked config must fail validation")
	}
	cfg.Seats, cfg.Workers, cfg.HoldTTLSeconds = 1, 1, 1
	cfg.UserRate, cfg.IPRate = 1, 1
	if err := validate(cfg); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	// ParseFile on a missing file
	if _, err := ParseFile("/nonexistent/nope.kcl"); err == nil {
		t.Fatal("missing config file must error")
	}
	// mark on a Config with no Set map yet
	fresh := &Config{}
	fresh.mark("seats")
	if !fresh.Set["seats"] {
		t.Fatal("mark must create the Set map")
	}
}
