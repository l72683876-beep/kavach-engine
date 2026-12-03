package main

import (
	"sync/atomic"
	"testing"
)

// Layout coverage: validation, attribute lookup with a negative "to the
// end" range, filter matching, and takeMatching's pick/rollback paths.

func TestCovLayoutValidateRejectsBadSpans(t *testing.T) {
	cases := map[string]*Layout{
		"from below zero": {Ranges: []SeatRange{{From: -1, To: 2}}},
		"to below from":   {Ranges: []SeatRange{{From: 5, To: 3}}},
		"empty span":      {Ranges: []SeatRange{{From: 0, To: 0}}},
	}
	for name, l := range cases {
		if err := l.validate(); err == nil {
			t.Fatalf("%s must fail validation", name)
		}
	}
	good := &Layout{Ranges: []SeatRange{{From: 0, To: 4}, {From: 5, To: -1}}}
	if err := good.validate(); err != nil {
		t.Fatalf("a valid layout must validate: %v", err)
	}
}

func TestCovLayoutAttrsFor(t *testing.T) {
	l := &Layout{Ranges: []SeatRange{
		{From: 0, To: 2, Attrs: map[string]string{"tier": "low"}},
		{From: 3, To: -1, Attrs: map[string]string{"tier": "vip"}},
	}}
	if got := l.attrsFor(1); got["tier"] != "low" {
		t.Fatalf("first range lost: %v", got)
	}
	if got := l.attrsFor(99); got["tier"] != "vip" {
		t.Fatalf("negative to must reach the end of the inventory: %v", got)
	}
	if got := l.attrsFor(3); got["tier"] != "vip" {
		t.Fatalf("first matching range wins: %v", got)
	}
	bare := &Layout{Ranges: []SeatRange{{From: 0, To: 2}}}
	if bare.attrsFor(0) != nil {
		t.Fatal("a range with no attrs returns none")
	}
	if bare.attrsFor(5) != nil {
		t.Fatal("an uncovered index carries no attributes")
	}
	if (&Layout{}).attrsFor(0) != nil {
		t.Fatal("an empty layout carries no attributes")
	}
}

func TestCovAttrsMatch(t *testing.T) {
	if attrsMatch(nil, map[string]string{"tier": "vip"}) {
		t.Fatal("nil attributes cannot satisfy a filter")
	}
	have := map[string]string{"tier": "vip"}
	if attrsMatch(have, map[string]string{"tier": "low"}) {
		t.Fatal("a value mismatch cannot satisfy the filter")
	}
	if attrsMatch(have, map[string]string{"tier": "vip", "row": "1"}) {
		t.Fatal("a missing key cannot satisfy the filter")
	}
	if !attrsMatch(have, map[string]string{"tier": "vip"}) {
		t.Fatal("an exact match must satisfy the filter")
	}
	if !attrsMatch(nil, nil) {
		t.Fatal("no filter wanted, nothing held: match")
	}
}

func TestCovTakeMatching(t *testing.T) {
	inv := NewInventory(6, 100)
	layout := &Layout{Ranges: []SeatRange{
		{From: 0, To: 2, Attrs: map[string]string{"tier": "low"}},
		{From: 3, To: -1, Attrs: map[string]string{"tier": "vip"}},
	}}
	picked := takeMatching(inv, layout, 2, map[string]string{"tier": "vip"})
	if len(picked) != 2 || picked[0] != 103 || picked[1] != 104 {
		t.Fatalf("vip seats in global indices (offset 100), got %v", picked)
	}
	if atomic.LoadInt64(&inv.held) != 2 {
		t.Fatalf("held must rise by n, got %d", atomic.LoadInt64(&inv.held))
	}
	// The filter leaves only one vip seat free: a 2-seat ask rolls back.
	if got := takeMatching(inv, layout, 2, map[string]string{"tier": "vip"}); got != nil {
		t.Fatalf("an over-ask against the filter must roll back, got %v", got)
	}
	for _, idx := range []int{3, 4} {
		if atomic.LoadInt32(&inv.seats[idx]) != seatHeld {
			t.Fatalf("rolled-back seat %d must return to free", idx)
		}
	}
	if atomic.LoadInt64(&inv.held) != 2 {
		t.Fatal("a failed pick must give its holds back")
	}
	// No filter: any free seat goes.
	if got := takeMatching(inv, layout, 1, nil); len(got) != 1 || got[0] != 100 {
		t.Fatalf("an unfiltered pick starts at the first free seat, got %v", got)
	}
	// Fast path: asking for more than is left at all returns nil untouched.
	if takeMatching(inv, layout, 10, nil) != nil {
		t.Fatal("an over-capacity ask must return nil")
	}
}

func TestCovLayoutForAliasesDefault(t *testing.T) {
	e := newCovEngine(t, 4)
	layout := &Layout{Ranges: []SeatRange{{From: 0, To: -1, Attrs: map[string]string{"zone": "A"}}}}
	e.layouts["default"] = layout
	if e.layoutFor("") != layout || e.layoutFor("default") != layout {
		t.Fatal("empty and default names resolve to the default layout")
	}
	if e.layoutFor("unknown-sku") != nil {
		t.Fatal("an unknown SKU has no layout")
	}
}
