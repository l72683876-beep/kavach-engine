package main

// pprof endpoint tests: opt-in profiling mounts the Go pprof handlers on the
// engine's mux (never the default mux: several engines boot in one test
// process) and arms mutex + block sampling so the contention profiles carry
// real data. Without the flag the endpoints must not exist.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPprofEndpointsServeWhenMounted(t *testing.T) {
	mux := http.NewServeMux()
	mountPprof(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/mutex", "/debug/pprof/block", "/debug/pprof/goroutine?debug=1"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: got %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestPprofNotMountedByDefault(t *testing.T) {
	// a plain mux without mountPprof must serve nothing under /debug/pprof
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/debug/pprof/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("GET /debug/pprof/: got %d, want 404 (profiling must be opt-in)", resp.StatusCode)
	}
}
