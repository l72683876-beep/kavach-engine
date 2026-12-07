package main

import (
	"log"
	"net/http"
	npprof "net/http/pprof"
	"runtime"
)

// mountPprof installs the Go pprof endpoints on the mux: /debug/pprof/ serves
// the index, and heap, goroutine, allocs, block, mutex, threadcreate, cmdline,
// profile (CPU) and trace are all live under it. Profiling is OPT-IN (-pprof):
// these endpoints expose goroutine stacks and heap contents, which is internal
// detail a public endpoint must never serve, so the flag is off by default and
// belongs only on a trusted network (a chaos box, a dev machine, a private
// VPC behind a jump host).
//
// With the flag on, mutex and block profiling are armed at light rates so
// /debug/pprof/mutex and /debug/pprof/block carry real contention data. Both
// are sampled, not exhaustive: SetMutexProfileFraction(1) keeps every mutex
// event (mutex contention is rare enough to afford it), SetBlockProfileRate
// keeps one blocking event in a hundred, which is enough to rank channels and
// locks during a stampede without a measurable hot-path cost.
//
// The intended workflow lives in docs/PROFILING.md: load the engine with the
// chaos flags or a real k6 stampede, capture a p99 spike's window with
// /debug/pprof/heap and /debug/pprof/mutex, and read it with go tool pprof.
func mountPprof(mux *http.ServeMux) {
	runtime.SetMutexProfileFraction(1)
	runtime.SetBlockProfileRate(100)
	mux.HandleFunc("/debug/pprof/", npprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", npprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", npprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", npprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", npprof.Trace)
	log.Printf("kavach: pprof endpoints ON at /debug/pprof (heap, goroutine, block, mutex); trusted networks only")
}
