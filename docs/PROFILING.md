# Profiling: tail latency, GC pauses, lock contention

The engine's benchmark report already gives latency percentiles (p50/p95/p99)
per run. A percentile only tells you THAT a p99 spike exists; profiling tells
you WHERE it comes from. This is the workflow, built on Go's built-in pprof
endpoints (new in v2.5, `-pprof`, opt-in).

## Turning profiling on

`-pprof` mounts `/debug/pprof/*` on the engine's own mux. It is off by
default because the endpoints expose goroutine stacks and heap contents:
internal detail a public endpoint must never serve. Turn it on only on a
trusted network (a chaos box, a dev machine, a private VPC), never a
public-facing deploy. The engine logs a line when it is on.

```sh
./kavach -addr :8080 -pprof -chaos-stall-ms 20 -chaos-prob 0.05
curl -o heap.pb.gz    http://127.0.0.1:8080/debug/pprof/heap
curl -o mutex.pb.gz   http://127.0.0.1:8080/debug/pprof/mutex
curl -o block.pb.gz   http://127.0.0.1:8080/debug/pprof/block
curl -o cpu.pb.gz     "http://127.0.0.1:8080/debug/pprof/profile?seconds=15"
```

## What each profile answers

| Spike symptom | Profile to take | What it shows |
|---|---|---|
| p99 spikes, p50 flat | `mutex`, `block` | which lock or channel the tail requests queue behind |
| steady whole-request slowdown | `profile` (CPU, 15s) | where the CPU actually goes under load |
| periodic pauses / stalled throughput | `GODEBUG=gctrace=1` on stderr | every GC cycle's size and pause length |
| memory climbing over a run | `heap` (two snapshots minutes apart) | which allocation class grows; run `go tool pprof -alloc_objects` |

`-pprof` arms the samplers itself (`SetMutexProfileFraction(1)`,
`SetBlockProfileRate(100)`), so nothing else needs setting.

## Reading one

```sh
go tool pprof -top mutex.pb.gz      # rank: who holds the lock longest
go tool pprof -http=:0 mutex.pb.gz  # flame graph in a browser
GODEBUG=gctrace=1 ./kavach ... 2> gc.log
```

In the mutex top, the count column is contention events and the delay column
is total wait; a single lock with a long delay tail under the chaos flags is
your p99 suspect. The engine's hot path (85ns limiter, slice-offset seat
scan, group-commit fsync) is deliberately lock-light, so a heavy mutex entry
usually points at the WAL commit path or the shard router, which is exactly
the next place to look.

## During chaos runs

Run the battery with `-pprof` on a separate chaos instance (never the
production-like baseline) and capture at the spike's window, not before or
after: tail latency is a distribution, and a 30-second profile that misses
the spike window shows nothing. Pair the capture with the benchmark report's
duration so the profile window and the percentile window line up.
