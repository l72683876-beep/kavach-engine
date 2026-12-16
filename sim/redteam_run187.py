#!/usr/bin/env python3
"""Run 187 extras (phase EK): 12 new angles, all new vs runs 115-186.
First-touch / new angles:
1: /book idempotency replay + 8-thread concurrent same-idem -> one booking
2: state violations on a /book sale: release after sale 4xx, confirm idempotent, transfer of direct-sale booking
3: /waitlist/cancel unknown 404, own cancel 200, double cancel 404
4: TTL-expired reservation transfer -> 409 (not 200)
5: HMAC edges: missing request-id header, future timestamp, request-id reuse with new body
6: /metrics + /metrics/prometheus unauth: reachable-ish, no secrets in body
7: /book fuzz: seats 0/-1/"3", missing user_id, missing idempotency_key -> 400s
8: webhook: unknown event, empty body, malformed JSON -> 4xx not 5xx
9: cross-port isolation: rid from 8101 unreadable on 8092 (404, no leak)
10: per-user limiter isolation: exhausted user A does not throttle user B
11: -peers dead endpoint: /transfer forwards to dead peer, returns promptly, no 5xx
12: /book with items array (and both seats+items) rejected cleanly
Targets: 8101 fresh engine (ip-rate 0), 8102 dead-peers engine, 8103 ttl-2 engine, app 9001.
"""
import hashlib, hmac, http.client, json, os, signal, subprocess as sp, sys, tempfile, threading, time, uuid

ER = 8101          # fresh engine for EK
ER2, AR = 8092, 9001
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT187_ONLY", "").split(",") if x)
def maybe(tag, fn):
    if not ONLY or tag in ONLY: fn()
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:240])); return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, headers_extra=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    if headers_extra: h.update(headers_extra)
    return h
def raw(port, method, path, body=None, headers=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in headers.items(): c.putheader(k, v)
        if b is not None: c.putheader("Content-Length", str(len(b)))
        c.endheaders()
        if b is not None: c.send(b)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:200].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": type(ex).__name__ + ": " + str(ex)[:120]}
def post(port, path, obj, api_key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(api_key, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path); return st == 200
def spawn_engine(port, n, ttl=30, extra=()):
    wd = tempfile.mkdtemp(prefix="rt187e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl)]
    cmd += list(extra); cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    return sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)
def wait_up(port, tries=40):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

P8101 = P8102 = P8103 = P8104 = P8105 = None

def ek1_book_idem():
    key = "ekb-" + uuid.uuid4().hex[:8]
    st, j = post(ER, "/book", {"user_id": "id1", "idempotency_key": key, "seats": 1})
    bid = (j or {}).get("booking_id")
    st2, j2 = post(ER, "/book", {"user_id": "id1", "idempotency_key": key, "seats": 1})
    same = (j2 or {}).get("booking_id") == bid and bid
    pre = seats(ER)
    # concurrent same-idem
    bids, lock = [], threading.Lock()
    def hit():
        s, jj = post(ER, "/book", {"user_id": "id2", "idempotency_key": key + "c", "seats": 1})
        with lock: bids.append((jj or {}).get("booking_id"))
    ts = [threading.Thread(target=hit) for _ in range(8)]
    for t in ts: t.start()
    for t in ts: t.join()
    distinct = len(set(b for b in bids if b))
    post_s = seats(ER)
    d_sold = post_s.get("sold", 0) - pre.get("sold", 0)
    ok = st == 200 and same and distinct == 1 and d_sold == 1 and conserved(ER)
    check("book", "ek1 /book idempotent replay + concurrent race", ok,
          "bid=%s same=%s distinct=%s d_sold=%s" % (bid, same, distinct, d_sold))

def ek2_sold_state():
    key = "ekb2-" + uuid.uuid4().hex[:8]
    st, j = post(ER, "/book", {"user_id": "sv1", "idempotency_key": key, "seats": 1})
    bid = (j or {}).get("booking_id")
    # identifier aliasing: a booking_id must not act as a reservation_id anywhere
    st1, j1 = post(ER, "/release", {"reservation_id": bid})
    st2, j2 = post(ER, "/confirm", {"reservation_id": bid, "user_id": "sv1"})
    st3, j3 = post(ER, "/transfer", {"reservation_id": bid, "user_id": "sv1", "to_user": "sv2"})
    st4, j4 = raw(ER, "GET", "/reservation?id=" + (bid or ""), headers=sign(KEY, "GET", "/reservation?id=" + (bid or ""), b""))
    ok = st == 200 and all(400 <= s < 500 for s in (st1, st2, st3, st4)) and conserved(ER)
    check("state", "ek2 booking_id not aliased as reservation_id", ok,
          "book=%s rel=%s cf=%s tr=%s res=%s" % (st, st1, st2, st3, st4))

def ek3_waitlist_cancel():
    global P8105
    P8105 = spawn_engine(8105, 2, ttl=30)
    if not wait_up(8105):
        check("waitlist", "ek3 /waitlist/cancel", False, "engine 8105 failed"); return
    # sell out first: waitlist only queues when seats_available
    for i in range(2):
        post(8105, "/book", {"user_id": "sold%d" % i, "idempotency_key": "eks%d-%s" % (i, uuid.uuid4().hex[:6]), "seats": 1})
    key = "ekw-" + uuid.uuid4().hex[:8]
    st, j = post(8105, "/waitlist", {"user_id": "wc1", "idempotency_key": key, "seats": 1})
    wid = (j or {}).get("waitlist_id")
    st1, j1 = post(8105, "/waitlist/cancel", {"waitlist_id": "WNOPE"})
    st2, j2 = post(8105, "/waitlist/cancel", {"waitlist_id": wid} if wid else {})
    st3, j3 = post(8105, "/waitlist/cancel", {"waitlist_id": wid} if wid else {})
    ok = st1 == 404 and st2 == 200 and st3 == 404 and conserved(8105)
    check("waitlist", "ek3 /waitlist/cancel unknown/own/double (sold out)", ok,
          "join=%s wid=%s c1=%s c2=%s c3=%s" % (st, wid, st1, st2, st3))

def ek4_ttl_expired_transfer():
    global P8103
    P8103 = spawn_engine(8103, 5, ttl=2)
    if not wait_up(8103):
        check("state", "ek4 ttl-expired transfer", False, "engine 8103 failed"); return
    st, j = post(8103, "/reserve", {"user_id": "tt1", "idempotency_key": "ekt-" + uuid.uuid4().hex[:6], "seats": 1})
    rid = (j or {}).get("reservation_id")
    time.sleep(3.5)
    stt, jt = post(8103, "/transfer", {"reservation_id": rid, "user_id": "tt1", "to_user": "tt2"})
    stc, jc = post(8103, "/confirm", {"reservation_id": rid, "user_id": "tt1"})
    ok = stt == 409 and stc in (404, 409) and conserved(8103)
    check("state", "ek4 TTL-expired transfer/confirm rejected", ok, "tr=%s cf=%s" % (stt, stc))

def ek5_hmac_edges():
    body = json.dumps({"user_id": "h1", "idempotency_key": "ekh-" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body); h.pop("X-Kavach-Request-Id")
    st1, _ = raw(ER, "POST", "/reserve", body, h)
    # future timestamp
    h2 = sign(KEY, "POST", "/reserve", body, ts=str(int(time.time()) + 7200))
    st2, _ = raw(ER, "POST", "/reserve", body, h2)
    # request-id reuse with a different body
    rid = uuid.uuid4().hex
    b1 = json.dumps({"user_id": "h2", "idempotency_key": "ekh2-" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    b2 = json.dumps({"user_id": "h3", "idempotency_key": "ekh3-" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    st3, _ = raw(ER, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2, rid=rid))
    st4, _ = raw(ER, "POST", "/reserve", b1, sign(KEY, "POST", "/reserve", b1, rid=rid))
    ok = st1 == 401 and st2 == 401 and st3 == 200 and st4 == 401
    check("auth", "ek5 HMAC: no request-id / future ts / request-id reuse", ok,
          "noreq=%s future=%s fresh_rid=%s reused=%s" % (st1, st2, st3, st4))

def ek6_metrics():
    st1, j1 = raw(ER, "GET", "/metrics")
    st2, j2 = raw(ER, "GET", "/metrics/prometheus")
    blob = json.dumps(j1) + json.dumps(j2)
    bad = [t for t in ("testsecret", "whsec-redtest", "testkey", "otherkey") if t in blob.lower()]
    ok = st1 in (200, 401, 404) and st2 in (200, 401, 404) and not bad
    check("internal", "ek6 /metrics no secrets unauth", ok, "m=%s p=%s bad=%s" % (st1, st2, bad))

def ek7_book_fuzz():
    outs = []
    for body in ({"user_id": "f1", "idempotency_key": "ekf-a", "seats": 0},
                 {"user_id": "f2", "idempotency_key": "ekf-b", "seats": -1},
                 {"user_id": "f3", "idempotency_key": "ekf-c", "seats": "3"},
                 {"idempotency_key": "ekf-d", "seats": 1},
                 {"user_id": "f5", "seats": 1}):
        st, j = post(ER, "/book", body)
        outs.append(st)
    ok = all(400 <= s < 500 for s in outs) and alive(ER)
    check("fuzz", "ek7 /book fuzz bodies all 4xx", ok, str(outs))

def ek8_webhook_fuzz():
    base = "/api/kavach-webhook?token=whsec-redtest"
    if raw(AR, "GET", "/")[0] == -1: time.sleep(2)
    r1 = raw(AR, "POST", base, json.dumps({"event": "totally_unknown"}).encode(), {"Content-Type": "application/json"})
    r2 = raw(AR, "POST", base, b"", {"Content-Type": "application/json"})
    r3 = raw(AR, "POST", base, b"{not json", {"Content-Type": "application/json"})
    pre_s = seats(ER2)
    ok = r1[0] in (200, 400, 404, 409) and 400 <= r2[0] < 500 and 400 <= r3[0] < 500 and conserved(ER2)
    check("app", "ek8 webhook unknown/empty/malformed sane", ok,
          "unknown=%s empty=%s malformed=%s" % (r1[0], r2[0], r3[0]))

def ek9_cross_port():
    key = "ekx-" + uuid.uuid4().hex[:8]
    st, j = post(ER, "/reserve", {"user_id": "xp1", "idempotency_key": key, "seats": 1})
    rid = (j or {}).get("reservation_id")
    path = "/reservation?id=" + (rid or "")
    st2, j2 = raw(ER2, "GET", path, headers=sign(KEY, "GET", path, b""))
    ok = st == 200 and st2 == 404
    check("state", "ek9 rid from 8101 not readable on 8092", ok, "own=%s cross_port=%s" % (st, st2))

def ek10_user_limiter_isolation():
    global P8104
    if P8104 is None or not alive(8104):
        P8104 = spawn_engine(8104, 50, ttl=30, extra=["-ip-rate", "0"])
        if not wait_up(8104):
            check("rate", "ek10 user limiter isolation", False, "engine 8104 failed"); return
    codesA, codesB = [], []
    # ua bursts alone until limited, THEN ub must still pass (per-user isolation)
    for i in range(12):
        s1, _ = post(8104, "/reserve", {"user_id": "ua", "idempotency_key": "ua-%d" % i, "seats": 1})
        codesA.append(s1)
    first_429 = next((i for i, c in enumerate(codesA) if c == 429), None)
    if first_429 is None:
        check("rate", "ek10 user limiter isolation", False, "ua never limited"); return
    for i in range(4):
        s2, _ = post(8104, "/reserve", {"user_id": "ub", "idempotency_key": "ub-%d" % i, "seats": 1})
        codesB.append(s2)
    b_after = sum(1 for c in codesB if c == 200)
    ok = b_after >= 3 and conserved(8104)
    check("rate", "ek10 exhausted user does not throttle other user", ok,
          "ua_codes=%s ub_after=%s" % ({c: codesA.count(c) for c in set(codesA)}, b_after))
    return
    sold_out = 200
    # with default user limiter, ua hits 429 at some point but ub should still get 200s after that
    first_429 = next((i for i, c in enumerate(codesA) if c == 429), None)
    if first_429 is None:
        check("rate", "ek10 user limiter isolation", False, "ua never limited codes=%s" % set(codesA)); return
    b_after = sum(1 for c in codesB[first_429:] if c == 200)
    ok = b_after > 0 and conserved(8104)
    check("rate", "ek10 exhausted user does not throttle other user", ok,
          "first429_ua=%s ub_200_after=%s" % (first_429, b_after))

def ek11_dead_peers():
    global P8102
    P8102 = spawn_engine(8102, 5, ttl=30, extra=["-peers", "127.0.0.1:8102,127.0.0.1:9999"])
    if not wait_up(8102):
        check("state", "ek11 dead-peers forwarding", False, "engine 8102 failed"); return
    t0 = time.time()
    st, j = post(8102, "/transfer", {"reservation_id": "RSVNOPE", "user_id": "x", "to_user": "y"})
    dt = time.time() - t0
    ok = st in (404, 502, 503, 504) and dt < 5.0 and st != -1
    check("state", "ek11 dead peer forward returns promptly", ok, "st=%s dt=%.1fs" % (st, dt))

def ek12_book_items():
    key = "eki-" + uuid.uuid4().hex[:8]
    st1, j1 = post(ER, "/book", {"user_id": "it1", "idempotency_key": key, "items": [{"name": "vip", "count": 1}]})
    st2, j2 = post(ER, "/book", {"user_id": "it2", "idempotency_key": key + "2", "seats": 1,
                                 "items": [{"name": "std", "count": 1}]})
    ok = 400 <= st1 < 500 and 400 <= st2 < 500 and alive(ER) and conserved(ER)
    check("book", "ek12 /book items rejected cleanly", ok, "items=%s both=%s" % (st1, st2))

def main():
    P8101 = spawn_engine(8101, 50, ttl=30, extra=["-ip-rate", "0", "-user-rate", "0"])
    if not wait_up(8101):
        print("EXTRAS SKIPPED: 8101 failed"); return
    P8102 = None; P8103 = None
    for fn in (ek1_book_idem, ek2_sold_state, ek3_waitlist_cancel, ek4_ttl_expired_transfer,
               ek5_hmac_edges, ek6_metrics, ek7_book_fuzz, ek8_webhook_fuzz,
               ek9_cross_port, ek10_user_limiter_isolation, ek11_dead_peers, ek12_book_items):
        tag = fn.__name__.split("_")[0]
        try: maybe(tag, fn)
        except Exception as ex:
            results.append((tag, fn.__name__, False, "EXC " + type(ex).__name__ + ": " + str(ex)[:150]))
    n_pass = sum(1 for r in results if r[2])
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), n_pass, len(results) - n_pass))
    for cat, name, ok, det in results:
        if not ok: print("FAIL [%s] %s: %s" % (cat, name, det))
        else: print("PASS [%s] %s: %s" % (cat, name, det))
    for p in (P8101, P8102, P8103, P8104, P8105):
        if p is not None:
            try: p.send_signal(signal.SIGKILL)
            except Exception: pass

if __name__ == "__main__":
    main()
