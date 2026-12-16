#!/usr/bin/env python3
"""Run 186 extras (phase EJ): 12 new angles, all new vs runs 115-185.
First-touch surfaces (never attacked in 115-185):
1: /book direct sale happy path (no hold), seats=5 -> 400
2: /transfer happy: u1 -> u2, then confirm by u2 works, confirm by u1 rejected
3: /transfer unknown rid -> 404; cross-tenant transfer -> 404 not leaked
4: /reservation GET: unauth 401; own rid -> 200; other tenant rid -> 404 (not leaked)
5: /internal/promote + /internal/waitlist-serve unauth -> 4xx
6: /monitor unauth -> reachable, no secrets in body
7: XFF rotation rate bypass attempt: rotating X-Forwarded-For -> 429s still fire
8: /seats/state offset abuse (-1, 999999, abc) -> no 5xx, sane output
9: app webhook replay: valid-token waitlist_fulfilled twice -> no 5xx, conserved
10: confirm-vs-release race on same rid (12 concurrent) -> no oversell, conserved
11: user_id 10KB on /reserve -> clean 4xx; waitlist seats=-1 -> 4xx
12: -shards 2 engine: reserve, /seats aggregate, conserved
Targets: 8091 battery engine (ip-rate 100), 8092, 8095 ttl, 9001 app.
Spawned: 8096 leader (replicate flags), 8097 follower, 8099 shards engine.
"""
import hashlib, hmac, http.client, json, os, signal, subprocess as sp, sys, tempfile, threading, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT186_ONLY", "").split(",") if x)
def maybe(tag, fn):
    if not ONLY or tag in ONLY: fn()
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220])); return ok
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
    st, _ = raw(port, "GET", path)
    return st == 200
def spawn_engine(port, n, ttl=30, extra=()):
    wd = tempfile.mkdtemp(prefix="rt186e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    p = sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)
    return p, wd
def wait_up(port, tries=40):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

LEADER_P, SHARDS_P = 8096, 8099
leader = follower = shards = race_eng = None

def ej1_book():
    st, j = post(ER, "/book", {"user_id": "bk1", "idempotency_key": "kbk1", "seats": 1})
    ok = st == 200 and isinstance(j, dict) and j.get("booking_id")
    pre = seats(ER)
    check("book", "ej1 /book happy path direct sale", ok and conserved(ER), "st=%s j=%s" % (st, list((j or {}).keys())[:4]))
    st2, j2 = post(ER, "/book", {"user_id": "bk2", "idempotency_key": "kbk2", "seats": 5})
    check("book", "ej1 /book seats=5 rejected", 400 <= st2 < 500 and st2 != -1, "st=%s" % st2)

def ej2_transfer_happy():
    st, j = post(ER, "/reserve", {"user_id": "tf1", "idempotency_key": "ktf1", "seats": 1})
    rid = (j or {}).get("reservation_id")
    if st != 200 or not rid:
        check("transfer", "ej2 /transfer happy", False, "reserve st=%s" % st); return
    stc, jc = post(ER, "/confirm", {"reservation_id": rid, "user_id": "tf1"})
    if stc != 200:
        check("transfer", "ej2 /transfer happy", False, "confirm st=%s" % stc); return
    bid = (jc or {}).get("booking_id")
    tt, jt = post(ER, "/transfer", {"reservation_id": rid, "user_id": "tf1", "to_user": "tf2"})
    # transfer of a confirmed (sold) booking -> resale path; 200 reassigns user
    st2, j2 = post(ER, "/confirm", {"reservation_id": rid, "user_id": "tf2"})
    st3, j3 = post(ER, "/confirm", {"reservation_id": rid, "user_id": "tf1"})
    # new owner idempotent-confirm same booking; old owner forbidden
    ok2 = st2 == 200 and (j2 or {}).get("booking_id") == bid and st3 == 403
    check("transfer", "ej2 /transfer on confirmed booking reassigns", tt == 200 and ok2 and conserved(ER),
          "tr=%s cf_u2=%s bid_match=%s cf_u1=%s" % (tt, st2, (j2 or {}).get("booking_id") == bid, st3))

def ej3_transfer_negative():
    st, j = post(ER, "/transfer", {"reservation_id": "RSVNOPE", "user_id": "x1", "to_user": "x2"})
    check("transfer", "ej3 /transfer unknown rid 404", st == 404, "st=%s" % st)
    st2, j2 = post(ER, "/reserve", {"user_id": "ct1", "idempotency_key": "kct1", "seats": 1})
    rid = (j2 or {}).get("reservation_id")
    st3, j3 = post(ER, "/transfer", {"reservation_id": rid, "user_id": "ct1", "to_user": "x3"}, api_key=KEY2)
    check("transfer", "ej3 cross-tenant transfer not leaked", st3 == 404, "st=%s j=%s" % (st3, j3))

def ej4_reservation_read():
    st, j = raw(ER, "GET", "/reservation?id=RSVNOPE")
    check("reservation", "ej4 /reservation unauth 401", st == 401, "st=%s" % st)
    st0, j0 = post(ER, "/reserve", {"user_id": "rr1", "idempotency_key": "krr1", "seats": 1})
    rid = (j0 or {}).get("reservation_id")
    path = "/reservation?id=" + (rid or "")
    st1, j1 = raw(ER, "GET", path, headers=sign(KEY, "GET", path, b""))
    own_ok = st1 == 200 and isinstance(j1, dict) and j1.get("user_id") == "rr1"
    st2, j2 = raw(ER, "GET", "/reservation?id=RSV00000001", headers=sign(KEY2, "GET", "/reservation?id=RSV00000001", b"", secret=SECRET))
    cross_ok = st2 in (401, 403, 404)
    check("reservation", "ej4 /reservation own read + cross-tenant", own_ok and cross_ok,
          "own=%s j1=%s cross=%s" % (st1, j1, st2))

def start_cluster():
    global leader, follower
    if alive(LEADER_P) and alive(LEADER_P + 1): return True
    leader, _ = spawn_engine(LEADER_P, 10, extra=["-replicate-secret", "rsec", "-replicate-key", "rk"])
    follower, _ = spawn_engine(LEADER_P + 1, 10, extra=["-replicate-from", "http://127.0.0.1:%d" % LEADER_P,
                                                        "-replicate-key", "rk", "-replicate-secret", "rsec"])
    okL, okF = wait_up(LEADER_P), wait_up(LEADER_P + 1)
    time.sleep(1.0)
    return okL and okF

def ej5_internal_endpoints():
    if not start_cluster():
        check("internal", "ej5 /internal/* unauth", False, "cluster failed"); return
    st1, j1 = raw(LEADER_P, "POST", "/internal/promote", b"{}")
    st2, j2 = raw(LEADER_P, "POST", "/internal/waitlist-serve", b"{}")
    ok = 400 <= st1 < 500 and 400 <= st2 < 500
    check("internal", "ej5 /internal/promote + waitlist-serve unauth", ok, "promote=%s wl=%s" % (st1, st2))

def ej6_monitor():
    st, j = raw(ER, "GET", "/monitor")
    body = json.dumps(j) if isinstance(j, dict) else str(j)
    bad = [t for t in ("testsecret", "testkey", "otherkey", "whsec-redtest") if t in body.lower()]
    ok = st in (200, 401, 404) and not bad
    check("internal", "ej6 /monitor reachable + no secrets", ok, "st=%s bad=%s head=%s" % (st, bad, body[:120]))

def ej7_xff_rotation():
    codes = []
    base = sign(KEY, "POST", "/reserve", b"")
    for i in range(60):
        body = json.dumps({"user_id": "xff1", "idempotency_key": "kxff%d" % i, "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", body, headers_extra={"X-Forwarded-For": "10.0.%d.%d" % (i // 250, i % 250 + 1)})
        st, j = raw(ER, "POST", "/reserve", body, h)
        codes.append(st)
    lim = codes.count(429)
    # sold-out 200-with-status answers also possible; count no-5xx
    no5xx = all(c in (200, 400, 409, 429) for c in codes)
    check("rate", "ej7 XFF rotation does not bypass limiter", lim >= 3 and no5xx and conserved(ER),
          "429s=%s codes=%s" % (lim, {c: codes.count(c) for c in set(codes)}))

def ej8_seats_state_offset():
    outs = []
    for off in ("-1", "999999", "abc"):
        st, j = raw(ER, "GET", "/seats/state?offset=" + off)
        outs.append((st, j if not isinstance(j, dict) else list(j.keys())))
    ok = all(200 <= s < 500 for s, _ in outs) and alive(ER)
    check("state", "ej8 /seats/state offset abuse no 5xx", ok, str(outs))

def ej9_webhook_replay():
    wl1 = post(AR, "/api/waitlist", {"user_id": "wr1", "seats": 1}, api_key=KEY)
    wl2 = post(AR, "/api/waitlist", {"user_id": "wr2", "seats": 1}, api_key=KEY)
    pre = seats(ER)
    body = json.dumps({"event": "waitlist_fulfilled"}).encode()
    r1 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body, {"Content-Type": "application/json"})
    r2 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body, {"Content-Type": "application/json"})
    post_s = seats(ER)
    c_ok = conserved(ER)
    st_app, _ = raw(AR, "GET", "/")
    a_ok = 200 <= st_app < 400
    ok = all(200 <= r[0] < 500 for r in (r1, r2)) and c_ok and a_ok
    check("app", "ej9 webhook replay no 5xx + conserved", ok,
          "wl=%s,%s r1=%s r2=%s conserved=%s app_alive=%s seats=%s" % (wl1[0], wl2[0], r1[0], r2[0], c_ok, a_ok, seats(ER)))

def ej10_confirm_release_race():
    global race_eng
    if not alive(8101):
        race_eng, _ = spawn_engine(8101, 5, extra=["-ip-rate", "0", "-user-rate", "0"])
        if not wait_up(8101):
            check("state", "ej10 confirm-release race", False, "fresh engine failed"); return
    RP = 8101
    st, j = post(RP, "/reserve", {"user_id": "rc1", "idempotency_key": "kcr-" + uuid.uuid4().hex[:8], "seats": 1})
    rid = (j or {}).get("reservation_id")
    if st != 200 or not rid:
        check("state", "ej10 confirm-release race", False, "reserve st=%s" % st); return
    pre = seats(RP)
    outs = []
    lock = threading.Lock()
    def hit(which):
        p = "/confirm" if which else "/release"
        b = json.dumps({"reservation_id": rid, "user_id": "rc1"}).encode()
        s, jj = raw(RP, "POST", p, b, sign(KEY, "POST", p, b))
        with lock: outs.append((p, s))
    ts = [threading.Thread(target=hit, args=(i % 2,)) for i in range(12)]
    for t in ts: t.start()
    for t in ts: t.join()
    post_s = seats(RP)
    d_sold = post_s.get("sold", 0) - pre.get("sold", 0)
    d_held = post_s.get("held", 0) - pre.get("held", 0)
    # final: exactly one of (sold +1) or (held back to pre) -> d_sold == 1 and d_held == 0, or d_sold == 0 and d_held == -1
    ok = d_held == -1 and d_sold in (0, 1)
    ok = ok and conserved(RP)
    check("state", "ej10 confirm-release race conserved", ok,
          "outs_summary=cf200:%d rel400:%d d_sold=%s d_held=%s pre=%s post=%s" % (
              sum(1 for p, s in outs if p == "/confirm" and s == 200),
              sum(1 for p, s in outs if p == "/release" and s == 400),
              d_sold, d_held, pre, post_s))

def ej11_fuzz_identity():
    big = "u" * 10240
    st, j = post(ER, "/reserve", {"user_id": big, "idempotency_key": "kbig", "seats": 1})
    ok1 = (200 <= st < 500) and st != -1 and alive(ER)
    st2, j2 = post(ER, "/waitlist", {"user_id": "neg1", "idempotency_key": "kneg", "seats": -1})
    ok2 = 400 <= st2 < 500
    check("fuzz", "ej11 huge user_id + negative waitlist seats", ok1 and ok2, "reserve=%s wl=%s" % (st, st2))

def ej12_shards():
    global shards
    shards, _ = spawn_engine(SHARDS_P, 20, extra=["-shards", "2"])
    if not wait_up(SHARDS_P):
        check("shards", "ej12 -shards 2 engine", False, "engine failed to start"); return
    st, j = post(SHARDS_P, "/reserve", {"user_id": "sh1", "idempotency_key": "ksh1", "seats": 1})
    ok = st == 200 and isinstance(j, dict) and j.get("reservation_id")
    s = seats(SHARDS_P)
    cons = s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    st2, j2 = raw(SHARDS_P, "GET", "/seats/state")
    check("shards", "ej12 -shards 2 reserve + aggregate", ok and cons and st2 == 200,
          "reserve=%s seats=%s state=%s" % (st, s, st2))

def main():
    for fn in (ej1_book, ej2_transfer_happy, ej3_transfer_negative, ej4_reservation_read,
               ej5_internal_endpoints, ej6_monitor, ej7_xff_rotation, ej8_seats_state_offset,
               ej9_webhook_replay, ej10_confirm_release_race, ej11_fuzz_identity, ej12_shards):
        tag = fn.__name__.split("_")[0]
        try: maybe(tag, fn)
        except Exception as ex:
            results.append((tag, fn.__name__, False, "EXC " + type(ex).__name__ + ": " + str(ex)[:150]))
    n_pass = sum(1 for r in results if r[2])
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), n_pass, len(results) - n_pass))
    for cat, name, ok, det in results:
        if not ok: print("FAIL [%s] %s: %s" % (cat, name, det))
        else: print("PASS [%s] %s: %s" % (cat, name, det))
    for p in (leader, follower, shards):
        if p is not None:
            try: p.send_signal(signal.SIGKILL)
            except Exception: pass

if __name__ == "__main__":
    main()
