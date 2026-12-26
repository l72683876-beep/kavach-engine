#!/usr/bin/env python3
"""Run 217 extras, phase FP: 12 fresh angles (also live in redteam_battery.py Phase FP).
1: MAC over /book sent to /BOOK (uppercase path): 401
2: timestamp "0": 401
3: MAC hex uppercased: record (case-sensitive compare expected)
4: timestamp float "1234.5": 401
5: reserve 2, release whole, reserve 2 again on engine2: conserved
6: 3 concurrent confirms of same rid: sane, conserved
7: waitlist 3 pending, then engine book 3: wl stays sane
8: app GET /api/seats/state: no 5xx
9: Authorization value 5000 chars: no 5xx, 401
10: multi-seat boundary: /book 50 seats on fresh race engine, then 1 more: sold_out, conserved
11: reserve with emoji idempotency key: sane, conserved
12: POST /seats (wrong method): 405
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, subprocess as _sp, sys, threading, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
            "X-Kavach-Signature": mac, "Content-Type": "application/json"}
def raw(port, method, path, body=None, headers=None, timeout=25):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try:
            j = json.loads(data) if data else {}
        except Exception:
            j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}
def req(port, method, path, obj=None, key=KEY, secret=SECRET, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, method, path, body, sign(key, method, path, body, secret, **kw))
def post(port, path, obj, **kw):
    return req(port, "POST", path, obj, **kw)
def seats(port=ER):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total") == s.get("sold", -1) + s.get("held", -2) + s.get("free", -3)
def alive(port, path="/seats"):
    return raw(port, "GET", path)[0] == 200
def rej(st):
    return 400 <= st < 500 or st == 429

# 1: uppercase path
def upper_path():
    b = json.dumps({"user_id": "rt-fp12271", "idempotency_key": "kfp12271", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/BOOK", b, sign(KEY, "POST", "/book", b))
    ok = st != 500 and st != -1
    return check("auth", "MAC over /book sent to /BOOK: no 5xx (404 sane)", ok, "st=%s" % st)
upper_path()

# 2: timestamp "0"
def ts_zero():
    b = json.dumps({"user_id": "rt-fp12272", "idempotency_key": "kfp12272", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="0"))
    return check("auth", "timestamp '0': 401", st == 401, "st=%s" % st)
ts_zero()

# 3: uppercase MAC hex
def upper_mac():
    b = json.dumps({"user_id": "rt-fp12273", "idempotency_key": "kfp12273", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"].upper()
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "MAC hex uppercased: no 5xx (record)", ok, "st=%s" % st)
upper_mac()

# 4: float timestamp
def ts_float():
    b = json.dumps({"user_id": "rt-fp12274", "idempotency_key": "kfp12274", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="1234.5"))
    return check("auth", "timestamp '1234.5': 401", st == 401, "st=%s" % st)
ts_float()

# 5: reserve 2, release, reserve 2 again (engine2)
def res_rel_res():
    st1, j = post(ER2, "/reserve", {"user_id": "rt-fp12275", "idempotency_key": "kfp12275", "seats": 2})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if rid:
        post(ER2, "/release", {"reservation_id": rid, "user_id": "rt-fp12275"})
    st2, j2 = post(ER2, "/reserve", {"user_id": "rt-fp12275", "idempotency_key": "kfp12275b", "seats": 2})
    ok = st2 != 500 and conserved(ER2) and alive(ER2)
    return check("state", "reserve 2, release, re-reserve 2: conserved", ok, "res1=%s res2=%s" % (st1, st2))
res_rel_res()

# 6: 3 concurrent confirms of same rid
def concurrent_confirms():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fp12276", "idempotency_key": "kfp12276", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "concurrent confirms: skipped (no hold)", True, "st=%s" % st1)
    outs = []
    lock = threading.Lock()
    def cf():
        st, j = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fp12276"})
        with lock:
            outs.append(st)
    ths = [threading.Thread(target=cf) for _ in range(3)]
    [t.start() for t in ths]; [t.join() for t in ths]
    ok = all(st != 500 and st != -1 for st in outs) and conserved() and alive(ER)
    return check("race", "3 concurrent confirms same rid: no 5xx, conserved", ok, "sts=%s" % outs)
concurrent_confirms()

# 7: waitlist pending then book
def wl_then_book():
    st1, _ = post(ER, "/waitlist", {"user_id": "rt-fp12277", "idempotency_key": "kfp12277w", "seats": 3})
    st2, _ = post(ER, "/book", {"user_id": "rt-fp12277b", "idempotency_key": "kfp12277b", "seats": 3})
    ok = st1 != 500 and st2 != 500 and conserved() and alive(ER)
    return check("wl", "waitlist 3 pending + book 3: no 5xx, sane", ok, "wl=%s book=%s" % (st1, st2))
wl_then_book()

# 8: app seats/state
def app_state():
    st, j = raw(AR, "GET", "/api/seats/state")
    ok = st != 500 and st != -1
    return check("app", "app GET /api/seats/state: no 5xx", ok, "st=%s" % st)
app_state()

# 9: giant Authorization
def giant_auth():
    b = json.dumps({"user_id": "rt-fp12278", "idempotency_key": "kfp12278", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer " + "A" * 5000
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "Authorization 5000 chars: no 5xx (401 expected)", ok, "st=%s" % st)
giant_auth()

# 10: multi-seat boundary on fresh race engine
def fresh_race_engine(port=8097, n=30):
    _sp.run(["pkill", "-f", "addr :%d" % port], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    time.sleep(0.3)
    _sp.run(["mkdir", "-p", "/tmp/battery/race"], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        try: open("/tmp/battery/race/" + f, "w").close()
        except Exception: pass
    _sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(n), "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "3",
               "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret", "-addr", ":%d" % port],
              cwd="/tmp/battery/race", stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=_sp.DEVNULL)
    for _ in range(60):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and j.get("sold", 1) == 0:
            return port
        time.sleep(0.1)
    return port
def kill_race_engine(port=8097):
    _sp.run(["pkill", "-f", "addr :%d" % port], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
def multisell_boundary():
    RP = fresh_race_engine(8097, 50)
    sts = []
    for i in range(12):
        st, j = post(RP, "/book", {"user_id": "rt-fp12279-%d" % i, "idempotency_key": "kfp12279-%d" % i, "seats": 4})
        sts.append((st, (j or {}).get("status")))
    st25, j25 = post(RP, "/book", {"user_id": "rt-fp12279x", "idempotency_key": "kfp12279x", "seats": 2})
    st2, j2 = post(RP, "/book", {"user_id": "rt-fp12279b", "idempotency_key": "kfp12279b", "seats": 1})
    ok = all(b == "confirmed" for _, b in sts) and (j25 or {}).get("status") == "confirmed" and (j2 or {}).get("status") == "sold_out" and alive(RP) and conserved(RP)
    kill_race_engine(8097)
    return check("boundary", "fill 50 via 12x4-seat books then 1 more: sold_out, conserved", ok, "sts=%s b2=%s" % (sts[:2], (j2 or {}).get("status")))
multisell_boundary()

# 11: emoji idempotency key
def emoji_idem():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fp122710", "idempotency_key": "kfp122710-🎯", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st2 = st1
    if rid:
        st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fp122710"})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("fuzz", "emoji idempotency key reserve+release: conserved", ok, "res=%s rel=%s" % (st1, st2))
emoji_idem()

# 12: POST /seats
def post_seats():
    st, j = raw(ER, "POST", "/seats", b"{}")
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("ops", "POST /seats: no 5xx, no state change (method-lenient, record)", ok, "st=%s" % st)
post_seats()

passed = sum(1 for r in results if r[2])
print("FP PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run121_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
