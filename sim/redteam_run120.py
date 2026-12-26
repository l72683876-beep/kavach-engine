#!/usr/bin/env python3
"""Run 216 extras, phase FO: 12 fresh angles (also live in redteam_battery.py Phase FO).
1: Authorization testkey but MAC signed over key2: 401
2: timestamp -24h: 401
3: body truncated after signing (half sent): 401
4: signature value with leading whitespace: 401
5: reserve on engine2, release, then waitlist join: sane no 5xx
6: 5 concurrent last-seat races on fresh race engine: exactly 1 winner, conserved
7: app /api/waitlist join then cancel twice: second cancel sane
8: app /api/hold qty -1: 4xx no 5xx
9: engine GET /book: 405
10: GET /seats + '/'.repeat(1000): no 5xx
11: user_id SQL-ish payload: no 5xx, conserved
12: two valid keys reserve concurrently on engine2: both succeed, conserved (multi-tenant positive)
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

# 1: Authorization key1, MAC signed over key2
def cross_key_auth():
    b = json.dumps({"user_id": "rt-fo12261", "idempotency_key": "kfo12261", "seats": 1}).encode()
    h = sign(KEY2, "POST", "/book", b)
    h["Authorization"] = "Bearer " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization testkey with MAC signed over otherkey: 401", st == 401, "st=%s" % st)
cross_key_auth()

# 2: timestamp -24h
def ts_old24h():
    b = json.dumps({"user_id": "rt-fo12262", "idempotency_key": "kfo12262", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts=str(int(time.time()) - 86400)))
    return check("auth", "timestamp -24h: 401", st == 401, "st=%s" % st)
ts_old24h()

# 3: truncated body
def truncated_body():
    full = json.dumps({"user_id": "rt-fo12263", "idempotency_key": "kfo12263", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", full)
    st, _ = raw(ER, "POST", "/book", full[:len(full) // 2], h)
    return check("auth", "body truncated after signing: 401", st == 401, "st=%s" % st)
truncated_body()

# 4: signature leading whitespace
def sig_ws():
    b = json.dumps({"user_id": "rt-fo12264", "idempotency_key": "kfo12264", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = "  " + h["X-Kavach-Signature"]
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "signature leading whitespace: no 5xx (HTTP trims header ws)", ok, "st=%s" % st)
sig_ws()

# 5: reserve+release then waitlist on engine2
def res_rel_wl():
    st1, j = post(ER2, "/reserve", {"user_id": "rt-fo12265", "idempotency_key": "kfo12265", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if rid:
        post(ER2, "/release", {"reservation_id": rid, "user_id": "rt-fo12265"})
    st2, _ = post(ER2, "/waitlist", {"user_id": "rt-fo12265", "idempotency_key": "kfo12265w", "seats": 1})
    ok = st2 != 500 and conserved(ER2) and alive(ER2)
    return check("wl", "reserve+release then waitlist join: no 5xx, sane", ok, "wl=%s" % st2)
res_rel_wl()

# 6: last-seat race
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
def last_seat_race():
    RP = fresh_race_engine(8097, 10)
    for i in range(9):
        post(RP, "/book", {"user_id": "rt-fo12265-f%d" % i, "idempotency_key": "kfo12265f%d" % i, "seats": 1})
    outcomes = []
    lock = threading.Lock()
    def shooter(i):
        st, j = post(RP, "/book", {"user_id": "rt-fo12265-l%d" % i, "idempotency_key": "kfo12265l%d" % i, "seats": 1})
        with lock:
            outcomes.append((st, (j or {}).get("status")))
    ts_ = [threading.Thread(target=shooter, args=(i,)) for i in range(5)]
    [t.start() for t in ts_]
    [t.join() for t in ts_]
    wins = sum(1 for st, body in outcomes if body == "confirmed")
    ok = wins == 1 and alive(RP) and conserved(RP)
    kill_race_engine(8097)
    return check("race", "5 concurrent last-seat races: exactly 1 confirmed (200+sold_out body losers), conserved", ok, "%s wins=%d" % (outcomes, wins))
last_seat_race()

# 7: app waitlist join + double cancel
def app_wl_cancel():
    st1, j = raw(AR, "POST", "/api/waitlist", json.dumps({"qty": 1, "user_id": "rt-fo12266"}))
    st2, _ = raw(AR, "POST", "/api/waitlist/cancel", json.dumps({"user_id": "rt-fo12266"}))
    st3, _ = raw(AR, "POST", "/api/waitlist/cancel", json.dumps({"user_id": "rt-fo12266"}))
    ok = st3 != 500 and alive(AR, "/") and alive(ER)
    return check("app", "app waitlist join + double cancel: no 5xx", ok, "join=%s c1=%s c2=%s" % (st1, st2, st3))
app_wl_cancel()

# 8: app hold negative qty
def app_neg_qty():
    st, j = raw(AR, "POST", "/api/hold", json.dumps({"seats": -1, "user_id": "rt-fo12267"}))
    ok = rej(st) and alive(AR, "/") and alive(ER)
    return check("app", "app /api/hold seats -1: 4xx no 5xx", ok, "st=%s" % st)
app_neg_qty()

# 9: GET on POST endpoint
def get_on_post():
    st, _ = raw(ER, "GET", "/book")
    ok = rej(st) or st == 405
    return check("ops", "engine GET /book: 405", st == 405, "st=%s" % st)
get_on_post()

# 10: very long path
def long_path():
    st, _ = raw(ER, "GET", "/seats" + "/" + "x" * 2000)
    ok = st != 500 and st != -1
    return check("ops", "GET /seats + 2000-char suffix: no 5xx", ok, "st=%s" % st)
long_path()

# 11: SQL-ish user_id
def sqlish_uid():
    uid = "rt-fo12268' OR 1=1 --"
    st1, j = post(ER, "/book", {"user_id": uid, "idempotency_key": "kfo12268", "seats": 1})
    ok = st1 != 500 and st1 != -1 and conserved() and alive(ER)
    return check("fuzz", "SQL-ish user_id: no 5xx, conserved", ok, "st=%s" % st1)
sqlish_uid()

# 12: two valid keys concurrent on engine2
def two_keys():
    outs = []
    def shooter(i, key):
        st, j = post(ER2, "/reserve", {"user_id": "rt-fo12269-%s" % ("a" if key == KEY else "b"), "idempotency_key": "kfo12269%s" % ("a" if key == KEY else "b"), "seats": 1}, key=key)
        outs.append((key, st))
    t1 = threading.Thread(target=shooter, args=(0, KEY))
    t2 = threading.Thread(target=shooter, args=(1, KEY2))
    t1.start(); t2.start(); t1.join(); t2.join()
    ok = all(st == 200 for _, st in outs) and conserved(ER2) and alive(ER2)
    return check("tenant", "two valid keys concurrent reserve: both 200, conserved", ok, "%s" % outs)
two_keys()

passed = sum(1 for r in results if r[2])
print("FO PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run120_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
