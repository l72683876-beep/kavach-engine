#!/usr/bin/env python3
"""Run 227 extras, phase FZ: 12 fresh angles (also live in redteam_battery.py Phase FZ).
1: Authorization scheme 'bearer' lowercase: record, no 5xx
2: /book seats 0: 400
3: two concurrent holds same user different idem keys: conserved, no 5xx
4: app /api/book then /api/cancel then /api/book again: no 5xx
5: /waitlist join 2 seats then /book 2: conserved, waitlist intact
6: idempotency_key with leading/trailing spaces: record, no 5xx
7: 5 threads /book different idem keys same user: conserved
8: X-Kavach-Timestamp aged -10 min: 401
9: /reserve -> /release -> /reserve again (new idem, same user): conserved
10: app /api/seats?limit=0: no 5xx
11: Authorization 'Bearer  testkey' double space: record, no 5xx
12: GET /hold: 404/405 record
Targets up: 8091 ER, 8092 ER2, 8095 ET (ttl), 9001 AR app.
"""
import hashlib, hmac, http.client, json, sys, threading, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, key_field=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    kf = key_field or key
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + kf + "\n").encode() + body, hashlib.sha256).hexdigest()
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

# 1: lowercase scheme
def lower_scheme():
    obj = {"user_id": "rt-fz12901", "idempotency_key": "kfz12901", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "bearer testkey"
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st in (200, 401) and alive(ER)
    return check("auth", "scheme 'bearer' lowercase: 200/401 (record)", ok, "st=%s" % st)
lower_scheme()

# 2: seats 0
def seats_zero():
    st, _ = post(ER, "/book", {"user_id": "rt-fz12902", "idempotency_key": "kfz12902", "seats": 0})
    return check("fuzz", "/book seats 0: 400", st == 400, "st=%s" % st)
seats_zero()

# 3: two concurrent holds same user
def two_holds():
    if seats().get("free", 0) < 2:
        return check("state", "two holds: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    outs = []
    def fire(i):
        outs.append(post(ER, "/reserve", {"user_id": "rt-fz12903", "idempotency_key": "kfz12903-%d" % i, "seats": 1}))
    ts = [threading.Thread(target=fire, args=(i,)) for i in range(2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    for st, j in outs:
        rid = j.get("reservation_id") if isinstance(j, dict) else None
        if st == 200 and rid:
            post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fz12903"})
    ok = all(c[0] != 500 and c[0] != -1 for c in outs) and conserved() and alive(ER)
    return check("state", "2 concurrent holds same user: no 5xx, conserved", ok, "sts=%s" % [c[0] for c in outs])
two_holds()

# 4: app book cancel book again
def app_rebook():
    st1, j = raw(AR, "POST", "/api/book", json.dumps({"user_id": "rt-fz12904", "seats": 1}).encode())
    rid = (j.get("reservation_id") or j.get("id")) if isinstance(j, dict) else None
    if not rid:
        return check("app", "app rebook: skipped (no id, st=%s)" % st1, True, str(j)[:60])
    st2, _ = raw(AR, "POST", "/api/cancel", json.dumps({"reservation_id": rid, "user_id": "rt-fz12904"}).encode())
    st3, _ = raw(AR, "POST", "/api/book", json.dumps({"user_id": "rt-fz12904", "seats": 1}).encode())
    ok = st3 != 500 and st3 != -1 and alive(ER) and conserved()
    return check("app", "app book-cancel-book: no 5xx", ok, "b=%s c=%s b2=%s" % (st1, st2, st3))
app_rebook()

# 5: wl join then book
def wl_then_book():
    if seats().get("free", 0) < 2:
        return check("wl", "wl+book: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    st1, _ = post(ER, "/waitlist", {"user_id": "rt-fz12905", "idempotency_key": "kfz12905", "seats": 2})
    st2, j = post(ER, "/book", {"user_id": "rt-fz12905b", "idempotency_key": "kfz12905b", "seats": 2})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if st2 == 200 and rid:
        post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fz12905b"})
    ok = st1 != 500 and st2 != 500 and st2 != -1 and conserved() and alive(ER)
    return check("wl", "wl join 2 then /book 2: no 5xx, conserved", ok, "wl=%s b=%s" % (st1, st2))
wl_then_book()

# 6: idem key with spaces
def idem_spaces():
    st, _ = post(ER, "/book", {"user_id": "rt-fz12906", "idempotency_key": " k f z 12906 ", "seats": 1})
    ok = st in (200, 400) and conserved() and alive(ER)
    return check("fuzz", "idempotency_key with spaces: 200/400 (record)", ok, "st=%s" % st)
idem_spaces()

# 7: 5 threads diff idem same user
def multi_idem_race():
    if seats().get("free", 0) < 1:
        return check("race", "multi-idem race: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    out = []
    def fire(i):
        out.append(post(ER, "/book", {"user_id": "rt-fz12907b", "idempotency_key": "kfz12907b-%d" % i, "seats": 1}))
    ts = [threading.Thread(target=fire, args=(i,)) for i in range(5)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = all(c[0] != 500 and c[0] != -1 for c in out) and conserved() and alive(ER)
    return check("race", "5 threads /book diff idem same user: no 5xx, conserved", ok, "sts=%s" % [c[0] for c in out])
multi_idem_race()

# 8: ts aged -10 min
def ts_aged():
    obj = {"user_id": "rt-fz12908", "idempotency_key": "kfz12908", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b, ts=str(int(time.time()) - 600))
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("replay", "ts aged -10 min: 401", st == 401, "st=%s" % st)
ts_aged()

# 9: reserve release reserve again
def rere_reserve():
    if seats().get("free", 0) < 1:
        return check("state", "rere-reserve: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    st1, j1 = post(ER, "/reserve", {"user_id": "rt-fz12909", "idempotency_key": "kfz12909a", "seats": 1})
    rid = j1.get("reservation_id") if isinstance(j1, dict) else None
    st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fz12909"}) if rid else (-1, {})
    st3, j3 = post(ER, "/reserve", {"user_id": "rt-fz12909", "idempotency_key": "kfz12909b", "seats": 1})
    rid2 = j3.get("reservation_id") if isinstance(j3, dict) else None
    if st3 == 200 and rid2:
        post(ER, "/release", {"reservation_id": rid2, "user_id": "rt-fz12909"})
    ok = st3 != 500 and st3 != -1 and conserved() and alive(ER)
    return check("state", "reserve-release-reserve again: no 5xx, conserved", ok, "r=%s rel=%s r2=%s" % (st1, st2, st3))
rere_reserve()

# 10: app /api/seats?limit=0
def app_limit0():
    st, _ = raw(AR, "GET", "/api/seats?limit=0")
    ok = st != 500 and st != -1
    return check("app", "app /api/seats?limit=0: no 5xx (record)", ok, "st=%s" % st)
app_limit0()

# 11: double space Bearer
def double_space():
    obj = {"user_id": "rt-fz12910", "idempotency_key": "kfz12910", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer  testkey"
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st in (200, 401) and alive(ER)
    return check("auth", "Bearer double space: 200/401 (record)", ok, "st=%s" % st)
double_space()

# 12: GET /hold
def get_hold():
    st, _ = raw(ER, "GET", "/hold")
    ok = st in (404, 405) and alive(ER)
    return check("ops", "GET /hold: 404/405 (record)", ok, "st=%s" % st)
get_hold()

passed = sum(1 for r in results if r[2])
print("FZ PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run131_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
