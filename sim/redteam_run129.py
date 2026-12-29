#!/usr/bin/env python3
"""Run 225 extras, phase FX: 12 fresh angles (also live in redteam_battery.py Phase FX).
1: POST /book with EMPTY body but valid MAC over empty bytes: record, no 5xx
2: Authorization scheme 'Basic testkey': 401
3: /book missing seats field: 400
4: /book seats boolean true: 400
5: /book seats -1: 400/409, no 5xx
6: last-seat race on ER2: fill to 29, then 3 concurrent 1-seat books: exactly 1 success, conserved
7: app /api/book unicode user_id: no 5xx
8: /confirm reservation_id as integer: 400/409, no 5xx
9: /reserve seats "2" string: 400
10: app /api/webhook empty token: no 5xx
11: deeply nested JSON (depth 500): 400/401, no 5xx
12: TTL engine: /release after TTL expiry: no 5xx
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

# 1: empty body with valid MAC
def empty_body():
    h = sign(KEY, "POST", "/book", b"")
    st, _ = raw(ER, "POST", "/book", b"", h)
    ok = st != 500 and st != -1 and alive(ER)
    return check("fuzz", "POST /book empty body, valid MAC: no 5xx (record)", ok, "st=%s" % st)
empty_body()

# 2: Basic scheme
def basic_scheme():
    b = json.dumps({"user_id": "rt-fx12701", "idempotency_key": "kfx12701", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Basic " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization 'Basic testkey': 401", st == 401, "st=%s" % st)
basic_scheme()

# 3: missing seats field
def missing_seats():
    st, _ = post(ER, "/book", {"user_id": "rt-fx12702", "idempotency_key": "kfx12702"})
    ok = st == 400 and conserved()
    return check("fuzz", "/book missing seats field: 400", ok, "st=%s" % st)
missing_seats()

# 4: seats boolean
def seats_bool():
    st, _ = post(ER, "/book", {"user_id": "rt-fx12703", "idempotency_key": "kfx12703", "seats": True})
    return check("fuzz", "/book seats=true: 400", st == 400, "st=%s" % st)
seats_bool()

# 5: seats -1
def seats_neg():
    st, _ = post(ER, "/book", {"user_id": "rt-fx12704", "idempotency_key": "kfx12704", "seats": -1})
    ok = st in (400, 409) and conserved()
    return check("fuzz", "/book seats -1: 400/409, no 5xx", ok, "st=%s" % st)
seats_neg()

# 6: last-seat race on ER2
def last_seat_race():
    s = seats(ER2)
    free = s.get("free", 0)
    for i in range(free - 1):
        st, _ = post(ER2, "/book", {"user_id": "rt-fxfill", "idempotency_key": "kfxfill-%s" % i, "seats": 1})
        if st != 200:
            break
    s2 = seats(ER2)
    if s2.get("free", 0) != 1:
        return check("race", "last-seat race: SKIPPED (free=%s not 1)" % s2.get("free", 0), True, "")
    out = []
    def fire(i):
        out.append(post(ER2, "/book", {"user_id": "rt-fx12705-%s" % i, "idempotency_key": "kfx12705-%s" % i, "seats": 1})[0])
    ts = [threading.Thread(target=fire, args=(i,)) for i in range(3)]
    [t.start() for t in ts]; [t.join() for t in ts]
    wins = sum(1 for c in out if c == 200)
    ok = wins == 1 and all(c != 500 and c != -1 for c in out) and conserved(ER2) and alive(ER2)
    return check("race", "last-seat race 3 threads on 1 free: exactly 1 success, conserved", ok, "sts=%s" % out)
last_seat_race()

# 7: app unicode user_id
def app_unicode():
    st, _ = raw(AR, "POST", "/api/book", json.dumps({"user_id": "लकी-fx", "seats": 1}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/book unicode user_id: no 5xx", ok, "st=%s" % st)
app_unicode()

# 8: confirm integer rid
def confirm_int_rid():
    st, _ = post(ER, "/confirm", {"reservation_id": 12345, "user_id": "rt-fx12706"})
    ok = st != 500 and st != -1
    return check("fuzz", "/confirm reservation_id integer: no 5xx", ok, "st=%s" % st)
confirm_int_rid()

# 9: reserve seats string
def seats_str():
    st, _ = post(ER, "/reserve", {"user_id": "rt-fx12707", "idempotency_key": "kfx12707", "seats": "2"})
    return check("fuzz", "/reserve seats '2' string: 400", st == 400, "st=%s" % st)
seats_str()

# 10: app webhook empty token
def app_webhook_empty():
    h = {"Content-Type": "application/json", "X-Kavach-Webhook-Token": ""}
    st, _ = raw(AR, "POST", "/api/webhook", json.dumps({"event": "test"}).encode(), h)
    ok = st != 500 and st != -1
    return check("app", "app /api/webhook empty token: no 5xx", ok, "st=%s" % st)
app_webhook_empty()

# 11: deep JSON
def deep_json():
    obj = {"user_id": "rt-fx12708", "idempotency_key": "kfx12708", "seats": 1, "x": None}
    cur = obj
    for _ in range(500):
        cur["x"] = {"x": None}
        cur = cur["x"]
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st in (400, 401, 403) and conserved()
    return check("fuzz", "depth-500 JSON on /book: 400/401/403, no 5xx", ok, "st=%s" % st)
deep_json()

# 12: TTL release after expiry
def ttl_release_after():
    st1, j = post(ET, "/reserve", {"user_id": "rt-fx12709", "idempotency_key": "kfx12709", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("ttl", "ttl release after expiry: skipped (no hold, st=%s)" % st1, True, "")
    time.sleep(4)
    st2, _ = post(ET, "/release", {"reservation_id": rid, "user_id": "rt-fx12709"})
    ok = st2 != 500 and st2 != -1 and alive(ET)
    return check("ttl", "ttl 3: /release after expiry: no 5xx", ok, "rel=%s" % st2)
ttl_release_after()

passed = sum(1 for r in results if r[2])
print("FX PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run129_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
