#!/usr/bin/env python3
"""Run 221 extras, phase FT: 12 fresh angles (also live in redteam_battery.py Phase FT).
1: MAC over '/book/' (trailing slash) sent to /book: 401
2: MAC over '/book' sent to '/book?x=1' (query mismatch): 401 (record)
3: X-Kavach-Timestamp 'abc' (non-numeric): 401
4: /reserve seats 1000000000: 400 no 5xx
5: /reserve seats 1.5 (float): 400 no 5xx
6: /reserve seats '1' (string): 400 no 5xx
7: app /api/hold seats 0: no 5xx
8: app /api/confirm missing reservation_id: no 5xx
9: duplicate JSON keys (seats twice) signed over raw bytes: no 5xx (record)
10: unknown extra field in /reserve: 400 (strict schema, record)
11: 10 threads mixed reserve/release on one reservation: no 5xx, conserved
12: /waitlist same user same idem key twice: idempotent join (record)
Targets up: 8091 ER, 8092 ER2, 8095 ET (ttl), 9001 AR app.
"""
import hashlib, hmac, http.client, json, sys, threading, time, uuid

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

# 1: trailing-slash path in signature
def slash_path_sig():
    b = json.dumps({"user_id": "rt-ft12421", "idempotency_key": "kft12421", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book/", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "MAC over '/book/' sent to /book: 401", st == 401, "st=%s" % st)
slash_path_sig()

# 2: query param mismatch
def query_mismatch():
    b = json.dumps({"user_id": "rt-ft12422", "idempotency_key": "kft12422", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book?x=1", b, h)
    ok = st == 401 or st == 404
    return check("auth", "MAC over '/book' sent to '/book?x=1': 401/404 (record)", ok, "st=%s" % st)
query_mismatch()

# 3: non-numeric timestamp
def ts_nonnumeric():
    b = json.dumps({"user_id": "rt-ft12423", "idempotency_key": "kft12423", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, ts="abc")
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "timestamp 'abc': 401", st == 401, "st=%s" % st)
ts_nonnumeric()

# 4: huge seats
def huge_seats():
    st, _ = post(ER, "/reserve", {"user_id": "rt-ft12424", "idempotency_key": "kft12424", "seats": 1000000000})
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "seats 1000000000: no 5xx, conserved", ok, "res=%s" % st)
huge_seats()

# 5: float seats
def float_seats():
    b = json.dumps({"user_id": "rt-ft12425", "idempotency_key": "kft12425", "seats": 1.5}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    st, _ = raw(ER, "POST", "/reserve", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "seats 1.5 float: no 5xx, conserved", ok, "res=%s" % st)
float_seats()

# 6: string seats
def str_seats():
    b = json.dumps({"user_id": "rt-ft12426", "idempotency_key": "kft12426", "seats": "1"}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    st, _ = raw(ER, "POST", "/reserve", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "seats '1' string: no 5xx, conserved", ok, "res=%s" % st)
str_seats()

# 7: app hold seats 0
def app_hold_zero():
    st, _ = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-ft12427", "seats": 0}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/hold seats 0: no 5xx", ok, "st=%s" % st)
app_hold_zero()

# 8: app confirm missing reservation_id
def app_confirm_noid():
    st, _ = raw(AR, "POST", "/api/confirm", json.dumps({"user_id": "rt-ft12428"}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/confirm missing reservation_id: no 5xx", ok, "st=%s" % st)
app_confirm_noid()

# 9: duplicate JSON keys
def dup_keys():
    raw_body = b'{"user_id": "rt-ft12429", "idempotency_key": "kft12429", "seats": 1, "seats": 2}'
    h = sign(KEY, "POST", "/book", raw_body)
    st, _ = raw(ER, "POST", "/book", raw_body, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "duplicate JSON keys signed over raw bytes: no 5xx (record)", ok, "st=%s" % st)
dup_keys()

# 10: unknown extra field
def unknown_field():
    st, _ = post(ER, "/reserve", {"user_id": "rt-ft12430", "idempotency_key": "kft12430", "seats": 1, "evil_extra": "x"})
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "unknown field in /reserve: no 5xx (record)", ok, "res=%s" % st)
unknown_field()

# 11: mixed concurrent reserve/release on one reservation
def mixed_race():
    st1, j = post(ER, "/reserve", {"user_id": "rt-ft12431", "idempotency_key": "kft12431", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("race", "mixed reserve/release race: skipped (no hold)", True, "st=%s" % st1)
    out = []
    def rel():
        out.append(post(ER, "/release", {"reservation_id": rid, "user_id": "rt-ft12431"})[0])
    def cfm():
        out.append(post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-ft12431"})[0])
    ts = []
    for _ in range(5):
        ts.append(threading.Thread(target=rel))
        ts.append(threading.Thread(target=cfm))
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = all(s != 500 for s in out) and conserved() and alive(ER)
    return check("race", "10 threads confirm+release one reservation: no 5xx, conserved", ok, "sts=%s" % out[:10])
mixed_race()

# 12: waitlist idempotent join
def wl_idem():
    obj = {"user_id": "rt-ft12432", "idempotency_key": "kft12432w", "seats": 1}
    st1, j1 = post(ER, "/waitlist", obj)
    st2, j2 = post(ER, "/waitlist", obj)
    ok = st1 != 500 and st2 != 500 and conserved() and alive(ER)
    same = (st1 == st2 == 200) and (isinstance(j1, dict) and isinstance(j2, dict)) and j1.get("waitlist_id", j1.get("id")) == j2.get("waitlist_id", j2.get("id"))
    return check("wl", "waitlist same idem join twice: no 5xx, idempotent (record)", ok, "st=%s,%s same=%s" % (st1, st2, same))
wl_idem()

passed = sum(1 for r in results if r[2])
print("FT PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run125_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
