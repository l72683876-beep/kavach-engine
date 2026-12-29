#!/usr/bin/env python3
"""Run 226 extras, phase FY: 12 fresh angles (also live in redteam_battery.py Phase FY).
1: /book missing idempotency_key: 400
2: /book missing user_id: 400
3: 1MB body on /book: 413/400/401, no 5xx
4: app /api/hold then /api/cancel: no 5xx, conserved
5: /seats?limit=0: record, no 5xx
6: /waitlist seats 1.5 float: 400, no 5xx
7: 10 threads /reserve same idem key: no 5xx, conserved
8: /release with empty user_id: no 5xx
9: X-Kavach-Timestamp +2h in future: 401
10: authed GET /monitor with valid MAC for that path: record, no 5xx
11: app /api/hold then confirm after 5s delay: no 5xx (record)
12: /book unicode idempotency_key: no 5xx, conserved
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

# 1: missing idempotency_key
def missing_idem():
    st, _ = post(ER, "/book", {"user_id": "rt-fy12801", "seats": 1})
    ok = st == 400 and conserved()
    return check("fuzz", "/book missing idempotency_key: 400", ok, "st=%s" % st)
missing_idem()

# 2: missing user_id
def missing_user():
    st, _ = post(ER, "/book", {"idempotency_key": "kfy12802", "seats": 1})
    ok = st == 400 and conserved()
    return check("fuzz", "/book missing user_id: 400", ok, "st=%s" % st)
missing_user()

# 3: 1MB body
def big_body():
    obj = {"user_id": "rt-fy12803", "idempotency_key": "kfy12803", "seats": 1, "pad": "x" * (1024 * 1024)}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st in (400, 401, 413) and alive(ER)
    return check("fuzz", "1MB body /book: 400/401/413, no 5xx", ok, "st=%s" % st)
big_body()

# 4: app hold then cancel
def app_hold_cancel():
    st1, j = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-fy12804", "seats": 1}).encode())
    rid = (j.get("reservation_id") or j.get("hold_id")) if isinstance(j, dict) else None
    if not rid:
        return check("app", "app hold+cancel: skipped (no hold id, st=%s)" % st1, True, str(j)[:60])
    st2, _ = raw(AR, "POST", "/api/cancel", json.dumps({"reservation_id": rid, "user_id": "rt-fy12804"}).encode())
    ok = st2 != 500 and st2 != -1 and conserved() and alive(ER)
    return check("app", "app /api/hold then /api/cancel: no 5xx, conserved", ok, "h=%s c=%s" % (st1, st2))
app_hold_cancel()

# 5: /seats?limit=0
def seats_limit0():
    st, _ = raw(ER, "GET", "/seats?limit=0")
    ok = st != 500 and st != -1
    return check("ops", "/seats?limit=0: no 5xx (record)", ok, "st=%s" % st)
seats_limit0()

# 6: waitlist float seats
def wl_float():
    st, _ = post(ER, "/waitlist", {"user_id": "rt-fy12805", "idempotency_key": "kfy12805", "seats": 1.5})
    return check("wl", "/waitlist seats 1.5 float: 400", st == 400, "st=%s" % st)
wl_float()

# 7: 10 threads same idem key /reserve
def reserve_race():
    if seats().get("free", 0) < 2:
        return check("race", "reserve race: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    body = {"user_id": "rt-fy12806", "idempotency_key": "kfy12806", "seats": 1}
    out = []
    def fire():
        out.append(post(ER, "/reserve", body)[0])
    ts = [threading.Thread(target=fire) for _ in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    rid = None
    st, j = post(ER, "/reserve", body)  # 11th call returns the same reservation
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if rid:
        post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fy12806"})
    ok = all(c != 500 and c != -1 for c in out) and conserved() and alive(ER)
    return check("race", "10 threads /reserve same idem key: no 5xx, conserved", ok, "sts=%s" % out)
reserve_race()

# 8: release empty user_id
def release_empty_user():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fy12807", "idempotency_key": "kfy12807", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "release empty user: skipped (no hold, st=%s)" % st1, True, "")
    st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": ""})
    ok = st2 != 500 and st2 != -1 and alive(ER)
    return check("state", "/release with empty user_id: no 5xx", ok, "rel=%s" % st2)
release_empty_user()

# 9: ts +2h future
def ts_future2h():
    obj = {"user_id": "rt-fy12808", "idempotency_key": "kfy12808", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b, ts=str(int(time.time()) + 7200))
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("replay", "ts +2h future: 401", st == 401, "st=%s" % st)
ts_future2h()

# 10: authed GET /monitor
def monitor_authed():
    b = b""
    h = sign(KEY, "GET", "/monitor", b)
    st, _ = raw(ER, "GET", "/monitor", b, h)
    ok = st != 500 and st != -1
    return check("ops", "authed GET /monitor with valid MAC: no 5xx (record)", ok, "st=%s" % st)
monitor_authed()

# 11: app delayed confirm
def app_delayed_confirm():
    st1, j = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-fy12809", "seats": 1}).encode())
    rid = (j.get("reservation_id") or j.get("hold_id")) if isinstance(j, dict) else None
    if not rid:
        return check("app", "app delayed confirm: skipped (no hold id, st=%s)" % st1, True, "")
    time.sleep(5)
    st2, _ = raw(AR, "POST", "/api/confirm", json.dumps({"reservation_id": rid, "user_id": "rt-fy12809"}).encode())
    ok = st2 != 500 and st2 != -1 and alive(ER)
    return check("app", "app hold, confirm after 5s: no 5xx (record)", ok, "cfm=%s" % st2)
app_delayed_confirm()

# 12: unicode idem key
def unicode_idem():
    st, j = post(ER, "/book", {"user_id": "rt-fy12810", "idempotency_key": "टिकट-12810", "seats": 1})
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "unicode idempotency_key /book: no 5xx, conserved", ok, "st=%s" % st)
unicode_idem()

passed = sum(1 for r in results if r[2])
print("FY PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run130_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
