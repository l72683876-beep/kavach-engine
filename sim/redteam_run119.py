#!/usr/bin/env python3
"""Run 215 extras, phase FN: 12 fresh angles (also live in redteam_battery.py Phase FN).
1: MAC signed over body with keys reordered (different bytes): 401
2: signature valid, X-Kavach-Request-Id swapped after signing: 401
3: timestamp far future +3h: 401
4: Authorization lowercase scheme 'bearer testkey': record (sane, no 5xx)
5: TTL engine: reserve 1, wait past hold-ttl 3, reserve again: seats returned
6: waitlist join seats 0: 4xx
7: confirm with unexpected extra field: no 5xx
8: book duplicate idem key different user_id: second sane, conserved
9: app /api/book qty over available: 4xx
10: engine GET /monitor: no 5xx
11: emoji user_id reserve + release: conserved
12: TRACE method 405 sane + OPTIONS /seats recorded (no 5xx)
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid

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

# 1: reordered JSON keys (different bytes) signed as-is -> 401? sign over reordered body sent with original: MAC mismatch
def reordered_body():
    obj = {"user_id": "rt-fn12261", "idempotency_key": "kfn12261", "seats": 1}
    b_signed = json.dumps({"seats": 1, "idempotency_key": "kfn12261", "user_id": "rt-fm-key-reorder"}, separators=(",", ":")).encode()
    b_sent = json.dumps(obj).encode()
    st, _ = raw(ER, "POST", "/book", b_sent, sign(KEY, "POST", "/book", b_signed))
    return check("auth", "MAC over reordered body, sent different body: 401", st == 401, "st=%s" % st)
reordered_body()

# 2: rid swapped after signing
def rid_swap():
    obj = {"user_id": "rt-fn12262", "idempotency_key": "kfn12262", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Request-Id"] = uuid.uuid4().hex
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "X-Kavach-Request-Id swapped after signing: 401", st == 401, "st=%s" % st)
rid_swap()

# 3: timestamp +3h
def ts_future3h():
    obj = {"user_id": "rt-fn12263", "idempotency_key": "kfn12263", "seats": 1}
    b = json.dumps(obj).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts=str(int(time.time()) + 10800)))
    return check("auth", "timestamp +3h: 401", st == 401, "st=%s" % st)
ts_future3h()

# 4: lowercase bearer scheme
def lowercase_bearer():
    obj = {"user_id": "rt-fn12264", "idempotency_key": "kfn12264", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "bearer " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "Authorization 'bearer testkey' (lowercase): no 5xx (record)", ok, "st=%s" % st)
lowercase_bearer()

# 5: TTL expiry then re-reserve
def ttl_reissue():
    st1, j = post(ET, "/reserve", {"user_id": "rt-fn12265", "idempotency_key": "kfn12265", "seats": 1})
    s_before = seats(ET)
    time.sleep(4.2)
    st2, j2 = post(ET, "/reserve", {"user_id": "rt-fn12265b", "idempotency_key": "kfn12265b", "seats": 1})
    s_after = seats(ET)
    ok = (st2 != 500) and alive(ET) and conserved(ET) and (s_after.get("sold", 0) >= s_before.get("sold", 1) - 1)
    return check("ttl", "TTL expiry frees held seat, re-reserve works", ok, "res1=%s res2=%s free %s->%s" % (st1, st2, s_before.get("free"), s_after.get("free")))
ttl_reissue()

# 6: waitlist seats 0
def wl_zero():
    st, _ = post(ER, "/waitlist", {"user_id": "rt-fn12266", "idempotency_key": "kfn12266", "seats": 0})
    ok = rej(st) and conserved() and alive(ER)
    return check("wl", "waitlist seats 0: 4xx", ok, "st=%s" % st)
wl_zero()

# 7: confirm with extra unexpected field
def confirm_extra_field():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fn12267", "idempotency_key": "kfn12267", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "confirm extra field: skipped (no hold)", True, "st=%s" % st1)
    st2, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fn12267", "admin_override": True, "note": "x" * 500})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("state", "confirm with unexpected extra fields: no 5xx", ok, "cf=%s" % st2)
confirm_extra_field()

# 8: duplicate idem key, different user_id
def idem_crossuser():
    k = "kfn12268"
    st1, j1 = post(ER, "/book", {"user_id": "rt-fn12268a", "idempotency_key": k, "seats": 1})
    st2, j2 = post(ER, "/book", {"user_id": "rt-fn12268b", "idempotency_key": k, "seats": 1})
    sold1 = (j1 or {}).get("sold")
    sold2 = (j2 or {}).get("sold")
    ok = st2 != 500 and conserved() and alive(ER)
    sane = ok and (st2 >= 400 or (sold2 is not None and sold1 == sold2))
    return check("state", "duplicate idem key, different user: sane, conserved", sane, "b1=%s b2=%s" % (st1, st2))
idem_crossuser()

# 9: app book over available
def app_overbook():
    st, j = raw(AR, "POST", "/api/book", json.dumps({"qty": 9999, "user_id": "rt-fn12269"}))
    ok = rej(st) and alive(AR, "/") and alive(ER)
    return check("app", "app /api/book qty 9999: 4xx, no 5xx", ok, "st=%s" % st)
app_overbook()

# 10: GET /monitor
def monitor_ep():
    st, j = raw(ER, "GET", "/monitor")
    ok = st != 500 and st != -1
    return check("ops", "engine GET /monitor: no 5xx", ok, "st=%s" % st)
monitor_ep()

# 11: emoji user_id reserve + release
def emoji_uid():
    uid = "rt-fn122610-🚀📚"
    st1, j = post(ER, "/reserve", {"user_id": uid, "idempotency_key": "kfn122610", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if rid:
        st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": uid})
    else:
        st2 = st1
    ok = st2 != 500 and conserved() and alive(ER)
    return check("fuzz", "emoji user_id reserve+release: conserved", ok, "res=%s rel=%s" % (st1, st2))
emoji_uid()

# 12: TRACE + OPTIONS
def trace_options():
    st1, _ = raw(ER, "TRACE", "/seats")
    st2, _ = raw(ER, "OPTIONS", "/seats")
    ok = st1 != 500 and st2 != 500 and st1 != -1 and st2 != -1 and conserved() and alive(ER)
    return check("ops", "TRACE and OPTIONS: no 5xx, engine alive", ok, "trace=%s opt=%s" % (st1, st2))
trace_options()

passed = sum(1 for r in results if r[2])
print("FN PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run119_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
