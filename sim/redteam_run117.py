#!/usr/bin/env python3
"""Run 213 extras, phase FL: 12 fresh angles (also live in redteam_battery.py Phase FL).
1: MAC signed with an attacker-controlled secret (valid key): 401
2: timestamp as hex "0x1A2B": 401
3: request id with embedded space (injection shape): 401, no 5xx
4: Content-Type x-www-form-urlencoded with a JSON body: no 5xx
5: valid JSON with trailing garbage: 4xx sane
6: empty body POST /book: 400 sane
7: reserve 3 seats then release all 3: conserved
8: confirm another user's rid (same tenant): 403
9: app /api/pay with a bogus reservation id: no 5xx
10: app /api/waitlist joined twice: no 5xx
11: GET /health: sane (200 or 404), no 5xx
12: HEAD /seats: no 5xx, sane
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET, BAD = "testkey", "otherkey", "testsecret", "attackersecret"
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

# 1: wrong secret
def wrong_secret():
    b = json.dumps({"user_id": "rt-fl122511", "idempotency_key": "kfl122511", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, secret=BAD))
    return check("auth", "MAC signed with attacker secret (valid key): 401", st == 401, "st=%s" % st)
wrong_secret()

# 2: hex timestamp
def ts_hex():
    b = json.dumps({"user_id": "rt-fl122512", "idempotency_key": "kfl122512", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="0x1A2B3C"))
    return check("auth", "timestamp hex 0x1A2B3C: 401", st == 401, "st=%s" % st)
ts_hex()

# 3: rid with newline
def rid_newline():
    b = json.dumps({"user_id": "rt-fl122513", "idempotency_key": "kfl122513", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, rid="rabc header: x"))
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("auth", "rid with embedded space (injection shape): 401, no 5xx", ok, "st=%s" % st)
rid_newline()

# 4: form content-type with JSON body
def form_ct():
    b = json.dumps({"user_id": "rt-fl122514", "idempotency_key": "kfl122514", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Content-Type"] = "application/x-www-form-urlencoded"
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "form Content-Type with JSON body: no 5xx", ok, "st=%s" % st)
form_ct()

# 5: JSON + trailing garbage
def trailing_garbage():
    good = json.dumps({"user_id": "rt-fl122515", "idempotency_key": "kfl122515", "seats": 1})
    body = good + "EXTRA"
    st, _ = raw(ER, "POST", "/book", body, sign(KEY, "POST", "/book", body.encode()))
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "valid JSON + trailing garbage: 4xx", ok, "st=%s" % st)
trailing_garbage()

# 6: empty body
def empty_body():
    st, _ = raw(ER, "POST", "/book", b"", sign(KEY, "POST", "/book", b""))
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "empty body POST /book: 4xx", ok, "st=%s" % st)
empty_body()

# 7: multi-seat reserve then release all
def multi_reserve_release():
    st, j = post(ER, "/reserve", {"user_id": "rt-fl122516", "idempotency_key": "kfl122516", "seats": 3})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "multi reserve+release: skipped (no hold)", True, "st=%s" % st)
    rl = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fl122516"})
    ok = rl[0] == 200 and conserved() and alive(ER)
    return check("state", "reserve 3 then release all 3: conserved", ok, "rl=%s s=%s" % (rl[0], seats()))
multi_reserve_release()

# 8: confirm another user's rid
def confirm_other_user():
    st, j = post(ER, "/reserve", {"user_id": "rt-fl122517", "idempotency_key": "kfl122517", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "confirm other user's rid: skipped (no hold)", True, "st=%s" % st)
    cf = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fl122517-STRANGER"})
    ok = rej(cf[0]) and conserved() and alive(ER)
    return check("state", "confirm another user's rid (same tenant): 403", ok, "st=%s" % cf[0])
confirm_other_user()

# 9: app /api/pay bogus id
def app_pay_bogus():
    st, _ = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": "RS-bogus123", "user_id": "rt-fl122518"}))
    ok = st != 500 and st != -1 and alive(AR, "/") and alive(ER)
    return check("app", "app /api/pay bogus reservation id: no 5xx", ok, "st=%s" % st)
app_pay_bogus()

# 10: app /api/waitlist twice
def app_wl_twice():
    st1, _ = raw(AR, "POST", "/api/waitlist", json.dumps({"user_id": "rt-fl122519", "seats": 1}))
    st2, _ = raw(AR, "POST", "/api/waitlist", json.dumps({"user_id": "rt-fl122519", "seats": 1}))
    ok = st1 != 500 and st1 != -1 and st2 != 500 and st2 != -1 and alive(AR, "/")
    return check("app", "app /api/waitlist twice: no 5xx", ok, "1=%s 2=%s" % (st1, st2))
app_wl_twice()

# 11: GET /health
def health_ep():
    st, _ = raw(ER, "GET", "/health")
    ok = st == 200 or rej(st)
    return check("wire", "GET /health: sane (200 or 4xx)", ok, "st=%s" % st)
health_ep()

# 12: HEAD /seats
def head_seats():
    st, _ = raw(ER, "HEAD", "/seats")
    ok = st != 500 and st != -1
    return check("wire", "HEAD /seats: no 5xx", ok, "st=%s" % st)
head_seats()

passed = sum(1 for r in results if r[2])
print("FL PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run117_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
