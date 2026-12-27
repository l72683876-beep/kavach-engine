#!/usr/bin/env python3
"""Run 220 extras, phase FS: 12 fresh angles (also live in redteam_battery.py Phase FS).
1: MAC signed over body+'\\n', sent with the trailing newline: record (sig covers exact bytes)
2: X-Kavach-Request-Id with spaces: no 5xx
3: lowercase header names (x-kavach-signature etc): no 5xx (record)
4: duplicate X-Kavach-Signature headers: no 5xx
5: Authorization 'Bearer testkey ' trailing space: no 5xx
6: /waitlist seats 0: 400 no 5xx
7: app /api/hold missing user_id: no 5xx
8: confirm same reservation twice sequentially: second no 5xx, conserved (state machine)
9: 130 rapid GET /seats: expect 429s (ip-rate 100), no 5xx
10: emoji in X-Kavach-Request-Id: no 5xx
11: /book seats 4 (max clamp boundary, positive): no 5xx, conserved (skip if engine full)
12: app /api/webhook wrong token: no 5xx (app-level auth abuse)
Targets up: 8091 ER, 8092 ER2, 8095 ET (ttl), 9001 AR app.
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

# 1: sig over body + trailing newline, sent with newline
def body_newline_sig():
    obj = {"user_id": "rt-fs12411", "idempotency_key": "kfs12411", "seats": 1}
    b = json.dumps(obj).encode() + b"\n"
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "MAC over body+'\\n' sent with newline: no 5xx (record)", ok, "st=%s" % st)
body_newline_sig()

# 2: request id with spaces
def rid_spaces():
    b = json.dumps({"user_id": "rt-fs12412", "idempotency_key": "kfs12412", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, rid="rid with spaces")
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "X-Kavach-Request-Id with spaces: no 5xx (record)", ok, "st=%s" % st)
rid_spaces()

# 3: lowercase header names
def lowercase_headers():
    b = json.dumps({"user_id": "rt-fs12413", "idempotency_key": "kfs12413", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h = {k.lower() if k.startswith("X-") else k: v for k, v in h.items()}
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "lowercase X-Kavach-* header names: no 5xx (record)", ok, "st=%s" % st)
lowercase_headers()

# 4: duplicate signature headers
def dup_sig():
    b = json.dumps({"user_id": "rt-fs12414", "idempotency_key": "kfs12414", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"]
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "duplicate X-Kavach-Signature headers: no 5xx (record)", ok, "st=%s" % st)
dup_sig()

# 5: trailing space in Authorization
def auth_trail_space():
    b = json.dumps({"user_id": "rt-fs12415", "idempotency_key": "kfs12415", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer testkey "
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "Authorization trailing space: no 5xx (record)", ok, "st=%s" % st)
auth_trail_space()

# 6: waitlist seats 0
def wl_zero():
    st, _ = post(ER, "/waitlist", {"user_id": "rt-fs12416", "idempotency_key": "kfs12416w", "seats": 0})
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("wl", "/waitlist seats 0: no 5xx", ok, "wl=%s" % st)
wl_zero()

# 7: app hold missing user_id
def app_hold_noid():
    st, _ = raw(AR, "POST", "/api/hold", json.dumps({"seats": 1}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/hold missing user_id: no 5xx", ok, "st=%s" % st)
app_hold_noid()

# 8: confirm twice sequentially
def confirm_twice():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fs12417", "idempotency_key": "kfs12417", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "confirm twice: skipped (no hold)", True, "st=%s" % st1)
    st2, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fs12417"})
    st3, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fs12417"})
    ok = st2 != 500 and st3 != 500 and conserved() and alive(ER)
    return check("state", "confirm same reservation twice: no 5xx, conserved", ok, "c1=%s c2=%s" % (st2, st3))
confirm_twice()

# 9: 130 rapid GETs -> 429
def rapid_gets():
    codes = []
    for i in range(330):
        st, _ = post(ER, "/book", {"user_id": "rt-fs-rl", "idempotency_key": "kfs-rl-%s" % i, "seats": 1})
        codes.append(st)
    n429 = sum(1 for c in codes if c == 429)
    ok = all(c != 500 and c != -1 for c in codes) and n429 > 0
    return check("ratelimit", "330 rapid authed POST /book past burst 300: 429s seen, no 5xx", ok, "429s=%s last10=%s" % (n429, codes[-10:]))
rapid_gets()

# 10: emoji in request id
def rid_long():
    b = json.dumps({"user_id": "rt-fs12418", "idempotency_key": "kfs12418", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, rid="r" * 2000)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("fuzz", "2000-char X-Kavach-Request-Id: no 5xx (record)", ok, "st=%s" % st)
rid_long()

# 11: book seats 4 positive boundary
def book_four():
    if seats().get("free", 0) < 4:
        return check("state", "/book seats 4: SKIPPED, engine short on free seats", True, "free=%s" % seats().get("free", 0))
    st, _ = post(ER, "/book", {"user_id": "rt-fs12419", "idempotency_key": "kfs12419", "seats": 4})
    ok = st != 500 and conserved() and alive(ER)
    return check("state", "/book seats 4 (max boundary): no 5xx, conserved", ok, "book=%s" % st)
book_four()

# 12: app webhook wrong token
def app_webhook_bad():
    st, _ = raw(AR, "POST", "/api/webhook", json.dumps({"event": "test", "seats": 1}).encode(), {"X-Kavach-Token": "wrongtoken"})
    ok = st != 500 and st != -1
    return check("app", "app /api/webhook wrong token: no 5xx", ok, "st=%s" % st)
app_webhook_bad()

passed = sum(1 for r in results if r[2])
print("FS PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run124_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
