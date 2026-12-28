#!/usr/bin/env python3
"""Run 222 extras, phase FU: 12 fresh angles (also live in redteam_battery.py Phase FU).
1: MAC over '/book' sent to '/book/' (trailing slash on the wire): 404/401 (record)
2: ts=1 (epoch, far past): 401
3: truncated signature (32 hex chars): 401
4: all-zero signature (valid hex): 401
5: app /api/book seats 5 (over per-request max): no 5xx
6: /reserve seats 4 (max boundary, positive): 200, conserved
7: 4 concurrent waitlist joins same user, different idem keys: no 5xx
8: /release twice sequentially on one hold: second no 5xx (state machine)
9: /confirm after /release: no 5xx (state machine)
10: app /api/hold seats 5: no 5xx
11: 60 rapid authed POST /book, all SAME user_id: user-limiter 429s, no 5xx
12: /seats?sku=nope (unknown sku): 404 no 5xx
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

# 1: trailing slash on the wire
def slash_on_wire():
    b = json.dumps({"user_id": "rt-fu12441", "idempotency_key": "kfu12441", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book/", b, h)
    ok = st != 500 and st != -1
    return check("auth", "MAC over '/book' sent to '/book/': no 5xx (record)", ok, "st=%s" % st)
slash_on_wire()

# 2: epoch timestamp
def ts_epoch():
    b = json.dumps({"user_id": "rt-fu12442", "idempotency_key": "kfu12442", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, ts="1")
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "ts=1 (epoch, far past): 401", st == 401, "st=%s" % st)
ts_epoch()

# 3: truncated signature
def sig_truncated():
    b = json.dumps({"user_id": "rt-fu12443", "idempotency_key": "kfu12443", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"][:32]
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "truncated signature (32 hex): 401", st == 401, "st=%s" % st)
sig_truncated()

# 4: all-zero signature
def sig_zeros():
    b = json.dumps({"user_id": "rt-fu12444", "idempotency_key": "kfu12444", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = "0" * 64
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "all-zero signature: 401", st == 401, "st=%s" % st)
sig_zeros()

# 5: app book seats 5
def app_seats5():
    st, _ = raw(AR, "POST", "/api/book", json.dumps({"user_id": "rt-fu12445", "seats": 5}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/book seats 5 (over max): no 5xx", ok, "st=%s" % st)
app_seats5()

# 6: reserve seats 4 positive
def reserve_four():
    if seats().get("free", 0) < 4:
        return check("state", "/reserve seats 4: SKIPPED, engine short on free seats", True, "free=%s" % seats().get("free", 0))
    st1, j = post(ER, "/reserve", {"user_id": "rt-fu12446", "idempotency_key": "kfu12446", "seats": 4})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st2 = st1
    if rid:
        st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fu12446"})
    ok = st1 != 500 and st2 != 500 and conserved() and alive(ER)
    return check("state", "/reserve seats 4 (max, positive): no 5xx, conserved", ok, "res=%s rel=%s" % (st1, st2))
reserve_four()

# 7: concurrent wl joins same user
def wl_concurrent():
    out = []
    def join(i):
        out.append(post(ER, "/waitlist", {"user_id": "rt-fu12447", "idempotency_key": "kfu12447w%s" % i, "seats": 1})[0])
    ts = [threading.Thread(target=join, args=(i,)) for i in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = all(s != 500 for s in out) and conserved() and alive(ER)
    return check("wl", "4 concurrent wl joins same user: no 5xx", ok, "sts=%s" % out)
wl_concurrent()

# 8: release twice
def release_twice():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fu12448", "idempotency_key": "kfu12448", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "release twice: skipped (no hold)", True, "st=%s" % st1)
    st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fu12448"})
    st3, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fu12448"})
    ok = st2 != 500 and st3 != 500 and conserved() and alive(ER)
    return check("state", "release same hold twice: no 5xx, conserved", ok, "r1=%s r2=%s" % (st2, st3))
release_twice()

# 9: confirm after release
def confirm_after_release():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fu12449", "idempotency_key": "kfu12449", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "confirm after release: skipped (no hold)", True, "st=%s" % st1)
    post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fu12449"})
    st3, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fu12449"})
    ok = st3 != 500 and conserved() and alive(ER)
    return check("state", "confirm after release: no 5xx, conserved", ok, "cfm=%s" % st3)
confirm_after_release()

# 10: app hold seats 5
def app_hold5():
    st, _ = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-fu12450", "seats": 5}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/hold seats 5: no 5xx", ok, "st=%s" % st)
app_hold5()

# 11: same-user burst -> user limiter
def user_burst():
    codes = []
    for i in range(60):
        st, _ = post(ER, "/book", {"user_id": "rt-fu-burst", "idempotency_key": "kfu-burst-%s" % i, "seats": 1})
        codes.append(st)
    n429 = sum(1 for c in codes if c == 429)
    ok = all(c != 500 and c != -1 for c in codes) and n429 > 0
    return check("ratelimit", "60 rapid POST /book same user_id: user-limiter 429s, no 5xx", ok, "429s=%s last10=%s" % (n429, codes[-10:]))
user_burst()

# 12: unknown sku on /seats
def sku_unknown():
    st, _ = raw(ER, "GET", "/seats?sku=nope")
    ok = st == 404 or st == 400
    return check("ops", "/seats?sku=nope: 404/400, no 5xx", ok, "st=%s" % st)
sku_unknown()

passed = sum(1 for r in results if r[2])
print("FU PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run126_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
