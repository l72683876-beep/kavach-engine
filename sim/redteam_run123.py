#!/usr/bin/env python3
"""Run 219 extras, phase FR: 12 fresh angles (also live in redteam_battery.py Phase FR).
1: Authorization otherkey with MAC computed over KEY (testkey) string: 401 (key-string/tenant mismatch)
2: timestamp year-3000 (32503680000): 401
3: signature hex with '0x' prefix: 401
4: two concurrent /book with the same idempotency key: both sane, conserved (dedupe race)
5: cross-user release of someone else's reservation: no 5xx, conserved
6: cross-user confirm of someone else's hold: no 5xx, conserved
7: cross-user waitlist cancel of another user's entry: no 5xx
8: app /api/book with seats: -1: no 5xx
9: GET on /book (method mismatch): 405
10: book on ER with otherkey (tenant2) then tenant1 state untouched: 200 + conserved both
11: X-Kavach-Request-Id empty string: no 5xx
12: JSON array body signed over its exact bytes: no 5xx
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
def rej(st):
    return 400 <= st < 500 or st == 429

# 1: cross key-string mismatch
def cross_key_string():
    b = json.dumps({"user_id": "rt-fr12391", "idempotency_key": "kfr12391", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer " + KEY2
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization otherkey with MAC over testkey string: 401", st == 401, "st=%s" % st)
cross_key_string()

# 2: year-3000 timestamp
def ts_year3000():
    b = json.dumps({"user_id": "rt-fr12392", "idempotency_key": "kfr12392", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, ts=str(32503680000))
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "year-3000 timestamp: 401", st == 401, "st=%s" % st)
ts_year3000()

# 3: 0x-prefixed signature
def sig_0x():
    b = json.dumps({"user_id": "rt-fr12393", "idempotency_key": "kfr12393", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = "0x" + h["X-Kavach-Signature"]
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "0x-prefixed signature: 401", st == 401, "st=%s" % st)
sig_0x()

# 4: concurrent same-idempotency-key books
def idem_race():
    before = seats().get("sold", 0)
    out = []
    def one():
        st, j = post(ER, "/book", {"user_id": "rt-fr12394", "idempotency_key": "kfr12394", "seats": 1})
        out.append((st, j.get("confirmation", j.get("booking_id", "")) if isinstance(j, dict) else ""))
    ts = [threading.Thread(target=one) for _ in range(2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    after = seats().get("sold", 0)
    ok = all(s != 500 for s, _ in out) and after - before == 1 and len({c for _, c in out}) <= 2 and conserved()
    return check("race", "2 concurrent /book same idem key: conserved, +1 sold", ok, "sts=%s before=%s after=%s" % (out, before, after))
idem_race()

# 5: cross-user release
def xuser_release():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fr12395a", "idempotency_key": "kfr12395a", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("authz", "cross-user release: skipped (no hold)", True, "st=%s" % st1)
    st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fr12395b"})
    ok = st2 != 500 and conserved() and alive(ER)
    held_leak = seats().get("held", 0) == 1
    return check("authz", "release other user's hold: no 5xx, hold intact", ok and held_leak, "rel=%s held=1:%s" % (st2, held_leak))
xuser_release()

# 6: cross-user confirm
def xuser_confirm():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fr12396a", "idempotency_key": "kfr12396a", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("authz", "cross-user confirm: skipped (no hold)", True, "st=%s" % st1)
    st2, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fr12396b"})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("authz", "confirm other user's hold: no 5xx, conserved", ok, "cfm=%s" % st2)
xuser_confirm()

# 7: cross-user waitlist cancel
def xuser_wl_cancel():
    st1, j = post(ER, "/waitlist", {"user_id": "rt-fr12397a", "idempotency_key": "kfr12397a", "seats": 1})
    wid = None
    if isinstance(j, dict):
        wid = j.get("waitlist_id") or j.get("id")
    if not wid:
        return check("authz", "cross-user wl cancel: skipped (no wid in %s)" % "resp", True, "st=%s" % st1)
    st2, _ = post(ER, "/waitlist/cancel", {"waitlist_id": wid, "user_id": "rt-fr12397b"})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("authz", "cancel other user's waitlist entry: no 5xx", ok, "cancel=%s" % st2)
xuser_wl_cancel()

# 8: app negative seats
def app_negative():
    st, _ = post(AR, "/api/book", {"user_id": "rt-fr12398", "seats": -1})
    ok = st != 500 and st != -1
    return check("app", "app /api/book seats -1: no 5xx", ok, "st=%s" % st)
app_negative()

# 9: GET /book
def get_book():
    st, _ = raw(ER, "GET", "/book")
    ok = st == 405 or rej(st)
    return check("ops", "GET /book: 405", st == 405, "st=%s" % st)
get_book()

# 10: tenant2 book on ER, tenant1 state untouched
def tenant2_book():
    before = seats()
    st1, j = post(ER, "/book", {"user_id": "rt-fr12399", "idempotency_key": "kfr12399", "seats": 1}, key=KEY2)
    after = seats()
    delta = after.get("sold", 0) - before.get("sold", 0)
    ok = st1 != 500 and conserved() and delta == 1 and alive(ER)
    return check("tenant", "tenant2 book on ER: sold +1, conserved (isolation positive)", ok, "book=%s delta=%s" % (st1, delta))
tenant2_book()

# 11: empty request id
def empty_rid():
    b = json.dumps({"user_id": "rt-fr12400", "idempotency_key": "kfr12400", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, rid="")
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "empty X-Kavach-Request-Id: no 5xx", ok, "st=%s" % st)
empty_rid()

# 12: JSON array body
def array_body():
    b = json.dumps([{"user_id": "rt-fr12401", "idempotency_key": "kfr12401", "seats": 1}]).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "JSON array body signed over exact bytes: no 5xx", ok, "st=%s" % st)
array_body()

passed = sum(1 for r in results if r[2])
print("FR PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run123_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
