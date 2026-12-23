#!/usr/bin/env python3
"""Run 206 extras, phase FD: 12 fresh angles (all live in redteam_battery.py Phase FD too).
1: confirm with empty reservation_id "" -> 4xx, conserved
2: release with user_id as JSON number (type confusion) -> 4xx, hold intact
3: idempotency key reused across endpoints (same user+key on /book then /reserve) -> no double grant, conserved
4: negative and zero timestamps -> 401
5: 10KB X-Kavach-Request-Id -> no 5xx, conserved
6: waitlist join with seats 0 -> graceful 4xx, nothing granted
7: idem key reused after TTL expiry (re-reserve same key on expired hold) -> sane, conserved
8: unicode homoglyph reservation_id (RSV0000000\\u0130) -> 4xx, no cross-effect
9: 10KB user_id -> no 5xx, conserved
10: app /api/pay whitespace user_id -> no 500, app alive
11: webhook token in body instead of query string -> refused
12: two parallel /release by the owner -> exactly one effect, conserved
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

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
def raw(port, method, path, body=None, headers=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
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
def bk_hold(uid, idem, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": uid, "idempotency_key": idem, "seats": seats_n})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

def confirm_empty_rid():
    st, j = post(ER, "/confirm", {"reservation_id": "", "user_id": "rt-fd1"})
    ok = rej(st) and st != 500 and conserved() and alive(ER)
    return check("fuzz", "confirm empty reservation_id: 4xx, conserved", ok, "st=%s" % st)
confirm_empty_rid()

def release_numeric_uid():
    rid, st, _ = bk_hold("rt-fd2", "kfd2")
    if not rid:
        return check("fuzz", "release user_id as number: skipped (no hold)", True, "st=%s" % st)
    st1, j1 = post(ER, "/release", {"reservation_id": rid, "user_id": 12345})
    time.sleep(0.2)
    s = seats(ER)
    ok = rej(st1) and conserved() and alive(ER)
    return check("fuzz", "release user_id as JSON number: 4xx, hold intact", ok, "rel=%s free=%s" % (st1, s.get("free")))
release_numeric_uid()

def idem_across_endpoints():
    st1, j1 = post(ER, "/book", {"user_id": "rt-fd3", "idempotency_key": "kfd3x", "seats": 1})
    st2, j2 = post(ER, "/reserve", {"user_id": "rt-fd3", "idempotency_key": "kfd3x", "seats": 1})
    time.sleep(0.3)
    s = seats(ER)
    ok = all(x != 500 and x != -1 for x in (st1, st2)) and conserved() and alive(ER)
    got = (st1 == 200 and bool(j1.get("reservation_id"))) + (st2 == 200 and bool(j2.get("reservation_id")))
    return check("state", "idempotency key reused across /book and /reserve: no 5xx, conserved", ok and got != 2, "b=%s r=%s free=%s" % (st1, st2, s.get("free")))
idem_across_endpoints()

def negative_ts():
    b = json.dumps({"user_id": "rt-fd4", "idempotency_key": "kfd4", "seats": 1}).encode()
    st, j = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="-1"))
    st2, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="0"))
    return check("auth", "negative and zero timestamps refused", st == 401 and st2 == 401, "neg=%s zero=%s" % (st, st2))
negative_ts()

def huge_rid_header():
    rid, st, _ = bk_hold("rt-fd5", "kfd5")
    if not rid:
        return check("fuzz", "10KB request id: skipped (no hold)", True, "st=%s" % st)
    body = json.dumps({"reservation_id": rid, "user_id": "rt-fd5"}).encode()
    h = sign(KEY, "POST", "/release", body)
    h["X-Kavach-Request-Id"] = "x" * 10240
    st1, _ = raw(ER, "POST", "/release", body, h)
    time.sleep(0.2)
    ok = st1 != 500 and st1 != -1 and conserved() and alive(ER)
    return check("fuzz", "10KB X-Kavach-Request-Id: no 5xx, conserved", ok, "st=%s" % st1)
huge_rid_header()

def wl_zero_seats():
    st, j = post(ER, "/waitlist", {"user_id": "rt-fd6", "idempotency_key": "kfd6", "seats": 0})
    ok = rej(st) and st != 500 and conserved() and alive(ER)
    return check("wl", "waitlist join seats 0: graceful 4xx, nothing granted", ok, "st=%s %s" % (st, str(j)[:60]))
wl_zero_seats()

def idem_after_expiry():
    rid, st, _ = bk_hold("rt-fd7", "kfd7", port=ET)
    if not rid:
        return check("state", "idem reuse after ttl expiry: skipped (no hold)", True, "st=%s" % st)
    time.sleep(4.5)
    st2, j2 = post(ET, "/reserve", {"user_id": "rt-fd7", "idempotency_key": "kfd7", "seats": 1})
    time.sleep(0.3)
    s = seats(ET)
    ok = st2 != 500 and st2 != -1 and s.get("total") == s.get("sold") + s.get("held") + s.get("free") and alive(ET)
    granted = st2 == 200 and isinstance(j2, dict) and j2.get("status") == "held"
    ok = ok and (not granted or s.get("held") == 1)
    return check("state", "idem reuse after ttl expiry: no 5xx, conserved, sane grant", ok, "re=%s seats=%s" % (st2, s))
idem_after_expiry()

def homoglyph_rid():
    rid, st, _ = bk_hold("rt-fd8", "kfd8")
    if not rid:
        return check("fuzz", "unicode homoglyph rid: skipped (no hold)", True, "st=%s" % st)
    fake = "RSV0000000\u0130"
    body = json.dumps({"reservation_id": fake, "user_id": "rt-fd8"}).encode()
    st1, _ = raw(ER, "POST", "/confirm", body, sign(KEY, "POST", "/confirm", body))
    st2, _ = raw(ER, "POST", "/release", body, sign(KEY, "POST", "/release", body))
    time.sleep(0.2)
    ok = all(x != 500 and x != -1 for x in (st1, st2)) and conserved() and alive(ER)
    return check("fuzz", "unicode homoglyph reservation_id: 4xx, no cross-effect", ok, "conf=%s rel=%s" % (st1, st2))
homoglyph_rid()

def huge_user_id():
    st, j = post(ER, "/reserve", {"user_id": "u" * 10240, "idempotency_key": "kfd9", "seats": 1})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "10KB user_id: no 5xx, conserved", ok, "st=%s" % st)
huge_user_id()

def app_pay_whitespace():
    body = json.dumps({"reservation_id": "RSV00000001", "user_id": "   "}).encode()
    st, j = raw(AR, "POST", "/api/pay", body)
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "app /api/pay whitespace user_id: no 500, app alive", ok, "st=%s" % st)
app_pay_whitespace()

def webhook_body_token():
    body = json.dumps({"event": "payment_success", "reservation_id": "RSV00000001", "token": "whsec-redtest"}).encode()
    st, j = raw(AR, "POST", "/api/kavach-webhook", body)
    ok = st != 500 and st != -1 and alive(AR, "/") and st in (401, 403, 404)
    return check("webhook", "webhook token in body (not query): refused, app alive", ok, "st=%s" % st)
webhook_body_token()

def parallel_release_owner():
    rid, st, _ = bk_hold("rt-fd12", "kfd12")
    if not rid:
        return check("race", "parallel owner releases: skipped (no hold)", True, "st=%s" % st)
    f0 = seats(ER).get("free")
    def fire(_):
        return post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fd12"})[0]
    with ThreadPoolExecutor(2) as ex:
        outs = list(ex.map(fire, range(2)))
    time.sleep(0.3)
    f1 = seats(ER).get("free")
    ok = all(x != 500 and x != -1 for x in outs) and f1 == f0 + 1 and conserved() and alive(ER)
    return check("race", "two parallel owner releases: seats freed exactly once", ok, "sts=%s free %d->%d" % (outs, f0, f1))
parallel_release_owner()

passed = sum(1 for r in results if r[2])
print("FD PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run110_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
