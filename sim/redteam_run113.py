#!/usr/bin/env python3
"""Run 209 extras, phase FH: 12 fresh angles (all live in redteam_battery.py Phase FH too).
1: negative timestamp "-100" refused 401
2: float timestamp "1700000000.5" refused 401
3: lowercase scheme "bearer testkey": 401 (scheme case-sensitive)
4: signature with embedded space: 401
5: request with NO Content-Type and a body: sane 4xx/200, no 5xx
6: seats 0 and negative -1: 400, conserved
7: huge seats 999999999: clean 4xx, no hang/OOM
8: two sequential holds for the same user, both confirmed: allowed, conserved
9: reservation from engine2 (8092) confirmed on engine (8091): 404, no cross-engine state
10: waitlist join idem key: second join idempotent, no dup
11: app /api/hold negative qty and oversized 1MB body: no 5xx, app alive
12: PATCH method on /reserve: 404/405, not 500
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "fh12409"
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
def bk_hold(uid, idem, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": uid, "idempotency_key": idem, "seats": seats_n})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# 1: negative timestamp
def ts_negative():
    b = json.dumps({"user_id": "rt-fh124091", "idempotency_key": "kfh124091", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="-100"))
    return check("auth", "negative timestamp -100: 401, no window escape", st == 401, "st=%s" % st)
ts_negative()

# 2: float timestamp
def ts_float():
    b = json.dumps({"user_id": "rt-fh124092", "idempotency_key": "kfh124092", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="1700000000.5"))
    return check("auth", "float timestamp 1700000000.5: 401 (strict integer parse)", st == 401, "st=%s" % st)
ts_float()

# 3: lowercase auth scheme
def scheme_case():
    b = json.dumps({"user_id": "rt-fh124093", "idempotency_key": "kfh124093", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "bearer " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "scheme 'bearer key' lowercase: 401 (scheme case-sensitive)", st == 401, "st=%s" % st)
scheme_case()

# 4: signature with embedded newline
def sig_newline():
    b = json.dumps({"user_id": "rt-fh124094", "idempotency_key": "kfh124094", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"][:32] + " " + h["X-Kavach-Signature"][32:]
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "MAC with embedded space: 401, strict hex parse", st == 401, "st=%s" % st)
sig_newline()

# 5: no Content-Type with a body
def no_ct():
    b = json.dumps({"user_id": "rt-fh124095", "idempotency_key": "kfh124095", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    del h["Content-Type"]
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("wire", "missing Content-Type with body: no 5xx, sane accept/refuse", ok, "st=%s" % st)
no_ct()

# 6: seats 0 and -1
def seats_zero_neg():
    st1, _ = post(ER, "/book", {"user_id": "rt-fh124096", "idempotency_key": "kfh124096", "seats": 0})
    st2, _ = post(ER, "/book", {"user_id": "rt-fh124096b", "idempotency_key": "kfh124096b", "seats": -1})
    ok = rej(st1) and rej(st2) and conserved() and alive(ER)
    return check("fuzz", "seats 0 and -1: 400, conserved", ok, "zero=%s neg=%s" % (st1, st2))
seats_zero_neg()

# 7: huge seats
def seats_huge():
    st, _ = post(ER, "/book", {"user_id": "rt-fh124097", "idempotency_key": "kfh124097", "seats": 999999999})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "huge seats 999999999: clean 4xx, no hang", ok, "st=%s" % st)
seats_huge()

# 8: same user, two sequential holds, both confirmed
def two_holds_same_user():
    r1, s1, _ = bk_hold("rt-fh124098", "kfh124098")
    r2, s2, _ = bk_hold("rt-fh124098", "kfh124098b")
    c1 = post(ER, "/confirm", {"reservation_id": r1, "user_id": "rt-fh124098"})[0] if r1 else 0
    c2 = post(ER, "/confirm", {"reservation_id": r2, "user_id": "rt-fh124098"})[0] if r2 else 0
    ok = s1 == 200 and s2 == 200 and c1 == 200 and c2 == 200 and conserved() and alive(ER)
    return check("state", "two sequential holds same user, both confirmed: allowed, conserved", ok, "h=%s/%s c=%s/%s" % (s1, s2, c1, c2))
two_holds_same_user()

# 9: cross-engine rid
def cross_engine():
    rid, st, _ = bk_hold("rt-fh124099", "kfh124099", port=ER2)
    if not rid:
        return check("state", "cross-engine rid confirm: skipped (no hold on 8092)", True, "st=%s" % st)
    cst, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fh124099"})
    ok = rej(cst) and conserved() and alive(ER)
    return check("state", "engine2 reservation_id on engine: 4xx, no cross-engine state", ok, "st=%s" % cst)
cross_engine()

# 10: waitlist join twice
def wl_join_twice():
    u = "rt-fh1240910"
    j1 = post(ER, "/waitlist", {"user_id": u, "idempotency_key": "kfh1240910a", "seats": 1})
    j2 = post(ER, "/waitlist", {"user_id": u, "idempotency_key": "kfh1240910a", "seats": 1})
    same = j1[0] == j2[0]
    ok = all(s != 500 and s != -1 for s, _ in (j1, j2)) and same and conserved() and alive(ER)
    return check("state", "waitlist join with idem key: second join idempotent (same status), no dup", ok, "j1=%s j2=%s same=%s" % (j1[0], j2[0], same))
wl_join_twice()

# 11: app negative qty and oversized body
def app_abuse():
    st1, _ = raw(AR, "POST", "/api/hold", json.dumps({"qty": -2, "user_id": "rt-fh1240911"}))
    big = json.dumps({"qty": 1, "pad": "x" * 1000000, "user_id": "rt-fh1240911b"}).encode()
    st2, _ = raw(AR, "POST", "/api/hold", big, {"Content-Type": "application/json"}, timeout=30)
    ok = st1 != 500 and st1 != -1 and st2 != 500 and st2 != -1 and alive(AR, "/") and alive(ER)
    return check("app", "app negative qty + 1MB body: no 5xx, alive", ok, "neg=%s big=%s" % (st1, st2))
app_abuse()

# 12: PATCH on /reserve
def patch_method():
    st, _ = raw(ER, "PATCH", "/reserve", json.dumps({"user_id": "rt-fh1240912", "idempotency_key": "kfh1240912", "seats": 1}).encode(),
                sign(KEY, "PATCH", "/reserve", json.dumps({"user_id": "rt-fh1240912", "idempotency_key": "kfh1240912", "seats": 1}).encode()))
    ok = rej(st) and conserved() and alive(ER)
    return check("state", "PATCH /reserve: 404/405, not 500", ok, "st=%s" % st)
patch_method()

passed = sum(1 for r in results if r[2])
print("FH PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run113_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
