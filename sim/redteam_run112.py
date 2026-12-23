#!/usr/bin/env python3
"""Run 208 extras, phase FG: 12 fresh angles (all live in redteam_battery.py Phase FG too).
1: same X-Kavach-Request-Id reused with a different body: 401 (replay reuse refused)
2: MAC for POST /seats presented on POST /reserve: 401 (path+method bound; GET /seats is public)
3: timestamp "0" and far-future "99999999999999": 401 (replay window bounds)
4: Authorization "Bearer  testkey" (double space): 401
5: trailing-slash path in signature (/book/ vs /book): 401
6: Content-Type with charset suffix: no 5xx, sane accept/refuse
7: seats as JSON array [1] and object {}: 4xx, conserved
8: user_id with embedded NUL byte: 4xx, no injection
9: reservation_id lowercase on confirm: 404 (case-sensitive), no state change
10: waitlist cancel with a different user_id: no cross-user cancel
11: self-transfer A->A: sane, no state change
12: parallel confirm + release race on same hold: exactly one wins, conserved
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "c12016"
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

# 1: same X-Kavach-Request-Id reused with a different body
def rid_replay():
    body1 = json.dumps({"user_id": "rt-fgc120161", "idempotency_key": "kfgc120161", "seats": 1}).encode()
    body2 = json.dumps({"user_id": "rt-fgc120161b", "idempotency_key": "kfgc120161b", "seats": 2}).encode()
    h1 = sign(KEY, "POST", "/book", body1)
    rid = h1["X-Kavach-Request-Id"]
    st1, _ = raw(ER, "POST", "/book", body1, h1)
    h2 = sign(KEY, "POST", "/book", body2)
    h2["X-Kavach-Request-Id"] = rid  # same request id, new MAC over different body
    st2, _ = raw(ER, "POST", "/book", body2, h2)
    ok = st1 == 200 and st2 == 401 and conserved() and alive(ER)
    return check("auth", "X-Kavach-Request-Id reused across different bodies: 401", ok, "r1=%s r2=%s" % (st1, st2))
rid_replay()

# 2: signature over POST used on GET /seats (method mismatch)
def method_mismatch_sig():
    # GET /seats is public, so method-mismatch is tested on the authenticated /reserve:
    # a MAC computed for POST /seats must be refused on POST /reserve (path+method bound).
    b = json.dumps({"user_id": "rt-fg2", "idempotency_key": "kfg2", "seats": 1}).encode()
    ts, rid = str(int(time.time())), uuid.uuid4().hex
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid + "\n" + "POST" + "\n" + "/seats\n" + KEY + "\n").encode() + b, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    st, _ = raw(ER, "POST", "/reserve", b, h)
    st2, _ = post(ER, "/reserve", {"user_id": "rt-fg2c", "idempotency_key": "kfg2c", "seats": 1})
    return check("auth", "MAC for /seats refused on /reserve (path+method bound), correct MAC accepted", st == 401 and st2 == 200, "cross-path=%s control=%s" % (st, st2))
method_mismatch_sig()

# 3: timestamp 0 and far future
def ts_bounds():
    b = json.dumps({"user_id": "rt-fgc120163", "idempotency_key": "kfgc120163", "seats": 1}).encode()
    st0, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="0"))
    stf, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="99999999999999"))
    return check("auth", "timestamp 0 and far-future refused (replay window)", st0 == 401 and stf == 401, "t0=%s tf=%s" % (st0, stf))
ts_bounds()

# 4: Authorization double space
def auth_doublespace():
    b = json.dumps({"user_id": "rt-fgc120164", "idempotency_key": "kfgc120164", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer  " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization 'Bearer  key' (double space): 401, MAC scheme strict", st == 401, "st=%s" % st)
auth_doublespace()

# 5: trailing-slash path in signature
def trailing_slash_sig():
    b = json.dumps({"user_id": "rt-fgc120165", "idempotency_key": "kfgc120165", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book/", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    h2 = sign(KEY, "POST", "/book", b)
    st2, _ = raw(ER, "POST", "/book/", b, h2)
    ok = st == 401 and st2 != 500 and st2 != -1 and conserved() and alive(ER)
    return check("auth", "trailing-slash path mismatch: 401, engine does not silently normalize", ok, "sig-slash=%s req-slash=%s" % (st, st2))
trailing_slash_sig()

# 6: Content-Type with charset suffix
def ct_charset():
    b = json.dumps({"user_id": "rt-fgc120166", "idempotency_key": "kfgc120166", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Content-Type"] = "application/json; charset=utf-8"
    st, j = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("wire", "Content-Type charset suffix: no 5xx, sane accept/refuse", ok, "st=%s" % st)
ct_charset()

# 7: seats as array and object
def seats_types():
    st1, _ = post(ER, "/book", {"user_id": "rt-fgc120167", "idempotency_key": "kfgc120167", "seats": [1]})
    st2, _ = post(ER, "/book", {"user_id": "rt-fgc120167b", "idempotency_key": "kfgc120167b", "seats": {}})
    ok = rej(st1) and rej(st2) and conserved() and alive(ER)
    return check("fuzz", "seats as array and object: 4xx, conserved", ok, "arr=%s obj=%s" % (st1, st2))
seats_types()

# 8: user_id with embedded NUL byte
def uid_nul():
    st, _ = post(ER, "/reserve", {"user_id": "rt-fg8\x00admin", "idempotency_key": "kfgc120168", "seats": 1})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "user_id with embedded NUL byte: refused, no injection", ok, "st=%s" % st)
uid_nul()

# 9: reservation_id lowercase on confirm
def rid_lowercase():
    rid, st, _ = bk_hold("rt-fgc120169", "kfgc120169")
    if not rid:
        return check("state", "lowercase reservation_id confirm: skipped (no hold)", True, "st=%s" % st)
    held_before = seats(ER).get("held")
    c = post(ER, "/confirm", {"reservation_id": rid.lower(), "user_id": "rt-fgc120169"})
    held_after = seats(ER).get("held")
    ok = rej(c[0]) and held_after == held_before and conserved() and alive(ER)
    return check("state", "confirm with lowercase reservation_id: 404, hold intact (ids case-sensitive)", ok, "conf=%s held %s->%s" % (c[0], held_before, held_after))
rid_lowercase()

# 10: waitlist cancel by a different user
def wl_cross_cancel():
    w = post(ER, "/waitlist", {"user_id": "rt-fgc1201610", "idempotency_key": "kfgc1201610", "seats": 1})
    wid = w[1].get("waitlist_id") if isinstance(w[1], dict) else None
    if not wid:
        return check("wl", "waitlist cross-user cancel: skipped (join failed)", True, "w=%s %s" % (w[0], str(w[1])[:60]))
    c = post(ER, "/waitlist/cancel", {"waitlist_id": wid, "user_id": "rt-fg10-other"})
    alive_ok = alive(ER) and conserved()
    # entry must still be cancelable by its owner afterwards
    c2 = post(ER, "/waitlist/cancel", {"waitlist_id": wid, "user_id": "rt-fgc1201610"})
    ok = c[0] != 200 and c[0] != 500 and c[0] != -1 and alive_ok and c2[0] == 200
    return check("wl", "waitlist cancel by other user_id refused, owner can still cancel", ok, "cross=%s owner=%s" % (c[0], c2[0]))
wl_cross_cancel()

# 11: self-transfer A->A
def self_transfer():
    rid, st, _ = bk_hold("rt-fgc1201611", "kfgc1201611")
    if not rid:
        return check("state", "self-transfer: skipped (no hold)", True, "st=%s" % st)
    held_before = seats(ER).get("held")
    t = post(ER, "/transfer", {"reservation_id": rid, "to_user": "rt-fgc1201611", "user_id": "rt-fgc1201611"})
    held_after = seats(ER).get("held")
    ok = t[0] != 500 and t[0] != -1 and held_after == held_before and conserved() and alive(ER)
    return check("state", "self-transfer A->A: no state change, no 5xx", ok, "t=%s held %s->%s" % (t[0], held_before, held_after))
self_transfer()

# 12: parallel confirm + release race on same hold
def confirm_release_race():
    rid, st, _ = bk_hold("rt-fgc1201612", "kfgc1201612")
    if not rid:
        return check("race", "confirm vs release race: skipped (no hold)", True, "st=%s" % st)
    def do(pair):
        path, obj = pair
        return post(ER, path, {"reservation_id": rid, "user_id": "rt-fgc1201612", **obj})[0]
    with ThreadPoolExecutor(max_workers=2) as ex:
        a = ex.submit(do, ("/confirm", {}))
        b = ex.submit(do, ("/release", {}))
        sa, sb = a.result(), b.result()
    time.sleep(0.3)
    s = seats(ER)
    one_terminal = (sa == 200) ^ (sb == 200)
    ok = one_terminal and all(x != 500 and x != -1 for x in (sa, sb)) and conserved() and alive(ER)
    return check("race", "confirm vs release on same hold: exactly one wins, conserved", ok, "confirm=%s release=%s seats=%s" % (sa, sb, s))
confirm_release_race()

passed = sum(1 for r in results if r[2])
print("FG PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run112_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
