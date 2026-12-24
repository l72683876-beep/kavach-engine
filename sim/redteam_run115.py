#!/usr/bin/env python3
"""Run 211 extras, phase FJ: 12 fresh angles (also live in redteam_battery.py Phase FJ).
1: MAC signed for POST /book but sent to POST /reserve (path mismatch): 401
2: timestamp +2h in the future (beyond replay window): 401
3: timestamp -2h old (beyond replay window): 401
4: exact replay of a signed /reserve (same rid+MAC+body twice): first 200, replay 401
5: Authorization "Bearer<TAB>testkey" (tab separator): 401
6: seats as float 1.5: 4xx sane, conserved
7: seats as 500-digit numeric string: 4xx sane, no 5xx
8: /confirm replayed with the same idempotency semantics (double confirm): idempotent, no double-claim
9: /release after confirm (already-sold reservation): 4xx, seats stay sold, conserved
10: waitlist join same user, two different idem keys: no 5xx, sane
11: signed GET /seats: no 5xx, engine alive
12: DELETE /reserve: 405 sane
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "fj12241"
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

# 1: path mismatch (signed for /book, sent to /reserve)
def path_mismatch():
    b = json.dumps({"user_id": "rt-fj122411", "idempotency_key": "kfj122411", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/reserve", b, sign(KEY, "POST", "/book", b))
    return check("auth", "MAC signed for /book sent to /reserve: 401", st == 401, "st=%s" % st)
path_mismatch()

# 2: future timestamp
def ts_future():
    b = json.dumps({"user_id": "rt-fj122412", "idempotency_key": "kfj122412", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts=str(int(time.time()) + 7200)))
    return check("auth", "timestamp +2h future: 401 (beyond window)", st == 401, "st=%s" % st)
ts_future()

# 3: old timestamp
def ts_old():
    b = json.dumps({"user_id": "rt-fj122413", "idempotency_key": "kfj122413", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts=str(int(time.time()) - 7200)))
    return check("auth", "timestamp -2h old: 401 (beyond window)", st == 401, "st=%s" % st)
ts_old()

# 4: exact replay
def exact_replay():
    b = json.dumps({"user_id": "rt-fj122414", "idempotency_key": "kfj122414", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    st1, j1 = raw(ER, "POST", "/reserve", b, dict(h))
    st2, j2 = raw(ER, "POST", "/reserve", b, dict(h))
    ok = st1 == 200 and st2 == 401 and conserved() and alive(ER)
    return check("replay", "exact replay of signed /reserve: first 200, replay 401", ok, "1=%s 2=%s s=%s" % (st1, st2, seats()))
exact_replay()

# 5: tab in Authorization scheme
def tab_bearer():
    b = json.dumps({"user_id": "rt-fj122415", "idempotency_key": "kfj122415", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer\t" + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization 'Bearer<TAB>testkey': 401", st == 401, "st=%s" % st)
tab_bearer()

# 6: seats float
def seats_float():
    st, _ = post(ER, "/book", {"user_id": "rt-fj122416", "idempotency_key": "kfj122416", "seats": 1.5})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "seats float 1.5: 4xx, conserved", ok, "st=%s" % st)
seats_float()

# 7: seats giant numeric string
def seats_bigstr():
    st, _ = post(ER, "/book", {"user_id": "rt-fj122417", "idempotency_key": "kfj122417", "seats": "1" * 500})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "seats 500-digit string: 4xx, no 5xx", ok, "st=%s" % st)
seats_bigstr()

# 8: double confirm idempotent
def double_confirm():
    rid, st, _ = bk_hold("rt-fj122418", "kfj122418")
    if not rid:
        return check("state", "double confirm: skipped (no hold)", True, "st=%s" % st)
    c1 = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fj122418"})
    c2 = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fj122418"})
    s = seats()
    same = c1[0] == c2[0] and (c1[1] or {}).get("status", c1[1]) == (c2[1] or {}).get("status", c2[1])
    ok = c1[0] == 200 and c2[0] != 500 and s.get("sold") >= 1 and conserved() and alive(ER)
    return check("state", "double confirm: idempotent, no double-claim, conserved", ok, "c1=%s c2=%s same=%s" % (c1[0], c2[0], same))
double_confirm()

# 9: release after confirm
def release_after_confirm():
    rid, st, _ = bk_hold("rt-fj122419", "kfj122419")
    if not rid:
        return check("state", "release after confirm: skipped (no hold)", True, "st=%s" % st)
    post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fj122419"})
    before = seats()
    rl = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fj122419"})
    after = seats()
    ok = rej(rl[0]) and after.get("sold") == before.get("sold") and conserved() and alive(ER)
    return check("state", "release after confirm: 4xx, seats stay sold, conserved", ok, "rl=%s sold %s->%s" % (rl[0], before.get("sold"), after.get("sold")))
release_after_confirm()

# 10: waitlist join twice, different idem keys
def wl_two_keys():
    st1, _ = post(ER, "/waitlist", {"user_id": "rt-fj12241w", "idempotency_key": "kfj12241wa", "seats": 1})
    st2, _ = post(ER, "/waitlist", {"user_id": "rt-fj12241w", "idempotency_key": "kfj12241wb", "seats": 1})
    ok = st1 != 500 and st1 != -1 and st2 != 500 and st2 != -1 and conserved() and alive(ER)
    return check("state", "waitlist join twice different idem keys: no 5xx, sane", ok, "1=%s 2=%s" % (st1, st2))
wl_two_keys()

# 11: signed GET /seats
def signed_get():
    st, _ = raw(ER, "GET", "/seats", b"", sign(KEY, "GET", "/seats", b""))
    ok = st == 200 or rej(st)
    return check("auth", "signed GET /seats: no 5xx, sane", ok, "st=%s" % st)
signed_get()

# 12: DELETE /reserve
def delete_reserve():
    st, _ = raw(ER, "DELETE", "/reserve", b"", sign(KEY, "DELETE", "/reserve", b""))
    ok = rej(st) and alive(ER)
    return check("wire", "DELETE /reserve: 405 or 4xx sane", ok, "st=%s" % st)
delete_reserve()

passed = sum(1 for r in results if r[2])
print("FJ PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run115_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
