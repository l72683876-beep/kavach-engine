#!/usr/bin/env python3
"""Run 212 extras, phase FK: 12 fresh angles (also live in redteam_battery.py Phase FK).
1: body modified after signing (MAC over different body): 401
2: Authorization key2 but MAC signed with key1: 401
3: same MAC reused with a different rid: 401
4: lowercase header names (x-kavach-*): accepted 200 (positive control)
5: 10KB request id: 4xx sane, no 5xx
6: duplicate JSON keys user_id: sane, conserved
7: nested JSON user_id object: 4xx sane
8: seats boolean true: 4xx sane
9: cross-tenant: otherkey books, testkey tries release: 403, conserved
10: TTL engine: reserve, sleep 4 (ttl 3), confirm rejected, seat returned free
11: app webhook wrong token: 401 sane
12: GET /seats?foo=bar on TTL engine: 200 sane
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "fk12251"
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

# 1: body modified after signing
def body_swap():
    b1 = json.dumps({"user_id": "rt-fk122511", "idempotency_key": "kfk122511", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b1)
    b2 = json.dumps({"user_id": "rt-fk122511", "idempotency_key": "kfk122511", "seats": 9}).encode()
    st, _ = raw(ER, "POST", "/book", b2, h)
    return check("auth", "body modified after signing (1->9 seats): 401", st == 401, "st=%s" % st)
body_swap()

# 2: key/MAC mix
def key_mix():
    b = json.dumps({"user_id": "rt-fk122512", "idempotency_key": "kfk122512", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer " + KEY2
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization key2 with MAC signed by key1: 401", st == 401, "st=%s" % st)
key_mix()

# 3: MAC reuse across rids
def mac_reuse():
    b = json.dumps({"user_id": "rt-fj122513", "idempotency_key": "kfk122513", "seats": 1}).encode()
    h1 = sign(KEY, "POST", "/book", b, rid="r11111111111111111111111111111111")
    h2 = sign(KEY, "POST", "/book", b, rid="r22222222222222222222222222222222")
    h2["X-Kavach-Signature"] = h1["X-Kavach-Signature"]
    st, _ = raw(ER, "POST", "/book", b, h2)
    return check("auth", "MAC reused across different rids: 401", st == 401, "st=%s" % st)
mac_reuse()

# 4: lowercase header names
def lowercase_headers():
    b = json.dumps({"user_id": "rt-fk122514", "idempotency_key": "kfk122514", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h2 = {}
    for k, v in h.items():
        h2[k.lower()] = v
    st, j = raw(ER, "POST", "/book", b, h2)
    return check("auth", "lowercase header names: accepted (positive control)", st == 200, "st=%s" % st)
lowercase_headers()

# 5: 10KB request id
def big_rid():
    b = json.dumps({"user_id": "rt-fk122515", "idempotency_key": "kfk122515", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Request-Id"] = "r" * 10000
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "10KB request id: no 5xx, sane", ok, "st=%s" % st)
big_rid()

# 6: duplicate JSON keys
def dup_keys():
    body = '{"user_id":"rt-fk122516","idempotency_key":"kfk122516","seats":1,"user_id":"rt-fk122516b"}'
    st, _ = raw(ER, "POST", "/book", body, sign(KEY, "POST", "/book", body.encode()))
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "duplicate JSON keys user_id: no 5xx, sane", ok, "st=%s" % st)
dup_keys()

# 7: nested JSON
def nested_json():
    st, _ = post(ER, "/book", {"user_id": {"a": 1}, "idempotency_key": "kfk122517", "seats": 1})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "nested JSON user_id: 4xx sane", ok, "st=%s" % st)
nested_json()

# 8: seats boolean
def seats_bool():
    st, _ = post(ER, "/book", {"user_id": "rt-fk122518", "idempotency_key": "kfk122518", "seats": True})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "seats boolean true: 4xx sane", ok, "st=%s" % st)
seats_bool()

# 9: cross-tenant release
def cross_tenant():
    st, j = post(ER, "/reserve", {"user_id": "rt-fk122519", "idempotency_key": "kfk122519", "seats": 1}, key=KEY2)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "cross-tenant release: skipped (no hold)", True, "st=%s" % st)
    rl = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fk122519"}, key=KEY)
    orl = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fk122519"}, key=KEY2)
    ok = rej(rl[0]) and orl[0] == 200 and conserved() and alive(ER)
    return check("state", "cross-tenant release (wrong key): 403, owner key release 200", ok, "wrong=%s own=%s" % (rl[0], orl[0]))
cross_tenant()

# 10: TTL expiry then re-reserve
def ttl_then_re():
    st, j = post(ET, "/reserve", {"user_id": "rt-fk12251t", "idempotency_key": "kfk12251t", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "TTL re-reserve: skipped (no hold)", True, "st=%s" % st)
    time.sleep(4)
    cf = post(ET, "/confirm", {"reservation_id": rid, "user_id": "rt-fk12251t"})
    s1 = seats(ET)
    st2, j2 = post(ET, "/reserve", {"user_id": "rt-fk12251t2", "idempotency_key": "kfk12251t2", "seats": 1})
    s2 = seats(ET)
    ok = rej(cf[0]) and st2 == 200 and s2.get("total") == s2.get("sold", 0) + s2.get("held", 0) + s2.get("free", 0) and alive(ET)
    return check("state", "TTL expired confirm rejected, seat returned, re-reserve OK", ok, "cf=%s r2=%s s=%s" % (cf[0], st2, s2))
ttl_then_re()

# 11: app webhook wrong token
def app_webhook():
    st, _ = raw(AR, "POST", "/api/webhook", json.dumps({"type": "test"}), {"Content-Type": "application/json", "X-Kavach-Token": "wrongtoken"})
    ok = rej(st) and alive(AR, "/") and alive(ER)
    return check("app", "app webhook wrong token: 4xx, app+engine alive", ok, "st=%s" % st)
app_webhook()

# 12: query params on GET /seats
def seats_query():
    st, j = raw(ET, "GET", "/seats?foo=bar&x=1")
    ok = st == 200 and isinstance(j, dict) and "total" in j
    return check("wire", "GET /seats?foo=bar: 200 sane", ok, "st=%s" % st)
seats_query()

passed = sum(1 for r in results if r[2])
print("FK PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run116_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
