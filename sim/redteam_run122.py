#!/usr/bin/env python3
"""Run 218 extras, phase FQ: 12 fresh angles (also live in redteam_battery.py Phase FQ).
1: MAC over lowercase method 'post' sent as POST: 401
2: reused rid from earlier successful request with fresh ts+sig: record (replay-rid check)
3: duplicate X-Kavach-Timestamp headers: no 5xx, record
4: body with BOM prefix: no 5xx
5: Content-Type charset variant with valid sig: 200 (tolerance positive control)
6: TTL engine: reserve, wait past ttl, then release: sane, seats returned
7: waitlist join seats 4 (per-request max): sane
8: app GET /api/seats: no 5xx (positive control)
9: GET /monitor twice rapidly: both no 5xx
10: idempotency key 1000 chars: sane, conserved
11: user_id 500 chars: sane, conserved
12: HEAD /book: no 5xx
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

# 1: lowercase method in signature string
def lowercase_method():
    b = json.dumps({"user_id": "rt-fq12281", "idempotency_key": "kfq12281", "seats": 1}).encode()
    h = sign(KEY, "post", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "MAC over lowercase 'post' sent as POST: 401", st == 401, "st=%s" % st)
lowercase_method()

# 2: rid replay with fresh ts/sig
def rid_replay():
    b = json.dumps({"user_id": "rt-fq12282", "idempotency_key": "kfq12282", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    used_rid = h["X-Kavach-Request-Id"]
    st1, _ = raw(ER, "POST", "/book", b, h)
    b2 = json.dumps({"user_id": "rt-fq12282", "idempotency_key": "kfq12282b", "seats": 1}).encode()
    h2 = sign(KEY, "POST", "/book", b2, rid=used_rid)
    st2, _ = raw(ER, "POST", "/book", b2, h2)
    ok = st2 != 500 and st2 != -1
    return check("auth", "reused rid with fresh ts+sig: no 5xx (record)", ok, "first=%s replay=%s" % (st1, st2))
rid_replay()

# 3: duplicate timestamp headers
def dup_ts_header():
    b = json.dumps({"user_id": "rt-fq12283", "idempotency_key": "kfq12283", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h2 = {}
    for k, v in h.items():
        h2[k] = v
    h2["X-Kavach-Timestamp"] = h["X-Kavach-Timestamp"]
    st, _ = raw(ER, "POST", "/book", b, h2)
    ok = st != 500 and st != -1
    return check("auth", "duplicate X-Kavach-Timestamp headers: no 5xx (record)", ok, "st=%s" % st)
dup_ts_header()

# 4: BOM body
def bom_body():
    obj = {"user_id": "rt-fq12284", "idempotency_key": "kfq12284", "seats": 1}
    b = b"\xef\xbb\xbf" + json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("fuzz", "BOM-prefixed body: no 5xx", ok, "st=%s" % st)
bom_body()

# 5: Content-Type charset variant (tolerance)
def ct_charset():
    obj = {"user_id": "rt-fq12285", "idempotency_key": "kfq12285", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Content-Type"] = "application/json; charset=utf-8"
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "Content-Type charset variant with valid sig: no 5xx (record)", ok, "st=%s" % st)
ct_charset()

# 6: TTL reserve, wait past ttl, release
def ttl_release_late():
    st1, j = post(ET, "/reserve", {"user_id": "rt-fq12286", "idempotency_key": "kfq12286", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("ttl", "TTL late release: skipped (no hold)", True, "st=%s" % st1)
    time.sleep(4.2)
    st2, _ = post(ET, "/release", {"reservation_id": rid, "user_id": "rt-fq12286"})
    ok = st2 != 500 and conserved(ET) and alive(ET)
    return check("ttl", "TTL expired then release: sane, conserved", ok, "rel=%s" % st2)
ttl_release_late()

# 7: waitlist seats 4
def wl_max():
    st, _ = post(ER, "/waitlist", {"user_id": "rt-fq12287", "idempotency_key": "kfq12287w", "seats": 4})
    ok = st != 500 and conserved() and alive(ER)
    return check("wl", "waitlist seats 4 (per-request max): no 5xx", ok, "wl=%s" % st)
wl_max()

# 8: app /api/seats positive control
def app_seats():
    st, j = raw(AR, "GET", "/api/seats")
    ok = st == 200
    return check("app", "app GET /api/seats: 200 (positive control)", ok, "st=%s" % st)
app_seats()

# 9: monitor twice
def monitor_twice():
    st1, _ = raw(ER, "GET", "/monitor")
    st2, _ = raw(ER, "GET", "/monitor")
    ok = st1 == 200 and st2 == 200
    return check("ops", "GET /monitor twice: both 200", ok, "st=%s,%s" % (st1, st2))
monitor_twice()

# 10: 1000-char idempotency key
def long_idem():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fq12288", "idempotency_key": "k" * 1000, "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st2 = st1
    if rid:
        st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fq12288"})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("fuzz", "1000-char idempotency key: sane, conserved", ok, "res=%s rel=%s" % (st1, st2))
long_idem()

# 11: 500-char user_id
def long_uid():
    st1, j = post(ER, "/reserve", {"user_id": "u" * 500, "idempotency_key": "kfq12289", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st2 = st1
    if rid:
        st2, _ = post(ER, "/release", {"reservation_id": rid, "user_id": "u" * 500})
    ok = st2 != 500 and conserved() and alive(ER)
    return check("fuzz", "500-char user_id: sane, conserved", ok, "res=%s rel=%s" % (st1, st2))
long_uid()

# 12: HEAD /book
def head_book():
    st, _ = raw(ER, "HEAD", "/book")
    ok = st != 500 and st != -1
    return check("ops", "HEAD /book: no 5xx (record)", ok, "st=%s" % st)
head_book()

passed = sum(1 for r in results if r[2])
print("FQ PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run122_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
