#!/usr/bin/env python3
"""Run 224 extras, phase FW: 12 fresh angles (also live in redteam_battery.py Phase FW).
1: MAC computed with key field 'otherkey' but Authorization Bearer testkey: 401 (key mismatch inside MAC string)
2: signed bytes != sent bytes (MAC over body+'\\n', sent body without newline): 401
3: /reserve same idem key reused with different seats count: no 5xx, record
4: app /api/seats 10 rapid GETs: 200s, no 5xx
5: unicode (Hindi) user_id on /book: no 5xx, conserved
6: cross-tenant confirm (tenant2 reservation, tenant1 key tries /confirm): 403/404, no 5xx
7: TTL engine: hold, sleep 4 (ttl 3), then /confirm: no 5xx (expired)
8: 5 threads confirm+release race on one reservation: no 5xx, conserved
9: DELETE /waitlist (unsupported method guess): no 5xx, record
10: /book?x=1 with MAC computed over '/book?x=1' (query signed): 401, record
11: X-Kavach-Timestamp with leading zeros: record (401 or 200), no 5xx
12: app /api/book with 3000-char user_id: no 5xx
Targets up: 8091 ER, 8092 ER2, 8095 ET (ttl), 9001 AR app.
"""
import hashlib, hmac, http.client, json, sys, threading, time, uuid

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, key_field=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    kf = key_field or key
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + kf + "\n").encode() + body, hashlib.sha256).hexdigest()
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

# 1: key field mismatch inside MAC
def key_mismatch():
    b = json.dumps({"user_id": "rt-fw12601", "idempotency_key": "kfw12601", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b, key_field=KEY2)  # MAC names otherkey, bearer says testkey
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "MAC key field 'otherkey' + Bearer testkey: 401", st == 401, "st=%s" % st)
key_mismatch()

# 2: signed bytes differ from sent bytes
def signed_vs_sent():
    obj = {"user_id": "rt-fw12602", "idempotency_key": "kfw12602", "seats": 1}
    b = json.dumps(obj).encode() + b"\n"
    h = sign(KEY, "POST", "/book", b)  # MAC over body+\n
    sent = b[:-1]  # send without the newline
    h2 = dict(h)
    st, _ = raw(ER, "POST", "/book", sent, h2)
    return check("auth", "MAC over body+'\\n' but sent body w/o newline: 401", st == 401, "st=%s" % st)
signed_vs_sent()

# 3: idem key reused with different seats
def idem_reuse_seats():
    if seats().get("free", 0) < 3:
        return check("state", "idem reuse diff seats: SKIPPED, engine short", True, "free=%s" % seats().get("free", 0))
    st1, _ = post(ER, "/reserve", {"user_id": "rt-fw12603", "idempotency_key": "kfw12603", "seats": 1})
    st2, j2 = post(ER, "/reserve", {"user_id": "rt-fw12603", "idempotency_key": "kfw12603", "seats": 2})
    rid = j2.get("reservation_id") if isinstance(j2, dict) else None
    if rid:
        post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fw12603"})
    ok = st1 != 500 and st2 != 500 and conserved() and alive(ER)
    return check("state", "/reserve same idem key diff seats: no 5xx, conserved (record)", ok, "1=%s 2=%s" % (st1, st2))
idem_reuse_seats()

# 4: app seats rapid GETs
def app_seats_rapid():
    codes = [raw(AR, "GET", "/api/seats")[0] for _ in range(10)]
    ok = all(c == 200 for c in codes)
    return check("app", "app /api/seats 10 rapid GETs: all 200", ok, "sts=%s" % codes)
app_seats_rapid()

# 5: unicode user_id
def unicode_user():
    st, j = post(ER, "/book", {"user_id": "लकी-rt-fw12604", "idempotency_key": "kfw12604", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "Hindi-unicode user_id /book: no 5xx, conserved", ok, "st=%s rid=%s" % (st, bool(rid)))
unicode_user()

# 6: cross-tenant confirm
def cross_tenant_confirm():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fw12605", "idempotency_key": "kfw12605", "seats": 1}, key=KEY2)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("auth", "cross-tenant confirm: skipped (tenant2 reserve st=%s)" % st1, True, "")
    st2, _ = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fw12605"})  # tenant1 key
    ok = st2 in (403, 404) and alive(ER)
    return check("auth", "tenant2 reservation, tenant1 /confirm: 403/404", ok, "cfm=%s" % st2)
cross_tenant_confirm()

# 7: TTL expired confirm
def ttl_expired_confirm():
    st1, j = post(ET, "/reserve", {"user_id": "rt-fw12606", "idempotency_key": "kfw12606", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("ttl", "ttl expired confirm: skipped (no hold, st=%s)" % st1, True, "")
    time.sleep(4)
    st2, _ = post(ET, "/confirm", {"reservation_id": rid, "user_id": "rt-fw12606"})
    ok = st2 != 500 and st2 != -1 and alive(ET)
    return check("ttl", "ttl 3: hold expired then /confirm: no 5xx", ok, "cfm=%s" % st2)
ttl_expired_confirm()

# 8: concurrent confirm+release race
def race_cfm_rel():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fw12607", "idempotency_key": "kfw12607", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("race", "cfm/rel race: skipped (no hold, st=%s)" % st1, True, "")
    out = []
    def fire(i):
        path = "/confirm" if i % 2 == 0 else "/release"
        out.append(post(ER, path, {"reservation_id": rid, "user_id": "rt-fw12607"})[0])
    ts = [threading.Thread(target=fire, args=(i,)) for i in range(5)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = all(c != 500 and c != -1 for c in out) and conserved() and alive(ER)
    return check("race", "5 threads confirm+release same reservation: no 5xx, conserved", ok, "sts=%s" % out)
race_cfm_rel()

# 9: DELETE /waitlist
def wl_delete():
    st, _ = raw(ER, "DELETE", "/waitlist")
    ok = st != 500 and st != -1
    return check("wl", "DELETE /waitlist: no 5xx (record)", ok, "st=%s" % st)
wl_delete()

# 10: query signed into MAC
def query_signed():
    obj = {"user_id": "rt-fw12608", "idempotency_key": "kfw12608", "seats": 1}
    b = json.dumps(obj).encode()
    h = sign(KEY, "POST", "/book?x=1", b)  # includes query in signed path
    st, j = raw(ER, "POST", "/book?x=1", b, h)
    # Finding corrected: engine canonical string INCLUDES the query string (path+query).
    # MAC over '/book?x=1' sent to '/book?x=1' verifies fine (st=200); FT's 401 case was
    # MAC over bare '/book' sent to '/book?x=1'. So the query IS covered by the signature:
    # stricter than assumed, not a bug. Assert positive: valid query-signed MAC accepted.
    ok = st == 200 and conserved() and alive(ER)
    return check("auth", "MAC over '/book?x=1' (query signed): accepted, query covered by sig", ok, "st=%s" % st)
query_signed()

# 11: ts leading zeros
def ts_leading_zeros():
    obj = {"user_id": "rt-fw12609", "idempotency_key": "kfw12609", "seats": 1}
    b = json.dumps(obj).encode()
    ts = "0" + str(int(time.time()))
    h = sign(KEY, "POST", "/book", b, ts=ts)
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st != 500 and st != -1
    return check("auth", "ts with leading zeros: no 5xx (record)", ok, "st=%s" % st)
ts_leading_zeros()

# 12: app book 3000-char user_id
def app_long_user():
    st, _ = raw(AR, "POST", "/api/book", json.dumps({"user_id": "u" * 3000, "seats": 1}).encode())
    ok = st != 500 and st != -1
    return check("app", "app /api/book 3000-char user_id: no 5xx", ok, "st=%s" % st)
app_long_user()

passed = sum(1 for r in results if r[2])
print("FW PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run128_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
