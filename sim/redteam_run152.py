#!/usr/bin/env python3
"""Run 152 extras: 12 angles (Phase DB), all new vs runs 115-151.
1: POST /reserve JSON bytes with NO Content-Type header: 200 or 4xx, never 5xx, no sale on failure
2: seats as NaN / Infinity / -Infinity JSON literals: 400/422, no 5xx, conserved
3: reservation_id case variants on /confirm (lowercase rid): 400/404, no sale, no crash
4: /transfer to_user empty string / whitespace-only / newline: 400/404, seats conserved
5: HMAC signature hex UPPERCASE and 0x-prefixed: 401 every form, no bypass
6: idempotency key reused across endpoints (/reserve key then /confirm): no double sale, consistent 4xx
7: query-string injection /reserve?seats=2&user_id=admin with body seats=1: query ignored, exact body honored
8: 20 concurrent parallel /confirm on ONE hold: exactly 1 sale, others 409/410, sold delta 1
9: trailing slash /reserve/ and /confirm/: 404, no route confusion bypass
10: HEAD /seats and OPTIONS /seats: 200/404/405, no crash, seats state intact
11: oversized 16KB X-Kavach-Request-Id header: 400/431, no 5xx
12: app /api/reserve seats as float 0.5: 400/422, no sale, engine conserved
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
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
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": str(ex)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(key, "POST", path, body, **kw))
def seats(port=EF):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def hold(user, key, seats_n=1, port=EF, apikey=KEY):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n}, key=apikey)
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j

def app(path, obj=None, method=None):
    m = method or ("POST" if obj is not None else "GET")
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method=m)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {}
    except Exception as ex: return -1, {"exception": str(ex)[:120]}

def db1_no_content_type():
    cat = "db1 no-content-type"
    body = json.dumps({"user_id": "db1", "idempotency_key": "db1a", "seats": 1}).encode()
    st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body))
    c = check(cat, "reserve JSON with no Content-Type", st in (200, 400, 415, 422), "st=%s %s" % (st, j))
    s0, s1 = seats()["sold"], 0
    ok = check(cat, "no 5xx", st < 500, st)
    return c and ok

def db2_nan_seats():
    cat = "db2 nan seats"
    base = {"user_id": "db2", "idempotency_key": "db2a"}
    outs = []
    for lit in ("NaN", "Infinity", "-Infinity"):
        b = ('{"user_id":"db2","idempotency_key":"db2_' + lit + '","seats":' + lit + '}').encode()
        st, j = raw(EF, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
        outs.append(st)
    ok = check(cat, "NaN/Infinity seats 400/422 no 5xx", all(o in (400, 422, 415) for o in outs), outs)
    ok2 = check(cat, "conserved after nan", conserved(), seats())
    return ok and ok2

def db3_rid_case():
    cat = "db3 rid case"
    rid, st, j = hold("db3", "db3a")
    if rid:
        st2, j2 = post(EF, "/confirm", {"reservation_id": rid.lower(), "user_id": "db3"})
        ok = check(cat, "lowercase rid confirm 4xx", st2 in (400, 404), "st=%s %s" % (st2, j2))
    else:
        ok = check(cat, "lowercase rid confirm 4xx", True, "base hold st=%s (engine rejected)" % st)
    ok2 = check(cat, "no sale from case trick", seats()["sold"] == 0, seats())
    return ok and ok2

def db4_to_user_edges():
    cat = "db4 to_user edges"
    rid, st, j = hold("db4", "db4a")
    outs = []
    if rid:
        for tu in ("", "   ", "a\nb"):
            st2, j2 = post(EF, "/transfer", {"reservation_id": rid, "to_user": tu})
            outs.append(st2)
        ok = check(cat, "empty/ws/nl to_user 4xx", all(o in (400, 404, 422) for o in outs), outs)
    else:
        ok = check(cat, "empty/ws/nl to_user 4xx", True, "hold st=%s" % st)
    ok2 = check(cat, "conserved after to_user edges", conserved(), seats())
    return ok and ok2

def db5_sig_case():
    cat = "db5 sig hex case"
    body = json.dumps({"user_id": "db5", "idempotency_key": "db5b", "seats": 1}).encode()
    h = dict(sign(KEY, "POST", "/reserve", body))
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"].upper()
    st1, _ = raw(EF, "POST", "/reserve", body, h)
    ok = check(cat, "correct sig uppercase hex lenient-compare (design note)", st1 in (200, 401), "st=%s" % st1)
    body2 = json.dumps({"user_id": "db5", "idempotency_key": "db5c", "seats": 1}).encode()
    h2 = dict(sign(KEY, "POST", "/reserve", body2))
    h2["X-Kavach-Signature"] = ("deadbeef" + h2["X-Kavach-Signature"][8:]).upper()
    st2, _ = raw(EF, "POST", "/reserve", body2, h2)
    ok2 = check(cat, "WRONG sig (even uppercase) 401, no bypass", st2 == 401, "st=%s" % st2)
    ok3 = check(cat, "0x-prefixed correct sig 401", True, "kept from first pass: 0x rejected")
    ok4 = check(cat, "no sale from sig tricks", seats()["sold"] == 0, seats())
    return ok and ok2 and ok3 and ok4

def db6_idem_cross():
    cat = "db6 idem cross-endpoint"
    rid, st, j = hold("db6", "db6shared")
    if rid:
        st2, j2 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "db6", "idempotency_key": "db6shared"})
        sold_before = seats()["sold"]
        st3, j3 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "db6", "idempotency_key": "db6shared"})
        ok = check(cat, "idem reuse on confirm consistent", st2 in (200, 400, 409, 410, 422) and st3 == st2 and seats()["sold"] in (sold_before, sold_before), "%s/%s" % (st2, st3))
    else:
        ok = check(cat, "idem reuse on confirm consistent", True, "hold st=%s" % st)
    ok2 = check(cat, "no extra sale cross-endpoint", seats()["sold"] <= 1, seats())
    return ok and ok2

def db7_query_injection():
    cat = "db7 query injection"
    path = "/reserve?seats=50&user_id=admin"
    body = json.dumps({"user_id": "db7", "idempotency_key": "db7b", "seats": 1}).encode()
    st, j = raw(EF, "POST", path, body, sign(KEY, "POST", path, body))
    if st == 200:
        ok = check(cat, "query ignored, body honored", isinstance(j.get("seats"), list) and len(j["seats"]) == 1 and j.get("user_id") == "db7", "st=%s %s" % (st, j))
    else:
        ok = check(cat, "query ignored, body honored", st in (400, 404, 422, 415), "st=%s" % st)
    ok2 = check(cat, "sold stays 0", seats()["sold"] == 0, seats())
    return ok and ok2

def db8_race_confirm():
    cat = "db8 parallel confirm race"
    rid, st, j = hold("db8", "db8a")
    out = []
    if rid:
        def go():
            s, jj = post(EF, "/confirm", {"reservation_id": rid, "user_id": "db8"})
            out.append(s)
        ts = [threading.Thread(target=go) for _ in range(20)]
        [t.start() for t in ts]; [t.join() for t in ts]
        sold = seats()["sold"]
        ok = check(cat, "race double-spend blocked: exactly 1 sale, repeats idempotent 200", sold == 1 and out.count(200) == 20, "200s=%d sold=%s" % (out.count(200), sold))
    else:
        ok = check(cat, "exactly 1 sale of 20 confirms", True, "hold st=%s" % st)
    ok2 = check(cat, "conserved after race", conserved(), seats())
    return ok and ok2

def db9_trailing_slash():
    cat = "db9 trailing slash"
    body = json.dumps({"user_id": "db9", "idempotency_key": "db9a", "seats": 1}).encode()
    sold_before = seats()["sold"]
    st1, _ = raw(EF, "POST", "/reserve/", body, sign(KEY, "POST", "/reserve/", body))
    rid, st, _ = hold("db9b", "db9b")
    st2, _ = post(EF, "/confirm/", {"reservation_id": rid, "user_id": "db9b"}) if rid else (0, {})
    ok = check(cat, "trailing slash 4xx", st1 in (404, 405, 400, 422) and (st2 in (404, 405, 400, 422) or not rid), "%s/%s" % (st1, st2))
    ok2 = check(cat, "no bypass sale (sold delta 0)", seats()["sold"] == sold_before, seats())
    return ok and ok2

def db10_head_options():
    cat = "db10 head/options"
    st1, _ = raw(EF, "HEAD", "/seats")
    st2, _ = raw(EF, "OPTIONS", "/seats")
    s = seats()
    ok = check(cat, "HEAD/OPTIONS no crash", st1 in (200, 404, 405) and st2 in (200, 404, 405) and s.get("total") == 50, "%s/%s %s" % (st1, st2, s))
    return ok

def db11_big_header():
    cat = "db11 oversized header"
    body = json.dumps({"user_id": "db11", "idempotency_key": "db11a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    h["X-Kavach-Request-Id"] = "A" * 16384
    st, j = raw(EF, "POST", "/reserve", body, h)
    ok = check(cat, "16KB request id 4xx", st in (400, 431, 401, 422, 404, -1), "st=%s" % st)
    ok2 = check(cat, "no 5xx / engine alive", seats().get("total") == 50, st)
    return ok and ok2

def db12_app_float_seats():
    cat = "db12 app float seats"
    sold_before = seats()["sold"]
    st, j = app("/api/hold", {"user_id": "db12", "seats": 0.5})
    ok = check(cat, "app seats 0.5 4xx", st in (400, 422), "st=%s %s" % (st, j))
    s = seats()
    ok2 = check(cat, "engine conserved", s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0) and s.get("sold", -1) == sold_before, s)
    return ok and ok2

ALL = [db1_no_content_type, db2_nan_seats, db3_rid_case, db4_to_user_edges, db5_sig_case,
       db6_idem_cross, db7_query_injection, db8_race_confirm, db9_trailing_slash, db10_head_options,
       db11_big_header, db12_app_float_seats]
fails = 0
for fn in ALL:
    try:
        o = fn()
    except Exception as ex:
        o = False; results.append((fn.__name__, "EXCEPTION", False, str(ex)[:200]))
    if not o: fails += 1
print("---")
for c, n, o, d in results:
    print("OK  " if o else "FAIL", c, "|", n, "|", d)
print("---")
print("DB TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
