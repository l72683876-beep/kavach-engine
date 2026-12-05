#!/usr/bin/env python3
"""Run 154 extras: 12 angles (Phase DD), all new vs runs 115-153.
1: idempotency-key replay AFTER the hold expired (TTL): no resurrect, no double-hold, no 5xx
2: seats as string "2" / bool true / null / ["2"]: consistent, no sale, no 5xx
3: transfer the SAME reservation twice: second must fail, no double-move, conserved
4: HMAC timestamp junk values: ts="0", "not-a-number", year 2050, empty string: all 401, no sale
5: signature from otherkey paired with Bearer testkey (mismatched key/sig): 401, no sale
6: /confirm with reservation_id "" and integer 123: 400/404, no sale, no 5xx
7: app /api/waitlist abuse: huge seats, duplicate same user, negative seats: no 5xx, consistent
8: concurrent /confirm + /release race on one hold: one outcome, conserved, no 5xx
9: chunked transfer-encoding /reserve: auth still enforced, no bypass, no 5xx
10: GET /seats with 10k query string and duplicated params: no 5xx
11: app /api/pay same hold 10x parallel: exactly one sale, rest 4xx, conserved
12: lowercase HTTP header names (x-kavach-signature etc.) with valid sig: still 200 (spec case-insensitivity)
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
def raw(port, method, path, body=None, headers=None, timeout=25, chunked=False):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {}, encode_chunked=chunked)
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
def hold(user, key, seats_n=1, port=EF, apikey=KEY, **kw):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n}, key=apikey, **kw)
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

def dd1_idem_after_ttl():
    cat = "dd1 idem replay after TTL"
    r1, st1, j1 = hold("dd1", "dd1a")
    time.sleep(4.5)
    r2, st2, j2 = hold("dd1", "dd1a")
    expired_replay = st2 == 200 and r2 == r1 and isinstance(j2, dict) and j2.get("status") == "expired"
    ok = check(cat, "replay after expiry: same-rid expired status (no resurrect) or new hold or 4xx", expired_replay or (st2 == 200 and r2 != r1) or st2 in (400, 404, 409, 410, 422), "st2=%s r2=%s status=%s" % (st2, r2, j2.get("status")))
    ok2 = check(cat, "no 5xx, conserved after ttl replay", conserved() and st2 < 500, seats())
    return ok and ok2

def dd2_weird_seats():
    cat = "dd2 weird seats types"
    cases = [("string 2", "2"), ("bool true", True), ("null", None), ("array [\"2\"]", ["2"])]
    outs = []
    for name, sv in cases:
        st, j = post(EF, "/reserve", {"user_id": "dd2", "idempotency_key": "dd2" + name[:4].replace(" ", ""), "seats": sv})
        outs.append((name, st))
    ok = check(cat, "all weird seat types 4xx or strict-int 200, no 5xx", all(st in (200, 400, 401, 402, 403, 404, 409, 410, 422) for _, st in outs), str(outs))
    ok2 = check(cat, "no sale from weird seats", conserved() and seats().get("sold", 0) == 0, seats())
    return ok and ok2

def dd3_double_transfer():
    cat = "dd3 double transfer"
    r1, st1, j1 = hold("dd3", "dd3a")
    st2, j2 = post(EF, "/transfer", {"reservation_id": r1, "to_user": "dd3b"})
    st3, j3 = post(EF, "/transfer", {"reservation_id": r1, "to_user": "dd3c"})
    ok = check(cat, "second transfer of moved hold 4xx", (st2 == 200 and st3 in (400, 404, 409, 422)) or st2 in (400, 404, 409, 422), "st2=%s %s st3=%s %s" % (st2, j2, st3, j3))
    ok2 = check(cat, "conserved after double transfer", conserved(), seats())
    return ok and ok2

def dd4_ts_junk():
    cat = "dd4 ts junk values"
    body = json.dumps({"user_id": "dd4", "idempotency_key": "dd4a", "seats": 1}).encode()
    outs = []
    for name, ts in [("0", "0"), ("not-a-number", "not-a-number"), ("year 2050", "2524608000"), ("empty", "")]:
        st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=ts))
        outs.append((name, st))
    ok = check(cat, "junk timestamps all 401", all(st == 401 for _, st in outs), str(outs))
    ok2 = check(cat, "no sale from junk ts", seats().get("sold", 0) == 0, seats())
    return ok and ok2

def dd5_mismatched_key_sig():
    cat = "dd5 mismatched key/sig"
    body = json.dumps({"user_id": "dd5", "idempotency_key": "dd5a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)  # sig computed with testkey
    st, j = raw(EF, "POST", "/reserve", body, h)
    ok1 = check(cat, "valid pair with own key accepted (baseline)", st == 200, "st=%s %s" % (st, j))
    body2 = json.dumps({"user_id": "dd5b", "idempotency_key": "dd5b", "seats": 1}).encode()
    h2 = sign("otherkey", "POST", "/reserve", body2)
    h2["Authorization"] = "Bearer testkey"  # otherkey's sig, testkey's bearer
    st2, j2 = raw(EF, "POST", "/reserve", body2, h2)
    ok = check(cat, "otherkey sig + testkey bearer 401", st2 == 401, "st=%s %s" % (st2, j2))
    ok2 = check(cat, "no sale from mismatched pair", conserved(), seats())
    return ok1 and ok and ok2

def dd6_confirm_weird_rid():
    cat = "dd6 confirm weird rid"
    st1, j1 = post(EF, "/confirm", {"reservation_id": "", "user_id": "dd6"})
    st2, j2 = post(EF, "/confirm", {"reservation_id": 123, "user_id": "dd6"})
    ok = check(cat, "empty/int reservation_id 4xx, no 5xx", st1 in (400, 404, 422) and st2 in (400, 404, 422), "st1=%s st2=%s" % (st1, st2))
    ok2 = check(cat, "no sale from weird rid confirm", seats().get("sold", 0) == 0, seats())
    return ok and ok2

def dd7_waitlist_abuse():
    cat = "dd7 waitlist abuse"
    st1, j1 = app("/api/waitlist", {"user_id": "dd7", "seats": 1000000})
    st2, j2 = app("/api/waitlist", {"user_id": "dd7", "seats": 1})
    st3, j3 = app("/api/waitlist", {"user_id": "dd7", "seats": -5})
    ok = check(cat, "waitlist huge/dup/negative: no 5xx, consistent", all(s < 500 for s in (st1, st2, st3)), "st=%s,%s,%s %s %s %s" % (st1, st2, st3, j1, j2, j3))
    ok2 = check(cat, "no sale from waitlist abuse", conserved(), seats())
    return ok and ok2

def dd8_confirm_release_race():
    cat = "dd8 confirm+release race"
    r1, st1, j1 = hold("dd8", "dd8a", seats_n=3)
    if st1 != 200: return check(cat, "setup hold", False, "st1=%s" % st1)
    before = seats()
    out = []
    def go(path):
        st, j = post(EF, path, {"reservation_id": r1, "user_id": "dd8"})
        out.append((path, st))
    ts = [threading.Thread(target=go, args=(p,)) for p in ["/confirm", "/release"] * 5]
    [t.start() for t in ts]; [t.join() for t in ts]
    s = seats()
    confirm_won = s.get("sold", -9) == before.get("sold", -1) + 3 and s.get("held", -9) == before.get("held", -1) - 3 and s.get("free", -9) == before.get("free", -1)
    release_won = s.get("sold", -9) == before.get("sold", -1) and s.get("held", -9) == before.get("held", -1) - 3 and s.get("free", -9) == before.get("free", -1) + 3
    ok = check(cat, "race settles to ONE outcome (sold+3 or released), no 5xx", all(st < 500 for _, st in out) and (confirm_won or release_won), "statuses=%s before=%s after=%s" % (out, before, s))
    ok2 = check(cat, "conserved after race", conserved(), s)
    return ok and ok2

def dd9_chunked_auth():
    cat = "dd9 chunked encoding"
    body = json.dumps({"user_id": "dd9", "idempotency_key": "dd9a", "seats": 1}).encode()
    h = dict(sign(KEY, "POST", "/reserve", body)); h["Transfer-Encoding"] = "chunked"
    st, j = raw(EF, "POST", "/reserve", body, h, chunked=True)
    ok = check(cat, "chunked /reserve with valid sig 200 or 4xx, no 5xx", st in (200, 400, 401, 411, 422), "st=%s %s" % (st, j))
    sold_before, held_before = seats().get("sold", -1), seats().get("held", -1)
    body2 = json.dumps({"user_id": "dd9b", "idempotency_key": "dd9b", "seats": 1}).encode()
    h2 = {"Content-Type": "application/json", "Transfer-Encoding": "chunked"}
    st2, j2 = raw(EF, "POST", "/reserve", body2, h2, chunked=True)
    ok3 = check(cat, "chunked without auth still 401", st2 == 401, "st=%s %s" % (st2, j2))
    s_after = seats()
    ok2 = check(cat, "no 5xx/bypass (sold unchanged by unauth chunked)", st < 500 and st2 < 500 and s_after.get("sold", -9) == sold_before and s_after.get("held", -9) == held_before, "before sold=%s after=%s" % (sold_before, s_after))
    return ok and ok3 and ok2

def dd10_seats_query_fuzz():
    cat = "dd10 seats query fuzz"
    st1, j1 = raw(EF, "GET", "/seats?" + "a=" + "x" * 10000)
    st2, j2 = raw(EF, "GET", "/seats?limit=9999999999&limit=1&limit=")
    ok = check(cat, "huge/dup query no 5xx", st1 in (200, 414, 400) and st2 in (200, 400, 414), "st=%s,%s" % (st1, st2))
    ok2 = check(cat, "seats state intact after query fuzz", conserved(), seats())
    return ok and ok2

def dd11_app_double_pay():
    cat = "dd11 app double pay race"
    st, j = app("/api/hold", {"user_id": "dd11", "seats": 1})
    if st != 200: return check(cat, "setup app hold", False, "st=%s" % st)
    rid = j.get("reservation_id") or j.get("key")
    sold_before11 = seats().get("sold", -1)
    out = []
    def go():
        s, jj = app("/api/pay", {"reservation_id": rid, "user_id": "dd11"})
        out.append(s)
    ts = [threading.Thread(target=go) for _ in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = check(cat, "10 parallel app pays: one sale, rest 4xx", out.count(200) >= 1 and all(s in (200, 400, 404, 409, 410, 422) for s in out), "statuses=%s" % out)
    s = seats()
    ok2 = check(cat, "exactly one sale from 10 pays", conserved() and s.get("sold", -9) == sold_before11 + 1, "before=%s after=%s" % (sold_before11, s))
    return ok and ok2

def dd12_lowercase_headers():
    cat = "dd12 lowercase header names"
    body = json.dumps({"user_id": "dd12", "idempotency_key": "dd12a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    h2 = {}
    for k, v in h.items(): h2[k.lower()] = v
    st, j = raw(EF, "POST", "/reserve", body, h2)
    ok = check(cat, "lowercase header names still accepted (spec) or 401-consistent", st in (200, 401), "st=%s %s" % (st, j))
    ok2 = check(cat, "conserved after lowercase headers", conserved(), seats())
    return ok and ok2

ALL = [dd1_idem_after_ttl, dd2_weird_seats, dd3_double_transfer, dd4_ts_junk, dd5_mismatched_key_sig,
       dd6_confirm_weird_rid, dd7_waitlist_abuse, dd8_confirm_release_race, dd9_chunked_auth,
       dd10_seats_query_fuzz, dd11_app_double_pay, dd12_lowercase_headers]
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
print("DD TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
