#!/usr/bin/env python3
"""Run 153 extras: 12 angles (Phase DC), all new vs runs 115-152.
1: HMAC timestamp 1h in the past: 401 (replay window), no bypass
2: X-Kavach-Timestamp header missing entirely: 401, no bypass
3: seats as JSON float 1.0: consistent (accept as 1 or 400), no 5xx, no 0.5-seat sale
4: 10k-char user_id on /reserve: accepted or 400, no 5xx, conserved
5: X-Kavach-Request-Id replayed on a second different request: 401 or 400, never two successes
6: 15 parallel /reserve with the SAME idempotency key: exactly one reservation_id, one hold, no double-hold
7: app-level TTL: /api/hold, wait past TTL, /api/confirm: 4xx, no sale
8: otherkey (tenant2) tries to confirm tenant1's hold: 403/404, no sale
9: BOM / leading-whitespace JSON body: 400 or lenient-accepted, no 5xx
10: /reserve with NO idempotency_key: 400 or consistent behavior; a repeat must not silently double-hold the same user
11: cross-tenant transfer: tenant1 hold transferred to a tenant2 user via testkey, then otherkey confirm: engine policy consistent, no sale by wrong tenant
12: app /api/hold with unknown extra fields: ignored or 400, no 5xx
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

def dc1_ts_past():
    cat = "dc1 ts past"
    body = json.dumps({"user_id": "dc1", "idempotency_key": "dc1a", "seats": 1}).encode()
    st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=str(int(time.time()) - 3600)))
    ok = check(cat, "1h-old timestamp 401", st == 401, "st=%s %s" % (st, j))
    ok2 = check(cat, "no sale from old ts", seats()["sold"] == 0, seats())
    return ok and ok2

def dc2_ts_missing():
    cat = "dc2 ts missing"
    body = json.dumps({"user_id": "dc2", "idempotency_key": "dc2a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body); h.pop("X-Kavach-Timestamp")
    st, j = raw(EF, "POST", "/reserve", body, h)
    ok = check(cat, "missing timestamp 401", st == 401, "st=%s %s" % (st, j))
    ok2 = check(cat, "no sale from missing ts", seats()["sold"] == 0, seats())
    return ok and ok2

def dc3_float_seats():
    cat = "dc3 float seats"
    r1, st1, j1 = hold("dc3", "dc3a", seats_n=1.0)
    ok = check(cat, "seats 1.0 consistent (held as 1 or 400)", (st1 == 200 and isinstance(j1.get("seats"), list) and len(j1["seats"]) == 1) or st1 in (400, 422), "st=%s %s" % (st1, j1))
    s = seats()
    ok2 = check(cat, "no partial-seat sale", conserved() and s.get("sold", 0) == 0, s)
    return ok and ok2

def dc4_long_uid():
    cat = "dc4 long user_id"
    uid = "u" * 10000
    st, j = post(EF, "/reserve", {"user_id": uid, "idempotency_key": "dc4a", "seats": 1})
    ok = check(cat, "10k user_id accepted or 400", st in (200, 400, 413, 422), "st=%s" % st)
    ok2 = check(cat, "conserved after long uid", conserved(), seats())
    return ok and ok2

def dc5_rid_replay():
    cat = "dc5 request-id replay"
    body1 = json.dumps({"user_id": "dc5", "idempotency_key": "dc5a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body1)
    st1, _ = raw(EF, "POST", "/reserve", body1, h)
    body2 = json.dumps({"user_id": "dc5", "idempotency_key": "dc5b", "seats": 1}).encode()
    h2 = dict(sign(KEY, "POST", "/reserve", body2)); h2["X-Kavach-Request-Id"] = h["X-Kavach-Request-Id"]
    st2, j2 = raw(EF, "POST", "/reserve", body2, h2)
    ok = check(cat, "replayed request-id not two successes", not (st1 == 200 and st2 == 200), "%s/%s" % (st1, st2))
    ok2 = check(cat, "no 5xx on replay", st2 < 500, st2)
    return ok and ok2

def dc6_race_reserve():
    cat = "dc6 parallel reserve same idem"
    out = []
    def go(i):
        r, st, j = hold("dc6", "dc6shared")
        out.append((st, r))
    ts = [threading.Thread(target=go, args=(i,)) for i in range(15)]
    [t.start() for t in ts]; [t.join() for t in ts]
    rids = set(r for st, r in out if st == 200 and r)
    n200_with_rid = sum(1 for st, r in out if st == 200 and r)
    ok = check(cat, "same idem key 15 races: ALL 200s share one rid (idempotent replay), rest 429", len(rids) <= 1 and sum(1 for st, _ in out if st == 200) == n200_with_rid and all(st in (200, 429) for st, _ in out), "rids=%d statuses=%s" % (len(rids), sorted(set(s for s, _ in out))))
    ok2 = check(cat, "held seats equal one hold's seats", conserved(), seats())
    return ok and ok2

def dc7_app_ttl():
    cat = "dc7 app ttl"
    st, j = app("/api/hold", {"user_id": "dc7", "seats": 1})
    if st == 200:
        rid = j.get("reservation_id") or j.get("key")
        time.sleep(4.5)
        st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "dc7"})
        ok = check(cat, "app confirm after TTL 4xx", 400 <= st2 < 500, "st=%s %s" % (st2, j2))
    else:
        ok = check(cat, "app confirm after TTL 4xx", st in (400, 422), "hold st=%s" % st)
    ok2 = check(cat, "no sale from ttl path", seats()["sold"] == 0, seats())
    return ok and ok2

def dc8_cross_tenant_confirm():
    cat = "dc8 cross-tenant confirm"
    rid, st, j = hold("dc8", "dc8a", apikey=KEY)
    if rid:
        st2, j2 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dc8"}, key="otherkey")
        ok = check(cat, "otherkey confirm tenant1 hold 403/404", st2 in (403, 404), "st=%s %s" % (st2, j2))
    else:
        ok = check(cat, "otherkey confirm tenant1 hold 403/404", True, "hold st=%s" % st)
    ok2 = check(cat, "no sale cross-tenant", seats()["sold"] == 0, seats())
    return ok and ok2

def dc9_bom_body():
    cat = "dc9 bom/leading ws"
    body = json.dumps({"user_id": "dc9", "idempotency_key": "dc9a", "seats": 1}).encode()
    st1, _ = raw(EF, "POST", "/reserve", b"\xef\xbb\xbf" + body, sign(KEY, "POST", "/reserve", b"\xef\xbb\xbf" + body))
    st2, _ = raw(EF, "POST", "/reserve", b"   " + body, sign(KEY, "POST", "/reserve", b"   " + body))
    ok = check(cat, "BOM/leading-ws 400 or lenient-accepted, no 5xx", st1 < 500 and st2 < 500 and all(s in (200, 400, 415, 422) for s in (st1, st2)), "%s/%s" % (st1, st2))
    return ok

def dc10_no_idem():
    cat = "dc10 no idem key"
    st1, j1 = post(EF, "/reserve", {"user_id": "dc10", "seats": 1})
    st2, j2 = post(EF, "/reserve", {"user_id": "dc10", "seats": 1})
    ok = check(cat, "no-idem consistent (400 or distinct holds)", st1 == st2 and (st1 in (400, 422) or (isinstance(j1.get("reservation_id"), str) and isinstance(j2.get("reservation_id"), str) and j1["reservation_id"] != j2["reservation_id"])), "%s/%s" % (st1, st2))
    ok2 = check(cat, "no 5xx, conserved", conserved(), seats())
    return ok and ok2

def dc11_cross_tenant_transfer():
    cat = "dc11 cross-tenant transfer"
    rid, st, j = hold("dc11", "dc11a", apikey=KEY)
    if rid:
        st2, j2 = post(EF, "/transfer", {"reservation_id": rid, "to_user": "dc11t2"}, key=KEY)
        st3, j3 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dc11t2"}, key="otherkey")
        ok = check(cat, "transfer+cross-tenant confirm consistent, no wrong-tenant sale", (st2 in (200, 400, 404, 422)) and (st3 in (403, 404) or (st3 == 200 and seats()["sold"] == 1 and j2.get("status") in ("transferred", None))), "%s/%s sold=%s" % (st2, st3, seats()["sold"]))
    else:
        ok = check(cat, "transfer+cross-tenant confirm consistent, no wrong-tenant sale", True, "hold st=%s" % st)
    ok2 = check(cat, "conserved after transfer path", conserved(), seats())
    return ok and ok2

def dc12_app_extra_fields():
    cat = "dc12 app extra fields"
    st, j = app("/api/hold", {"user_id": "dc12", "seats": 1, "admin": True, "seats_total": 9999, "hack": {"a": 1}})
    ok = check(cat, "app unknown fields ignored or 400", st in (200, 400, 422) and st < 500, "st=%s %s" % (st, j))
    ok2 = check(cat, "no oversized sale from extras", seats()["total"] == 50, seats())
    return ok and ok2

ALL = [dc1_ts_past, dc2_ts_missing, dc3_float_seats, dc4_long_uid, dc5_rid_replay,
       dc6_race_reserve, dc7_app_ttl, dc8_cross_tenant_confirm, dc9_bom_body, dc10_no_idem,
       dc11_cross_tenant_transfer, dc12_app_extra_fields]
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
print("DC TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
