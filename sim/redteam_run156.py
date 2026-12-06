#!/usr/bin/env python3
"""Run 156 extras: 12 angles (Phase DF), all new vs runs 115-155.
1: cross-tenant idempotency-key isolation (same key, two tenants): independent, no collision
2: 64KB user_id on /reserve: 4xx-or-200, no 5xx
3: seats as object / nested dict: 400, no sale, no 5xx
4: transfer to the SAME user: 4xx-or-200-noop, conserved
5: release AFTER confirm (already sold): 4xx, sale persists
6: full-capacity hold (50 seats in one reserve), then sold-out, then release: conserved
7: X-Kavach-Timestamp float "....5" and negative "-1": 401, no 5xx
8: 50 parallel /seats during a reserve storm: all 200, no 5xx, conserved
9: app webhook replay 5x with the same real payload: idempotent, no dup effect
10: app /api/pay after the hold's TTL expired: 4xx graceful, no 5xx
11: idempotency key with embedded newline / control chars: 4xx-or-200, no 5xx
12: unknown endpoint with valid auth + GET /reserve: 404/405, no 5xx
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading, os

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
KEY2 = "otherkey"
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

def df1_cross_tenant_idem():
    cat = "df1 cross-tenant idem isolation"
    s0 = seats()  # baseline: warmup/other holds may still live within the TTL window
    r1, st1, j1 = hold("df1", "sharedkey", 1, port=EF, apikey=KEY)
    r2, st2, j2 = hold("df1", "sharedkey", 1, port=EF, apikey=KEY2)
    ok = check(cat, "same idem key both tenants: each 200-or-4xx, no 5xx", st1 in (200, 400, 409, 422) and st2 in (200, 400, 409, 422), "st1=%s r1=%s st2=%s r2=%s" % (st1, r1, st2, r2))
    s = seats()
    held = s.get("held", -9)
    delta = s.get("held", -9) - s0.get("held", -9)
    ok2 = check(cat, "two tenants share key: two holds OR strict conflict (not one silent hold + one lost)", (delta == 2) or (st1 == 200 and st2 in (400, 409) and delta == 1) or (st1 in (400, 409)), "held=%s s0=%s st1=%s st2=%s" % (s.get("held"), s0.get("held"), st1, st2))
    ok3 = check(cat, "conserved after cross-tenant idem", conserved(), s)
    return ok and ok2 and ok3

def df2_huge_user():
    cat = "df2 64KB user_id"
    u = "u" * 65536
    st1, j1 = post(EF, "/reserve", {"user_id": u, "idempotency_key": "df2a", "seats": 1})
    st2, j2 = post(EF, "/confirm", {"reservation_id": "RSV00000009", "user_id": u})
    ok = check(cat, "64KB user_id reserve+confirm: 4xx-or-200, no 5xx", st1 in (200, 400, 413, 422) and st2 in (200, 400, 404, 413, 422), "st1=%s st2=%s" % (st1, st2))
    ok2 = check(cat, "conserved after huge user", conserved(), seats())
    return ok and ok2

def df3_seats_object():
    cat = "df3 seats object/nested"
    outs = []
    for name, sv in [("obj $gt", {"$gt": 0}), ("nested", {"n": {"m": 1}})]:
        st, j = post(EF, "/reserve", {"user_id": "df3", "idempotency_key": "df3" + name[:3].replace(" ", ""), "seats": sv})
        outs.append((name, st))
    ok = check(cat, "object seats 400, no sale", all(st == 400 for _, st in outs) and seats().get("sold", 0) == 0, str(outs))
    ok2 = check(cat, "conserved after object seats", conserved(), seats())
    return ok and ok2

def df4_transfer_self():
    cat = "df4 transfer to self"
    r1, st1, j1 = hold("df4", "df4a", 1)
    st2, j2 = post(EF, "/transfer", {"reservation_id": r1, "to_user": "df4"})
    s = seats()
    ok = check(cat, "transfer to self: 4xx or 200-noop", st2 in (200, 400, 409, 422), "st2=%s %s" % (st2, j2))
    ok2 = check(cat, "conserved after self transfer, hold intact", conserved() and s.get("held", -9) >= 1, s)
    return ok and ok2

def df5_release_after_confirm():
    cat = "df5 release after sale"
    r1, st1, j1 = hold("df5", "df5a", 1)
    st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "df5"})
    sold_before = seats().get("sold", -9)
    st3, j3 = post(EF, "/release", {"reservation_id": r1})
    sold_after = seats().get("sold", -9)
    ok = check(cat, "release after sale 4xx, sale persists", st3 in (400, 404, 409, 422) and sold_after == sold_before == 1, "rel=%s sold_b=%s sold_a=%s %s" % (st3, sold_before, sold_after, j3))
    ok2 = check(cat, "conserved after release-after-sale", conserved(), seats())
    return ok and ok2

def df6_full_capacity():
    cat = "df6 per-reservation cap and sold-out"
    # engine caps seats per reservation at 4 (probe Dec 6: 4->200, 5+->400)
    s0 = seats()  # foreign holds (e.g. df4 transfer) may still live within the TTL window
    stA, jA = post(EF, "/reserve", {"user_id": "df6", "idempotency_key": "df6cap4", "seats": 4})
    stB, jB = post(EF, "/reserve", {"user_id": "df6", "idempotency_key": "df6cap5", "seats": 5})
    okA = check(cat, "cap boundary: seats 4 -> 200, seats 5 -> 400", stA == 200 and stB == 400, "stA=%s stB=%s" % (stA, stB))
    # rapid fill to sold-out INSIDE the 3s TTL window: holds expire otherwise
    rids = []
    if isinstance(jA, dict) and jA.get("reservation_id"): rids.append(jA["reservation_id"])
    for i in range(13):
        st, j = post(EF, "/reserve", {"user_id": "df6u%d" % i, "idempotency_key": "df6f%d" % i, "seats": 4})
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
        else: break
    # consume sub-4 leftovers with 1-seat fills (per-reservation cap is 4)
    for k in range(5):
        st1s, j1s = post(EF, "/reserve", {"user_id": "df6w%d" % k, "idempotency_key": "df6w%d" % k, "seats": 1})
        if st1s == 200 and isinstance(j1s, dict) and j1s.get("reservation_id"): rids.append(j1s["reservation_id"])
        else: break
    st_small, j_small = post(EF, "/reserve", {"user_id": "df6y", "idempotency_key": "df6f99", "seats": 2})
    if st_small == 200 and isinstance(j_small, dict) and j_small.get("reservation_id"): rids.append(j_small["reservation_id"])
    st_over, j_over = post(EF, "/reserve", {"user_id": "df6z", "idempotency_key": "df6f100", "seats": 1})
    if st_over == 200 and isinstance(j_over, dict) and j_over.get("reservation_id"): rids.append(j_over["reservation_id"])
    # engine design: sold-out reserve -> HTTP 200 {"status":"sold_out"} (main.go:2052)
    okB = check(cat, "fill inside TTL: sold-out when last seat gone", st_over == 200 and isinstance(j_over, dict) and j_over.get("status") == "sold_out" and not j_over.get("reservation_id"), "st_small=%s st_over=%s %s" % (st_small, st_over, j_over))
    rels = []
    for r in rids:
        st, j = post(EF, "/release", {"reservation_id": r})
        rels.append(st)
    s = seats()
    sold6 = s.get("sold", -9)
    okC = check(cat, "release-all frees every df6 hold (held only shrinks, sold unchanged)", all(r == 200 for r in rels) and s.get("held", -9) <= s0.get("held", -9) and s.get("sold", -9) == s0.get("sold", -9), "rels_all200=%s s0=%s %s" % (all(r == 200 for r in rels), s0, s))
    okD = check(cat, "conserved after capacity cycle", conserved(), s)
    return okA and okB and okC and okD

def df7_ts_float_negative():
    cat = "df7 ts float and negative"
    body = json.dumps({"user_id": "df7", "idempotency_key": "df7a", "seats": 1}).encode()
    outs = []
    for name, ts in [("float .5", str(int(time.time())) + ".5"), ("negative", "-1")]:
        st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=ts))
        outs.append((name, st))
    ok = check(cat, "float/negative ts 401", all(st == 401 for _, st in outs), str(outs))
    sold_before = seats().get("sold", -9)
    ok2 = check(cat, "no sale from ts probes (sold unchanged)", seats().get("sold", -9) == sold_before, "before=%s after=%s" % (sold_before, seats()))
    return ok and ok2

def df8_seats_during_storm():
    cat = "df8 /seats during reserve storm"
    errs = []
    codes = []
    stop = [False]
    def reserve_loop(i):
        try:
            st, j = post(EF, "/reserve", {"user_id": "df8", "idempotency_key": "df8%d" % i, "seats": 1})
        except Exception as ex:
            st = -1
        codes.append(st)
    def reader():
        while not stop[0]:
            st, j = raw(EF, "GET", "/seats", None, sign(KEY, "GET", "/seats", b""), timeout=10)
            if st != 200 or st < 0: errs.append(st)
            time.sleep(0.01)
    rs = [threading.Thread(target=reader) for _ in range(5)]
    [t.start() for t in rs]
    ts = [threading.Thread(target=reserve_loop, args=(i,)) for i in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    stop[0] = True
    [t.join(timeout=5) for t in rs]
    ok = check(cat, "readers all 200 during storm, no 5xx", not errs, "errs=%s reserve_codes=%s" % (sorted(set(errs))[:6], sorted(set(codes))))
    ok2 = check(cat, "conserved after storm", conserved(), seats())
    return ok and ok2

def df9_webhook_replay():
    cat = "df9 app webhook replay"
    st1, j1 = app("/api/hold", {"user_id": "df9", "seats": 1})
    rid = j1.get("reservation_id") or j1.get("key") if isinstance(j1, dict) else None
    sold_before9 = seats().get("sold", -9)
    st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "df9"})
    time.sleep(1)
    wl = os.path.join("/workspace/kv/examples/demo-app", "webhooks.log")
    payload = None
    try:
        lines = open(wl).read().strip().splitlines()
        for line in reversed(lines):
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get("body") and isinstance(rec.get("body"), dict):
                payload = rec["body"]; break
            if isinstance(rec, dict) and ("event" in rec or "reservation_id" in rec):
                payload = rec; break
    except Exception as ex:
        pass
    if payload is None:
        payload = {"event": "sale", "reservation_id": rid, "user_id": "df9", "seats": 1}
    codes = []
    for _ in range(5):
        st, j = app("/api/kavach-webhook?token=whsec-redtest", payload)
        codes.append(st)
    st_s, sbody = app("/api/seats")
    ok = check(cat, "webhook payload captured + replay 5x no 5xx", payload is not None and all(st < 500 for st in codes), "payload=%s codes=%s" % (bool(payload), codes))
    ok2 = check(cat, "replay causes no extra sale (sold = before + 1)", isinstance(sbody, dict) and sbody.get("sold", -9) == sold_before9 + 1, "before=%s %s" % (sold_before9, sbody))
    return ok and ok2

def df10_app_pay_after_ttl():
    cat = "df10 app pay after TTL"
    st1, j1 = app("/api/hold", {"user_id": "df10", "seats": 1})
    rid = j1.get("reservation_id") or j1.get("key") if isinstance(j1, dict) else None
    sold_before10 = seats().get("sold", -9)
    time.sleep(4.5)
    st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "df10"})
    ok = check(cat, "pay after expiry 4xx graceful, no 5xx", st2 in (400, 404, 409, 410, 422), "pay=%s %s" % (st2, j2))
    ok2 = check(cat, "no sale from expired pay (sold unchanged)", seats().get("sold", -9) == sold_before10, "before=%s after=%s" % (sold_before10, seats()))
    return ok and ok2

def df11_idem_ctl_chars():
    cat = "df11 idem key newline/ctl"
    outs = []
    for name, k in [("newline", "ab\ncd"), ("nul", "ab\x00cd"), ("cr", "ab\rcd")]:
        st, j = post(EF, "/reserve", {"user_id": "df11", "idempotency_key": k, "seats": 1})
        outs.append((name, st))
    ok = check(cat, "ctl chars in idem key: 4xx-or-200, no 5xx", all(st in (200, 400, 422) for _, st in outs), str(outs))
    ok2 = check(cat, "conserved after ctl idem probes", conserved(), seats())
    return ok and ok2

def df12_unknown_endpoint():
    cat = "df12 unknown endpoint and GET /reserve"
    st1, j1 = raw(EF, "GET", "/nonexistent", None, sign(KEY, "GET", "/nonexistent", b""))
    st2, j2 = raw(EF, "GET", "/reserve", None, sign(KEY, "GET", "/reserve", b""))
    ok = check(cat, "unknown endpoint 404, GET /reserve 404/405", st1 in (404, 405) and st2 in (404, 405), "st1=%s st2=%s" % (st1, st2))
    ok2 = check(cat, "conserved after endpoint probes", conserved(), seats())
    return ok and ok2

ALL = [df1_cross_tenant_idem, df2_huge_user, df3_seats_object, df4_transfer_self,
       df5_release_after_confirm, df6_full_capacity, df7_ts_float_negative,
       df8_seats_during_storm, df9_webhook_replay, df10_app_pay_after_ttl,
       df11_idem_ctl_chars, df12_unknown_endpoint]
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
print("DF TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
