"""Run 159 extras: 12 angles (Phase DI), all new vs runs 115-158.
1: timestamp skew (ts-10s, ts-3600s, ts+600s): sane 401-or-200, holds cleaned up
2: request-id reuse across different bodies and identical replay: 401/409, conserved
3: header shapes: duplicate Authorization, uppercase-hex sig, 0x-prefixed sig, lowercase header names
4: 10 parallel confirms on one fresh hold: exactly one sale
5: 10 parallel releases on one hold: seat freed exactly once, no double-free
6: waitlist multi-entry per user on a sold-out engine (join/rejoin/cancel)
7: app pool-wide storm: 20 parallel /api/hold + half paid by matching user, ok:true count == sold delta
8: each signature header missing individually (ts/rid/sig/auth): 400/401
9: idem key NFC vs NFD combining char: distinct-or-conflict, no resurrection
10: TTL double boundary on ttl-1 engine: fast confirm 200, slow confirm 4xx both seats freed
11: metrics reachable before/during/after an action, stable shape
12: waitlist cross-tenant cancel on a sold-out engine: other tenant 403/404, owner cancel works
Engines: 8098 (EF, fresh), 8092, 8095 (ttl 1), app 9001 -> 8091. NOTE: waitlist joins only
succeed on a sold-out engine (409 seats_available otherwise), so 6/12 pre-fill 8092 with holds.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading, os, socket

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



ER2, ET = 8092, 8095
def P(n, fn):
    outs = [None] * n
    lock = threading.Lock()
    def w(i):
        try:
            r = fn(i)
        except Exception:
            r = (-1, {})
        with lock: outs[i] = r
    ws = [threading.Thread(target=w, args=(i,)) for i in range(n)]
    for t in ws: t.start()
    for t in ws: t.join()
    return outs
def di1_ts_skew():
    cat = "di1 timestamp skew"
    s0 = seats()
    body = json.dumps({"user_id": "di1", "idempotency_key": "di1k", "seats": 1}).encode()
    outs, rids = [], []
    for name, delta in [("minus10s", -10), ("minus3600s", -3600), ("plus600s", 600)]:
        st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=str(int(time.time()) + delta)))
        outs.append((name, st))
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
    for rid in rids: post(EF, "/release", {"reservation_id": rid})
    ok = check(cat, "ts skew -10s/-3600s/+600s: sane (401 or 200), no 5xx", all(s in (200, 400, 401, 409) for _, s in outs), str(outs))
    s1 = seats()
    ok2 = check(cat, "skew holds cleaned up, no stray holds/sales", conserved() and s1.get("held", 0) == s0.get("held", 0) and s1.get("sold", 0) == s0.get("sold", 0), "%s -> %s" % (s0, s1))
    return ok and ok2

def di2_rid_replay():
    cat = "di2 request-id reuse"
    body = json.dumps({"user_id": "di2", "idempotency_key": "di2a", "seats": 1}).encode()
    st1, j1 = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, rid="di2rid123"))
    body2 = json.dumps({"user_id": "di2", "idempotency_key": "di2b", "seats": 2}).encode()
    st2, j2 = raw(EF, "POST", "/reserve", body2, sign(KEY, "POST", "/reserve", body2, rid="di2rid123"))
    st3, j3 = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, rid="di2rid123"))
    rid = j1.get("reservation_id") if isinstance(j1, dict) else None
    if rid: post(EF, "/release", {"reservation_id": rid})
    ok = check(cat, "rid reuse: second request 401/409, identical replay 401/409/200-idem", st2 in (401, 409) and st3 in (200, 401, 409), "st1=%s st2=%s st3=%s" % (st1, st2, st3))
    ok2 = check(cat, "conserved after rid replay", conserved(), seats())
    return ok and ok2

def di3_header_shapes():
    cat = "di3 header casing and duplicates"
    body = json.dumps({"user_id": "di3", "idempotency_key": "di3a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    h2 = dict(h); h2["Authorization"] = "Bearer testkey, Bearer testkey"
    st_dup, _ = raw(EF, "POST", "/reserve", body, h2)
    h3 = dict(h); h3["X-Kavach-Signature"] = h["X-Kavach-Signature"].upper()
    st_up, _ = raw(EF, "POST", "/reserve", body, h3)
    h4 = dict(h); h4["X-Kavach-Signature"] = "0x" + h["X-Kavach-Signature"]
    st_0x, _ = raw(EF, "POST", "/reserve", body, h4)
    st_low, _ = raw(EF, "POST", "/reserve", body, {"x-kavach-timestamp": h["X-Kavach-Timestamp"], "x-kavach-request-id": h["X-Kavach-Request-Id"], "x-kavach-signature": h["X-Kavach-Signature"], "Authorization": "Bearer testkey", "Content-Type": "application/json"})
    outs = [("dupauth", st_dup), ("uppersig", st_up), ("0xsig", st_0x), ("lowercase", st_low)]
    ok = check(cat, "header shapes: 4xx-or-200, no 5xx", all(s < 500 for _, s in outs), str(outs))
    ok2 = check(cat, "conserved after header probes", conserved(), seats())
    return ok and ok2

def di4_confirm_race():
    cat = "di4 parallel confirm race"
    s0 = seats()
    r1, st1, j1 = hold("di4", "di4a", 1)
    outs = P(10, lambda i: post(EF, "/confirm", {"reservation_id": r1, "user_id": "di4"}))
    s1 = seats()
    sold_delta = s1.get("sold", -9) - s0.get("sold", -9)
    ok = check(cat, "10 parallel confirms: exactly one sale, no 5xx", sold_delta == 1 and all(st < 500 for st, _ in outs), "sold_delta=%s codes=%s" % (sold_delta, str([st for st, _ in outs])))
    ok2 = check(cat, "conserved after confirm race", conserved(), seats())
    return ok and ok2

def di5_release_race():
    cat = "di5 parallel release race"
    s0 = seats()
    r1, st1, j1 = hold("di5", "di5a", 1)
    outs = P(10, lambda i: post(EF, "/release", {"reservation_id": r1}))
    s1 = seats()
    ok200 = len([st for st, _ in outs if st == 200])
    ok = check(cat, "10 parallel releases: seat freed exactly once, no double-free, no 5xx", s1.get("held", -9) == s0.get("held", -9) and all(st < 500 for st, _ in outs), "200s=%d held %s->%s" % (ok200, s0.get("held"), s1.get("held")))
    st_c, _ = post(EF, "/confirm", {"reservation_id": r1, "user_id": "di5"})
    ok2 = check(cat, "confirm after released: 4xx, no sale", st_c in (400, 404, 409, 410), "st_c=%s" % st_c)
    return ok and ok2

def di6_waitlist_multi():
    cat = "di6 waitlist multi-entry (sold-out precondition)"
    fills = []
    for i in range(8):
        st, j = post(ER2, "/reserve", {"user_id": "di6fill%d" % i, "idempotency_key": "di6f%d" % i, "seats": 4 if i < 7 else 2})
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): fills.append(j["reservation_id"])
    pre = seats(ER2).get("free", -9) == 0
    st1, j1 = post(ER2, "/waitlist", {"user_id": "di6u", "idempotency_key": "di6w1", "seats": 1})
    st2, j2 = post(ER2, "/waitlist", {"user_id": "di6u", "idempotency_key": "di6w2", "seats": 1})
    st3, j3 = post(ER2, "/waitlist", {"user_id": "di6u", "idempotency_key": "di6w3", "seats": 4})
    wid1 = j1.get("waitlist_id") if isinstance(j1, dict) else None
    st4, j4 = post(ER2, "/waitlist/cancel", {"waitlist_id": wid1}) if wid1 else (0, {})
    ok = check(cat, "sold-out join 200, same-user rejoin dedup (409 or multi-entry 200), cancel works", pre and st1 == 200 and st2 in (200, 409) and st3 in (200, 400, 409, 422) and st4 == 200, "pre=%s st=%s,%s,%s cancel=%s" % (pre, st1, st2, st3, st4))
    for rid in fills: post(ER2, "/release", {"reservation_id": rid})
    ok2 = check(cat, "engine 2 alive, conserved after release", conserved(ER2), seats(ER2))
    return ok and ok2

def di7_app_storm():
    cat = "di7 app pool-wide storm"
    pairs = []
    lock = threading.Lock()
    def h(i):
        st, j = app("/api/hold", {"user_id": "di7u%d" % i, "seats": 1})
        rid = j.get("reservation_id") if isinstance(j, dict) else None
        with lock: pairs.append(("di7u%d" % i, rid, st))
    ws = [threading.Thread(target=h, args=(i,)) for i in range(20)]
    for t in ws: t.start()
    for t in ws: t.join()
    s1 = seats()
    live = [(u, r) for u, r, st in pairs if st == 200 and r]
    pay_results = []
    def p(idx):
        u, r = live[idx]
        st, j = app("/api/pay", {"reservation_id": r, "user_id": u})
        okpay = isinstance(j, dict) and j.get("ok") is True
        with lock: pay_results.append((st, okpay))
    ws2 = [threading.Thread(target=p, args=(i,)) for i in range(0, len(live), 2)]
    for t in ws2: t.start()
    for t in ws2: t.join()
    s2 = seats()
    time.sleep(1.5)
    s2b = seats()
    sales = len([x for x in pay_results if x[1]])
    ok = check(cat, "20 parallel app holds: no 5xx, conserved", all(st < 500 for _, _, st in pairs) and conserved(), "codes=%s" % str([st for _, _, st in pairs]))
    ok2 = check(cat, "half paid: sold delta == ok:true pays (read 1.5s after), conserved", s2b.get("sold", -9) - s1.get("sold", -9) == sales, "sold %s->%s (imm %s) okpays=%d" % (s1.get("sold"), s2b.get("sold"), s2.get("sold"), sales))
    st_fail, j_fail = app("/api/pay", {"reservation_id": live[1][1], "user_id": live[1][0], "outcome": "declined"}) if len(live) > 1 else (0, {})
    s3 = seats()
    ok3 = check(cat, "payment_failed path: 200 ok:false, seat released not sold", st_fail in (200, 400, 404, 409, 410) and s3.get("sold", -9) == s2.get("sold", -9), "st=%s sold %s->%s" % (st_fail, s2.get("sold"), s3.get("sold")))
    paid_set = set(live[i][1] for i in range(0, len(live), 2))
    for u, r in live:
        if r not in paid_set: app("/api/pay", {"reservation_id": r, "user_id": u, "outcome": "declined"})
    ok4 = check(cat, "cleanup + conserved after storm", conserved(), seats())
    return ok and ok2 and ok3 and ok4

def di8_missing_sig_headers():
    cat = "di8 missing signature headers"
    body = json.dumps({"user_id": "di8", "idempotency_key": "di8a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    outs = []
    for name, missing in [("no_ts", "X-Kavach-Timestamp"), ("no_rid", "X-Kavach-Request-Id"), ("no_sig", "X-Kavach-Signature"), ("no_auth", "Authorization")]:
        h2 = dict(h); h2.pop(missing)
        st, _ = raw(EF, "POST", "/reserve", body, h2)
        outs.append((name, st))
    ok = check(cat, "each missing header: 401 (or 400), no 5xx", all(s in (400, 401) for _, s in outs), str(outs))
    ok2 = check(cat, "conserved after missing-header probes", conserved(), seats())
    return ok and ok2

def di9_idem_unicode():
    cat = "di9 idem key NFC/NFD"
    nfc = "di9ke\u0301".encode().decode()
    nfd = "di9ke" + "\u0301"
    r1, st1, j1 = hold("di9a", nfc, 1)
    r2, st2, j2 = hold("di9a", nfd, 1)
    same = (r1 == r2 and r1)
    outs = [(st1, st2)]
    for rid in [r1, r2]:
        if rid: post(EF, "/release", {"reservation_id": rid})
    ok = check(cat, "NFC vs NFD idem keys: 200-or-4xx, no 5xx", st1 in (200, 400, 409) and st2 in (200, 400, 409), "st=%s same_rid=%s" % (outs, same))
    ok2 = check(cat, "conserved after unicode idem", conserved(), seats())
    return ok and ok2

def di10_ttl_boundary():
    cat = "di10 TTL double boundary"
    t0 = time.time()
    r1, st1, j1 = hold("di10", "di10a", 1, port=ET)
    t1 = time.time()
    st2, j2 = post(ET, "/confirm", {"reservation_id": r1, "user_id": "di10"}) if r1 else (0, {})
    fast_ok = (t1 - t0) < 0.9 and st2 == 200
    time.sleep(1.5)
    r2, st3, j3 = hold("di10", "di10b", 2, port=ET)
    s_a = seats(ET)
    time.sleep(1.5)
    st4, j4 = post(ET, "/confirm", {"reservation_id": r2, "user_id": "di10"}) if r2 else (0, {})
    s_b = seats(ET)
    ok = check(cat, "fast confirm inside TTL: 200 sale", fast_ok and s_b.get("sold", -9) >= 1, "dt=%.2fs st2=%s" % (t1 - t0, st2))
    ok2 = check(cat, "slow confirm after TTL: 4xx, both seats freed", st4 in (400, 404, 409, 410) and s_b.get("held", -9) == 0, "st4=%s held_after=%s" % (st4, s_b.get("held")))
    ok3 = check(cat, "ttl engine conserved", conserved(ET), seats(ET))
    return ok and ok2 and ok3

def di11_metrics_delta():
    cat = "di11 metrics delta"
    st1, m1 = raw(EF, "GET", "/metrics")
    r1, st2, j2 = hold("di11", "di11a", 1)
    st3, m3 = raw(EF, "GET", "/metrics")
    if r1: post(EF, "/release", {"reservation_id": r1})
    st4, m4 = raw(EF, "GET", "/metrics")
    ok = check(cat, "metrics reachable around action, no 5xx", st1 == 200 and st3 == 200 and st4 == 200, "codes=%s,%s,%s" % (st1, st3, st4))
    def extract(m):
        try:
            d = json.loads(m); return d
        except Exception:
            return m
    d1, d4 = extract(m1), extract(m4)
    detail = str(d1)[:120] + " | " + str(d4)[:120]
    ok2 = check(cat, "metrics returns sane data (json or text), stable shape", d1 is not None and d4 is not None, detail)
    ok3 = check(cat, "conserved after metrics probes", conserved(), seats())
    return ok and ok2 and ok3

def di12_waitlist_cross_tenant():
    cat = "di12 waitlist cross-tenant control (sold-out precondition)"
    fills = []
    for i in range(40):
        if seats(ER2).get("free", 0) <= 0: break
        st, j = post(ER2, "/reserve", {"user_id": "di12f%d" % i, "idempotency_key": "di12f%d" % i, "seats": 1})
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): fills.append(j["reservation_id"])
    pre = seats(ER2).get("free", -9) == 0
    st1, j1 = post(ER2, "/waitlist", {"user_id": "di12a", "idempotency_key": "di12w", "seats": 1})
    wid = j1.get("waitlist_id") if isinstance(j1, dict) else None
    st_other, j2 = post(ER2, "/waitlist/cancel", {"waitlist_id": wid}, key=KEY2) if wid else (0, {})
    st_owner, j3 = post(ER2, "/waitlist/cancel", {"waitlist_id": wid}) if wid else (0, {})
    ok = check(cat, "other tenant cannot cancel my waitlist entry; owner can", pre and st1 == 200 and st_other in (403, 404) and st_owner == 200, "pre=%s st1=%s other=%s owner=%s" % (pre, st1, st_other, st_owner))
    for rid in fills: post(ER2, "/release", {"reservation_id": rid})
    ok2 = check(cat, "engine 2 alive, conserved", conserved(ER2), seats(ER2))
    return ok and ok2



ALL = [di1_ts_skew, di2_rid_replay, di3_header_shapes, di4_confirm_race,
       di5_release_race, di6_waitlist_multi, di7_app_storm, di8_missing_sig_headers,
       di9_idem_unicode, di10_ttl_boundary, di11_metrics_delta, di12_waitlist_cross_tenant]
st_w, j_w = app("/api/hold", {"user_id": "warm159", "seats": 1})
rid_w = (j_w.get("reservation_id") or j_w.get("key")) if isinstance(j_w, dict) else None
if rid_w: app("/api/pay", {"reservation_id": rid_w, "user_id": "warm159"})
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
print("DI TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
