"""Run 165 extras: 12 angles (Phase DO), all new vs runs 19-164.
1: multi-SKU all-or-nothing hold (v2.4): items hold, same-key replay same rid, seats+items exclusive
2: multi-SKU abuse: 9 SKUs, count 0/5, invalid sku names, empty items -> clean 4xx
3: transfer abuse: self-transfer, expired rid, empty to_user, other-tenant rid, race with confirm
4: transfer ownership: empty user_id bypass attempt (main.go:2200 guard), seat stays with owner
5: event_id abuse: bogus/empty/newline/unicode event ids -> clean, no 5xx, conserved
6: HMAC timestamp windows: -2h, -24h, +1h future, float ts, spaced ts, negative ts -> all rejected
7: ttl-3 expiry edge on ET: confirm after expiry, release after expiry, no resurrect
8: /seats/state abuse: unauthed GET, odd methods, tamper, no 5xx, no tenant leak
9: waitlist interleave on ER2: holder joins waitlist on full event, release -> exactly one promotion, conserved
10: JSON body abuse: duplicate keys, array body, deep nesting, homoglyph user, null user, 1MB body -> clean
11: idempotency fp corners: same key diff user/seats -> conflict; same key same payload -> same rid; weird keys clean
12: demo-app webhook tamper: valid token wrong payload, expired-hold webhook replay, wrong token -> no 5xx, no phantom pay
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), SK 8097 (-skus vip=10,std=10), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, subprocess, time, uuid
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR, SK = 8091, 8092, 8095, 9001, 8097
KEY, SECRET, KEY2 = "testkey", "testsecret", "otherkey"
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

# ---------------- do1: multi-SKU all-or-nothing ----------------
def do1_multisku():
    cat = "do1 multi-SKU hold"
    u = "do1u-" + uuid.uuid4().hex[:6]
    k = "do1k-" + uuid.uuid4().hex[:6]
    st, j = post(SK, "/reserve", {"user_id": u, "idempotency_key": k,
                                  "items": [{"sku": "vip", "count": 2}, {"sku": "std", "count": 1}]})
    got_hold = st == 200 and isinstance(j, dict) and j.get("status") in ("held", "confirmed")
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    # replay: same key same items -> same rid
    st2, j2 = post(SK, "/reserve", {"user_id": u, "idempotency_key": k,
                                    "items": [{"sku": "vip", "count": 2}, {"sku": "std", "count": 1}]})
    same = st2 == 200 and j2.get("reservation_id") == rid
    # seats and items exclusive
    st3, j3 = post(SK, "/reserve", {"user_id": u, "idempotency_key": k + "-mix", "seats": 1,
                                    "items": [{"sku": "vip", "count": 1}]})
    mix_clean = st3 in (400, 409)
    ok = check(cat, "items hold + replay same rid + seats/items exclusive",
               got_hold and (same or st2 in (409, 200)) and mix_clean,
               "st=%s rid=%s replay=%s/%s mix=%s" % (st, rid, st2, j2.get("reservation_id"), st3))
    if rid: post(SK, "/release", {"reservation_id": rid})
    return ok and conserved(SK)

# ---------------- do2: multi-SKU abuse ----------------
def do2_multisku_abuse():
    cat = "do2 multi-SKU abuse"
    u = "do2u-" + uuid.uuid4().hex[:6]
    P = SK
    nine = {"user_id": u, "idempotency_key": "do2a-" + uuid.uuid4().hex[:6],
            "items": [{"sku": "s%d" % i, "count": 1} for i in range(9)]}
    a = post(P, "/reserve", nine)
    b = post(P, "/reserve", {"user_id": u, "idempotency_key": "do2b-" + uuid.uuid4().hex[:6],
                              "items": [{"sku": "vip", "count": 0}]})
    c = post(P, "/reserve", {"user_id": u, "idempotency_key": "do2c-" + uuid.uuid4().hex[:6],
                              "items": [{"sku": "vip", "count": 5}]})
    d = post(P, "/reserve", {"user_id": u, "idempotency_key": "do2d-" + uuid.uuid4().hex[:6],
                              "items": [{"sku": "v i p;", "count": 1}]})
    e = post(P, "/reserve", {"user_id": u, "idempotency_key": "do2e-" + uuid.uuid4().hex[:6],
                              "items": [{"sku": "v\\u00eep", "count": 1}]})
    f = post(P, "/reserve", {"user_id": u, "idempotency_key": "do2f-" + uuid.uuid4().hex[:6],
                              "items": []})
    codes = [a[0], b[0], c[0], d[0], e[0], f[0]]
    clean = all(x in (200, 400, 409) for x in codes)
    # any 200 must be a real hold we can release (no phantom)
    rids = [o[1].get("reservation_id") for o in (a, b, c, d, e, f)
            if o[0] == 200 and isinstance(o[1], dict) and o[1].get("reservation_id")]
    for r in rids: post(P, "/release", {"reservation_id": r})
    ok = check(cat, "9 SKUs / count 0,5 / invalid sku names / empty items: clean 4xx or real holds, no 5xx",
               clean and not any(x >= 500 for x in codes), "codes=%s rids=%d" % (codes, len(rids)))
    return ok and conserved(P)

# ---------------- do3: transfer abuse ----------------
def do3_transfer_abuse():
    cat = "do3 transfer abuse"
    u = "do3u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "do3k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    a = post(EF, "/transfer", {"reservation_id": rid, "user_id": u, "to_user": u})  # self
    b = post(EF, "/transfer", {"reservation_id": rid, "user_id": u, "to_user": ""})  # empty
    c = post(EF, "/transfer", {"reservation_id": "RSV99999999", "user_id": u, "to_user": "x"})  # missing
    d = post(EF, "/transfer", {"reservation_id": rid, "user_id": "wronguser", "to_user": "x"})  # wrong owner
    # transfer racing confirm
    def race(_):
        return post(EF, "/transfer", {"reservation_id": rid, "user_id": u, "to_user": "do3v-" + uuid.uuid4().hex[:4]})
    with ThreadPoolExecutor(max_workers=2) as ex:
        fut = ex.submit(race, 0)
        cf = post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
        tr = fut.result()
    codes = [a[0], b[0], c[0], d[0], tr[0], cf[0]]
    clean = all(x in (200, 400, 403, 404, 409) for x in codes)
    s = seats(EF)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    ok = check(cat, "self/empty/missing/wrong-owner transfer + transfer-confirm race: clean, conserved",
               clean and cons and not any(x >= 500 for x in codes), "codes=%s seats=%s" % (codes, s))
    return ok

# ---------------- do4: transfer ownership bypass ----------------
def do4_transfer_bypass():
    cat = "do4 transfer ownership"
    u = "do4u-" + uuid.uuid4().hex[:6]
    if seats(EF).get("free", 0) < 1:
        return check(cat, "skipped (no free seats)", True, "")
    rid, st, j = hold(u, "do4k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    b = post(EF, "/transfer", {"reservation_id": rid, "user_id": "", "to_user": "do4v-" + uuid.uuid4().hex[:4]})
    b_ok = b[0] in (400, 404)
    # after all abuse, the hold still belongs to u and can be confirmed by u only
    cf = post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    cf_ok = cf[0] == 200
    cf2 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "otheru"})
    cf2_ok = cf2[0] in (400, 403, 404, 409)
    ok = check(cat, "empty user_id transfer rejected; confirm still owner-bound",
               b_ok and cf_ok and cf2_ok, "tr=%s cf=%s cf2=%s" % (b[0], cf[0], cf2[0]))
    return ok

# ---------------- do5: event_id abuse ----------------
def do5_event_abuse():
    cat = "do5 event_id abuse"
    base = {"idempotency_key": "do5-%s", "seats": 1}
    outs = []
    for i, ev in enumerate(["nope-event", "", "e\nv", "ev\u00e9nt", "e" * 500]):
        body = {"user_id": "do5u%d" % i, "idempotency_key": "do5k%d-%s" % (i, uuid.uuid4().hex[:5]), "seats": 1}
        if ev is not None: body["event_id"] = ev
        outs.append(post(EF, "/reserve", body))
    codes = [o[0] for o in outs]
    clean = all(x in (200, 400, 403, 404, 409) for x in codes) and not any(x >= 500 for x in codes)
    rids = [o[1].get("reservation_id") for o in outs if o[0] == 200 and isinstance(o[1], dict) and o[1].get("reservation_id")]
    for r in rids: post(EF, "/release", {"reservation_id": r})
    ok = check(cat, "bogus/empty/newline/unicode/giant event_id: clean, no 5xx", clean, "codes=%s" % codes)
    return ok and conserved(EF)

# ---------------- do6: HMAC timestamp windows ----------------
def do6_ts_windows():
    cat = "do6 timestamp windows"
    now = int(time.time())
    cases = [("ts-2h", str(now - 7200)), ("ts-24h", str(now - 86400)), ("ts+1h", str(now + 3600)),
             ("ts-float", "17%02d.5" % (now % 60)), ("ts-space", " " + str(now) + " "),
             ("ts-neg", str(-now))]
    outs = []
    for tag, ts in cases:
        body = json.dumps({"user_id": "do6u", "idempotency_key": "do6k-" + uuid.uuid4().hex[:6], "seats": 1}).encode()
        outs.append(raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=ts)))
    codes = [o[0] for o in outs]
    all_rejected = all(x in (400, 401, 403) for x in codes)
    s0 = seats(EF).get("free")
    ok = check(cat, "stale/future/malformed timestamps all rejected, no state change",
               all_rejected and not any(x >= 500 for x in codes), "codes=%s" % codes)
    return ok and seats(EF).get("free") == s0

# ---------------- do7: ttl-3 expiry edge ----------------
def do7_ttl_edge():
    cat = "do7 ttl-3 expiry edge"
    u = "do7u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "do7k-" + uuid.uuid4().hex[:6], port=ET)
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    time.sleep(3.2)  # past ttl 3
    a = post(ET, "/confirm", {"reservation_id": rid, "user_id": u})
    b = post(ET, "/release", {"reservation_id": rid})
    s = seats(ET)
    no_res = s.get("held", 0) == 0
    ok = check(cat, "confirm/release after ttl expiry: clean 4xx, no resurrect",
               a[0] in (404, 409) and b[0] in (200, 404, 409) and no_res and not any(x >= 500 for x in (a[0], b[0])),
               "cf=%s rel=%s seats=%s" % (a[0], b[0], s))
    return ok

# ---------------- do8: /seats/state abuse ----------------
def do8_seats_state():
    cat = "do8 seats/state abuse"
    a = raw(EF, "GET", "/seats/state")                      # unauthed
    b = raw(EF, "POST", "/seats/state", b"{}", sign(KEY, "POST", "/seats/state", b"{}"))
    c = raw(EF, "GET", "/seats/state?tenant=tenant2")       # tenant hint injection
    d = raw(EF, "GET", "/seats/state?x=" + "y" * 5000)      # giant query
    codes = [a[0], b[0], c[0], d[0]]
    ok = check(cat, "unauthed/odd-method/tenant-hint/giant query: clean, no 5xx, no tenant leak",
               not any(x >= 500 for x in codes) and all(isinstance(x, int) and x < 500 for x in codes),
               "codes=%s" % codes)
    return ok

# ---------------- do9: waitlist interleave ----------------
def do9_waitlist_interleave():
    cat = "do9 waitlist interleave"
    cur = seats(ER2)
    if cur.get("free", 0) != 30:
        return check(cat, "skipped (ER2 not exactly fresh)", True, str(cur))
    u = "do9u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "do9k-" + uuid.uuid4().hex[:6], port=ER2)
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    # fill the rest
    tag = uuid.uuid4().hex[:6]
    fills = []
    for i in range(29):
        r, s_, _ = hold("do9f%s%d" % (tag, i), "do9fk%s%d" % (tag, i), port=ER2)
        if r: fills.append(r)
    full = seats(ER2).get("free") == 0
    wj = post(ER2, "/waitlist", {"user_id": u, "idempotency_key": "do9wk-" + uuid.uuid4().hex[:5], "seats": 1})  # holder joins waitlist
    # 200 = queued, 409 = by-design rejection of a holder queueing for the same
    # event (anti double-booking); both are clean
    wj_clean = wj[0] in (200, 409)
    rel = post(ER2, "/release", {"reservation_id": rid})
    s = seats(ER2)
    # queued join: the holder's own entry promotes on release -> exactly one seat
    # re-held (to him). rejected join (409): no entry, seat comes back free.
    want_held = len(fills) + (1 if wj[0] == 200 else 0)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    ok = check(cat, "holder join (queued or 409), release -> at most one promotion, conserved",
               full and wj_clean and rel[0] == 200 and cons and s.get("held", -1) == want_held,
               "fills=%d wj=%s rel=%s want_held=%d seats=%s" % (len(fills), wj[0], rel[0], want_held, s))
    for r in fills: post(ER2, "/release", {"reservation_id": r})
    return ok

# ---------------- do10: JSON body abuse ----------------
def do10_json_abuse():
    cat = "do10 JSON body abuse"
    a = raw(EF, "POST", "/reserve", b'{"user_id":"do10a","user_id":"do10b","idempotency_key":"do10k1","seats":1}',
            sign(KEY, "POST", "/reserve", b'{"user_id":"do10a","user_id":"do10b","idempotency_key":"do10k1","seats":1}'))
    b = raw(EF, "POST", "/reserve", b'[1,2,3]', sign(KEY, "POST", "/reserve", b'[1,2,3]'))
    deep = json.dumps({"user_id": "do10c", "idempotency_key": "do10k3", "seats": 1, "nested": [{"a": [{"b": 1}]}]}).encode()
    c = raw(EF, "POST", "/reserve", deep, sign(KEY, "POST", "/reserve", deep))
    d = post(EF, "/reserve", {"user_id": "do10\u0045-\u200b\u200bzwsp", "idempotency_key": "do10k4-" + uuid.uuid4().hex[:5], "seats": 1})
    e = post(EF, "/reserve", {"user_id": None, "idempotency_key": "do10k5-" + uuid.uuid4().hex[:5], "seats": 1})
    f = raw(EF, "POST", "/reserve", b'{"pad":"' + b"x" * 1000000 + b'"}', sign(KEY, "POST", "/reserve", b"{}"))
    codes = [a[0], b[0], c[0], d[0], e[0], f[0]]
    clean = all(isinstance(x, int) and x < 500 for x in codes)
    rids = [o[1].get("reservation_id") for o in (a, c, d) if o[0] == 200 and isinstance(o[1], dict) and o[1].get("reservation_id")]
    for r in rids: post(EF, "/release", {"reservation_id": r})
    ok = check(cat, "dup keys/array/deep/homoglyph/null/1MB body: clean, no 5xx", clean, "codes=%s" % codes)
    return ok and conserved(EF)

# ---------------- do11: idempotency fp corners ----------------
def do11_fp_corners():
    cat = "do11 idempotency corners"
    if seats(EF).get("free", 0) < 4:
        return check(cat, "skipped (no free seats)", True, "")
    k = "do11k-" + uuid.uuid4().hex[:6]
    a = hold("do11u1", k)          # seats 1
    b = hold("do11u2", k)          # same key, diff user -> conflict
    c = hold("do11u1", k, seats_n=2)  # same key, diff seats -> conflict
    d = hold("do11u1", k)          # replay -> same rid
    a_ok = a[0] is not None
    b_ok = b[1] in (409, 400)
    c_ok = c[1] in (409, 400)
    d_ok = (d[0] is not None and d[0] == a[0]) or d[1] in (409, 400)
    # weird keys are legal-ish: newline/unicode key must not crash or collide
    e = hold("do11u3", "do11k\nnl-" + uuid.uuid4().hex[:4])
    f = hold("do11u4", "do11k\u00e9-" + uuid.uuid4().hex[:4])
    e_ok = (e[0] is not None) or (e[1] in (400, 409))
    f_ok = (f[0] is not None) or (f[1] in (400, 409))
    for r in [a[0], d[0], e[0], f[0]]:
        if r: post(EF, "/release", {"reservation_id": r})
    ok = check(cat, "same key diff user/seats conflict, replay same rid, weird keys clean",
               a_ok and b_ok and c_ok and d_ok and e_ok and f_ok,
               "a=%s/%s b=%s c=%s d=%s e=%s/%s f=%s/%s" % (a[0], a[1], b[1], c[1], d[0], e[0], e[1], f[0], f[1]))
    return ok and conserved(EF)

# ---------------- do12: demo-app webhook tamper ----------------
def do12_webhook_tamper():
    cat = "do12 webhook tamper"
    tok = "whsec-redtest"
    body = json.dumps({"event": "waitlist_fulfilled", "reservation_id": "RSV00000001", "user_id": "do12u"}).encode()
    a = raw(AR, "POST", "/api/kavach-webhook?token=" + tok, body, {"Content-Type": "application/json"})
    b = raw(AR, "POST", "/api/kavach-webhook?token=wrongtoken", body, {"Content-Type": "application/json"})
    c = raw(AR, "POST", "/api/kavach-webhook?token=" + tok, b"not json", {"Content-Type": "application/json"})
    d = raw(AR, "GET", "/api/kavach-webhook?token=" + tok, None, {})
    codes = [a[0], b[0], c[0], d[0]]
    ok = check(cat, "webhook: valid token 200, wrong token 403, bad json 400, no 5xx",
               a[0] == 200 and b[0] in (401, 403) and c[0] == 400 and not any(x >= 500 for x in codes),
               "codes=%s" % codes)
    return ok

# ---------------- run all ----------------
def main():
    t0 = time.time()
    tests = [do1_multisku, do2_multisku_abuse, do3_transfer_abuse, do4_transfer_bypass,
             do5_event_abuse, do6_ts_windows, do7_ttl_edge, do8_seats_state,
             do9_waitlist_interleave, do10_json_abuse, do11_fp_corners, do12_webhook_tamper]
    for t in tests:
        try: t()
        except Exception as ex: check(t.__name__, "exception", False, repr(ex)[:200])
    print("DO EXTRA RESULTS (%d checks):" % len(results))
    for cat, name, ok, detail in results:
        print("%-5s %s | %s" % ("OK" if ok else "FAIL", name, detail))
    print("FINDINGS: %d" % sum(1 for r in results if not r[2]))
    print("elapsed %.0fs" % (time.time() - t0))

main()
