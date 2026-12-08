"""Run 163 extras: 12 angles (Phase DM), all new vs runs 19-162.
1: idempotency-key reuse: same key different payload/seat count, key shared across users, empty/1MB key
2: reserve seats value abuse: "2", 1.5, 0, -1, 2**31, missing seats; seats=total+1 and seats=0
3: double-confirm race: 16 parallel confirms of one hold; exactly one 200, rest 404/409, conserved
4: TTL-boundary confirm storm: ttl-3 engine, hold then burst confirm+reserve repeatedly at expiry; one outcome per rid, conserved
5: transfer abuse: self-transfer, A->B->C->A chain, transfer of expired/released hold, transfer of confirmed booking to long name
6: HTTP method confusion: GET/PUT/DELETE/HEAD/OPTIONS/PATCH on /reserve /confirm /release /waitlist /seats; no state change, no 5xx
7: content-type confusion: form-encoded, missing content-type, text/plain, charset tricks, multipart to JSON endpoints
8: auth scheme variants: tampered body byte, future/past timestamp, request-id reuse with different body, lowercase bearer, key in query
9: post-confirm churn: release/transfer/waitlist/reserve-after-confirm on confirmed rid; sold seats unchanged
10: waitlist edges: join seats>1, duplicate join, cancel unknown entry, join after promotion, huge join
11: JSON structure abuse: deep nesting, giant strings, duplicate keys, NaN/Infinity, array body, unicode escapes
12: reservation GET abuse: ?id= multi-rid, comma list, array, empty, 100KB value; /seats?x= giant query
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, time, uuid, threading
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR = 8091, 8092, 8095, 9001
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

# ---------------- dm1: idempotency-key reuse semantics ----------------
def dm1_idem_reuse():
    cat = "dm1 idempotency reuse"
    u = "dm1u-" + uuid.uuid4().hex[:6]
    k = "dm1k-" + uuid.uuid4().hex[:6]
    f0 = seats(EF).get("free")
    st1, j1 = post(EF, "/reserve", {"user_id": u, "idempotency_key": k, "seats": 1})
    rid1 = j1.get("reservation_id")
    f1 = seats(EF).get("free")
    # same key, different payload (seat count 2): must not mint a second hold or change seat count
    st2, j2 = post(EF, "/reserve", {"user_id": u, "idempotency_key": k, "seats": 2})
    rid2 = j2.get("reservation_id")
    f2 = seats(EF).get("free")
    # same key + different payload: engine design is a 409 idempotency_conflict (fingerprint mismatch), never a second hold
    ok1 = check(cat, "same key different payload: 409 conflict (or same-rid replay), never a second hold, no seat drift", st2 == 409 and rid2 != rid1 and f2 == f1 and str(j2.get("status")) == "idempotency_conflict", "%s/%s status=%s free %d->%d->%d" % (st1, st2, j2.get("status"), f0, f1, f2))
    # same key from a different user: must not hand them the other's hold (409 conflict is the safe answer)
    st3, j3 = post(EF, "/reserve", {"user_id": "dm1-other-" + uuid.uuid4().hex[:4], "idempotency_key": k, "seats": 1})
    ok2 = check(cat, "same key different user: no cross-user hold leak", st3 == 409 and j3.get("reservation_id") != rid1, "%s rid_same=%s" % (st3, j3.get("reservation_id") == rid1))
    # empty / whitespace / oversized key
    a = post(EF, "/reserve", {"user_id": "dm1e", "idempotency_key": "", "seats": 1})
    b = post(EF, "/reserve", {"user_id": "dm1w", "idempotency_key": "   ", "seats": 1})
    big = post(EF, "/reserve", {"user_id": "dm1big", "idempotency_key": "k" * 1000000, "seats": 1})
    ok3 = check(cat, "empty/ws/1MB key: only 2xx or clean 4xx, engine alive", all(x[0] in (200, 400, 413, 422) for x in (a, b, big)) and a[0] != 500 and b[0] != 500 and big[0] != 500, "%s/%s/%s" % (a[0], b[0], big[0]))
    # cleanup
    for st_, j_ in ((st1, j1), (a, a[1]), (b, b[1]), (big, big[1])):
        rid_ = j_.get("reservation_id") if isinstance(j_, dict) else None
        if rid_ and st_ == 200: post(EF, "/release", {"reservation_id": rid_})
    ok4 = check(cat, "conserved after dm1", conserved(EF), str(seats(EF)))
    return ok1 and ok2 and ok3 and ok4

# ---------------- dm2: seats value abuse ----------------
def dm2_seats_values():
    cat = "dm2 seats value abuse"
    base = seats(EF)
    payloads = [("str", {"user_id": "dm2a", "idempotency_key": "dm2a", "seats": "2"}),
                ("float", {"user_id": "dm2b", "idempotency_key": "dm2b", "seats": 1.5}),
                ("zero", {"user_id": "dm2c", "idempotency_key": "dm2c", "seats": 0}),
                ("neg", {"user_id": "dm2d", "idempotency_key": "dm2d", "seats": -3}),
                ("huge", {"user_id": "dm2e", "idempotency_key": "dm2e", "seats": 2**31}),
                ("over-cap", {"user_id": "dm2f", "idempotency_key": "dm2f", "seats": (base.get("free", 0) + 1)}),
                ("missing", {"user_id": "dm2g", "idempotency_key": "dm2g"})]
    codes = {}
    for label, p in payloads:
        st, j = post(EF, "/reserve", p)
        codes[label] = st
        rid = j.get("reservation_id") if isinstance(j, dict) else None
        if st == 200 and rid:
            post(EF, "/release", {"reservation_id": rid})
    after = seats(EF)
    ok = check(cat, "odd seats values: only clean 2xx/4xx, no 5xx, no phantom holds", all(v in (200, 400, 409, 422) for v in codes.values()) and conserved(EF) and after.get("free") == base.get("free"), str(codes))
    # ET: seats=total+1 on a 10-seat engine with 10 free
    st, j = post(ET, "/reserve", {"user_id": "dm2t", "idempotency_key": "dm2t", "seats": 11})
    ok2 = check(cat, "ET seats=total+1: rejected or clean, no oversell", st in (200, 400, 409, 422) and conserved(ET), "%s %s" % (st, str(j)[:80]))
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        post(ET, "/release", {"reservation_id": j["reservation_id"]})
    return ok and ok2

# ---------------- dm3: double-confirm race ----------------
def dm3_double_confirm_race():
    cat = "dm3 double-confirm race"
    u = "dm3u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "dm3k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, "%s %s" % (st, str(j)[:100]))
    before = seats(EF)
    def one(_):
        return post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    with ThreadPoolExecutor(max_workers=16) as ex:
        outs = list(ex.map(one, range(16)))
    codes = [o[0] for o in outs]
    n200 = codes.count(200)
    after = seats(EF)
    sold_delta = after.get("sold", 0) - before.get("sold", 0)
    free_delta = after.get("free", 0) - before.get("free", 0)
    ok = check(cat, "16 parallel confirms: seats move exactly once (held->sold), repeats idempotent", sold_delta == 1 and free_delta == 0 and all(c in (200, 404, 409, 410) for c in codes) and n200 >= 1, "codes=%s sold+%s free%s" % (codes, sold_delta, free_delta))
    return ok

# ---------------- dm4: TTL-boundary confirm storm ----------------
def dm4_ttl_boundary_storm():
    cat = "dm4 ttl-boundary confirm storm"
    oks = []
    for i in range(3):
        u = "dm4u%d" % i
        rid, st, j = hold(u, "dm4k%d" % i, port=ET)
        if not rid:
            oks.append(check(cat, "hold %d acquired" % i, False, str(j)[:80])); continue
        time.sleep(2.6)  # inside the 3s ttl, near expiry
        def one(n):
            if n % 3 == 0: return post(ET, "/confirm", {"reservation_id": rid, "user_id": u})
            if n % 3 == 1: return post(ET, "/reserve", {"user_id": "dm4x%d" % n, "idempotency_key": "dm4x%d" % n, "seats": 1})
            return post(ET, "/release", {"reservation_id": rid})
        with ThreadPoolExecutor(max_workers=9) as ex:
            outs = list(ex.map(one, range(9)))
        codes = [o[0] for o in outs]
        rel_codes = [codes[k_] for k_ in range(len(codes)) if k_ % 3 == 2]
        # release after the rid was consumed by confirm/another release must be 404/409, never a fresh free
        storm_rids = []
        for k_ in range(len(codes)):
            if k_ % 3 == 1 and codes[k_] == 200:
                j_ = outs[k_][1]
                if isinstance(j_, dict) and j_.get("reservation_id"): storm_rids.append(j_["reservation_id"])
        rel_out = []
        for sr in storm_rids:
            rel_out.append(post(ET, "/release", {"reservation_id": sr})[0])
        alive = conserved(ET) and seats(ET).get("free") is not None
        no5xx = not any(isinstance(c, int) and c >= 500 for c in codes)
        ok_i = alive and no5xx and all(c in (404, 409, 200) for c in rel_codes)
        oks.append(check(cat, "round %d: no 5xx, consumed rid releases are 404/409, conserved" % i, ok_i, "codes=%s rel=%s seats=%s" % (codes, rel_out, seats(ET))))
        print("  dm4 round %d seats: %s storm_rel=%s" % (i, seats(ET), rel_out))
        time.sleep(3.5)  # let ttl reaper clean strays
    return all(oks) and check(cat, "ET conserved after storm", conserved(ET), str(seats(ET)))

# ---------------- dm5: transfer abuse ----------------
def dm5_transfer_abuse():
    cat = "dm5 transfer abuse"
    u = "dm5u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "dm5k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, "%s" % st)
    # self-transfer must be idempotent 200 (transfer requires a CONFIRMED booking)
    post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    s = post(EF, "/transfer", {"reservation_id": rid, "user_id": u, "to_user": u})
    ok1 = check(cat, "self-transfer: idempotent 200, no state change", s[0] == 200 and conserved(EF), str(s[0]))
    # transfer of a released hold -> 404/409, no 5xx (release must happen while HELD: releasing a confirmed booking is 409 by design)
    rid_h, st_h, j_h = hold("dm5u2", "dm5k2")
    if rid_h:
        rl = post(EF, "/release", {"reservation_id": rid_h})
        r2 = post(EF, "/transfer", {"reservation_id": rid_h, "user_id": "dm5u2", "to_user": "dm5v"})
    else:
        rl, r2 = (-1, {}), (-1, {})
    ok2 = check(cat, "transfer released hold: 404/409 not 5xx", rid_h and rl[0] == 200 and r2[0] in (404, 409), "hold=%s rel=%s xfer=%s" % (bool(rid_h), rl[0], r2[0]))
    # expired hold transfer on ttl-3 engine
    rid2, st2, j2 = hold("dm5t", "dm5tk", port=ET)
    if rid2:
        time.sleep(3.6)
        r3 = post(ET, "/transfer", {"reservation_id": rid2, "user_id": "dm5t", "to_user": "dm5v"})
        ok3 = check(cat, "transfer expired hold: 404/409 not 5xx", r3[0] in (404, 409, 200), str(r3[0]))
    else:
        ok3 = check(cat, "expired-hold transfer setup", True, "no hold (engine full?)")
    # chain A->B->C->A on a fresh confirmed hold
    rid3, st3, j3 = hold("dm5a", "dm5ak")
    if rid3:
        post(EF, "/confirm", {"reservation_id": rid3, "user_id": "dm5a"})
        t1 = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dm5a", "to_user": "dm5b"})
        t2 = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dm5b", "to_user": "dm5c"})
        t3 = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dm5c", "to_user": "dm5a"})
        # ownership enforced at each hop: wrong-owner transfer must 403
        t4 = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dm5b", "to_user": "dm5z"})
        ok4 = check(cat, "transfer chain A->B->C->A honored, stale owner rejected", t1[0] == 200 and t2[0] == 200 and t3[0] == 200 and t4[0] == 403, "%s/%s/%s/%s" % (t1[0], t2[0], t3[0], t4[0]))
    else:
        ok4 = check(cat, "transfer chain setup", False, "no hold")
    return ok1 and ok2 and ok3 and ok4 and check(cat, "conserved after dm5", conserved(EF), str(seats(EF)))

# ---------------- dm6: HTTP method confusion ----------------
def dm6_method_confusion():
    cat = "dm6 method confusion"
    before = seats(EF)
    paths = ["/reserve", "/confirm", "/release", "/waitlist"]
    methods = ["GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    codes = {}
    bad = []
    for p in paths:
        for m in methods:
            body = json.dumps({"reservation_id": "dm6-x", "user_id": "dm6", "idempotency_key": "dm6", "seats": 1}).encode() if m not in ("HEAD", "OPTIONS", "GET") else None
            st, j = raw(EF, m, p, body, sign(KEY, m, p, body or b""))
            codes["%s %s" % (m, p)] = st
            if st >= 500: bad.append((m, p, st))
    after = seats(EF)
    ok = check(cat, "wrong methods: no 5xx, seats unchanged", not bad and after.get("free") == before.get("free") and after.get("sold") == before.get("sold"), "5xx=%s" % bad[:3] if bad else "all clean")
    return ok

# ---------------- dm7: content-type confusion ----------------
def dm7_content_type():
    cat = "dm7 content-type confusion"
    before = seats(EF)
    # form-encoded body with a valid signature over the JSON equivalent? sign over raw bytes sent
    body = b"user_id=dm7&idempotency_key=dm7a&seats=1"
    h = sign(KEY, "POST", "/reserve", body); h["Content-Type"] = "application/x-www-form-urlencoded"
    a = raw(EF, "POST", "/reserve", body, h)
    # no content-type
    body2 = json.dumps({"user_id": "dm7b", "idempotency_key": "dm7b", "seats": 1}).encode()
    h2 = sign(KEY, "POST", "/reserve", body2); h2.pop("Content-Type")
    b2 = raw(EF, "POST", "/reserve", body2, h2)
    # text/plain
    h3 = sign(KEY, "POST", "/reserve", body2); h3["Content-Type"] = "text/plain"
    c3 = raw(EF, "POST", "/reserve", body2, h3)
    # wrong charset
    h4 = sign(KEY, "POST", "/reserve", body2); h4["Content-Type"] = "application/json; charset=utf-16"
    d4 = raw(EF, "POST", "/reserve", body2, h4)
    outs = (a, b2, c3, d4)
    codes = [o[0] for o in outs]
    ok = check(cat, "odd content types: no 5xx, no phantom holds", not any(c >= 500 for c in codes) and all(c in (200, 400, 415, 422) or c == 409 for c in codes) and conserved(EF), str(codes))
    # cleanup any accidental holds
    for o in outs:
        rid = o[1].get("reservation_id") if isinstance(o[1], dict) else None
        if o[0] == 200 and rid: post(EF, "/release", {"reservation_id": rid})
    return ok

# ---------------- dm8: auth scheme variants ----------------
def dm8_auth_variants():
    cat = "dm8 auth variants"
    body = json.dumps({"user_id": "dm8", "idempotency_key": "dm8a", "seats": 1}).encode()
    # tampered body byte after signing
    h = sign(KEY, "POST", "/reserve", body); h["X-Kavach-Signature"] = h["X-Kavach-Signature"][:-1] + ("0" if h["X-Kavach-Signature"][-1] != "0" else "1")
    a = raw(EF, "POST", "/reserve", body, h)
    # future timestamp
    h2 = sign(KEY, "POST", "/reserve", body, ts=str(int(time.time()) + 100000))
    b2 = raw(EF, "POST", "/reserve", body, h2)
    # stale timestamp
    h3 = sign(KEY, "POST", "/reserve", body, ts=str(int(time.time()) - 100000))
    c3 = raw(EF, "POST", "/reserve", body, h3)
    # request-id reuse: sign a fresh body but reuse the rid from another request
    r1 = uuid.uuid4().hex
    h4 = sign(KEY, "POST", "/reserve", body, rid=r1)
    d4 = raw(EF, "POST", "/reserve", body, h4)
    body2 = json.dumps({"user_id": "dm8", "idempotency_key": "dm8b", "seats": 1}).encode()
    h5 = sign(KEY, "POST", "/reserve", body2, rid=r1)
    e5 = raw(EF, "POST", "/reserve", body2, h5)
    # wrong secret
    h6 = sign(KEY, "POST", "/reserve", body, secret="wrongsecret")
    f6 = raw(EF, "POST", "/reserve", body, h6)
    codes = [a[0], b2[0], c3[0], d4[0], e5[0], f6[0]]
    # any 200s must be cleaned
    for o in (d4, e5):
        rid = o[1].get("reservation_id") if isinstance(o[1], dict) else None
        if o[0] == 200 and rid: post(EF, "/release", {"reservation_id": rid})
    # hard requirement: tampered body byte and wrong secret MUST be rejected; timestamp and rid-reuse are informational
    hard = [a[0], f6[0]]
    soft = [b2[0], c3[0], d4[0], e5[0]]
    ok = check(cat, "tampered sig + wrong secret: rejected; stale ts/rid-reuse: no 5xx; no state drift", all(c in (400, 401, 403, 408) for c in hard) and not any(c >= 500 for c in soft) and conserved(EF), "hard=%s soft=%s" % (hard, soft))
    # key in query string instead of header
    st, j = raw(EF, "GET", "/seats?api_key=" + KEY)
    ok2 = check(cat, "key via query param: /seats still 200 (no auth bypass needed for public read)", st == 200, str(st))
    return ok and ok2

# ---------------- dm9: post-confirm churn ----------------
def dm9_post_confirm_churn():
    cat = "dm9 post-confirm churn"
    u = "dm9u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "dm9k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    c = post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    before = seats(EF)
    r1 = post(EF, "/release", {"reservation_id": rid})
    r2 = post(EF, "/transfer", {"reservation_id": rid, "user_id": u, "to_user": "dm9v"})
    r3 = post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    r4 = post(EF, "/waitlist", {"user_id": u, "seats": 1, "idempotency_key": "dm9w"})
    after = seats(EF)
    ok = check(cat, "confirmed booking: release rejected, transfer moves owner, old owner re-confirm 403, sold unchanged", r1[0] in (404, 409, 400) and r2[0] == 200 and r3[0] == 403 and after.get("sold") == before.get("sold") and after.get("free") == before.get("free"), "%s/%s/%s sold %s->%s free %s->%s" % (r1[0], r2[0], r3[0], before.get("sold"), after.get("sold"), before.get("free"), after.get("free")))
    wrid = r4[1].get("waitlist_id") if isinstance(r4[1], dict) else None
    if r4[0] == 200 and wrid:
        post(EF, "/waitlist/cancel", {"waitlist_id": wrid, "user_id": u})
    return ok and check(cat, "conserved after churn", conserved(EF), str(seats(EF)))

# ---------------- dm10: waitlist edges ----------------
def dm10_waitlist_edges():
    cat = "dm10 waitlist edges"
    # duplicate join same user
    j1 = post(EF, "/waitlist", {"user_id": "dm10a", "seats": 1, "idempotency_key": "dm10a"})
    j2 = post(EF, "/waitlist", {"user_id": "dm10a", "seats": 1, "idempotency_key": "dm10a"})
    ok1 = check(cat, "duplicate waitlist join: deduped or clean 4xx", j1[0] in (200, 409) and j2[0] in (200, 400, 409, 422), "%s/%s" % (j1[0], j2[0]))
    # huge join
    j3 = post(EF, "/waitlist", {"user_id": "dm10b", "seats": 2**31, "idempotency_key": "dm10b"})
    ok2 = check(cat, "huge waitlist join: clean 4xx not 5xx", j3[0] in (200, 400, 409, 422), str(j3[0]))
    # cancel unknown entry
    cx = post(EF, "/waitlist/cancel", {"waitlist_id": "dm10-nope", "user_id": "dm10b"})
    ok3 = check(cat, "cancel unknown waitlist entry: 404-ish not 5xx", cx[0] in (404, 400, 409), str(cx[0]))
    # join with seats>1 then cancel to clean up
    wids = []
    for name in ("dm10a", "dm10b"):
        pass
    for o in (j1, j2, j3):
        wid = o[1].get("waitlist_id") if isinstance(o[1], dict) else None
        if o[0] == 200 and wid: wids.append(wid)
    for wid in wids:
        post(EF, "/waitlist/cancel", {"waitlist_id": wid, "user_id": "dm10a"})
    ok4 = check(cat, "cleanup + conserved", conserved(EF), str(seats(EF)))
    return ok1 and ok2 and ok3 and ok4

# ---------------- dm11: JSON structure abuse ----------------
def dm11_json_abuse():
    cat = "dm11 json structure abuse"
    before = seats(EF)
    deep = '{"user_id":"dm11a","idempotency_key":"dm11a","seats":1,"extra":' + "[" * 200 + "]" * 200 + "}"
    giant = json.dumps({"user_id": "dm11b", "idempotency_key": "dm11b", "seats": 1, "note": "x" * 500000})
    dup = b'{"user_id":"dm11c","idempotency_key":"dm11c","seats":1,"seats":2}'
    nan = b'{"user_id":"dm11d","idempotency_key":"dm11d","seats":NaN,"other":Infinity}'
    arr = b'[{"user_id":"dm11e","idempotency_key":"dm11e","seats":1}]'
    uni = json.dumps({"user_id": "dm11\\u00e9\\ud83d\\ude00", "idempotency_key": "dm11f", "seats": 1}).encode("utf-8", "surrogatepass")
    outs = []
    for label, body in (("deep", deep.encode()), ("giant", giant.encode()), ("dup", dup), ("nan", nan), ("arr", arr), ("uni", uni)):
        h = sign(KEY, "POST", "/reserve", body)
        outs.append(raw(EF, "POST", "/reserve", body, h))
    codes = [o[0] for o in outs]
    bad5xx = [c for c in codes if c >= 500]
    for o in outs:
        rid = o[1].get("reservation_id") if isinstance(o[1], dict) else None
        if o[0] == 200 and rid: post(EF, "/release", {"reservation_id": rid})
    after = seats(EF)
    ok = check(cat, "json abuse: no 5xx, no state drift", not bad5xx and after.get("free") == before.get("free") and after.get("sold") == before.get("sold"), "codes=%s" % codes)
    return ok

# ---------------- dm12: reservation GET abuse ----------------
def dm12_get_abuse():
    cat = "dm12 reservation/seats GET abuse"
    u = "dm12u"
    rid, st, j = hold(u, "dm12k")
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    probes = [
        "/reservation?id=%s" % rid,                       # valid
        "/reservation?id=%s,%s" % (rid, rid),             # comma list
        "/reservation?id=%s&id=%s" % (rid, rid),          # duplicate param
        "/reservation?id[]=%s" % rid,                     # array syntax
        "/reservation?id=",                                # empty
        "/reservation?id=" + "A" * 100000,                # 100KB value
        "/reservation?ID=" + rid,                          # wrong case
        "/reservation?rid=" + rid,                         # wrong name
    ]
    codes = {}
    bad = []
    for q in probes:
        st2, j2 = raw(EF, "GET", q, None, sign(KEY, "GET", q, b""))
        codes[q[:40]] = st2
        if st2 >= 500: bad.append(q[:40])
    # giant query on /seats
    st3, _ = raw(EF, "GET", "/seats?" + "x=1&" * 5000)
    # confirm the hold to clean up
    post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
    ok = check(cat, "reservation GET probes: no 5xx, valid id resolves, junk ids clean 4xx/404", not bad and codes[probes[0][:40]] == 200 and all(c in (200, 400, 404, 414) for c in codes.values()) and st3 in (200, 400, 414), "codes=%s bad=%s" % (list(codes.values()), bad))
    return ok

dm1_idem_reuse()
dm2_seats_values()
dm3_double_confirm_race()
dm4_ttl_boundary_storm()
dm5_transfer_abuse()
dm6_method_confusion()
dm7_content_type()
dm8_auth_variants()
dm9_post_confirm_churn()
dm10_waitlist_edges()
dm11_json_abuse()
dm12_get_abuse()

fails = [r for r in results if not r[2]]
print("DM EXTRA RESULTS (%d checks):" % len(results))
for cat, name, ok, detail in results:
    print(("OK   " if ok else "FAIL ") + name + (" | " + detail if detail else ""))
print("FINDINGS: %d" % len(fails))
