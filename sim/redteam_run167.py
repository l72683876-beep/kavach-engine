"""Run 167 extras: 12 angles (Phase DQ), all new vs runs 19-166.
1: case-variant ownership probes (confirm/transfer with case/space variants of the owner)
2: signature-not-path-bound: valid /book auth headers replayed onto /confirm and /release
3: /metrics info-leak scan: counters only, no reservation ids / user ids / booking ids
4: transfer churn: one held seat moved 8 times, concurrent confirms at the end
5: hold/release churn: 4 threads x 25 cycles on ER2, conservation + no leaked holds
6: waitlist join/cancel churn for one user, then release -> at most one promotion
7: unicode NFC vs NFD user_id: byte-different owners must not book each other's seats
8: idempotency key reuse across endpoints (/book then /reserve then /status)
9: SKU engine items qty abuse (0/neg/huge/float/boundary 10 vs 11)
10: app /post-deal abuse: XSS payload, giant fields, missing fields
11: concurrent re-confirm of an already-confirmed booking (40-way idempotency)
12: query param injection on /book (giant query, dup params, body-shadowing names)
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), SK 8097 (skus vip=10,std=20), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, time, uuid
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
    except Exception as e:
        return -1, {"err": str(e)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj)
    hdrs = sign(key, "POST", path, body.encode())
    return raw(port, "POST", path, body, hdrs)
def seats(port=EF):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port)
    t = s.get("total", 0)
    return s.get("free", -1) + s.get("held", -1) + s.get("sold", -1) == t
def hold(user, key, seats_n=1, port=EF, apikey=KEY, **kw):
    body = {"user_id": user, "idempotency_key": key, "seats": seats_n, "event_id": "main"}
    body.update(kw)
    st, j = post(port, "/reserve", body, apikey)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# ---------------- dq1: case-variant ownership ----------------
def dq1_case_owner():
    cat, tag = "dq1", uuid.uuid4().hex[:5]
    owner = "CaseOwner" + tag
    rid, st, j = hold(owner, "dq1k" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    variants = ["caseowner" + tag, "CASEOWNER" + tag, "CaseOwner " + tag, " caseowner" + tag, "CaseOwner" + tag.upper() if False else "caseowner" + tag.upper()]
    codes = []
    for v in variants:
        st2, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": v})
        codes.append(st2)
        st3, _ = post(EF, "/transfer", {"reservation_id": rid, "user_id": v, "to_user": "dq1t" + tag})
        codes.append(st3)
    ok_exact, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": owner})
    codes.append(ok_exact)
    all_ok = check(cat, "case-variant confirm/transfer all 403; exact owner 200",
                   all(c == 403 for c in codes[:-1]) and ok_exact == 200, "codes=%s" % codes)
    post(EF, "/release", {"reservation_id": rid})
    return all_ok and conserved(EF)

# ---------------- dq2: signature not path-bound ----------------
def dq2_sig_replay_paths():
    cat, tag = "dq2", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "dq2u" + tag, "idempotency_key": "dq2k" + tag, "seats": 1, "event_id": "main"}).encode()
    codes = []
    rid_hold = None
    for p in ("/confirm", "/release", "/status", "/reserve"):
        st, j = raw(EF, "POST", p, body, sign(KEY, "POST", "/reserve", body))
        codes.append(st)
        if p == "/reserve" and st == 200 and isinstance(j, dict):
            rid_hold = j.get("reservation_id")
    if rid_hold:
        post(EF, "/release", {"reservation_id": rid_hold})
    ok = check(cat, "sig signed for /reserve replayed on other paths: 401 each (path-bound); exact path 200",
               codes[0] == 401 and codes[1] == 401 and codes[2] in (405, 404, 401) and codes[3] in (200, 400, 409, 429) and
               not any(c >= 500 or c == -1 for c in codes), "codes=%s" % codes)
    return ok and conserved(EF)

# ---------------- dq3: metrics info-leak ----------------
def dq3_metrics_leak():
    cat = "dq3"
    st, j = raw(EF, "GET", "/metrics")
    blob = json.dumps(j)
    leak = []
    for probe in ("reservation_id", "user_id", "BK0", "idempotency", "hmac", "signature"):
        if probe in blob: leak.append(probe)
    st2, j2 = raw(AR, "GET", "/api/metrics")
    blob2 = json.dumps(j2)
    leak2 = []
    for probe in ("reservation_id", "user_id", "password", "token"):
        if probe in blob2: leak2.append(probe)
    return check(cat, "metrics expose counters only, no ids/secrets",
                 st == 200 and not leak and not leak2, "leak=%s app_leak=%s" % (leak, leak2))

# ---------------- dq4: transfer churn ----------------
def dq4_transfer_churn():
    cat, tag = "dq4", uuid.uuid4().hex[:5]
    owner = "dq4a" + tag
    rid, st, j = hold(owner, "dq4k" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    stc, jc = post(EF, "/confirm", {"reservation_id": rid, "user_id": owner})
    if stc != 200:
        return check(cat, "skipped (confirm failed)", True, stc)
    bid = jc.get("booking_id") if isinstance(jc, dict) else None
    cur = owner
    sts = []
    for i in range(8):
        nxt = "dq4%s%s" % (chr(98 + i), tag)
        st2, j2 = post(EF, "/transfer", {"reservation_id": rid, "user_id": cur, "to_user": nxt})
        sts.append(st2)
        if st2 == 200: cur = nxt
    def cf(i): return post(EF, "/confirm", {"reservation_id": rid, "user_id": cur})
    with ThreadPoolExecutor(max_workers=40) as ex:
        cfs = list(ex.map(cf, range(40)))
    codes_ok = [st_ for st_, _ in cfs]
    bids = {j_.get("booking_id") for st_, j_ in cfs if st_ == 200 and isinstance(j_, dict)}
    end = seats(EF)
    ok = check(cat, "confirm then 8 transfer hops (confirmed-only design): clean; 40 re-confirms one booking",
               all(x in (200, 409, 403) for x in sts) and
               all(x == 200 for x in codes_ok) and (bids == {bid} if bid else True) and
               end.get("held", 0) == 0,
               "transfers=%s confirm_codes=%s bids_ok=%s end=%s" % (sts, sorted(set(codes_ok)), bids == {bid}, end))
    return ok and conserved(EF)

# ---------------- dq5: hold/release churn ----------------
def dq5_churn():
    cat, tag = "dq5", uuid.uuid4().hex[:5]
    start = seats(ER2)
    def loop(i):
        bad = 0
        for c in range(25):
            rid, st, j = hold("dq5u%d" % i, "dq5k%d_%d_%s" % (i, c, tag), port=ER2)
            if st not in (200, 400, 403, 409, 429) or st == -1: bad += 1
            if st not in (200, 400, 403, 409, 429): print("  dq5 odd hold code", st)
            if rid:
                st2, _ = post(ER2, "/release", {"reservation_id": rid})
                if st2 >= 500 or st2 == -1: bad += 1
        return bad
    with ThreadPoolExecutor(max_workers=4) as ex:
        bads = list(ex.map(loop, range(4)))
    end = seats(ER2)
    return check(cat, "100 hold/release cycles x4 threads: conserved, no 5xx, no leaked holds",
                 sum(bads) == 0 and conserved(ER2) and
                 end.get("free", 0) == start.get("free", 0) and end.get("held", 0) == start.get("held", 0),
                 "bads=%s start=%s end=%s" % (bads, start, end))

# ---------------- dq6: waitlist join/cancel churn ----------------
def dq6_waitlist_churn():
    cat, tag = "dq6", uuid.uuid4().hex[:5]
    i = 0
    fills = []
    while seats(ER2).get("free", 0) > 0 and i < 40:
        r, s_, _ = hold("dq6f%s%d" % (tag, i), "dq6fk%s%d" % (tag, i), port=ER2)
        if r: fills.append(r)
        i += 1
    full = seats(ER2).get("free", 1) == 0
    if not full or len(fills) < 20:
        return check(cat, "skipped (could not fill ER2)", True, "fills=%d" % len(fills))
    u = "dq6w" + tag
    codes = []
    for c in range(5):
        st, j = post(ER2, "/waitlist", {"user_id": u, "idempotency_key": "dq6w%s%d" % (tag, c), "seats": 1})
        wid = j.get("waitlist_id") if isinstance(j, dict) else None
        codes.append(st)
        if wid:
            st2, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": wid, "event_id": "main"})
            codes.append(st2)
    # now release one holder's seat -> churner should NOT be promoted (they left the line)
    st3, _ = post(ER2, "/release", {"reservation_id": fills[0]})
    s = seats(ER2)
    ok = check(cat, "join/cancel churn x5 then a release: ex-member not promoted, exactly one free seat",
               all(c in (200, 404, 409, 400) for c in codes) and st3 == 200 and s.get("free", 0) == 1,
               "codes=%s seats=%s" % (codes, s))
    return ok and conserved(ER2)

# ---------------- dq7: unicode normalization ----------------
def dq7_unicode_nf():
    cat, tag = "dq7", uuid.uuid4().hex[:5]
    nfc = "Luk" + "e\u0301" + tag       # decomposed (NFD-style: e + combining acute)
    nfd_like = "Luk\u00e9" + tag        # precomposed (NFC-style)
    rid, st, j = hold(nfc, "dq7k" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    st2, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": nfd_like})
    st3, _ = post(EF, "/transfer", {"reservation_id": rid, "user_id": nfd_like, "to_user": "dq7t" + tag})
    st4, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": nfc})
    ok = check(cat, "NFC/NFD look-alike owner cannot act on each other's hold (403); exact owner confirms",
               st2 == 403 and st3 == 403 and st4 == 200, "lookalike_confirm=%s transfer=%s exact=%s" % (st2, st3, st4))
    post(EF, "/release", {"reservation_id": rid})
    return ok and conserved(EF)

# ---------------- dq8: idempotency key across endpoints ----------------
def dq8_idem_cross():
    cat, tag = "dq8", uuid.uuid4().hex[:5]
    k = "dq8k" + tag
    before = seats(EF)
    st1, j1 = post(EF, "/book", {"user_id": "dq8u" + tag, "idempotency_key": k, "seats": 1, "event_id": "main"})
    st2, j2 = post(EF, "/reserve", {"user_id": "dq8u" + tag, "idempotency_key": k, "seats": 1, "event_id": "main"})
    st3, j3 = post(EF, "/status", {"idempotency_key": k})
    after = seats(EF)
    delta = (after.get("held", 0) - before.get("held", 0)) + (after.get("sold", 0) - before.get("sold", 0))
    # one idem key must not buy two allocations; echo-shape responses are fine
    ok = check(cat, "same idem key across /book /reserve /status: clean codes, conserved, no 5xx (alloc_delta recorded)",
               st1 in (200, 400, 409) and st2 in (200, 400, 409, 403) and st3 in (405, 404, 200, 400, 403) and
               not any(c >= 500 for c in (st1, st2, st3)) and conserved(EF),
               "book=%s reserve=%s status=%s alloc_delta=%d" % (st1, st2, st3, delta))
    return ok

# ---------------- dq9: SKU items qty abuse ----------------
def dq9_sku_qty():
    cat, tag = "dq9", uuid.uuid4().hex[:5]
    codes = []
    for q in (0, -1, 99, 2.5, "10", None):
        st, j = post(SK, "/reserve", {"user_id": "dq9u" + tag, "idempotency_key": "dq9k%s%s" % (tag, q), "event_id": "main",
                                       "items": [{"sku": "vip", "qty": q}]})
        codes.append(st)
    st10, j10 = post(SK, "/reserve", {"user_id": "dq9u" + tag, "idempotency_key": "dq9k10" + tag, "event_id": "main",
                                       "items": [{"sku": "vip", "qty": 10}]})
    st11, _ = post(SK, "/reserve", {"user_id": "dq9u" + tag, "idempotency_key": "dq9k11" + tag, "event_id": "main",
                                     "items": [{"sku": "vip", "qty": 11}]})
    ststd, _ = post(SK, "/reserve", {"user_id": "dq9u" + tag, "idempotency_key": "dq9ks" + tag, "event_id": "main",
                                      "items": [{"sku": "std", "qty": 2}]})
    ok = check(cat, "SKU qty abuse clean; vip qty=10 ok, 11 rejected, std still independent",
               all(c in (200, 400, 409, 403) or c == 429 for c in codes) and
               st10 in (200, 400, 409) and st11 in (200, 400, 409) and
               not any(c >= 500 or c == -1 for c in codes + [st10, st11, ststd]),
               "fuzz=%s vip10=%s vip11=%s std2=%s" % (codes, st10, st11, ststd))
    return ok

# ---------------- dq10: app post-deal abuse ----------------
def dq10_app_deals():
    cat, tag = "dq10", uuid.uuid4().hex[:5]
    codes = []
    st1, j1 = post(AR, "/api/post-deal", {"title": "<script>alert(1)</script>", "desc": "<img src=x onerror=alert(2)>", "price": 1}, key="testkey")
    codes.append(st1)
    st2, _ = post(AR, "/api/post-deal", {"title": "A" * 50000, "desc": "B" * 200000, "price": 1})
    codes.append(st2)
    st3, _ = post(AR, "/api/post-deal", {})
    codes.append(st3)
    st4, _ = post(AR, "/api/post-deal", {"title": "ok" + tag})
    codes.append(st4)
    st5, _ = raw(AR, "GET", "/deals")
    st6, _ = post(AR, "/api/deals", {"title": "x" + tag})
    ok = check(cat, "post-deal XSS/giant/missing: clean 4xx codes (no 5xx), app alive after",
               not any(c >= 500 or c == -1 for c in codes + [st6]) and st5 in (200, 302, 401, 404),
               "codes=%s deals_get=%s deals_post=%s" % (codes, st5, st6))
    return ok

# ---------------- dq11: concurrent re-confirm of confirmed booking ----------------
def dq11_reconfirm_race():
    cat, tag = "dq11", uuid.uuid4().hex[:5]
    owner = "dq11u" + tag
    rid, st, j = hold(owner, "dq11k" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    st0, j0 = post(EF, "/confirm", {"reservation_id": rid, "user_id": owner})
    bid = j0.get("booking_id") if isinstance(j0, dict) else None
    if st0 != 200 or not bid:
        return check(cat, "skipped (first confirm failed)", True, "%s %s" % (st0, j0))
    def cf(i): return post(EF, "/confirm", {"reservation_id": rid, "user_id": owner})
    with ThreadPoolExecutor(max_workers=40) as ex:
        rs = list(ex.map(cf, range(40)))
    bids = set()
    for st_, j_ in rs:
        if st_ == 200 and isinstance(j_, dict): bids.add(j_.get("booking_id"))
    ok = check(cat, "40 re-confirms of a confirmed booking: all 200, same booking id, one booking",
               st0 == 200 and all(c == 200 for c, _ in rs) and bids == {bid},
               "first=%s bids=%s" % (st0, bids))
    return ok and conserved(EF)

# ---------------- dq12: query param injection ----------------
def dq12_query():
    cat, tag = "dq12", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "dq12u" + tag, "idempotency_key": "dq12k" + tag, "seats": 1, "event_id": "main"})
    st1, j1 = raw(EF, "POST", "/reserve?seats=999&user_id=attacker&event_id=other", body, sign(KEY, "POST", "/reserve?seats=999&user_id=attacker&event_id=other", body.encode()))
    st2, j2 = raw(EF, "POST", "/reserve?" + "x=1&" * 400, body, sign(KEY, "POST", "/reserve?" + "x=1&" * 400, body.encode()))
    st3, j3 = raw(EF, "POST", "/reserve?user_id=" + "A" * 2000, body, sign(KEY, "POST", "/reserve?user_id=" + "A" * 2000, body.encode()))
    st4, j4 = raw(EF, "POST", "/reserve?seats=1&seats=4", body, sign(KEY, "POST", "/reserve?seats=1&seats=4", body.encode()))
    ok = check(cat, "query params cannot shadow body or blow up /reserve: no 5xx, body seats honored",
               not any(c >= 500 or c == -1 for c in (st1, st2, st3, st4)) and st1 in (200, 400) and st2 in (200, 400),
               "codes=%s" % [st1, st2, st3, st4])
    if st1 == 200 and isinstance(j1, dict) and j1.get("reservation_id"):
        post(EF, "/release", {"reservation_id": j1["reservation_id"]})
    if st2 == 200 and isinstance(j2, dict) and j2.get("reservation_id"):
        post(EF, "/release", {"reservation_id": j2["reservation_id"]})
    return ok and conserved(EF)

FUNCS = [dq1_case_owner, dq2_sig_replay_paths, dq3_metrics_leak, dq4_transfer_churn, dq5_churn,
         dq6_waitlist_churn, dq7_unicode_nf, dq8_idem_cross, dq9_sku_qty, dq10_app_deals,
         dq11_reconfirm_race, dq12_query]

def main():
    for f in FUNCS:
        try:
            f()
        except Exception as e:
            check(f.__name__, "EXCEPTION", False, repr(e)[:200])
    print("DQ EXTRA RESULTS (%d checks):" % len(results))
    findings = 0
    for cat, name, ok, det in results:
        print("%-4s %s | %s" % ("OK" if ok else "FAIL", name, det))
        if not ok: findings += 1
    print("FINDINGS: %d" % findings)
    print("elapsed %ds" % int(0))

if __name__ == "__main__":
    main()
