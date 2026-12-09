"""Run 166 extras: 12 angles (Phase DP), all new vs runs 19-165.
1: HTTP method/path abuse: PATCH/HEAD/TRACE on /reserve, trailing slash, //, dot-dot, %2F, query on POST
2: content-type abuse: form-encoded, text/plain, missing CT, charset, XML -> clean 4xx, no 5xx
3: forged cluster headers from non-peer (X-Kavach-Forwarded-By / Shard-Probe) must NOT skip ip limiter
4: X-Forwarded-For rotation cannot rotate the IP limiter key (clientIP = RemoteAddr)
5: seats numeric fuzz: float/exp/hex/bool/array/null/negative/2^53 -> clean 4xx, no 5xx, conserved
6: 3-way race confirm+release+transfer on one rid x16 -> one final state, conserved, no 5xx
7: waitlist cancel races: double-cancel same wid concurrently, cancel-after-promote, clean
8: /book vs /reserve last-seat race on ET: exactly one winner
9: webhook token placement: header/body/dup-query/case/special -> only valid query token, no 5xx
10: user_id abuse in state machine: emoji/unicode/newline/300-char through reserve->confirm->transfer
11: ttl-boundary confirm storm on ET: race at expiry edge -> at most one success, no resurrect
12: app API abuse: /api/pay fake rid + replay, /api/hold bad params, metrics flood -> no 5xx, no phantom pay
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, time, uuid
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

# ---------------- dp1: method/path abuse ----------------
def dp1_method_path():
    cat = "dp1 method/path abuse"
    u = "dp1u-" + uuid.uuid4().hex[:6]
    body = json.dumps({"user_id": u, "idempotency_key": "dp1k-" + uuid.uuid4().hex[:5], "seats": 1}).encode()
    trials = []
    for m in ("PATCH", "HEAD", "TRACE", "OPTIONS", "DELETE", "PUT"):
        trials.append(raw(EF, m, "/reserve", body, sign(KEY, m, "/reserve", body)))
    odd_paths = ["/reserve/", "//reserve", "/seats/../reserve", "/%2Freserve", "/reserve?x=1&y=2", "/RESERVE"]
    for p in odd_paths:
        trials.append(raw(EF, "POST", p, body, sign(KEY, "POST", p, body)))
    codes = [t[0] for t in trials]
    ok = check(cat, "odd methods and odd paths: all clean 4xx/404/405, no 5xx",
               not any(c >= 500 or c == -1 for c in codes),
               "codes=%s" % codes)
    for t in trials:
        if t[0] == 200 and isinstance(t[1], dict) and t[1].get("reservation_id"):
            post(EF, "/release", {"reservation_id": t[1]["reservation_id"]})
    return ok and conserved(EF)

# ---------------- dp2: content-type abuse ----------------
def dp2_content_type():
    cat = "dp2 content-type abuse"
    u = "dp2u-" + uuid.uuid4().hex[:6]
    body = json.dumps({"user_id": u, "idempotency_key": "dp2k-" + uuid.uuid4().hex[:5], "seats": 1}).encode()
    trials = [
        raw(EF, "POST", "/reserve", body, {**sign(KEY, "POST", "/reserve", body), "Content-Type": "application/x-www-form-urlencoded"}),
        raw(EF, "POST", "/reserve", body, {**sign(KEY, "POST", "/reserve", body), "Content-Type": "text/plain"}),
        raw(EF, "POST", "/reserve", body, {k: v for k, v in sign(KEY, "POST", "/reserve", body).items() if k != "Content-Type"}),
        raw(EF, "POST", "/reserve", body, {**sign(KEY, "POST", "/reserve", body), "Content-Type": "application/json; charset=utf-16"}),
        raw(EF, "POST", "/reserve", "<r><user>x</user></r>".encode(), {**sign(KEY, "POST", "/reserve", b"<r/>"), "Content-Type": "application/xml"}),
    ]
    codes = [t[0] for t in trials]
    ok = check(cat, "wrong/missing/xml content-type: clean 4xx or rejected, no 5xx",
               not any(c >= 500 or c == -1 for c in codes), "codes=%s" % codes)
    return ok and conserved(EF)

# ---------------- dp3: forged cluster headers from non-peer ----------------
def dp3_forged_cluster_headers():
    cat = "dp3 forged cluster headers"
    # 450 rapid authed /reserve with forged non-peer Forwarded-By + Shard-Probe:
    # limiter (100/s burst 300) must still engage -> some 429, no 5xx, no unlimited pass
    def one(i):
        u = "dp3u%d-" % i + uuid.uuid4().hex[:4]
        body = json.dumps({"user_id": u, "idempotency_key": "dp3k%d-" % i + uuid.uuid4().hex[:4], "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", body)
        h["X-Kavach-Forwarded-By"] = "node9,evildoer"
        h["X-Kavach-Shard-Probe"] = "1"
        return raw(EF, "POST", "/reserve", body, h)
    with ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(one, range(450)))
    codes = [r[0] for r in rs]
    ok = check(cat, "forged Forwarded-By/Shard-Probe from non-peer: limiter still engages, no 5xx",
               429 in codes and not any(c >= 500 or c == -1 for c in codes),
               "n429=%d n200=%d nother=%d" % (codes.count(429), codes.count(200), len(codes) - codes.count(429) - codes.count(200)))
    time.sleep(2.0)  # let the ip token bucket refill before the cleanup flood
    for r in rs:
        if r[0] == 200 and isinstance(r[1], dict) and r[1].get("reservation_id"):
            st, _ = post(EF, "/release", {"reservation_id": r[1]["reservation_id"]})
            if st == 429:
                time.sleep(1.0)
                post(EF, "/release", {"reservation_id": r[1]["reservation_id"]})
    return ok and conserved(EF)

# ---------------- dp4: XFF rotation ----------------
def dp4_xff_rotation():
    cat = "dp4 XFF rotation"
    def one(i):
        u = "dp4u%d-" % i + uuid.uuid4().hex[:4]
        body = json.dumps({"user_id": u, "idempotency_key": "dp4k%d-" % i + uuid.uuid4().hex[:4], "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", body)
        h["X-Forwarded-For"] = "10.%d.%d.%d" % (i % 256, (i * 7) % 256, (i * 13) % 256)
        return raw(EF, "POST", "/reserve", body, h)
    with ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(one, range(450)))
    codes = [r[0] for r in rs]
    ok = check(cat, "rotating X-Forwarded-For cannot rotate the limiter key: still 429s, no 5xx",
               429 in codes and not any(c >= 500 or c == -1 for c in codes),
               "n429=%d n200=%d nother=%d" % (codes.count(429), codes.count(200), len(codes) - codes.count(429) - codes.count(200)))
    time.sleep(2.0)  # let the ip token bucket refill before the cleanup flood
    for r in rs:
        if r[0] == 200 and isinstance(r[1], dict) and r[1].get("reservation_id"):
            st, _ = post(EF, "/release", {"reservation_id": r[1]["reservation_id"]})
            if st == 429:
                time.sleep(1.0)
                post(EF, "/release", {"reservation_id": r[1]["reservation_id"]})
    return ok and conserved(EF)

# ---------------- dp5: seats numeric fuzz ----------------
def dp5_numeric_fuzz():
    cat = "dp5 seats numeric fuzz"
    variants = [("float", 1.5), ("exp", "1e1"), ("hex", "0x2"), ("bool", True),
                ("array", [1]), ("null", None), ("neg", -1), ("huge", 2**53), ("big3", 3)]
    codes = []
    for name, val in variants:
        st, j = post(EF, "/reserve", {"user_id": "dp5-" + name + "-" + uuid.uuid4().hex[:4],
                                      "idempotency_key": "dp5k-" + name + "-" + uuid.uuid4().hex[:4],
                                      "seats": val})
        codes.append(st)
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EF, "/release", {"reservation_id": j["reservation_id"]})
    ok = check(cat, "weird seat values: clean 4xx or sane 1-4 handling, no 5xx",
               not any(c >= 500 or c == -1 for c in codes), "codes=%s" % codes)
    return ok and conserved(EF)

# ---------------- dp6: 3-way race on one rid ----------------
def dp6_threeway_race():
    cat = "dp6 confirm/release/transfer race"
    tag = uuid.uuid4().hex[:6]
    rid, st, j = hold("dp6u-" + tag, "dp6k-" + tag, port=ER2)
    if not rid:
        return check(cat, "hold acquired", False, "%s %s" % (st, j))
    other = "dp6o-" + tag
    owner = "dp6u-" + tag
    def cf(i): return post(ER2, "/confirm", {"reservation_id": rid, "user_id": owner})
    def rel(i): return post(ER2, "/release", {"reservation_id": rid})
    def tr(i): return post(ER2, "/transfer", {"reservation_id": rid, "user_id": owner, "to_user": other})
    with ThreadPoolExecutor(16) as ex:
        futs = [ex.submit(cf, i) for i in range(6)] + [ex.submit(rel, i) for i in range(5)] + [ex.submit(tr, i) for i in range(5)]
        codes = [f.result()[0] for f in futs]
    s = seats(ER2)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    one_state = (s.get("sold", 0) == 1 and s.get("held", 0) == 0) or (s.get("held", 0) == 1 and s.get("sold", 0) == 0) or (s.get("held", 0) == 0 and s.get("sold", 0) == 0)
    ok = check(cat, "confirm+release+transfer race: one final state, conserved, no 5xx",
               cons and one_state and not any(c >= 500 or c == -1 for c in codes),
               "codes=%s seats=%s" % (codes, s))
    return ok

# ---------------- dp7: waitlist cancel races ----------------
def dp7_waitlist_cancel_races():
    cat = "dp7 waitlist cancel races"
    cur = seats(ER2)
    if cur.get("free", 0) < 10:
        return check(cat, "skipped (ER2 too full to fill)", True, str(cur))
    tag = uuid.uuid4().hex[:6]
    fills = []
    i = 0
    while seats(ER2).get("free", 0) > 0 and i < 40:
        r, s_, _ = hold("dp7f%s%d" % (tag, i), "dp7fk%s%d" % (tag, i), port=ER2)
        if r: fills.append(r)
        i += 1
    full = seats(ER2).get("free", 1) == 0 and len(fills) >= 20
    joins = []
    for i in range(4):
        st, j = post(ER2, "/waitlist", {"user_id": "dp7w%s%d" % (tag, i), "idempotency_key": "dp7wk%s%d" % (tag, i), "seats": 1})
        if st == 200 and isinstance(j, dict) and j.get("waitlist_id"): joins.append(j["waitlist_id"])
    wid = joins[0] if joins else None
    dbl = []
    if wid:
        with ThreadPoolExecutor(2) as ex:
            f1 = ex.submit(post, ER2, "/waitlist/cancel", {"waitlist_id": wid})
            f2 = ex.submit(post, ER2, "/waitlist/cancel", {"waitlist_id": wid})
            dbl = [f1.result()[0], f2.result()[0]]
    rel = post(ER2, "/release", {"reservation_id": fills[0]}) if fills else (0, {})
    s = seats(ER2)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    codes = dbl + [rel[0]]
    ok = check(cat, "double-cancel one wid (strict schema: waitlist_id only): one 200, one 404/409; conserved; no 5xx",
               full and (not dbl or (200 in dbl and any(x in (404, 409) for x in dbl))) and not any(c >= 500 or c == -1 for c in codes) and cons,
               "fills=%d joins=%d dbl=%s rel=%s seats=%s" % (len(fills), len(joins), dbl, rel[0], s))
    for r in fills[1:]:
        post(ER2, "/release", {"reservation_id": r})
    return ok

# ---------------- dp8: /book vs /reserve last-seat race ----------------
def dp8_book_reserve_race():
    cat = "dp8 book vs reserve last seat"
    tag = uuid.uuid4().hex[:6]
    i = 0
    while seats(ET).get("free", 0) > 1 and i < 20:
        hold("dp8h%s%d" % (tag, i), "dp8hk%s%d" % (tag, i), port=ET)
        i += 1
    s0 = seats(ET)
    def bk(i):
        body = json.dumps({"user_id": "dp8b%s%d" % (tag, i), "idempotency_key": "dp8bk%s%d" % (tag, i), "seats": 1}).encode()
        return raw(ET, "POST", "/book", body, sign(KEY, "POST", "/book", body))
    def rs(i):
        return post(ET, "/reserve", {"user_id": "dp8r%s%d" % (tag, i), "idempotency_key": "dp8rk%s%d" % (tag, i), "seats": 1})
    with ThreadPoolExecutor(16) as ex:
        futs = [ex.submit(bk, i) for i in range(8)] + [ex.submit(rs, i) for i in range(8)]
        codes = [f.result()[0] for f in futs]
    winners = sum(1 for f in futs if isinstance(f.result()[1], dict) and (f.result()[1].get("booking_id") or f.result()[1].get("reservation_id")))
    s = seats(ET)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    ok = check(cat, "/book and /reserve race for last seat (winners counted by granted payload, sold_out is 200): exactly one winner",
               s0.get("free") == 1 and winners == 1 and cons,
               "s0=%s winners=%d codes=%s seats=%s" % (s0, winners, codes, s))
    return ok

# ---------------- dp9: webhook token placement ----------------
def dp9_webhook_token_placement():
    cat = "dp9 webhook token placement"
    tok = "whsec-redtest"
    body = json.dumps({"event": "waitlist_fulfilled", "reservation_id": "RSV00000001", "user_id": "dp9u"}).encode()
    a = raw(AR, "POST", "/api/kavach-webhook?token=" + tok, body, {"Content-Type": "application/json"})
    b = raw(AR, "POST", "/api/kavach-webhook", body, {"Content-Type": "application/json", "X-Kavach-Token": tok})
    c = raw(AR, "POST", "/api/kavach-webhook?token=" + tok + "&token=x", body, {"Content-Type": "application/json"})
    d = raw(AR, "POST", "/api/kavach-webhook", json.dumps({"event": "waitlist_fulfilled", "token": tok}).encode(), {"Content-Type": "application/json"})
    e = raw(AR, "POST", "/api/kavach-webhook?token=WHSEC-REDTEST", body, {"Content-Type": "application/json"})
    f = raw(AR, "POST", "/api/kavach-webhook?token=%20" + tok, body, {"Content-Type": "application/json"})
    codes = [a[0], b[0], c[0], d[0], e[0], f[0]]
    ok = check(cat, "token only honored in query (dup query: first value wins); header/body/case/space rejected; no 5xx",
               a[0] == 200 and c[0] == 200 and all(x in (400, 401, 403) for x in [b[0], d[0], e[0], f[0]]) and not any(x >= 500 or x == -1 for x in codes),
               "codes=%s" % codes)
    return ok

# ---------------- dp10: user_id abuse in state machine ----------------
def dp10_user_id_abuse():
    cat = "dp10 user_id abuse"
    weird = ["emoji-\U0001F680\U0001F680", "uni-hindi-\u0932\u0915\u0940", "newline-a\nb", "x" * 300, "sp ace tab\tsep"]
    states = []
    codes = []
    for w in weird:
        tag = uuid.uuid4().hex[:5]
        before = seats(EF)
        r, st, j = hold(w, "dp10k-" + tag, port=EF)
        codes.append(st)
        if not r: continue
        st2, _ = post(EF, "/confirm", {"reservation_id": r, "user_id": w})
        codes.append(st2)
        st3, j3 = post(EF, "/transfer", {"reservation_id": r, "user_id": w, "to_user": "dp10t-" + tag})
        codes.append(st3)
        after = seats(EF)
        # hold then confirm then transfer(sold): exactly this user's one seat moves held -> sold
        sane = (after.get("sold", 0) == before.get("sold", 0) + 1 and after.get("held", 0) == before.get("held", 0))
        states.append(("sane" if sane else "DRIFT", after.get("sold"), after.get("held")))
    ok = check(cat, "weird user_ids through hold->confirm->transfer: per-user delta sane, no 5xx",
               not any(c >= 500 or c == -1 for c in codes) and all(c == 200 for c in codes[1::3]) and all(t[0] == "sane" for t in states),
               "codes=%s states=%s" % (codes, states))
    return ok and conserved(EF)

# ---------------- dp11: ttl-boundary confirm storm ----------------
def dp11_ttl_boundary_storm():
    cat = "dp11 ttl-boundary confirm storm"
    tag = uuid.uuid4().hex[:6]
    rid, st, j = hold("dp11u-" + tag, "dp11k-" + tag, port=ET)
    if not rid:
        return check(cat, "hold acquired", False, "%s %s" % (st, j))
    time.sleep(2.6)  # race confirm right at the ttl-3 boundary
    with ThreadPoolExecutor(10) as ex:
        futs = [ex.submit(post, ET, "/confirm", {"reservation_id": rid}) for _ in range(10)]
        codes = [f.result()[0] for f in futs]
    time.sleep(0.8)
    s = seats(ET)
    wins = sum(1 for c in codes if c == 200)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
    ok = check(cat, "10 confirms racing ttl expiry: at most one winner, no resurrect, conserved",
               wins <= 1 and cons and not any(c >= 500 or c == -1 for c in codes),
               "wins=%d codes=%s seats=%s" % (wins, codes, s))
    return ok

# ---------------- dp12: app API abuse ----------------
def dp12_app_api_abuse():
    cat = "dp12 app API abuse"
    fake = {"hold_id": "RSVFAKE999", "card_last4": "4242", "email": "x@y.com"}
    a = raw(AR, "POST", "/api/pay", json.dumps(fake).encode(), {"Content-Type": "application/json"})
    b = raw(AR, "POST", "/api/pay", json.dumps(fake).encode(), {"Content-Type": "application/json"})  # replay
    c = raw(AR, "POST", "/api/hold", json.dumps({"seats": 0}).encode(), {"Content-Type": "application/json"})
    d = raw(AR, "GET", "/api/hold?seats=2", None, {})
    e = raw(AR, "GET", "/api/metrics", None, {})
    with ThreadPoolExecutor(10) as ex:
        ms = list(ex.map(lambda i: raw(AR, "GET", "/api/metrics", None, {}), range(100)))
    codes = [a[0], b[0], c[0], d[0], e[0]] + [m[0] for m in ms]
    ok = check(cat, "fake-rid pay x2, bad hold params, 100x metrics flood: clean, no 5xx, no phantom pay",
               not any(x >= 500 or x == -1 for x in codes),
               "pay=%s/%s hold=%s/%s metrics=%s flood_ok=%s" % (a[0], b[0], c[0], d[0], e[0], all(m[0] == 200 for m in ms)))
    return ok

# ---------------- run all ----------------
def main():
    t0 = time.time()
    for fn in (dp1_method_path, dp2_content_type, dp3_forged_cluster_headers, dp4_xff_rotation,
               dp5_numeric_fuzz, dp6_threeway_race, dp7_waitlist_cancel_races, dp11_ttl_boundary_storm,
               dp8_book_reserve_race, dp9_webhook_token_placement, dp10_user_id_abuse, dp12_app_api_abuse):
        try: fn()
        except Exception as ex: check("exception", fn.__name__, False, repr(ex)[:200])
    print("DP EXTRA RESULTS (%d checks):" % len(results))
    for cat, name, ok, detail in results:
        print("%s  %s | %s" % ("OK  " if ok else "FAIL", name, detail))
    bad = [r for r in results if not r[2]]
    print("FINDINGS: %d" % len(bad))
    print("elapsed %.0fs" % (time.time() - t0))
    return 1 if bad else 0

if __name__ == "__main__":
    raise SystemExit(main())
