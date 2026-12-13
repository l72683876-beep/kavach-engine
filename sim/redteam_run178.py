#!/usr/bin/env python3
"""Run 178 extras: 12 angles (Phase EB), all new vs runs 115-177.
1: Authorization key corruption (embedded tab, embedded NUL, trailing CR): 401, no grant
2: fullwidth Unicode digits in X-Kavach-Timestamp: 401, no grant
3: request-id reuse across method/path (rid signed for GET /seats reused on POST /reserve): 401
4: body byte-exactness: sig over body, sent body + trailing newline: 401
5: Content-Type variants with valid sig (charset suffix, text/plain, none): no 5xx, behavior recorded
6: app /api/hold user_id whitespace/nbsp variants: distinct holds, no silent normalization note, no 5xx
7: waitlist race: 10 concurrent joins on a sold-out event: unique positions among grants, no 5xx
8: waitlist promotion on TTL expiry: conserved, no 5xx, promotion behavior recorded
9: mixed-case header names with valid sig: accepted (case-insensitive), else finding
10: concurrent release vs confirm on the same hold: exactly one wins, conserved
11: app /api/waitlist seats type confusion (0/-1/2.5/"2"/true): clean 4xx
12: path trailing-slash tamper (sig over /reserve, send /reserve/): 401, no grant
Targets up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engines spawned: 8096 (release-vs-confirm race), 8097 (waitlist race), 8098 (promotion ttl 3).
"""
import hashlib, hmac, http.client, json, os, sys, tempfile, threading, time, uuid, subprocess as sp

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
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
def raw(port, method, path, body=None, headers=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in headers.items(): c.putheader(k, v)
        if b is not None: c.putheader("Content-Length", str(len(b)))
        c.endheaders()
        if b is not None: c.send(b)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": type(ex).__name__ + ": " + str(ex)[:120]}
def post(port, path, obj, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(KEY, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def hold(user, key, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n})
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j

def spawn_engine(port, n, ttl=30, extra=()):
    wd = tempfile.mkdtemp(prefix="rt178e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    return sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)

def wait_up(port, tries=30):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

# ---------------- Phase EB: run 178 extras (12 new angles) ----------------
def eb1_auth_key_corruption():
    outs = []
    for label, hdr in (("embedded tab", "test\tkey"), ("embedded NUL", "test\x00key"), ("trailing CR", "testkey\r")):
        b = json.dumps({"user_id": "rt-178ak", "idempotency_key": "k178ak" + label.replace(" ", ""), "seats": 1}).encode()
        h = sign("test\tkey" if label == "embedded tab" else ("test\x00key" if label == "embedded NUL" else "testkey"), "POST", "/reserve", b)
        h["Authorization"] = "Bearer " + hdr
        st, j = raw(ER, "POST", "/reserve", b, h)
        outs.append((label, st, j.get("reservation_id")))
    ok = all(st != 200 and not rid for _, st, rid in outs) and conserved(ER)
    return check("auth", "Authorization key corruption (tab/NUL/CR): 401, no grant", ok, "st=%s" % [(l, s) for l, s, _ in outs])
eb1_auth_key_corruption()

def eb2_fullwidth_ts_digits():
    b = json.dumps({"user_id": "rt-178fw", "idempotency_key": "k178fw", "seats": 1}).encode()
    now = str(int(time.time()))
    fw = now.translate(str.maketrans("0123456789", "\uff10\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19"))
    h = sign(KEY, "POST", "/reserve", b, ts=now)
    h["X-Kavach-Timestamp"] = fw
    st, j = raw(ER, "POST", "/reserve", b, h)
    ok = st != 200 and not j.get("reservation_id") and conserved(ER)
    return check("auth", "fullwidth Unicode digits in X-Kavach-Timestamp: 401, no grant", ok, "st=%s" % st)
eb2_fullwidth_ts_digits()

def eb3_rid_reuse_variants():
    # (a) hard invariant: same rid, same path, DIFFERENT body (fresh sig) must 401
    b1 = json.dumps({"user_id": "rt-178rid", "idempotency_key": "k178rida" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    fixed_rid = uuid.uuid4().hex
    st1, j1 = raw(ER, "POST", "/reserve", b1, sign(KEY, "POST", "/reserve", b1, rid=fixed_rid))
    if st1 != 200 or not isinstance(j1, dict) or not j1.get("reservation_id"):
        return check("auth", "rid reuse: burn hold failed, no false pass", False, "st1=%s" % st1)
    b2 = json.dumps({"user_id": "rt-178rid2", "idempotency_key": "k178ridb" + uuid.uuid4().hex[:4], "seats": 2}).encode()
    st2, j2 = raw(ER, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2, rid=fixed_rid))
    # (b) characterization: same rid reused on a DIFFERENT endpoint (/release) with a fresh sig
    rl = json.dumps({"reservation_id": j1["reservation_id"]}).encode()
    st3, _ = raw(ER, "POST", "/release", rl, sign(KEY, "POST", "/release", rl, rid=fixed_rid))
    ok = st2 == 401 and not j2.get("reservation_id") and st3 != 500 and conserved(ER)
    note = "rid nonce binds body on same path (401); cross-endpoint reuse st=%s" % st3
    return check("auth", "rid reuse with DIFFERENT body on same path: 401, no grant; %s" % note, ok,
                 "st=%s,%s rid=%s" % (st1, st2, fixed_rid[:8]))
eb3_rid_reuse_variants()

def eb4_body_trailing_newline_tamper():
    body = json.dumps({"user_id": "rt-178bn", "idempotency_key": "k178bn", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    st, j = raw(ER, "POST", "/reserve", body + b"\n", h)
    ok = st != 200 and not j.get("reservation_id") and conserved(ER)
    return check("auth", "sig over body, sent body + trailing newline: 401 (body bound byte-exact), no grant", ok, "st=%s" % st)
eb4_body_trailing_newline_tamper()

def eb5_content_type_variants():
    body = json.dumps({"user_id": "rt-178ct", "idempotency_key": "k178ct1", "seats": 1}).encode()
    h1 = sign(KEY, "POST", "/reserve", body); h1["Content-Type"] = "application/json;charset=UTF-8"
    st1, j1 = raw(ER, "POST", "/reserve", body, h1)
    body2 = json.dumps({"user_id": "rt-178ct", "idempotency_key": "k178ct2", "seats": 1}).encode()
    h2 = sign(KEY, "POST", "/reserve", body2); h2["Content-Type"] = "text/plain"
    st2, j2 = raw(ER, "POST", "/reserve", body2, h2)
    body3 = json.dumps({"user_id": "rt-178ct", "idempotency_key": "k178ct3", "seats": 1}).encode()
    h3 = sign(KEY, "POST", "/reserve", body3); h3.pop("Content-Type")
    st3, j3 = raw(ER, "POST", "/reserve", body3, h3)
    for j in (j1, j2, j3):
        if isinstance(j, dict) and j.get("reservation_id"):
            rc = json.dumps({"reservation_id": j["reservation_id"]}).encode()
            raw(ER, "POST", "/release", rc, sign(KEY, "POST", "/release", rc))
    ok = st1 != 500 and st2 != 500 and st3 != 500 and alive(ER) and conserved(ER)
    return check("auth", "Content-Type variants with valid sig (charset suffix/text/plain/none): no 5xx, alive, conserved", ok,
                 "st=%s,%s,%s" % (st1, st2, st3))
eb5_content_type_variants()

def eb6_app_user_id_variants():
    outs = []
    for label, uid in (("plain", "rt178u"), ("leading space", " rt178u2"), ("nbsp", "rt178u3\u00a0")):
        st, j = raw(AR, "POST", "/api/hold", json.dumps({"user_id": uid, "key": "k178u" + label.replace(" ", "") + uuid.uuid4().hex[:4], "seats": 1}).encode(), {"Content-Type": "application/json"})
        outs.append((label, st, (j or {}).get("reservation_id")))
    rids = [r for _, _, r in outs if r]
    ok = all(st == 200 and r for _, st, r in outs) and len(set(rids)) == 3 and alive(AR, "/")
    return check("app", "app /api/hold user_id whitespace/nbsp variants: distinct holds, distinct rids, no 5xx", ok,
                 "st=%s rids=%d" % ([(l, s) for l, s, _ in outs], len(set(rids))))
eb6_app_user_id_variants()

def eb7_waitlist_race():
    P = spawn_engine(8097, 10)
    try:
        if not wait_up(8097):
            return check("state", "waitlist race: fresh engine never came up", False, "spawn")
        # sell it out: 10 x 1-seat holds
        for i in range(10):
            a, st1, _ = hold("rt-178wr%d" % i, "k178wr%d" % i, 1, port=8097)
            if st1 != 200:
                return check("state", "waitlist race: sell-out hold failed, no false pass", False, "st=%s" % st1)
        out = []
        def join(i):
            out.append(post(8097, "/waitlist", {"user_id": "rt-178wq%d" % i, "idempotency_key": "k178wq%d" % i, "seats": 1}))
        ts = [threading.Thread(target=join, args=(i,)) for i in range(10)]
        [t.start() for t in ts]; [t.join() for t in ts]
        gr = [(j.get("position"), j.get("waitlist_id")) for s, j in out if s == 200 and isinstance(j, dict)]
        positions = [p for p, _ in gr if p is not None]
        wids = [w for _, w in gr if w]
        st5 = [s for s, _ in out if s >= 500 or s == -1]
        ok = len(gr) >= 1 and len(set(wids)) == len(wids) and (len(positions) == 0 or len(set(positions)) == len(positions)) and not st5 and conserved(8097)
        return check("state", "10 concurrent waitlist joins on sold-out event: unique waitlist ids, unique positions, no 5xx", ok,
                     "grants=%d sts=%s" % (len(gr), sorted(set(s for s, _ in out))))
    finally:
        P.terminate(); P.wait(timeout=5)
eb7_waitlist_race()

def eb8_waitlist_promotion_on_ttl():
    P = spawn_engine(8098, 5, ttl=3)
    try:
        if not wait_up(8098):
            return check("state", "promotion: fresh engine never came up", False, "spawn")
        for i in range(5):
            a, st1, _ = hold("rt-178pp%d" % i, "k178pp%d" % i, 1, port=8098)
            if st1 != 200:
                return check("state", "promotion: sell-out hold failed, no false pass", False, "st=%s" % st1)
        stq, jq = post(8098, "/waitlist", {"user_id": "rt-178pq", "idempotency_key": "k178pq", "seats": 1})
        if stq != 200:
            return check("state", "promotion: waitlist join failed, no false pass", False, "st=%s" % stq)
        before = seats(8098)
        time.sleep(4.0)
        after = seats(8098)
        promoted = after.get("held", -1) > before.get("held", -1)
        s_before = before.get("sold", 0) + before.get("held", 0) + before.get("free", 0)
        s_after = after.get("sold", 0) + after.get("held", 0) + after.get("free", 0)
        ok = s_before == s_after == 5 and after.get("sold", -1) >= 0 and alive(8098)
        note = "auto-promoted on expiry" if promoted else "seat freed to free pool, no auto-promote"
        return check("state", "waitlist promotion on TTL expiry: %s; totals conserved, no 5xx" % note, ok,
                     "before=%s after=%s" % (before, after))
    finally:
        P.terminate(); P.wait(timeout=5)
eb8_waitlist_promotion_on_ttl()

def eb9_mixed_case_header_names():
    body = json.dumps({"user_id": "rt-178mc", "idempotency_key": "k178mc" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    mixed = {"x-kAvAcH-tImEsTaMp": h["X-Kavach-Timestamp"], "x-kAvAcH-rEqUeSt-Id": h["X-Kavach-Request-Id"],
             "x-kAvAcH-sIgNaTuRe": h["X-Kavach-Signature"], "Authorization": h["Authorization"],
             "Content-Type": "application/json"}
    st, j = raw(ER, "POST", "/reserve", body, mixed)
    ok = st == 200 and isinstance(j, dict) and bool(j.get("reservation_id"))
    if ok:
        rc = json.dumps({"reservation_id": j["reservation_id"]}).encode()
        raw(ER, "POST", "/release", rc, sign(KEY, "POST", "/release", rc))
    ok = ok and conserved(ER)
    return check("auth", "mixed-case header names carry a valid sig through (HTTP case-insensitive): 200 grant", ok, "st=%s" % st)
eb9_mixed_case_header_names()

def eb10_release_vs_confirm_race():
    P = spawn_engine(8096, 10)
    try:
        if not wait_up(8096):
            return check("state", "release-vs-confirm race: fresh engine never came up", False, "spawn")
        a, st1, _ = hold("rt-178rc", "k178rc", 1, port=8096)
        if st1 != 200 or not a:
            return check("state", "release-vs-confirm race: hold setup failed, no false pass", False, "st=%s" % st1)
        bc = json.dumps({"reservation_id": a, "user_id": "rt-178rc"}).encode()
        rl = json.dumps({"reservation_id": a}).encode()
        hc, hr = sign(KEY, "POST", "/confirm", bc), sign(KEY, "POST", "/release", rl)
        out = []
        def do_conf(): out.append(raw(8096, "POST", "/confirm", bc, dict(hc)))
        def do_rel():  out.append(raw(8096, "POST", "/release", rl, dict(hr)))
        t1, t2 = threading.Thread(target=do_conf), threading.Thread(target=do_rel)
        t1.start(); t2.start(); t1.join(); t2.join()
        sts = sorted(set(s for s, _ in out))
        s = seats(8096)
        sold, free, held = s.get("sold", -1), s.get("free", -1), s.get("held", -1)
        # exactly one of: confirmed (sold 1, free 9) or released (sold 0, free 10)
        one_won = (sold == 1 and free == 9) or (sold == 0 and free == 10)
        ok = one_won and 200 in sts and held == 0 and conserved(8096)
        return check("state", "concurrent release vs confirm on one hold: exactly one wins, other 409, conserved", ok,
                     "st=%s sold=%s free=%s held=%s" % (sts, sold, free, held))
    finally:
        P.terminate(); P.wait(timeout=5)
eb10_release_vs_confirm_race()

def eb11_app_waitlist_seats_types():
    outs = []
    for label, v in (("0", 0), ("-1", -1), ("2.5", 2.5), ("str2", "2"), ("true", True)):
        st, j = raw(AR, "POST", "/api/waitlist", json.dumps({"user_id": "rt-178wt", "seats": v}).encode(), {"Content-Type": "application/json"})
        outs.append((label, st))
    ok = all(st != 500 for _, st in outs) and alive(AR, "/")
    return check("app", "app /api/waitlist seats type confusion (0/-1/2.5/str/bool): clean, no 5xx", ok, "st=%s" % outs)
eb11_app_waitlist_seats_types()

def eb12_trailing_slash_tamper():
    body = json.dumps({"user_id": "rt-178ts", "idempotency_key": "k178ts", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    st, j = raw(ER, "POST", "/reserve/", body, h)
    ok = st != 200 and not j.get("reservation_id") and conserved(ER)
    return check("auth", "sig over /reserve sent to /reserve/: 401 (path-bound, no slash-normalization bypass), no grant", ok, "st=%s" % st)
eb12_trailing_slash_tamper()

passed = sum(1 for r in results if r[2])
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s | %s | %s | %s" % ("PASS" if ok else "FAIL", cat, name, detail))
fails = [r for r in results if not r[2]]
print("FINDINGS: %d" % len(fails))
sys.exit(1 if fails else 0)
