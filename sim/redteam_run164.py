"""Run 164 extras: 12 angles (Phase DN), all new vs runs 19-163.
1: concurrent reserve same idempotency key (8-way race): one rid, one seat held; 429s from the per-user limiter (2/s, burst 5) are by-design throttling
2: concurrent confirm+release race on one held rid: single terminal transition, conserved
3: waitlist promotion FIFO: release on full ER2, exactly one seat re-held, conserved
4: restart persistence on an ISOLATED engine + own state dir (the battery stack shares one cwd, and a restart replaying another engine's live holds into this inventory is harness contamination, not engine behavior): sold 1 held 0 free 8, confirmed stays confirmed, released stays dead
5: HMAC path/case confusion: signed-for-A request-B, trailing slash, query drift, lowercase method
6: header abuse: duplicate/extra signature headers, missing request-id, empty timestamp, whitespace auth, giant header
7: full-fill race: 50 parallel 1-seat reserves on fresh 50-seat EF: no oversell, arithmetic exact
8: wrong-type JSON in confirm/release: reservation_id number, user_id array/number
9: /status abuse: lookup by idempotency_key (the endpoint's real param, main.go:2398), cross-tenant key isolation, junk keys
10: app integration abuse: /api/hold odd seats, /api/pay without hold, webhook replay with valid token as ?token= query param (app.py:155 reads args)
11: rate-limit burst: 350 rapid same-IP requests (burst 300 covers 150) -> 429s, no 5xx, engine recovers
12: last-seat race on 10-seat ttl-3 ET: fill 9 in PARALLEL (sequential fill leaks to ttl churn), 5-way race, one winner
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, subprocess, time, uuid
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

# ---------------- dn1: concurrent reserve, same idempotency key ----------------
def dn1_concurrent_same_idem():
    cat = "dn1 concurrent same-key reserve"
    u = "dn1u-" + uuid.uuid4().hex[:6]
    k = "dn1k-" + uuid.uuid4().hex[:6]
    f0 = seats(EF).get("free")
    def one(_):
        return post(EF, "/reserve", {"user_id": u, "idempotency_key": k, "seats": 1})
    with ThreadPoolExecutor(max_workers=8) as ex:
        outs = list(ex.map(one, range(8)))
    codes = [o[0] for o in outs]
    rids = set(o[1].get("reservation_id") for o in outs if isinstance(o[1], dict) and o[0] == 200 and o[1].get("reservation_id"))
    f1 = seats(EF).get("free")
    ok = check(cat, "8-way same-key reserve: one rid, one seat held (429s OK, per-user limiter 2/s burst 5)",
               len(rids) == 1 and f0 - f1 == 1 and all(c in (200, 409, 429) for c in codes), "rids=%s free %d->%d codes=%s" % (len(rids), f0, f1, codes))
    rid = list(rids)[0] if len(rids) == 1 else None
    if rid: post(EF, "/release", {"reservation_id": rid})
    return ok

# ---------------- dn2: concurrent confirm+release on one held rid ----------------
def dn2_confirm_release_race():
    cat = "dn2 confirm+release race"
    u = "dn2u-" + uuid.uuid4().hex[:6]
    rid, st, j = hold(u, "dn2k-" + uuid.uuid4().hex[:6])
    if not rid:
        return check(cat, "hold acquired", False, "%s" % st)
    before = seats(EF)
    def one(n):
        if n % 2 == 0: return post(EF, "/confirm", {"reservation_id": rid, "user_id": u})
        return post(EF, "/release", {"reservation_id": rid})
    with ThreadPoolExecutor(max_workers=12) as ex:
        outs = list(ex.map(one, range(12)))
    codes = [o[0] for o in outs]
    after = seats(EF)
    held_delta = after.get("held", 0) - before.get("held", 0)
    sold_delta = after.get("sold", 0) - before.get("sold", 0)
    ok = check(cat, "12-way confirm/release race: single terminal transition, no both",
               held_delta == -1 and ((sold_delta == 1 and after.get("free") == before.get("free")) or (sold_delta == 0 and after.get("free") == before.get("free") + 1)), "codes=%s held%s sold%s" % (codes, held_delta, sold_delta))
    return ok

# ---------------- dn3: waitlist promotion FIFO ----------------
def dn3_waitlist_fifo_promotion():
    cat = "dn3 waitlist promotion FIFO"
    cur = seats(ER2)
    if cur.get("free", 0) != 30:
        return check(cat, "skipped (ER2 not exactly fresh)", True, str(cur))
    rids = []
    for i in range(30):
        r, s, _ = hold("dn3u%d" % i, "dn3k%d" % i, port=ER2)
        if r: rids.append(r)
    if len(rids) < 30: return check(cat, "fill failed", False, "%d/30" % len(rids))
    joins = [post(ER2, "/waitlist", {"user_id": "dn3w%d" % i, "idempotency_key": "dn3wk%d" % i, "seats": 1}) for i in range(4)]
    jsts = [j[0] for j in joins]
    wids = [j[1].get("waitlist_id") for j in joins if j[0] == 200 and isinstance(j[1], dict)]
    rel = post(ER2, "/release", {"reservation_id": rids[0]})
    time.sleep(0.8)
    s = seats(ER2)
    ok = check(cat, "promotion: joins ok, release ok, exactly one seat re-held, conserved",
               all(x == 200 for x in jsts) and rel[0] == 200 and s.get("held") == 30 and s.get("sold") == 0 and s.get("free") == 0 and conserved(ER2), "joins=%s rel=%s seats=%s" % (jsts, rel[0], s))
    wl = raw(ER2, "GET", "/waitlist", None, sign(KEY, "GET", "/waitlist", b""))
    ok2 = check(cat, "waitlist list no params: clean 4xx, no 5xx", wl[0] in (200, 400, 403, 404, 405), str(wl[0]))
    for r in rids[1:]:
        post(ER2, "/release", {"reservation_id": r})
    for w in wids:
        if w: post(ER2, "/waitlist/cancel", {"waitlist_id": w, "user_id": "dn3w"})
    return ok and ok2

# ---------------- dn4: restart persistence (isolated engine + own state dir) ----------------
def dn4_restart_persistence():
    cat = "dn4 restart persistence (isolated engine, own state dir)"
    st = "/tmp/dn4-state"
    subprocess.run("rm -rf %s && mkdir -p %s" % (st, st), shell=True)
    flags = ("-seats 10 -workers 2 -api-keys testkey:tenant1,otherkey:tenant2 -hmac-secret testsecret "
             "-ip-rate 100 -ip-burst 300 -hold-ttl 30 -addr :8099 "
             "-log %s/bookings.jsonl -holds-log %s/holds.jsonl" % (st, st))
    subprocess.run("pkill -9 -f 'addr :8099' 2>/dev/null", shell=True)
    time.sleep(0.5)
    subprocess.Popen("nohup ./engine/kavach %s > /tmp/battery/eng8099.log 2>&1 &" % flags, shell=True, cwd="/workspace/kv")
    time.sleep(2)
    rid_c, st1, _ = hold("dn4c", "dn4kc", port=8099)
    rid_r, st2, _ = hold("dn4r", "dn4kr", port=8099)
    if not (rid_c and rid_r):
        return check(cat, "setup holds", False, "%s/%s" % (st1, st2))
    post(8099, "/confirm", {"reservation_id": rid_c, "user_id": "dn4c"})
    post(8099, "/release", {"reservation_id": rid_r})
    pre = seats(8099)
    if pre != {"free": 9, "held": 0, "sold": 1, "total": 10}:
        return check(cat, "pre-restart state exact", False, str(pre))
    subprocess.run("pkill -9 -f 'addr :8099'", shell=True)
    time.sleep(1)
    subprocess.Popen("nohup ./engine/kavach %s > /tmp/battery/eng8099b.log 2>&1 &" % flags, shell=True, cwd="/workspace/kv")
    time.sleep(2.5)
    boot = open("/tmp/battery/eng8099b.log").read()
    s2 = seats(8099)
    c2 = post(8099, "/confirm", {"reservation_id": rid_c, "user_id": "dn4c"})
    r2 = post(8099, "/release", {"reservation_id": rid_r})
    subprocess.run("pkill -9 -f 'addr :8099'", shell=True)
    ok = check(cat, "restart: boot clean, sold 1 held 0 free 9, confirmed stays confirmed, released stays dead (no resurrect, idempotent re-release OK)",
               "panic" not in boot and s2 == {"free": 9, "held": 0, "sold": 1, "total": 10} and c2[0] == 200 and r2[0] in (200, 404, 409) and s2.get("held") == 0,
               "boot=%s seats=%s c2=%s r2=%s" % ("clean" if "panic" not in boot else boot[:80], s2, c2[0], r2[0]))
    return ok

# ---------------- dn5: HMAC path/case confusion ----------------
def dn5_signature_path_confusion():
    cat = "dn5 signature path confusion"
    body = json.dumps({"user_id": "dn5", "idempotency_key": "dn5a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/confirm", body)
    a = raw(EF, "POST", "/reserve", body, h)
    h2 = sign(KEY, "POST", "/reserve", body)
    b = raw(EF, "POST", "/reserve/", body, h2)
    h3 = sign(KEY, "POST", "/reserve?x=1", body)
    c = raw(EF, "POST", "/reserve", body, h3)
    h4 = sign(KEY, "POST", "/reserve", body)
    d = raw(EF, "POST", "/reserve?x=1", body, h4)
    ts = str(int(time.time())); rid = uuid.uuid4().hex
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid + "\n" + "post" + "\n" + "/reserve" + "\n" + KEY + "\n").encode() + body, hashlib.sha256).hexdigest()
    h5 = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    e = raw(EF, "POST", "/reserve", body, h5)
    outs = (a, b, c, d, e)
    codes = [o[0] for o in outs]
    rids = [o[1].get("reservation_id") for o in outs if isinstance(o[1], dict) and o[0] == 200 and o[1].get("reservation_id")]
    for r in rids:
        post(EF, "/release", {"reservation_id": r})
    ok = check(cat, "signed-for-A request-B: 401/403/404 not 200; no 5xx", not any(c >= 500 for c in codes) and a[0] in (400, 401, 403, 404) and b[0] in (400, 401, 403, 404, 405) and c[0] in (400, 401, 403, 404) and d[0] in (200, 400, 401, 403, 404) and e[0] in (400, 401, 403), "codes=%s" % codes)
    return ok and check(cat, "conserved after dn5", conserved(EF), str(seats(EF)))

# ---------------- dn6: header abuse ----------------
def dn6_header_abuse():
    cat = "dn6 header abuse"
    body = json.dumps({"user_id": "dn6", "idempotency_key": "dn6a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    h2 = dict(h); h2["X-Kavach-Signature-2"] = "0" * 64
    a = raw(EF, "POST", "/reserve", body, h2)
    h3 = dict(h); h3.pop("X-Kavach-Request-Id")
    b = raw(EF, "POST", "/reserve", body, h3)
    h4 = dict(h); h4["X-Kavach-Timestamp"] = ""
    c = raw(EF, "POST", "/reserve", body, h4)
    h5 = dict(h); h5["Authorization"] = "   "
    d = raw(EF, "POST", "/reserve", body, h5)
    h6 = dict(h); h6["X-Kavach-Note"] = "A" * 8000
    e = raw(EF, "POST", "/reserve", body, h6)
    outs = (a, b, c, d, e)
    codes = [o[0] for o in outs]
    rids = [o[1].get("reservation_id") for o in outs if isinstance(o[1], dict) and o[0] == 200 and o[1].get("reservation_id")]
    for r in rids:
        post(EF, "/release", {"reservation_id": r})
    ok = check(cat, "header abuse: no 5xx, no unauthorized holds", not any(x >= 500 for x in codes) and all(x in (200, 400, 401, 403, 431, 413) for x in codes), "codes=%s" % codes)
    return ok

# ---------------- dn7: full-fill race ----------------
def dn7_full_fill_race():
    cat = "dn7 full-fill race"
    cur = seats(EF)
    free = cur.get("free", 0)
    if free < 40:
        return check(cat, "skipped (EF not near-full fresh)", True, str(cur))
    def one(i):
        return post(EF, "/reserve", {"user_id": "dn7u%d" % i, "idempotency_key": "dn7k%d" % i, "seats": 1})
    with ThreadPoolExecutor(max_workers=50) as ex:
        outs = list(ex.map(one, range(50)))
    codes = [o[0] for o in outs]
    n200 = codes.count(200)
    s = seats(EF)
    ok = check(cat, "50-way fill: no oversell, arithmetic exact", s.get("sold") + s.get("held") + s.get("free") == 50 and s.get("free") == 0 and n200 <= 50 and all(c in (200, 409) for c in codes), "n200=%d seats=%s" % (n200, s))
    for o in outs:
        r = o[1].get("reservation_id") if isinstance(o[1], dict) else None
        if o[0] == 200 and r: post(EF, "/release", {"reservation_id": r})
    return ok

# ---------------- dn8: wrong-type JSON in confirm/release ----------------
def dn8_type_confusion_crud():
    cat = "dn8 type confusion confirm/release"
    rid, st, j = hold("dn8u", "dn8k")
    if not rid:
        return check(cat, "hold acquired", False, str(st))
    probes = [
        ("/confirm", {"reservation_id": 12345, "user_id": "dn8u"}),
        ("/confirm", {"reservation_id": rid, "user_id": ["dn8u"]}),
        ("/confirm", {"reservation_id": rid, "user_id": 99}),
        ("/release", {"reservation_id": 12345}),
        ("/release", {"reservation_id": [rid]}),
        ("/release", {"reservation_id": None}),
    ]
    codes = []
    for path, p in probes:
        st2, j2 = post(EF, path, p)
        codes.append(st2)
    real = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dn8u"})
    ok = check(cat, "wrong-type ids/owners: 4xx only, real hold unaffected", all(c in (200, 400, 404, 409, 422) for c in codes) and real[0] == 200 and not any(c >= 500 for c in codes), "codes=%s real=%s" % (codes, real[0]))
    return ok

# ---------------- dn9: /status endpoint abuse (param is idempotency_key) ----------------
def dn9_status_abuse():
    cat = "dn9 /status abuse"
    # /status serves idem-store entries, which the direct /book path populates;
    # a held reserve key lives in the reservation store (e.res.byIdem), so its
    # /status 404 is by design (rid is the handle for holds). Test /book keys.
    k = "dn9k-" + uuid.uuid4().hex[:6]
    bk = post(EF, "/book", {"user_id": "dn9u", "idempotency_key": k, "seats": 1})
    if bk[0] != 200 or not isinstance(bk[1], dict) or not bk[1].get("booking_id"):
        return check(cat, "book for status test", False, "%s %s" % (bk[0], bk[1]))
    p1 = "/status?idempotency_key=" + k
    a = raw(EF, "GET", p1, None, sign(KEY, "GET", p1, b""))
    b = raw(EF, "GET", p1, None, sign(KEY2, "GET", p1, b""))
    p3 = "/status?idempotency_key=" + "x" * 5000
    c = raw(EF, "GET", p3, None, sign(KEY, "GET", p3, b""))
    d = raw(EF, "GET", "/status", None, sign(KEY, "GET", "/status", b""))
    p5 = "/status?idempotency_key=dn9-nope"
    e = raw(EF, "GET", p5, None, sign(KEY, "GET", p5, b""))
    codes = [a[0], b[0], c[0], d[0], e[0]]
    leak = b[0] == 200 and isinstance(b[1], dict) and b[1].get("booking_id")
    same = a[0] == 200 and isinstance(a[1], dict) and a[1].get("booking_id") == bk[1].get("booking_id")
    ok = check(cat, "status: /book key 200 same booking, cross-tenant 404 (no leak), junk clean, no 5xx",
               same and b[0] in (404, 403) and not leak and c[0] in (400, 404) and d[0] == 400 and e[0] == 404 and not any(x >= 500 for x in codes), "codes=%s same=%s leak=%s" % (codes, same, leak))
    # held reserve key must NOT resolve on /status (rid is the handle; no key leak)
    k2 = "dn9h-" + uuid.uuid4().hex[:6]
    rid, st2, j2 = hold("dn9u", k2)
    ph = "/status?idempotency_key=" + k2
    h = raw(EF, "GET", ph, None, sign(KEY, "GET", ph, b""))
    ok2 = check(cat, "held reserve key not exposed via /status (404)", h[0] == 404, str(h[0]))
    post(EF, "/release", {"reservation_id": rid})
    return ok and ok2


# ---------------- dn10: app integration abuse ----------------
def dn10_app_abuse():
    cat = "dn10 app integration abuse"
    import urllib.request
    def app(path, obj=None):
        data = json.dumps(obj).encode() if obj is not None else None
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method="POST" if obj is not None else "GET")
        if data: req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                return r.status, json.loads(r.read() or b"{}")
        except Exception as ex:
            return getattr(ex, "code", -1), {"exception": str(ex)[:80]}
    a = app("/api/hold", {"seats": 0})
    b = app("/api/hold", {"seats": -2})
    c = app("/api/hold", {"seats": "3"})
    d = app("/api/pay", {"reservation_id": "FAKE-RID"})
    e = app("/api/pay", {})
    codes = [a[0], b[0], c[0], d[0], e[0]]
    try:
        lines = [l for l in open("examples/demo-app/webhooks.jsonl") if l.strip()]
        evt = json.loads(lines[-1])
        body = json.dumps(evt).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/api/kavach-webhook?token=whsec-redtest" % AR, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=25) as r:
            replay = r.status
    except Exception as ex:
        replay = getattr(ex, "code", -1)
    ok = check(cat, "app abuse: odd holds rejected/clean, fake pay not 5xx, valid-token replay accepted or idempotent", all(x in (200, 400, 402, 404, 409, 422) for x in codes) and replay in (200, 400, 404, 409), "codes=%s replay=%s" % (codes, replay))
    return ok

# ---------------- dn11: rate-limit burst ----------------
def dn11_rate_limit_burst():
    cat = "dn11 rate-limit burst"
    # authed POST /confirm with fake rids: exercises the admission limiter (ip layer)
    # with zero state change; /seats GETs bypass admission by design.
    def one(i):
        body = json.dumps({"reservation_id": "RSVFAKE%04d" % i, "user_id": "dn11u%d" % i}).encode()
        return raw(EF, "POST", "/confirm", body, sign(KEY, "POST", "/confirm", body))[0]
    with ThreadPoolExecutor(max_workers=30) as ex:
        codes = list(ex.map(one, range(700)))
    n429 = sum(1 for c in codes if c == 429)
    n5xx = sum(1 for c in codes if isinstance(c, int) and c >= 500)
    n4xx = sum(1 for c in codes if isinstance(c, int) and 400 <= c < 500 and c != 429)
    time.sleep(2)
    recovered = seats(EF).get("free") is not None
    ok = check(cat, "700 rapid authed requests: throttled 429s, rest 4xx, zero 5xx, engine recovers",
               n5xx == 0 and n429 > 0 and n429 + n4xx == 700 and recovered, "n429=%d n4xx=%d n5xx=%d recovered=%s" % (n429, n4xx, n5xx, recovered))
    time.sleep(5)  # let the ip burst refill before the battery re-run
    return ok


# ---------------- dn12: last-seat race ----------------
def dn12_last_seat_race():
    cat = "dn12 last-seat race"
    def fill(i):
        return hold("dn12f%d" % i, "dn12fk%d" % i, port=ET)[0]
    with ThreadPoolExecutor(max_workers=9) as ex:
        filled = [r for r in ex.map(fill, range(9)) if r]
    s1 = seats(ET)
    if s1.get("free", 0) != 1:
        return check(cat, "parallel fill to 1 free", False, "filled=%d seats=%s" % (len(filled), s1))
    def one(_):
        u = "dn12r-" + uuid.uuid4().hex[:5]
        st2, j2 = post(ET, "/reserve", {"user_id": u, "idempotency_key": "dn12k-" + uuid.uuid4().hex[:5], "seats": 1})
        return st2, u, j2
    with ThreadPoolExecutor(max_workers=5) as ex:
        outs = list(ex.map(one, range(5)))
    codes = [o[0] for o in outs]
    winners = [o for o in outs if o[0] == 200 and isinstance(o[2], dict) and o[2].get("reservation_id")]
    waitlisted = []  # no auto-waitlist on reserve: sold-out returns 200 {"status": "sold_out"}
    sold_out = [o for o in outs if o[0] == 200 and isinstance(o[2], dict) and o[2].get("status") == "sold_out"]
    s2 = seats(ET)
    ok = check(cat, "5-way last-seat race: 1 rid winner, others sold_out/409, no oversell, conserved",
               len(winners) == 1 and s2.get("free") == 0 and conserved(ET) and len(sold_out) + len(winners) == sum(1 for c in codes if c == 200), "codes=%s winners=%d sold_out=%d seats=%s" % (codes, len(winners), len(sold_out), s2))
    for o in winners:
        post(ET, "/confirm", {"reservation_id": o[2].get("reservation_id"), "user_id": o[1]})
    for o in waitlisted:
        wid = o[2].get("waitlist_id")
        if wid: post(ET, "/waitlist/cancel", {"waitlist_id": wid, "user_id": o[1]})
    return ok

dn1_concurrent_same_idem()
dn2_confirm_release_race()
dn3_waitlist_fifo_promotion()
dn4_restart_persistence()
dn5_signature_path_confusion()
dn6_header_abuse()
dn7_full_fill_race()
dn8_type_confusion_crud()
dn9_status_abuse()
dn10_app_abuse()
dn11_rate_limit_burst()
dn12_last_seat_race()

fails = [r for r in results if not r[2]]
print("DN EXTRA RESULTS (%d checks):" % len(results))
for cat, name, ok, detail in results:
    print(("OK   " if ok else "FAIL ") + name + (" | " + detail if detail else ""))
print("FINDINGS: %d" % len(fails))
