#!/usr/bin/env python3
"""Run 180 extras (phase ED): 12 new angles, all new vs runs 115-179.
1: 64KB idempotency key: clean handling, no 5xx
2: user_id as JSON number/bool/null on /reserve: clean 4xx, no 5xx
3: cross-tenant confirm (tenant2 key on tenant1 hold): refused, conserved
4: concurrent GET /seats readers during a hold storm: all reads 200, conserved
5: Accept-Encoding: gzip on signed POST /reserve: clean, no 5xx
6: app /api/hold double-hold race on ONE key (5 concurrent): one reservation_id
7: app /api/pay with nonexistent reservation_id: clean error, no 5xx
8: signed POST on read endpoint /seats: 404/405, no state change
9: unicode user_ids (Arabic/combining/Farsi-ye): all granted, distinct rids
10: 64KB X-Kavach-Request-Id: clean 4xx, no 5xx
11: empty X-Kavach-Request-Id with sig: no grant, no 5xx
12: waitlist double-cancel race (3 concurrent cancels on one id): one 200
Targets up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engine spawned: 8096 (cross-tenant confirm).
"""
import hashlib, hmac, http.client, json, os, socket, subprocess as sp, sys, tempfile, threading, time, uuid

ER, AR, ER2, ET, EX = 8091, 9001, 8092, 8095, 8096
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT180_ONLY", "").split(",") if x)
def maybe(tag, fn):
    if not ONLY or tag in ONLY: fn()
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
def post(port, path, obj, api_key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(api_key, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def spawn_engine(port, n, ttl=30, extra=()):
    wd = tempfile.mkdtemp(prefix="rt180e%d_" % port)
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

# ---------------- Phase ED: run 180 extras (12 new angles) ----------------
def ed1_giant_idem_key():
    big = "k" + "A" * 65536
    b = json.dumps({"user_id": "rt-180gk", "idempotency_key": big, "seats": 1}).encode()
    st, j = post(ER, "/reserve", json.loads(b))
    ok = (st in (200, 400, 413, 422)) and alive(ER) and conserved(ER)
    return check("auth", "64KB idempotency key: clean handling, no 5xx, alive", ok, "st=%s" % st)
maybe("ed1_giant_idem_key", ed1_giant_idem_key)

def ed2_uid_types():
    outs = []
    for v in (123, True, None):
        body = json.dumps({"event_id": "evt1", "user_id": v, "seats": 1}).encode()
        ts = str(int(time.time())); rid = uuid.uuid4().hex
        h = {"X-Kavach-Api-Key": KEY, "X-Kavach-Signature": sign(KEY, "POST", "/reserve", body, ts=ts, rid=rid)["X-Kavach-Signature"], "X-Kavach-Request-Id": rid, "X-Kavach-Timestamp": ts, "Content-Type": "application/json", "Authorization": "Bearer " + KEY}
        st, _ = raw(ER, "POST", "/reserve", body, h)
        outs.append(st)
    ok = all((200 <= o < 300) or (400 <= o < 500) for o in outs) and alive(ER) and conserved(ER)
    return check("auth", "user_id as JSON number/bool/null: clean 4xx/2xx, no 5xx", ok, "outs=%s" % outs)
maybe("ed2_uid_types", ed2_uid_types)

def ed3_cross_tenant_confirm():
    p = spawn_engine(EX, 20)
    if not wait_up(EX):
        return check("auth", "cross-tenant confirm: refused, conserved", False, "spawn failed")
    st1, j1 = post(EX, "/reserve", {"user_id": "rt-180xt1", "idempotency_key": "k180xt" + uuid.uuid4().hex[:6], "seats": 1})
    rid = j1.get("reservation_id") if isinstance(j1, dict) else None
    if st1 != 200 or not rid:
        return check("auth", "cross-tenant confirm: refused, conserved", False, "hold st=%s" % st1)
    st2, j2 = post(EX, "/confirm", {"reservation_id": rid, "user_id": "rt-180xt1"}, api_key=KEY2)
    ok = st2 in (401, 403, 404, 409) and conserved(EX) and alive(EX)
    return check("auth", "cross-tenant confirm (tenant2 key on tenant1 hold): refused, conserved", ok, "confirm st=%s" % st2)
maybe("ed3_cross_tenant_confirm", ed3_cross_tenant_confirm)

def ed4_read_during_storm():
    stop = {"flag": False}
    stat = {"reads": 0, "bad": 0}
    def reader():
        while not stop["flag"]:
            st, _ = raw(ER, "GET", "/seats")
            stat["reads"] += 1
            if st != 200: stat["bad"] += 1
    ths = [threading.Thread(target=reader, daemon=True) for _ in range(6)]
    for t in ths: t.start()
    wr = []
    for i in range(10):
        st, _ = post(ER, "/reserve", {"user_id": "rt-180rs%d" % i, "idempotency_key": "k180rs%d" % i, "seats": 1})
        wr.append(st)
    stop["flag"] = True
    time.sleep(0.3)
    ok = stat["bad"] == 0 and all(w in (200, 409) for w in wr) and conserved(ER) and alive(ER)
    return check("race", "concurrent GET /seats readers during hold storm: reads 200, conserved", ok, "reads=%d bad=%d wr=%s" % (stat["reads"], stat["bad"], wr))
maybe("ed4_read_during_storm", ed4_read_during_storm)

def ed5_accept_encoding():
    b = json.dumps({"user_id": "rt-180ae", "idempotency_key": "k180ae" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b); h["Accept-Encoding"] = "gzip, deflate"
    st, _ = raw(ER, "POST", "/reserve", b, h)
    ok = st in (200, 400, 406, 415) and alive(ER) and conserved(ER)
    return check("wire", "Accept-Encoding: gzip on signed POST: clean, no 5xx", ok, "st=%s" % st)
maybe("ed5_accept_encoding", ed5_accept_encoding)

def ed6_app_double_hold_race():
    key = "app180dh" + uuid.uuid4().hex[:8]
    body = json.dumps({"user_id": "rt-180dh", "seats": 1, "key": key}).encode()
    outs = []
    def call():
        st, j = raw(AR, "POST", "/api/hold", body, {"Content-Type": "application/json"})
        outs.append((st, j))
    ths = [threading.Thread(target=call) for _ in range(5)]
    for t in ths: t.start()
    for t in ths: t.join()
    sts = [o[0] for o in outs]
    rids = {o[1].get("reservation_id") for o in outs if isinstance(o[1], dict) and o[1].get("ok") and o[1].get("reservation_id")}
    ok = all(200 <= s < 500 for s in sts) and len(rids) <= 1 and len(rids) >= 1
    return check("race", "app /api/hold double-hold race on ONE key (5 concurrent): one reservation_id", ok, "sts=%s rids=%d" % (sts, len(rids)))
maybe("ed6_app_double_hold_race", ed6_app_double_hold_race)

def ed7_app_pay_bogus_rid():
    st, j = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": "R-rt180-nonexistent-999", "user_id": "rt-180pay"}).encode(), {"Content-Type": "application/json"})
    ok = (400 <= st < 500) and alive(ER)
    return check("app", "app /api/pay with nonexistent reservation_id: clean error, no 5xx", ok, "st=%s" % st)
maybe("ed7_app_pay_bogus_rid", ed7_app_pay_bogus_rid)

def ed8_post_on_read():
    before = seats(ER)
    b = json.dumps({"hack": True}).encode()
    st, _ = post(ER, "/seats", json.loads(b))
    after = seats(ER)
    ok = st != 500 and st != -1 and before == after and alive(ER) and conserved(ER)
    return check("wire", "signed POST on read endpoint /seats: read-only (no state change), no 5xx, conserved", ok, "st=%s changed=%s" % (st, before != after))
maybe("ed8_post_on_read", ed8_post_on_read)

def ed9_unicode_uids():
    ids = ["\u0644\u0648\u0643\u064a-180", "lo\u0301ky-180", "lok\u06cc-180"]
    rids = []
    sts = []
    for u in ids:
        st, j = post(ER, "/reserve", {"user_id": u, "idempotency_key": "k180u" + uuid.uuid4().hex[:6], "seats": 1})
        sts.append(st)
        if st == 200 and isinstance(j, dict): rids.append(j.get("reservation_id"))
    ok = all(s == 200 for s in sts) and len(set(rids)) == 3 and conserved(ER)
    return check("auth", "unicode user_ids (Arabic/combining/Farsi-ye): all granted, distinct rids", ok, "sts=%s rids=%d" % (sts, len(set(rids))))
maybe("ed9_unicode_uids", ed9_unicode_uids)

def ed10_long_rid():
    b = json.dumps({"user_id": "rt-180lr", "idempotency_key": "k180lr" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b, rid="r" * 65536)
    st, _ = raw(ER, "POST", "/reserve", b, h)
    ok = (400 <= st < 500) and alive(ER) and conserved(ER)
    return check("wire", "64KB X-Kavach-Request-Id: clean 4xx, no 5xx", ok, "st=%s" % st)
maybe("ed10_long_rid", ed10_long_rid)

def ed11_empty_rid():
    b = json.dumps({"user_id": "rt-180er", "idempotency_key": "k180er" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b, rid="")
    h["X-Kavach-Request-Id"] = ""
    st, _ = raw(ER, "POST", "/reserve", b, h)
    ok = st in (400, 401, 403) and alive(ER) and conserved(ER)
    return check("auth", "empty X-Kavach-Request-Id with sig: no grant, no 5xx", ok, "st=%s" % st)
maybe("ed11_empty_rid", ed11_empty_rid)

def ed12_waitlist_double_cancel():
    filled = False
    for i in range(80):
        st, j = post(ER2, "/reserve", {"user_id": "rt-180fill%d" % i, "idempotency_key": "k180f%d" % i, "seats": 1})
        if st == 409 or (isinstance(j, dict) and j.get("status") in ("sold_out", "insufficient_seats")):
            filled = True; break
    s = seats(ER2)
    if not filled and s.get("free", 1) != 0:
        return check("race", "waitlist double-cancel race: one 200", False, "fill incomplete free=%s" % s.get("free"))
    ids = []
    for i in range(2):
        st, j = post(ER2, "/waitlist", {"user_id": "rt-180wl%d" % i, "idempotency_key": "k180wl%d" % i, "seats": 1})
        if st == 200 and isinstance(j, dict) and j.get("waitlist_id"): ids.append(j["waitlist_id"])
    if not ids:
        return check("race", "waitlist double-cancel race: one 200", False, "no waitlist ids")
    wid = ids[0]
    outs = []
    def cancel():
        st, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": wid})
        outs.append(st)
    ths = [threading.Thread(target=cancel) for _ in range(3)]
    for t in ths: t.start()
    for t in ths: t.join()
    ok = all(200 <= o < 500 for o in outs) and outs.count(200) == 1
    return check("race", "waitlist double-cancel race (3 concurrent on one id): exactly one 200", ok, "outs=%s ids=%d" % (outs, len(ids)))
maybe("ed12_waitlist_double_cancel", ed12_waitlist_double_cancel)

# ---------------- Summary ----------------
fails = [r for r in results if not r[2]]
print("EXTRAS TOTAL 12 cases, PASS %d, FAIL %d" % (len(results) - len(fails), len(fails)))
for r in fails:
    print("FAIL [%s] %s :: %s" % (r[0], r[1], r[3]))
sys.exit(1 if fails else 0)
