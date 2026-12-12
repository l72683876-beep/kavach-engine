#!/usr/bin/env python3
"""Run 175 extras: 12 angles (Phase DY), all new vs runs 115-174.
1: auth role confusion: HMAC secret as Bearer key -> 401, no grant
2: future timestamp clock-skew (+1h/+1day) -> 401, no grant
3: X-HTTP-Method-Override abuse: override never honored, unsigned POST /reserve stays 401
4: path traversal SKU/event ids (%2e%2e, %2f, backslash, unicode slash): clean 4xx, no leak
5: duplicate JSON keys (seats 1 vs 999, idem twice): one consistent hold, no oversell
6: NFKC homoglyph user_id confirm: 403, byte-strict, no normalization bypass
7: absolute-form request target: unsigned abs POST /reserve 401, no grant without valid sig
8: content-type mismatch (json body as text/plain, form-encoded): no 5xx, conserved
9: confirm-after-release with fresh rid: no grant, conserved
10: waitlist-promoted hold on short-TTL engine: expiry frees seat, late confirm fails, conserved
11: app webhook duplicate delivery (same event twice): 200 both, app alive, log-only design note
12: IP rate limit shared across API keys (key rotation cannot dodge the IP budget), no 5xx
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engines spawned: 8096 (waitlist ttl), 8097 (ip-rate key rotation).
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
def raw(port, method, path, body=None, headers=None, abs_target=False):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, ("http://127.0.0.1:%d%s" % (port, path)) if abs_target else path,
                     skip_host=True, skip_accept_encoding=True)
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

def spawn_engine(port, n, ttl=30, iprate=0, ipburst=0, extra=()):
    # isolated cwd + fresh state logs so no stale bookings.jsonl is ever replayed
    wd = tempfile.mkdtemp(prefix="rt175e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    if iprate: cmd += ["-ip-rate", str(iprate), "-ip-burst", str(ipburst)]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    return sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)

def wait_up(port, tries=30):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

# ---------------- Phase DY: run 175 extras (12 new angles) ----------------
def dy1_secret_as_key():
    # Attacker swaps roles: Bearer carries the HMAC secret, sig computed as usual.
    b = json.dumps({"user_id": "rt-175swap", "idempotency_key": "k175swap", "seats": 1}).encode()
    h = sign(SECRET, "POST", "/reserve", b)   # Bearer: testsecret
    st, j = raw(ER, "POST", "/reserve", b, h)
    ok = st != 200 and not j.get("reservation_id") and conserved(ER)
    return check("auth", "secret as Bearer key (role confusion): 401, no grant, conserved", ok, "st=%s" % st)
dy1_secret_as_key()

def dy2_future_ts():
    now = int(time.time())
    outs = []
    for skew in (3600, 86400, 7*86400):
        b = json.dumps({"user_id": "rt-175fut%d" % skew, "idempotency_key": "k175fut%d" % skew, "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", b, ts=str(now + skew))
        outs.append(raw(ER, "POST", "/reserve", b, h)[0])
    ok = all(s != 200 for s in outs) and conserved(ER)
    return check("auth", "future ts clock-skew +1h/+1d/+7d all 401, no grant", ok, "st=%s" % outs)
dy2_future_ts()

def dy3_method_override():
    st1, _ = raw(ER, "GET", "/seats", None, {"X-HTTP-Method-Override": "POST"})
    b = json.dumps({"user_id": "rt-175ovr", "idempotency_key": "k175ovr", "seats": 1}).encode()
    st2, j2 = raw(ER, "POST", "/reserve", b, {"X-HTTP-Method-Override": "GET"})
    no_grant = not (isinstance(j2, dict) and j2.get("reservation_id"))
    ok = st1 == 200 and st2 in (401, 400, 405) and no_grant and conserved(ER)
    return check("wire", "X-HTTP-Method-Override not honored: GET/200, unsigned POST /reserve no grant", ok, "st=%s,%s" % (st1, st2))
dy3_method_override()

def dy4_traversal_ids():
    paths = ["/seats/sku%2F..%2F..%2Fadmin", "/seats/sku%2e%2e%2fsecret", "/seats/sku%5C..%5Cwin",
             "/seats/sku%EF%BC%8F..%EF%BC%8Froot"]
    sts = [raw(ER, "GET", p)[0] for p in paths]
    b = json.dumps({"user_id": "rt-175trav", "idempotency_key": "k175trav", "seats": 1,
                    "event_id": "../../etc/passwd"}).encode()
    stj = raw(ER, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))[0]
    ok = all(s in (404, 400) for s in sts) and stj in (400, 404) and conserved(ER) and alive(ER)
    return check("fuzz", "path traversal in sku/event ids: clean 4xx, no leak, conserved", ok, "st=%s,%s" % (sts, stj))
dy4_traversal_ids()

def dy5_dup_json_keys():
    b1 = b'{"user_id":"rt-175dup","idempotency_key":"k175dup","seats":1,"seats":1}'
    st1, j1 = raw(ER, "POST", "/reserve", b1, sign(KEY, "POST", "/reserve", b1))
    rid1 = j1.get("reservation_id") if st1 == 200 else None
    b2 = b'{"user_id":"rt-175dup2","idempotency_key":"k175dup2","seats":1,"seats":999}'
    st2, j2 = raw(ER, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2))
    granted = 0
    for rid in (rid1, j2.get("reservation_id") if st2 == 200 else None):
        if rid:
            stc, jc = raw(ER, "GET", "/reservation?id=" + rid)
            granted += (jc.get("seats", 1) if isinstance(jc, dict) else 1)
    s = seats(ER)
    ok = st1 in (200, 400) and st2 in (200, 400, 409) and 500 not in (st1, st2) and s.get("held", 99) <= 2 and conserved(ER)
    return check("fuzz", "duplicate JSON keys: one consistent hold, no oversell, conserved", ok, "st=%s,%s s=%s" % (st1, st2, s))
dy5_dup_json_keys()

def dy6_nfkc_user():
    tag = uuid.uuid4().hex[:6]
    user = "rt-175nfkc" + tag
    a, st1, _ = hold(user, "k175nfkc" + tag, 1)
    look = "\uff52\uff54-175nfkc" + tag  # fullwidth r,t: NFKC folds to ascii, byte-strict must not
    stc, jc = raw(ER, "POST", "/confirm", json.dumps({"reservation_id": a, "user_id": look}).encode(),
                  sign(KEY, "POST", "/confirm", json.dumps({"reservation_id": a, "user_id": look}).encode()))
    stok, _ = raw(ER, "POST", "/confirm", json.dumps({"reservation_id": a, "user_id": user}).encode(),
                  sign(KEY, "POST", "/confirm", json.dumps({"reservation_id": a, "user_id": user}).encode()))
    ok = st1 == 200 and stc in (403, 404, 409) and stok == 200
    return check("state", "homoglyph user_id confirm: rejected byte-strict, exact user 200", ok, "st=%s,%s,%s" % (st1, stc, stok))
dy6_nfkc_user()

def dy7_absolute_form():
    st_u, ju = raw(ER, "POST", "/reserve", b'{"user_id":"rt-175abs"}', {}, abs_target=True)
    b = json.dumps({"user_id": "rt-175abs2", "idempotency_key": "k175abs2", "seats": 1}).encode()
    st_s, js = raw(ER, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b), abs_target=True)
    no_grant = not (isinstance(ju, dict) and ju.get("reservation_id"))
    ok = st_u == 401 and st_s in (200, 401) and no_grant and conserved(ER)
    return check("wire", "absolute-form request target: unsigned 401, no grant without valid sig", ok, "st=%s,%s" % (st_u, st_s))
dy7_absolute_form()

def dy8_ct_mismatch():
    b1 = json.dumps({"user_id": "rt-175ct1", "idempotency_key": "k175ct1", "seats": 1}).encode()
    st1, _ = raw(ER, "POST", "/reserve", b1, dict(sign(KEY, "POST", "/reserve", b1), **{"Content-Type": "text/plain"}))
    b2 = json.dumps({"user_id": "rt-175ct2", "idempotency_key": "k175ct2", "seats": 1}).encode()
    st2, _ = raw(ER, "POST", "/reserve", b2, dict(sign(KEY, "POST", "/reserve", b2), **{"Content-Type": "application/x-www-form-urlencoded"}))
    ok = st1 in (200, 400) and st2 in (200, 400) and 500 not in (st1, st2) and conserved(ER) and alive(ER)
    return check("wire", "content-type mismatch (text/plain, form) on json body: no 5xx, conserved", ok, "st=%s,%s" % (st1, st2))
dy8_ct_mismatch()

def dy9_confirm_after_release():
    P = spawn_engine(8099, 10, ttl=30)
    try:
        if not wait_up(8099):
            return check("state", "confirm-after-release: fresh engine never came up", False, "spawn")
        a, st1, _ = hold("rt-175rel", "k175rel", 1, port=8099)
        if not a:
            return check("state", "confirm-after-release: setup failed, no false pass", False, "st1=%s" % st1)
        b = json.dumps({"reservation_id": a}).encode()
        str_, _ = raw(8099, "POST", "/release", b, sign(KEY, "POST", "/release", b, rid=a))
        bc = json.dumps({"reservation_id": a, "user_id": "rt-175rel"}).encode()
        st2, j2 = raw(8099, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
        s = seats(8099)
        ok = str_ == 200 and st2 != 200 and s.get("sold", 99) == 0 and conserved(8099)
        return check("state", "confirm after release with fresh rid: fails, no grant, conserved", ok, "rel=%s conf=%s s=%s" % (str_, st2, s))
    finally:
        P.terminate(); P.wait(timeout=5)
dy9_confirm_after_release()

def dy10_waitlist_ttl():
    P = spawn_engine(8096, 10, ttl=3)
    try:
        if not wait_up(8096):
            return check("state", "waitlist TTL: fresh engine never came up", False, "spawn")
        # 8 sold + one live 2-seat hold (left unconfirmed on purpose)
        rids = []
        for i, n in enumerate((4, 4)):
            a, st1, _ = hold("rt-175wA", "k175wA%d" % i, n, port=8096)
            if st1 != 200 or not a:
                return check("state", "waitlist TTL: hold setup failed, no false pass", False, "hold%d st=%s" % (i, st1))
            bc = json.dumps({"reservation_id": a, "user_id": "rt-175wA"}).encode()
            stc, _ = raw(8096, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
            if stc != 200:
                return check("state", "waitlist TTL: confirm setup failed, no false pass", False, "conf%d st=%s" % (i, stc))
        a, st1, _ = hold("rt-175wA", "k175wAh", 2, port=8096)
        if st1 != 200 or not a:
            return check("state", "waitlist TTL: hold setup failed, no false pass", False, "holdh st=%s" % st1)
        stw, jw = post(8096, "/waitlist", {"user_id": "rt-175wB", "idempotency_key": "k175wB" + uuid.uuid4().hex[:6], "seats": 1})
        b = json.dumps({"reservation_id": a}).encode()
        str_, _ = raw(8096, "POST", "/release", b, sign(KEY, "POST", "/release", b, rid=a))
        time.sleep(0.5)
        s1 = seats(8096)
        c, st2, _ = hold("rt-175wB", "k175wBc" + uuid.uuid4().hex[:6], 1, port=8096)   # promoted user claims
        s2 = seats(8096)
        time.sleep(3.6)   # hold ttl 3s
        st3 = None
        if c:
            bc = json.dumps({"reservation_id": c, "user_id": "rt-175wB"}).encode()
            st3, _ = raw(8096, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
        s3 = seats(8096)
        ok = stw == 200 and str_ == 200 and conserved(8096) \
             and (st3 is None or st3 != 200) and s3.get("held", 1) == 0 \
             and s3.get("free", 0) == s3.get("total", 0) - s3.get("sold", 0)
        return check("state", "waitlist-promoted hold honors ttl: expiry frees seat, late confirm fails", ok,
                     "st=%s,%s,%s s=%s->%s->%s" % (stw, str_, st3, s1, s2, s3))
    finally:
        P.terminate(); P.wait(timeout=5)
dy10_waitlist_ttl()

def dy11_webhook_replay():
    ev = {"type": "waitlist_fulfilled", "event_id": "rt-175-dup-" + uuid.uuid4().hex[:10], "user_id": "rt-175wR", "seats": 1}
    ev_id = ev["event_id"]
    body = json.dumps(ev).encode()
    st1, j1 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body)
    st2, j2 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body)
    log = os.path.join("/workspace/kv/examples/demo-app", "webhooks.jsonl")
    n = 0
    if os.path.exists(log):
        with open(log) as f:
            n = sum(1 for line in f if ev_id in line)
    ok = st1 == 200 and st2 == 200 and alive(AR, "/") and n == 2
    return check("app", "webhook duplicate delivery: 200 both, app alive (log append, no dedupe)", ok, "st=%s,%s n=%d" % (st1, st2, n))
dy11_webhook_replay()

def dy12_key_rotation_ip():
    P = spawn_engine(8097, 30, ttl=30, iprate=100, ipburst=300)
    try:
        if not wait_up(8097):
            return check("rate", "IP budget shared across keys: engine never came up", False, "spawn")
        counts = {KEY: [], KEY2: []}
        lock = threading.Lock()
        def worker(wid):
            for i in range(10):
                key = KEY if (wid + i) % 2 == 0 else KEY2
                body = json.dumps({"user_id": "kr%d-%d" % (wid, i), "idempotency_key": "kr%d-%d" % (wid, i), "seats": 1}).encode()
                st = raw(8097, "POST", "/reserve", body, sign(key, "POST", "/reserve", body))[0]
                with lock: counts[key].append(st)
        ths = [threading.Thread(target=worker, args=(w,)) for w in range(60)]
        for t in ths: t.start()
        for t in ths: t.join()
        lim1, lim2 = counts[KEY].count(429), counts[KEY2].count(429)
        allst = counts[KEY] + counts[KEY2]
        s = seats(8097)
        ok = lim1 > 0 and lim2 > 0 and 500 not in allst and conserved(8097) and alive(8097)
        return check("rate", "key rotation cannot dodge IP budget: both keys 429, no 5xx, conserved", ok,
                     "lim=%d,%d s=%s" % (lim1, lim2, s))
    finally:
        P.terminate(); P.wait(timeout=5)
dy12_key_rotation_ip()

# ---------------- report ----------------
fails = [r for r in results if not r[2]]
for cat, name, ok, detail in results:
    print(("PASS" if ok else "FAIL"), "|", cat, "|", name, "|", detail)
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
print("FINDINGS:", len(fails))
sys.exit(1 if fails else 0)
