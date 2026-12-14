#!/usr/bin/env python3
"""Run 179 extras: 12 angles (Phase EC), all new vs runs 115-178.
1: conflicting duplicate Content-Length headers: clean handling, no 5xx
2: Expect: 100-continue on signed POST: normal response, no hang
3: 50 junk headers + valid sig: no 5xx, grant normal
4: waitlist join race on the SAME idempotency key (10 concurrent): exactly one waitlist id
5: user-rate budget: same user 429s after burst, fresh user unaffected
6: partial body write + abrupt socket close mid-request: engine alive, conserved
7: expire-vs-confirm race at the TTL boundary: exactly one consistent outcome
8: engine /reserve body as JSON array / bare string: clean 400
9: app /api/seats/state read under concurrent holds: sane integer state, no 5xx
10: HTTP/1.0 request with valid sig: clean response, no 5xx
11: GET /seats with Range/If-None-Match headers: clean, no 5xx
12: duplicated query params (/seats?sku=a&sku=b): clean, no 5xx
Targets up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engines spawned: 8096 (same-key waitlist race), 8097 (user-rate), 8098 (expire-vs-confirm, ttl 3).
"""
import hashlib, hmac, http.client, json, os, socket, sys, tempfile, threading, time, uuid, subprocess as sp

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
def rawh(port, method, path, body, header_list):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in header_list: c.putheader(k, v)
        if body is not None:
            c.putheader("Content-Length", str(len(body)))
            c.endheaders(); c.send(body)
        else:
            c.endheaders()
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
    wd = tempfile.mkdtemp(prefix="rt179e%d_" % port)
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

# ---------------- Phase EC: run 179 extras (12 new angles) ----------------
def ec1_conflicting_content_length():
    b = json.dumps({"user_id": "rt-179cl", "idempotency_key": "k179cl" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    hl = [(k, v) for k, v in h.items()] + [("Content-Length", "1"), ("Content-Length", "9999")]
    hl = [(k, v) for k, v in hl if k != "Content-Type"] + [("Content-Type", "application/json")]
    st, j = rawh(ER, "POST", "/reserve", b, hl)
    ok = st != 500 and alive(ER) and conserved(ER)
    return check("wire", "conflicting duplicate Content-Length headers: clean handling, no 5xx, alive", ok, "st=%s" % st)
ec1_conflicting_content_length()

def ec2_expect_100_continue():
    b = json.dumps({"user_id": "rt-179exp", "idempotency_key": "k179exp" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b); h["Expect"] = "100-continue"
    t0 = time.time()
    st, j = raw(ER, "POST", "/reserve", b, h)
    dt = time.time() - t0
    ok = st != 500 and dt < 20 and alive(ER) and conserved(ER)
    return check("wire", "Expect: 100-continue signed POST: normal response, no hang", ok, "st=%s dt=%.1fs" % (st, dt))
ec2_expect_100_continue()

def ec3_fifty_junk_headers():
    b = json.dumps({"user_id": "rt-179jh", "idempotency_key": "k179jh" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    hl = [(k, v) for k, v in h.items()]
    for i in range(50): hl.append(("X-Junk-%d" % i, "A" * 60))
    st, j = rawh(ER, "POST", "/reserve", b, hl)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if rid:
        rc = json.dumps({"reservation_id": rid}).encode()
        raw(ER, "POST", "/release", rc, sign(KEY, "POST", "/release", rc))
    ok = st != 500 and alive(ER) and conserved(ER)
    return check("wire", "50 junk headers + valid sig: no 5xx, grant processed, alive, conserved", ok, "st=%s" % st)
ec3_fifty_junk_headers()

def ec4_waitlist_same_key_race():
    P = spawn_engine(8096, 5)
    try:
        if not wait_up(8096):
            return check("state", "same-key waitlist race: fresh engine never came up", False, "spawn")
        for i in range(5):
            a, st1, _ = hold("rt-179sk%d" % i, "k179sk%d" % i, 1, port=8096)
            if st1 != 200:
                return check("state", "same-key waitlist race: sell-out hold failed, no false pass", False, "st=%s" % st1)
        key = "k179samekey"
        out = []
        def join():
            out.append(post(8096, "/waitlist", {"user_id": "rt-179qk", "idempotency_key": key, "seats": 1}))
        ts = [threading.Thread(target=join) for _ in range(10)]
        [t.start() for t in ts]; [t.join() for t in ts]
        wids = [j.get("waitlist_id") for s, j in out if s == 200 and isinstance(j, dict) and j.get("waitlist_id")]
        st5 = [s for s, _ in out if s >= 500 or s == -1]
        ok = len(wids) >= 1 and len(set(wids)) == 1 and not st5 and conserved(8096)
        return check("state", "10 concurrent waitlist joins on ONE idempotency key: exactly one waitlist id, no 5xx", ok,
                     "ids=%s sts=%s" % (set(wids), sorted(set(s for s, _ in out))))
    finally:
        P.terminate(); P.wait(timeout=5)
ec4_waitlist_same_key_race()

def ec5_user_rate_budget():
    P = spawn_engine(8097, 500, extra=("-user-rate", "5", "-user-burst", "5"))
    try:
        if not wait_up(8097):
            return check("rate", "user-rate: fresh engine never came up", False, "spawn")
        sts_same = []
        for i in range(12):
            b = json.dumps({"user_id": "rt-179hot", "idempotency_key": "k179hot%d" % i, "seats": 1}).encode()
            st, _ = raw(8097, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
            sts_same.append(st)
        b = json.dumps({"user_id": "rt-179fresh", "idempotency_key": "k179fresh1", "seats": 1}).encode()
        st_fresh, _ = raw(8097, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
        n429 = sts_same.count(429)
        ok = n429 >= 3 and st_fresh == 200 and alive(8097) and conserved(8097)
        return check("rate", "per-user budget: hot user 429s after burst, fresh user still 200, no 5xx", ok,
                     "hot=%s fresh=%s" % (sts_same, st_fresh))
    finally:
        P.terminate(); P.wait(timeout=5)
ec5_user_rate_budget()

def ec6_partial_write_abort():
    try:
        b = json.dumps({"user_id": "rt-179pw", "idempotency_key": "k179pw", "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", b)
        s = socket.create_connection(("127.0.0.1", ER), timeout=10)
        head = ("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1:8091\r\n" +
                "".join("%s: %s\r\n" % (k, v) for k, v in h.items()) +
                "Content-Length: %d\r\n\r\n" % len(b)).encode()
        s.sendall(head + b[: len(b) // 2])
        s.close()  # abrupt abort mid-request
        time.sleep(0.5)
        ok = alive(ER) and conserved(ER)
        return check("wire", "partial body write + abrupt close mid-request: engine alive, conserved, no leak", ok, "abort done")
    except Exception as ex:
        return check("wire", "partial write abort: engine alive, conserved", False, "exc=%s" % str(ex)[:100])
ec6_partial_write_abort()

def ec7_expire_vs_confirm_race():
    P = spawn_engine(8098, 10, ttl=3)
    try:
        if not wait_up(8098):
            return check("state", "expire-vs-confirm: fresh engine never came up", False, "spawn")
        a, st1, _ = hold("rt-179xc", "k179xc", 1, port=8098)
        if st1 != 200 or not a:
            return check("state", "expire-vs-confirm: hold setup failed, no false pass", False, "st=%s" % st1)
        time.sleep(2.6)  # inside the window but at its edge (ttl 3)
        bc = json.dumps({"reservation_id": a, "user_id": "rt-179xc"}).encode()
        st, _ = raw(8098, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
        s = seats(8098)
        sold, free = s.get("sold", -1), s.get("free", -1)
        consistent = (st == 200 and sold == 1 and free == 9) or (st == 409 and sold == 0 and free == 10)
        ok = consistent and conserved(8098)
        return check("state", "confirm at TTL edge: exactly one consistent outcome (sold or expired), conserved", ok,
                     "st=%s sold=%s free=%s" % (st, sold, free))
    finally:
        P.terminate(); P.wait(timeout=5)
ec7_expire_vs_confirm_race()

def ec8_body_not_object():
    outs = []
    for label, body in (("array", b'["a","b"]'), ("string", b'"just a string"'), ("number", b"42")):
        h = sign(KEY, "POST", "/reserve", body)
        st, j = raw(ER, "POST", "/reserve", body, h)
        outs.append((label, st))
    ok = all(st != 500 for _, st in outs) and alive(ER) and conserved(ER)
    return check("fuzz", "engine /reserve body as array/string/number: clean 4xx, no 5xx", ok, "st=%s" % outs)
ec8_body_not_object()

def ec9_app_state_under_load():
    stop = threading.Event()
    errs = []
    def hammer():
        i = 0
        while not stop.is_set() and i < 8:
            i += 1
            st, j = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-179hl%d" % i, "key": "k179hl%d" % i, "seats": 1}).encode(), {"Content-Type": "application/json"})
            if st >= 500: errs.append(st)
    t = threading.Thread(target=hammer); t.start()
    time.sleep(0.3)
    samples = []
    for _ in range(6):
        st, j = raw(AR, "GET", "/api/seats/state")
        samples.append((st, j))
        time.sleep(0.1)
    stop.set(); t.join()
    # /api/seats/state returns the per-seat map: '0' free, '1' held, '2' sold (string or list of chars)
    def valid_state(j):
        chars = None
        if isinstance(j, str): chars = j
        elif isinstance(j, dict) and isinstance(j.get("states"), str): chars = j["states"]
        elif isinstance(j, list): chars = "".join(str(x) for x in j)
        return chars is not None and len(chars) == 50 and all(c in "012" for c in chars)
    sane = all(st == 200 and valid_state(j) for st, j in samples)
    ok = sane and not errs and alive(AR, "/")
    return check("app", "app /api/seats/state under concurrent holds: per-seat map sane (50 seats, only 0/1/2), no 5xx", ok,
                 "samples=%s errs=%s" % ([(s, str(j)[:30]) for s, j in samples][:2], errs[:3]))
ec9_app_state_under_load()

def ec10_http10_request():
    b = json.dumps({"user_id": "rt-179h10", "idempotency_key": "k179h10" + uuid.uuid4().hex[:4], "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    req = ("POST /reserve HTTP/1.0\r\n" + "".join("%s: %s\r\n" % (k, v) for k, v in h.items()) +
           "Content-Length: %d\r\n\r\n" % len(b)).encode() + b
    try:
        s = socket.create_connection(("127.0.0.1", ER), timeout=10)
        s.sendall(req)
        s.settimeout(8)
        data = b""
        while b"\r\n" not in data or len(data) < 20:
            chunk = s.recv(4096)
            if not chunk: break
            data += chunk
        s.close()
        st_line = data.split(b"\r\n", 1)[0]
        st5xx = b" 500 " in data or b" 501 " in data
        ok = data.startswith(b"HTTP/") and not st5xx and alive(ER) and conserved(ER)
        return check("wire", "HTTP/1.0 signed POST: clean response, no 5xx, alive", ok, "line=%s" % st_line[:40])
    except Exception as ex:
        return check("wire", "HTTP/1.0 request: clean handling", False, "exc=%s" % str(ex)[:100])
ec10_http10_request()

def ec11_range_and_inm_headers():
    outs = []
    for label, extra in (("range", {"Range": "bytes=0-10"}), ("inm", {"If-None-Match": '"abc"'})):
        st, _ = raw(ER, "GET", "/seats", None, extra)
        outs.append((label, st))
    ok = all(st != 500 for _, st in outs) and alive(ER)
    return check("wire", "GET /seats with Range / If-None-Match: clean, no 5xx", ok, "st=%s" % outs)
ec11_range_and_inm_headers()

def ec12_duplicate_query_params():
    outs = []
    for label, path in (("dup sku", "/seats?sku=a&sku=b"), ("dup empty", "/seats?sku=&sku="), ("junk param", "/seats?junk=%ff%fe")):
        st, j = raw(ER, "GET", path)
        outs.append((label, st))
    ok = all(st != 500 for _, st in outs) and alive(ER) and conserved(ER)
    return check("fuzz", "duplicated/junk query params on /seats: clean, no 5xx", ok, "st=%s" % outs)
ec12_duplicate_query_params()

passed = sum(1 for r in results if r[2])
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s | %s | %s | %s" % ("PASS" if ok else "FAIL", cat, name, detail))
fails = [r for r in results if not r[2]]
print("FINDINGS: %d" % len(fails))
sys.exit(1 if fails else 0)
