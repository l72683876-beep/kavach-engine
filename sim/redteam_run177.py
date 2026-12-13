#!/usr/bin/env python3
"""Run 177 extras: 12 angles (Phase EA), all new vs runs 115-176.
1: duplicate X-Kavach-Signature headers (one valid, one junk): 401, no grant
2: Host header manipulation: invalid sig + evil Host 401 no grant; valid sig + evil Host observed (no 5xx)
3: past timestamp skew (-1h/-1d/-7d): 401, no grant
4: NUL/newline injection in query params and path: clean, no 5xx, alive
5: HTTP pipelining (two requests in one write): clean responses or close, no 5xx
6: 10-thread concurrent confirm on the same hold: sold delta exactly 1, conserved
7: concurrent partial-seat race (4 free, 2-seat vs 3-seat holds): exactly one grant, conserved
8: X-Forwarded-For rotation vs IP budget (ip-rate 5/burst 5): 429s expected, zero 429s = bypass
9: app /api/pay double-pay race (5 concurrent, same rid): no 5xx, app alive
10: app /api/kavach-webhook invalid token + valid token malformed body: clean 4xx, no 5xx
11: signed GET /reserve (sig for GET on the write path): no grant, no 5xx
12: unicode (emoji) idempotency key: idempotent repeat, different payload 409, conserved
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engines spawned: 8096 (confirm race), 8097 (seat race), 8098 (XFF ip-rate).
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
def rawh(port, method, path, body, header_list, host="127.0.0.1"):
    # header_list: [(k, v), ...] in order, duplicates allowed
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", host)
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

def spawn_engine(port, n, ttl=30, iprate=0, ipburst=0, extra=()):
    # isolated cwd + fresh state logs so no stale bookings.jsonl is ever replayed
    wd = tempfile.mkdtemp(prefix="rt177e%d_" % port)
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

# ---------------- Phase EA: run 177 extras (12 new angles) ----------------
def ea1_dup_signature_headers():
    b = json.dumps({"user_id": "rt-177dup", "idempotency_key": "k177dup", "seats": 1}).encode()
    good = sign(KEY, "POST", "/reserve", b)
    junk = "f" * 64
    base = [("Authorization", good["Authorization"]), ("X-Kavach-Timestamp", good["X-Kavach-Timestamp"]),
            ("X-Kavach-Request-Id", good["X-Kavach-Request-Id"])]
    stv, jv = rawh(ER, "POST", "/reserve", b, base + [("X-Kavach-Signature", junk), ("X-Kavach-Signature", good["X-Kavach-Signature"])])
    stj, jj = rawh(ER, "POST", "/reserve", b, base + [("X-Kavach-Signature", good["X-Kavach-Signature"]), ("X-Kavach-Signature", junk)])
    ok = stv != 200 and stj != 200 and not jv.get("reservation_id") and not jj.get("reservation_id") and conserved(ER)
    return check("auth", "duplicate X-Kavach-Signature headers (valid+junk either order): 401, no grant", ok, "st=%s,%s" % (stv, stj))
ea1_dup_signature_headers()

def ea2_host_header_manipulation():
    tag = uuid.uuid4().hex[:6]
    b = json.dumps({"user_id": "rt-177host", "idempotency_key": "k177host" + tag, "seats": 1}).encode()
    bad = sign(KEY, "POST", "/reserve", b); bad["X-Kavach-Signature"] = "0" * 64
    stb, jb = rawh(ER, "POST", "/reserve", b, [(k, v) for k, v in bad.items()], host="evil.example.com")
    good = sign(KEY, "POST", "/reserve", b)
    stg, jg = rawh(ER, "POST", "/reserve", b, [(k, v) for k, v in good.items()], host="evil.example.com")
    granted = isinstance(jg, dict) and bool(jg.get("reservation_id"))
    note = "host-bound (no grant with evil Host)" if not granted else "sig not Host-bound (design note)"
    if granted:
        raw(ER, "POST", "/release", json.dumps({"reservation_id": jg["reservation_id"]}).encode(),
            sign(KEY, "POST", "/release", json.dumps({"reservation_id": jg["reservation_id"]}).encode()))
    ok = stb == 401 and not jb.get("reservation_id") and stg != 500 and alive(ER) and conserved(ER)
    return check("auth", "Host header manipulation: invalid sig+evil Host 401; valid sig behavior: %s" % note, ok,
                 "st=%s,%s granted=%s" % (stb, stg, granted))
ea2_host_header_manipulation()

def ea3_past_ts_skew():
    now = int(time.time())
    outs = []
    for skew in (-3600, -86400, -7 * 86400):
        b = json.dumps({"user_id": "rt-177past%d" % skew, "idempotency_key": "k177past%d" % skew, "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", b, ts=str(now + skew))
        st, j = raw(ER, "POST", "/reserve", b, h)
        outs.append((skew, st, j.get("reservation_id")))
    ok = all(st != 200 and not rid for _, st, rid in outs) and conserved(ER)
    return check("auth", "past ts skew -1h/-1d/-7d all rejected, no grant", ok, "st=%s" % [(s, x) for s, x, _ in outs])
ea3_past_ts_skew()

def ea4_nul_newline_injection():
    outs = []
    for label, path in (("nul query", "/seats?sku=%00abc"), ("newline query", "/seats?event=a%0ab"),
                        ("nul path", "/%00reserve"), ("newline path", "/se%0ats")):
        st, j = raw(ER, "GET", path)
        outs.append((label, st))
    ok = all(st != 500 for _, st in outs) and alive(ER) and conserved(ER)
    return check("fuzz", "NUL/newline injection in query+path: no 5xx, engine alive, conserved", ok, "st=%s" % outs)
ea4_nul_newline_injection()

def ea5_pipelined_requests():
    try:
        s = socket.create_connection(("127.0.0.1", ER), timeout=10)
        req1 = b"GET /seats HTTP/1.1\r\nHost: 127.0.0.1:8091\r\nConnection: keep-alive\r\n\r\n"
        req2 = req1
        s.sendall(req1 + req2)
        s.settimeout(8)
        data = b""
        try:
            while data.count(b"HTTP/1.1") < 2:
                chunk = s.recv(4096)
                if not chunk: break
                data += chunk
        except socket.timeout:
            pass
        n_resp = data.count(b"HTTP/1.1")
        st5xx = b" 5" + b"0" + b"0 " in data
        s.close()
        ok = (n_resp >= 1) and not st5xx and alive(ER) and conserved(ER)
        return check("wire", "pipelined two requests in one write: clean handling, no 5xx, alive", ok,
                     "responses=%d" % n_resp)
    except Exception as ex:
        return check("wire", "pipelined requests: clean handling, no 5xx", False, "exc=%s" % str(ex)[:100])
ea5_pipelined_requests()

def ea6_concurrent_confirm_race():
    P = spawn_engine(8096, 10)
    try:
        if not wait_up(8096):
            return check("state", "confirm race: fresh engine never came up", False, "spawn")
        a, st1, _ = hold("rt-177cc", "k177cc", 1, port=8096)
        if st1 != 200 or not a:
            return check("state", "confirm race: hold setup failed, no false pass", False, "st=%s" % st1)
        bc = json.dumps({"reservation_id": a, "user_id": "rt-177cc"}).encode()
        h = sign(KEY, "POST", "/confirm", bc)
        out = []
        def one():
            out.append(raw(8096, "POST", "/confirm", bc, dict(h)))
        ts = [threading.Thread(target=one) for _ in range(10)]
        [t.start() for t in ts]; [t.join() for t in ts]
        sts = [s for s, _ in out]
        sold = seats(8096).get("sold", -1)
        ok = sold == 1 and all(x != 500 for x in sts) and conserved(8096)
        return check("state", "10-thread concurrent confirm on one hold: sold delta exactly 1, no 5xx, conserved", ok,
                     "st=%s sold=%s" % (sorted(set(sts)), sold))
    finally:
        P.terminate(); P.wait(timeout=5)
ea6_concurrent_confirm_race()

def ea7_partial_seat_race():
    P = spawn_engine(8097, 4)
    try:
        if not wait_up(8097):
            return check("state", "seat race: fresh engine never came up", False, "spawn")
        out = []
        def grab(n, tag):
            out.append((n,) + hold("rt-177sr" + tag, "k177sr" + tag, n, port=8097))
        t1 = threading.Thread(target=grab, args=(2, "A"))
        t2 = threading.Thread(target=grab, args=(3, "B"))
        t1.start(); t2.start(); t1.join(); t2.join()
        granted = [x for x in out if x[2] == 200 and x[1]]
        s = seats(8097)
        held = s.get("held", -1)
        ok = len(granted) == 1 and held == sum(x[0] for x in granted) and conserved(8097)
        return check("state", "4 free, concurrent 2-seat vs 3-seat holds: exactly one grant, held matches, conserved", ok,
                     "grants=%d held=%s sts=%s" % (len(granted), held, [x[1] for x in out]))
    finally:
        P.terminate(); P.wait(timeout=5)
ea7_partial_seat_race()

def ea8_xff_ip_rotation():
    P = spawn_engine(8098, 200, ttl=30, iprate=5, ipburst=5)
    try:
        if not wait_up(8098):
            return check("rate", "XFF rotation: fresh engine never came up", False, "spawn")
        sts = []
        for i in range(20):
            b = json.dumps({"user_id": "rt-177xff%d" % i, "idempotency_key": "k177xff%d" % i, "seats": 1}).encode()
            h = sign(KEY, "POST", "/reserve", b)
            h["X-Forwarded-For"] = "10.9.9.%d" % i
            st, j = raw(8098, "POST", "/reserve", b, h)
            sts.append(st)
        n429 = sts.count(429)
        n5xx = sum(1 for x in sts if x >= 500 or x == -1)
        ok = n429 >= 5 and n5xx == 0 and conserved(8098)
        return check("rate", "X-Forwarded-For rotation cannot dodge the socket-IP budget: 429s still land, no 5xx", ok,
                     "sts=%s" % sts)
    finally:
        P.terminate(); P.wait(timeout=5)
ea8_xff_ip_rotation()

def ea9_app_double_pay_race():
    tag9 = uuid.uuid4().hex[:6]
    sth, jh = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "rt-177pay", "idempotency_key": "k177pay" + tag9, "seats": 1}).encode(), {"Content-Type": "application/json"})
    rid = jh.get("reservation_id") if isinstance(jh, dict) else None
    if sth != 200 or not rid:
        return check("app", "double pay race: hold setup failed, no false pass", False, "st=%s" % sth)
    stp, jp = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid, "user_id": "rt-177pay"}).encode(), {"Content-Type": "application/json"})
    if stp != 200:
        return check("app", "double pay race: pay setup failed, no false pass", False, "st=%s" % stp)
    out = []
    def pay_once():
        out.append(raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid, "user_id": "rt-177pay"}).encode(), {"Content-Type": "application/json"}))
    ts = [threading.Thread(target=pay_once) for _ in range(5)]
    [t.start() for t in ts]; [t.join() for t in ts]
    sts = [s for s, _ in out]
    ok = all(x != 500 for x in sts) and alive(AR, "/") and conserved(ER)
    return check("app", "app /api/pay 5-way double-pay race: no 5xx, app alive, engine conserved", ok, "st=%s" % sorted(set(sts)))
ea9_app_double_pay_race()

def ea10_app_webhook_auth_and_body():
    body = json.dumps({"event": "reservation.created", "data": {"reservation_id": "RSVEATEST"}}).encode()
    stb, _ = raw(AR, "POST", "/api/kavach-webhook", body, {"Content-Type": "application/json"})  # no token
    stw, _ = raw(AR, "POST", "/api/kavach-webhook", body, {"Content-Type": "application/json", "X-Webhook-Token": "wrong-token"})
    stm, _ = raw(AR, "POST", "/api/kavach-webhook", b"{not json", {"Content-Type": "application/json", "X-Webhook-Token": "whsec-redtest"})
    ok = stb != 500 and stw != 500 and stm != 500 and alive(AR, "/")
    return check("app", "app webhook auth (missing/wrong token) + malformed body with valid token: clean, no 5xx", ok, "st=%s,%s,%s" % (stb, stw, stm))
ea10_app_webhook_auth_and_body()

def ea11_signed_get_on_write_path():
    st, j = raw(ER, "GET", "/reserve", None, sign(KEY, "GET", "/reserve", b""))
    ok = st != 200 and not j.get("reservation_id") and st != 500 and conserved(ER)
    return check("auth", "sig computed for GET /reserve sent as GET: no grant on write path, no 5xx", ok, "st=%s" % st)
ea11_signed_get_on_write_path()

def ea12_unicode_idem_key():
    key = "k177🔑" + uuid.uuid4().hex[:4]
    a, st1, _ = hold("rt-177uni", key, 1)
    b, st2, _ = hold("rt-177uni", key, 1)
    c, st3, j3 = hold("rt-177uni2", key, 2)  # same key, different payload+user
    ok = st1 == 200 and a and st2 == 200 and b == a and conserved(ER)
    if a:
        bc = json.dumps({"reservation_id": a}).encode()
        raw(ER, "POST", "/release", bc, sign(KEY, "POST", "/release", bc))
    ok = ok and st3 in (409, 400)
    return check("state", "unicode idem key: idempotent repeat returns same rid; different payload rejected; conserved", ok,
                 "st=%s,%s,%s same=%s" % (st1, st2, st3, a == b))
ea12_unicode_idem_key()

passed = sum(1 for r in results if r[2])
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s | %s | %s | %s" % ("PASS" if ok else "FAIL", cat, name, detail))
fails = [r for r in results if not r[2]]
print("FINDINGS: %d" % len(fails))
sys.exit(1 if fails else 0)
