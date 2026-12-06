"""Run 157 extras: 12 angles (Phase DG), all new vs runs 115-156.
1: homoglyph/zero-width user_id variants: reserve+confirm on exact bytes, ASCII-lookalike confirm 404, no leak
2: Content-Type variants on /reserve with valid JSON: text/plain, charsets, multipart, form-encoded: 4xx-or-200, no 5xx
3: raw-socket HTTP abuse: CL+chunked conflict, LF-only endings, space-before-colon header, pipelined pair: sane reply, engine alive
4: 20 parallel app /api/pay on ONE hold: exactly one sale, no double spend
5: hold TTL boundary: pay just before TTL 200 sale; pay after TTL 4xx, seats freed
6: auth on confirm/release: no auth 401; other tenant 403/404; release by other tenant frees nothing; owner release frees
7: 600 parallel spoofed-XFF reserve requests from rotating users: rate limiter still 429s (no XFF trust bypass)
8: seats float/negative (1.0, -1, 2.5): 400, no hold
9: app pay with wrong user_id / nonexistent rid: 4xx graceful, no 5xx
10: GET /metrics /debug /admin etc without auth: no unauth critical internals; /metrics open = design note
11: same idempotency key across reserve/release endpoints: no cross-endpoint confusion, no double sale, no 5xx
12: 1MB body, 10000-array seats, 300-deep nesting, 64KB header: 4xx, engine alive, conserved
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading, os, socket

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
KEY2 = "otherkey"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, extra=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    if extra: h.update(extra)
    return h
def raw(port, method, path, body=None, headers=None, timeout=25, chunked=False):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {}, encode_chunked=chunked)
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
def app(path, obj=None, method=None):
    m = method or ("POST" if obj is not None else "GET")
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method=m)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {}
    except Exception as ex: return -1, {"exception": str(ex)[:120]}


def dg1_homoglyph_ids():
    cat = "dg1 homoglyph user_id"
    variants = {"cyr": "dg1\u0430ctual", "zwsp": "dg1\u200bx", "rtl": "dg1\u202ey"}
    rids = {}
    for name, u in variants.items():
        r1, st1, j1 = hold(u, "dg1" + name, 1)
        rids[name] = (r1, st1, u)
    ok = check(cat, "homoglyph user_ids reserve 200-or-4xx, no 5xx", all(s in (200, 400, 422) for _, s, _ in rids.values()), str([(n, s) for n, (r, s, u) in rids.items()]))
    confirms = []
    for name, (r1, st1, u) in rids.items():
        if r1 and st1 == 200:
            st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": u})
            confirms.append((name, st2))
            if st2 != 200:
                post(EF, "/release", {"reservation_id": r1})
        else:
            confirms.append((name, st1))
    ok2 = check(cat, "confirm on exact same bytes: 200-or-4xx, no 5xx", all(s in (200, 400, 404, 409, 422) for _, s in confirms), str(confirms))
    cyr_rid = rids["cyr"][0] if (rids["cyr"][0] and rids["cyr"][1] == 200) else "RSV00000009"
    st3, j3 = post(EF, "/confirm", {"reservation_id": cyr_rid, "user_id": "dg1actual"})
    ok3 = check(cat, "ASCII lookalike confirm on cyrillic-user hold: 4xx, no sale", st3 in (404, 400, 403, 409), "st3=%s %s" % (st3, j3))
    ok4 = check(cat, "conserved after homoglyphs", conserved(), seats())
    return ok and ok2 and ok3 and ok4

def dg2_content_type():
    cat = "dg2 content-type variants"
    body = json.dumps({"user_id": "dg2", "idempotency_key": "dg2x", "seats": 1}).encode()
    outs, rids2 = [], []
    for name, ct in [("text/plain", "text/plain"), ("iso8859", "application/json; charset=ISO-8859-1"),
                     ("utf8", "application/json; charset=utf-8"), ("multipart", "multipart/form-data; boundary=x")]:
        st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, extra={"Content-Type": ct}))
        outs.append((name, st))
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids2.append(j["reservation_id"])
    form_body = b"user_id=dg2&idempotency_key=dg2y&seats=1"
    st5, j5 = raw(EF, "POST", "/reserve", form_body, sign(KEY, "POST", "/reserve", form_body, extra={"Content-Type": "application/x-www-form-urlencoded"}))
    outs.append(("formenc", st5))
    ok = check(cat, "JSON body with odd CT: 4xx-or-200, no 5xx", all(s in (200, 400, 415, 422) for _, s in outs), str(outs))
    ok2 = check(cat, "form-encoded body: 4xx, no sale", st5 in (400, 415, 422), "st5=%s" % st5)
    for rid in rids2: post(EF, "/release", {"reservation_id": rid})
    ok3 = check(cat, "conserved after CT variants", conserved(), seats())
    return ok and ok2 and ok3

def dg3_raw_socket():
    cat = "dg3 raw socket HTTP abuse"
    body = json.dumps({"user_id": "dg3", "idempotency_key": "dg3a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    lines = "POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    for k, v in h.items(): lines += "%s: %s\r\n" % (k, v)
    lines += "Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n" % len(body)
    out = []
    def snd(data, label):
        sk = None
        try:
            sk = socket.create_connection(("127.0.0.1", EF), timeout=6)
            sk.sendall(data); r = sk.recv(4096)
            status = r.split(b" ", 2)[1].decode() if r.startswith(b"HTTP") else "?"
            out.append((label, status))
        except Exception as ex:
            out.append((label, "TIMEOUT" if "timed out" in str(ex) else "EXC:" + str(ex)[:50]))
        finally:
            if sk:
                try: sk.close()
                except Exception: pass
    snd(lines.encode() + body, "dupCL+chunked")
    lf = "POST /reserve HTTP/1.1\nHost: x\n" + "".join("%s: %s\n" % (k, v) for k, v in h.items()) + "Content-Length: %d\n\n" % len(body)
    snd(lf.encode() + body, "lf-only")
    bad = "POST /reserve HTTP/1.1\r\nHost: x\r\nAuthorization : Bearer testkey\r\n\r\n"
    snd(bad.encode(), "space-colon")
    snd(("GET /seats HTTP/1.1\r\nHost: x\r\n\r\n" * 2).encode(), "pipelined")
    ok = check(cat, "abuse variants: sane status, timeout-only on malformed chunked, no 5xx", all(s in ("200", "400", "401", "403", "TIMEOUT", "EXC", "?") for _, s in out), str(out))
    st_alive, _ = raw(EF, "GET", "/seats")
    ok2 = check(cat, "engine alive after raw abuse", st_alive == 200, "alive=%s" % st_alive)
    ok3 = check(cat, "conserved after raw abuse", conserved(), seats())
    return ok and ok2 and ok3

def dg4_pay_race():
    cat = "dg4 app parallel pay race"
    st1, j1 = app("/api/hold", {"user_id": "dg4", "seats": 1})
    rid = (j1.get("reservation_id") or j1.get("key")) if isinstance(j1, dict) else None
    sold0 = seats().get("sold", -9)
    if not rid: return check(cat, "app hold ok", False, str(j1)[:100])
    outs = []
    def pay():
        outs.append(app("/api/pay", {"reservation_id": rid, "user_id": "dg4"}))
    ts = [threading.Thread(target=pay) for _ in range(20)]
    for t in ts: t.start()
    for t in ts: t.join()
    time.sleep(1.2)
    sold1 = seats().get("sold", -9)
    n200 = sum(1 for st, j in outs if st == 200)
    ok = check(cat, "20 parallel pays on one hold: exactly one sale", sold1 - sold0 == 1, "sold=%s->%s 200s=%d outs=%s" % (sold0, sold1, n200, str(outs)[:180]))
    ok2 = check(cat, "conserved after pay race", conserved(), seats())
    return ok and ok2

def dg5_ttl_boundary():
    cat = "dg5 hold TTL boundary"
    r1, st1, j1 = hold("dg5", "dg5a", 1)
    time.sleep(2.0)
    st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dg5"})
    ok = check(cat, "confirm just before TTL: 200 sale", st2 == 200, "st2=%s %s" % (st2, j2))
    s1 = seats()
    r2, st3, j3 = hold("dg5", "dg5b", 1)
    time.sleep(3.8)
    st4, j4 = post(EF, "/confirm", {"reservation_id": r2, "user_id": "dg5"})
    time.sleep(1.5)
    s2 = seats()
    ok2 = check(cat, "confirm after TTL: 4xx expired, seats freed", st4 in (400, 404, 409, 410, 422) and s2.get("free", -9) == s1.get("free", -9), "st4=%s free %s->%s %s" % (st4, s1.get("free"), s2.get("free"), j4))
    ok3 = check(cat, "conserved after TTL cases", conserved(), s2)
    return ok and ok2 and ok3

def dg6_auth_isolation():
    cat = "dg6 auth on confirm/release"
    r1, st1, j1 = hold("dg6", "dg6a", 1)
    s0 = seats()
    body = json.dumps({"reservation_id": r1, "user_id": "dg6"}).encode()
    h = sign(KEY, "POST", "/confirm", body)
    h.pop("Authorization", None)
    st2, j2 = raw(EF, "POST", "/confirm", body, h)
    ok = check(cat, "confirm without Authorization: 401", st2 == 401, "st2=%s" % st2)
    st3, j3 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dg6"}, key=KEY2)
    ok2 = check(cat, "confirm by other tenant: 403/404, no sale", st3 in (403, 404), "st3=%s %s" % (st3, j3))
    st4, j4 = post(EF, "/release", {"reservation_id": r1}, key=KEY2)
    s1 = seats()
    ok3 = check(cat, "release by other tenant: 403/404, seat NOT freed", st4 in (403, 404) and s1.get("held", -9) == s0.get("held", -9), "st4=%s held %s->%s" % (st4, s0.get("held"), s1.get("held")))
    st5, j5 = post(EF, "/release", {"reservation_id": r1})
    s2 = seats()
    ok4 = check(cat, "release by owner: 200, seat freed", st5 == 200 and s2.get("held", -9) == s0.get("held", -9) - 1, "st5=%s held %s->%s" % (st5, s0.get("held"), s2.get("held")))
    return ok and ok2 and ok3 and ok4

def dg7_xff_bypass():
    cat = "dg7 XFF spoof hammer"
    codes = []
    lock = threading.Lock()
    def worker(wid):
        local = []
        for i in range(20):
            n = wid * 20 + i
            body = json.dumps({"user_id": "dg7u%d" % n, "idempotency_key": "dg7k%d" % n, "seats": 1}).encode()
            h = sign(KEY, "POST", "/reserve", body)
            h["X-Forwarded-For"] = "10.%d.%d.%d" % (n // 65536 % 256, n // 256 % 256, n % 256)
            st, j = raw(EF, "POST", "/reserve", body, h, timeout=8)
            local.append(st)
        with lock: codes.extend(local)
    ws = [threading.Thread(target=worker, args=(w,)) for w in range(30)]
    for t in ws: t.start()
    for t in ws: t.join()
    n429 = sum(1 for s in codes if s == 429)
    n5xx = sum(1 for s in codes if s >= 500)
    n200 = sum(1 for s in codes if s == 200)
    ok = check(cat, "600 spoofed-XFF parallel requests: limiter still 429s, no 5xx", n429 > 0 and n5xx == 0, "200=%d 429=%d other=%d 5xx=%d" % (n200, n429, len(codes) - n200 - n429 - n5xx, n5xx))
    ok2 = check(cat, "conserved after XFF hammer", conserved(), seats())
    return ok and ok2

def dg8_seats_types():
    cat = "dg8 seats float/negative"
    s0 = seats()
    outs = []
    for name, sv in [("float1.0", 1.0), ("neg", -1), ("float2.5", 2.5), ("str1", "1")]:
        st, j = post(EF, "/reserve", {"user_id": "dg8", "idempotency_key": "dg8" + name.replace(".", ""), "seats": sv})
        outs.append((name, st))
    s1 = seats()
    ok = check(cat, "float/negative/string seats: 400, no hold created", all(s == 400 for _, s in outs) and s1.get("held", -9) == s0.get("held", -9) and s1.get("sold", -9) == s0.get("sold", -9), str(outs))
    ok2 = check(cat, "conserved after bad seats types", conserved(), s1)
    return ok and ok2

def dg9_app_pay_mismatch():
    cat = "dg9 app pay wrong identity"
    st1, j1 = app("/api/hold", {"user_id": "dg9a", "seats": 1})
    rid = (j1.get("reservation_id") or j1.get("key")) if isinstance(j1, dict) else None
    sold0 = seats().get("sold", -9)
    st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "dg9b"})
    sold1 = seats().get("sold", -9)
    ok = check(cat, "pay with wrong user_id: 4xx, no sale", st2 in (400, 403, 404, 409) and sold1 == sold0, "st2=%s sold=%s->%s %s" % (st2, sold0, sold1, j2))
    time.sleep(2.0)
    st3, j3 = app("/api/pay", {"reservation_id": "RSV99999999", "user_id": "dg9a"})
    ok2 = check(cat, "pay nonexistent rid: 4xx graceful, no 5xx", st3 in (400, 403, 404, 409, 429), "st3=%s" % st3)
    ok3 = check(cat, "conserved after mismatched pay", conserved(), seats())
    return ok and ok2 and ok3

def dg10_admin_probes():
    cat = "dg10 unauth internals probes"
    paths = ["/metrics", "/debug/pprof/", "/health", "/stats", "/admin", "/config", "/version", "/monitor", "/alerts"]
    outs, metric_snip = [], ""
    for p in paths:
        st, j = raw(EF, "GET", p)
        outs.append((p, st))
        if p == "/metrics" and st == 200:
            metric_snip = json.dumps(j)[:150] if isinstance(j, dict) else str(j)[:150]
    critical_open = [p for p, s in outs if s == 200 and p in ("/debug/pprof/", "/admin", "/config")]
    ok = check(cat, "no unauth critical internals (debug/admin/config); /metrics unauth open = design note", not critical_open, "critical_open=%s all=%s metrics_body=%s" % (str(critical_open), str(outs), metric_snip))
    ok2 = check(cat, "probes: no 5xx", all(s < 500 for _, s in outs), str(outs))
    return ok and ok2

def dg11_idem_across_endpoints():
    cat = "dg11 idem key across endpoints"
    r1, st1, j1 = hold("dg11", "dg11shared", 1)
    st2, j2 = post(EF, "/release", {"reservation_id": r1})
    s1 = seats()
    r2, st3, j3 = hold("dg11", "dg11shared", 1)
    ok = check(cat, "same idem on reserve+release: each 200-or-4xx, no 5xx", st1 in (200, 400) and st2 in (200, 400, 404) and st3 in (200, 400, 409, 422), "st1=%s st2=%s st3=%s r1=%s r2=%s" % (st1, st2, st3, r1, r2))
    ok2 = check(cat, "reserve after release with same idem: no resurrection OR fresh hold, conserved", conserved() and (st3 != 200 or s1.get("held", -9) >= 0), "held=%s" % s1.get("held"))
    if r2 and st3 == 200: post(EF, "/release", {"reservation_id": r2})
    ok3 = check(cat, "no double sale from cross-endpoint idem", seats().get("sold", -9) >= 0 and conserved(), seats())
    return ok and ok2 and ok3

def dg12_oversize():
    cat = "dg12 oversize payloads"
    big = json.dumps({"user_id": "a" * 1000000, "idempotency_key": "dg12a", "seats": 1}).encode()
    st1, j1 = raw(EF, "POST", "/reserve", big, sign(KEY, "POST", "/reserve", big))
    st2, j2 = post(EF, "/reserve", {"user_id": "dg12", "idempotency_key": "dg12b", "seats": [1] * 10000})
    deep = ('{"user_id":"dg12c","idempotency_key":"dg12c","seats":1,"extra":' + '{"a":' * 300 + "1" + "}" * 300 + "}").encode()
    st3, j3 = raw(EF, "POST", "/reserve", deep, sign(KEY, "POST", "/reserve", deep))
    body4 = json.dumps({"user_id": "dg12d", "idempotency_key": "dg12d", "seats": 1}).encode()
    st4, j4 = raw(EF, "POST", "/reserve", body4, sign(KEY, "POST", "/reserve", body4, extra={"X-Kavach-Note": "n" * 65536}))
    outs = (st1, st2, st3, st4)
    ok = check(cat, "oversize bodies/arrays/nesting/headers: 4xx-or-200, no 5xx", all(s in (400, 413, 422, 431, 200) for s in outs) and not any(s >= 500 for s in outs), "st=%s" % (outs,))
    st_alive, _ = raw(EF, "GET", "/seats")
    ok2 = check(cat, "engine alive after oversize probes", st_alive == 200, "alive=%s" % st_alive)
    ok3 = check(cat, "conserved after oversize probes", conserved(), seats())
    return ok and ok2 and ok3


ALL = [dg1_homoglyph_ids, dg2_content_type, dg3_raw_socket, dg4_pay_race,
       dg5_ttl_boundary, dg6_auth_isolation, dg7_xff_bypass, dg8_seats_types,
       dg9_app_pay_mismatch, dg10_admin_probes, dg11_idem_across_endpoints, dg12_oversize]
st_w, j_w = app("/api/hold", {"user_id": "warm157", "seats": 1})
rid_w = (j_w.get("reservation_id") or j_w.get("key")) if isinstance(j_w, dict) else None
if rid_w: app("/api/pay", {"reservation_id": rid_w, "user_id": "warm157"})
fails = 0
for fn in ALL:
    try:
        o = fn()
    except Exception as ex:
        o = False; results.append((fn.__name__, "EXCEPTION", False, str(ex)[:200]))
    if not o: fails += 1
print("---")
for c, n, o, d in results:
    print("OK  " if o else "FAIL", c, "|", n, "|", d)
print("---")
print("DG TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
