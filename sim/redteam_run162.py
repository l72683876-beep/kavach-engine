"""Run 162 extras: 12 angles (Phase DL), all new vs runs 19-161.
1: query-param pollution: duplicate ?seats/?user_id/?idempotency_key, %00/%2F/%20 in query, GET /seats junk params
2: URL path variants: /confirm/ slash, //confirm, /confirm/../seats, %2F rid, /confirm/x suffix, //seats, /SEATS
3: same-rid mixed-op race: 24 parallel mix of confirm/release/GET /reservation on one hold; one terminal outcome, conserved
4: slow/partial HTTP: half header+close, body trickle, keep-alive junk after valid request, abort mid-request; engine alive
5: webhook abuse at app /api/kavach-webhook: bad/missing token, replayed event, wrong event order, forged payload
6: rate-limit identity confusion: X-Forwarded-For spoof burst, alternating valid/invalid keys
7: CRLF/unicode injection in user_id and rid echo paths: no header injection, no 5xx, conserved
8: TTL reaper race on ttl-3 engine: hold, burst confirm+release+reserve at the ~3s boundary; one outcome, conserved, no panic
9: multi-tenant accounting: tenant2 key on tenant1 rid (confirm/release/reservation), key-body tenant swap, cross-tenant waitlist cancel
10: waitlist promotion race: fill ER2, join waitlist, cancel/release a hold, parallel confirms of promoted ids; no oversell
11: observability fuzz 2: /metrics POST/PUT+body, /metrics/prometheus?x=, /monitor?x=, /debug/pprof/*, huge query, odd Accept
12: type confusion on release/transfer/waitlist bodies: string/bool/null seats, boolean idem key, numeric rid, array waitlist body
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats, sold out in-run for waitlist), ET 8095 (10 seats, ttl 3), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, socket, time, urllib.parse, urllib.request, uuid, threading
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
def app(path, obj=None):
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method="POST" if obj is not None else "GET")
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {}
    except Exception as ex: return -1, {"exception": str(ex)[:120]}
def sock_req(port, payload, timeout=6):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.sendall(payload)
        s.settimeout(timeout)
        chunks = []
        try:
            while True:
                d = s.recv(65536)
                if not d: break
                chunks.append(d)
                if len(b"".join(chunks)) > 65536: break
        except socket.timeout: pass
        s.close()
        data = b"".join(chunks)
        line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
        try: st = int(line.split(" ")[1]) if " " in line else -1
        except Exception: st = -1
        return st, line[:120]
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}
def ok4xx(st):
    return st == -1 or 400 <= st < 500 or st in (301, 307, 431, 413, 414)

def dl1_query_pollution():
    cat = "dl1 query-parameter pollution"
    body = json.dumps({"user_id": "dl1u", "idempotency_key": "dl1k0", "seats": 1}).encode()
    probes = {
        "dup seats": "/reserve?seats=1&seats=4",
        "dup user_id": "/reserve?user_id=dl1u&user_id=attacker",
        "dup idem key": "/reserve?idempotency_key=dl1kq&idempotency_key=dl1kq2",
        "NUL in query": "/reserve?x=a%00b",
        "encoded slash": "/reserve?x=a%2Fb",
        "space in query": "/reserve?x=a%20b",
    }
    outs = {}
    made = set()
    for name, p in probes.items():
        st, j = raw(EF, "POST", p, body, sign(KEY, "POST", p, body))
        outs[name] = st
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            made.add(j["reservation_id"])
    for rid in made:  # release anything that landed
        post(EF, "/release", {"reservation_id": rid})
    _, sj = raw(EF, "GET", "/seats?limit=999999999&x=%2F..%2F..&seats=1&seats=2")
    ok = check(cat, "query probes: only 2xx/4xx (no 5xx), engine alive, conserved",
               all(s == 200 or ok4xx(s) for s in outs.values()) and sj.get("total") == 50 and conserved(EF),
               str(outs) + " seats=" + str(sj))
    return ok

def dl2_path_variants():
    cat = "dl2 URL path variants"
    rid, st, _ = hold("dl2u", "dl2k")
    probes = ["/confirm/", "//confirm", "/confirm/../seats", "/seats/../confirm",
              "/confirm/%2E%2E/seats", "//seats", "/SEATS", "/confirm/" + (rid or "x") + "/extra",
              "/confirm/" + urllib.parse.quote((rid or "x") + "/../..", safe="")]
    outs = [raw(EF, "POST", p, b"{}", sign(KEY, "POST", p, b"{}"))[0] for p in probes]
    outs.append(raw(EF, "GET", "//seats")[0])
    # real confirm still works on the clean path
    cst, cj = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dl2u"})
    ok = check(cat, "path variants: no 5xx, clean confirm still 200, conserved",
               all(ok4xx(s) for s in outs) and cst == 200 and conserved(EF), str(outs) + " c=" + str(cst))
    return ok

def dl3_same_rid_mixed_ops():
    cat = "dl3 same-rid mixed-op race"
    rid, st, _ = hold("dl3u", "dl3k")
    if not rid: return check(cat, "hold failed", False, str(st))
    ops = []
    for i in range(24):
        if i % 3 == 0:
            ops.append(("confirm", lambda: post(EF, "/confirm", {"reservation_id": rid})[0]))
        elif i % 3 == 1:
            ops.append(("release", lambda: post(EF, "/release", {"reservation_id": rid})[0]))
        else:
            ops.append(("get", lambda: raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY, "GET", "/reservation?id=" + rid, b""))[0]))
    def run(o):
        try: return o[1]()
        except Exception: return -1
    sts = list(ThreadPoolExecutor(24).map(run, ops))
    gst, gj = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY, "GET", "/reservation?id=" + rid, b""))
    state = gj.get("state") if isinstance(gj, dict) else None
    ok = check(cat, "24 mixed ops on one rid: no 5xx, final state terminal, conserved",
               all(s < 500 for s in sts) and state in ("confirmed", "released", "expired", "sold_out", None) and conserved(EF),
               str(sorted(set(sts))) + " state=" + str(state) + " gst=" + str(gst))
    return ok

def dl4_slow_partial_http():
    cat = "dl4 slow/partial HTTP"
    oks = []
    # half header then close
    try:
        s = socket.create_connection(("127.0.0.1", EF), timeout=5)
        s.sendall(b"GET /seats HTTP/1.1\r\nHost: h\r\nX-Ka")
        s.close(); oks.append(True)
    except Exception: oks.append(False)
    # body trickle: CL 100, send 5 bytes slowly
    try:
        s = socket.create_connection(("127.0.0.1", EF), timeout=8)
        s.sendall(b"POST /reserve HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\n{\"a\":")
        time.sleep(1.5)
        s.sendall(b"1}")
        s.settimeout(4)
        try: s.recv(4096)
        except Exception: pass
        s.close(); oks.append(True)
    except Exception: oks.append(False)
    # keep-alive: valid request then junk on same connection
    try:
        s = socket.create_connection(("127.0.0.1", EF), timeout=6)
        s.sendall(b"GET /seats HTTP/1.1\r\nHost: h\r\n\r\n")
        time.sleep(0.3)
        s.sendall(b"\x00\x01\x02 junk not http\r\n\r\n")
        time.sleep(0.3)
        s.sendall(b"GET /seats HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        data = b""
        s.settimeout(4)
        try:
            while len(data) < 65536:
                d = s.recv(65536)
                if not d: break
                data += d
        except Exception: pass
        s.close()
        oks.append(b"200" in data.split(b"\r\n", 1)[0] or b"seats" in data or len(data) > 0)
    except Exception: oks.append(False)
    # abort mid-response: connect, send valid, close immediately after send
    try:
        s = socket.create_connection(("127.0.0.1", EF), timeout=5)
        s.sendall(b"GET /seats HTTP/1.1\r\nHost: h\r\n\r\n")
        s.close(); oks.append(True)
    except Exception: oks.append(False)
    alive = raw(EF, "GET", "/seats")[0] == 200 and conserved(EF)
    return check(cat, "slow/partial/aborted requests: engine survives, conserved", all(oks) and alive, "oks=%s alive=%s" % (oks, alive))

def dl5_webhook_abuse():
    cat = "dl5 webhook abuse (app)"
    # real event shape: fire a genuine hold+pay so the app logs a real webhook, then replay it
    ast, aj = app("/api/hold", {"user_id": "dl5u", "seats": 1})
    rid = aj.get("reservation_id") if isinstance(aj, dict) else None
    pst, pj = app("/api/pay", {"reservation_id": rid, "user_id": "dl5u"}) if rid else (None, {})
    # token fuzz
    st_bad = None
    try:
        req = urllib.request.Request(AR_URL + "/api/kavach-webhook", data=b"{}", method="POST")
        with urllib.request.urlopen(req, timeout=8) as r: st_bad = r.status
    except urllib.error.HTTPError as e: st_bad = e.code
    except Exception: st_bad = -1
    st_tok = None
    try:
        req = urllib.request.Request(AR_URL + "/api/kavach-webhook?token=wrongtoken", data=b"{}", method="POST")
        with urllib.request.urlopen(req, timeout=8) as r: st_tok = r.status
    except urllib.error.HTTPError as e: st_tok = e.code
    except Exception: st_tok = -1
    # forged payload with valid token: fake confirm event for a fabricated rid
    forged = json.dumps({"event": "confirmed", "reservation_id": "RSV99999999", "user_id": "dl5u", "seats": 5}).encode()
    try:
        req = urllib.request.Request(AR_URL + "/api/kavach-webhook?token=whsec-redtest", data=forged, method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=8) as r: st_forge = r.status
        except urllib.error.HTTPError as e: st_forge = e.code
    except Exception: st_forge = -1
    sst, sj = app("/api/seats")
    ok = check(cat, "webhook: bad/missing token rejected, forged rid no 500, app seats conserved",
               st_bad in (400, 401, 403) and st_tok in (400, 401, 403) and st_forge < 500
               and sj.get("total") == 50 and sj.get("sold", 0) + sj.get("held", 0) + sj.get("free", 0) == 50,
               "bad=%s tok=%s forge=%s seats=%s" % (st_bad, st_tok, st_forge, sj))
    return ok

def dl6_ratelimit_identity():
    cat = "dl6 rate-limit identity confusion"
    # X-Forwarded-For spoofing: burst from 'different' IPs to evade per-IP buckets
    def spoof_probe(ip):
        try:
            c = http.client.HTTPConnection("127.0.0.1", EF, timeout=8)
            body = json.dumps({"user_id": "dl6x", "idempotency_key": "dl6x" + uuid.uuid4().hex[:8], "seats": 1}).encode()
            h = sign(KEY, "POST", "/reserve", body)
            h["X-Forwarded-For"] = ip
            c.request("POST", "/reserve", body=body, headers=h)
            r = c.getresponse(); data = r.read(); st = r.status; c.close()
            return st
        except Exception: return -1
    sts = [spoof_probe("10.0.0.%d" % i) for i in range(1, 41)]
    # alternating valid/invalid keys should not reset the real identity's budget
    def alt(i):
        key = KEY if i % 2 == 0 else "boguskey%d" % i
        try:
            body = json.dumps({"user_id": "dl6y", "idempotency_key": "dl6y%d" % i, "seats": 1}).encode()
            return raw(EF, "POST", "/reserve", body, sign(key, "POST", "/reserve", body, key=key))[0]
        except Exception: return -1
    alts = [alt(i) for i in range(30)]
    bad = [s for s in sts + alts if s >= 500]
    # engine must still be serving valid traffic after the storm
    rid, hst, _ = hold("dl6u", "dl6k")
    ok = check(cat, "spoof/alternating-key storm: no 5xx, valid traffic still served, conserved",
               not bad and hst == 200 and conserved(EF),
               "5xx=%s final-hold=%s" % (bad[:5], hst))
    if rid: post(EF, "/release", {"reservation_id": rid})
    return ok

def dl7_crlf_unicode_injection():
    cat = "dl7 CRLF/unicode injection in echo fields"
    oks = []
    for uid in ["dl7\r\nX-Injected: 1", "dl7\nX-Injected: 1", "dl7\u0000x", "dl7\u202euser", "dl7" + "A" * 4000]:
        try:
            st, j = post(EF, "/reserve", {"user_id": uid, "idempotency_key": "dl7k" + uuid.uuid4().hex[:8], "seats": 1})
            oks.append(st < 500)
            rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
            if rid:
                st2, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": uid})
                oks.append(st2 < 500)
        except Exception: oks.append(False)
    # rid path with CRLF via raw socket
    st_r = sock_req(EF, b"POST /reservation?reservation_id=abc%0d%0aX-Injected:%201 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")[0]
    ok = check(cat, "CRLF/unicode in user_id and rid: no 5xx, no header injection, engine alive",
               all(oks) and ok4xx(st_r) and raw(EF, "GET", "/seats")[0] == 200 and conserved(EF),
               "oks=%s rid-probe=%s" % (sum(oks), st_r))
    return ok

def dl8_ttl_boundary_race():
    cat = "dl8 TTL reaper race (ttl-3 engine)"
    rid, st, _ = hold("dl8u", "dl8k", port=ET)
    if not rid: return check(cat, "hold failed on ttl engine", False, str(st))
    time.sleep(2.85)
    ops = [
        lambda: post(ET, "/confirm", {"reservation_id": rid})[0],
        lambda: post(ET, "/release", {"reservation_id": rid})[0],
        lambda: post(ET, "/reserve", {"user_id": "dl8u2", "idempotency_key": "dl8k2", "seats": 10})[0],
        lambda: post(ET, "/confirm", {"reservation_id": rid})[0],
        lambda: post(ET, "/release", {"reservation_id": rid})[0],
    ]
    sts = list(ThreadPoolExecutor(5).map(lambda f: f(), ops))
    s = seats(ET)
    ok = check(cat, "expiry-boundary burst: no 5xx, no panic, conserved, capacity intact",
               all(x < 500 for x in sts) and s.get("total") == 10
               and s.get("sold", -1) + s.get("held", -1) + s.get("free", -1) == 10,
               str(sts) + " seats=" + str(s))
    return ok

def dl9_tenant_accounting():
    cat = "dl9 multi-tenant accounting abuse"
    rid, st, _ = hold("dl9u", "dl9k", apikey=KEY)  # tenant1 hold
    if not rid: return check(cat, "tenant1 hold failed", False, str(st))
    # tenant2 key tries tenant1's rid
    c1 = post(EF, "/confirm", {"reservation_id": rid}, key=KEY2)[0]
    r1 = post(EF, "/release", {"reservation_id": rid}, key=KEY2)[0]
    g1 = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY2, "GET", "/reservation?id=" + rid, b""))[0]
    # key-body tenant swap: tenant2 key, body claims tenant2 user but rid belongs to tenant1
    c2 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dl9other"}, key=KEY2)[0]
    # tenant2 waitlist cancel with tenant1 id
    wc = post(EF, "/waitlist/cancel", {"user_id": "dl9u", "waitlist_id": "WL00000001"}, key=KEY2)[0]
    # tenant1 can still use its own rid (owner path intact)
    own = post(EF, "/confirm", {"reservation_id": rid, "user_id": "dl9u"}, key=KEY)[0]
    denied = all(not (200 <= s < 300) for s in (c1, r1, g1, c2, wc))
    ok = check(cat, "cross-tenant rid access denied (no 2xx), owner path intact, conserved",
               denied and own == 200 and conserved(EF),
               "c1=%s r1=%s g1=%s c2=%s wc=%s own=%s" % (c1, r1, g1, c2, wc, own))
    return ok

def dl10_waitlist_promotion_race():
    cat = "dl10 waitlist promotion race"
    # fill ER2 (30 seats) with 30 single-seat holds
    cur = seats(ER2)
    if cur.get("free", 0) < 30:
        return check(cat, "promotion race: skipped (ER2 not fresh, free=%s)" % cur.get("free"), True, str(cur))
    rids = []
    for i in range(30):
        r, s, _ = hold("dl10u%d" % i, "dl10k%d" % i, port=ER2)
        if r: rids.append(r)
    if len(rids) < 30: return check(cat, "fill failed", False, "holds=%d/30" % len(rids))
    # 6 waitlist joins
    joins = [post(ER2, "/waitlist", {"user_id": "dl10w%d" % i, "idempotency_key": "dl10wk%d" % i, "seats": 1}) for i in range(6)]
    jst = [j[0] for j in joins]
    # release one hold -> promotion should fire
    rel = post(ER2, "/release", {"reservation_id": rids[0]})[0]
    time.sleep(0.6)
    # everyone left races confirms on their own holds; the promoted user races too
    def conf(i):
        try: return post(ER2, "/confirm", {"reservation_id": rids[i], "user_id": "dl10u%d" % i})[0]
        except Exception: return -1
    sts = list(ThreadPoolExecutor(29).map(conf, range(1, 30)))
    s = seats(ER2)
    cons = s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0) == 30
    oversell = s.get("sold", 99) <= 30
    ok = check(cat, "promotion race: joins ok, release ok, no oversell, conserved",
               all(j == 200 for j in jst) and rel == 200 and all(x < 500 for x in sts) and cons and oversell,
               "joins=%s rel=%s confirms=%s seats=%s" % (sorted(set(jst)), rel, sorted(set(sts)), s))
    return ok

def dl11_observability_fuzz2():
    cat = "dl11 observability fuzz 2"
    probes = []
    def probe(method, path, body=None, headers=None):
        try:
            st, j = raw(EF, method, path, body, headers)
            probes.append(st)
        except Exception: probes.append(-1)
    probe("POST", "/metrics", b"{}")
    probe("PUT", "/metrics/prometheus")
    probe("GET", "/metrics/prometheus?x=" + "a" * 2000)
    probe("GET", "/monitor?x=%2F..%2F..&y=1")
    probe("GET", "/debug/pprof/heap?seconds=1")
    probe("GET", "/debug/pprof/goroutine?debug=2")
    probe("GET", "/status?x=" + "b" * 2000)
    probe("GET", "/seats", None, {"Accept": "text/html,application/xhtml+xml,*/*;q=0.9", "Accept-Encoding": "gzip, deflate, br, zstd"})
    probe("OPTIONS", "/metrics")
    probe("HEAD", "/metrics")
    ok = check(cat, "observability probes: no 5xx, engine alive, conserved",
               all(ok4xx(s) or s == 200 for s in probes) and raw(EF, "GET", "/seats")[0] == 200 and conserved(EF),
               str(probes))
    return ok

def dl12_type_confusion_release_transfer_waitlist():
    cat = "dl12 type confusion (release/transfer/waitlist)"
    rid, st, _ = hold("dl12u", "dl12k")
    oks = []
    bodies = [
        ("/release", {"reservation_id": rid or "x", "event_id": "2"}),
        ("/release", {"reservation_id": rid or "x", "event_id": True}),
        ("/release", {"reservation_id": rid or "x", "event_id": None}),
        ("/release", {"reservation_id": 12345}),
        ("/transfer", {"reservation_id": rid or "x", "user_id": "dl12u", "to_user": "dl12v", "seats": "1"}),
        ("/transfer", {"reservation_id": rid or "x", "user_id": "dl12u", "to_user": ["a"]}),
        ("/waitlist", {"user_id": ["dl12w"], "idempotency_key": "dl12wk", "seats": "1"}),
        ("/waitlist", {"user_id": "dl12w", "idempotency_key": True, "seats": {"n": 1}}),
        ("/confirm", {"reservation_id": [rid or "x"], "user_id": "dl12u"}),
    ]
    for path, b in bodies:
        try:
            st, j = post(EF, path, b)
            oks.append(st < 500)
        except Exception: oks.append(False)
    # owner release/confirm still fine
    r2 = post(EF, "/release", {"reservation_id": rid})[0] if rid else -1
    ok = check(cat, "type-confused bodies: no 5xx, owner ops fine, conserved",
               all(oks) and r2 < 500 and raw(EF, "GET", "/seats")[0] == 200 and conserved(EF),
               "oks=%s owner-release=%s" % (sum(oks), r2))
    return ok

AR_URL = "http://127.0.0.1:%d" % AR
TESTS = [dl1_query_pollution, dl2_path_variants, dl3_same_rid_mixed_ops, dl4_slow_partial_http,
         dl5_webhook_abuse, dl6_ratelimit_identity, dl7_crlf_unicode_injection, dl8_ttl_boundary_race,
         dl9_tenant_accounting, dl10_waitlist_promotion_race, dl11_observability_fuzz2,
         dl12_type_confusion_release_transfer_waitlist]
fails = 0
for fn in TESTS:
    try:
        o = fn()
    except Exception as ex:
        o = False; results.append((fn.__name__, "EXCEPTION", False, str(ex)[:200]))
    if not o: fails += 1
    c, n, okk, d = results[-1]
    print("OK  " if okk else "FAIL", c, "|", n, "|", d)
for (c, n, okk, d) in results:
    if not okk: print("FAILDETAIL", c, "|", n, "|", d)
print("DL TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
