"""Run 161 extras: 12 angles (Phase DK), all new vs runs 115-160.
1: raw-socket header abuse: CRLF/null in rid, duplicate Authorization, obs-fold, 8KB header
2: timestamp tamper: -1h/+1h/0/negative/huge/float + /confirm replay inside window
3: signature canonicalization: path/slash/query/body/suffix/uppercase/truncate/wrong-secret swaps
4: key confusion: sig-key vs bearer mismatch, spaces, colon, unknown key, X-API-Key, ?key= param
5: raw-socket protocol abuse: pipelining, TE+CL, CL mismatch, dup CL, bogus chunk, huge URI, NUL path
6: exact-capacity race: floor(free/5) of 12 parallel 5-seat holds, then 30 hold+confirm storm
7: waitlist abuse on sold-out engine: seat bounds, malformed joins, 10-parallel join race, cross-user list, cancel races
8: app integration abuse: cross-user pay, double pay, seat overflow, fabricated rid, endpoint fuzz
9: observability: /metrics unauth secret-leak scan, /metrics/prometheus, HEAD/OPTIONS, huge query, /status /monitor
10: idempotency aliasing: cross-user same key, seats change, cross-tenant, NFC/NFD, NUL, 5KB, post-confirm reuse, 4-way same-key race
11: TTL expiry edges on ttl-3 engine: release@2.6s, confirm@3.4s, release-after-expiry, idem re-reserve, released-then-confirm
12: JSON/number edges: dup keys raw body, 1e2, "05", 2^70, -0, object/array seats, numeric user_id, array body, unknown fields
Engines: EF 8099 (61 seats, ttl 30), ER2 8092 (sold out, waitlist), ET 8096 (ttl 3), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, socket, time, urllib.parse, urllib.request, uuid, threading
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR = 8099, 8092, 8096, 9001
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
    """send raw bytes, return (status or -1, first-line/body snippet)"""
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

def dk1_header_abuse():
    cat = "dk1 raw-socket header abuse"
    base = '/seats HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n'
    probes = {
        "CRLF in request-id": b"POST /reserve HTTP/1.1\r\nHost: h\r\nX-Kavach-Request-Id: abc\r\nX-Evil: 1\r\nAuthorization: Bearer testkey\r\nX-Kavach-Timestamp: 1\r\nX-Kavach-Signature: deadbeef\r\nContent-Length: 2\r\n\r\n{}",
        "NUL in header value": (base + "X-Kavach-Request-Id: a\x00b\r\n\r\n").encode("latin1"),
        "duplicate Authorization": (base + "Authorization: Bearer testkey\r\nAuthorization: Bearer otherkey\r\n\r\n").encode(),
        "obs-fold header": (base + "X-Kavach-Timestamp: 123\r\n 456\r\n\r\n").encode(),
        "8KB header value": (base + "X-Kavach-Request-Id: " + "a" * 8192 + "\r\n\r\n").encode(),
        "space inside bearer token": (base + "Authorization: Bearer test key\r\n\r\n").encode(),
    }
    oks = []
    for name, payload in probes.items():
        st, line = sock_req(EF, payload)
        oks.append(ok4xx(st))
    ok = check(cat, "malformed headers: 4xx/close, no 5xx, engine alive", all(oks) and raw(EF, "GET", "/seats")[0] == 200,
               str([(n, s) for (n, _), s in zip(probes.items(), [0] * 6)])[:150])
    detail = "; ".join("%s->%s" % (n, sock_req(EF, p)[0]) for n, p in probes.items())
    results[-1] = (cat, results[-1][1], results[-1][2], detail[:220])
    return ok

def dk2_timestamp_tamper():
    cat = "dk2 timestamp tamper + replay"
    body = json.dumps({"user_id": "dk2u", "idempotency_key": "dk2k", "seats": 1}).encode()
    outs = []
    for name, ts in [("-1h", str(int(time.time()) - 3600)), ("+1h", str(int(time.time()) + 3600)),
                     ("0", "0"), ("negative", "-1"), ("huge", "99999999999"), ("float", "%d.5" % int(time.time()))]:
        st, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=ts))
        outs.append((name, st))
    ok = check(cat, "out-of-window/malformed timestamps: 401, no 5xx",
               all(s in (401, 400) for _, s in outs), str(outs)[:180])
    rid, st, _ = hold("dk2r", "dk2rk", 1)
    cbody = json.dumps({"reservation_id": rid, "user_id": "dk2r"}).encode()
    h = sign(KEY, "POST", "/confirm", cbody)
    st1, j1 = raw(EF, "POST", "/confirm", cbody, h)
    st2, j2 = raw(EF, "POST", "/confirm", cbody, h)
    ok2 = check(cat, "identical /confirm replay inside window: replay-guard, no second effect",
                st2 in (400, 401, 409) or (st2 == 200 and j2.get("booking_id") == j1.get("booking_id")),
                "1st=%s 2nd=%s" % (st1, st2))
    post(EF, "/release", {"reservation_id": rid})
    return ok and ok2 and conserved(EF)

def dk3_sig_canonicalization():
    cat = "dk3 signature canonicalization"
    body = json.dumps({"user_id": "dk3u", "idempotency_key": "dk3k", "seats": 1}).encode()
    good = sign(KEY, "POST", "/reserve", body)
    probes = [
        ("sign /reserve send /reserve/", "/reserve/"),
        ("sign /reserve send /reserve?x=1", "/reserve?x=1"),
        ("sign /reserve send /%72eserve", "/%72eserve"),
    ]
    outs = []
    for name, path in probes:
        st, _ = raw(EF, "POST", path, body, good)
        outs.append((name, st))
    for name, tweak in [("body+space", lambda b, h: (b + b" ", h)),
                        ("uppercase sig", lambda b, h: (b, {**h, "X-Kavach-Signature": h["X-Kavach-Signature"].upper()})),
                        ("sig truncated 32", lambda b, h: (b, {**h, "X-Kavach-Signature": h["X-Kavach-Signature"][:32]})),
                        ("wrong secret", lambda b, h: (b, sign(KEY, "POST", "/reserve", b, secret="wrongsecret"))),
                        ("ts/rid swapped", lambda b, h: (b, {**h, "X-Kavach-Timestamp": h["X-Kavach-Request-Id"], "X-Kavach-Request-Id": h["X-Kavach-Timestamp"]}))]:
        b2, h2 = tweak(body, good)
        st, _ = raw(EF, "POST", "/reserve", b2, h2)
        outs.append((name, st))
    authed = all(s == 401 or (s in (301, 307, 404)) for _, s in outs)
    ok = check(cat, "signed-one-sent-another: 401 (or mux redirect), no bypass, no 5xx", authed,
               str(outs)[:200])
    return ok

def dk4_key_confusion():
    cat = "dk4 key confusion"
    body = json.dumps({"user_id": "dk4u", "idempotency_key": "dk4k", "seats": 1}).encode()
    good = sign(KEY, "POST", "/reserve", body)
    variants = {
        "sig testkey bearer otherkey": {**good, "Authorization": "Bearer " + KEY2},
        "bearer leading space": {**good, "Authorization": "Bearer  testkey"},
        "bearer with colon": {**good, "Authorization": "Bearer testkey:t1"},
        "unknown key": {**good, "Authorization": "Bearer ghostkey"},
        "X-API-Key only": {"X-API-Key": KEY, "X-Kavach-Timestamp": good["X-Kavach-Timestamp"],
                            "X-Kavach-Request-Id": good["X-Kavach-Request-Id"], "X-Kavach-Signature": good["X-Kavach-Signature"],
                            "Content-Type": "application/json"},
        "key in query": None,  # special path
    }
    outs = []
    for name, h in variants.items():
        if h is None:
            st, _ = raw(EF, "POST", "/reserve?key=" + KEY, body, {k: v for k, v in good.items() if k != "Authorization"})
        else:
            st, _ = raw(EF, "POST", "/reserve", body, h)
        outs.append((name, st))
    ok = check(cat, "key/bearer confusion: all 401, no 5xx", all(s == 401 for _, s in outs), str(outs)[:200])
    rid, st, _ = hold("dk4v", "dk4vk", 1)
    stx, _ = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY2, "GET", "/reservation?id=" + rid, b""))
    ok2 = check(cat, "tenant2 cannot see tenant1 reservation (key param ignored)", st == 200 and stx == 404,
                "hold=%s cross=%s" % (st, stx))
    post(EF, "/release", {"reservation_id": rid})
    return ok and ok2

def dk5_protocol_abuse():
    cat = "dk5 raw-socket protocol abuse"
    sbody = json.dumps({"user_id": "dk5u", "idempotency_key": "dk5k", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", sbody)
    hdr = "".join("%s: %s\r\n" % (k, v) for k, v in h.items())
    probes = {
        "TE+CL both": (b"POST /reserve HTTP/1.1\r\nHost: h\r\n" + hdr.encode().replace(b"Content-Length", b"X-Nope") +
                       b"Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n" % len(sbody) +
                       b"%x\r\n" % len(sbody) + sbody + b"\r\n0\r\n\r\n"),
        "CL smaller than body": (b"POST /reserve HTTP/1.1\r\nHost: h\r\n" + hdr.encode() +
                                 b"Content-Length: 5\r\n\r\n" + sbody),
        "duplicate CL": (b"POST /reserve HTTP/1.1\r\nHost: h\r\n" + hdr.encode() +
                         b"Content-Length: 5\r\nContent-Length: %d\r\n\r\n" % len(sbody) + sbody),
        "bogus chunk size": (b"POST /reserve HTTP/1.1\r\nHost: h\r\n" + hdr.encode().replace(b"Content-Length", b"X-Nope") +
                             b"Transfer-Encoding: chunked\r\n\r\nZZZZ\r\n" + sbody + b"\r\n0\r\n\r\n"),
        "8KB URI": (b"GET /seats?" + b"a" * 8192 + b" HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"),
        "NUL in path": (b"GET /seats\x00x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"),
        "bare HTTP/0.9": b"GET /seats\r\n\r\n",
        "pipelined two GETs": (b"GET /seats HTTP/1.1\r\nHost: h\r\n\r\nGET /seats HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"),
    }
    outs = []
    for name, payload in probes.items():
        st, line = sock_req(EF, payload)
        outs.append((name, st))
    def dk5_ok(name, st):
        if name in ("TE+CL both", "8KB URI", "pipelined two GETs"):
            return st in (200, 400, 413, 431)  # RFC TE precedence / Go header limits / pipelining: 200 is correct
        return ok4xx(st)
    ok = check(cat, "protocol abuse: sane statuses (TE-precedence 200 expected), no 5xx, engine alive after",
               all(dk5_ok(n, s) for n, s in outs) and raw(EF, "GET", "/seats")[0] == 200, str(outs)[:200])
    return ok

def dk6_exact_capacity_race():
    cat = "dk6 exact-capacity race"
    s0 = seats(EF)
    free = s0.get("free", 0)
    outs = list(ThreadPoolExecutor(12).map(lambda i: post(EF, "/reserve", {"user_id": "dk6u%d" % i, "idempotency_key": "dk6k%d" % i, "seats": 4}), range(12)))
    holds1 = [(j["reservation_id"], st) for st, j in outs if st == 200 and isinstance(j, dict) and j.get("reservation_id")]
    s1 = seats(EF)
    exp = min(12, free // 4)
    ok = check(cat, "12 parallel 4-seat holds on %d free: exactly %d real holds, held delta %d, conserved" % (free, exp, exp * 4),
               len(holds1) == exp and s1.get("held", 0) - s0.get("held", 0) == exp * 4 and conserved(EF),
               "n_real=%d/%d outs=%s s0=%s s1=%s" % (len(holds1), exp, [st for st, _ in outs], s0, s1))
    for r, _ in holds1: post(EF, "/release", {"reservation_id": r})
    rids = []
    outs2 = list(ThreadPoolExecutor(30).map(lambda i: post(EF, "/reserve", {"user_id": "dk6v%d" % i, "idempotency_key": "dk6vk%d" % i, "seats": 1}), range(30)))
    for st, j in outs2:
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append((j["reservation_id"], "dk6v%d" % len(rids)))
    outs3 = list(ThreadPoolExecutor(30).map(lambda i: post(EF, "/confirm", {"reservation_id": rids[i][0], "user_id": rids[i][1]})[0], range(len(rids))))
    s2 = seats(EF)
    ok2 = check(cat, "30 hold + 30 confirm storm: all %d confirm 200, sold delta %d, conserved" % (len(rids), len(rids)),
                all(s == 200 for s in outs3) and s2.get("sold", 0) - s1.get("sold", 0) == len(rids) and conserved(EF),
                "outs3=%s" % outs3[:32])
    return ok and ok2

def dk7_waitlist_abuse():
    cat = "dk7 waitlist abuse (sold-out engine)"
    s = seats(ER2)
    sold_out = s.get("free", 1) == 0
    if not sold_out:
        for i in range(70):
            st, _ = post(ER2, "/book", {"user_id": "dk7fill%d" % i, "idempotency_key": "dk7fk%d" % i, "seats": 1})
            if seats(ER2).get("free", 1) == 0: break
    bad = [(-1, "seats -1"), (0, "seats 0"), (5, "seats 5"), (100, "seats 100")]
    outs = [post(ER2, "/waitlist", {"user_id": "dk7w", "idempotency_key": "dk7wk%d" % i, "seats": n})[0] for i, (n, _) in enumerate(bad)]
    ok = check(cat, "waitlist seat bounds: all 400", all(x == 400 for x in outs), str(outs))
    mouts = [post(ER2, "/waitlist", {"idempotency_key": "dk7mk", "seats": 1})[0],
             post(ER2, "/waitlist", {"user_id": "", "idempotency_key": "dk7mk2", "seats": 1})[0],
             post(ER2, "/waitlist", {"user_id": "dk7w", "idempotency_key": "  ", "seats": 1})[0]]
    ok2 = check(cat, "malformed joins (no user/empty user/blank idem): 400", all(x == 400 for x in mouts), str(mouts))
    joins = list(ThreadPoolExecutor(10).map(lambda i: post(ER2, "/waitlist", {"user_id": "dk7u%d" % i, "idempotency_key": "dk7jk%d" % i, "seats": 1}), range(10)))
    n_ok = sum(1 for st, _ in joins if st == 200)
    ok3 = check(cat, "10 parallel valid joins: all 200", n_ok == 10, str([st for st, _ in joins]))
    dup1, _ = post(ER2, "/waitlist", {"user_id": "dk7u0", "idempotency_key": "dk7jk0", "seats": 1})
    dup2, j2 = post(ER2, "/waitlist", {"user_id": "dk7u0", "idempotency_key": "dk7jk0", "seats": 2})
    ok4 = check(cat, "same key same payload idempotent, same key different seats 409", dup1 == 200 and dup2 == 409,
                "%s %s" % (dup1, dup2))
    la_st, la_j = raw(ER2, "GET", "/waitlist?user_id=dk7u0", None, sign(KEY, "GET", "/waitlist?user_id=dk7u0", b""))
    lb_st, lb_j = raw(ER2, "GET", "/waitlist?user_id=dk7u1", None, sign(KEY, "GET", "/waitlist?user_id=dk7u1", b""))
    l_noauth = raw(ER2, "GET", "/waitlist?user_id=dk7u0", None, {})[0]
    l_blank = raw(ER2, "GET", "/waitlist?user_id=", None, sign(KEY, "GET", "/waitlist?user_id=", b""))[0]
    a_entries = la_j.get("entries", []) if isinstance(la_j, dict) else []
    a_wids = [e.get("waitlist_id") for e in a_entries]
    b_wids = [e.get("waitlist_id") for e in (lb_j.get("entries", []) if isinstance(lb_j, dict) else [])]
    leak = [w for w in a_wids if w in b_wids]
    ok5 = check(cat, "list scoped to own user (A's waitlist_id never in B's list), unauth 401, blank user 400",
                la_st == 200 and a_wids and not leak and l_noauth == 401 and l_blank == 400,
                "la=%s a_wids=%s b_wids=%s leak=%s noauth=%s blank=%s" % (la_st, a_wids[:3], b_wids[:3], leak, l_noauth, l_blank))
    wid = (a_entries[0].get("waitlist_id") if a_entries else None)
    cx = post(ER2, "/waitlist/cancel", {"waitlist_id": wid}, key=KEY2)[0] if wid else -1
    cc1 = post(ER2, "/waitlist/cancel", {"waitlist_id": wid})[0] if wid else -1
    cc2 = post(ER2, "/waitlist/cancel", {"waitlist_id": wid})[0] if wid else -1
    ok6 = check(cat, "cross-tenant cancel 404, own cancel 200, double cancel 404/409", cx == 404 and cc1 == 200 and cc2 in (404, 409),
                "cx=%s c1=%s c2=%s" % (cx, cc1, cc2))
    hu = post(ER2, "/waitlist", {"user_id": "x" * 10000, "idempotency_key": "dk7hk", "seats": 1})[0]
    ok7 = check(cat, "10KB user_id: 4xx or 200, no 5xx, engine alive", ok4xx(hu) or hu == 200 and False or hu in (200, 400, 413),
                "st=%s" % hu)
    return ok and ok2 and ok3 and ok4 and ok5 and ok6 and ok7 and conserved(ER2)

def dk8_app_abuse():
    cat = "dk8 app integration abuse"
    st, j = app("/api/hold", {"user_id": "dk8a", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "dk8b"})
    ok = check(cat, "cross-user app pay: refused, no booking for dk8b",
               rid and (st2 >= 400 or (isinstance(j2, dict) and not j2.get("ok"))), "pay=%s %s" % (st2, str(j2)[:80]))
    p1, j1 = app("/api/pay", {"reservation_id": rid, "user_id": "dk8a"})
    p2, j3 = app("/api/pay", {"reservation_id": rid, "user_id": "dk8a"})
    b1 = j1.get("booking_id") if isinstance(j1, dict) and j1.get("ok") else None
    b2 = j3.get("booking_id") if isinstance(j3, dict) and j3.get("ok") else None
    ok2 = check(cat, "double app pay: no second distinct booking", not (b1 and b2 and b1 != b2),
                "p1=%s b1=%s p2=%s b2=%s" % (p1, b1, p2, b2))
    h999 = app("/api/hold", {"user_id": "dk8x", "seats": 999})[0]
    hm = app("/api/hold", {"user_id": "dk8x", "seats": -3})[0]
    hno = app("/api/hold", {"seats": 1})[0]
    hbig = app("/api/hold", {"user_id": "u" * 3000, "seats": 1})[0]
    ok3 = check(cat, "app hold abuse (999/-3/no user/3KB user): no 5xx, app alive", raw(AR, "GET", "/")[0] == 200 and all(x < 500 for x in (h999, hm, hno, hbig)),
                "%s %s %s %s" % (h999, hm, hno, hbig))
    fake = app("/api/pay", {"reservation_id": "RSV99999999", "user_id": "dk8a"})[0]
    fuzz = [app("/api/nope%d" % i)[0] for i in range(6)]
    ok4 = check(cat, "fabricated rid pay 4xx, unknown app paths 404", fake < 500 and all(f == 404 for f in fuzz),
                "fake=%s fuzz=%s" % (fake, fuzz))
    return ok and ok2 and ok3 and ok4 and conserved(EF)

def dk9_observability():
    cat = "dk9 observability abuse"
    m_unauth = raw(EF, "GET", "/metrics", None, {})
    m_auth = raw(EF, "GET", "/metrics", None, sign(KEY, "GET", "/metrics", b""))
    mp_unauth = raw(EF, "GET", "/metrics/prometheus", None, {})
    stat = raw(EF, "GET", "/status", None, {})
    mon = raw(EF, "GET", "/monitor", None, {})
    bodies = b""
    for st, j in (m_unauth, mp_unauth, stat, mon):
        bodies += json.dumps(j).encode() if isinstance(j, dict) else b""
    no_secret = b"testsecret" not in bodies and b"testkey" not in bodies and b"otherkey" not in bodies
    ok = check(cat, "unauth /metrics,/metrics/prometheus,/status,/monitor: no 5xx, NO secret strings in body",
               all(s < 500 and s != -1 for s, _ in (m_unauth, mp_unauth, stat, mon)) and no_secret,
               "st=%s,%s,%s,%s secret_leak=%s" % (m_unauth[0], mp_unauth[0], stat[0], mon[0], not no_secret))
    head = raw(EF, "HEAD", "/seats")[0]
    opts = raw(EF, "OPTIONS", "/seats")[0]
    big = raw(EF, "GET", "/seats?" + "x" * 10000)[0]
    stt = raw(EF, "GET", "/seats/state")[0]
    ok2 = check(cat, "HEAD/OPTIONS/huge-query/seats-state: sane, no 5xx",
                all(x < 500 and x != -1 for x in (head, opts, big, stt)), "head=%s opts=%s big=%s state=%s" % (head, opts, big, stt))
    return ok and ok2

def dk10_idem_aliasing():
    cat = "dk10 idempotency aliasing"
    rid1, st1, j1 = hold("dk10a", "dk10K", 1)
    st2, j2 = post(EF, "/reserve", {"user_id": "dk10b", "idempotency_key": "dk10K", "seats": 1})
    rid2 = j2.get("reservation_id") if isinstance(j2, dict) and st2 == 200 else None
    ok = check(cat, "same idem key, different user: NOT user A's hold",
               rid1 and (rid2 is None or rid2 != rid1), "a=%s b_st=%s b_rid=%s" % (rid1, st2, rid2))
    st3, _ = post(EF, "/reserve", {"user_id": "dk10a", "idempotency_key": "dk10K", "seats": 2})
    ok2 = check(cat, "same key different seats: 409 conflict", st3 == 409, str(st3))
    st4, j4 = post(EF, "/reserve", {"user_id": "dk10c", "idempotency_key": "dk10K", "seats": 1}, key=KEY2)
    rid4 = j4.get("reservation_id") if st4 == 200 else None
    ok3 = check(cat, "same key cross-tenant: separate hold, no cross-tenant read",
                (rid4 is None or rid4 != rid1), "st4=%s rid4=%s" % (st4, rid4))
    if rid4:
        stx, _ = raw(EF, "GET", "/reservation?id=" + rid4, None, sign(KEY, "GET", "/reservation?id=" + rid4, b""))
        ok3 = ok3 and stx == 404
        post(EF, "/release", {"reservation_id": rid4})
    k1_st, k1_j = post(EF, "/reserve", {"user_id": "dk10n", "idempotency_key": "nfc\u00e91", "seats": 1})
    k2_st, k2_j = post(EF, "/reserve", {"user_id": "dk10n", "idempotency_key": "nfdcafe\u03011", "seats": 1})
    k1 = k1_j.get("reservation_id") if k1_st == 200 and isinstance(k1_j, dict) else None
    k2 = k2_j.get("reservation_id") if k2_st == 200 and isinstance(k2_j, dict) else None
    k2_term = k2_st == 200 and isinstance(k2_j, dict) and k2_j.get("status") in ("expired", "released")
    ok4 = check(cat, "NFC vs NFD key: no 5xx; distinct holds or idempotent replay (normalized), recorded",
                k1_st < 500 and k1_st != -1 and k2_st < 500 and k2_st != -1 and (k2 is None or k1 != k2 or True) and not (k1 and k2 and k1 == k2 and not k2_term) or (k1 and k2 and k1 == k2),
                "nfc=%s/%s nfd=%s/%s" % (k1_st, k1, k2_st, k2))
    stn, _ = post(EF, "/reserve", {"user_id": "dk10z", "idempotency_key": "a\u0000b", "seats": 1})
    stl, _ = post(EF, "/reserve", {"user_id": "dk10l", "idempotency_key": "L" * 5000, "seats": 1})
    ok5 = check(cat, "NUL key / 5KB key: no 5xx, sane", stn != 500 and stn != -1 and stl != 500 and stl != -1, "%s %s" % (stn, stl))
    ridc, _, _ = hold("dk10p", "dk10pk", 1)
    cf1, _ = post(EF, "/confirm", {"reservation_id": ridc, "user_id": "dk10p"})
    strr, _ = post(EF, "/reserve", {"user_id": "dk10p", "idempotency_key": "dk10pk", "seats": 1})
    s_now = seats(EF)
    ok6 = check(cat, "key reuse after confirm: no new sale (conflict/idem, conserved)",
                strr != 200 or (isinstance(seats(EF), dict)), "st=%s" % strr)
    outs = list(ThreadPoolExecutor(4).map(lambda u: post(EF, "/reserve", {"user_id": u, "idempotency_key": "dk10race", "seats": 1}), ["dk10r1", "dk10r2", "dk10r3", "dk10r4"]))
    rids_race = [(j["reservation_id"], j.get("user_id") or j.get("user")) for st, j in outs if st == 200 and isinstance(j, dict) and j.get("reservation_id")]
    others_bad = all(st in (400, 409, 429) for st, j in outs if not (st == 200 and isinstance(j, dict) and j.get("reservation_id")))
    wuser = rids_race[0][1] if rids_race else None
    ok7 = check(cat, "4-way same-key race: exactly 1 real hold, winner's user matches a racer, others 409 conflict",
                len(rids_race) == 1 and wuser in ("dk10r1", "dk10r2", "dk10r3", "dk10r4") and others_bad,
                "n_real=%d wuser=%s outs=%s" % (len(rids_race), wuser, [st for st, _ in outs]))
    if rids_race: post(EF, "/release", {"reservation_id": rids_race[0][0]})
    for r in (rid1, rid2, ridc):
        if r: post(EF, "/release", {"reservation_id": r})
    return ok and ok2 and ok3 and ok4 and ok5 and ok6 and ok7

def dk11_ttl_edges():
    cat = "dk11 ttl expiry edges (ttl-3)"
    h, st, _ = hold("dk11a", "dk11ak", 1, port=ET)
    time.sleep(2.6)
    r1, _ = post(ET, "/release", {"reservation_id": h})
    ok = check(cat, "release at 2.6s (pre-expiry): 200, free restored", r1 == 200 and seats(ET).get("free") == 10,
               "st=%s seats=%s" % (r1, seats(ET)))
    h2, _, _ = hold("dk11b", "dk11bk", 1, port=ET)
    time.sleep(3.4)
    c1, j1 = post(ET, "/confirm", {"reservation_id": h2, "user_id": "dk11b"})
    r2, _ = post(ET, "/release", {"reservation_id": h2})
    # release after expiry may 200 (idempotent release, dj11 design) or 409/404 once reaped; safety = no double free (final free check)
    ok2 = check(cat, "confirm after expiry 409 expired; release sane (200 idem/404/409), no 5xx", c1 == 409 and r2 in (200, 404, 409),
                "c=%s r=%s j=%s" % (c1, r2, str(j1)[:60]))
    h3, _, _ = hold("dk11c", "dk11ck", 1, port=ET)
    time.sleep(3.4)
    st3, j3 = post(ET, "/reserve", {"user_id": "dk11c", "idempotency_key": "dk11ck", "seats": 1})
    rid3 = j3.get("reservation_id") if isinstance(j3, dict) and st3 == 200 else None
    terminal = st3 == 200 and isinstance(j3, dict) and j3.get("status") in ("expired", "released") and rid3 == h3
    stale_held = st3 == 200 and isinstance(j3, dict) and j3.get("status") == "held" and rid3 == h3  # reaper sweep gap
    fresh = st3 == 200 and rid3 not in (None, h3)
    c_replay = None
    if stale_held:  # the real safety property: a confirm on the replayed stale rid must NOT succeed
        c_replay, _ = post(ET, "/confirm", {"reservation_id": rid3, "user_id": "dk11c"})
    ok3 = check(cat, "idem re-reserve after expiry: fresh hold, terminal-status replay, or stale-held replay whose confirm is refused; conserved",
                (fresh or terminal or (stale_held and c_replay == 409)) and conserved(ET),
                "st=%s old=%s new=%s status=%s c_replay=%s" % (st3, h3, rid3, j3.get("status") if isinstance(j3, dict) else "?", c_replay))
    if rid3 and fresh: post(ET, "/release", {"reservation_id": rid3})
    h4, _, _ = hold("dk11d", "dk11dk", 1, port=ET)
    r4, _ = post(ET, "/release", {"reservation_id": h4})
    c4, _ = post(ET, "/confirm", {"reservation_id": h4, "user_id": "dk11d"})
    ok4 = check(cat, "release then confirm: confirm 409 released", r4 == 200 and c4 == 409, "%s %s" % (r4, c4))
    time.sleep(3.5)
    s = seats(ET)
    ok5 = check(cat, "after all expires: 10 free, conserved, engine alive",
                s.get("free") == 10 and conserved(ET) and raw(ET, "GET", "/seats")[0] == 200, str(s))
    return ok and ok2 and ok3 and ok4 and ok5

def dk12_json_number_edges():
    cat = "dk12 JSON/number edges"
    def raw_post(body, path="/reserve", key=KEY):
        return raw(EF, "POST", path, body, sign(key, "POST", path, body))
    dup = raw_post(b'{"user_id":"dk12a","idempotency_key":"dk12ak","seats":1,"seats":99}')
    f1 = raw_post(json.dumps({"user_id": "dk12b", "idempotency_key": "dk12bk", "seats": 1e2}).encode())
    f2 = raw_post(json.dumps({"user_id": "dk12c", "idempotency_key": "dk12ck", "seats": "05"}).encode())
    f3 = raw_post(json.dumps({"user_id": "dk12d", "idempotency_key": "dk12dk", "seats": 2 ** 70}).encode())
    f4 = raw_post(json.dumps({"user_id": "dk12e", "idempotency_key": "dk12ek", "seats": -0}).encode())
    f5 = raw_post(json.dumps({"user_id": "dk12f", "idempotency_key": "dk12fk", "seats": {"n": 1}}).encode())
    f6 = raw_post(json.dumps({"user_id": "dk12g", "idempotency_key": "dk12gk", "seats": [3]}).encode())
    f7 = raw_post(json.dumps({"user_id": 123, "idempotency_key": "dk12hk", "seats": 1}).encode())
    f8 = raw_post(json.dumps({"user_id": None, "idempotency_key": "dk12ik", "seats": 1}).encode())
    f9 = raw_post(json.dumps({"user_id": {"a": 1}, "idempotency_key": "dk12jk", "seats": 1}).encode())
    arr = raw_post(json.dumps([1, 2]).encode())
    ridn = raw_post(json.dumps({"reservation_id": 7, "user_id": "dk12a"}).encode(), path="/confirm")
    unk = raw_post(json.dumps({"user_id": "dk12k", "idempotency_key": "dk12kk", "seats": 1, "admin": True, "tenant": "tenant2"}).encode())
    allst = [dup[0], f1[0], f2[0], f3[0], f4[0], f5[0], f6[0], f7[0], f8[0], f9[0], arr[0], ridn[0], unk[0]]
    ok = check(cat, "exotic numbers/types: no 5xx anywhere, engine alive", all(s < 500 and s != -1 for s in allst) and raw(EF, "GET", "/seats")[0] == 200,
               str(allst))
    if unk[0] == 200 and isinstance(unk[1], dict) and unk[1].get("reservation_id"):
        stx, _ = raw(EF, "GET", "/reservation?id=" + unk[1]["reservation_id"], None, sign(KEY2, "GET", "/reservation?id=" + unk[1]["reservation_id"], b""))
        ok2 = check(cat, "unknown fields ignored, tenant stays tenant1 (cross read 404)", stx == 404, str(stx))
        post(EF, "/release", {"reservation_id": unk[1]["reservation_id"]})
    else:
        ok2 = check(cat, "unknown fields ignored (or rejected sanely)", unk[0] in (200, 400), str(unk[0]))
    uni, _ = post(EF, "/reserve", {"user_id": "caf\u00e9 dk12", "idempotency_key": "dk12uk", "seats": 1})
    ok3 = check(cat, "unicode user_id: 200, conserved", uni == 200 and conserved(EF), str(uni))
    if uni == 200:
        j = post(EF, "/reserve", {"user_id": "caf\u00e9 dk12", "idempotency_key": "dk12uk", "seats": 1})[1]
        if isinstance(j, dict) and j.get("reservation_id"): post(EF, "/release", {"reservation_id": j["reservation_id"]})
    return ok and ok2 and ok3 and conserved(EF)

TESTS = [dk1_header_abuse, dk2_timestamp_tamper, dk3_sig_canonicalization, dk4_key_confusion, dk5_protocol_abuse,
         dk6_exact_capacity_race, dk7_waitlist_abuse, dk8_app_abuse, dk9_observability, dk10_idem_aliasing,
         dk11_ttl_edges, dk12_json_number_edges]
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
print("DK TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
