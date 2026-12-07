"""Run 160 extras: 12 angles (Phase DJ), all new vs runs 115-159.
1: di7 instrumented replay: 20 app holds, 10 parallel app-pays, 50ms /seats+/metrics poller, lag measured
2: idem-key parallel race: 10 parallel reserves same key, 10 parallel /book same key: one hold, one booking
3: seats field abuse: 0, -1, 0.5, "1 ", true, null, Devanagari 1, fullwidth 1: sane 4xx, no 5xx
4: TTL boundary race on ttl-1 engine: confirms spread 0.85s/1.05s: <=1 sale, no 5xx
5: pprof endpoints (new opt-in surface): /debug/pprof/* unauth and auth: closed by default, no leak
6: transfer abuse: self-transfer idempotent, held-reservation transfer 4xx, cross-tenant 404, old-owner ops
7: waitlist abuse on sold-out engine: seats 100/0/-1, malformed cancels, double-cancel
8: rate burst boundary: 320 rapid reads on one connection, then recovery after pause
9: huge/deep JSON: 1MB body, 1000-level nesting, 10k keys: 4xx, engine alive
10: content-type negotiation: text/xml, multipart, double charset, weird param: no 5xx
11: reservation enumeration: cross-tenant GET 404, malformed ids, 50 rapid reads consistent
12: state machine: confirm-confirm-release-release chains, cross-tenant confirm, double release
Engines: 8098 (EF, ttl 300), 8092 (sold out via /book for waitlist), 8095 (ttl 1), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading

EF, ER2, ET, AR = 8098, 8092, 8095, 9001
ERJ = 8091  # the engine the demo app is wired to (dj1 runs there)
KEY, SECRET = "testkey", "testsecret"
KEY2 = "otherkey"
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
def P(n, fn):
    outs = [None] * n
    lock = threading.Lock()
    def w(i):
        try: r = fn(i)
        except Exception: r = (-1, {})
        with lock: outs[i] = r
    ws = [threading.Thread(target=w, args=(i,)) for i in range(n)]
    for t in ws: t.start()
    for t in ws: t.join()
    return outs

def dj1_di7_instrumented():
    cat = "dj1 di7 instrumented replay"
    s0 = seats(ERJ); m0 = raw(ERJ, "GET", "/metrics")[1]
    T0 = [time.time()]
    timeline = []; stop = [False]
    def poller():
        while not stop[0] and time.time() - T0[0] < 12:
            ts = time.time() - T0[0]
            st, j = raw(ERJ, "GET", "/seats"); st2, j2 = raw(ERJ, "GET", "/metrics")
            timeline.append((round(ts, 2), st, j.get("sold") if isinstance(j, dict) else None,
                             st2, j2.get("confirmed") if isinstance(j2, dict) else None))
            time.sleep(0.05)
    holds = P(20, lambda i: app("/api/hold", {"user_id": "dj1u%d" % i, "seats": 1}))
    rids = [(j.get("reservation_id"), "dj1u%d" % i) for i, (st, j) in enumerate(holds)
            if isinstance(j, dict) and j.get("reservation_id")]
    th = threading.Thread(target=poller); th.start()
    t_start = time.time() - T0[0]
    pays = P(10, lambda i: app("/api/pay", {"reservation_id": rids[i][0], "user_id": rids[i][1]})) if len(rids) >= 10 else []
    t_pays = time.time() - T0[0]
    time.sleep(6.0); stop[0] = True; th.join()
    n_ok = sum(1 for st, j in pays if isinstance(j, dict) and j.get("ok"))
    exp_sold = (s0.get("sold", 0) or 0) + n_ok
    lag = None; bad_reads = [e for e in timeline if e[1] != 200 or e[3] != 200]
    for e in timeline:
        if e[0] >= t_pays and e[2] == exp_sold:
            lag = e[0] - t_pays; break
    ok = check(cat, "10 parallel app-pays: all ok:true, distinct booking_ids",
               n_ok == 10 and len(set(j.get("booking_id") for st, j in pays if isinstance(j, dict) and j.get("ok"))) == 10,
               "n_ok=%s" % n_ok)
    ok2 = check(cat, "/seats shows full sold delta within 0.5s of last pay ack", lag is not None and lag <= 0.5,
                "lag=%.3fs (pays done t+%.3f) exp_sold=%d" % (lag if lag is not None else -1, t_pays, exp_sold))
    ok3 = check(cat, "poller saw no non-200 /seats or /metrics reads", not bad_reads,
                "bad=%s of %d" % (len(bad_reads), len(timeline)))
    ok4 = check(cat, "engine conserved after storm", conserved(ERJ), seats(ERJ))
    ok5 = check(cat, "app /api/seats agrees with engine", app("/api/seats")[1].get("sold") == seats(ERJ).get("sold"),
                "app=%s eng=%s" % (app("/api/seats")[1].get("sold"), seats(ERJ).get("sold")))
    tail = [e for e in timeline if e[0] >= t_pays][:8]
    print("    dj1 timeline (t, seats_st, sold, metrics_st, confirmed):", tail)
    for i, (st, j) in enumerate(holds[:20]):
        if isinstance(j, dict) and j.get("reservation_id") and i >= 10:
            post(ERJ, "/release", {"reservation_id": j["reservation_id"]})
    return ok and ok2 and ok3 and ok4 and ok5

def dj2_idem_race():
    cat = "dj2 idem-key parallel race"
    s0 = seats(EF)
    outs = P(10, lambda i: post(EF, "/reserve", {"user_id": "dj2u", "idempotency_key": "dj2idem", "seats": 1}))
    rids = set(j.get("reservation_id") for st, j in outs if isinstance(j, dict) and j.get("reservation_id"))
    held_d = seats(EF).get("held", 0) - s0.get("held", 0)
    ok = check(cat, "10 parallel reserves SAME idem key: exactly one hold", len(rids) == 1 and held_d == 1,
               "unique=%s held_d=%s sts=%s" % (len(rids), held_d, [st for st, _ in outs]))
    if rids: post(EF, "/release", {"reservation_id": rids.pop()})
    b0 = seats(EF).get("sold", 0)
    outs = P(10, lambda i: post(EF, "/book", {"user_id": "dj2b", "idempotency_key": "dj2book", "seats": 1}))
    bids = set(j.get("booking_id") for st, j in outs if isinstance(j, dict) and j.get("booking_id"))
    sold_d = seats(EF).get("sold", 0) - b0
    ok2 = check(cat, "10 parallel /book SAME idem key: exactly one booking", len(bids) == 1 and sold_d == 1,
                "unique=%s sold_d=%s" % (len(bids), sold_d))
    return ok and ok2 and conserved(EF)

def dj3_seats_field_abuse():
    cat = "dj3 seats field abuse"
    s0 = seats(EF); vals = [0, -1, 0.5, "1 ", True, None, "१", "１"]; bad = []
    for i, v in enumerate(vals):
        st, j = post(EF, "/reserve", {"user_id": "dj3", "idempotency_key": "dj3k%d" % i, "seats": v})
        if st >= 500 or (st == 200 and isinstance(j, dict) and j.get("reservation_id")): bad.append((repr(v), st))
    ok = check(cat, "seats 0/-1/0.5/'1 '/true/null/devanagari/fullwidth: no hold created, no 5xx", not bad, str(bad))
    ok2 = check(cat, "engine conserved, alive after", conserved(EF) and raw(EF, "GET", "/seats")[0] == 200, seats(EF))
    return ok and ok2

def dj4_ttl_race():
    cat = "dj4 TTL boundary race"
    s0 = seats(ET)
    rid, st, j = hold("dj4u", "dj4k", 2, port=ET)
    pre_ok = check(cat, "hold on ttl-1 engine created", rid is not None, "st=%s" % st)
    outs = []
    def confirm_at(delay):
        time.sleep(delay)
        outs.append(post(ET, "/confirm", {"reservation_id": rid, "user_id": "dj4u"}))
    ths = [threading.Thread(target=confirm_at, args=(0.85,)) for _ in range(5)] + \
          [threading.Thread(target=confirm_at, args=(1.05,)) for _ in range(5)]
    for t in ths: t.start()
    for t in ths: t.join()
    s1 = seats(ET); sold_d = s1.get("sold", 0) - s0.get("sold", 0)
    codes = [st for st, _ in outs]
    ok = check(cat, "confirms straddling expiry: <=1 sale, no 5xx, no double-sell",
               sold_d in (0, 2) and all(c < 500 for c in codes) and
               len(set(j.get("booking_id") for st, j in outs if isinstance(j, dict) and j.get("booking_id"))) <= 1,
               "sold_d=%s codes=%s" % (sold_d, codes))
    ok2 = check(cat, "conserved after TTL race", conserved(ET), s1)
    return pre_ok and ok and ok2

def dj5_pprof_probe():
    cat = "dj5 pprof endpoints (new opt-in surface)"
    paths = ["/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/heap?debug=1",
             "/debug/pprof/goroutine?debug=1", "/debug/pprof/profile?seconds=1", "/debug/pprof/trace?seconds=1"]
    bad = []
    for p in paths:
        st, j = raw(EF, "GET", p, None, timeout=15)
        if st == 200: bad.append(("unauth", p, st))
        body = b"" if not isinstance(j, dict) else json.dumps(j).encode()
        st2, j2 = raw(EF, "GET", p, None, sign(KEY, "GET", p, b""), timeout=15)
        if st2 == 200: bad.append(("auth", p, st2))
    ok = check(cat, "pprof endpoints closed unauth and auth (401/403/404), no profile leak", not bad, str(bad))
    ok2 = check(cat, "engine alive and conserved after pprof probes", conserved(EF), seats(EF))
    return ok and ok2

def dj6_transfer_abuse():
    cat = "dj6 transfer abuse"
    s0 = seats(EF)
    rid1, st1, _ = hold("dj6a", "dj6k1", 2)
    post(EF, "/confirm", {"reservation_id": rid1, "user_id": "dj6a"})
    st_self, _ = post(EF, "/transfer", {"reservation_id": rid1, "user_id": "dj6a", "to_user": "dj6a"})
    st_cf, _ = post(EF, "/confirm", {"reservation_id": rid1, "user_id": "dj6a"})
    st_rel, _ = post(EF, "/release", {"reservation_id": rid1})
    ok = check(cat, "self-transfer idempotent 200, confirm 200-idem, release-of-confirmed 409",
               st_self == 200 and st_cf == 200 and st_rel == 409, "self=%s cf=%s rel=%s" % (st_self, st_cf, st_rel))
    rid2, _, _ = hold("dj6b", "dj6k2", 1)
    st_held, _ = post(EF, "/transfer", {"reservation_id": rid2, "user_id": "dj6b", "to_user": "dj6c"})
    ok2 = check(cat, "transfer of UNCONFIRMED hold: 4xx (not allowed)", 400 <= st_held < 500, "st=%s" % st_held)
    rid3, _, _ = hold("dj6t", "dj6k3", 1, apikey=KEY2)
    post(EF, "/confirm", {"reservation_id": rid3, "user_id": "dj6t"}, key=KEY2)
    st_x, _ = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dj6t", "to_user": "dj6x"}, key=KEY)
    st_x2, _ = post(EF, "/transfer", {"reservation_id": rid3, "user_id": "dj6t", "to_user": "dj6t"}, key=KEY2)
    ok3 = check(cat, "cross-tenant transfer: 404/403 both ways", st_x in (403, 404) and st_x2 == 200,
                "t1->t2=%s t2-self=%s" % (st_x, st_x2))
    post(EF, "/release", {"reservation_id": rid2})
    ok4 = check(cat, "conserved after transfer abuse", conserved(EF), "%s -> %s" % (s0, seats(EF)))
    return ok and ok2 and ok3 and ok4

def dj7_waitlist_abuse():
    cat = "dj7 waitlist abuse (sold-out engine)"
    outs = P(30, lambda i: post(ER2, "/book", {"user_id": "dj7f%d" % i, "idempotency_key": "dj7f%d" % i, "seats": 1}))
    sold_out = seats(ER2).get("sold", 0) == 30
    st100, _ = post(ER2, "/waitlist", {"user_id": "dj7w", "idempotency_key": "dj7w100", "seats": 100})
    st0, _ = post(ER2, "/waitlist", {"user_id": "dj7w", "idempotency_key": "dj7w0", "seats": 0})
    stneg, _ = post(ER2, "/waitlist", {"user_id": "dj7w", "idempotency_key": "dj7wneg", "seats": -1})
    ok = check(cat, "waitlist join seats 100/0/-1 on sold-out engine: 4xx sane",
               sold_out and all(s in (400, 409, 422) for s in (st100, st0, stneg)),
               "sold_out=%s 100=%s 0=%s -1=%s" % (sold_out, st100, st0, stneg))
    stj, j = post(ER2, "/waitlist", {"user_id": "dj7w", "idempotency_key": "dj7w1", "seats": 1})
    wid = j.get("waitlist_id") if isinstance(j, dict) else None
    c1, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": ""})
    c2, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": "x" * 500})
    c3, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": 12345})
    ok2 = check(cat, "malformed waitlist cancels: 4xx, no crash", all(400 <= s < 500 for s in (c1, c2, c3)),
                "%s %s %s" % (c1, c2, c3))
    c_own, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": wid})
    c_again, _ = post(ER2, "/waitlist/cancel", {"waitlist_id": wid})
    ok3 = check(cat, "own cancel 200 then double-cancel 404/409, no crash", c_own == 200 and c_again in (404, 409),
                "own=%s again=%s wid=%s" % (c_own, c_again, wid))
    ok4 = check(cat, "sold-out engine conserved (30 sold)", conserved(ER2) and seats(ER2).get("sold") == 30, seats(ER2))
    return ok and ok2 and ok3 and ok4

def dj8_burst_boundary():
    cat = "dj8 rate burst boundary"
    c = http.client.HTTPConnection("127.0.0.1", EF, timeout=10)
    sts = []; bad5 = False
    for i in range(320):
        try:
            c.request("GET", "/seats"); r = c.getresponse(); r.read()
            s = r.status
        except Exception:
            s = -1; c.close(); c = http.client.HTTPConnection("127.0.0.1", EF, timeout=10)
        sts.append(s)
        if s >= 500: bad5 = True
    c.close()
    n429 = sum(1 for s in sts if s == 429)
    ok = check(cat, "320 rapid reads: no 5xx", not bad5, "429s=%s first_at=%s" % (
        n429, sts.index(429) if 429 in sts else "none"))
    time.sleep(2.0)
    rec = [raw(EF, "GET", "/seats")[0] for _ in range(10)]
    ok2 = check(cat, "recovery: 10/10 reads 200 after 2s pause", all(s == 200 for s in rec), str(rec))
    return ok and ok2

def dj9_deep_json():
    cat = "dj9 huge/deep JSON"
    big = json.dumps({"user_id": "dj9", "idempotency_key": "dj9a", "seats": 1, "pad": "x" * 1000000}).encode()
    st_big, _ = raw(EF, "POST", "/reserve", big, sign(KEY, "POST", "/reserve", big))
    body = ('{"user_id": "dj9", "idempotency_key": "dj9b", "seats": 1, "a": ' + '{"a": ' * 1000 + '1' + '}' * 1000 + '}').encode()
    st_deep, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body))
    flat = {"user_id": "dj9", "idempotency_key": "dj9c", "seats": 1}
    for i in range(10000): flat["k%d" % i] = "v"
    body2 = json.dumps(flat).encode()
    st_flat, _ = raw(EF, "POST", "/reserve", body2, sign(KEY, "POST", "/reserve", body2))
    ok = check(cat, "1MB/1000-deep/10k-key bodies: 4xx or accepted-without-hold, no 5xx",
               all(s < 500 and (s != 200) for s in (st_big, st_deep, st_flat)),
               "big=%s deep=%s flat=%s" % (st_big, st_deep, st_flat))
    ok2 = check(cat, "engine alive and conserved after", conserved(EF) and raw(EF, "GET", "/seats")[0] == 200, seats(EF))
    return ok and ok2

def dj10_content_type():
    cat = "dj10 content-type negotiation"
    body = json.dumps({"user_id": "dj10", "idempotency_key": "dj10a", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", body); h["Content-Type"] = "text/xml"
    st1, _ = raw(EF, "POST", "/reserve", body, h)
    mp = b"--X\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--X--"
    h2 = sign(KEY, "POST", "/reserve", mp); h2["Content-Type"] = "multipart/form-data; boundary=X"
    st2, _ = raw(EF, "POST", "/reserve", mp, h2)
    h3 = sign(KEY, "POST", "/reserve", body); h3["Content-Type"] = "application/json; charset=utf-8; charset=iso-8859-1"
    st3, _ = raw(EF, "POST", "/reserve", body, h3)
    h4 = sign(KEY, "POST", "/reserve", body); h4["Content-Type"] = "application/json; x=y"
    st4, _ = raw(EF, "POST", "/reserve", body, h4)
    ok = check(cat, "text/xml, multipart, double charset, odd param: sane, no 5xx",
               all(s < 500 for s in (st1, st2, st3, st4)), "%s %s %s %s" % (st1, st2, st3, st4))
    ok2 = check(cat, "engine alive and conserved after", conserved(EF), seats(EF))
    return ok and ok2

def dj11_reservation_enum():
    cat = "dj11 reservation enumeration"
    rid, _, _ = hold("dj11u", "dj11k", 1)
    st_own, _ = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY, "GET", "/reservation?id=" + rid, b""))
    st_x, _ = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY2, "GET", "/reservation?id=" + rid, b""))
    st_blank, _ = raw(EF, "GET", "/reservation?id=", None, sign(KEY, "GET", "/reservation?id=", b""))
    st_long, _ = raw(EF, "GET", "/reservation?id=" + "x" * 500, None, sign(KEY, "GET", "/reservation?id=" + "x" * 500, b""))
    import urllib.parse as up
    q = up.quote("réservation")
    st_uni, _ = raw(EF, "GET", "/reservation?id=" + q, None, sign(KEY, "GET", "/reservation?id=" + q, b""))
    ok = check(cat, "own 200, cross-tenant 404, malformed 4xx",
               st_own == 200 and st_x == 404 and 400 <= st_blank < 500 and 400 <= st_long < 500 and st_uni == 404,
               "own=%s x=%s blank=%s long=%s uni=%s" % (st_own, st_x, st_blank, st_long, st_uni))
    reads = P(50, lambda i: raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY, "GET", "/reservation?id=" + rid, b""))[0])
    ok2 = check(cat, "50 rapid reads consistent, no 5xx", all(s == 200 for s in reads), str(set(reads)))
    post(EF, "/release", {"reservation_id": rid})
    return ok and ok2 and conserved(EF)

def dj12_state_machine():
    cat = "dj12 state machine chains"
    s0 = seats(EF)
    rid1, _, _ = hold("dj12a", "dj12k1", 1)
    c1, _ = post(EF, "/confirm", {"reservation_id": rid1, "user_id": "dj12a"})
    c2, _ = post(EF, "/confirm", {"reservation_id": rid1, "user_id": "dj12a"})
    r1, _ = post(EF, "/release", {"reservation_id": rid1})
    r2, _ = post(EF, "/release", {"reservation_id": rid1})
    c3, _ = post(EF, "/confirm", {"reservation_id": rid1, "user_id": "dj12a"})
    ok = check(cat, "confirm-confirm(200 idem)-release(409 confirmed)-release(409)-confirm(200 idem)",
               c1 == 200 and c2 == 200 and r1 == 409 and r2 == 409 and c3 == 200,
               "%s %s %s %s %s" % (c1, c2, r1, r2, c3))
    rid2, _, _ = hold("dj12b", "dj12k2", 1)
    rl1, _ = post(EF, "/release", {"reservation_id": rid2})
    rl2, _ = post(EF, "/release", {"reservation_id": rid2})
    cf, _ = post(EF, "/confirm", {"reservation_id": rid2, "user_id": "dj12b"})
    free_d = seats(EF).get("free", 0) - s0.get("free", 0)
    ok2 = check(cat, "re-release idempotent 200 (no double free), confirm after release 409, net free -1 (one sale)",
                rl1 == 200 and rl2 == 200 and cf == 409 and free_d == -1,
                "%s %s %s free_d=%s" % (rl1, rl2, cf, free_d))
    rid3, _, _ = hold("dj12c", "dj12k3", 1, apikey=KEY2)
    cx, _ = post(EF, "/confirm", {"reservation_id": rid3, "user_id": "dj12c"}, key=KEY)
    ok3 = check(cat, "cross-tenant confirm 404, hold intact", cx == 404 and conserved(EF), "st=%s" % cx)
    post(EF, "/release", {"reservation_id": rid3})
    ok4 = check(cat, "conserved after state machine chains", conserved(EF), "%s -> %s" % (s0, seats(EF)))
    return ok and ok2 and ok3 and ok4

TESTS = [dj1_di7_instrumented, dj2_idem_race, dj3_seats_field_abuse, dj4_ttl_race, dj5_pprof_probe,
         dj6_transfer_abuse, dj7_waitlist_abuse, dj8_burst_boundary, dj9_deep_json, dj10_content_type,
         dj11_reservation_enum, dj12_state_machine]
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
print("DJ TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
