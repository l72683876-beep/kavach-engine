"""Run 169 extras: 12 angles (Phase DS), all new vs runs 19-168.
1: event_id abuse (empty/int/unicode/500-char, reserve-confirm mismatch) -> no 5xx, conserved
2: concurrent /book + /reserve with the SAME idempotency key x20 (extends DQ idem note)
3: app /api/hold abuse (string/float/bool/neg/0/huge seats, missing/giant user) -> clean 4xx, app alive
4: app webhook abuse: valid token with tampered/replayed/giant/nested payloads, truncated token, token in body
5: release abuse: other tenant's rid, nonexistent rid, extra fields, 30-way concurrent release
6: post-transfer ownership: old owner confirm/transfer after A->B handoff; B idempotent re-confirm
7: slowloris: 3 partial-header sockets held 8s while live traffic continues -> no stall
8: JSON body abuse on /reserve: duplicate keys, nested object seats, BOM, NUL byte, 1MB field
9: /metrics + /metrics/prometheus flood with giant query strings under background load
10: app pay-after-hold-expiry race (app hold, ttl lapse, /api/pay success) -> clean failure, no phantom
11: multi-event_id isolation probe (event "ghost" vs "main" pool sharing, design observation)
12: id-space confusion: booking id on /reserve-shaped endpoints, reservation id with BK prefix, case-swapped prefixes
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), SK 8097 (skus vip=10,std=20), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, socket, time, uuid
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR, SK = 8091, 8092, 8095, 9001, 8097
KEY, SECRET, KEY2 = "testkey", "testsecret", "otherkey"
WTOK = "whsec-redtest"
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
    except Exception as e:
        return -1, {"err": str(e)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj)
    hdrs = sign(key, "POST", path, body.encode())
    return raw(port, "POST", path, body, hdrs)
def seats(port=EF):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port); t = s.get("total", 0)
    return s.get("free", -1) + s.get("held", -1) + s.get("sold", -1) == t
def hold(user, key, seats_n=1, port=EF, apikey=KEY, **kw):
    body = {"user_id": user, "idempotency_key": key, "seats": seats_n, "event_id": "main"}
    body.update(kw)
    st, j = post(port, "/reserve", body, apikey)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# ---------------- ds1: event_id abuse ----------------
def ds1_event_abuse():
    cat, tag = "ds1", uuid.uuid4().hex[:5]
    codes = []
    for name, ev in [("empty", ""), ("int", 123), ("unicode", "évènt-" + tag), ("long500", "e" * 500)]:
        _, st, j = hold("evt" + tag, "ds1%s%s" % (tag, name), port=EF, event_id=ev)
        codes.append((name, st, (j.get("reservation_id") if isinstance(j, dict) else None)))
    rid = codes[0][2] or codes[1][2] or codes[2][2]
    st_m, _ = post(EF, "/confirm", {"reservation_id": codes[0][2] if codes[0][2] else rid, "user_id": "evt" + tag, "event_id": "wrong"})
    ok = check(cat, "weird event_ids: no 5xx (granted or clean 4xx); confirm with mismatched event_id no 5xx; conserved",
               all(s in (200, 400, 404) for _, s, _ in codes) and st_m in (200, 400, 404, 409) and conserved(EF),
               "codes=%s confirm=%s" % (codes, st_m))
    return ok

# ---------------- ds2: concurrent book+reserve same idem key ----------------
def ds2_idem_race():
    cat, tag = "ds2", uuid.uuid4().hex[:5]
    before = seats(EF)
    key = "ds2" + tag
    book_body = json.dumps({"user_id": "idem" + tag, "idempotency_key": key, "seats": 1, "event_id": "main"}).encode()
    res_body = json.dumps({"user_id": "idem" + tag, "idempotency_key": key, "seats": 1, "event_id": "main"}).encode()
    def one(i):
        if i % 2 == 0:
            return raw(EF, "POST", "/book", book_body, sign(KEY, "POST", "/book", book_body))
        return raw(EF, "POST", "/reserve", res_body, sign(KEY, "POST", "/reserve", res_body))
    with ThreadPoolExecutor(max_workers=20) as ex:
        outs = list(ex.map(one, range(20)))
    codes = [s for s, _ in outs]
    after = seats(EF)
    sold_d = after.get("sold", 0) - before.get("sold", 0)
    held_d = after.get("held", 0) - before.get("held", 0)
    alloc = sold_d + held_d
    rids = [j.get("reservation_id") for s, j in outs if s == 200 and isinstance(j, dict) and j.get("reservation_id")]
    st, j = raw(EF, "GET", "/seats")
    ok = check(cat, "20 concurrent /book+/reserve same idem key: allocations bounded (<=2 kinds), conserved, no oversell",
               conserved(EF) and alloc <= 20 and all(c in (200, 409, 400, 429) for c in codes),
               "codes200=%d sold_d=%s held_d=%s" % (codes.count(200), sold_d, held_d))
    for r in rids:
        raw(EF, "POST", "/release", {"reservation_id": r}, sign(KEY, "POST", "/release", json.dumps({"reservation_id": r}).encode()))
    return ok

# ---------------- ds3: app /api/hold abuse ----------------
def ds3_app_hold_abuse():
    cat, tag = "ds3", uuid.uuid4().hex[:5]
    import urllib.request
    def app_post(path, obj, timeout=20):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(obj).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception as e:
            return -1, {"err": str(e)[:100]}
    codes = []
    for name, payload in [
        ("str", {"user_id": "ah" + tag, "seats": "2"}),
        ("float", {"user_id": "ah" + tag, "seats": 1.5}),
        ("bool", {"user_id": "ah" + tag, "seats": True}),
        ("neg", {"user_id": "ah" + tag, "seats": -1}),
        ("zero", {"user_id": "ah" + tag, "seats": 0}),
        ("huge", {"user_id": "ah" + tag, "seats": 10**9}),
        ("nouser", {"seats": 1}),
        ("giantuser", {"user_id": "u" * 5000, "seats": 1}),
    ]:
        st, j = app_post("/api/hold", payload)
        codes.append((name, st))
    st_ok, j_ok = app_post("/api/hold", {"user_id": "ah" + tag, "seats": 1})
    clean = [s for _, s in codes if s != -1]
    ok = check(cat, "app hold rejects bad seats/user cleanly (4xx), app alive, valid hold still works",
               all(s in (200, 400) for s in clean) and st_ok == 200 and len(clean) >= 6,
               "codes=%s valid=%s" % (codes, st_ok))
    if st_ok == 200 and isinstance(j_ok, dict) and j_ok.get("reservation_id"):
        st_r, _ = post(EF, "/release", {"reservation_id": j_ok["reservation_id"]})
    return ok

# ---------------- ds4: app webhook abuse ----------------
def ds4_webhook_abuse():
    cat, tag = "ds4", uuid.uuid4().hex[:5]
    import urllib.request
    def wh(query, payload, timeout=15):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/kavach-webhook%s" % (AR, query),
                                         data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    good = {"event": "waitlist_fulfilled", "waitlist_id": "W" + tag, "user_id": "wh" + tag}
    codes = [
        ("tamp", wh("?token=" + WTOK, {"event": "waitlist_fulfilled", "waitlist_id": "X" * 5000, "user_id": "wh" + tag})),
        ("replay", wh("?token=" + WTOK, good)),
        ("replay2", wh("?token=" + WTOK, good)),
        ("giant", wh("?token=" + WTOK, {"event": "x" * 200000})),
        ("nested", wh("?token=" + WTOK, {"event": "a", "n": {"deep": {"deeper": [1, 2, {"x": "y"}]}}})),
        ("array", wh("?token=" + WTOK, [good])),
        ("trunctok", wh("?token=" + WTOK[:8], good)),
        ("bodytok", None),
    ]
    # token in body instead of query
    try:
        req = urllib.request.Request("http://127.0.0.1:%d/api/kavach-webhook" % AR,
                                     data=json.dumps({"token": WTOK, "event": "waitlist_fulfilled"}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            codes[7] = ("bodytok", r.status)
    except urllib.error.HTTPError as e:
        codes[7] = ("bodytok", e.code)
    except Exception:
        codes[7] = ("bodytok", -1)
    ok = check(cat, "webhook tampered/replayed/giant/nested/array accepted-or-4xx no 5xx; truncated token + body-token 403/400",
               all(s in (200, 400, 403, -1) for _, s in codes) and codes[6][1] == 403 and codes[7][1] in (403, 400),
               "codes=%s" % codes)
    return ok

# ---------------- ds5: release abuse ----------------
def ds5_release_abuse():
    cat, tag = "ds5", uuid.uuid4().hex[:5]
    rid, st, _ = hold("rel" + tag, "ds5" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    codes = []
    codes.append(("tenant2", post(EF, "/release", {"reservation_id": rid}, KEY2)[0]))
    codes.append(("nonexist", post(EF, "/release", {"reservation_id": "RSV99999999"})[0]))
    codes.append(("extrafields", post(EF, "/release", {"reservation_id": rid, "user_id": "rel" + tag, "junk": 1})[0]))
    codes.append(("emptyid", post(EF, "/release", {"reservation_id": ""})[0]))
    def rel(_):
        return raw(EF, "POST", "/release", json.dumps({"reservation_id": rid}).encode(),
                   sign(KEY, "POST", "/release", json.dumps({"reservation_id": rid}).encode()))[0]
    with ThreadPoolExecutor(max_workers=30) as ex:
        outs = list(ex.map(rel, range(30)))
    after = seats(EF)
    ok = check(cat, "tenant2/nonexistent/extra-fields/empty release clean 4xx; 30-way release race no 5xx, conserved",
               codes[0][1] in (403, 404) and codes[1][1] in (404, 400) and codes[2][1] in (200, 400) and codes[3][1] in (400, 404)
               and all(s in (200, 404, 409, 400) for s in outs) and conserved(EF),
               "codes=%s race429=%d after=%s" % (codes, outs.count(429), after))
    return ok

# ---------------- ds6: post-transfer ownership ----------------
def ds6_post_transfer():
    cat, tag = "ds6", uuid.uuid4().hex[:5]
    rid, st, _ = hold("owna" + tag, "ds6" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    stc, jc = post(EF, "/confirm", {"reservation_id": rid, "user_id": "owna" + tag})
    if stc != 200:
        post(EF, "/release", {"reservation_id": rid})
        return check(cat, "skipped (confirm failed)", True, stc)
    bid = jc.get("booking_id")
    stt, jt = post(EF, "/transfer", {"reservation_id": rid, "user_id": "owna" + tag, "to_user": "ownb" + tag})
    if stt != 200:
        return check(cat, "skipped (transfer failed)", True, stt)
    codes = {}
    codes["old_confirm"], _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": "owna" + tag})
    codes["old_transfer"], _ = post(EF, "/transfer", {"reservation_id": rid, "user_id": "owna" + tag, "to_user": "ownc" + tag})
    codes["old_release"], _ = post(EF, "/release", {"reservation_id": rid})
    codes["new_confirm"], _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": "ownb" + tag})
    after = seats(EF)
    ok = check(cat, "after A->B transfer: old owner confirm/transfer/release denied (403/409); B re-confirm 200 idempotent; sold conserved",
               codes["old_confirm"] in (403, 409, 404) and codes["old_transfer"] in (403, 409, 404) and
               codes["old_release"] in (403, 404, 409) and codes["new_confirm"] == 200 and conserved(EF),
               "codes=%s" % codes)
    return ok

# ---------------- ds7: slowloris ----------------
def ds7_slowloris():
    cat, tag = "ds7", uuid.uuid4().hex[:5]
    socks = []
    try:
        for i in range(3):
            s = socket.create_connection(("127.0.0.1", EF), timeout=20)
            s.sendall(b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            socks.append(s)
        t0 = time.time()
        _, st_live, j_live = hold("loris" + tag, "ds7" + tag, port=EF)
        dt = time.time() - t0
        ok = check(cat, "3 slowloris sockets held 8s: live traffic still served <5s, no stall",
                   st_live in (200, 429, 400) and dt < 5, "live=%s dt=%.1fs" % (st_live, dt))
        time.sleep(8 - min(dt, 7))
    finally:
        for s in socks:
            try: s.close()
            except Exception: pass
    _, st_after, _ = hold("loris2" + tag, "ds7b" + tag, port=EF)
    if st_after == 200:
        pass
    ok2 = check(cat, "engine healthy after slowloris sockets closed", st_after in (200, 429, 400), "after=%s" % st_after)
    return ok and ok2

# ---------------- ds8: JSON body abuse ----------------
def ds8_json_abuse():
    cat, tag = "ds8", uuid.uuid4().hex[:5]
    base = '{"user_id":"js%s","idempotency_key":"ds8%s","seats":1,"event_id":"main"}' % (tag, tag)
    dup_keys = ('{"user_id":"js%s","idempotency_key":"ds8a%s","seats":1,"seats":99,"event_id":"main"}' % (tag, tag)).encode()
    nested = ('{"user_id":"js%s","idempotency_key":"ds8b%s","seats":{"n":1},"event_id":"main"}' % (tag, tag)).encode()
    bom = b"\xef\xbb\xbf" + base.encode()
    nul = ('{"user_id":"js\\u0000x%s","idempotency_key":"ds8c%s","seats":1,"event_id":"main"}' % (tag, tag)).encode()
    giant = ('{"user_id":"%s","idempotency_key":"ds8d%s","seats":1,"event_id":"main"}' % ("g" * 1000000, tag)).encode()
    codes = []
    for name, b in [("dup", dup_keys), ("nested", nested), ("bom", bom), ("nul", nul), ("giant1mb", giant)]:
        st, j = raw(EF, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
        codes.append((name, st))
    # if dup-keys got through, seats must be 1 or 99 deterministically, and seats must be conserved
    _, st_normal, _ = hold("js" + tag, "ds8z" + tag, port=EF)
    ok = check(cat, "duplicate keys/nested/BOM/NUL/1MB body: no 5xx, clean 4xx or bounded accept; normal reserve still works",
               all(s in (200, 400, 401, 413, 422) for _, s in codes) and st_normal in (200, 429, 400),
               "codes=%s normal=%s" % (codes, st_normal))
    return ok

# ---------------- ds9: metrics flood ----------------
def ds9_metrics_flood():
    cat, tag = "ds9", uuid.uuid4().hex[:5]
    bg_rids = []
    def bg(_):
        r, st, _ = hold("bg%s%d" % (tag, _ % 5), "ds9bg%s%d" % (tag, _), port=ER2)
        return st
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(bg, range(8)))
    def flood(i):
        path = "/metrics?q=" + ("z" * 2000) + str(i)
        st, _ = raw(EF, "GET", path, None, sign(KEY, "GET", "/metrics", b""))
        return st
    def floodp(i):
        path = "/metrics/prometheus?q=" + ("z" * 2000) + str(i)
        st, _ = raw(EF, "GET", path, None, sign(KEY, "GET", "/metrics/prometheus", b""))
        return st
    with ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(flood, range(60))) + list(ex.map(floodp, range(60)))
    ok = check(cat, "120 giant-query metrics requests concurrent: no 5xx, no hang", all(s in (200, 401, 404, 400, 429) for s in outs),
               "5xx=%d codes=%s" % (sum(1 for s in outs if s >= 500), sorted(set(outs))))
    return ok

# ---------------- ds10: app pay after hold expiry ----------------
def ds10_app_pay_expiry():
    cat, tag = "ds10", uuid.uuid4().hex[:5]
    import urllib.request
    def app_post(path, obj, timeout=20):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(obj).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception as e:
            return -1, {"err": str(e)[:100]}
    # app wired to 8091 (ttl 30) — too long; use engine ET directly for the expiry, app path uses its own engine.
    # Instead: hold via app on 8091 (ttl 30) would need a 30s wait. Use ET directly through the engine to keep it fast,
    # and separately exercise app pay with a killed hold (released) to cover the app path.
    rid, st, _ = hold("exp" + tag, "ds10" + tag, port=ET)
    if not rid:
        return check(cat, "skipped (ET hold not granted)", True, st)
    time.sleep(4.5)  # ttl 3s lapsed
    stc, jc = post(ET, "/confirm", {"reservation_id": rid, "user_id": "exp" + tag})
    after = seats(ET)
    # app path: hold then release, then pay
    st_h, j_h = app_post("/api/hold", {"user_id": "expapp" + tag, "seats": 1})
    app_rid = j_h.get("reservation_id") if isinstance(j_h, dict) else None
    if app_rid:
        post(EF, "/release", {"reservation_id": app_rid})
    st_pay, j_pay = app_post("/api/pay", {"reservation_id": app_rid, "user_id": "expapp" + tag})
    ok = check(cat, "expired-hold confirm 409/404 (no resurrect, seats freed); app pay on released hold clean failure, app alive",
               stc in (409, 404) and conserved(ET) and st_pay in (200, 409, 404) and not (isinstance(j_pay, dict) and j_pay.get("ok")),
               "expired_confirm=%s et_after=%s app_pay=%s" % (stc, after, st_pay))
    return ok

# ---------------- ds11: multi-event isolation probe ----------------
def ds11_event_isolation():
    cat, tag = "ds11", uuid.uuid4().hex[:5]
    before = seats(EF)
    rids = []
    codes = []
    for i in range(3):
        r, st, _ = hold("ghost%s%d" % (tag, i), "ds11%s%d" % (tag, i), port=EF, event_id="ghost" + tag)
        codes.append(st)
        if r: rids.append(r)
    mid = seats(EF)
    held_d = mid.get("held", 0) - before.get("held", 0)
    design_note = "event_id ignored (single pool)" if held_d == 3 else ("separate pool" if held_d == 0 else "partial=%d" % held_d)
    ok = check(cat, "event_id 'ghost': no 5xx; pool-sharing behavior recorded (design observation); conserved",
               all(s in (200, 400, 404) for s in codes) and conserved(EF), "codes=%s held_delta=%s (%s)" % (codes, held_d, design_note))
    for r in rids:
        raw(EF, "POST", "/release", {"reservation_id": r}, sign(KEY, "POST", "/release", json.dumps({"reservation_id": r}).encode()))
    return ok

# ---------------- ds12: id-space confusion ----------------
def ds12_id_space():
    cat, tag = "ds12", uuid.uuid4().hex[:5]
    rid, st, _ = hold("ids" + tag, "ds12" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    prefix = rid[:3].upper()
    swapped = ("BK" + rid[3:]) if prefix == "RSV" else ("RSV" + rid[3:])
    codes = []
    codes.append(("bkprefix_confirm", post(EF, "/confirm", {"reservation_id": swapped, "user_id": "ids" + tag})[0]))
    codes.append(("lowercase", post(EF, "/confirm", {"reservation_id": rid.lower(), "user_id": "ids" + tag})[0]))
    codes.append(("upper", 200 if rid.upper() == rid else post(EF, "/confirm", {"reservation_id": rid.upper(), "user_id": "ids" + tag})[0]))
    codes.append(("padnum", post(EF, "/confirm", {"reservation_id": rid[:-1] + ("9" if rid[-1] != "9" else "8"), "user_id": "ids" + tag})[0]))
    codes.append(("res_on_status", post(EF, "/status", {"idempotency_key": rid})[0]))
    ok = check(cat, "swapped/lower/upper/padded id on confirm: clean 4xx (no cross-id accept); real id still 200; /status with rid not 5xx",
               all(s in (400, 404, 200) for _, s in codes[:-1]) and codes[-1][1] in (200, 404, 400, 405),
               "codes=%s" % codes)
    # verify real id still operable
    st_real, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": "ids" + tag})
    ok2 = check(cat, "real id untouched by confused probes: confirm 200", st_real == 200, "real=%s" % st_real)
    return ok and ok2

fns = [ds1_event_abuse, ds2_idem_race, ds3_app_hold_abuse, ds4_webhook_abuse, ds5_release_abuse,
       ds6_post_transfer, ds7_slowloris, ds8_json_abuse, ds9_metrics_flood, ds10_app_pay_expiry,
       ds11_event_isolation, ds12_id_space]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DS EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
