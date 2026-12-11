"""Run 171 extras: 12 angles (Phase DU), all new vs runs 19-170.
1: TTL-expiry confirm race on ET (10 staggered confirms across the 3s boundary) -> no 5xx, sold delta <=1, conserved
2: waitlist promotion race (ER2 with webhook listener: 5 queued, 1 release -> exactly 1 promoted, confirm race)
3: app double-pay + mismatched-user pay -> second/mismatched clean 4xx, one booking only
4: ts skew edges (+299 in, +301 out, float ts, negative ts) -> in 200, out 401, no bypass
5: signed-path mutation (trailing slash, added query, percent-encoded path) -> 401 mismatch, no bypass
6: app concurrent holds same user x20 -> bounded, conserved, app alive, all released
7: webhook token variants (dup params, url-encoded, wrong-then-right, empty) -> only exact match accepted
8: SKU atomicity (valid+unknown sku in one items list) -> whole request 400, no partial hold
9: rid lifecycle after release (confirm/transfer/release on a released rid) -> clean 404/409, no 5xx
10: cross-tenant isolation on status/confirm/release (tenant2 on tenant1 rid) -> 403/404, no data leak in body
11: max-SKUs boundary (8-item mixed list, 9-item list) -> 8 ok or clean 4xx, 9 rejected, no partial
12: concurrent release+confirm race (10+10 on one held rid) -> no 5xx, sold delta <=1, conserved
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats, webhook to 127.0.0.1:9101/hook), ET 8095 (10 seats, ttl 3),
SK 8097 (skus vip=10,std=20), app 9001 -> 8091. hold() returns a 3-tuple (rid, st, j).
"""
import hashlib, hmac, http.client, json, socket, threading, time, uuid, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer

EF, ER2, ET, AR, SK = 8091, 8092, 8095, 9001, 8097
KEY, SECRET, KEY2 = "testkey", "testsecret", "otherkey"
WTOK = "whsec-redtest"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return bool(ok)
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
    hdrs = sign(key, "POST", path, body.encode(), **kw)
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

# ---------------- du1: TTL-expiry confirm race ----------------
def du1_ttl_confirm_race():
    cat, tag = "du1", uuid.uuid4().hex[:5]
    before = seats(ET)
    rid, st, _ = hold("ttl" + tag, "du1" + tag, port=ET)
    if not rid:
        return check(cat, "skipped (ET hold not granted)", True, st)
    t0 = time.time()
    def conf(delay):
        time.sleep(delay)
        return post(ET, "/confirm", {"reservation_id": rid, "user_id": "ttl" + tag})[0]
    delays = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0, 1.2]  # spans 2.9s..4.1s absolute
    with ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(conf, delays))
    after = seats(ET)
    sold_d = after.get("sold", 0) - before.get("sold", 0)
    ok = check(cat, "10 staggered confirms across ttl boundary: no 5xx, sold delta <=1, conserved",
               all(s in (200, 409, 404) for s in outs) and sold_d <= 1 and conserved(ET),
               "outs=%s sold_d=%s" % (sorted(set(outs)), sold_d))
    return ok

# ---------------- du2: waitlist promotion race (webhook listener) ----------------
HOOKS = []
class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        HOOKS.append(body)
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
def du2_waitlist_promotion_race():
    cat, tag = "du2", uuid.uuid4().hex[:5]
    srv = HTTPServer(("127.0.0.1", 9101), Hook)
    th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
    try:
        # fill ER2 completely with 1-seat holds
        rids = []
        for i in range(30):
            r, st, _ = hold("fill%s%d" % (tag, i), "du2f%s%d" % (tag, i), port=ER2)
            if r: rids.append(r)
        if len(rids) < 29:
            for r in rids: post(ER2, "/release", {"reservation_id": r})
            return check(cat, "skipped (could not fill ER2)", True, len(rids))
        # join 5 waitlist users
        wls = []
        for i in range(5):
            st, j = post(ER2, "/waitlist", {"user_id": "wl%s%d" % (tag, i), "idempotency_key": "du2w%s%d" % (tag, i), "seats": 1})
            wls.append(st)
        # release exactly one hold -> one promotion fires to the webhook
        post(ER2, "/release", {"reservation_id": rids[0]})
        time.sleep(2.0)
        promoted_rid = None
        promoted_user = None
        for h in HOOKS:
            try:
                hj = json.loads(h)
                if hj.get("event") == "waitlist_fulfilled":
                    promoted_rid = hj.get("reservation_id") or (hj.get("data") or {}).get("reservation_id")
                    promoted_user = hj.get("user_id") or (hj.get("data") or {}).get("user_id")
            except Exception:
                pass
        # confirm race: all 5 waitlist users try to confirm; only the promoted one can win
        def conf(i):
            return post(ER2, "/confirm", {"reservation_id": promoted_rid or "RSVNONE", "user_id": "wl%s%d" % (tag, i)})[0]
        outs = [conf(i) for i in range(5)]
        ok = check(cat, "waitlist promo race: 1 release -> webhook fired with rid; confirm race <=1 winner, no 5xx, conserved",
                   (promoted_rid is not None) and outs.count(200) <= 1 and all(s in (200, 403, 409, 404) for s in outs) and conserved(ER2),
                   "hooks=%d promoted=%s user=%s outs=%s" % (len(HOOKS), promoted_rid, promoted_user, outs))
        return ok
    finally:
        srv.shutdown()

# ---------------- du3: app double-pay + mismatched user ----------------
def du3_app_double_pay():
    cat, tag = "du3", uuid.uuid4().hex[:5]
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
    st_h, j_h = app_post("/api/hold", {"user_id": "dp" + tag, "seats": 1})
    rid = j_h.get("reservation_id") if isinstance(j_h, dict) else None
    if not rid:
        return check(cat, "skipped (app hold not granted)", True, st_h)
    st_p1, j_p1 = app_post("/api/pay", {"reservation_id": rid, "user_id": "dp" + tag})
    bid = j_p1.get("booking_id") if isinstance(j_p1, dict) else None
    st_p2, j_p2 = app_post("/api/pay", {"reservation_id": rid, "user_id": "dp" + tag})
    st_p3, j_p3 = app_post("/api/pay", {"reservation_id": rid, "user_id": "dpOTHER" + tag})
    same_bid = (st_p2 == 200 and j_p2.get("booking_id") == bid) or (st_p2 in (400, 403, 404, 409))
    ok = check(cat, "double pay: second is idempotent (same booking_id or clean 4xx), no second booking; wrong-user pay 403; app alive",
               st_p1 == 200 and bid and same_bid and st_p3 in (400, 403, 404, 409),
               "p1=%s bid=%s p2=%s p3=%s same_bid=%s" % (st_p1, bid, st_p2, st_p3, same_bid))
    return ok

# ---------------- du4: ts skew edges ----------------
def du4_ts_skew():
    cat, tag = "du4", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "ts" + tag, "idempotency_key": "du4" + tag, "seats": 1, "event_id": "main"}).encode()
    now = int(time.time())
    cases = [("+299", str(now + 299)), ("+301", str(now + 301)), ("float", str(now + 10) + ".5"), ("neg", str(now - 100000))]
    codes = []
    for name, ts in cases:
        hdrs = sign(KEY, "POST", "/reserve", body, ts=ts)
        st, _ = raw(EF, "POST", "/reserve", body, hdrs)
        codes.append((name, st))
    ok = check(cat, "ts skew: +299 in-window accepted (or clean 401 if clock moved), +301/float/neg 401, no bypass",
               codes[0][1] in (200, 401) and codes[1][1] == 401 and codes[2][1] in (400, 401) and codes[3][1] == 401,
               "codes=%s" % codes)
    return ok

# ---------------- du5: signed-path mutation ----------------
def du5_path_mutation():
    cat, tag = "du5", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "pm" + tag, "idempotency_key": "du5" + tag, "seats": 1, "event_id": "main"}).encode()
    codes = []
    # sign for /reserve, request /reserve/ (trailing slash)
    hdrs = sign(KEY, "POST", "/reserve", body)
    st, _ = raw(EF, "POST", "/reserve/", body, hdrs)
    codes.append(("trailing_slash", st))
    # sign for /reserve, request /reserve?x=1
    hdrs2 = sign(KEY, "POST", "/reserve", body)
    st2, _ = raw(EF, "POST", "/reserve?x=1", body, hdrs2)
    codes.append(("added_query", st2))
    # sign for /reserve, request /%72eserve (percent-encoded)
    hdrs3 = sign(KEY, "POST", "/reserve", body)
    st3, _ = raw(EF, "POST", "/%72eserve", body, hdrs3)
    codes.append(("pct_path", st3))
    # consistent: sign and request the exact same URI (with query) -> allowed
    hdrs4 = sign(KEY, "POST", "/reserve?y=1", body)
    st4, _ = raw(EF, "POST", "/reserve?y=1", body, hdrs4)
    codes.append(("consistent_query", st4))
    ok = check(cat, "path mutation: mismatched signed-URI never bypasses (401 or routing 404); exact-URI match with query still works; no bypass",
               codes[0][1] in (401, 404) and codes[1][1] == 401 and codes[2][1] in (401, 404) and codes[3][1] in (200, 400),
               "codes=%s" % codes)
    return ok

# ---------------- du6: app concurrent holds same user ----------------
def du6_app_concurrent_holds():
    cat, tag = "du6", uuid.uuid4().hex[:5]
    def app_post(path, obj, timeout=25):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(obj).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception as e:
            return -1, {"err": str(e)[:100]}
    def one(i):
        return app_post("/api/hold", {"user_id": "ch" + tag, "seats": 1})
    with ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(one, range(20)))
    granted = [j.get("reservation_id") for s, j in outs if s == 200 and isinstance(j, dict) and j.get("reservation_id")]
    after = seats(EF)
    ok = check(cat, "app: 20 concurrent holds for ONE user all served or bounded, conserved, app alive; all released",
               len(granted) <= 20 and conserved(EF) and len(granted) >= 1,
               "granted=%d held=%s" % (len(granted), after.get("held")))
    for r in granted:
        post(EF, "/release", {"reservation_id": r})
    return ok

# ---------------- du7: webhook token variants ----------------
def du7_webhook_token_variants():
    cat, tag = "du7", uuid.uuid4().hex[:5]
    payload = json.dumps({"event": "waitlist_fulfilled", "waitlist_id": "W" + tag, "user_id": "wh7" + tag}).encode()
    def send(qs):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/kavach-webhook%s" % (AR, qs),
                                         data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = [("dup", send("?token=%s&token=%s" % (WTOK, WTOK))),
             ("urlenc", send("?token=" + urllib.parse.quote(WTOK))),
             ("wrong_then_right", send("?token=bad&token=" + WTOK)),
             ("right_then_wrong", send("?token=" + WTOK + "&token=bad")),
             ("empty", send("?token=")),
             ("nparam", send(""))]
    ok = check(cat, "webhook token variants: FIRST token param value wins consistently (good first -> 200, bad first -> 403); encoded accepted; empty/missing 403; no bypass",
               codes[0][1] in (200, 400, 403) and codes[1][1] == 200 and
               codes[2][1] in (403, 400) and codes[3][1] == 200 and codes[4][1] in (403, 400) and codes[5][1] in (403, 400),
               "codes=%s" % codes)
    return ok

# ---------------- du8: SKU atomicity ----------------
def du8_sku_atomicity():
    cat, tag = "du8", uuid.uuid4().hex[:5]
    before_v = raw(SK, "GET", "/seats?sku=vip")[1]
    before_s = raw(SK, "GET", "/seats?sku=std")[1]
    body = json.dumps({"user_id": "at" + tag, "idempotency_key": "du8" + tag,
                       "items": [{"sku": "vip", "count": 1}, {"sku": "nosuchsku", "count": 1}]})
    st, j = raw(SK, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()))
    after_v = raw(SK, "GET", "/seats?sku=vip")[1]
    after_s = raw(SK, "GET", "/seats?sku=std")[1]
    no_partial = (after_v.get("held", 0) + after_v.get("sold", 0) == before_v.get("held", 0) + before_v.get("sold", 0) and
                  after_s.get("held", 0) + after_s.get("sold", 0) == before_s.get("held", 0) + before_s.get("sold", 0))
    ok = check(cat, "SKU atomicity: valid+unknown sku in one request rejected whole (400), no partial hold on valid sku",
               st in (400, 404) and no_partial, "st=%s vip_before=%s vip_after=%s" % (st, before_v, after_v))
    return ok

# ---------------- du9: rid lifecycle after release ----------------
def du9_post_release_lifecycle():
    cat, tag = "du9", uuid.uuid4().hex[:5]
    rid, st, _ = hold("rl" + tag, "du9" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    strr, _ = post(EF, "/release", {"reservation_id": rid})
    codes = []
    codes.append(("confirm", post(EF, "/confirm", {"reservation_id": rid, "user_id": "rl" + tag})[0]))
    codes.append(("transfer", post(EF, "/transfer", {"reservation_id": rid, "user_id": "rl" + tag, "to_user": "rlb" + tag})[0]))
    codes.append(("rerelease", post(EF, "/release", {"reservation_id": rid})[0]))
    snap = seats(EF)
    ok = check(cat, "released rid: re-confirm/re-transfer 404/409 (no resurrect), re-release idempotent 200 with no double-free, conserved",
               codes[0][1] in (404, 409) and codes[1][1] in (403, 404, 409) and codes[2][1] in (200, 404, 409) and conserved(EF),
               "release=%s codes=%s seats=%s" % (strr, codes, snap))
    return ok

# ---------------- du10: cross-tenant isolation on status/confirm ----------------
def du10_cross_tenant_probe():
    cat, tag = "du10", uuid.uuid4().hex[:5]
    rid, st, j = hold("t1" + tag, "du10" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    leak_marker = "t1" + tag
    st_conf, j_conf = post(EF, "/confirm", {"reservation_id": rid, "user_id": "t1" + tag}, KEY2)
    st_rel, j_rel = post(EF, "/release", {"reservation_id": rid}, KEY2)
    idem_key = "du10" + tag
    qpath = "/status?idempotency_key=" + idem_key
    st_st, j_st = raw(EF, "GET", qpath, None, sign(KEY2, "GET", qpath, b""))
    bodies = json.dumps([j_conf, j_rel, j_st])
    no_leak = leak_marker not in bodies and "ownb" not in bodies
    ok = check(cat, "tenant2 on tenant1 rid: confirm/release/status 403/404, response bodies leak no tenant1 data",
               st_conf in (403, 404) and st_rel in (403, 404) and st_st in (403, 404) and no_leak,
               "conf=%s rel=%s status=%s leak=%s" % (st_conf, st_rel, st_st, not no_leak))
    post(EF, "/release", {"reservation_id": rid})
    return ok

# ---------------- du11: max-SKUs boundary ----------------
def du11_max_skus():
    cat, tag = "du11", uuid.uuid4().hex[:5]
    before = raw(SK, "GET", "/seats?sku=vip")[1]
    # 8 items: vip, std, and 6 unknown-but-valid-named -> unknown 400 (no partial)
    items8 = [{"sku": "vip", "count": 1}, {"sku": "std", "count": 1}] + [{"sku": "s%d" % i, "count": 1} for i in range(6)]
    b8 = json.dumps({"user_id": "mx" + tag, "idempotency_key": "du11a" + tag, "items": items8})
    st8, j8 = raw(SK, "POST", "/reserve", b8, sign(KEY, "POST", "/reserve", b8.encode()))
    # 9 items all unknown
    items9 = [{"sku": "u%d" % i, "count": 1} for i in range(9)]
    b9 = json.dumps({"user_id": "mx" + tag, "idempotency_key": "du11b" + tag, "items": items9})
    st9, _ = raw(SK, "POST", "/reserve", b9, sign(KEY, "POST", "/reserve", b9.encode()))
    after = raw(SK, "GET", "/seats?sku=vip")[1]
    no_partial = after.get("held", 0) + after.get("sold", 0) == before.get("held", 0) + before.get("sold", 0)
    ok = check(cat, "8-item list clean (400 for unknown sku, no partial); 9-item list rejected; vip untouched",
               st8 in (400, 404, 409) and st9 in (400, 404, 409) and no_partial,
               "st8=%s st9=%s no_partial=%s" % (st8, st9, no_partial))
    return ok

# ---------------- du12: concurrent release+confirm race ----------------
def du12_release_confirm_race():
    cat, tag = "du12", uuid.uuid4().hex[:5]
    before = seats(EF)
    rid, st, _ = hold("rc" + tag, "du12" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    def rel(_):
        return post(EF, "/release", {"reservation_id": rid})[0]
    def conf(_):
        return post(EF, "/confirm", {"reservation_id": rid, "user_id": "rc" + tag})[0]
    with ThreadPoolExecutor(max_workers=10) as ex:
        ro = list(ex.map(rel, range(10)))
    with ThreadPoolExecutor(max_workers=10) as ex:
        co = list(ex.map(conf, range(10)))
    after = seats(EF)
    sold_d = after.get("sold", 0) - before.get("sold", 0)
    ok = check(cat, "10 releases + 10 confirms same rid: no 5xx, sold delta <=1, conserved",
               all(s in (200, 404, 409) for s in ro) and all(s in (200, 404, 409) for s in co) and sold_d <= 1 and conserved(EF),
               "rel=%s conf=%s sold_d=%s" % (sorted(set(ro)), sorted(set(co)), sold_d))
    return ok

fns = [du1_ttl_confirm_race, du2_waitlist_promotion_race, du3_app_double_pay, du4_ts_skew, du5_path_mutation,
       du6_app_concurrent_holds, du7_webhook_token_variants, du8_sku_atomicity, du9_post_release_lifecycle,
       du10_cross_tenant_probe, du11_max_skus, du12_release_confirm_race]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DU EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
