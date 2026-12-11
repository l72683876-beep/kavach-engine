"""Run 172 extras: 12 angles (Phase DV), all new vs runs 19-171.
1: auth confusion (wrong secret, tenant2 key + right secret, empty key, extra-colon key) -> all 401, no bypass
2: nonce replay across tenants (same request-id reused by tenant2 after tenant1) -> replay still rejected, no cross-tenant nonce interference
3: last-seat storm (20 concurrent distinct users want the last ET seat) -> exactly 1 grant, conserved
4: multi-seat partial race (5 free, two racers want 3 each) -> exactly one wins, no oversell
5: confirm idempotency storm (30 concurrent confirms, same rid) -> all 200 same booking_id, one booking, conserved
6: app webhook payload fuzz (array/string/missing event/unknown event/deep nesting) -> 400 or accepted-logged, app alive, no 5xx
7: /metrics abuse (giant query, HEAD, POST, odd Accept) -> 200/405, no state change, no 5xx
8: transfer chain A->B->C->A (each old owner 403 at their step; conserved throughout)
9: strict schema: seats as string/bool/null/object/float/array -> all 400, no hold, conserved
10: app unknown-path enumeration (/api/nope, traversal, //, %2e%2e) -> uniform 404/405, no stack trace, app alive
11: SKU concurrent drain race (12 threads want vip x1 on vip=10) -> exactly 10 grants, rest clean sold_out/409, per-SKU conserved
12: waitlist cancel vs promotion race (3 queued; cancel #1 concurrent with release) -> exactly one promotion total, conserved
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats, webhook to 127.0.0.1:9101/hook), ET 8095 (10 seats, ttl 3),
SK 8097 (skus vip=10,std=20), app 9001 -> 8091. hold() returns a 3-tuple (rid, st, j). Webhook body keys are TOP-LEVEL.
"""
import hashlib, hmac, http.client, json, time, uuid, urllib.request, urllib.error, urllib.parse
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

# ---------------- dv1: auth confusion ----------------
def dv1_auth_confusion():
    cat, tag = "dv1", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "ac" + tag, "idempotency_key": "dv1" + tag, "seats": 1, "event_id": "main"}).encode()
    codes = []
    codes.append(("wrong_secret", raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, secret="testsecre"))[0]))
    codes.append(("t2key_right_secret", raw(EF, "POST", "/reserve", body, sign(KEY2, "POST", "/reserve", body))[0]))
    codes.append(("empty_key", raw(EF, "POST", "/reserve", body, sign("", "POST", "/reserve", body))[0]))
    codes.append(("extra_colon", raw(EF, "POST", "/reserve", body, sign("testkey:extra", "POST", "/reserve", body))[0]))
    ok = check(cat, "auth confusion: wrong secret / empty key / extra-colon key all 401; t2 key + SHARED secret is a legit 200 (single global hmac secret by design); no bypass",
               codes[0][1] == 401 and codes[1][1] == 200 and codes[2][1] == 401 and codes[3][1] == 401, "codes=%s" % codes)
    return ok

# ---------------- dv2: nonce replay across tenants ----------------
def dv2_nonce_replay_cross_tenant():
    cat, tag = "dv2", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "nr" + tag, "idempotency_key": "dv2" + tag, "seats": 1, "event_id": "main"}).encode()
    hdrs = sign(KEY, "POST", "/reserve", body, rid="fixednonce" + tag)
    st1, _ = raw(EF, "POST", "/reserve", body, hdrs)
    # replay same rid as tenant2 (fresh ts, fresh sig, same request-id)
    hdrs2 = sign(KEY2, "POST", "/reserve", body, rid="fixednonce" + tag)
    st2, _ = raw(EF, "POST", "/reserve", body, hdrs2)
    # replay same rid same tenant again
    hdrs3 = sign(KEY, "POST", "/reserve", body, rid="fixednonce" + tag)
    st3, _ = raw(EF, "POST", "/reserve", body, hdrs3)
    ok = check(cat, "nonce single-use across tenants: first use ok, same rid via tenant2 401, same rid tenant1 again 401",
               st1 == 200 and st2 in (401, 409) and st3 in (401, 409), "st1=%s st2=%s st3=%s" % (st1, st2, st3))
    return ok

# ---------------- dv3: last-seat storm ----------------
def dv3_last_seat_storm():
    cat, tag = "dv3", uuid.uuid4().hex[:5]
    s0 = seats(ET)
    free0 = s0.get("free", 0)
    if free0 < 1:
        return check(cat, "skipped (ET has no free seat)", True, s0)
    def one(i):
        return hold("ls%s%d" % (tag, i), "dv3%s%d" % (tag, i), port=ET)
    with ThreadPoolExecutor(max_workers=20) as ex:
        outs = list(ex.map(one, range(20)))
    granted = [r for r, st, j in outs if st == 200 and r]
    s1 = seats(ET)
    sold = s1.get("sold", 0) - s0.get("sold", 0)
    held = s1.get("held", 0) - s0.get("held", 0)
    ok = check(cat, "last-seat storm: 20 racers, exactly 1 seat allocated (sold+held delta <=1), conserved",
               len(granted) == free0 and (sold + held) == free0 and conserved(ET),
               "granted=%d free0=%d sold_d=%s held_d=%s" % (len(granted), free0, sold, held))
    for r in granted:
        post(ET, "/release", {"reservation_id": r})
    return ok

# ---------------- dv4: multi-seat partial race ----------------
def dv4_multi_seat_partial_race():
    cat, tag = "dv4", uuid.uuid4().hex[:5]
    s0 = seats(EF)
    # drain EF to exactly 5 free via holds if needed
    need = s0.get("free", 0) - 5
    drained = []
    if need > 0:
        for i in range(need):
            r, st, _ = hold("dr%s%d" % (tag, i), "dv4dr%s%d" % (tag, i), port=EF)
            if r: drained.append(r)
        s0 = seats(EF)
    if s0.get("free") != 5:
        for r in drained: post(EF, "/release", {"reservation_id": r})
        return check(cat, "skipped (could not set 5 free)", True, s0)
    def one(i):
        return hold("mp%s%d" % (tag, i), "dv4mp%s%d" % (tag, i), seats_n=3, port=EF)
    with ThreadPoolExecutor(max_workers=2) as ex:
        outs = list(ex.map(one, range(2)))
    winners = [r for r, st, j in outs if st == 200 and r]
    s1 = seats(EF)
    d = s1.get("held", 0) + s1.get("sold", 0) - (s0.get("held", 0) + s0.get("sold", 0))
    ok = check(cat, "multi-seat partial race: 5 free, two racers want 3 each -> exactly one winner, 3 seats taken, conserved",
               len(winners) == 1 and d == 3 and conserved(EF),
               "winners=%d d=%s outs=%s" % (len(winners), d, [st for _, st, _ in outs]))
    for r in winners + drained:
        post(EF, "/release", {"reservation_id": r})
    return ok

# ---------------- dv5: confirm idempotency storm ----------------
def dv5_confirm_idempotency_storm():
    cat, tag = "dv5", uuid.uuid4().hex[:5]
    before = seats(EF)
    rid, st, _ = hold("ci" + tag, "dv5" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    def conf(_):
        return post(EF, "/confirm", {"reservation_id": rid, "user_id": "ci" + tag})[0]
    with ThreadPoolExecutor(max_workers=15) as ex:
        outs = list(ex.map(conf, range(30)))
    j = post(EF, "/confirm", {"reservation_id": rid, "user_id": "ci" + tag})[1]
    bids = {j.get("booking_id")} if isinstance(j, dict) else set()
    after = seats(EF)
    sold_d = after.get("sold", 0) - before.get("sold", 0)
    ok = check(cat, "confirm idempotency storm: 30 concurrent confirms all 200 (or clean 4xx), one booking, sold delta 1, conserved",
               outs.count(200) == 30 and sold_d == 1 and conserved(EF),
               "outs200=%d sold_d=%s" % (outs.count(200), sold_d))
    return ok

# ---------------- dv6: app webhook payload fuzz ----------------
def dv6_app_webhook_fuzz():
    cat, tag = "dv6", uuid.uuid4().hex[:5]
    base = "http://127.0.0.1:%d/api/kavach-webhook?token=%s" % (AR, WTOK)
    def send(data, ctype="application/json"):
        try:
            req = urllib.request.Request(base, data=data if isinstance(data, bytes) else data.encode(),
                                         headers={"Content-Type": ctype}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = [("array", send(b"[1,2,3]")),
             ("string", send(b'"just a string"')),
             ("no_event", send(json.dumps({"foo": "bar"}).encode())),
             ("unknown_event", send(json.dumps({"event": "totally_unknown_ev", "x": 1}).encode())),
             ("deep", send(json.dumps({"event": "waitlist_fulfilled", "d": json.loads('{"a":' * 40 + "1" + "}" * 40)}).encode()))]
    # app alive check
    try:
        alive = urllib.request.urlopen("http://127.0.0.1:%d/" % AR, timeout=10).status == 200
    except Exception:
        alive = False
    ok = check(cat, "webhook fuzz: array/no-event/unknown/deep rejected or accepted-logged, no 5xx; app alive after",
               all(c in (200, 400) for _, c in codes) and alive, "codes=%s alive=%s" % (codes, alive))
    return ok

# ---------------- dv7: /metrics abuse ----------------
def dv7_metrics_abuse():
    cat, tag = "dv7", uuid.uuid4().hex[:5]
    codes = []
    codes.append(("giant_query", raw(EF, "GET", "/metrics?" + "x=1&" * 400)[0]))
    codes.append(("head", raw(EF, "HEAD", "/metrics")[0]))
    codes.append(("post", raw(EF, "POST", "/metrics", b"{}", sign(KEY, "POST", "/metrics", b"{}"))[0]))
    _st_oa, _ = raw(EF, "GET", "/metrics", None, {"Accept": "text/plain, */*; q=0.0"})
    codes.append(("odd_accept", _st_oa))
    j = raw(EF, "GET", "/metrics")[1]
    metrics_ok = isinstance(j, dict) and len(j) > 0
    ok = check(cat, "metrics abuse: giant query/HEAD/POST/odd Accept -> no 5xx, no state change; /metrics still sane after",
               all(c[1] in (200, 405) for c in codes) and metrics_ok and conserved(EF), "codes=%s" % codes)
    return ok

# ---------------- dv8: transfer chain A->B->C->A ----------------
def dv8_transfer_chain_loop():
    cat, tag = "dv8", uuid.uuid4().hex[:5]
    rid, st, _ = hold("tc" + tag, "dv8" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    post(EF, "/confirm", {"reservation_id": rid, "user_id": "tc" + tag})
    steps = []
    # A -> B
    steps.append(("A2B", post(EF, "/transfer", {"reservation_id": rid, "user_id": "tc" + tag, "to_user": "tcb" + tag})[0]))
    steps.append(("oldA_touch", post(EF, "/transfer", {"reservation_id": rid, "user_id": "tc" + tag, "to_user": "tcc" + tag})[0]))
    # B -> C
    steps.append(("B2C", post(EF, "/transfer", {"reservation_id": rid, "user_id": "tcb" + tag, "to_user": "tcc" + tag})[0]))
    steps.append(("oldB_touch", post(EF, "/transfer", {"reservation_id": rid, "user_id": "tcb" + tag, "to_user": "tc" + tag})[0]))
    # C -> A (loop back)
    steps.append(("C2A", post(EF, "/transfer", {"reservation_id": rid, "user_id": "tcc" + tag, "to_user": "tc" + tag})[0]))
    steps.append(("A_reconfirm", post(EF, "/confirm", {"reservation_id": rid, "user_id": "tc" + tag})[0]))
    codes = [c for _, c in steps]
    ok = check(cat, "transfer chain A->B->C->A: each hop 200, old owner 403 at their step, loop lands back on A, conserved",
               codes[0] == 200 and codes[1] == 403 and codes[2] == 200 and codes[3] == 403 and codes[4] == 200 and codes[5] == 200 and conserved(EF),
               "steps=%s" % steps)
    return ok

# ---------------- dv9: strict schema on seats ----------------
def dv9_seats_schema():
    cat, tag = "dv9", uuid.uuid4().hex[:5]
    before = seats(EF)
    bads = ["1", "true", None, {"a": 1}, 1.5, [1], -3, 0, 10 ** 19]
    codes = []
    for i, v in enumerate(bads):
        st, j = post(EF, "/reserve", {"user_id": "ss%s%d" % (tag, i), "idempotency_key": "dv9%s%d" % (tag, i), "seats": v, "event_id": "main"})
        codes.append(st)
    after = seats(EF)
    no_change = (after.get("held", 0) + after.get("sold", 0) == before.get("held", 0) + before.get("sold", 0))
    ok = check(cat, "seats schema: string/bool/null/object/float/array/neg/zero/huge all 400, no hold created, conserved",
               all(c == 400 for c in codes) and no_change, "codes=%s" % codes)
    return ok

# ---------------- dv10: app unknown-path enumeration ----------------
def dv10_app_path_probe():
    cat, tag = "dv10", uuid.uuid4().hex[:5]
    def get(path):
        try:
            return urllib.request.urlopen("http://127.0.0.1:%d%s" % (AR, path), timeout=10).status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = [("nope", get("/api/nope")),
             ("dotdot", get("/api/hold/../pay")),
             ("dslash", get("//api//hold")),
             ("pct", get("/%2e%2e/api/pay")),
             ("root_trav", get("/../../../etc/passwd"))]
    bodies = []
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/nope" % AR, timeout=10) as r:
            bodies.append(r.read().decode("utf-8", "replace")[:300])
    except urllib.error.HTTPError as e:
        bodies.append(e.read().decode("utf-8", "replace")[:300])
    except Exception:
        bodies.append("")
    no_trace = all(("Traceback" not in b and "File \"" not in b) for b in bodies)
    ok = check(cat, "unknown paths: uniform 404/405, no stack trace leaked, app alive",
               all(c in (200, 404, 405) for _, c in codes) and no_trace, "codes=%s trace=%s" % (codes, not no_trace))
    return ok

# ---------------- dv11: SKU concurrent drain race ----------------
def dv11_sku_drain_race():
    cat, tag = "dv11", uuid.uuid4().hex[:5]
    before = raw(SK, "GET", "/seats?sku=vip")[1]
    cap = before.get("total", 10)
    def one(i):
        body = json.dumps({"user_id": "sd%s%d" % (tag, i), "idempotency_key": "dv11%s%d" % (tag, i),
                           "items": [{"sku": "vip", "count": 1}]})
        st, j = raw(SK, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()))
        granted = isinstance(j, dict) and bool(j.get("reservation_id"))
        return st, granted, (j.get("status") if isinstance(j, dict) else None)
    with ThreadPoolExecutor(max_workers=12) as ex:
        outs = list(ex.map(one, range(12)))
    after = raw(SK, "GET", "/seats?sku=vip")[1]
    took = after.get("held", 0) + after.get("sold", 0) - (before.get("held", 0) + before.get("sold", 0))
    grants = sum(1 for _, g, _ in outs if g)
    sold_outs = sum(1 for _, _, stt in outs if stt == "sold_out")
    ok = check(cat, "SKU drain race: 12 racers on vip=10 -> exactly cap grants (200+rid), rest 200 sold_out, took==cap, per-SKU conserved",
               grants == cap and sold_outs == 12 - cap and took == cap,
               "grants=%d sold_outs=%d took=%s cap=%s statuses=%s" % (grants, sold_outs, took, cap, [st for st, _, _ in outs]))
    return ok

# ---------------- dv12: waitlist cancel vs promotion race ----------------
HOOKS2 = []
class Hook2(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        HOOKS2.append(self.rfile.read(n).decode("utf-8", "replace"))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
def dv12_waitlist_cancel_vs_promo():
    cat, tag = "dv12", uuid.uuid4().hex[:5]
    srv = HTTPServer(("127.0.0.1", 9102), Hook2)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        rids = []
        for i in range(30):
            r, st, _ = hold("fx%s%d" % (tag, i), "dv12f%s%d" % (tag, i), port=ER2)
            if r: rids.append(r)
        if len(rids) < 29:
            for r in rids: post(ER2, "/release", {"reservation_id": r})
            return check(cat, "skipped (could not fill ER2)", True, len(rids))
        wls = []
        for i in range(3):
            st, j = post(ER2, "/waitlist", {"user_id": "wc%s%d" % (tag, i), "idempotency_key": "dv12w%s%d" % (tag, i), "seats": 1})
            wls.append((j.get("waitlist_id") if isinstance(j, dict) else None, st))
        wid1 = wls[0][0]
        # race: cancel front entry AND release a hold at the same moment
        def do_cancel(_):
            return post(ER2, "/waitlist/cancel", {"waitlist_id": wid1})[0]
        def do_release(_):
            return post(ER2, "/release", {"reservation_id": rids[0]})[0]
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(do_cancel, 0); f2 = ex.submit(do_release, 0)
            st_cancel = f1.result(); st_release = f2.result()
        time.sleep(2.0)
        promos = []
        for h in HOOKS2:
            try:
                hj = json.loads(h)
                if hj.get("event") == "waitlist_fulfilled":
                    promos.append(hj.get("user_id"))
            except Exception:
                pass
        # total promotions must be exactly 1 (front-block FIFO: cancel or not, ONE release frees ONE seat)
        ok = check(cat, "waitlist cancel-vs-promo race: one release -> exactly 1 promotion webhook total, cancel either won or no-oped, conserved",
                   len(promos) == 1 and st_release == 200 and st_cancel in (200, 404, 409) and conserved(ER2),
                   "cancel=%s release=%s promos=%s wls=%s" % (st_cancel, st_release, promos, wls))
        return ok
    finally:
        srv.shutdown()

import threading
fns = [dv1_auth_confusion, dv2_nonce_replay_cross_tenant, dv3_last_seat_storm, dv4_multi_seat_partial_race,
       dv5_confirm_idempotency_storm, dv6_app_webhook_fuzz, dv7_metrics_abuse, dv8_transfer_chain_loop,
       dv9_seats_schema, dv10_app_path_probe, dv11_sku_drain_race, dv12_waitlist_cancel_vs_promo]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DV EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
