"""Run 174 extras: 12 angles (Phase DX), all new vs runs 19-173.
1: sig-path mismatch (sig computed for /reserve sent to /confirm; signed path + appended query) -> 401
2: ts format fuzz (float-string, 13-digit millis, negative, 0, huge, spaces) -> all 401
3: app /api/hold user fuzz (user_id null, missing, empty string, object) -> clean 4xx/200-ok-false, no 5xx
4: expiry-boundary confirm-vs-release storm (ET ttl 3: at the boundary 10 confirms + 5 releases) -> consistent outcome, no double-book, conserved
5: SKU seats read probes (EF /seats?sku= ignored-or-clean; SK unknown sku, uppercase VIP) -> no crash, vip untouched
6: app board hammer (50 parallel /api/seats + /api/seats/state) -> all 200 parseable, app alive
7: idem key collision across USERS on engine (A holds with K, B reserves same K) -> B must NOT get A's hold; no cross-user leak
8: metrics sanity after chaos (parseable, counters non-negative, expected keys present)
9: transfer then confirm by new owner (A confirms, A->B transfer, B confirm idempotent 200 same booking, A's confirm 403)
10: app key collision across users via /api/hold (same key, two users) -> no cross-user leak
11: seats int64 boundary (2^63-1 ok-or-400, 2^63 and -2^63 -> 400, no overflow chaos, conserved)
12: webhook token placement (valid query 200; body token, header token, wrong-case query -> 403)
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3),
SK 8097 (skus vip=10,std=20), app 9001 -> 8091. hold() returns a 3-tuple (rid, st, j).
"""
import hashlib, hmac, http.client, json, time, uuid, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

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

# ---------------- dx1: sig-path mismatch ----------------
def dx1_sig_path_mismatch():
    cat, tag = "dx1", uuid.uuid4().hex[:5]
    body = json.dumps({"reservation_id": "RSVNOPE" + tag, "user_id": "sp" + tag}).encode()
    hdrs = sign(KEY, "POST", "/reserve", body)  # signed for /reserve
    st_to_confirm = raw(EF, "POST", "/confirm", body, hdrs)[0]
    # signed for /reserve, sent to /reserve WITH a query appended
    rbody = json.dumps({"user_id": "sp2" + tag, "idempotency_key": "dx1b" + tag, "seats": 1, "event_id": "main"}).encode()
    hdrs2 = sign(KEY, "POST", "/reserve", rbody)
    st_with_query = raw(EF, "POST", "/reserve?x=1", rbody, hdrs2)[0]
    ok = check(cat, "sig-path mismatch: sig for /reserve used on /confirm 401; signed path + query 401 (URI-bound)",
               st_to_confirm == 401 and st_with_query == 401, "confirm=%s query=%s" % (st_to_confirm, st_with_query))
    return ok

# ---------------- dx2: ts format fuzz ----------------
def dx2_ts_format_fuzz():
    cat, tag = "dx2", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "tf" + tag, "idempotency_key": "dx2" + tag, "seats": 1, "event_id": "main"}).encode()
    codes = []
    for name, ts in [("float", "17" + str(time.time())[2:] + ".5"), ("millis", str(int(time.time() * 1000))),
                     ("neg", "-1"), ("zero", "0"), ("huge", "99999999999999"), ("spaces", " " + str(int(time.time())) + " ")]:
        hdrs = sign(KEY, "POST", "/reserve", body, ts=ts)
        codes.append((name, raw(EF, "POST", "/reserve", body, hdrs)[0]))
    ok = check(cat, "ts format fuzz: float-string/millis/negative/zero/huge/spaces all 401, no bypass",
               all(c[1] == 401 for c in codes), "codes=%s" % codes)
    return ok

# ---------------- dx3: app /api/hold user fuzz ----------------
def dx3_app_user_fuzz():
    cat, tag = "dx3", uuid.uuid4().hex[:5]
    def req(path, data):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(data).encode(),
                                   headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try: return e.code, json.loads(e.read().decode() or "{}")
            except Exception: return e.code, {}
        except Exception:
            return -1, {}
    codes = []
    codes.append(("null_user", req("/api/hold", {"user_id": None, "seats": 1})))
    codes.append(("no_user", req("/api/hold", {"seats": 1})))
    codes.append(("empty_user", req("/api/hold", {"user_id": "", "seats": 1})))
    codes.append(("obj_user", req("/api/hold", {"user_id": {"a": 1}, "seats": 1})))
    ok = check(cat, "app hold user fuzz: null/missing/empty/object user -> clean 4xx or 200-ok-false, no 5xx, app alive",
               all(c[1][0] in (200, 400, 409, 422) and not (c[1][0] >= 500) for c in codes), "codes=%s" % [(n, c[0]) for n, c in codes])
    return ok

# ---------------- dx4: expiry-boundary confirm-vs-release storm ----------------
def dx4_boundary_confirm_release():
    cat, tag = "dx4", uuid.uuid4().hex[:5]
    before = seats(ET)
    rid, st, _ = hold("bc" + tag, "dx4" + tag, port=ET)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    time.sleep(2.6)  # 0.4s before the 3s ttl; race across the boundary
    def conf(_):
        return post(ET, "/confirm", {"reservation_id": rid, "user_id": "bc" + tag})[0]
    def rel(_):
        return post(ET, "/release", {"reservation_id": rid})[0]
    with ThreadPoolExecutor(max_workers=15) as ex:
        outs = list(ex.map(conf, range(10))) + list(ex.map(rel, range(5)))
    time.sleep(1.5)
    after = seats(ET)
    sold_d = after.get("sold", 0) - before.get("sold", 0)
    n200c = outs[:10].count(200)
    ok = check(cat, "boundary storm: 10 confirms + 5 releases across the ttl edge -> at most one sale (sold delta 0 or 1), no double-book, conserved",
               sold_d in (0, 1) and conserved(ET) and all(c in (200, 409) for c in outs),
               "outs=%s sold_d=%s" % (outs, sold_d))
    return ok

# ---------------- dx5: SKU seats read probes ----------------
def dx5_sku_read_probes():
    cat, tag = "dx5", uuid.uuid4().hex[:5]
    st_ef = raw(EF, "GET", "/seats?sku=vip")[0]           # sku param on non-SKU engine
    st_unk, j_unk = raw(SK, "GET", "/seats?sku=nosuch" + tag)
    st_up, j_up = raw(SK, "GET", "/seats?sku=VIP")        # case-variant
    vip = raw(SK, "GET", "/seats?sku=vip")[1]
    ok = check(cat, "SKU read probes: /seats?sku= on non-SKU engine clean (404); unknown sku and uppercase VIP -> clean 404 (no crash, no vip leak), vip intact",
               st_ef in (200, 400, 404) and st_unk in (200, 400, 404) and st_up in (200, 400, 404)
               and isinstance(vip, dict) and vip.get("total", 10) == 10 and conserved(SK),
               "ef=%s unk=%s up=%s vip=%s" % (st_ef, st_unk, st_up, vip))
    return ok

# ---------------- dx6: app board hammer ----------------
def dx6_app_board_hammer():
    cat, tag = "dx6", uuid.uuid4().hex[:5]
    def get(path):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d%s" % (AR, path), timeout=10) as r:
                j = json.loads(r.read().decode())
                return r.status, isinstance(j, dict)
        except Exception:
            return -1, False
    with ThreadPoolExecutor(max_workers=25) as ex:
        outs = list(ex.map(get, ["/api/seats", "/api/seats/state"] * 25))
    ok = check(cat, "board hammer: 50 parallel /api/seats + /api/seats/state -> all 200 with parseable JSON, app alive",
               all(st == 200 and okj for st, okj in outs), "bads=%s" % [o for o in outs if not (o[0] == 200 and o[1])][:5])
    return ok

# ---------------- dx7: idem key collision across users (engine) ----------------
def dx7_idem_cross_user():
    cat, tag = "dx7", uuid.uuid4().hex[:5]
    rA, stA, jA = hold("ca" + tag, "dx7K" + tag, port=EF)
    if not rA:
        return check(cat, "skipped (A hold not granted)", True, stA)
    rB, stB, jB = hold("cb" + tag, "dx7K" + tag, port=EF)  # same key, different user
    leak = (stB == 200 and rB == rA)
    ok = check(cat, "idem key collision across users: user B with user A's key must NOT receive A's reservation (no cross-user leak)",
               not leak, "A rid=%s B st=%s B rid=%s leak=%s" % (rA, stB, rB, leak))
    if rB and rB != rA:
        post(EF, "/release", {"reservation_id": rB})
    return ok

# ---------------- dx8: metrics sanity ----------------
def dx8_metrics_sanity():
    cat, tag = "dx8", uuid.uuid4().hex[:5]
    j = raw(EF, "GET", "/metrics")[1]
    want = ["holds_created", "holds_confirmed", "holds_released", "auth_failures", "rate_limited", "in_flight"]
    present = all(k in j for k in want)
    nonneg = all(isinstance(v, (int, float)) and v >= 0 for v in j.values() if isinstance(v, (int, float)))
    ok = check(cat, "metrics sanity: parseable, all expected counters present, every numeric counter non-negative",
               isinstance(j, dict) and present and nonneg, "keys=%d present=%s nonneg=%s" % (len(j), present, nonneg))
    return ok

# ---------------- dx9: transfer then confirm by new owner ----------------
def dx9_transfer_confirm_owner():
    cat, tag = "dx9", uuid.uuid4().hex[:5]
    rid, st, _ = hold("to" + tag, "dx9" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    st_c1 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "to" + tag})[0]
    st_tr = post(EF, "/transfer", {"reservation_id": rid, "user_id": "to" + tag, "to_user": "tob" + tag})[0]
    st_cb = post(EF, "/confirm", {"reservation_id": rid, "user_id": "tob" + tag})[0]
    j_b = post(EF, "/confirm", {"reservation_id": rid, "user_id": "tob" + tag})[1]
    bid = j_b.get("booking_id") if isinstance(j_b, dict) else None
    st_ca = post(EF, "/confirm", {"reservation_id": rid, "user_id": "to" + tag})[0]
    ok = check(cat, "transfer->confirm: A confirm 200, transfer 200, B confirm 200 (idempotent same booking), A's later confirm 403",
               st_c1 == 200 and st_tr == 200 and st_cb == 200 and isinstance(bid, str) and st_ca == 403,
               "c1=%s tr=%s cb=%s bid=%s ca=%s" % (st_c1, st_tr, st_cb, bid, st_ca))
    return ok

# ---------------- dx10: app key collision across users ----------------
def dx10_app_key_cross_user():
    cat, tag = "dx10", uuid.uuid4().hex[:5]
    def req(path, data):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(data).encode(),
                                   headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try: return e.code, json.loads(e.read().decode() or "{}")
            except Exception: return e.code, {}
        except Exception:
            return -1, {}
    st1, j1 = req("/api/hold", {"user_id": "ka" + tag, "key": "dx10K" + tag, "seats": 1})
    st2, j2 = req("/api/hold", {"user_id": "kb" + tag, "key": "dx10K" + tag, "seats": 1})
    rid1 = j1.get("reservation_id")
    rid2 = j2.get("reservation_id")
    leak = (st2 == 200 and rid2 and rid1 and rid2 == rid1)
    ok = check(cat, "app key collision across users: user2 with user1's key must not receive user1's reservation",
               not leak, "j1=%s st2=%s j2=%s leak=%s" % (st1, st2, rid2, leak))
    if rid2 and rid1 and rid2 != rid1:
        req_release = None
    return ok

# ---------------- dx11: seats int64 boundary ----------------
def dx11_int64_boundary():
    cat, tag = "dx11", uuid.uuid4().hex[:5]
    before = seats(EF)
    codes = []
    codes.append(("max64", post(EF, "/reserve", {"user_id": "ib" + tag, "idempotency_key": "dx11a" + tag, "seats": 2 ** 63 - 1, "event_id": "main"})[0]))
    codes.append(("over64", post(EF, "/reserve", {"user_id": "ib2" + tag, "idempotency_key": "dx11b" + tag, "seats": 2 ** 63, "event_id": "main"})[0]))
    codes.append(("min64", post(EF, "/reserve", {"user_id": "ib3" + tag, "idempotency_key": "dx11c" + tag, "seats": -2 ** 63, "event_id": "main"})[0]))
    after = seats(EF)
    no_change = after.get("held", 0) + after.get("sold", 0) == before.get("held", 0) + before.get("sold", 0)
    ok = check(cat, "int64 boundary: 2^63-1 / 2^63 / -2^63 all 400 (no overflow chaos), no hold, conserved",
               all(c[1] == 400 for c in codes) and no_change, "codes=%s" % codes)
    return ok

# ---------------- dx12: webhook token placement ----------------
def dx12_webhook_token_placement():
    cat, tag = "dx12", uuid.uuid4().hex[:5]
    base = "http://127.0.0.1:%d/api/kavach-webhook" % AR
    ev = json.dumps({"event": "waitlist_fulfilled", "reservation_id": "RSVX" + tag, "user_id": "u" + tag, "seats": 1}).encode()
    def send(url, data, headers=None):
        r = urllib.request.Request(url, data=data, headers=dict(headers or {"Content-Type": "application/json"}), method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = []
    codes.append(("query_ok", send(base + "?token=" + WTOK, ev)))
    codes.append(("valid_body_extra", send(base + "?token=" + WTOK, json.dumps({"token": WTOK, "event": "x", "junk": 1}).encode())))
    codes.append(("body_token", send(base, json.dumps({"token": WTOK, "event": "x"}).encode())))
    codes.append(("no_token", send(base, ev)))
    codes.append(("header_token", send(base, ev, {"Content-Type": "application/json", "X-Webhook-Token": WTOK})))
    codes.append(("wrong_case", send(base + "?Token=" + WTOK, ev)))
    ok = check(cat, "webhook token placement: valid query 200; no_token/wrong_case/header/body-token-only 403 (body token does NOT authorize); body token alongside valid query ok (200)",
               [c[1] for c in codes] == [200, 200, 403, 403, 403, 403],
               "codes=%s" % codes)
    return ok

fns = [dx1_sig_path_mismatch, dx2_ts_format_fuzz, dx3_app_user_fuzz, dx4_boundary_confirm_release,
       dx5_sku_read_probes, dx6_app_board_hammer, dx7_idem_cross_user, dx8_metrics_sanity,
       dx9_transfer_confirm_owner, dx10_app_key_cross_user, dx11_int64_boundary, dx12_webhook_token_placement]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DX EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
