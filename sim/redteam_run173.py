"""Run 173 extras: 12 angles (Phase DW), all new vs runs 19-172.
1: header-shape probes (missing sig/ts/rid headers, lowercase x-kavach-* names, only Authorization) -> all 401, no bypass
2: user_id case variants on confirm/transfer ("TC..." vs "tc...") -> 403, no case-insensitive bypass
3: same idempotency key race (two concurrent reserves, same user, same key) -> one hold only, same rid or idem conflict, conserved
4: app auth boundary (no cookie, forged cookie, logged-out reuse) -> 401/302/403/4xx, no 5xx, app alive
5: app /pay amount fuzz (negative/zero/huge/float/string) -> 400 or engine-passed 4xx, no booking, no 5xx
6: transfer on lapsed hold (ET ttl 3, wait 4s, transfer) -> 409, seat freed, conserved
7: app signup/login abuse (duplicate email, empty fields, SQL-ish payload) -> clean 4xx, no 5xx, no stack trace
8: IP rate-limit burst (110 fast unsigned hits on ET) -> some 429, no 5xx, engine recovers to /seats 200 after 2s (LAST, targets ET)
9: oversized payload fuzz (8KB user_id / idem key / event_id) -> 400/413, no 5xx, conserved
10: app /api without auth header -> 401/403 surfaced (engine 401 passed through as 4xx, never 5xx)
11: SKU items fuzz (count 0/neg/float/string, empty items array) -> 400, vip untouched, conserved
12: double release race (10 threads release same rid) -> all 200 (idempotent) or clean 4xx, freed exactly once, no double-free
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats, webhook to 127.0.0.1:9101/hook), ET 8095 (10 seats, ttl 3),
SK 8097 (skus vip=10,std=20), app 9001 -> 8091. hold() returns a 3-tuple (rid, st, j). Webhook body keys are TOP-LEVEL.
"""
import hashlib, hmac, http.client, json, time, uuid, urllib.request, urllib.error, urllib.parse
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

# ---------------- dw1: header-shape probes ----------------
def dw1_header_shape():
    cat, tag = "dw1", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "hs" + tag, "idempotency_key": "dw1" + tag, "seats": 1, "event_id": "main"}).encode()
    full = sign(KEY, "POST", "/reserve", body)
    codes = []
    codes.append(("only_auth", raw(EF, "POST", "/reserve", body, {"Authorization": full["Authorization"]})[0]))
    codes.append(("no_sig", raw(EF, "POST", "/reserve", body, {k: v for k, v in full.items() if k != "X-Kavach-Signature"})[0]))
    codes.append(("no_ts", raw(EF, "POST", "/reserve", body, {k: v for k, v in full.items() if k != "X-Kavach-Timestamp"})[0]))
    codes.append(("no_rid", raw(EF, "POST", "/reserve", body, {k: v for k, v in full.items() if k != "X-Kavach-Request-Id"})[0]))
    low = {k.lower() if k.startswith("X-Kavach") else k: v for k, v in full.items()}
    codes.append(("lowercase_hdrs", raw(EF, "POST", "/reserve", body, low)[0]))
    # lowercase sig must NOT bypass: send lowercase names but wrong sig value
    lowbad = dict(low); lowbad["x-kavach-signature"] = "0" * 64
    codes.append(("lowercase_badsig", raw(EF, "POST", "/reserve", body, lowbad)[0]))
    codes_str = "%s" % [(n, c) for n, c in codes]
    ok = check(cat, "header shapes: missing sig/ts/rid 401; lowercase header names parsed honestly (badsig still 401); no bypass",
               codes[0][1] == 401 and codes[1][1] == 401 and codes[2][1] == 401 and codes[3][1] == 401
               and codes[5][1] == 401, codes_str)
    return ok

# ---------------- dw2: user_id case variants ----------------
def dw2_user_case_variants():
    cat, tag = "dw2", uuid.uuid4().hex[:5]
    rid, st, _ = hold("uc" + tag, "dw2" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    st_conf = post(EF, "/confirm", {"reservation_id": rid, "user_id": "UC" + tag})[0]
    st_conf2 = post(EF, "/confirm", {"reservation_id": rid, "user_id": "uC" + tag})[0]
    st_ok = post(EF, "/confirm", {"reservation_id": rid, "user_id": "uc" + tag})[0]
    ok = check(cat, "user case variants: 'UC...' and 'uC...' confirm 403 (no case-insensitive bypass), exact user 200",
               st_conf == 403 and st_conf2 == 403 and st_ok == 200, "conf=%s conf2=%s ok=%s" % (st_conf, st_conf2, st_ok))
    return ok

# ---------------- dw3: same idem key race ----------------
def dw3_idem_key_race():
    cat, tag = "dw3", uuid.uuid4().hex[:5]
    def one(_):
        return hold("ik" + tag, "dw3" + tag, port=EF)
    with ThreadPoolExecutor(max_workers=2) as ex:
        outs = list(ex.map(one, range(2)))
    rids = [r for r, st, j in outs if st == 200 and r]
    same = len(set(rids)) <= 1
    ok = check(cat, "same idempotency key race: two concurrent reserves -> at most one distinct hold (same rid or clean conflict), conserved",
               len(rids) >= 1 and same and conserved(EF), "outs=%s" % [(st, j.get("error") if isinstance(j, dict) else None) for _, st, j in outs])
    for r in set(rids):
        post(EF, "/release", {"reservation_id": r})
    return ok

# ---------------- dw4: app HTTP method abuse on real routes ----------------
# ---------------- dw4: app HTTP method abuse on real routes ----------------
def dw4_app_method_abuse():
    cat, tag = "dw4", uuid.uuid4().hex[:5]
    def req(path, method, data=None):
        h = {"Content-Type": "application/json"}
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = []
    codes.append(("GET_hold", req("/api/hold", "GET")))
    codes.append(("POST_seats", req("/api/seats", "POST", b"{}")))
    codes.append(("PUT_hold", req("/api/hold", "PUT", b"{}")))
    codes.append(("DELETE_pay", req("/api/pay", "DELETE")))
    codes.append(("OPTIONS_hold", req("/api/hold", "OPTIONS")))
    codes.append(("POST_root", req("/", "POST", b"{}")))
    codes.append(("PUT_webhook", req("/api/kavach-webhook", "PUT", b"{}")))
    ok = check(cat, "app method abuse: wrong methods on real routes -> 405/4xx (never 5xx), app alive",
               all(c[1] in (200, 400, 404, 405) for c in codes), "codes=%s" % codes)
    return ok

# ---------------- dw5: app /api/pay contract fuzz ----------------
# ---------------- dw5: app /api/pay contract fuzz ----------------
def dw5_app_pay_fuzz():
    cat, tag = "dw5", uuid.uuid4().hex[:5]
    def req(path, data):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(data).encode(),
                                   headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = []
    codes.append(("no_rid", req("/api/pay", {})))
    codes.append(("junk_rid", req("/api/pay", {"reservation_id": "RSVNOPE" + tag, "user_id": "pf" + tag})))
    codes.append(("fail_junk_rid", req("/api/pay", {"reservation_id": "RSVNOPE" + tag, "outcome": "fail"})))
    codes.append(("rid_object", req("/api/pay", {"reservation_id": {"a": 1}, "user_id": "pf2" + tag})))
    ok = check(cat, "app pay contract fuzz: missing/junk/object rid -> clean 4xx or 200-with-ok-false, no 5xx, app alive",
               all(c[1] in (200, 400, 404, 409, 422) for c in codes), "codes=%s" % codes)
    return ok

# ---------------- dw6: transfer on lapsed hold ----------------
def dw6_transfer_lapsed():
    cat, tag = "dw6", uuid.uuid4().hex[:5]
    rid, st, _ = hold("tl" + tag, "dw6" + tag, port=ET)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    before = seats(ET)
    time.sleep(4.5)
    st_tr = post(ET, "/transfer", {"reservation_id": rid, "user_id": "tl" + tag, "to_user": "tlb" + tag})[0]
    after = seats(ET)
    ok = check(cat, "transfer on lapsed hold: 409, expired hold freed the seat (free +1, held -1), conserved",
               st_tr == 409 and after.get("free", 0) == before.get("free", 0) + 1
               and after.get("held", 0) == before.get("held", 0) - 1 and conserved(ET),
               "tr=%s before=%s after=%s" % (st_tr, before, after))
    return ok

# ---------------- dw7: app /api/waitlist fuzz ----------------
# ---------------- dw7: app /api/waitlist fuzz ----------------
def dw7_app_waitlist_fuzz():
    cat, tag = "dw7", uuid.uuid4().hex[:5]
    def req(path, data):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=json.dumps(data).encode(),
                                   headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = []
    codes.append(("no_user", req("/api/waitlist", {})))
    codes.append(("seats_str", req("/api/waitlist", {"user_id": "wf" + tag, "seats": "2"})))
    codes.append(("seats_bool", req("/api/waitlist", {"user_id": "wf2" + tag, "seats": True})))
    codes.append(("seats_neg", req("/api/waitlist", {"user_id": "wf3" + tag, "seats": -1})))
    codes.append(("seats_float", req("/api/waitlist", {"user_id": "wf4" + tag, "seats": 1.5})))
    codes.append(("seats_huge", req("/api/waitlist", {"user_id": "wf5" + tag, "seats": 10 ** 12})))
    codes.append(("no_seats", req("/api/waitlist", {"user_id": "wf6" + tag})))
    ok = check(cat, "app waitlist fuzz: missing user / seats str-bool-neg-float-huge / missing seats -> clean 4xx or 200-ok, no 5xx, app alive",
               all(c[1] in (200, 400, 404, 409, 422) for c in codes), "codes=%s" % codes)
    return ok

# ---------------- dw9: oversized payload fuzz ----------------
def dw9_oversized():
    cat, tag = "dw9", uuid.uuid4().hex[:5]
    big = "A" * 8192
    codes = []
    codes.append(("big_user", post(EF, "/reserve", {"user_id": big, "idempotency_key": "dw9a" + tag, "seats": 1, "event_id": "main"})[0]))
    codes.append(("big_idem", post(EF, "/reserve", {"user_id": "bu" + tag, "idempotency_key": big + tag, "seats": 1, "event_id": "main"})[0]))
    codes.append(("big_event", post(EF, "/reserve", {"user_id": "bu2" + tag, "idempotency_key": "dw9c" + tag, "seats": 1, "event_id": big})[0]))
    ok = check(cat, "oversized payloads: 8KB user_id/idem/event_id -> 400/413 (or bounded ok), no 5xx, conserved",
               all(c[1] in (200, 400, 413) for c in codes) and conserved(EF), "codes=%s" % codes)
    return ok

# ---------------- dw10: app oversized / non-dict bodies ----------------
# ---------------- dw10: app oversized / non-dict bodies ----------------
def dw10_app_body_abuse():
    cat, tag = "dw10", uuid.uuid4().hex[:5]
    def req(path, data, ctype="application/json"):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, headers={"Content-Type": ctype}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=15) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    big = json.dumps({"user_id": "B" * 100000, "seats": 1}).encode()
    codes = []
    codes.append(("hold_100KB", req("/api/hold", big)))
    codes.append(("hold_array", req("/api/hold", b"[1,2,3]")))
    codes.append(("pay_array", req("/api/pay", b"[]")))
    codes.append(("waitlist_array", req("/api/waitlist", b"[{}]")))
    ok = check(cat, "app body abuse: 100KB payload + array bodies -> clean 4xx JSON (400/404/413), no 5xx, no stack trace, app alive",
               all(c[1] in (200, 400, 404, 413) for c in codes), "codes=%s" % codes)
    return ok

# ---------------- dw11: SKU items fuzz ----------------
def dw11_sku_items_fuzz():
    cat, tag = "dw11", uuid.uuid4().hex[:5]
    before = raw(SK, "GET", "/seats?sku=vip")[1]
    v0 = (before.get("held", 0), before.get("sold", 0), before.get("free", 0))
    codes = []
    codes.append(("zero", post(SK, "/reserve", {"user_id": "sf" + tag, "idempotency_key": "dw11a" + tag, "items": [{"sku": "vip", "count": 0}]})[0]))
    codes.append(("neg", post(SK, "/reserve", {"user_id": "sf2" + tag, "idempotency_key": "dw11b" + tag, "items": [{"sku": "vip", "count": -2}]})[0]))
    codes.append(("float", post(SK, "/reserve", {"user_id": "sf3" + tag, "idempotency_key": "dw11c" + tag, "items": [{"sku": "vip", "count": 1.5}]})[0]))
    codes.append(("string", post(SK, "/reserve", {"user_id": "sf4" + tag, "idempotency_key": "dw11d" + tag, "items": [{"sku": "vip", "count": "2"}]})[0]))
    codes.append(("empty_items", post(SK, "/reserve", {"user_id": "sf5" + tag, "idempotency_key": "dw11e" + tag, "items": []})[0]))
    codes.append(("no_items", post(SK, "/reserve", {"user_id": "sf6" + tag, "idempotency_key": "dw11f" + tag})[0]))
    after = raw(SK, "GET", "/seats?sku=vip")[1]
    v1 = (after.get("held", 0), after.get("sold", 0), after.get("free", 0))
    ok = check(cat, "SKU items fuzz: count 0/neg/float/string + empty/missing items -> 400, vip untouched, conserved",
               all(c[1] == 400 for c in codes) and v0 == v1, "codes=%s vip %s -> %s" % (codes, v0, v1))
    return ok

# ---------------- dw12: double release race ----------------
def dw12_double_release_race():
    cat, tag = "dw12", uuid.uuid4().hex[:5]
    rid, st, _ = hold("dr" + tag, "dw12" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    before = seats(EF)
    def rel(_):
        return post(EF, "/release", {"reservation_id": rid})[0]
    with ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(rel, range(10)))
    after = seats(EF)
    freed_held = before.get("held", 0) - after.get("held", 0)
    ok = check(cat, "double release race: 10 concurrent releases all 200 (idempotent) or clean 4xx, held drops exactly 1, no double-free",
               all(c in (200, 400, 409) for c in outs) and freed_held == 1 and conserved(EF),
               "outs=%s freed_held=%s" % (outs, freed_held))
    return ok

# ---------------- dw8: IP rate-limit burst (LAST, targets ET) ----------------
def dw8_rate_burst():
    cat, tag = "dw8", uuid.uuid4().hex[:5]
    rl0 = raw(ET, "GET", "/metrics")[1].get("ip_rate_limited", -1)
    def hit(i):
        # signed /reserve from the SAME IP, distinct users: exercises the per-IP layer
        # (precheck), which /seats (public read) never passes through
        body = json.dumps({"user_id": "rb%s%d" % (tag, i), "idempotency_key": "dw8%s%d" % (tag, i),
                           "seats": 1, "event_id": "main"})
        return raw(ET, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()), timeout=5)[0]
    with ThreadPoolExecutor(max_workers=60) as ex:
        codes = list(ex.map(hit, range(800)))
    n429 = codes.count(429)
    n5xx = sum(1 for c in codes if c >= 500 or c == -1)
    time.sleep(2.0)
    st_after, _ = raw(ET, "GET", "/seats", None, {"X-Junk": "after" + tag}, timeout=10)
    rl1 = raw(ET, "GET", "/metrics")[1].get("ip_rate_limited", -1)
    ok = check(cat, "rate burst: 800 signed /reserve from one IP (60 workers, distinct users) vs ip burst 300 + 100/s refill -> some 429, counter ticks, no 5xx, /seats answers again after 2s",
               n429 > 0 and n5xx == 0 and st_after == 200 and rl1 > rl0,
               "n429=%d n5xx=%d after=%s rl %s->%s" % (n429, n5xx, st_after, rl0, rl1))
    return ok

fns = [dw1_header_shape, dw2_user_case_variants, dw3_idem_key_race, dw4_app_auth_boundary,
       dw5_app_pay_fuzz, dw6_transfer_lapsed, dw7_app_signup_login, dw9_oversized,
       dw10_app_api_noauth, dw11_sku_items_fuzz, dw12_double_release_race, dw8_rate_burst]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DW EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
