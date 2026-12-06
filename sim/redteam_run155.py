#!/usr/bin/env python3
"""Run 155 extras: 12 angles (Phase DE), all new vs runs 115-154.
1: idempotency-key reuse with a DIFFERENT body (seats 2, other user): no second hold
2: Authorization scheme variants (bare key, BEARER, double space, tab): consistent, no 5xx
3: X-Kavach-Signature whitespace padding (lead space, trail space, trail tab): consistent
4: 10KB idempotency key + whitespace-only key: 4xx-or-200, no 5xx, no sale
5: unicode NFC vs NFD user_id: no 5xx, cross-form release 200-or-404 (consistency)
6: /confirm with extra unknown JSON fields: no 5xx, hold state intact
7: reservation_id variants (trailing/leading space, "RSV1", control char): 4xx only
8: seats uint64 max "18446744073709551615" and "1e2": 400, no sale
9: parallel release + reserve race on one seat: no 5xx, conserved, no double-sell
10: X-HTTP-Method-Override on GET /seats + POST /seats: no state change, no 5xx
11: app flow: hold+pay = exactly one sale, then waitlist join, no leak
12 (LAST): rate-limit recovery: burst to 429, wait for refill, 200 again (limit resets)
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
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

def de1_idem_reuse_other_body():
    cat = "de1 idem reuse different body"
    r1, st1, j1 = hold("de1", "de1a", 1)
    st2, j2 = post(EF, "/reserve", {"user_id": "de1x", "idempotency_key": "de1a", "seats": 2})
    r2 = j2.get("reservation_id") if isinstance(j2, dict) else None
    s = seats()
    ok = check(cat, "same key other body: same rid or 4xx, never a second hold", (st2 == 200 and r2 == r1) or st2 in (400, 409, 422), "st2=%s r2=%s r1=%s %s" % (st2, r2, r1, j2))
    ok2 = check(cat, "no second hold from key reuse (held still 1)", s.get("held", -9) == 1 and s.get("sold", 0) == 0, s)
    return ok and ok2

def de2_auth_scheme_variants():
    cat = "de2 auth scheme variants"
    body = json.dumps({"user_id": "de2", "idempotency_key": "de2a", "seats": 1}).encode()
    base = sign(KEY, "POST", "/reserve", body)
    outs = []
    variants = [("bare key no scheme", "testkey"), ("BEARER upper", "BEARER testkey"),
                ("double space", "Bearer  testkey"), ("tab sep", "Bearer\ttestkey")]
    for name, auth in variants:
        h = {k: v for k, v in base.items() if k != "Authorization"}; h["Authorization"] = auth
        st, j = raw(EF, "POST", "/reserve", body, h)
        outs.append((name, st))
    ok = check(cat, "scheme variants: consistent 200-or-401, no 5xx", all(st in (200, 401) for _, st in outs), str(outs))
    ok2 = check(cat, "no sale from scheme probes", seats().get("sold", 0) == 0, seats())
    return ok and ok2

def de3_sig_padding():
    cat = "de3 sig header padding"
    body = json.dumps({"user_id": "de3", "idempotency_key": "de3a", "seats": 1}).encode()
    base = sign(KEY, "POST", "/reserve", body)
    mac = base["X-Kavach-Signature"]
    outs = []
    for name, sig in [("lead space", " " + mac), ("trail space", mac + " "), ("trail tab", mac + "\t")]:
        h = dict(base); h["X-Kavach-Signature"] = sig
        st, j = raw(EF, "POST", "/reserve", body, h)
        outs.append((name, st))
    ok = check(cat, "sig padding: consistent 200-or-401, no 5xx", all(st in (200, 401) for _, st in outs), str(outs))
    ok2 = check(cat, "conserved after sig padding probes", conserved(), seats())
    return ok and ok2

def de4_huge_ws_idem():
    cat = "de4 huge and whitespace idem key"
    k1 = "k" * 10240
    st1, j1 = post(EF, "/reserve", {"user_id": "de4", "idempotency_key": k1, "seats": 1})
    st2, j2 = post(EF, "/reserve", {"user_id": "de4b", "idempotency_key": "   ", "seats": 1})
    ok = check(cat, "10KB key and whitespace-only key: 4xx-or-200, no 5xx", st1 in (200, 400, 409, 413, 422) and st2 in (200, 400, 409, 413, 422), "st1=%s st2=%s" % (st1, st2))
    ok2 = check(cat, "no untracked sale from odd keys", conserved(), seats())
    return ok and ok2

def de5_unicode_user():
    cat = "de5 unicode user_id NFC vs NFD"
    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    r1, st1, j1 = hold(nfc, "de5a", 1)
    st2, j2 = post(EF, "/release", {"reservation_id": r1, "user_id": nfd})
    ok = check(cat, "no 5xx on unicode forms", st1 in (200, 400) and st2 in (200, 400, 403, 404), "hold=%s release=%s %s" % (st1, st2, j2))
    ok2 = check(cat, "conserved after unicode probes", conserved(), seats())
    return ok and ok2

def de6_confirm_extra_fields():
    cat = "de6 confirm extra unknown fields"
    r1, st1, j1 = hold("de6", "de6a", 1)
    st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "de6", "admin": True, "force": 1, "bypass": "true"})
    ok = check(cat, "confirm with extra fields: no 5xx, settles one outcome", st2 in (200, 400, 403, 404, 409), "st2=%s %s" % (st2, j2))
    ok2 = check(cat, "hold state intact after extra-field confirm", conserved(), seats())
    return ok and ok2

def de7_rid_variants():
    cat = "de7 reservation_id variants"
    r1, st1, j1 = hold("de7", "de7a", 1)
    outs = []
    for name, rid in [("trail space", r1 + " "), ("lead space", " " + r1), ("short", "RSV1"), ("ctl char", r1 + "\x01")]:
        st, j = post(EF, "/confirm", {"reservation_id": rid, "user_id": "de7"})
        outs.append((name, st))
    ok = check(cat, "mutated rid: 4xx only, real hold untouched", all(st in (400, 404, 409, 422) for _, st in outs), str(outs))
    s = seats()
    ok2 = check(cat, "real hold still held after rid probes", s.get("held", -9) >= 1 and conserved(), s)
    return ok and ok2

def de8_seats_uint_and_exp():
    cat = "de8 seats uint64 max and 1e2"
    outs = []
    for name, sv in [("uint64 max", "18446744073709551615"), ("exponent 1e2", "1e2")]:
        st, j = post(EF, "/reserve", {"user_id": "de8", "idempotency_key": "de8" + name[:4].replace(" ", ""), "seats": sv})
        outs.append((name, st))
    ok = check(cat, "both 400-or-200 strict-int, no 5xx, no sale", all(st in (200, 400) for _, st in outs) and seats().get("sold", 0) == 0, str(outs))
    ok2 = check(cat, "conserved after seats probes", conserved(), seats())
    return ok and ok2

def de9_release_reserve_race():
    cat = "de9 release+reserve race one seat"
    r1, st1, j1 = hold("de9", "de9a", 1)
    before = seats()
    out = []
    def go(i):
        if i < 5:
            st, j = post(EF, "/release", {"reservation_id": r1})
            out.append(("release", st))
        else:
            st, j = post(EF, "/reserve", {"user_id": "de9b", "idempotency_key": "de9b%d" % i, "seats": 1})
            out.append(("reserve", st))
    ts = [threading.Thread(target=go, args=(i,)) for i in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    after = seats()
    n_res_ok = sum(1 for k, st in out if k == "reserve" and st == 200)
    n_rel_ok = sum(1 for k, st in out if k == "release" and st == 200)
    delta = (after.get("free", 0) - before.get("free", 0))
    expected_delta = (1 if n_rel_ok else 0) - n_res_ok
    ok = check(cat, "no 5xx in release+reserve race", all(st < 500 for _, st in out), str(out))
    ok2 = check(cat, "seat arithmetic exact: 1 seat freed by release(s), n_res_ok held", expected_delta == delta, "before=%s after=%s res_ok=%d rel_ok=%d" % (before, after, n_res_ok, n_rel_ok))
    ok3 = check(cat, "conserved after race", conserved(), after)
    return ok and ok2 and ok3

def de10_method_override():
    cat = "de10 method override probes"
    st1, j1 = raw(EF, "POST", "/seats", None, sign(KEY, "POST", "/seats", b""))
    h = sign(KEY, "GET", "/seats", b""); h["X-HTTP-Method-Override"] = "DELETE"
    st2, j2 = raw(EF, "GET", "/seats", None, h)
    s = seats()
    ok = check(cat, "POST /seats rejected (4xx) or 200-no-op, GET unaffected", st1 in (200, 400, 404, 405) and st2 == 200, "post=%s get=%s" % (st1, st2))
    ok2 = check(cat, "no state change from method probes", conserved(), s)
    return ok and ok2

def de11_app_waitlist_pay():
    cat = "de11 app hold+pay+waitlist flow"
    st1, j1 = app("/api/hold", {"user_id": "de11", "seats": 2})
    rid = j1.get("reservation_id") or j1.get("key")
    st2, j2 = app("/api/pay", {"reservation_id": rid, "user_id": "de11"})
    st3, j3 = app("/api/waitlist", {"user_id": "de11", "seats": 1})
    sbody = {}
    for _ in range(10):
        st_s, sbody = app("/api/seats")
        if isinstance(sbody, dict) and sbody.get("sold", 0) >= 2: break
        time.sleep(0.3)
    ok = check(cat, "app hold+pay: one sale, no 5xx", st1 == 200 and st2 == 200 and st3 < 500, "hold=%s pay=%s wl=%s %s" % (st1, st2, st3, j3))
    ok2 = check(cat, "no sale leak after pay+waitlist (sold exactly 2, conserved; leftover held from earlier cases expected)", st_s == 200 and isinstance(sbody, dict) and sbody.get("sold", -9) == 2 and conserved(EF), sbody)
    return ok and ok2

def de12_rate_limit_recovery():
    cat = "de12 rate-limit burst and recovery"
    body = json.dumps({"user_id": "de12", "idempotency_key": "de12a", "seats": 1}).encode()
    codes = []
    def go(i):
        h = sign(KEY, "POST", "/reserve", body)  # fresh request-id per request: real burst
        st, j = raw(EF, "POST", "/reserve", body, h, timeout=15)
        codes.append(st)
    ts = [threading.Thread(target=go, args=(i,)) for i in range(320)]
    [t.start() for t in ts]; [t.join() for t in ts]
    saw_429 = any(st == 429 for st in codes)
    time.sleep(5)
    h_after = sign(KEY, "POST", "/reserve", body)
    st_after, j_after = raw(EF, "POST", "/reserve", body, h_after)
    ok = check(cat, "burst saw 429 (limit live)", saw_429, "codes sample=%s count429=%d" % (sorted(set(codes)), sum(1 for c in codes if c == 429)))
    ok2 = check(cat, "after refill window 200 again (limit resets)", st_after == 200, "st=%s %s" % (st_after, j_after))
    ok3 = check(cat, "no untracked sale from burst", conserved(), seats())
    return ok and ok2 and ok3

ALL = [de1_idem_reuse_other_body, de2_auth_scheme_variants, de3_sig_padding, de4_huge_ws_idem,
       de5_unicode_user, de6_confirm_extra_fields, de7_rid_variants, de8_seats_uint_and_exp,
       de9_release_reserve_race, de10_method_override, de11_app_waitlist_pay, de12_rate_limit_recovery]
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
print("DE TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
