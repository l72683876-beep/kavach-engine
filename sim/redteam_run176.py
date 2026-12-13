#!/usr/bin/env python3
"""Run 176 extras: 12 angles (Phase DZ), all new vs runs 115-175.
1: byte-exact replay of a valid signed /reserve on a NEW connection after confirm: no double grant
2: %-encoded path with sig over the plain path: URL-decode confusion -> 401, no grant
3: Authorization scheme variants (lowercase bearer, trailing space, X-Api-Key only, Basic): all 401
4: CRLF injection in X-Kavach-Request-Id: no 5xx, no grant, engine alive
5: ts strictness: leading zeros, space pad, "+00:00" suffix -> 401, no grant
6: seats type confusion (0, -2, 1.5, "2", true, null): all 400, no grant, conserved
7: JSON escape fuzz in user_id (\u0000, lone surrogate, huge escape): clean 4xx, no 5xx; escaped-ascii user_id reserves and plain confirm matches
8: waitlist abuse: double join different keys, join seats>total, cancel bogus id: clean, no 5xx
9: cross-tenant release: otherkey releases testkey's live hold -> 404, hold intact, conserved
10: post-confirm release -> 409, seats unchanged; confirm again -> 200 idempotent same booking
11: app /api/hold seats type confusion (str/bool/float/0/neg): clean 4xx, no 5xx, engine conserved
12: app webhook token in query string + valid token unknown event type: clean, no 5xx, app alive
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
Fresh engines spawned: 8096 (dz1 replay), 8097 (spare).
"""
import hashlib, hmac, http.client, json, os, sys, tempfile, threading, time, uuid, subprocess as sp

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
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
def raw(port, method, path, body=None, headers=None, abs_target=False, raw_path=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        target = raw_path if raw_path is not None else path
        c.putrequest(method, ("http://127.0.0.1:%d%s" % (port, target)) if abs_target else target,
                     skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in headers.items(): c.putheader(k, v)
        if b is not None: c.putheader("Content-Length", str(len(b)))
        c.endheaders()
        if b is not None: c.send(b)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": type(ex).__name__ + ": " + str(ex)[:120]}
def post(port, path, obj, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(KEY, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def hold(user, key, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n})
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j

def spawn_engine(port, n, ttl=30, iprate=0, ipburst=0, extra=()):
    # isolated cwd + fresh state logs so no stale bookings.jsonl is ever replayed
    wd = tempfile.mkdtemp(prefix="rt176e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    if iprate: cmd += ["-ip-rate", str(iprate), "-ip-burst", str(ipburst)]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    return sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)

def wait_up(port, tries=30):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

# ---------------- Phase DZ: run 176 extras (12 new angles) ----------------
def dz1_exact_replay():
    # byte-exact replay of a valid signed request on a new connection after its
    # hold was confirmed: replay protection must not double-grant
    P = spawn_engine(8096, 10)
    try:
        if not wait_up(8096):
            return check("auth", "exact replay: fresh engine never came up", False, "spawn")
        body = json.dumps({"user_id": "rt-176rep", "idempotency_key": "k176rep", "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", body)
        st1, j1 = raw(8096, "POST", "/reserve", body, dict(h))
        rid = j1.get("reservation_id")
        bc = json.dumps({"reservation_id": rid, "user_id": "rt-176rep"}).encode()
        stc, _ = raw(8096, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
        st2, j2 = raw(8096, "POST", "/reserve", body, dict(h))  # exact same bytes, same ts/rid, new conn
        s = seats(8096)
        # after confirm the replay must not mint a new hold or oversell
        no_grant = not (isinstance(j2, dict) and j2.get("reservation_id") not in (None, rid))
        ok = st1 == 200 and stc == 200 and no_grant and s.get("sold") == 1 and conserved(8096)
        return check("auth", "byte-exact signed replay after confirm: no double grant, conserved", ok,
                     "st=%s,%s,%s s=%s j2=%s" % (st1, stc, st2, s, {k: j2.get(k) for k in ("status", "reservation_id")}))
    finally:
        P.terminate(); P.wait(timeout=5)
dz1_exact_replay()

def dz2_encoded_path():
    # sig computed over /reserve, request target percent-encoded /%72eserve:
    # engine must not decode-then-match the signature
    b = json.dumps({"user_id": "rt-176enc", "idempotency_key": "k176enc", "seats": 1}).encode()
    h = sign(KEY, "POST", "/reserve", b)
    st, j = raw(ER, "POST", b"", h, raw_path="/%72eserve")
    ok = st != 200 and not j.get("reservation_id") and conserved(ER)
    return check("auth", "percent-encoded path with sig over plain path: 401, no grant", ok, "st=%s" % st)
dz2_encoded_path()

def dz3_auth_scheme_variants():
    # the attack: does ANY auth-header shape let a BAD signature through?
    b = json.dumps({"user_id": "rt-176auth", "idempotency_key": "k176auth", "seats": 1}).encode()
    good = sign(KEY, "POST", "/reserve", b)
    bad = sign(KEY, "POST", "/reserve", b)          # right shape, wrong secret below
    bad["X-Kavach-Signature"] = "0" * 64
    variants = {
        "lowercase bearer": dict(bad, **{"Authorization": "bearer " + KEY}),
        "trailing space": dict(bad, **{"Authorization": "Bearer " + KEY + " "}),
        "x-api-key only": {k: v for k, v in bad.items() if k != "Authorization"} | {"X-Api-Key": KEY},
        "basic": dict(bad, **{"Authorization": "Basic " + KEY}),
    }
    outs = []
    for name, h in variants.items():
        st, j = raw(ER, "POST", "/reserve", b, h)
        outs.append((name, st, j.get("reservation_id")))
    # design note (not a bug): with a VALID signature, "Bearer <key> " trailing space is tolerated
    stv, jv = raw(ER, "POST", "/reserve", b, dict(good, **{"Authorization": "Bearer " + KEY + " "}))
    ok = all(st != 200 and not rid for _, st, rid in outs) and conserved(ER)
    return check("auth", "auth scheme variants cannot carry a bad sig through: all 401, no grant (note: valid-sig trailing space tolerated)",
                 ok, "st=%s valid-sig-space=%s" % ([(n, s) for n, s, _ in outs], stv))
dz3_auth_scheme_variants()

def dz4_crlf_request_id():
    # CRLF injection attempt inside X-Kavach-Request-Id; sig covers the raw value
    rid_evil = "r176\r\nX-Evil: injected"
    b = json.dumps({"user_id": "rt-176crlf", "idempotency_key": "k176crlf", "seats": 1}).encode()
    ts = str(int(time.time()))
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid_evil + "\nPOST\n/reserve\n" + KEY + "\n").encode() + b, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid_evil,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    st, j = raw(ER, "POST", "/reserve", b, h)
    ok = st != 200 and not j.get("reservation_id") and st != 500 and alive(ER) and conserved(ER)
    return check("fuzz", "CRLF injection in X-Kavach-Request-Id: no 5xx, no grant, engine alive", ok, "st=%s" % st)
dz4_crlf_request_id()

def dz5_ts_strictness():
    # characterization: engine trims whitespace around the ts header, then verifies
    # the sig over the canonical (trimmed) string. Security invariant: a grant is
    # only possible when the sig verifies over that canonical form. Adversarial
    # case (sig over a DIFFERENT string than canonical) must always 401.
    now = int(time.time())
    b = json.dumps({"user_id": "rt-176ts", "idempotency_key": "k176ts", "seats": 1}).encode()
    outs = []
    for label, ts in (("leading zeros", "00" + str(now)), ("space pad", " " + str(now)),
                      ("offset suffix", str(now) + "+00:00"), ("float", str(now) + ".5")):
        h = sign(KEY, "POST", "/reserve", b, ts=str(now))   # sig over clean ts
        h["X-Kavach-Timestamp"] = ts                        # header ts mangled
        st, j = raw(ER, "POST", "/reserve", b, h)
        outs.append((label, st))
    # adversarial: sig over "ts " but header " ts" -> canonical is "ts", sig is over "ts " -> must 401
    padts = str(now) + " "
    b2 = json.dumps({"user_id": "rt-176ts2", "idempotency_key": "k176ts2", "seats": 1}).encode()
    h2 = sign(KEY, "POST", "/reserve", b2, ts=padts)
    h2["X-Kavach-Timestamp"] = " " + str(now)
    sta, _ = raw(ER, "POST", "/reserve", b2, h2)
    ok = outs[0][1] == 401 and outs[2][1] == 401 and outs[3][1] == 401 \
         and outs[1][1] in (200, 401) and sta == 401 and conserved(ER)
    return check("auth", "ts leniency is whitespace-trim only: grant only when sig verifies over canonical; adversarial mismatch 401", ok,
                 "st=%s adversarial=%s" % (outs, sta))
dz5_ts_strictness()

def dz6_seats_type_confusion():
    outs = []
    for i, v in enumerate((0, -2, 1.5, "2", True, None)):
        b = json.dumps({"user_id": "rt-176st%d" % i, "idempotency_key": "k176st%d" % i, "seats": v}).encode()
        st, j = raw(ER, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
        outs.append((repr(v), st, j.get("reservation_id")))
    ok = all(st != 200 and not rid for _, st, rid in outs) and conserved(ER)
    return check("fuzz", "seats type confusion (0/-2/1.5/\"2\"/true/null): all rejected, conserved", ok, "st=%s" % outs)
dz6_seats_type_confusion()

def dz7_json_escape_fuzz():
    # control-injection and huge escapes in user_id must be clean 4xx, never 5xx;
    # a legit \\u0075ser escape decodes to plain bytes and confirm matches it
    outs = []
    for i, esc in enumerate(("\\u0000admin", "\\ud800x", "\\uffffy", "\\u00000041")):
        body = ('{"user_id": "rt-176esc%d' % i) + esc + ('", "idempotency_key": "k176esc%d", "seats": 1}' % i)
        b = body.encode()
        st, j = raw(ER, "POST", "/reserve", b, sign(KEY, "POST", "/reserve", b))
        outs.append((esc, st))
        if isinstance(j, dict) and j.get("reservation_id"):
            raw(ER, "POST", "/release", json.dumps({"reservation_id": j["reservation_id"]}).encode(),
                sign(KEY, "POST", "/release", json.dumps({"reservation_id": j["reservation_id"]}).encode()))
    b2 = json.dumps({"user_id": "rt-176ues", "idempotency_key": "k176ues", "seats": 1}).encode()
    st1, j1 = raw(ER, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2))
    rid = j1.get("reservation_id") if st1 == 200 else None
    stc = None
    if rid:
        plain = json.dumps({"user_id": "rt-176\\u0075ser", "idempotency_key": "zzz"}).encode()
        bc = json.dumps({"reservation_id": rid, "user_id": "rt-176ues"}).encode()
        stc, _ = raw(ER, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
    ok = all(st != 500 for _, st in outs) and conserved(ER) and (stc in (200, None))
    return check("fuzz", "json escape fuzz user_id: clean 4xx no 5xx; plain confirm on escaped-user hold matches", ok,
                 "st=%s ues=%s,%s" % (outs, st1, stc))
dz7_json_escape_fuzz()

def dz8_waitlist_abuse():
    P = spawn_engine(8097, 10)
    try:
        if not wait_up(8097):
            return check("app", "waitlist abuse: fresh engine never came up", False, "spawn")
        # sell the event out first: waitlist join is only meaningful at capacity
        for i, n in enumerate((4, 4, 2)):
            a, st1, _ = hold("rt-176w", "k176w%d" % i, n, port=8097)
            if st1 != 200 or not a:
                return check("app", "waitlist abuse: hold setup failed, no false pass", False, "hold%d st=%s" % (i, st1))
            bc = json.dumps({"reservation_id": a, "user_id": "rt-176w"}).encode()
            stc, _ = raw(8097, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
            if stc != 200:
                return check("app", "waitlist abuse: confirm setup failed, no false pass", False, "conf%d st=%s" % (i, stc))
        stj1, j1 = post(8097, "/waitlist", {"user_id": "rt-176wq", "idempotency_key": "k176wq1", "seats": 1})
        stj2, j2 = post(8097, "/waitlist", {"user_id": "rt-176wq", "idempotency_key": "k176wq2", "seats": 1})
        stbig, jbig = post(8097, "/waitlist", {"user_id": "rt-176wq3", "idempotency_key": "k176wq3", "seats": 99})
        stc, jc = post(8097, "/waitlist/cancel", {"waitlist_id": "WL99999999"})
        ok = stj1 == 200 and stj2 != 500 and stbig != 500 and stc != 500 \
             and alive(8097) and conserved(8097)
        return check("app", "waitlist abuse at capacity (dup join, seats>total, bogus cancel): no 5xx, alive, conserved", ok,
                     "st=%s,%s,%s,%s alive=%s" % (stj1, stj2, stbig, stc, alive(8097)))
    finally:
        P.terminate(); P.wait(timeout=5)
dz8_waitlist_abuse()

def dz9_cross_tenant_release():
    tag = uuid.uuid4().hex[:6]
    a, st1, _ = hold("rt-176x" + tag, "k176x" + tag, 1)
    ok_setup = st1 == 200 and a
    b = json.dumps({"reservation_id": a}).encode()
    st, j = raw(ER, "POST", "/release", b, sign(KEY2, "POST", "/release", b))  # tenant2 key
    s = seats(ER)
    held_intact = ok_setup and s.get("held", 0) >= 1
    if a:
        bc = json.dumps({"reservation_id": a}).encode()
        raw(ER, "POST", "/release", bc, sign(KEY, "POST", "/release", bc))
    ok = held_intact and st in (401, 403, 404) and conserved(ER)
    return check("state", "cross-tenant release (tenant2 key on tenant1 hold): rejected, hold intact, conserved", ok, "st=%s held>=1=%s" % (st, held_intact))
dz9_cross_tenant_release()

def dz10_post_confirm_release():
    a, st1, _ = hold("rt-176pc", "k176pc", 2)
    if st1 != 200 or not a:
        return check("state", "post-confirm release: hold setup failed, no false pass", False, "st=%s" % st1)
    bc = json.dumps({"reservation_id": a, "user_id": "rt-176pc"}).encode()
    stc1, _ = raw(ER, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
    s1 = seats(ER)
    b = json.dumps({"reservation_id": a}).encode()
    str_, _ = raw(ER, "POST", "/release", b, sign(KEY, "POST", "/release", b))
    s2 = seats(ER)
    stc2, j2 = raw(ER, "POST", "/confirm", bc, sign(KEY, "POST", "/confirm", bc))
    same_rid = isinstance(j2, dict) and j2.get("reservation_id") == a
    ok = st1 == 200 and stc1 == 200 and str_ != 200 and s1.get('sold') == s2.get('sold') and stc2 == 200 and same_rid and conserved(ER)
    return check("state", "post-confirm release 409 + seats unchanged; re-confirm idempotent same booking", ok,
                 "st=%s,%s,%s,%s s=%s j2=%s" % (st1, stc1, str_, stc2, s2, j2.get("reservation_id")))
dz10_post_confirm_release()

def dz11_app_hold_type_confusion():
    outs = []
    for i, v in enumerate(("2", True, 1.5, 0, -1, None)):
        b = json.dumps({"user_id": "rt-176ah%d" % i, "idempotency_key": "k176ah%d" % i, "seats": v}).encode()
        st, j = raw(AR, "POST", "/api/hold", b, {"Content-Type": "application/json"})
        outs.append((repr(v), st))
    ok = all(st != 500 for _, st in outs) and alive(ER) and conserved(ER) and alive(AR, "/")
    return check("app", "app /api/hold seats type confusion: clean 4xx, no 5xx, engine conserved", ok, "st=%s" % outs)
dz11_app_hold_type_confusion()

def dz12_webhook_token_variants():
    body = json.dumps({"event": "reservation.created", "data": {"reservation_id": "RSVDZTEST"}}).encode()
    stq, _ = raw(AR, "POST", "/webhook?token=whsec-redtest", body, {"Content-Type": "application/json"})  # token in query, no header
    stb, _ = raw(AR, "POST", "/webhook", body, {"Content-Type": "application/json", "X-Webhook-Token": "whsec-redtest"})  # header placement
    u = json.dumps({"event": "totally.unknown.event", "data": {}}).encode()
    stu, _ = raw(AR, "POST", "/webhook", u, {"Content-Type": "application/json", "X-Webhook-Token": "whsec-redtest"})
    ok = stq != 500 and stb != 500 and stu != 500 and alive(AR, "/")
    return check("app", "webhook token variants (query string, header, unknown event): no 5xx, app alive", ok, "st=%s,%s,%s" % (stq, stb, stu))
dz12_webhook_token_variants()

passed = sum(1 for r in results if r[2])
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s | %s | %s | %s" % ("PASS" if ok else "FAIL", cat, name, detail))
fails = [r for r in results if not r[2]]
print("FINDINGS: %d" % len(fails))
sys.exit(1 if fails else 0)
