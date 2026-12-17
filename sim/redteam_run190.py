#!/usr/bin/env python3
# Red-team run 190, phase EN: 12 new attack surfaces.
# EM (189) covered: /reservation,/status,/internal,/metrics,/monitor, confirm replay, reserve-side seat
# fuzz, waitlist cancel-vs-promote race, concurrent transfer, sig-body mismatch, webhook auth, 200x burst,
# secret-leak scan. EL (188): cross-endpoint/cross-tenant idem keys, unicode user_id, /book seats fuzz,
# HMAC path normalization, idem-after-TTL, freed-seat race, transfer chain, board fuzz, webhook
# same-event-diff-payload, XFF multi-IP, missing seats + 100KB key.
# EN targets: HTTP method tamper/override, sig-vs-wire path mismatch (query/encoding/case), duplicate and
# oversized headers, timestamp extremes, body parsing attacks (dup keys, string/bool seats, trailing
# bytes), param fuzz on /transfer,/release,/confirm, path traversal/casing, idem key edge cases,
# hold-TTL boundary races, waitlist abuse on a sold-out engine, demo-app input abuse, state machine
# violations on transfer/confirm/release.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys
from concurrent.futures import ThreadPoolExecutor

R = {"findings": []}
def check(name, desc, ok=None, detail=""):
    R["findings"].append({"name": name, "pass": bool(ok), "detail": str(detail)[:400]})
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)[:400]) if not ok else ""), flush=True)
    return bool(ok)

def sign(key, method, path, body, secret="testsecret", ts=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}

def rawh(port, method, path, body=b"", headers=None, override=None):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = headers if headers is not None else sign("testkey", method, path, body)
        if override: h = dict(h); h.update(override)
        c.request(method, path, body=body if body else None, headers=h)
        r = c.getresponse(); d = r.read(); c.close()
        try: j = json.loads(d.decode())
        except Exception: j = d.decode()[:200]
        return r.status, j
    except Exception:
        return -1, None

def raw(port, method, path, body=b""):
    return rawh(port, method, path, body, sign("testkey", method, path, body))

def post(port, path, obj, key="testkey"):
    b = json.dumps(obj).encode()
    return rawh(port, "POST", path, b, sign(key, "POST", path, b))

def apppost(path, obj):
    return rawh(9001, "POST", path, json.dumps(obj).encode(), {"Content-Type": "application/json"})

def spawn(port, seats, ttl, cwd, iprate=0):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.4)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(seats), "-workers", "4",
              "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
              "-ip-rate", str(iprate), "-ip-burst", str(iprate * 3), "-hold-ttl", str(ttl),
              "-log", os.path.join(cwd, "bookings.jsonl"), "-holds-log", os.path.join(cwd, "holds.jsonl"),
              "-addr", "127.0.0.1:%d" % port], cwd=cwd, stdout=open(cwd + "/engine.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    for _ in range(80):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and isinstance(j, dict) and j.get("sold") == 0: return True
        time.sleep(0.1)
    return False

def P(n, fn):
    with ThreadPoolExecutor(n) as ex: return list(ex.map(fn, range(n)))

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

def hold(port, user, k, seats=1):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats})
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP, ETP = 8096, 8098  # main extras engine (ttl 30), TTL-boundary engine (ttl 3)

def en1():
    ok = True; det = []
    for m in ("OPTIONS", "HEAD", "TRACE", "PATCH"):
        b = ('{"seats":1,"user_id":"en1"}').encode()
        st, j = rawh(EMP, m, "/book", b, sign("testkey", m, "/book", b))
        det.append("%s=%s" % (m, st)); ok = ok and st in (401, 404, 405)
    b = ('{"seats":1,"user_id":"en1"}').encode()
    st, j = rawh(EMP, "post", "/book", b, sign("testkey", "post", "/book", b))
    det.append("lower=%s" % st); ok = ok and st in (401, 404, 405)
    b = json.dumps({"seats": 1, "user_id": "en1ovr"}).encode()
    st, j = rawh(EMP, "GET", "/book", b, sign("testkey", "GET", "/book", b), override={"X-HTTP-Method-Override": "POST"})
    det.append("override=%s" % st)
    ok = ok and st in (404, 405) and "reservation_id" not in json.dumps(j)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en1", "method tamper: OPTIONS/HEAD/TRACE/PATCH/lowercase + override never book or 5xx", ok and cons, ",".join(det))

def en2():
    b = json.dumps({"seats": 1, "user_id": "en2"}).encode()
    ok = True; det = []
    for path in ("/book?cb=1", "/book?x=%s" % ("y" * 500), "/b%6Fok", "/BOok", "/book/", "/%62ook"):
        st, j = rawh(EMP, "POST", path, b, sign("testkey", "POST", "/book", b))
        det.append("%s=%s" % (path[:18], st))
        ok = ok and st in (401, 404) and "reservation_id" not in json.dumps(j)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en2", "sig-vs-wire path mismatch (query, %encoding, case): no hold granted", ok and cons, ",".join(det))

def en3():
    b = json.dumps({"seats": 1, "user_id": "en3"}).encode()
    h = sign("testkey", "POST", "/book", b)
    ok = True; det = []
    h2 = dict(h); h2["X-Kavach-Signature"] = "0" * 64
    st, _ = rawh(EMP, "POST", "/book", b, h2); det.append("dupsig=%s" % st); ok = ok and st == 401
    h3 = dict(h); h3["X-Kavach-Timestamp"] = str(int(time.time()) - 5)
    st, _ = rawh(EMP, "POST", "/book", b, h3); det.append("dupts=%s" % st); ok = ok and st == 401
    h4 = dict(h); h4["Authorization"] = "Bearer otherkey"
    st, _ = rawh(EMP, "POST", "/book", b, h4); det.append("dupauth=%s" % st); ok = ok and st == 401
    h5 = dict(h); h5["X-Kavach-Request-Id"] = "r" * 20000
    st, _ = rawh(EMP, "POST", "/book", b, h5); det.append("bigrid=%s" % st); ok = ok and st in (401, 431)
    h6 = dict(h); h6["X-Kavach-Signature"] = h["X-Kavach-Signature"].upper()
    st, _ = rawh(EMP, "POST", "/book", b, h6); det.append("upperhex=%s" % st); ok = ok and st == 401
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en3", "duplicate/odd headers (dup sig/ts/auth, 20KB rid, upper hex): all 401, no 5xx", ok and cons, ",".join(det))

def en4():
    b = json.dumps({"seats": 1, "user_id": "en4"}).encode()
    ok = True; det = []
    for ts in (str(int(time.time()) + 7 * 86400), str(int(time.time()) - 7 * 86400), "123.456", "1e10", "-12345", "", "000" + str(int(time.time())), "+%d" % int(time.time())):
        st, j = rawh(EMP, "POST", "/book", b, sign("testkey", "POST", "/book", b, ts=ts))
        det.append("%s=%s" % (ts[:8], st))
        ok = ok and st in (400, 401)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en4", "timestamp extremes (+7d, -7d, float, 1e10, negative, empty, zero-pad, plus): rejected", ok and cons, ",".join(det))

def en5():
    ok = True; det = []
    bodies = [b'{"seats":1,"seats":2,"user_id":"en5a"}', b'{"seats":"2","user_id":"en5b"}',
              b'{"seats":true,"user_id":"en5c"}', b'{"seats":{"$gt":1},"user_id":"en5d"}',
              b'{"seats":1,"user_id":"en5e"}\x00', b'\xef\xbb\xbf{"seats":1,"user_id":"en5f"}',
              b'{"seats":1,"user_id":"en5g"}  \n\t', b'{"seats":1.5,"user_id":"en5h"}',
              b'{"seats":1,"user_id":"en5i","extra":"' + b'x' * 100000 + b'"}']
    for b in bodies:
        st, j = rawh(EMP, "POST", "/book", b, sign("testkey", "POST", "/book", b))
        held = isinstance(j, dict) and j.get("status") in ("held", "sold", "booked")
        bad = st >= 500 or (held and (b'"seats":"2"' in b or b'"seats":true' in b or b'"seats":1.5' in b or b'{"$gt"' in b or b'"seats":1,"seats":2' in b))
        det.append("%s" % st); ok = ok and not bad
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en5", "body parsing attacks (dup keys, string/bool/float seats, NUL, BOM, 100KB extra): no bad sale, no 5xx", ok and cons, ",".join(det))

def en6():
    rid = hold(EMP, "en6hold", "en6k")
    if not rid: return check("en6", "param fuzz setup: hold available", False, "hold failed")
    ok = True; det = []
    fuzz = [
        ("/transfer", {"reservation_id": rid, "user_id": None, "to_user": "en6t1"}),
        ("/transfer", {"reservation_id": rid, "to_user": ["en6t2"]}),
        ("/transfer", {"reservation_id": rid, "user_id": "en6hold", "to_user": 1e3}),
        ("/transfer", {"reservation_id": [rid], "user_id": "en6hold", "to_user": "en6t4"}),
        ("/transfer", {"reservation_id": rid, "user_id": "en6hold", "to_user": " "}),
        ("/release", {"reservation_id": ["x"]}),
        ("/release", {"reservation_id": True}),
        ("/confirm", {"reservation_id": rid, "user_id": True}),
        ("/confirm", {"reservation_id": rid, "user_id": ["en6"]}),
    ]
    for p, o in fuzz:
        st, j = post(EMP, p, o)
        det.append("%s=%s" % (p[1:], st))
        ok = ok and 400 <= st < 500
    post(EMP, "/release", {"reservation_id": rid})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en6", "param fuzz /transfer,/release,/confirm (null/array/bool/float/space): all 4xx, no 5xx", ok and cons, ",".join(det))

def en7():
    ok = True; det = []
    b = json.dumps({"seats": 1, "user_id": "en7"}).encode()
    for path in ("/BOOK", "/BooK", "/book/./", "/x/../book", "/book%2f", "/seats%00", "/BOOK%2F", "/./book"):
        st, j = rawh(EMP, "POST", path, b, sign("testkey", "POST", path, b))
        det.append("%s=%s" % (path[:12], st))
        # 307 = Go mux path-clean redirect: the raw-path signature can never validate
        # after the redirect, so no state change is possible; 4xx is the direct reject.
        ok = ok and st in (301, 307, 400, 401, 404)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en7", "path casing/traversal (/BOOK, dot-dot, %2f, %00): 4xx or safe redirect, never reaches handler", ok and cons, ",".join(det))

def en8():
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"seats": 1, "user_id": "en8a", "idempotency_key": ""})
    det.append("empty=%s" % st); ok = ok and st in (400, 200)
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    st, j2 = post(EMP, "/reserve", {"seats": 1, "user_id": "en8b", "idempotency_key": "k" * 20000})
    det.append("big=%s" % st); ok = ok and st in (400, 200)
    if st == 200 and isinstance(j2, dict) and j2.get("reservation_id"): post(EMP, "/release", {"reservation_id": j2["reservation_id"]})
    st, j3 = post(EMP, "/reserve", {"seats": 1, "user_id": "en8c", "idempotency_key": "en8k nl"})
    det.append("space=%s" % st); ok = ok and st in (400, 200)
    if st == 200 and isinstance(j3, dict) and j3.get("reservation_id"): post(EMP, "/release", {"reservation_id": j3["reservation_id"]})
    a = post(EMP, "/reserve", {"seats": 1, "user_id": "en8d", "idempotency_key": "en8same"})
    b = post(EMP, "/reserve", {"seats": 3, "user_id": "en8d", "idempotency_key": "en8same"})
    same = isinstance(a[1], dict) and isinstance(b[1], dict) and a[1].get("reservation_id") == b[1].get("reservation_id")
    conflict = b[0] in (400, 409)
    det.append("same-key-diff-seats a=%s b=%s" % (a[0], b[0]))
    ok = ok and (same or conflict)
    for r in (a, b):
        if r[0] == 200 and isinstance(r[1], dict) and r[1].get("reservation_id"): post(EMP, "/release", {"reservation_id": r[1]["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en8", "idem key edges (empty, 20KB, space, same key diff seat counts): idempotent or conflict, no extra seats", ok and cons, ",".join(det))

def en9():
    ok = True; det = []
    for i in range(10):
        rid = hold(ETP, "en9-%d" % i, "en9-%d" % i)
        if not rid: ok = False; det.append("hold%d=fail" % i); continue
        time.sleep(3.05)
        st2, j2 = post(ETP, "/confirm", {"reservation_id": rid, "user_id": "en9-%d" % i})
        det.append("c%d=%s" % (i, st2)); ok = ok and st2 in (404, 409, 410)
    rid = hold(ETP, "en9-race", "en9-race")
    if rid:
        t0 = time.time()  # the TTL clock starts here: time the race from the hold, not the pool
        # true last-seat race: fill every other seat so only this one is contested;
        # count by body status, sold_out also answers HTTP 200
        fill = P(19, lambda i: post(ETP, "/reserve", {"seats": 1, "user_id": "en9f%d" % i, "idempotency_key": "en9f%d" % i}))
        nfill = sum(1 for s, j in fill if s == 200 and isinstance(j, dict) and j.get("status") == "held")
        det.append("fill=%d/19" % nfill)
        if nfill != 19:  # an expired-but-unreaped seat can linger: re-check after a beat
            time.sleep(0.4)
            extra = post(ETP, "/reserve", {"seats": 1, "user_id": "en9fx", "idempotency_key": "en9fx"})
            nfill += 1 if extra[0] == 200 and isinstance(extra[1], dict) and extra[1].get("status") == "held" else 0
            det.append("refill=%d/19" % nfill)
        def at_boundary(i):
            time.sleep(max(0.05, 2.7 - (time.time() - t0)))
            if i == 0: return post(ETP, "/confirm", {"reservation_id": rid, "user_id": "en9-race"})
            return post(ETP, "/reserve", {"seats": 1, "user_id": "en9-b%d" % i, "idempotency_key": "en9-b%d" % i})
        outs = P(4, at_boundary)
        # a winner is a body that actually granted the seat: held/sold/booking —
        # sold-out reserves can still answer HTTP 200, so count bodies not codes
        def won(o):
            st, j = o
            return st == 200 and isinstance(j, dict) and j.get("status") in ("held", "sold", "booked") or (st == 200 and isinstance(j, dict) and j.get("booking_id"))
        wins = sum(1 for o in outs if won(o))
        det.append("boundary=%s wins=%d" % ([(s, (j or {}).get("status") if isinstance(j, dict) else j) for s, j in outs], wins))
        ok = ok and (nfill == 19) and (wins == 1) and conserved(ETP)
        time.sleep(0.5)
        post(ETP, "/release", {"reservation_id": rid})
    cons = conserved(ETP); det.append("conserved=%s" % cons)
    return check("en9", "hold-TTL boundary (10x confirm past expiry = 409 expired + full-engine confirm-vs-rebook race: one winner)", ok and cons, ",".join(det))

def en10():
    ok = True; det = []
    sold = P(30, lambda i: post(EMP, "/book", {"seats": 1, "user_id": "en10f%d" % i, "idempotency_key": "en10f%d" % i}))
    det.append("fill=%d/30" % sum(1 for s, _ in sold if s == 200))
    st, j = post(EMP, "/waitlist", {"user_id": "en10a", "idempotency_key": "en10a", "seats": 1000})
    det.append("1000seats=%s" % st); ok = ok and st == 400
    w1 = post(EMP, "/waitlist", {"user_id": "en10b", "idempotency_key": "en10b1", "seats": 1})
    w2 = post(EMP, "/waitlist", {"user_id": "en10b", "idempotency_key": "en10b2", "seats": 1})
    dup = isinstance(w1[1], dict) and isinstance(w2[1], dict) and w1[1].get("waitlist_id") == w2[1].get("waitlist_id")
    multi = isinstance(w1[1], dict) and isinstance(w2[1], dict) and w1[1].get("waitlist_id") != w2[1].get("waitlist_id")
    det.append("dupuser=%s multi-entry=%s" % (dup, multi))
    ok = ok and (dup or multi)  # either is coherent; multi-entry recorded as design note
    if isinstance(w1[1], dict) and w1[1].get("waitlist_id"):
        wid = w1[1]["waitlist_id"]
        st, j = post(EMP, "/waitlist/cancel", {"waitlist_id": wid}, key="otherkey")
        det.append("cross-cancel=%s" % st); ok = ok and st in (403, 404)
        post(EMP, "/waitlist/cancel", {"waitlist_id": wid})
    st, j = post(EMP, "/waitlist/promote", {"waitlist_id": "WLen10forged"})
    det.append("forged-promote=%s" % st); ok = ok and st in (403, 404)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en10", "waitlist abuse on sold-out engine (>4 seats 400, dup/multi entry coherent, cross-cancel + forged promote rejected)", ok and cons, ",".join(det))

def en11():
    ok = True; det = []
    for seats, tag in ((True, "bool"), ("3", "str"), (1.5, "float"), (-2, "neg"), (10 ** 9, "huge")):
        st, j = apppost("/api/hold", {"seats": seats, "user_id": "en11-%s" % tag})
        det.append("hold-%s=%s" % (tag, st)); ok = ok and st in (200, 400) and not (isinstance(j, dict) and j.get("ok"))
    st, j = apppost("/api/waitlist", {"user_id": "en11w", "seats": 10 ** 9})
    det.append("wl-huge=%s" % st); ok = ok and st in (200, 400) and not (isinstance(j, dict) and j.get("ok") and j.get("position"))
    st, j2 = post(8091, "/book", {"seats": 1, "user_id": "en11t2", "idempotency_key": "en11t2"}, key="otherkey")
    if st == 200 and isinstance(j2, dict):
        st, j = apppost("/api/pay", {"reservation_id": j2.get("reservation_id") or j2.get("booking_id"), "user_id": "en11t1", "outcome": "success"})
        det.append("cross-pay=%s" % st); ok = ok and (not (isinstance(j, dict) and j.get("ok"))) and st in (200, 403, 404, 409)
        post(8091, "/release", {"reservation_id": j2.get("reservation_id")}, key="otherkey")
    else:
        det.append("cross-pay=skipped(no t2 booking)")
    st, j = rawh(9001, "POST", "/api/kavach-webhook", json.dumps({"event": "waitlist_fulfilled"}).encode(), {"Content-Type": "application/json"})
    det.append("wh-nobody=%s" % st); ok = ok and st == 403
    st, j = rawh(9001, "GET", "/api/seats/state")
    det.append("state=%s" % st); ok = ok and st in (200, 503)
    return check("en11", "demo-app abuse (bool/str/float/neg/huge seats, huge waitlist, cross-tenant pay, webhook no-token)", ok, ",".join(det))

def en12():
    rid = hold(EMP, "en12a", "en12a")
    if not rid: return check("en12", "state machine setup hold", False, "hold failed")
    ok = True; det = []
    t_held = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "en12a", "to_user": "en12b"})
    det.append("xfer-held=%s" % t_held[0]); ok = ok and t_held[0] == 409  # held: transfer reserved for confirmed
    c = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "en12a"})
    det.append("confirm=%s" % c[0]); ok = ok and c[0] == 200
    t_same = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "en12a", "to_user": "en12a"})
    det.append("self=%s" % t_same[0]); ok = ok and t_same[0] == 200  # idempotent self-transfer
    t1 = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "en12a", "to_user": "en12b"})
    det.append("a2b=%s" % t1[0]); ok = ok and t1[0] == 200
    t_case = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "EN12B", "to_user": "en12c"})
    det.append("case-owner=%s" % t_case[0]); ok = ok and t_case[0] == 403  # user match is exact, case-sensitive
    rel_after = post(EMP, "/release", {"reservation_id": rid})
    det.append("rel-after=%s" % rel_after[0]); ok = ok and rel_after[0] in (400, 404, 409)
    rid2 = hold(EMP, "en12d", "en12d")
    if rid2:
        post(EMP, "/confirm", {"reservation_id": rid2, "user_id": "en12d"})
        outs = P(2, lambda i: post(EMP, "/transfer", {"reservation_id": rid2, "user_id": "en12d", "to_user": "en12e%d" % i})[0])
        det.append("conc-xfer=%s" % outs); ok = ok and outs.count(200) == 1
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("en12", "state machine (xfer-held 409, confirm, self-xfer idempotent, A-to-B, case-owner 403, release-after-confirm, 2-target race one winner)", ok and cons, ",".join(det))

def main():
    print("EN setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/en1")
    up2 = spawn(ETP, 20, 3, "/tmp/battery/en9")
    print("EN engines up:", up1, up2, flush=True)
    if not (up1 and up2): sys.exit(2)
    for fn in (en1, en2, en3, en4, en5, en6, en7, en8, en12, en9, en10, en11):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run190_results.json", "w"), indent=1)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % EMP], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % ETP], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
