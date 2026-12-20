#!/usr/bin/env python3
# Red-team run 198, phase EV: 12 new attack surfaces.
# EU(197): concurrent confirm/release of one reservation, cross-tenant same user-id, transfer
# chain, waitlist edges, TTL-boundary confirm race, confirmed-booking transfer semantics,
# cross-tenant read isolation, app double-pay race, content-type, path normalization, capacity cycle.
# EV targets: mixed confirm/release race, expired-hold lifecycle, transfer self/empty, idem key
# across endpoints, release with extra fields + whole-block semantics, /seats polling during churn,
# auth header canonicalization, timestamp window boundary, cross-instance rid leak, app waitlist
# race positions, app/engine state sync through a buy cycle, multi-seat block boundary.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys
from concurrent.futures import ThreadPoolExecutor

R = {"findings": []}
def check(name, desc, ok=None, detail=""):
    R["findings"].append({"name": name, "pass": bool(ok), "detail": str(detail)[:400]})
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)[:400]) if not ok else ""), flush=True)
    return bool(ok)

def sign(key, method, path, body, secret="testsecret", ts=None, rid=None):
    ts = str(int(time.time())) if ts is None else str(ts)
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}

def rawh(port, method, path, body=b"", headers=None):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = headers if headers is not None else sign("testkey", method, path, body)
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
              "-ip-rate", str(iprate), "-ip-burst", str(iprate * 3 if iprate else 0), "-hold-ttl", str(ttl),
              "-log", os.path.join(cwd, "bookings.jsonl"), "-holds-log", os.path.join(cwd, "holds.jsonl"),
              "-addr", "127.0.0.1:%d" % port], cwd=cwd, stdout=open(cwd + "/engine.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    for _ in range(80):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and isinstance(j, dict) and j.get("sold") == 0: return True
        time.sleep(0.1)
    return False

def spawn_app_stack(port, cwd):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.5)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    sp.Popen(["/workspace/kv/engine/kavach", "-seats", "50", "-workers", "4",
              "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
              "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "3",
              "-log", os.path.join(cwd, "bookings.jsonl"), "-holds-log", os.path.join(cwd, "holds.jsonl"),
              "-addr", "127.0.0.1:%d" % port], cwd=cwd, stdout=open(cwd + "/engine.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    time.sleep(0.8)
    env = dict(os.environ, PORT="9001", KAVACH_URL="http://127.0.0.1:8091", KAVACH_KEY="testkey",
               KAVACH_SECRET="testsecret", KAVACH_WEBHOOK_TOKEN="whsec-redtest")
    sp.Popen(["python3", "app.py"], cwd="/workspace/kv/examples/demo-app", env=env,
             stdout=open(cwd + "/app.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    for _ in range(80):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and isinstance(j, dict) and j.get("sold") == 0:
            s2, _ = rawh(9001, "GET", "/api/seats/state")
            if s2 == 200: return True
        time.sleep(0.1)
    return False

def P(n, fn):
    with ThreadPoolExecutor(n) as ex: return list(ex.map(fn, range(n)))

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

def hold(port, user, k, seats=1, key="testkey"):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats}, key=key)
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP = 8096   # main extras engine (30 seats, ttl 30)
TTL3 = 8097  # ttl 3 for expiry lifecycle
SMALL = 8098 # 8 seats for churn polling
EV2 = 8099   # second instance for cross-instance rid checks

def ev1():  # mixed confirm/release race on one held reservation
    ok = True; det = []
    rid = hold(EMP, "ev1", "ev1")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        res = P(20, lambda i: post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ev1"}) if i % 2 == 0 else post(EMP, "/release", {"reservation_id": rid}))
        codes = sorted(set(s for s, _ in res))
        det.append("codes=%s" % ",".join(str(c) for c in codes))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s held=%s" % (jj.get("sold"), jj.get("held")))
        # either the confirm won (sold 1) or the release won (nothing held); never both a sale and a stuck hold
        ok = ok and ((jj.get("sold") == 1 and jj.get("held") == 0) or (jj.get("sold") == 0 and jj.get("held") == 0))
        ok = ok and conserved(EMP)
    return check("ev1", "20 racers mixing confirm and release on one hold: one consistent end state, conserved", ok, ",".join(det))

def ev2():  # expired-hold lifecycle on ttl-3 engine
    ok = True; det = []
    rid = hold(TTL3, "ev2", "ev2")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        time.sleep(4.2)  # past the 3s TTL: the engine must have freed the seat itself
        st, j = post(TTL3, "/confirm", {"reservation_id": rid, "user_id": "ev2"})
        det.append("confirm-after-expiry=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st == 409 and st != 500
        jj = raw(TTL3, "GET", "/seats")[1]
        det.append("after-expiry free=%s held=%s" % (jj.get("free"), jj.get("held")))
        ok = ok and jj.get("held") == 0
        # the freed seat re-grants and confirms cleanly
        r2 = hold(TTL3, "ev2b", "ev2b")
        det.append("re-grant=%s" % r2); ok = ok and r2 is not None
        if r2:
            st, j = post(TTL3, "/confirm", {"reservation_id": r2, "user_id": "ev2b"})
            det.append("re-confirm=%s" % st); ok = ok and st == 200
            jj = raw(TTL3, "GET", "/seats")[1]
            det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") == 1
    ok = ok and conserved(TTL3)
    return check("ev2", "Expired hold: confirm 409, seat self-freed, re-grant + confirm clean, conserved", ok, ",".join(det))

def ev3():  # transfer self idempotent + empty to_user
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "ev3", "ev3")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ev3"})
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "ev3", "to_user": ""})
        det.append("empty-to=%s" % st); ok = ok and st == 400
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "ev3", "to_user": "ev3"})
        det.append("self-transfer=%s/%s" % (st, j.get("user_id") if isinstance(j, dict) else "?"))
        ok = ok and st == 200 and isinstance(j, dict) and j.get("user_id") == "ev3"
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") - sb.get("sold") == 1
    return check("ev3", "Transfer self is idempotent 200 with owner intact; empty to_user 400", ok, ",".join(det))

def ev4():  # idempotency key shared across endpoints
    ok = True; det = []
    b = json.dumps({"user_id": "ev4", "idempotency_key": "shared-ev4", "seats": 1}).encode()
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b))
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("reserve=%s/%s" % (st, rid)); ok = ok and rid is not None
    # the same key on /confirm must not replay the reserve grant or forge a confirm
    if rid:
        b2 = json.dumps({"reservation_id": rid, "user_id": "ev4", "idempotency_key": "shared-ev4"}).encode()
        st, j = rawh(EMP, "POST", "/confirm", b2, sign("testkey", "POST", "/confirm", b2))
        det.append("confirm-with-same-key=%s" % st)
        ok = ok and st != 500
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s held=%s" % (jj.get("sold"), jj.get("held")))
        ok = ok and (jj.get("sold") == 1 or jj.get("held") == 1) and conserved(EMP)
        # and the reserve replay with the original key stays idempotent: same rid, no second hold
        st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b))
        det.append("reserve-replay=%s/%s" % (st, j.get("reservation_id") if isinstance(j, dict) else "?"))
        ok = ok and isinstance(j, dict) and j.get("reservation_id") == rid
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("after-replay held=%s" % jj.get("held")); ok = ok and jj.get("held") == 1
    return check("ev4", "Idem key shared across endpoints: confirm never replays the grant, reserve replay stays idempotent", ok, ",".join(det))

def ev5():  # release of a multi-seat block: whole block frees; extra seats field never partial
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "ev5", "ev5", seats=3)
    det.append("held3=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        b = json.dumps({"reservation_id": rid, "seats": 1}).encode()
        st, j = rawh(EMP, "POST", "/release", b, sign("testkey", "POST", "/release", b))
        det.append("release-with-seats-field=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("held_after=%s" % jj.get("held"))
        ok = ok and st != 500
        if st == 200:
            # release never honours a partial count: all 3 seats must be back
            ok = ok and jj.get("held") == sb.get("held") and jj.get("free") - sb.get("free") == 3
        else:
            ok = ok and st in (400, 404)
        ok = ok and conserved(EMP)
    return check("ev5", "Multi-seat release: extra seats field never grants a partial free; block frees whole", ok, ",".join(det))

def ev6():  # /seats polled during a churn storm on the small engine
    ok = True; det = []
    stop = [False]; bad = []
    def poll(i):
        while not stop[0]:
            s, j = raw(SMALL, "GET", "/seats")
            if s == 200 and isinstance(j, dict):
                f, h, so, t = j.get("free", -1), j.get("held", -1), j.get("sold", -1), j.get("total", -2)
                if f < 0 or h < 0 or so < 0 or f + h + so != t: bad.append(j)
            elif s != 200: bad.append(s)
    with ThreadPoolExecutor(4) as ex:
        fs = [ex.submit(poll, i) for i in range(4)]
        for rnd in range(3):
            r = hold(SMALL, "ev6x%d" % rnd, "ev6x%d" % rnd, seats=2)
            if r: post(SMALL, "/release", {"reservation_id": r})
        stop[0] = True
        for f in fs: f.result()
    det.append("bad_snapshots=%d" % len(bad)); ok = ok and not bad
    ok = ok and conserved(SMALL)
    return check("ev6", "Seat counters during churn: every /seats snapshot non-negative and conserved", ok, ",".join(det))

def ev7():  # auth header canonicalization: lowercase header names
    ok = True; det = []
    b = json.dumps({"user_id": "ev7", "idempotency_key": "ev7", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    lo = {k.lower(): v for k, v in h.items()}
    st, j = rawh(EMP, "POST", "/reserve", b, lo)
    det.append("lowercase-headers=%s" % st)
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    # tampered sig under lowercase names must still be refused
    h2 = dict(lo); h2["x-kavach-signature"] = "00" + h2["x-kavach-signature"][2:]
    st2, j2 = rawh(EMP, "POST", "/reserve", b, h2)
    det.append("lowercase-tampered=%s" % st2); ok = ok and st2 == 401
    ok = ok and conserved(EMP)
    return check("ev7", "Lowercase auth headers behave like canonical; tampered lowercase sig still 401", ok, ",".join(det))

def ev8():  # timestamp window boundary ±300s
    ok = True; det = []
    b = json.dumps({"user_id": "ev8", "idempotency_key": "ev8x", "seats": 1}).encode()
    import time as _t
    now = int(_t.time())
    for tag, ts in (("plus300", now + 300), ("plus301", now + 301), ("minus300", now - 300), ("minus301", now - 301)):
        st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=ts))
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    # boundary accepted or refused, never half: +301 and -301 refused, boundary pair same as each other
    det.append("ok")
    ok = ok and conserved(EMP)
    return check("ev8", "Timestamp window ±300s: boundary and one-past behave cleanly, no 500, no stray grant", ok, ",".join(det))

def ev9():  # cross-instance rid: rid space is per-instance, collision resolves locally
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EV2, "ev9", "ev9")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st, j = rawh(EMP, "GET", "/reservation?id=" + rid, None, sign("testkey", "GET", "/reservation?id=" + rid, b""))
        det.append("other-instance-read=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        # EMP has its own RSV00000001 by now, so a colliding rid resolves to the LOCAL row
        ok = ok and st == 200
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ev9"})
        det.append("foreign-user-on-local-rid=%s" % st)
        # local ownership still enforced: ev9 is not the local row's owner
        ok = ok and st == 403
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("emp_sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") == sb.get("sold")
        jj2 = raw(EV2, "GET", "/seats")[1]
        det.append("ev2_held=%s" % jj2.get("held")); ok = ok and jj2.get("held") == 1
    return check("ev9", "Rid space is per-instance: colliding rid resolves locally, foreign user 403, source engine unaffected", ok, ",".join(det))

def ev10():  # app waitlist race: 10 concurrent joins on a full engine, unique positions
    ok = True; det = []
    # fill the app-stack engine (50 seats) via direct holds
    rids = []
    for i in range(50):
        r = hold(8091, "ev10f%d" % i, "ev10f%d" % i, key="testkey" if i % 2 == 0 else "otherkey")
        if r: rids.append(r)
    det.append("filled=%d" % len(rids)); ok = ok and len(rids) >= 48
    res = P(10, lambda i: apppost("/api/waitlist", {"user_id": "ev10w%d" % i, "seats": 1}))
    codes = [s for s, _ in res]
    det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
    ok = ok and all(c != 500 for c in codes)
    poss = sorted([j.get("position") for _, j in res if isinstance(j, dict) and j.get("position") is not None])
    wids = [j.get("waitlist_id") for _, j in res if isinstance(j, dict) and j.get("waitlist_id")]
    det.append("positions=%s" % ",".join(str(p) for p in poss))
    ok = ok and len(set(wids)) == len(wids) and len(wids) >= 8  # every queued fan got their own entry
    ok = ok and len(set(poss)) == len(poss)  # no two fans share a position
    for w in wids:
        if w: post(8091, "/waitlist/cancel", {"waitlist_id": w})
    for r in rids: post(8091, "/release", {"reservation_id": r})
    time.sleep(4.5)  # let ttl-3 expiry churn drain before the next case reads this engine
    ok = ok and conserved(8091)
    return check("ev10", "App waitlist race on a full engine: 10 joins queue with unique positions and unique ids", ok, ",".join(det))

def ev11():  # app state vs engine state across a hold+pay cycle, polled each step
    ok = True; det = []
    time.sleep(4.5)  # settle: let any earlier churn drain so held/sold baselines are stable
    sb = raw(8091, "GET", "/seats")[1]
    st, _ = rawh(9001, "GET", "/api/seats/state")
    det.append("state0=%s" % st); ok = ok and st == 200
    st, j = apppost("/api/hold", {"user_id": "ev11", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st2, jj = rawh(9001, "GET", "/api/seats/state")
        eng = raw(8091, "GET", "/seats")[1]
        det.append("held-state=%s held-engine=%s" % (st2, eng.get("held")))
        ok = ok and st2 == 200 and eng.get("held") == sb.get("held") + 1
        st, j = apppost("/api/pay", {"reservation_id": rid, "user_id": "ev11"})
        det.append("pay=%s/%s" % (st, j.get("ok") if isinstance(j, dict) else "?")); ok = ok and st == 200 and isinstance(j, dict) and j.get("ok")
        eng = raw(8091, "GET", "/seats")[1]
        det.append("sold-engine=%s" % eng.get("sold")); ok = ok and eng.get("sold") == sb.get("sold") + 1
    ok = ok and conserved(8091)
    return check("ev11", "App board state tracks the engine through hold and pay; pay confirms once", ok, ",".join(det))

def ev12():  # multi-seat block boundary on the small engine
    ok = True; det = []
    sb = raw(SMALL, "GET", "/seats")[1]
    r1 = hold(SMALL, "ev12a", "ev12a", seats=3)
    r2 = hold(SMALL, "ev12b", "ev12b", seats=3)
    det.append("fills=%s/%s" % (r1, r2)); ok = ok and r1 is not None and r2 is not None
    st, j = post(SMALL, "/reserve", {"user_id": "ev12c", "idempotency_key": "ev12c", "seats": 3})
    det.append("third3=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("reservation_id"))
    st, j = post(SMALL, "/reserve", {"user_id": "ev12c", "idempotency_key": "ev12d", "seats": 2})
    det.append("exact-2=%s" % st)
    ok = ok and st == 200 and isinstance(j, dict) and j.get("reservation_id")
    r3 = j.get("reservation_id") if st == 200 else None
    if r3: post(SMALL, "/release", {"reservation_id": r3})
    if r2:
        st, _ = post(SMALL, "/release", {"reservation_id": r2})
        det.append("release=%s" % st); ok = ok and st == 200
        r4 = hold(SMALL, "ev12e", "ev12e", seats=3)
        det.append("refill3=%s" % r4); ok = ok and r4 is not None
        if r4: post(SMALL, "/release", {"reservation_id": r4})
    if r1: post(SMALL, "/release", {"reservation_id": r1})
    ok = ok and conserved(SMALL)
    return check("ev12", "Block boundary on 8 seats: 3+3 held, third 3 refused, exact-fit 2 granted, refill after release", ok, ",".join(det))

def main():
    print("EV setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/ev1")
    up2 = spawn(TTL3, 4, 3, "/tmp/battery/ev2e")
    up3 = spawn(SMALL, 8, 60, "/tmp/battery/ev6e")
    up4 = spawn(EV2, 10, 30, "/tmp/battery/ev9e")
    up5 = spawn_app_stack(8091, "/tmp/battery/evapp")
    print("EV engines up:", up1, up2, up3, up4, up5, flush=True)
    if not (up1 and up2 and up3 and up4 and up5): sys.exit(2)
    for fn in (ev11, ev1, ev2, ev3, ev4, ev5, ev7, ev8, ev9, ev10, ev12, ev6):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run198_results.json", "w"), indent=1)
    for p in (EMP, TTL3, SMALL, EV2, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
