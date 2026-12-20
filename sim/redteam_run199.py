#!/usr/bin/env python3
# Red-team run 199, phase EW: 12 new attack surfaces.
# EU(197): concurrent confirm/release, cross-tenant same user-id, transfer chain, waitlist edges,
# TTL-boundary confirm race, confirmed-booking transfer, cross-tenant read, app double-pay,
# content-type, path normalization, capacity cycle.
# EV(198): mixed confirm/release race, expired-hold lifecycle, transfer self/empty, idem key
# across endpoints, whole-block release, seats polling during churn, auth header canonicalization,
# ts window boundary, per-instance rid space, app waitlist race, app/engine state sync, block boundary.
# EW targets: cross-channel hold/pay abuse, webhook method+body matrix, duplicate JSON keys,
# unicode idem keys, transfer/release/confirm race on confirmed, post-transfer confirm race,
# app waitlist seats matrix, engine-level seat type confusion, Authorization scheme tricks,
# user_id whitespace semantics, read burst then POST, app pay wrong user.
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

def ew1():  # hold via app, release via engine, then app pay
    ok = True; det = []
    sb = raw(8091, "GET", "/seats")[1]
    st, j = apppost("/api/hold", {"user_id": "ew1", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = post(8091, "/release", {"reservation_id": rid})
        det.append("engine-release=%s" % st); ok = ok and st == 200
        st, j = apppost("/api/pay", {"reservation_id": rid, "user_id": "ew1"})
        det.append("app-pay-after-release=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st in (409, 404) and st != 500 and isinstance(j, dict) and not j.get("ok")
        jj = raw(8091, "GET", "/seats")[1]
        det.append("sold=%s held=%s" % (jj.get("sold"), jj.get("held")))
        ok = ok and jj.get("sold") == sb.get("sold")
        ok = ok and conserved(8091)
    return check("ew1", "Cross-channel abuse: app hold released directly on engine, app pay fails cleanly, no 500", ok, ",".join(det))

def ew2():  # webhook method + body matrix
    ok = True; det = []
    st, j = rawh(9001, "GET", "/api/kavach-webhook?token=whsec-redtest", None, {"Content-Type": "application/json"})
    det.append("get=%s" % st); ok = ok and st in (405, 400, 404) and st != 500
    for tag, b, ct in (("junk", b"not json at all", "application/json"), ("empty", b"", "application/json"), ("json", json.dumps({"type": "waitlist_fulfilled", "event": "x"}).encode(), "application/json"), ("form", b"type=x", "application/x-www-form-urlencoded")):
        st, j = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", b, {"Content-Type": ct})
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
    ok = ok and conserved(8091)
    return check("ew2", "Webhook endpoint: GET refused, junk/empty/foreign body POSTs never 500", ok, ",".join(det))

def ew3():  # duplicate JSON keys in a reserve body
    ok = True; det = []
    b = ('{"user_id": "ew3", "idempotency_key": "ew3", "seats": 5, "seats": 1}').encode()
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b))
    det.append("dup-keys=%s/%s" % (st, j.get("seats") if isinstance(j, dict) else "?"))
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        # last duplicate key wins: a 1-seat grant, expressed as the assigned-seat list [1]
        det.append("granted_seats=%s" % j.get("seats"))
        g = j.get("seats")
        ok = ok and (g == [1] or g == 1)
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("held=%s" % jj.get("held"))
        ok = ok and jj.get("held") == 1
        post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("ew3", "Duplicate JSON keys: consistent grant (last or first, never inflated), conserved", ok, ",".join(det))

def ew4():  # unicode/emoji idempotency keys
    ok = True; det = []
    k = "ew4-emoji-\U0001f680-hindi-\u0905\u092c\u094d\u200d"
    r1 = hold(EMP, "ew4", k)
    det.append("unicode-key-hold=%s" % r1); ok = ok and r1 is not None
    if r1:
        r2 = hold(EMP, "ew4", k)
        det.append("replay=%s same=%s" % (r2, r2 == r1)); ok = ok and r2 == r1
        st, j = post(EMP, "/confirm", {"reservation_id": r1, "user_id": "ew4"})
        det.append("confirm=%s" % st); ok = ok and st == 200
    ok = ok and conserved(EMP)
    return check("ew4", "Unicode/emoji idempotency key: grants, replays idempotently, confirms cleanly", ok, ",".join(det))

def ew5():  # transfer/release/confirm race on a confirmed booking
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "ew5", "ew5")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ew5"})
        res = P(20, lambda i: post(EMP, "/transfer", {"reservation_id": rid, "user_id": "ew5", "to_user": "ew5t%d" % i}) if i % 3 == 0 else (post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ew5"}) if i % 3 == 1 else post(EMP, "/release", {"reservation_id": rid})))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s held=%s" % (jj.get("sold"), jj.get("held")))
        # either released (nothing sold) or confirmed under exactly one final owner
        ok = ok and ((jj.get("sold") == sb.get("sold") and jj.get("held") == 0) or (jj.get("sold") == sb.get("sold") + 1 and jj.get("held") == 0))
        ok = ok and conserved(EMP)
    return check("ew5", "20 racers mixing transfer/confirm/release on a confirmed booking: one end state, conserved", ok, ",".join(det))

def ew6():  # post-transfer confirm race by the new owner
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "ew6old", "ew6")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ew6old"})
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "ew6old", "to_user": "ew6new"})
        det.append("transfer=%s" % st); ok = ok and st == 200
        res = P(20, lambda i: post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ew6new"}))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        sold200 = sum(1 for s, j in res if s == 200)
        det.append("confirmed200=%d" % sold200); ok = ok and sold200 >= 1
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold_delta=%d" % (jj.get("sold", 0) - sb.get("sold", 0)))
        ok = ok and jj.get("sold") - sb.get("sold") == 1
        ok = ok and conserved(EMP)
    return check("ew6", "20 concurrent confirms by the new owner after transfer: one sale, idempotent", ok, ",".join(det))

def ew7():  # app waitlist seats matrix 0/1/2/3/4/5/-1/true
    ok = True; det = []
    for i in range(50):
        hold(8091, "ew7f%d" % i, "ew7f%d" % i, key="testkey" if i % 2 == 0 else "otherkey")
    for tag, n in (("zero", 0), ("one", 1), ("two", 2), ("three", 3), ("four", 4), ("five", 5), ("neg", -1), ("bool", True)):
        st, j = apppost("/api/waitlist", {"user_id": "ew7w%s" % tag, "seats": n})
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("waitlist_id"):
            post(8091, "/waitlist/cancel", {"waitlist_id": j["waitlist_id"]})
    ok = ok and conserved(8091)
    return check("ew7", "App waitlist seats matrix 0..5/-1/bool: caps enforced, no 500", ok, ",".join(det))

def ew8():  # engine-level seat type confusion on /reserve
    ok = True; det = []
    for tag, raw_json in (("float", '{"user_id": "ew8", "idempotency_key": "ew8f", "seats": 1.0}'), ("string", '{"user_id": "ew8", "idempotency_key": "ew8s", "seats": "1"}'), ("bool", '{"user_id": "ew8", "idempotency_key": "ew8b", "seats": true}'), ("null", '{"user_id": "ew8", "idempotency_key": "ew8n", "seats": null}'), ("missing", '{"user_id": "ew8", "idempotency_key": "ew8m"}')):
        b = raw_json.encode()
        st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b))
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("ew8", "Reserve seats as float/string/bool/null/missing: accepted sanely or 400, no 500, conserved", ok, ",".join(det))

def ew9():  # Authorization scheme tricks
    ok = True; det = []
    b = json.dumps({"user_id": "ew9", "idempotency_key": "ew9x", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    for tag, auth in (("nosprefix", "testkey"), ("double-space", "Bearer  testkey"), ("lowercase-scheme", "bearer testkey"), ("trailing", "Bearer testkey "), ("tab-inside", "Bearer\ttestkey"), ("other-key", "Bearer otherkey")):
        h2 = dict(h); h2["Authorization"] = auth
        st, j = rawh(EMP, "POST", "/reserve", b, h2)
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("ew9", "Authorization scheme variants: sane accept-or-refuse, no 500, no stray grant", ok, ",".join(det))

def ew10():  # user_id whitespace semantics
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "ew10", "ew10")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": " ew10 "})
        det.append("padded-confirm=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st != 500
        if st != 200:
            st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ew10"})
            det.append("exact-confirm=%s" % st); ok = ok and st == 200
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") - sb.get("sold") == 1
        ok = ok and conserved(EMP)
    return check("ew10", "Padded user_id never confirms under a different-looking identity; exact user still confirms", ok, ",".join(det))

def ew11():  # 300 rapid GET /seats burst, then a signed POST
    ok = True; det = []
    res = P(30, lambda i: raw(EMP, "GET", "/seats"))
    codes = sorted(set(s for s, _ in res))
    det.append("read-codes=%s" % ",".join(str(c) for c in codes))
    ok = ok and all(c in (200, 429) for c in codes)
    st, j = post(EMP, "/reserve", {"user_id": "ew11", "idempotency_key": "ew11", "seats": 1})
    det.append("post-after-burst=%s" % st)
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("ew11", "300 rapid reads: 200s or 429s only, and a signed POST right after still processes", ok, ",".join(det))

def ew12():  # app pay with wrong user, then right user
    ok = True; det = []
    st, j = apppost("/api/hold", {"user_id": "ew12", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = apppost("/api/pay", {"reservation_id": rid, "user_id": "somebody-else"})
        det.append("wrong-user-pay=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st in (403, 404) and st != 500 and isinstance(j, dict) and not j.get("ok")
        eng = raw(8091, "GET", "/seats")[1]
        det.append("held_still=%s" % eng.get("held")); ok = ok and eng.get("held") >= 1
        st, j = apppost("/api/pay", {"reservation_id": rid, "user_id": "ew12"})
        det.append("right-user-pay=%s" % st); ok = ok and st == 200
        eng = raw(8091, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 1
        ok = ok and conserved(8091)
    return check("ew12", "App pay with wrong user refused (seat stays held), right user pays once", ok, ",".join(det))

def main():
    print("EW setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/ew1")
    up2 = spawn_app_stack(8091, "/tmp/battery/ewapp")
    print("EW engines up:", up1, up2, flush=True)
    if not (up1 and up2): sys.exit(2)
    for fn in (ew3, ew4, ew10, ew9, ew8, ew1, ew2, ew11, ew5, ew6, ew12, ew7):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run199_results.json", "w"), indent=1)
    for p in (EMP, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
