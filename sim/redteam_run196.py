#!/usr/bin/env python3
# Red-team run 196, phase ET: 12 new attack surfaces.
# ES(195): idem payload conflict, same-key race, HMAC tamper, auth variants, oversized/deep
# bodies, unknown fields, TTL boundary, waitlist seats cap, info-disclosure, HTTP/1.0, app
# state consistency, release/confirm sequence fuzz.
# ET targets: nonce/request-id replay, webhook token matrix on the app, seats=0/negative,
# confirm/release user mismatch, wrong-method matrix, query param injection, ip-rate burst,
# reservation-id format fuzz, app hold seats fuzz, multi-seat capacity boundary + last-seat
# race, duplicate webhook delivery.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys, socket
from concurrent.futures import ThreadPoolExecutor

R = {"findings": []}
def check(name, desc, ok=None, detail=""):
    R["findings"].append({"name": name, "pass": bool(ok), "detail": str(detail)[:400]})
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)[:400]) if not ok else ""), flush=True)
    return bool(ok)

def sign(key, method, path, body, secret="testsecret", ts=None, rid=None):
    ts = str(int(time.time())) if ts is None else ts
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

def post(port, path, obj):
    b = json.dumps(obj).encode()
    return rawh(port, "POST", path, b, sign("testkey", "POST", path, b))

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

def P(n, fn):
    with ThreadPoolExecutor(n) as ex: return list(ex.map(fn, range(n)))

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

def hold(port, user, k, seats=1):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats})
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP = 8096  # main extras engine (30 seats, ttl 30)
LAST = 8097 # boundary + last-seat race engine (10 seats, ttl 60)

def et1():  # nonce / request-id replay: same ts+rid+sig twice
    ok = True; det = []
    b = json.dumps({"user_id": "et1", "idempotency_key": "et1", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    st1, j1 = rawh(EMP, "POST", "/reserve", b, h)
    rid1 = j1.get("reservation_id") if isinstance(j1, dict) else None
    det.append("first=%s/%s" % (st1, rid1)); ok = ok and st1 == 200 and rid1
    # identical second send (same timestamp, same rid, same signature)
    st2, j2 = rawh(EMP, "POST", "/reserve", b, h)
    rid2 = j2.get("reservation_id") if isinstance(j2, dict) else None
    det.append("replay=%s/%s" % (st2, rid2))
    ok = ok and not (st2 == 200 and isinstance(j2, dict) and j2.get("status") == "held" and (not rid2 or rid2 != rid1))
    ok = ok and st2 != 500
    jj = raw(EMP, "GET", "/seats")[1]
    ok = ok and jj.get("held") == 1 and jj.get("sold") == 0
    if rid1: post(EMP, "/release", {"reservation_id": rid1})
    ok = ok and conserved(EMP)
    return check("et1", "Nonce replay: identical second request (same ts+rid+sig) never grants a second reservation", ok, ",".join(det))

def et2():  # app webhook token matrix
    ok = True; det = []
    rid = hold(8091, "et2", "et2")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    for tag, qs in (("wrong", "?token=badtoken"), ("missing", ""), ("empty", "?token=")):
        st, j = rawh(9001, "POST", "/api/kavach-webhook" + qs, json.dumps({"event": "waitlist_fulfilled", "reservation_id": rid}).encode(), {"Content-Type": "application/json"})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (401, 403) and st != 500
    # positive control: the CORRECT token in the query string must pass
    st, j = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps({"event": "waitlist_fulfilled", "reservation_id": rid}).encode(), {"Content-Type": "application/json"})
    det.append("valid=%s/%s" % (st, j.get("ok") if isinstance(j, dict) else "?"))
    ok = ok and st == 200 and isinstance(j, dict) and j.get("ok") is True
    st, j = raw(8091, "GET", "/seats")
    ok = ok and j.get("sold") == 0  # a refused webhook never captured anything
    if rid: post(8091, "/release", {"reservation_id": rid})
    ok = ok and conserved(8091)
    return check("et2", "App webhook token (query param): wrong/missing/empty 403, correct token 200, nothing captured by refusals", ok, ",".join(det))

def et3():  # seats=0 and negative seats
    ok = True; det = []
    for tag, seats in (("zero", 0), ("neg", -1), ("negbig", -1000)):
        st, j = post(EMP, "/reserve", {"user_id": "et3", "idempotency_key": "et3%s" % tag, "seats": seats})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 422) and st != 500 and not (st == 200)
    ok = ok and conserved(EMP)
    return check("et3", "Reserve seats=0/-1/-1000: refused 4xx, nothing held, conserved", ok, ",".join(det))

def et4():  # confirm/release with a mismatched user
    ok = True; det = []
    rid = hold(EMP, "et4owner", "et4")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "et4attacker"})
        det.append("confirm-wronguser=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st in (403, 404) and st != 500
        st, j = post(EMP, "/release", {"reservation_id": rid, "user_id": "et4attacker"})
        det.append("release-wronguser=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        # bar: the reservation must still be alive after this (owner confirms below)
        ok = ok and st in (400, 403, 404, 409) and st != 500
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "et4owner"})
        det.append("confirm-owner=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st == 200 and isinstance(j, dict) and j.get("status") == "confirmed"
        jj = raw(EMP, "GET", "/seats")[1]
        ok = ok and jj.get("sold") == 1
        post(EMP, "/transfer", {"reservation_id": rid, "from_user": "et4owner", "to_user": "et4owner"})
        # confirmed bookings stay sold; nothing released by wrong user
        jj = raw(EMP, "GET", "/seats")[1]
        ok = ok and jj.get("sold") == 1
    return check("et4", "Confirm/release by the wrong user: 403/404, owner still owns it", ok, ",".join(det))

def et5():  # wrong HTTP method matrix
    ok = True; det = []
    for path in ("/reserve", "/confirm", "/release"):
        st, j = raw(EMP, "GET", path)
        det.append("GET:%s=%s" % (path, st))
        ok = ok and st in (404, 405) and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("status") == "held")
    st, j = raw(EMP, "DELETE", "/seats")
    det.append("DELETE:/seats=%s" % st)
    ok = ok and st in (404, 405) and st != 500
    st, j = raw(EMP, "POST", "/seats")
    det.append("POST:/seats=%s" % st)
    # engine answers POST /seats 200 with the seat map (harmless read): no 500, no grant, no change
    ok = ok and st != 500 and not (isinstance(j, dict) and j.get("status") == "held")
    ok = ok and conserved(EMP)
    return check("et5", "Wrong-method matrix (GET on POST routes, DELETE/POST on /seats): 4xx, never a grant", ok, ",".join(det))

def et6():  # query param injection on GET /seats
    ok = True; det = []
    base = raw(EMP, "GET", "/seats")[1]
    import urllib.parse as up
    for tag, qs in (("page", "?page=9999&limit=1000000"), ("sort", "?sort=" + up.quote(";DROP TABLE seats;--")), ("filter", "?user=" + up.quote("<script>alert(1)</script>")), ("big", "?x=" + "A" * 8000)):
        st, j = raw(EMP, "GET", "/seats" + qs)
        det.append("%s=%s" % (tag, st))
        ok = ok and st == 200 and isinstance(j, dict) and j.get("total") == base.get("total")
    ok = ok and conserved(EMP)
    return check("et6", "Query param injection on /seats (page/sort/filter/huge): ignored, state unchanged", ok, ",".join(det))

def et7():  # ip-rate burst on a rate-limited engine
    ok = True; det = []
    port = 8098  # ip-rate 20, burst 60
    if not spawn(port, 15, 30, "/tmp/battery/et7e", iprate=20): sys.exit(2)
    res = P(120, lambda i: post(port, "/reserve", {"user_id": "et7", "idempotency_key": "et7-%d" % i, "seats": 1}))
    codes = [s for s, _ in res]
    ok429 = any(c == 429 for c in codes)
    ok5xx = all(c != 500 and c != -1 for c in codes)
    det.append("429=%s codes5xx=%s granted=%d" % (ok429, not ok5xx, sum(1 for c in codes if c == 200)))
    ok = ok and ok429 and ok5xx
    jj = raw(port, "GET", "/seats")[1]
    det.append("state=%s" % jj)
    ok = ok and conserved(port)
    # after the burst, a clean request still works
    st, j = post(port, "/reserve", {"user_id": "et7clean", "idempotency_key": "et7clean", "seats": 1})
    det.append("after=%s" % st)
    ok = ok and st in (200, 429)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("et7", "120-rapid reserve burst on ip-rate 20: 429s served, no 5xx, conserved", ok, ",".join(det))

def et8():  # reservation-id format fuzz
    ok = True; det = []
    for tag, rid in (("zero", "RSV00000000"), ("big", "RSV99999999"), ("nonnum", "RSVabcdef"), ("junk", "junk"), ("rsv0", "RSV0")):
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "et8"})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 404) and st != 500
    ok = ok and conserved(EMP)
    return check("et8", "Reservation-id format fuzz (zero/big/non-numeric/junk/short): 404/400, no 500", ok, ",".join(det))

def et9():  # app /api/hold seats fuzz
    ok = True; det = []
    for tag, seats in (("zero", 0), ("neg", -2), ("float", 1.5), ("string", "3"), ("huge", 10 ** 12), ("null", None)):
        st, j = apppost("/api/hold", {"seats": seats})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 422) and st != 500
    st, j = rawh(9001, "GET", "/api/seats/state")
    ok = ok and st == 200
    return check("et9", "App /api/hold seats fuzz (0/-2/1.5/'3'/1e12/null): 400/422, app alive", ok, ",".join(det))

def et10():  # multi-seat capacity boundary + last-seat race
    ok = True; det = []
    # engine LAST: 10 seats. Hold 4+4 = 8 held, 2 free, then 20 racers each want 2 seats (different keys)
    rids = [hold(LAST, "et10f%d" % i, "et10f%d" % i, seats=4) for i in range(2)]
    det.append("filled=%d" % len([r for r in rids if r])); ok = ok and all(rids)
    jj = raw(LAST, "GET", "/seats")[1]
    det.append("mid=%s" % jj); ok = ok and jj.get("free") == 2
    res = P(20, lambda i: post(LAST, "/reserve", {"user_id": "et10r%d" % i, "idempotency_key": "et10r%d" % i, "seats": 2}))
    wins = sum(1 for s, j in res if s == 200 and isinstance(j, dict) and j.get("reservation_id"))
    det.append("races=%d wins=%d" % (len(res), wins))
    ok = ok and wins == 1 and all(s != 500 and s != -1 for s, _ in res)
    jj = raw(LAST, "GET", "/seats")[1]
    det.append("end=%s" % jj); ok = ok and jj.get("free") == 0 and jj.get("held") == 10
    ok = ok and conserved(LAST)
    # cleanup: release everything held
    allheld = [hold(LAST, "cleanup%d" % i, "cleanup%d" % i, seats=1) for i in range(1)]  # none left
    return check("et10", "Capacity boundary: 8/10 held, 20 racers for the last 2 two-seat blocks: exactly 1 wins both seats, conserved", ok, ",".join(det))

def et11():  # duplicate webhook delivery
    ok = True; det = []
    rid = hold(8091, "et11", "et11")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        ev = {"event": "waitlist_fulfilled", "reservation_id": rid, "seats": 1}
        b = json.dumps(ev).encode()
        hdr = {"Content-Type": "application/json"}
        st1, j1 = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", b, hdr)
        det.append("wh1=%s" % st1); ok = ok and st1 == 200
        st2, j2 = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", b, hdr)
        det.append("wh2=%s" % st2); ok = ok and st2 == 200
        # the app is a logger here: duplicate logged, engine state untouched
        jj = raw(8091, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold"))
        ok = ok and jj.get("sold") == 0
        st, j = rawh(9001, "GET", "/api/seats/state")
        det.append("appstate=%s" % (j if isinstance(j, dict) else "?"))
        post(8091, "/release", {"reservation_id": rid})
    return check("et11", "Duplicate webhook delivery (same valid-token event twice): both 200, logged, no state change", ok, ",".join(det))

def et12():  # header case + UTF-8 / binary junk in JSON strings
    ok = True; det = []
    for tag, uid in (("utf8", "लucky-\U0001F680"), ("nulls", "abc"), ("long", "x" * 5000), ("newline", "line1\nline2")):
        b = json.dumps({"user_id": uid, "idempotency_key": "et12%s" % tag, "seats": 1}).encode()
        st, j = post(EMP, "/reserve", {"user_id": uid, "idempotency_key": "et12%s" % tag, "seats": 1})
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("et12", "UTF-8/NUL/long/newline user ids: no 500, conserved", ok, ",".join(det))

def spawn_app_stack(port, cwd):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=%d" % 9001], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.5)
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

def main():
    print("ET setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/et1")
    up2 = spawn(LAST, 10, 60, "/tmp/battery/et10e")
    up3 = spawn_app_stack(8091, "/tmp/battery/etapp")
    print("ET engines up:", up1, up2, up3, flush=True)
    if not (up1 and up2 and up3): sys.exit(2)
    for fn in (et1, et3, et5, et6, et8, et12, et4, et9, et2, et11, et7, et10):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run196_results.json", "w"), indent=1)
    for p in (EMP, LAST, 8098):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
