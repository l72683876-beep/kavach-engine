#!/usr/bin/env python3
# Red-team run 197, phase EU: 12 new attack surfaces.
# ET(196): nonce replay, webhook token matrix + dup delivery, seats 0/neg, user mismatch,
# method matrix, query injection, ip-rate burst, rid format fuzz, app hold fuzz, capacity
# boundary last-seat race, utf8/binary user ids.
# EU targets: concurrent confirm of one reservation, concurrent release of one reservation,
# same user-id across tenants, transfer chain lockout, waitlist availability/cancel edges,
# TTL-boundary confirm race, transfer of a confirmed reservation, cross-tenant read
# isolation, app double-pay race, Content-Type handling, path normalization, capacity cycle.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys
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
TTL3 = 8097  # ttl 3 for the expiry-boundary race
SMALL = 8098 # 8 seats for the capacity cycle

def eu1():  # 20 concurrent confirms of the same owned reservation
    ok = True; det = []
    rid = hold(EMP, "eu1", "eu1")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        res = P(20, lambda i: post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu1"}))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        # idempotent: every confirm either 200-confirmed or a consistent 4xx echo, never a double sale
        ok = ok and all(c != 500 and c != -1 for c in codes)
        sold = sum(1 for s, j in res if s == 200 and isinstance(j, dict) and j.get("status") == "confirmed")
        det.append("confirmed200=%d" % sold)
        ok = ok and sold >= 1
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") == 1
        ok = ok and conserved(EMP)
    return check("eu1", "20 concurrent confirms of one reservation: idempotent, exactly one sale", ok, ",".join(det))

def eu2():  # 20 concurrent releases of the same held reservation
    ok = True; det = []
    before = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "eu2", "eu2")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        res = P(20, lambda i: post(EMP, "/release", {"reservation_id": rid}))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        jj = raw(EMP, "GET", "/seats")[1]
        # the seat freed exactly once: held back to the pre-case level
        det.append("held_before=%s held_after=%s" % (before.get("held"), jj.get("held")))
        ok = ok and jj.get("held") == before.get("held") and jj.get("sold") == before.get("sold")
        ok = ok and conserved(EMP)
    return check("eu2", "20 concurrent releases of one reservation: seat freed exactly once, conserved", ok, ",".join(det))

def eu3():  # same user-id across two tenants
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    r1 = hold(EMP, "eu3", "eu3t1", key="testkey")
    r2 = hold(EMP, "eu3", "eu3t2", key="otherkey")
    det.append("t1=%s t2=%s" % (r1, r2)); ok = ok and r1 is not None and r2 is not None and r1 != r2
    if r1 and r2:
        # tenant2 confirming tenant1's reservation: refused
        st, j = rawh(EMP, "POST", "/confirm", json.dumps({"reservation_id": r1, "user_id": "eu3"}).encode(), sign("otherkey", "POST", "/confirm", json.dumps({"reservation_id": r1, "user_id": "eu3"}).encode()))
        det.append("t2-confirm-t1rid=%s" % st); ok = ok and st in (403, 404) and st != 500
        st, j = post(EMP, "/confirm", {"reservation_id": r1, "user_id": "eu3"})
        det.append("t1-confirm=%s" % st); ok = ok and st == 200
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") - sb.get("sold") == 1
    return check("eu3", "Same user-id in two tenants: independent reservations, cross-tenant confirm refused", ok, ",".join(det))

def eu4():  # transfer chain A->B->C on a confirmed booking, old owners locked out
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "eu4A", "eu4")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu4A"})
        det.append("A-confirm=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "eu4A", "to_user": "eu4B"})
        det.append("A->B=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu4A"})
        det.append("A-confirm-after=%s" % st); ok = ok and st in (403, 404, 409) and st != 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "eu4B", "to_user": "eu4C"})
        det.append("B->C=%s" % st); ok = ok and st == 200
        for old in ("eu4A", "eu4B"):
            st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": old})
            det.append("%s-confirm=%s" % (old, st)); ok = ok and st != 200 and st != 500
            st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": old, "to_user": "eu4x"})
            det.append("%s-transfer=%s" % (old, st)); ok = ok and st != 200 and st != 500
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu4C"})
        det.append("C-confirm=%s" % st); ok = ok and st == 200
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") - sb.get("sold") == 1
    return check("eu4", "Transfer chain A->B->C on confirmed booking: A and B locked out, C owns, one sale", ok, ",".join(det))

def eu5():  # waitlist availability and cancel edges
    ok = True; det = []
    # a seat is free: joining must be refused (seats_available)
    st, j = post(EMP, "/waitlist", {"user_id": "eu5", "idempotency_key": "eu5a", "seats": 1})
    det.append("free-join=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st == 409
    # fill the engine, then joins queue
    rids = [hold(EMP, "eu5f%d" % i, "eu5f%d" % i) for i in range(30)]
    nf = len([r for r in rids if r])
    det.append("filled=%d" % nf); ok = ok and nf >= 20
    st, j = post(EMP, "/waitlist", {"user_id": "eu5w1", "idempotency_key": "eu5w1", "seats": 1})
    wid = j.get("waitlist_id") if isinstance(j, dict) else None
    det.append("queued=%s/%s" % (st, wid)); ok = ok and st == 200
    st, j = post(EMP, "/waitlist", {"user_id": "eu5w1", "idempotency_key": "eu5w1", "seats": 1})
    det.append("rejoin-same-key=%s" % st); ok = ok and st != 500
    if wid:
        st, j = post(EMP, "/waitlist/cancel", {"waitlist_id": wid})
        det.append("cancel=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st == 200
        st, j = post(EMP, "/waitlist/cancel", {"waitlist_id": wid})
        det.append("cancel-again=%s" % st); ok = ok and st != 500
        st, j = rawh(EMP, "GET", "/waitlist?user_id=eu5w1", None, sign("testkey", "GET", "/waitlist?user_id=eu5w1", b""))
        ent = j.get("entries") if isinstance(j, dict) else j
        det.append("list-after-cancel=%s entries=%s" % (st, len(ent) if isinstance(ent, list) else str(ent)[:80]))
        ok = ok and isinstance(ent, list) and len(ent) == 0
    for r in rids:
        if r: post(EMP, "/release", {"reservation_id": r})
    ok = ok and conserved(EMP)
    return check("eu5", "Waitlist: free-join 409, queue when full, same-key rejoin handled, cancel idempotent-safe, list empty after cancel", ok, ",".join(det))

def eu6():  # TTL-boundary confirm race on a ttl-3 engine
    ok = True; det = []
    rid = hold(TTL3, "eu6", "eu6")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        time.sleep(2.6)  # just inside a 3s TTL, then a burst of confirms lands around expiry
        res = P(20, lambda i: post(TTL3, "/confirm", {"reservation_id": rid, "user_id": "eu6"}))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        ok = ok and (all(c == 200 for c in codes) or all(c != 200 for c in codes))
        jj = raw(TTL3, "GET", "/seats")[1]
        det.append("sold=%s free=%s" % (jj.get("sold"), jj.get("free")))
        ok = ok and (jj.get("sold") == 1 or jj.get("sold") == 0 and jj.get("held") == 0)
        ok = ok and conserved(TTL3)
    return check("eu6", "TTL-boundary confirm race (20 confirms at ~2.6s of 3s): one consistent outcome, no half-state", ok, ",".join(det))

def eu7():  # transfer of a confirmed reservation + transfer field fuzz
    ok = True; det = []
    sb = raw(EMP, "GET", "/seats")[1]
    rid = hold(EMP, "eu7", "eu7")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu7"})
        det.append("confirm=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "to_user": "eu7x"})
        det.append("transfer-nouser=%s" % st); ok = ok and st == 400
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "eu7wrong", "to_user": "eu7x"})
        det.append("transfer-wronguser=%s" % st); ok = ok and st == 403
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "eu7", "to_user": "eu7other"})
        det.append("transfer-confirmed=%s/%s" % (st, j.get("user_id") if isinstance(j, dict) else "?"))
        ok = ok and st == 200 and isinstance(j, dict) and j.get("user_id") == "eu7other"
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eu7"})
        det.append("old-confirm=%s" % st); ok = ok and st != 200 and st != 500
        jj = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % jj.get("sold")); ok = ok and jj.get("sold") - sb.get("sold") == 1
    return check("eu7", "Confirmed-booking transfer: owner field required, wrong owner 403, selfless reassign works, old owner locked out", ok, ",".join(det))

def eu8():  # cross-tenant READ isolation: GET /reservation of another tenant's rid
    ok = True; det = []
    r1 = hold(EMP, "eu8", "eu8t1", key="testkey")
    det.append("held=%s" % bool(r1)); ok = ok and r1 is not None
    if r1:
        st, j = rawh(EMP, "GET", "/reservation?id=" + r1, None, sign("otherkey", "GET", "/reservation?id=" + r1, b""))
        det.append("t2-read-t1rid=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st in (403, 404) and st != 200
        st, j = rawh(EMP, "GET", "/reservation?id=" + r1, None, sign("testkey", "GET", "/reservation?id=" + r1, b""))
        det.append("t1-read-own=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st == 200
        st, j = rawh(EMP, "GET", "/reservation", None, sign("testkey", "GET", "/reservation", b""))
        det.append("no-id=%s" % st); ok = ok and st in (400, 404) and st != 500
        post(EMP, "/release", {"reservation_id": r1})
    ok = ok and conserved(EMP)
    return check("eu8", "Cross-tenant READ: other tenant's /reservation lookup 403/404, own lookup 200", ok, ",".join(det))

def eu9():  # app double-pay race on one hold
    ok = True; det = []
    before = raw(8091, "GET", "/seats")[1]
    st, j = apppost("/api/hold", {"user_id": "eu9", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        res = P(20, lambda i: apppost("/api/pay", {"reservation_id": rid, "user_id": "eu9"}))
        codes = [s for s, _ in res]
        det.append("codes=%s" % ",".join(str(c) for c in sorted(set(codes))))
        ok = ok and all(c != 500 and c != -1 for c in codes)
        jj = raw(8091, "GET", "/seats")[1]
        det.append("sold_delta=%d" % (jj.get("sold", 0) - before.get("sold", 0)))
        ok = ok and jj.get("sold", 0) - before.get("sold", 0) == 1
        ok = ok and conserved(8091)
    return check("eu9", "App double-pay race (20 concurrent /api/pay on one hold): one sale, no 500", ok, ",".join(det))

def eu10():  # Content-Type handling on a validly signed POST
    ok = True; det = []
    b = json.dumps({"user_id": "eu10", "idempotency_key": "eu10ct", "seats": 1}).encode()
    for tag, ct in (("none", None), ("plain", "text/plain"), ("charset", "application/json; charset=utf-8"), ("weird", "application/json-weird"), ("xml", "application/xml")):
        h = sign("testkey", "POST", "/reserve", b)
        if ct: h["Content-Type"] = ct
        else: h.pop("Content-Type")
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("eu10", "Content-Type variants (none/plain/charset/weird/xml): no 500, no stray grant left held", ok, ",".join(det))

def eu11():  # path normalization: trailing slash, double slash, percent-encoding, case
    ok = True; det = []
    for tag, path in (("slash", "/reserve/"), ("dbl", "//reserve"), ("pct", "/%72eserve"), ("upper", "/RESERVE")):
        b = json.dumps({"user_id": "eu11", "idempotency_key": "eu11%s" % tag, "seats": 1}).encode()
        st, j = rawh(EMP, "POST", path, b, sign("testkey", "POST", path, b))
        det.append("%s=%s" % (tag, st))
        ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    jj = raw(EMP, "GET", "/seats")[1]
    det.append("free=%s" % jj.get("free"))
    ok = ok and conserved(EMP)
    return check("eu11", "Path variants (/reserve/, //reserve, /%72eserve, /RESERVE): no 500, no bypass, conserved", ok, ",".join(det))

def eu12():  # capacity cycle on an 8-seat engine: full, sold_out, release, refill
    ok = True; det = []
    r1 = hold(SMALL, "eu12a", "eu12a", seats=4)
    r2 = hold(SMALL, "eu12b", "eu12b", seats=4)
    det.append("fills=%s/%s" % (r1, r2)); ok = ok and r1 is not None and r2 is not None
    st, j = post(SMALL, "/reserve", {"user_id": "eu12c", "idempotency_key": "eu12c", "seats": 4})
    det.append("over=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("reservation_id"))
    st, j = post(SMALL, "/reserve", {"user_id": "eu12c", "idempotency_key": "eu12c", "seats": 1})
    det.append("even1=%s" % st); ok = ok and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("reservation_id"))
    if r2:
        st, _ = post(SMALL, "/release", {"reservation_id": r2})
        det.append("release=%s" % st); ok = ok and st == 200
        r3 = hold(SMALL, "eu12d", "eu12d", seats=4)
        det.append("refill=%s" % r3); ok = ok and r3 is not None
        if r3: post(SMALL, "/release", {"reservation_id": r3})
    if r1: post(SMALL, "/release", {"reservation_id": r1})
    ok = ok and conserved(SMALL)
    return check("eu12", "Capacity cycle on 8 seats: 4+4 full, 4- and 1-seat over-refused, release frees a full 4-block, conserved", ok, ",".join(det))

def main():
    print("EU setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/eu1")
    up2 = spawn(TTL3, 10, 3, "/tmp/battery/eu6e")
    up3 = spawn(SMALL, 8, 60, "/tmp/battery/eu12e")
    up4 = spawn_app_stack(8091, "/tmp/battery/euapp")
    print("EU engines up:", up1, up2, up3, up4, flush=True)
    if not (up1 and up2 and up3 and up4): sys.exit(2)
    for fn in (eu1, eu2, eu3, eu4, eu7, eu8, eu10, eu11, eu12, eu5, eu6, eu9):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run197_results.json", "w"), indent=1)
    for p in (EMP, TTL3, SMALL, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
