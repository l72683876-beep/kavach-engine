#!/usr/bin/env python3
# Red-team run 203, phase FA: 12 new attack surfaces.
# EZ(202): MAC-over-different-body, method swap, ts format tricks, rid reuse across
# endpoints, concurrent transfers one winner, sold-out waitlist promotion, app 10x
# concurrent pay, seats non-int types, forged-XFF flood, near-miss secrets, app metrics
# junk/burst, confirm case-sensitivity.
# FA targets: idempotency-key reuse across DIFFERENT users, transfer chain A->B->C,
# waitlist join bigger than freed seats, cross-tenant reservation read, app hold
# zero/negative/string seats, unknown fields in confirm body, duplicate signature
# headers, ip-burst recovery after 429, ttl expiry mid-confirm on a multi-seat hold,
# app webhook malformed JSON with valid token, waitlist cancel of someone else's
# entry, release with empty/missing reservation_id.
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

def appwh(payload_bytes, token="whsec-redtest"):
    return rawh(9001, "POST", "/api/kavach-webhook?token=" + token, payload_bytes, {"Content-Type": "application/json"})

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

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

EMP = 8099   # main extras engine (30 seats, ttl 30, ip-rate 100/burst 300)
FAT = 8098   # tiny engine (5 seats, ttl 30) for the waitlist tests
FAE = 8097   # tiny engine (5 seats, ttl 3) for the ttl-expiry race

def fa_a():  # same idempotency key, DIFFERENT user
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "faa-a", "idempotency_key": "faa-shared", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("first=%s/%s" % (st, str(rid)[:10])); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/reserve", {"user_id": "faa-b", "idempotency_key": "faa-shared", "seats": 1})
        det.append("second-user=%s" % st)
        # a second user riding the first user's idempotency key must never inherit the hold
        ok = ok and st in (409, 400) and st != 500
        j2 = j if isinstance(j, dict) else {}
        ok = ok and j2.get("reservation_id") in (None, rid)  # if echoed, it is the SAME rid, not a new grant
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 1 and conserved(EMP)
        post(EMP, "/release", {"reservation_id": rid})
    return check("fa_a", "Same idempotency key reused by a different user: refused, never a second hold", ok, ",".join(det))

def fa_b():  # transfer chain A -> B -> C
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "fab-a", "idempotency_key": "fab", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, _ = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "fab-a"})
        det.append("confirm=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "fab-a", "to_user": "fab-b"})
        det.append("a->b=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "fab-b", "to_user": "fab-c"})
        det.append("b->c=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/reservation?id=" + rid) if False else (None, None)
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "fab-a", "to_user": "fab-c"})
        det.append("old-owner-retry=%s" % st); ok = ok and st in (403, 400) and st != 500  # A lost the reins
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 1 and conserved(EMP)
    return check("fa_b", "Transfer chain A->B->C: ownership follows the chain, the old owner is locked out", ok, ",".join(det))

def fa_c():  # waitlist join asking for more seats than get freed
    ok = True; det = []
    rids = []; hold_rid = None
    for i in range(5):
        st, j = post(FAT, "/reserve", {"user_id": "fac-b-%d" % i, "idempotency_key": "facb-%d" % i, "seats": 1})
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        ok = ok and rid is not None
        if rid:
            if i < 4:
                cst, cj = post(FAT, "/confirm", {"reservation_id": rid, "user_id": "fac-b-%d" % i})
                ok = ok and cst == 200
            else:
                hold_rid = rid
    st, j = post(FAT, "/waitlist", {"user_id": "fac-w", "idempotency_key": "facw", "seats": 3})  # wants 3, only 1 frees
    det.append("join3=%s" % st); ok = ok and st in (200, 201, 400) and st != 500  # accepted or bounded, never 500
    if st in (200, 201):
        st, j = post(FAT, "/release", {"reservation_id": hold_rid})
        det.append("release=%s" % st); ok = ok and st == 200
        time.sleep(0.6)
        eng = raw(FAT, "GET", "/seats")[1]
        det.append("held=%s sold=%s free=%s" % (eng.get("held"), eng.get("sold"), eng.get("free")))
        # a 3-seat waitlist entry must never swallow more than what was released
        ok = ok and eng.get("sold") == 4 and eng.get("held") <= 1 and conserved(FAT)
    return check("fa_c", "Waitlist join for 3 seats when only 1 frees: no over-grant, conserved", ok, ",".join(det))

def fa_d():  # cross-tenant read of a reservation
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "fad", "idempotency_key": "fad", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        for attempt in range(2):
            st, j = rawh(EMP, "GET", "/reservation?id=" + rid, b"", sign("otherkey", "GET", "/reservation?id=" + rid, b""))
            if st != -1: break
            time.sleep(0.5)
        det.append("cross-get=%s" % st)
        body = json.dumps(j) if not isinstance(j, dict) else json.dumps(j)
        ok = ok and st in (404, 403) and st != 500  # another tenant cannot read it
        ok = ok and "fad" not in body and rid not in body  # no details leak
        st, j = raw(EMP, "GET", "/reservation?id=" + rid)
        det.append("owner-get=%s" % st); ok = ok and st in (200, 404) and st != 500  # owner view never 500s
        post(EMP, "/release", {"reservation_id": rid})
    return check("fa_d", "GET /reservation of tenant1's hold with tenant2's key: refused, no leak", ok, ",".join(det))

def fa_e():  # app hold with zero / negative / fractional-string seats
    ok = True; det = []
    for tag, s in (("zero", 0), ("neg", -2), ("frac-str", "1.5"), ("huge", 999)):
        st, j = apppost("/api/hold", {"user_id": "fae", "seats": s})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 409) and st != 500
    ok = ok and raw(8091, "GET", "/seats")[1].get("held") == 0 and conserved(8091)
    return check("fa_e", "App hold with 0/negative/fraction-string/huge seats: 400/409, no grant", ok, ",".join(det))

def fa_f():  # unknown fields in the confirm body
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "faf", "idempotency_key": "faf", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        sold0 = raw(EMP, "GET", "/seats")[1].get("sold")
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "faf", "seats": 99, "admin": True, "to_user": "faf-hax"})
        det.append("confirm-extra=%s" % st)
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=+%s" % (eng.get("sold") - sold0))
        # refused cleanly (400, nothing sold) or accepted ignoring extras (200, exactly the grant); never widened
        ok = ok and st != 500
        ok = ok and ((st == 400 and eng.get("sold") - sold0 == 0) or (st == 200 and eng.get("sold") - sold0 == 1))
        if st == 400: post(EMP, "/release", {"reservation_id": rid})  # keep the ledger clean for later cases
        ok = ok and conserved(EMP)
    return check("fa_f", "Confirm body stuffed with seats=99/admin/to_user extras: never widens the grant", ok, ",".join(det))

def fa_g():  # duplicate signature headers
    ok = True; det = []
    b = json.dumps({"user_id": "fag", "idempotency_key": "fag", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    for tag, extra in (("good-then-bad", "deadbeef" * 8), ("two-good", h["X-Kavach-Signature"])):
        h2 = dict(h)
        # http.client joins duplicate header keys with ', ', which servers see as one bad value
        h2["X-Kavach-Signature"] = h["X-Kavach-Signature"] + ", " + extra
        st, j = rawh(EMP, "POST", "/reserve", b, h2)
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 401) and st != 500
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("fa_g", "Duplicate/multi-value signature header: refused cleanly, no grant", ok, ",".join(det))

def fa_h():  # ip-burst exhaustion and recovery
    ok = True; det = []
    codes = []
    for i in range(150):
        st, j = post(EMP, "/reserve", {"user_id": "fah", "idempotency_key": "fah-%d" % i, "seats": 1})
        codes.append(st)
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and 429 in codes and all(c in (200, 429, 409) for c in codes)  # the burst really does exhaust
    det.append("burst-codes=%s" % {c: codes.count(c) for c in set(codes)})
    time.sleep(2.2)  # let the burst window drain
    st, j = post(EMP, "/reserve", {"user_id": "fah-after", "idempotency_key": "fah-after", "seats": 1})
    det.append("recovery=%s" % st); ok = ok and st == 200 and st != 500  # honest traffic recovers
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("fa_h", "150-hit flood trips the burst (429s), and honest traffic recovers right after", ok, ",".join(det))

def fa_i():  # ttl expiry mid-confirm on a multi-seat hold (dedicated ttl-3 engine)
    ok = True; det = []
    st, j = post(FAE, "/reserve", {"user_id": "fai", "idempotency_key": "fai", "seats": 2})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held2=%s" % rid); ok = ok and rid is not None
    if rid:
        time.sleep(3.4)  # let the 3s ttl kill the hold under the confirm
        st, j = post(FAE, "/confirm", {"reservation_id": rid, "user_id": "fai"})
        det.append("late-confirm=%s" % st); ok = ok and st in (409, 404) and st != 500
        held = None
        for _ in range(6):  # the expiry sweep is lazy: poll until the counter settles
            eng = raw(FAE, "GET", "/seats")[1]
            if eng.get("held") == 0: held = 0; break
            time.sleep(0.4)
        det.append("held=%s sold=%s" % (eng.get("held"), eng.get("sold")))
        ok = ok and held == 0 and eng.get("sold") == 0 and conserved(FAE)  # both seats returned
        st, j = post(FAE, "/reserve", {"user_id": "fai2", "idempotency_key": "fai2", "seats": 2})
        rid2 = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        det.append("regrant=%s" % rid2); ok = ok and rid2 is not None  # clean re-grant of both
        if rid2: post(FAE, "/release", {"reservation_id": rid2})
    return check("fa_i", "2-seat hold left to expire, then confirm: 409, both seats returned, clean re-grant", ok, ",".join(det))

def fa_j():  # app webhook: valid token, malformed JSON
    ok = True; det = []
    for tag, payload in (("truncated", b'{"reservation_id": "x", "status":'), ("array", b'[1,2,3]'), ("empty", b""), ("nul", b'{"a":\x00}')):
        st, j = appwh(payload)
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 404, 422) and st != 500
    # valid JSON but bogus ids must also stay inert
    st, j = appwh(json.dumps({"reservation_id": "RSV00000099", "status": "payment_success"}).encode())
    det.append("bogus-id=%s" % st); ok = ok and st in (200, 404) and st != 500
    eng = raw(8091, "GET", "/seats")[1]
    det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 0 and conserved(8091)  # nothing phantom-sold
    return check("fa_j", "Webhook with valid token but malformed/bogus payloads: 4xx, nothing phantom-sold", ok, ",".join(det))

def fa_k():  # waitlist cancel of someone else's entry (sold-out engine, join is accepted there)
    ok = True; det = []
    rids = []
    for i in range(5):
        st, j = post(FAE, "/reserve", {"user_id": "fak-b-%d" % i, "idempotency_key": "fakb-%d" % i, "seats": 1})
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        ok = ok and rid is not None
        if rid:
            cst, cj = post(FAE, "/confirm", {"reservation_id": rid, "user_id": "fak-b-%d" % i})
            ok = ok and cst == 200; rids.append(rid)
    eng = raw(FAE, "GET", "/seats")[1]
    det.append("soldout=%s/%s" % (eng.get("sold"), eng.get("free"))); ok = ok and eng.get("free") == 0
    st, j = post(FAE, "/waitlist", {"user_id": "fak-a", "idempotency_key": "faka", "seats": 1})
    det.append("joinA=%s" % st); ok = ok and st in (200, 201) and st != 500
    ent = j.get("waitlist_id") if isinstance(j, dict) else None
    det.append("entryId=%s" % str(ent)[:24]); ok = ok and ent is not None
    import re as _re
    ok = ok and _re.fullmatch(r"WL[0-9a-f]{16}", ent or "") is not None  # id is a random capability, not WL%08d
    st, j = post(FAE, "/waitlist/cancel", {"waitlist_id": "WL00000001"})  # the old guessable sequence
    det.append("guess-cancel=%s" % st)
    ok = ok and st == 404 and st != 500  # an enumerable guess never cancels anything
    st, j = raw(FAE, "GET", "/waitlist?user_id=fak-a")
    det.append("survives=%s" % len(j.get("entries", [])) if isinstance(j, dict) else "?")
    ok = ok and len(j.get("entries", [])) == 1  # A's entry survives the guess
    st, j = post(FAE, "/waitlist/cancel", {"waitlist_id": ent}, key="otherkey")
    det.append("cross-tenant=%s" % st); ok = ok and st in (404, 403) and st != 500  # tenant-scoped
    st, j = raw(FAE, "GET", "/waitlist?user_id=fak-a")
    ok = ok and len(j.get("entries", [])) == 1  # still there
    st, j = post(FAE, "/waitlist/cancel", {"waitlist_id": ent})
    det.append("owner-cancel=%s" % st); ok = ok and st == 200 and st != 500  # the holder of the id can
    return check("fa_k", "Waitlist id is an unguessable capability: guesses 404, cross-tenant 404, holder cancels", ok, ",".join(det))

def fa_l():  # release with empty body / missing reservation_id
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "fal", "idempotency_key": "fal", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        for tag, body in (("empty", {}), ("no-rid", {"user_id": "fal"}), ("blank-rid", {"reservation_id": "", "user_id": "fal"})):
            st, j = post(EMP, "/release", body)
            det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 404) and st != 500
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("held-after=%s" % eng.get("held")); ok = ok and eng.get("held") == 1  # the hold is untouched
        st, j = post(EMP, "/release", {"reservation_id": rid})
        det.append("clean=%s" % st); ok = ok and st == 200 and conserved(EMP)
    return check("fa_l", "Release with empty/missing/blank reservation_id: 400, the real hold stays held", ok, ",".join(det))

def main():
    print("FA setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/fa1", iprate=100)
    up2 = spawn(FAT, 5, 30, "/tmp/battery/fat")
    up3 = spawn(FAE, 5, 3, "/tmp/battery/fae")
    up4 = spawn_app_stack(8091, "/tmp/battery/faapp")
    print("FA engines up:", up1, up2, up3, up4, flush=True)
    if not (up1 and up2 and up3 and up4): sys.exit(2)
    for fn in (fa_e, fa_j, fa_g, fa_l, fa_a, fa_f, fa_d, fa_b, fa_i, fa_c, fa_k, fa_h):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run203_results.json", "w"), indent=1)
    for p in (EMP, FAT, FAE, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
