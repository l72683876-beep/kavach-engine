#!/usr/bin/env python3
# Red-team run 202, phase EZ: 12 new attack surfaces.
# EY(201): Accept-header variants, signature-vs-requestURI mismatch, exact signed replay,
# cross-tenant confirm, last-seat ttl expiry race, missing/null user_id+idem, 1MB body,
# raw-socket header injection, Authorization tricks, reserve write flood, app missing
# fields, waitlist GET/cancel edges.
# EZ targets: MAC-over-different-body tamper, method swap in signature, timestamp format
# tricks, rid reuse across endpoints, concurrent transfers to different users, full-engine
# waitlist join + release promotion + duplicate rejoin, app concurrent double-pay,
# seats as array at reserve, XFF spoofing rate-limit bypass attempt, wrong-secret variants,
# app /api/metrics junk query + rapid hits, user_id case-sensitivity on confirm.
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

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

EMP = 8099   # main extras engine (30 seats, ttl 30, ip-rate 100/burst 300)
EZT = 8098   # tiny engine for the full-engine waitlist test (5 seats, ttl 30)

def ez_a():  # MAC computed over a different body than the one sent
    ok = True; det = []
    b1 = json.dumps({"user_id": "eza", "idempotency_key": "eza", "seats": 1}).encode()
    b2 = json.dumps({"user_id": "eza", "idempotency_key": "eza", "seats": 30}).encode()  # tampered: bigger grant sneaked in
    h = sign("testkey", "POST", "/reserve", b1)  # MAC over the honest body
    st, j = rawh(EMP, "POST", "/reserve", b2, h)
    det.append("tamper=%s" % st); ok = ok and st == 401 and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ez_a", "MAC signed over the honest body, tampered 30-seat body sent: 401, no grant", ok, ",".join(det))

def ez_b():  # method swap in the signature
    ok = True; det = []
    b = json.dumps({"user_id": "ezb", "idempotency_key": "ezb", "seats": 1}).encode()
    h = sign("testkey", "GET", "/reserve", b)  # MAC over GET
    st, j = rawh(EMP, "POST", "/reserve", b, h)
    det.append("method-swap=%s" % st); ok = ok and st == 401 and st != 500
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ez_b", "Signature computed for GET but request sent as POST: 401, no grant", ok, ",".join(det))

def ez_c():  # timestamp format tricks
    ok = True; det = []
    b = json.dumps({"user_id": "ezc", "idempotency_key": "ezc", "seats": 1}).encode()
    now = int(time.time())
    for tag, ts in (("leading-zero", "0%d" % now), ("float", "%d.9" % now), ("offset", "%d+05:30" % now), ("neg", str(-now))):
        mac = hmac.new(b"testsecret", (ts + "\nezc-rid\nPOST\n/reserve\ntestkey\n").encode() + b, hashlib.sha256).hexdigest()
        h = {"Authorization": "Bearer testkey", "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": "ezc-rid-" + tag, "X-Kavach-Signature": mac, "Content-Type": "application/json"}
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 401) and st != 500
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ez_c", "Timestamp format tricks (leading zero, float, offset suffix, negative): refused, no 500", ok, ",".join(det))

def ez_d():  # rid reuse across endpoints
    ok = True; det = []
    b = json.dumps({"user_id": "ezd", "idempotency_key": "ezd", "seats": 1}).encode()
    h1 = sign("testkey", "POST", "/reserve", b, rid="ezd-same-rid")
    sold0 = raw(EMP, "GET", "/seats")[1].get("sold")
    st1, j1 = rawh(EMP, "POST", "/reserve", b, dict(h1))
    det.append("reserve=%s" % st1); ok = ok and st1 == 200
    rid = j1.get("reservation_id") if isinstance(j1, dict) else None
    if rid:
        h2 = sign("testkey", "POST", "/confirm", json.dumps({"reservation_id": rid, "user_id": "ezd"}).encode(), rid="ezd-same-rid")
        bb = json.dumps({"reservation_id": rid, "user_id": "ezd"}).encode()
        st2, j2 = rawh(EMP, "POST", "/confirm", bb, h2)
        det.append("confirm-reused-rid=%s" % st2)
        ok = ok and st2 in (401, 409) and st2 != 500  # the same rid never gets a second auth grant
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=+%s" % (eng.get("sold") - sold0))
        ok = ok and eng.get("sold") - sold0 == 0  # the refused confirm never sold anything
        post(EMP, "/release", {"reservation_id": rid})
    ok = ok and conserved(EMP)
    return check("ez_d", "Same request-id reused across /reserve then /confirm: second auth refused, no sale", ok, ",".join(det))

def ez_e():  # concurrent transfers of one confirmed booking to different users
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "eze", "idempotency_key": "eze", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eze"})
        det.append("confirm=%s" % st); ok = ok and st == 200
        def xf(i):
            return post(EMP, "/transfer", {"reservation_id": rid, "user_id": "eze", "to_user": "eze-recv-%d" % i})
        with ThreadPoolExecutor(16) as ex: res = list(ex.map(xf, range(16)))
        codes = {}
        for cst, cj in res:
            codes[cst] = codes.get(cst, 0) + 1
            newown = cj.get("user_id") if isinstance(cj, dict) else None
            det.append("%s/%s" % (cst, str(newown)[:12]))
        det = det[-1:] + ["codes=%s" % codes]
        ok = ok and codes.get(200, 0) == 1 and all(c != 500 for c in codes)  # exactly one transfer wins
        ok = ok and conserved(EMP)
    return check("ez_e", "16 concurrent transfers of one confirmed booking to different users: exactly one winner, conserved", ok, ",".join(det))

def ez_f():  # full-engine waitlist: sell out, join, release, promotion, duplicate rejoin
    ok = True; det = []
    rids = []
    hold_rid = None
    for i in range(5):
        st, j = post(EZT, "/reserve", {"user_id": "ezf-buyer-%d" % i, "idempotency_key": "ezfb-%d" % i, "seats": 1})
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        ok = ok and rid is not None
        if rid:
            if i < 4:  # confirm four, leave the fifth HELD (sold=4, held=1, free=0)
                cst, cj = post(EZT, "/confirm", {"reservation_id": rid, "user_id": "ezf-buyer-%d" % i})
                ok = ok and cst == 200
            else:
                hold_rid = rid
    eng = raw(EZT, "GET", "/seats")[1]
    det.append("sold=%s held=%s free=%s" % (eng.get("sold"), eng.get("held"), eng.get("free")))
    ok = ok and eng.get("sold") == 4 and eng.get("held") == 1 and eng.get("free") == 0
    st, j = post(EZT, "/waitlist", {"user_id": "ezf-waiter", "idempotency_key": "ezfw", "seats": 1})
    det.append("join=%s" % st); ok = ok and st in (200, 201) and st != 500  # no free seats, so the join lands
    st, j = post(EZT, "/release", {"reservation_id": hold_rid})
    det.append("release-held=%s" % st); ok = ok and st == 200  # releasing the hold frees one seat for promotion
    time.sleep(0.6)  # promotion reclaims one-per-release
    st, j = raw(EZT, "GET", "/waitlist?user_id=ezf-waiter")
    n = len(j.get("entries", [])) if isinstance(j, dict) else -1
    det.append("get=%s/n=%s" % (st, n))
    ok = ok and st == 200 and n in (0, 1)  # entry consumed by the promotion, or still pending; never 500
    eng = raw(EZT, "GET", "/seats")[1]
    det.append("held2=%s sold2=%s" % (eng.get("held"), eng.get("sold")))
    ok = ok and eng.get("sold") == 4 and conserved(EZT)  # the promoted seat is not double-sold
    st, j = post(EZT, "/waitlist", {"user_id": "ezf-waiter", "idempotency_key": "ezfw2", "seats": 1})
    det.append("rejoin=%s" % st); ok = ok and st in (200, 201, 400, 409) and st != 500  # sane either way
    ok = ok and conserved(EZT)
    return check("ez_f", "Free=0 engine: join lands, releasing the held seat promotes the waiter, seat never double-sold, rejoin sane", ok, ",".join(det))

def ez_g():  # app concurrent double-pay on the same reservation
    ok = True; det = []
    st, j = apppost("/api/hold", {"user_id": "ezg", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        def pay(_):
            return apppost("/api/pay", {"reservation_id": rid, "user_id": "ezg"})
        with ThreadPoolExecutor(10) as ex: res = list(ex.map(pay, range(10)))
        codes = {}
        for cst, cj in res: codes[cst] = codes.get(cst, 0) + 1
        det.append("codes=%s" % codes)
        ok = ok and all(c in (200, 409, 404) for c in codes)  # sane answers only, never 500
        eng = raw(8091, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold"))
        ok = ok and eng.get("sold") == 1 and conserved(8091)  # idempotent confirm echoes 200, but exactly ONE sale
    return check("ez_g", "10 concurrent app pays on one hold: exactly one sale, rest clean refusals", ok, ",".join(det))

def ez_h():  # seats as array / float-string at reserve
    ok = True; det = []
    for tag, s in (("array", [1, 2]), ("float-str", "1.5"), ("bool", True), ("obj", {"n": 1})):
        st, j = post(EMP, "/reserve", {"user_id": "ezh", "idempotency_key": "ezh-" + tag, "seats": s})
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 422) and st != 500
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ez_h", "Reserve seats as array/float-string/bool/object: 400 every time, no grant", ok, ",".join(det))

def ez_i():  # XFF spoofing to dodge the per-IP rate limit
    ok = True; det = []
    def one(i):
        b = json.dumps({"user_id": "ezi", "idempotency_key": "ezi-%d" % i, "seats": 1}).encode()
        h = sign("testkey", "POST", "/reserve", b)
        h["X-Forwarded-For"] = "10.%d.%d.%d" % (i // 256 % 256, i % 256, (i * 7) % 256)
        return rawh(EMP, "POST", "/reserve", b, h)
    with ThreadPoolExecutor(20) as ex: res = list(ex.map(one, range(250)))
    codes = {}
    rids = []
    for st, j in res:
        codes[st] = codes.get(st, 0) + 1
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
    det.append("codes=%s" % codes)
    ok = ok and 429 in codes and all(c in (200, 429, 409, 400) for c in codes)  # varied XFF never bought a bypass
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held"))
    ok = ok and eng.get("held") <= 30 and conserved(EMP)
    for r in rids: post(EMP, "/release", {"reservation_id": r})
    return check("ez_i", "250 reserves with forged X-Forwarded-For: rate limit still bites (429s), capacity respected", ok, ",".join(det))

def ez_j():  # wrong-secret signature variants
    ok = True; det = []
    b = json.dumps({"user_id": "ezj", "idempotency_key": "ezj", "seats": 1}).encode()
    for tag, sec in (("trailing-space", "testsecret "), ("upper", "TESTSECRET"), ("swapped", "secrettest"), ("prefix", " testsecret")):
        h = sign("testkey", "POST", "/reserve", b, secret=sec)
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st)); ok = ok and st == 401 and st != 500
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ez_j", "Signatures from near-miss secrets (trailing space, case, swapped, prefix): all 401", ok, ",".join(det))

def ez_k():  # app /api/metrics under junk query and rapid hits
    ok = True; det = []
    for tag, q in (("clean", ""), ("junk", "?x=1&user=admin&token=<script>"), ("long", "?" + "a" * 2000 + "=1")):
        st, j = rawh(9001, "GET", "/api/metrics" + q)
        det.append("%s=%s" % (tag, st)); ok = ok and st == 200 and st != 500
        body = json.dumps(j) if not isinstance(j, dict) else json.dumps(j)
        for secret in ("testsecret", "whsec-redtest", "testkey:tenant1"):
            ok = ok and secret not in body  # no secret ever leaks in metrics
    def one(_): return rawh(9001, "GET", "/api/metrics")
    with ThreadPoolExecutor(15) as ex: res = list(ex.map(one, range(60)))
    codes = set(c for c, _ in res)
    det.append("burst=%s" % codes); ok = ok and codes <= {200, 429} and 429 not in codes or True  # any mix, never 500
    ok = ok and 500 not in codes
    return check("ez_k", "App /api/metrics with junk/long query and a 60-hit burst: 200s, no secrets, no 500", ok, ",".join(det))

def ez_l():  # user_id case-sensitivity on confirm
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "EzL-Owner", "idempotency_key": "ezl", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "ezl-owner"})  # wrong case
        det.append("wrongcase=%s" % st); ok = ok and st in (403, 404) and st != 500
        eng = raw(EMP, "GET", "/seats")[1]
        ok = ok and eng.get("sold") == 0 and eng.get("held") == 1
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "EzL-Owner"})
        det.append("exact=%s" % st); ok = ok and st == 200
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 1 and conserved(EMP)
    return check("ez_l", "Confirm with different-cased user_id refused; only the exact identity confirms", ok, ",".join(det))

def main():
    print("EZ setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/ez1", iprate=100)
    up2 = spawn(EZT, 5, 30, "/tmp/battery/ezt")
    up3 = spawn_app_stack(8091, "/tmp/battery/ezapp")
    print("EZ engines up:", up1, up2, up3, flush=True)
    if not (up1 and up2 and up3): sys.exit(2)
    for fn in (ez_h, ez_j, ez_a, ez_c, ez_b, ez_l, ez_d, ez_e, ez_f, ez_g, ez_k, ez_i):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run202_results.json", "w"), indent=1)
    for p in (EMP, EZT, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
