#!/usr/bin/env python3
# Red-team run 201, phase EY: 12 new attack surfaces.
# EX(200): content-type variants on reserve, query-string pollution, path variants,
# HEAD/OPTIONS, cross-tenant release, confirm body seat tampering, chunked POST,
# unicode/emoji user_id, same idempotency key different seats, release body type
# confusion, app webhook exact replay, waitlist out-of-range seats matrix.
# EY targets: Accept-header variants, signature-vs-requestURI mismatch, exact signed
# replay of one reserve, cross-tenant confirm, last-seat ttl expiry race, missing/null
# user_id and idempotency_key, 1MB oversize body, header injection in auth headers,
# Authorization comma-list/double-bearer, reserve write flood under ip-burst, app
# hold/pay missing fields, waitlist GET without user_id + cancel without id.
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

EMP = 8097   # main extras engine (30 seats, ttl 3)
EYT = 8098   # tiny engine for the ttl-expiry race (5 seats, ttl 3)

def ey_a():  # Accept-header variants on /seats
    ok = True; det = []
    for tag, acc in (("none", None), ("html", "text/html,application/xhtml+xml"), ("garbage", "zzz/qqq;q=0.1"), ("star", "*/*")):
        h = sign("testkey", "GET", "/seats", b"")
        h.pop("Content-Type")
        if acc is not None: h["Accept"] = acc
        st, j = rawh(EMP, "GET", "/seats", b"", h)
        det.append("%s=%s" % (tag, st)); ok = ok and st != 500
        if st == 200: ok = ok and isinstance(j, dict) and j.get("total") == 30  # still the same JSON state
    ok = ok and conserved(EMP)
    return check("ey_a", "Accept-header variants on /seats: JSON state every time, no 500", ok, ",".join(det))

def ey_b():  # signature over a different requestURI than the one requested
    ok = True; det = []
    b = json.dumps({"user_id": "eyb", "idempotency_key": "eyb", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)   # MAC computed over /reserve
    st, j = rawh(EMP, "POST", "/reserve?x=1", b, h)  # request goes to /reserve?x=1
    det.append("uri-mismatch=%s" % st)
    ok = ok and st == 401 and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ey_b", "Signed for /reserve, sent to /reserve?x=1: request-uri mismatch refused 401, no grant", ok, ",".join(det))

def ey_c():  # exact replay of one signed reserve (same ts, rid, mac)
    ok = True; det = []
    b = json.dumps({"user_id": "eyc", "idempotency_key": "eyc", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b, rid="eyc-fixed-rid-0123456789abcdef")  # same ts+rid+mac, inside the window
    st1, j1 = rawh(EMP, "POST", "/reserve", b, dict(h))
    st2, j2 = rawh(EMP, "POST", "/reserve", b, dict(h))
    det.append("first=%s second=%s" % (st1, st2))
    ok = ok and st1 == 200 and st2 in (401, 409) and st2 != 500  # replay refused, exactly one grant
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 1 and conserved(EMP)
    if st1 == 200 and isinstance(j1, dict) and j1.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j1["reservation_id"]})
    return check("ey_c", "Exact replay of one signed reserve (same ts+rid+mac): one grant only, replay refused", ok, ",".join(det))

def ey_d():  # cross-tenant confirm
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "eyd", "idempotency_key": "eyd", "seats": 1}, key="testkey")
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eyd"}, key="otherkey")
        det.append("otherkey-confirm=%s" % st)
        ok = ok and st in (403, 404) and st != 500
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s held=%s" % (eng.get("sold"), eng.get("held")))
        ok = ok and eng.get("sold") == 0 and eng.get("held") == 1
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "eyd"}, key="testkey")
        det.append("owner-confirm=%s" % st); ok = ok and st == 200
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold2=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 1 and conserved(EMP)
    return check("ey_d", "Cross-tenant confirm refused: seat stays held, only the owning tenant can confirm", ok, ",".join(det))

def ey_e():  # last-seat ttl expiry race on its own tiny engine
    ok = True; det = []
    total = raw(EYT, "GET", "/seats")[1].get("total")
    free0 = raw(EYT, "GET", "/seats")[1].get("free")
    # buy out everything except one seat
    rids = []
    for i in range(free0 - 1):
        st, j = post(EYT, "/reserve", {"user_id": "eyefill", "idempotency_key": "eyefill-%d" % i, "seats": 1})
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
    st, j = post(EYT, "/reserve", {"user_id": "eye-hold", "idempotency_key": "eyehold", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        eng = raw(EYT, "GET", "/seats")[1]
        det.append("free=%s" % eng.get("free")); ok = ok and eng.get("free") == 0
        time.sleep(3.6)  # past ttl: engine self-frees
        st2, j2 = post(EYT, "/reserve", {"user_id": "eye-taker", "idempotency_key": "eyetaker", "seats": 1})
        det.append("taker=%s" % st2); ok = ok and st2 == 200  # the free seat went to the new user
        st3, j3 = post(EYT, "/confirm", {"reservation_id": rid, "user_id": "eye-hold"})
        det.append("old-confirm=%s" % st3); ok = ok and st3 == 409 and st3 != 500
        eng = raw(EYT, "GET", "/seats")[1]
        det.append("held=%s" % eng.get("held"))
        ok = ok and eng.get("held") == 1 and conserved(EYT)  # expiry freed every hold; only the taker's new hold survives
        for r in rids: post(EMP, "/release", {"reservation_id": r})
    return check("ey_e", "Last seat held past ttl: engine self-frees, the new user takes it, stale confirm 409", ok, ",".join(det))

def ey_f():  # missing / null user_id and idempotency_key
    ok = True; det = []
    for tag, obj in (("no-user", {"idempotency_key": "eyf1", "seats": 1}), ("null-user", {"user_id": None, "idempotency_key": "eyf2", "seats": 1}),
                     ("no-idem", {"user_id": "eyf", "seats": 1}), ("null-idem", {"user_id": "eyf", "idempotency_key": None, "seats": 1}),
                     ("empty-all", {})):
        st, j = post(EMP, "/reserve", obj)
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 422) and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ey_f", "Missing or null user_id / idempotency_key: 400 every time, no grant, no crash", ok, ",".join(det))

def ey_g():  # 1MB oversize body on /reserve
    ok = True; det = []
    big = {"user_id": "eyg", "idempotency_key": "eyg", "seats": 1, "pad": "x" * (1024 * 1024)}
    st, j = post(EMP, "/reserve", big)
    det.append("oversize=%s" % st)
    ok = ok and st in (400, 413) and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0
    st2, j2 = post(EMP, "/reserve", {"user_id": "eyg2", "idempotency_key": "eyg2", "seats": 1})
    det.append("after=%s" % st2); ok = ok and st2 == 200  # engine still healthy
    if st2 == 200 and isinstance(j2, dict) and j2.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j2["reservation_id"]})
    ok = ok and conserved(EMP)
    return check("ey_g", "1MB oversize reserve body: 400/413, engine unharmed, next reserve works", ok, ",".join(det))

def ey_h():  # header injection in auth headers
    ok = True; det = []
    b = json.dumps({"user_id": "eyh", "idempotency_key": "eyh", "seats": 1}).encode()
    import socket
    def rawsock(port, reqbytes):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(reqbytes); d = s.recv(4096); s.close()
            return int(d.split(b" ")[1]) if b"HTTP/1." in d[:20] else -1
        except Exception:
            return -1
    ts = str(int(time.time()))
    base = ("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer testkey\r\n"
            "X-Kavach-Timestamp: %s\r\nX-Kavach-Request-Id: eyh-rid\r\nX-Kavach-Signature: %s\r\n"
            "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n")
    mac = hmac.new(b"testsecret", (ts + "\neyh-rid\nPOST\n/reserve\ntestkey\n").encode() + b, hashlib.sha256).hexdigest()
    for tag, req in (
        ("rid-crlf", ("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer testkey\r\n"
                      "X-Kavach-Timestamp: %s\r\nX-Kavach-Request-Id: abc\r\nX-Injected: 1\r\n"
                      "X-Kavach-Signature: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n") % (ts, mac, len(b))),
        ("ts-newline", ("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer testkey\r\n"
                        "X-Kavach-Timestamp: 12\n34\r\nX-Kavach-Request-Id: eyh-rid\r\n"
                        "X-Kavach-Signature: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n") % (mac, len(b)))):
        st = rawsock(EMP, req.encode("latin-1", "ignore") % () if False else req.encode("latin-1", "ignore"))
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 401, -1) and st not in (500, 502, 503)  # refused or connection never let junk through
    for tag, mut in (("sig-space", {"X-Kavach-Signature": "aa bb"}), ("rid-128null", {"X-Kavach-Request-Id": "x" * 64 + "\x00"})):
        h = sign("testkey", "POST", "/reserve", b); h.update(mut)
        try:
            st, j = rawh(EMP, "POST", "/reserve", b, h)
            det.append("%s=%s" % (tag, st))
        except Exception as e:
            det.append("%s=exc" % tag); st = -1
        ok = ok and st in (400, 401, -1) and st not in (500, 502, 503)
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ey_h", "Header injection (CRLF rid, newline ts, space sig, NUL rid): refused 400/401, no 500", ok, ",".join(det))

def ey_i():  # Authorization comma-list and double-bearer
    ok = True; det = []
    b = json.dumps({"user_id": "eyi", "idempotency_key": "eyi", "seats": 1}).encode()
    for tag, auth in (("comma", "Bearer testkey,otherkey"), ("double", "Bearer testkey Bearer otherkey"), ("empty-bearer", "Bearer "), ("bearer-lower", "bearer testkey")):
        h = sign("testkey", "POST", "/reserve", b); h["Authorization"] = auth
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 401) and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ey_i", "Authorization tricks (comma list, double bearer, empty, lowercase scheme): refused, no grant", ok, ",".join(det))

def ey_j():  # reserve write flood under ip-burst
    ok = True; det = []
    def one(i):
        return post(EMP, "/reserve", {"user_id": "eyj", "idempotency_key": "eyj-%d" % i, "seats": 1})
    with ThreadPoolExecutor(20) as ex: res = list(ex.map(one, range(200)))
    codes = {}
    rids = []
    for st, j in res:
        codes[st] = codes.get(st, 0) + 1
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
    det.append("codes=%s" % codes); ok = ok and set(codes) <= {200, 429}  # writes rate-limit cleanly
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % len(rids))
    ok = ok and eng.get("held") == len(rids) and eng.get("held") + eng.get("sold") <= 30 and conserved(EMP)
    for r in rids[:50]: post(EMP, "/release", {"reservation_id": r})
    return check("ey_j", "200-reserve write flood: only 200/429 back, holds never exceed capacity, conserved", ok, ",".join(det))

def ey_k():  # app hold/pay missing fields
    ok = True; det = []
    st, j = apppost("/api/hold", {"seats": 1})
    det.append("hold-no-user=%s" % st); ok = ok and st in (400, 422) and st != 500
    st, j = apppost("/api/hold", {"user_id": "eyk", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = apppost("/api/pay", {"user_id": "eyk"})
        det.append("pay-no-rid=%s" % st); ok = ok and st in (400, 404, 422) and st != 500
        eng = raw(8091, "GET", "/seats")[1]
        det.append("held_after=%s" % eng.get("held")); ok = ok and eng.get("held") >= 1  # hold untouched by malformed pay
        st, j = apppost("/api/pay", {"reservation_id": rid, "user_id": "eyk"})
        det.append("pay-ok=%s" % st); ok = ok and st == 200
        eng = raw(8091, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 1 and conserved(8091)
    return check("ey_k", "App hold without user_id and pay without reservation_id: 400, hold survives, clean pay still sells", ok, ",".join(det))

def ey_l():  # waitlist GET without user_id + cancel without id
    ok = True; det = []
    st, j = raw(EMP, "GET", "/waitlist")
    det.append("get-noparam=%s" % st); ok = ok and st in (200, 400) and st != 500
    if st == 200 and isinstance(j, dict): ok = ok and not j.get("entries")  # no cross-tenant dump
    st, j = post(EMP, "/waitlist/cancel", {})
    det.append("cancel-noid=%s" % st); ok = ok and st in (400, 404, 422) and st != 500
    st, j = post(EMP, "/waitlist/cancel", {"waitlist_id": "does-not-exist-xyz"})
    det.append("cancel-bogus=%s" % st); ok = ok and st in (404, 400) and st != 500
    ok = ok and conserved(EMP)
    return check("ey_l", "Waitlist GET without user_id and cancel without/bogus id: clean 4xx or empty list, no 500, no leak", ok, ",".join(det))

def main():
    print("EY setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 3, "/tmp/battery/ey1")
    up3 = spawn(EYT, 5, 3, "/tmp/battery/eyt")
    up2 = spawn_app_stack(8091, "/tmp/battery/eyapp")
    print("EY engines up:", up1, up2, up3, flush=True)
    if not (up1 and up2 and up3): sys.exit(2)
    for fn in (ey_f, ey_i, ey_b, ey_h, ey_c, ey_a, ey_d, ey_l, ey_k, ey_g, ey_j, ey_e):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run201_results.json", "w"), indent=1)
    for p in (EMP, EYT, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
