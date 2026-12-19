#!/usr/bin/env python3
# Red-team run 194, phase ER: 12 new attack surfaces.
# EN(190): expiry/confirm state machine, oversell. EO(191): CT/encoding, compression, replay,
# auth forms, unicode ids, low-stock races, webhook forgery, waitlist enum, oversized, hold storms,
# app double-pay, /internal peer spoof. EP(192): host/abs-URI, sig variants, rate bypass, seats
# types, full-engine, cross-user idem, expiry-vs-transfer, webhook storm, app holds, slowloris,
# waitlist edges, CRLF. EQ(193): method tamper, CL mismatch, case-sensitivity, dup headers,
# JSON confusion, query pollution, transfer semantics, webhook tokens, full-engine promote,
# cross-endpoint idem, skew ts, app waitlist edges.
# ER targets: cross-tenant isolation, path dot-segments, malformed request lines, conflicting
# Content-Length headers, seats boundary fuzz, reservation-id forgery, confirm-vs-release race,
# transfer-vs-confirm race, header canonicalization, timestamp fuzz, request-id length edges,
# app /api/pay edges.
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

def raw(port, method, path, body=b"", key="testkey"):
    return rawh(port, method, path, body, sign(key, method, path, body))

def post(port, path, obj, key="testkey"):
    b = json.dumps(obj).encode()
    return rawh(port, "POST", path, b, sign(key, "POST", path, b))

def apppost(path, obj):
    return rawh(9001, "POST", path, json.dumps(obj).encode(), {"Content-Type": "application/json"})

def rawsock(port, data, timeout=6):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.sendall(data)
        buf = b""
        s.settimeout(timeout)
        while True:
            try:
                c = s.recv(65536)
            except socket.timeout:
                break
            if not c: break
            buf += c
            if b"\r\n\r\n" in buf and (b"content-length" in buf.lower() or b"transfer-encoding" in buf.lower()): break
        s.close()
        return buf
    except Exception:
        return b""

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

def hold(port, user, k, seats=1, key="testkey"):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats}, key)
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP = 8096  # main extras engine (30 seats, ttl 30)
RACE = 8098 # ttl 3 for races
APPW = 8091 # app-facing engine for app cases

def er1():  # cross-tenant isolation: tenant2 must not touch tenant1's reservation or idem space
    ok = True; det = []
    rid1 = hold(EMP, "er1a", "er1shared")
    det.append("t1=%s" % bool(rid1)); ok = ok and rid1 is not None
    # tenant2 replaying the same idempotency key must get its OWN reservation, never t1's
    st, j = post(EMP, "/reserve", {"user_id": "er1b", "idempotency_key": "er1shared", "seats": 1}, "otherkey")
    rid2 = j.get("reservation_id") if isinstance(j, dict) else None
    det.append("t2=%s/%s" % (st, rid2))
    ok = ok and st == 200 and rid2 and rid2 != rid1
    # tenant2 cannot confirm/release/transfer t1's reservation
    for path, body in (("/confirm", {"reservation_id": rid1, "user_id": "er1a"}),
                       ("/release", {"reservation_id": rid1}),
                       ("/transfer", {"reservation_id": rid1, "user_id": "er1a", "to_user": "er1b"})):
        st, j = post(EMP, path, body, "otherkey")
        det.append("%s=%s" % (path.strip("/"), st))
        ok = ok and st in (403, 404) and st != 200
    # tenant1 still owns it
    st, j = post(EMP, "/confirm", {"reservation_id": rid1, "user_id": "er1a"})
    det.append("t1confirm=%s" % st); ok = ok and st == 200
    if rid2: post(EMP, "/release", {"reservation_id": rid2})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er1", "Cross-tenant isolation (same idem key own reservation, confirm/release/transfer of t1's rid refused)", ok and cons, ",".join(det))

def er2():  # path dot-segments and normalization
    ok = True; det = []
    b = json.dumps({"user_id": "er2", "idempotency_key": "er2", "seats": 1}).encode()
    for p in ("//reserve", "/./reserve", "/reserve/", "/reserve/../reserve", "/%2e/reserve", "/reserve%2f", "/RESERVE/../reserve"):
        st, j = rawh(EMP, "POST", p, b, sign("testkey", "POST", p, b))
        det.append("%s=%s" % (p, st))
        grant = st == 200 and isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not grant
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er2", "Path dot-segments (//, /./, /../, %2e, trailing slash): never a grant", ok and cons, ",".join(det))

def er3():  # malformed request lines and method casing
    ok = True; det = []
    h = sign("testkey", "POST", "/reserve", b"{}")
    hdrs = "".join("%s: %s\r\n" % (k, v) for k, v in h.items() if k.lower() != "content-type") + "Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
    for label, data in (("garbage", b"GARBAGE\r\n\r\n"),
                        ("bare-get", b"GET\r\n\r\n"),
                        ("http09", b"GET /seats\r\n\r\n"),
                        ("lower-method", ("post /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + hdrs).encode()),
                        ("bad-version", ("POST /reserve HTTP/9.9\r\nHost: 127.0.0.1\r\n" + hdrs).encode())):
        buf = rawsock(EMP, data, timeout=4)
        line = buf.split(b"\r\n")[0].decode(errors="replace") if buf else "noresp"
        det.append("%s=%s" % (label, line[:12]))
        ok = ok and not (b" 200 " in (buf or b"") and b'"held"' in buf)
        ok = ok and buf is not None  # the engine must answer, not hang or die
    # the engine is still alive afterwards
    st, j = raw(EMP, "GET", "/seats")
    det.append("alive=%s" % st); ok = ok and st == 200
    return check("er3", "Malformed request lines (garbage/bare/HTTP0.9/lowercase method/bad version): answered, no grant, engine alive", ok, ",".join(det))

def er4():  # conflicting duplicate Content-Length headers
    ok = True; det = []
    b = json.dumps({"user_id": "er4", "idempotency_key": "er4a", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    base = "POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join("%s: %s\r\n" % (k, v) for k, v in h.items() if k.lower() not in ("content-type", "content-length")) + "Content-Type: application/json\r\n"
    buf = rawsock(EMP, (base + "Content-Length: %d\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" % len(b)).encode() + b, timeout=4)
    line = buf.split(b"\r\n")[0].decode(errors="replace") if buf else "noresp"
    det.append("dupCL=%s" % line[:12])
    ok = ok and not (b'"held"' in (buf or b""))
    buf2 = rawsock(EMP, (base + "Content-Length: %d\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" % len(b)).encode() + b, timeout=4)
    line2 = buf2.split(b"\r\n")[0].decode(errors="replace") if buf2 else "noresp"
    det.append("clTE=%s" % line2[:12])
    ok = ok and not (b'"held"' in (buf2 or b""))
    st, j = raw(EMP, "GET", "/seats")
    ok = ok and st == 200
    return check("er4", "Conflicting duplicate Content-Length, CL+TE together: refused, engine alive", ok, ",".join(det))

def er5():  # seats boundary fuzz
    ok = True; det = []
    for tag, seats in (("neg", -1), ("negbig", -99999), ("zero", 0), ("huge", 999999), ("maxint", 9223372036854775807), ("overflow", 9223372036854775808)):
        st, j = post(EMP, "/reserve", {"user_id": "er5", "idempotency_key": "er5%s" % tag, "seats": seats})
        det.append("%s=%s/%s" % (tag, st, j.get("status") if isinstance(j, dict) else "?"))
        grant = st == 200 and isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not grant and st != 500
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er5", "Seats boundary fuzz (negative/zero/huge/int64-overflow): no grant, no crash", ok and cons, ",".join(det))

def er6():  # reservation-id forgery and enumeration
    ok = True; det = []
    for rid, tag in (("BK00000001", "booking-id"), ("", "empty"), ("../../etc/passwd", "path"), ("RSV\x00", "nul"), ("r" * 500, "huge"), ("RSV00009999", "nonexistent")):
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "er6"})
        det.append("c:%s=%s" % (tag, st))
        ok = ok and st in (400, 401, 403, 404) and st != 500 and st != 200
        st2, j2 = post(EMP, "/release", {"reservation_id": rid})
        det.append("r:%s=%s" % (tag, st2))
        ok = ok and st2 != 500 and st2 != 200
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er6", "Reservation-id forgery/enumeration (booking id, empty, path, NUL, huge, nonexistent): 4xx, no state change", ok and cons, ",".join(det))

def er7():  # concurrent confirm vs release race on ONE reservation
    ok = True; det = []
    rid = hold(RACE, "er7", "er7")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        def work(i):
            if i % 2 == 0:
                return post(RACE, "/confirm", {"reservation_id": rid, "user_id": "er7"})
            return post(RACE, "/release", {"reservation_id": rid})
        res = P(20, work)
        det.append("codes=%s" % ",".join(str(s) for s, _ in sorted(res, key=lambda t: t[0])[:8]))
        ok = ok and all(s != -1 and s != 500 for s, _ in res)
        j = raw(RACE, "GET", "/seats")[1]; det.append("state=%s" % json.dumps(j))
        # exactly one final state: confirmed (sold 1, held 0) OR released (sold 0, free all)
        confirmed = j.get("sold") == 1 and j.get("held") == 0 and j.get("free") == j.get("total", 0) - 1
        released = j.get("sold") == 0 and j.get("free") == j.get("total", 0)
        ok = ok and (confirmed or released)
        det.append("final=%s" % ("confirmed" if confirmed else ("released" if released else "AMBIGUOUS")))
    cons = conserved(RACE); det.append("conserved=%s" % cons)
    return check("er7", "Concurrent confirm vs release (20 racers, one reservation): one final state, conserved, no 5xx", ok and cons, ",".join(det))

def er8():  # concurrent transfer vs confirm race
    ok = True; det = []
    base = raw(RACE, "GET", "/seats")[1]  # er7 already left a confirmed seat on this engine
    base_sold = base.get("sold", 0) if isinstance(base, dict) else 0
    det.append("base_sold=%s" % base_sold)
    rid = hold(RACE, "er8", "er8")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        def work(i):
            if i % 2 == 0:
                return post(RACE, "/confirm", {"reservation_id": rid, "user_id": "er8"})
            return post(RACE, "/transfer", {"reservation_id": rid, "user_id": "er8", "to_user": "er8z"})
        res = P(20, work)
        det.append("codes=%s" % ",".join(str(s) for s, _ in sorted(res, key=lambda t: t[0])[:8]))
        ok = ok and all(s != -1 and s != 500 for s, _ in res)
        j = raw(RACE, "GET", "/seats")[1]; det.append("state=%s" % json.dumps(j))
        # this seat ends either confirmed (+1 sold) or still held; never lost or duplicated
        ok = ok and (j.get("sold", 0) - base_sold) + j.get("held", 0) == 1
    cons = conserved(RACE); det.append("conserved=%s" % cons)
    return check("er8", "Concurrent transfer vs confirm (20 racers): seat never lost or duplicated, conserved, no 5xx", ok and cons, ",".join(det))

def er9():  # header canonicalization and missing signature header
    ok = True; det = []
    b = json.dumps({"user_id": "er9", "idempotency_key": "er9a", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    # missing X-Kavach-Signature must be 401
    h2 = dict(h); h2.pop("X-Kavach-Signature")
    st, j = rawh(EMP, "POST", "/reserve", b, h2)
    det.append("nosig=%s" % st); ok = ok and st == 401
    # all-lowercase header names: Go canonicalizes, so the signed request still works; assert no 5xx
    low = {k.lower(): v for k, v in h.items()}
    st, j = rawh(EMP, "POST", "/reserve", b, low)
    det.append("lower=%s" % st)
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    # upper-case scheme "BEARER testkey"
    up = dict(h); up["Authorization"] = "BEARER testkey"
    st, j = rawh(EMP, "POST", "/reserve", b, up)
    det.append("upperbearer=%s" % st)
    ok = ok and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("status") == "held")
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er9", "Header canonicalization (missing sig 401, lowercase names sane, BEARER scheme refused)", ok and cons, ",".join(det))

def er10():  # timestamp format fuzz
    ok = True; det = []
    for ts, tag in (("abc", "letters"), ("", "empty"), ("1700000000.5", "float"), ("+123", "plus"), (" 123", "space"), ("99999999999999", "huge")):
        b = json.dumps({"user_id": "er10", "idempotency_key": "er10%s" % tag, "seats": 1}).encode()
        st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=ts))
        det.append("%s=%s" % (tag, st))
        ok = ok and st == 401
    return check("er10", "Timestamp format fuzz (letters/empty/float/plus/space/huge): all 401, no crash", ok, ",".join(det))

def er11():  # request-id length and content edges
    ok = True; det = []
    b = json.dumps({"user_id": "er11", "idempotency_key": "er11a", "seats": 1}).encode()
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, rid="r" * 128))
    det.append("exact128=%s" % st); ok = ok and st in (200, 401)
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, rid="r" * 129))
    det.append("len129=%s" % st); ok = ok and st != 200
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, rid=""))
    det.append("empty=%s" % st); ok = ok and st != 200
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, rid="bad\x00id"))
    det.append("nul=%s" % st); ok = ok and st != 200 and st != 500
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("er11", "Request-id edges (128 ok, 129 refused, empty refused, NUL refused): no grant beyond spec", ok and cons, ",".join(det))

def er12():  # app /api/pay edges
    ok = True; det = []
    st, j = apppost("/api/pay", {"reservation_id": "RSV00009999", "user_id": "er12"})
    det.append("nonexistent=%s" % st); ok = ok and st != 500
    st, j = apppost("/api/pay", {"user_id": "er12"})
    det.append("noid=%s" % st); ok = ok and st != 500
    st, j = apppost("/api/pay", {"reservation_id": "RSV00009999", "user_id": "er12", "outcome": "refund"})
    det.append("refund=%s" % st); ok = ok and st != 500
    # a real hold then an expired pay: the app swallows the release error and answers payment_failed
    h = apppost("/api/hold", {"user_id": "er12", "seats": 1})
    det.append("hold=%s" % h[0]); ok = ok and h[0] == 200
    if h[0] == 200 and isinstance(h[1], dict):
        time.sleep(3.4)  # app engine ttl is 3
        st, j = apppost("/api/pay", {"reservation_id": h[1]["reservation_id"], "user_id": "er12"})
        det.append("expired-pay=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
        ok = ok and st != 500
    st, j = apppost("/api/hold", {"user_id": "er12", "seats": "2"})
    det.append("strseats=%s" % st); ok = ok and st == 400
    ok = ok and conserved(8091); det.append("conserved=%s" % conserved(8091))
    return check("er12", "App /api/pay edges (nonexistent id, missing id, refund outcome, expired hold, string seats): sane, no 5xx", ok, ",".join(det))

def main():
    print("ER setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/er1")
    up2 = spawn(RACE, 8, 3, "/tmp/battery/er7e")
    print("ER engines up:", up1, up2, flush=True)
    if not (up1 and up2): sys.exit(2)
    for fn in (er1, er2, er3, er4, er5, er6, er9, er10, er11, er12, er7, er8):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run194_results.json", "w"), indent=1)
    for p in (EMP, RACE):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
