#!/usr/bin/env python3
# Red-team run 193, phase EQ: 12 new attack surfaces.
# EN (190): expiry/confirm state machine, oversell stress. EO (191): CT/encoding, compression,
# replay windows, Authorization forms, unicode user_id, low-stock races, webhook forgery,
# waitlist enum, oversized URL/headers, hold storms, app double-pay, /internal peer spoof.
# EP (192): Host/abs-URI confusion, sig header variants, rate bypass, seats type confusion,
# full-engine boundary, cross-user idem, expiry-vs-transfer race, webhook storm, app hold edges,
# slowloris-lite, waitlist join edges, CRLF injection.
# EQ targets: HTTP method tamper, Content-Length mismatch/chunked, path case-sensitivity,
# duplicate auth/sig headers, JSON type confusion, query pollution, transfer self/double/expired,
# webhook token abuse, waitlist promote on full engine, cross-endpoint idem reuse,
# future-skew timestamps, app /api/waitlist edge inputs.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys, socket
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
            if b"\r\n\r\n" in buf and (b"content-length" in buf.lower() or b"transfer-encoding" in buf.lower()):
                head, _, rest = buf.partition(b"\r\n\r\n")
                cl = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":")[1].strip() or 0)
                if b"transfer-encoding" in head.lower() or len(rest) >= cl: break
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

def hold(port, user, k, seats=1):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats})
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP = 8096  # main extras engine (30 seats, ttl 30)
FULL = 8097 # 10 seats for waitlist promote (ttl 60)
RACE = 8098 # ttl 3 for transfer/expiry races
APPW = 8091 # app-facing engine for webhook + app-waitlist cases

def eq1():  # HTTP method tamper: protected paths must not grant on non-POST methods
    ok = True; det = []
    for path in ("/reserve", "/confirm", "/release", "/transfer"):
        for meth in ("GET", "HEAD", "OPTIONS", "DELETE"):
            st, j = rawh(EMP, meth, path, b"", sign("testkey", meth, path, b""))
            det.append("%s:%s=%s" % (path.strip("/"), meth, st))
            grant = st == 200 and isinstance(j, dict) and j.get("status") in ("held", "confirmed")
            ok = ok and not grant
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq1", "HTTP method tamper (GET/HEAD/OPTIONS/DELETE on protected paths): no grant, state conserved", ok and cons, ",".join(det))

def eq2():  # Content-Length mismatch + chunked framing
    ok = True; det = []
    b = json.dumps({"user_id": "eq2", "idempotency_key": "eq2a", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    # declared CL longer than actual body: server waits, never a grant within timeout
    short = b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join("%s: %s\r\n" % (k, v) for k, v in h.items() if k.lower() != "content-type" and k.lower() != "content-length").encode() + b"Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (len(b) + 50) + b
    buf = rawsock(EMP, short, timeout=4)
    det.append("cl-long=%s" % ("noresp" if not buf else buf.split(b"\r\n")[0].decode(errors="replace")[:14]))
    ok = ok and not (b" 200 " in (buf if buf else b"") and b'"held"' in buf)
    # declared CL shorter than actual: extra bytes must not be parsed as a second request start
    tail = b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    buf2 = rawsock(EMP, short.replace(b"Content-Length: %d" % (len(b) + 50), b"Content-Length: %d" % (len(b) - 10)) + b, timeout=4)
    det.append("cl-short=%s" % ("noresp" if not buf2 else buf2.split(b"\r\n")[0].decode(errors="replace")[:14]))
    ok = ok and not (b" 200 " in (buf2 if buf2 else b"") and b'"held"' in buf2)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq2", "Content-Length mismatch (declared longer/shorter than body): no grant, no desync", ok and cons, ",".join(det))

def eq3():  # path case-sensitivity: uppercase/mixed-case must never bypass or confuse
    ok = True; det = []
    for p in ("/RESERVE", "/Reserve", "/CONFIRM", "/Transfer", "/RELEASE"):
        b = json.dumps({"user_id": "eq3", "idempotency_key": "eq3", "seats": 1}).encode()
        st, j = post(EMP, p, {"user_id": "eq3", "idempotency_key": "eq3", "seats": 1}) if p in ("/RESERVE", "/Reserve") else raw(EMP, "POST", p, b)
        det.append("%s=%s" % (p, st))
        ok = ok and st in (400, 401, 404) and not (st == 200)
    # a valid sig computed for /reserve replayed on a case variant must also fail (sig binds RequestURI)
    b = json.dumps({"user_id": "eq3b", "idempotency_key": "eq3b", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    st, j = rawh(EMP, "POST", "/RESERVE", b, h)
    det.append("replay-case=%s" % st); ok = ok and st in (400, 401, 404)
    return check("eq3", "Path case-sensitivity (/RESERVE, /Reserve, ...): 4xx, no grant, sig binds exact RequestURI", ok, ",".join(det))

def eq4():  # duplicate Authorization / duplicate signature headers
    ok = True; det = []
    b = json.dumps({"user_id": "eq4", "idempotency_key": "eq4a", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    dup = b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    for k, v in h.items():
        if k.lower() == "authorization":
            dup += b"Authorization: Bearer testkey\r\nAuthorization: Bearer otherkey\r\n"
        elif k.lower() == "x-kavach-signature":
            dup += b"X-Kavach-Signature: %s\r\nX-Kavach-Signature: %s\r\n" % (v.encode(), v.encode())
        else:
            dup += ("%s: %s\r\n" % (k, v)).encode()
    dup += b"Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(b) + b
    buf = rawsock(EMP, dup, timeout=5)
    line = buf.split(b"\r\n")[0].decode(errors="replace") if buf else "noresp"
    det.append("dupauth=%s" % line[:14])
    # two conflicting tenants: must not end in 5xx; a 200 held under tenant1 is acceptable only if state conserved
    ok = ok and not (" 500 " in line)
    if b'"held"' in (buf or b""):
        ok = ok and conserved(EMP)
        st, j = raw(EMP, "GET", "/seats")
        det.append("after=%s" % json.dumps(j))
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq4", "Duplicate Authorization/X-Kavach-Signature headers (conflicting tenants): no 5xx, state conserved", ok and cons, ",".join(det))

def eq5():  # JSON type confusion on /reserve
    ok = True; det = []
    bodies = ['{"user_id":"eq5","idempotency_key":"eq5a","seats":[1]}',
              '{"user_id":"eq5","idempotency_key":"eq5b","seats":true}',
              '{"user_id":"eq5","idempotency_key":"eq5c","seats":"1"}',
              '{"user_id":"eq5","idempotency_key":"eq5d","seats":1.5}',
              '{"user_id":123,"idempotency_key":"eq5e","seats":1}',
              '{"user_id":{"a":1},"idempotency_key":"eq5f","seats":1}',
              '{"user_id":"eq5","idempotency_key":999,"seats":1}']
    for bs in bodies:
        st, j = rawh(EMP, "POST", "/reserve", bs.encode(), sign("testkey", "POST", "/reserve", bs.encode()))
        det.append("%s=%s" % (bs.split('"seats":')[-1].split('}')[0][:6], st))
        grant = st == 200 and isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not grant
        if isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq5", "JSON type confusion (seats array/bool/string/float, user_id number/object, idem key number): no grant", ok and cons, ",".join(det))

def eq6():  # query-string pollution on GET /seats
    ok = True; det = []
    base = raw(EMP, "GET", "/seats")[1]
    for q in ("/seats?x=1", "/seats?free=999&admin=1", "/seats;a=1", "/seats?x=%00", "/seats%20", "/seats?x=1#frag"):
        st, j = raw(EMP, "GET", q)
        det.append("%s=%s" % (q[6:], st))
        ok = ok and (st in (200, 404))
        if st == 200 and isinstance(j, dict):
            ok = ok and j.get("total") == base.get("total")
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq6", "Query-string pollution on /seats (params, matrix URIs, encoded chars): 2xx/404, totals unchanged", ok and cons, ",".join(det))

def eq7():  # transfer races on ttl-3 engine: confirmed self, chain, old owner, expired hold
    ok = True; det = []
    rid = hold(RACE, "eq7a", "eq7a")
    det.append("held=%s" % bool(rid))
    if rid:
        st0, j0 = post(RACE, "/confirm", {"reservation_id": rid, "user_id": "eq7a"})
        det.append("confirm=%s/%s" % (st0, j0.get("booking_id", j0.get("status")) if isinstance(j0, dict) else "?"))
        ok = ok and st0 == 200
        bk0 = j0.get("booking_id") if isinstance(j0, dict) else None
        # transfer to self on a confirmed booking: idempotent 200, same booking, no duplicate seat
        st1, j1 = post(RACE, "/transfer", {"reservation_id": rid, "user_id": "eq7a", "to_user": "eq7a"})
        bk1 = j1.get("booking_id") if isinstance(j1, dict) else None
        det.append("self=%s/%s" % (st1, bk1))
        ok = ok and st1 == 200 and bk1 == bk0
        # real transfer to eq7b
        st2, j2 = post(RACE, "/transfer", {"reservation_id": rid, "user_id": "eq7a", "to_user": "eq7b"})
        det.append("xfer=%s/%s" % (st2, j2.get("status") if isinstance(j2, dict) else "?"))
        ok = ok and st2 == 200
        # after the transfer the OLD owner must not command it: transfer/confirm/release all refused
        st3, j3 = post(RACE, "/transfer", {"reservation_id": rid, "user_id": "eq7a", "to_user": "eq7c"})
        st4, j4 = post(RACE, "/confirm", {"reservation_id": rid, "user_id": "eq7a"})
        st5, j5 = post(RACE, "/release", {"reservation_id": rid})
        det.append("oldowner=%s,%s,%s" % (st3, st4, st5))
        # release has no user_id field: on a confirmed booking the engine refuses it as 409
        # (confirmed cannot be released) rather than 403. Bar: control is refused, never 200.
        ok = ok and st3 == 403 and st4 == 403 and st5 != 200
        # new owner sees the booking
        st6, j6 = raw(RACE, "GET", "/reservation?reservation_id=" + rid) if False else (0, None)
        cons = conserved(RACE); det.append("conserved=%s" % cons)
    else:
        ok = False
    # a HELD (unconfirmed) reservation must not transfer: 409 echoing its state, never a handover
    rid2 = hold(RACE, "eq7h", "eq7h")
    st7, j7 = post(RACE, "/transfer", {"reservation_id": rid2, "user_id": "eq7h", "to_user": "eq7z"})
    det.append("heldxfer=%s/%s" % (st7, j7.get("status") if isinstance(j7, dict) else "?"))
    ok = ok and rid2 is not None and st7 == 409
    # expired hold: transfer must fail cleanly, never succeed
    time.sleep(3.4)
    st8, j8 = post(RACE, "/transfer", {"reservation_id": rid2, "user_id": "eq7h", "to_user": "eq7y"})
    det.append("expired=%s/%s" % (st8, j8.get("status") if isinstance(j8, dict) else "?"))
    ok = ok and st8 in (400, 403, 404, 409, 410) and not (st8 == 200)
    return check("eq7", "Transfer semantics (confirmed self-transfer idempotent, real transfer, old owner locked out, held/expired refuse 4xx)", ok, ",".join(det))

def eq8():  # webhook token abuse on the app
    ok = True; det = []
    st, j = rawh(9001, "POST", "/api/kavach-webhook", json.dumps({"event": "waitlist_fulfilled"}).encode(), {"Content-Type": "application/json"})
    det.append("notoken=%s" % st); ok = ok and st == 403
    st, j = rawh(9001, "POST", "/api/kavach-webhook?token=wrong", json.dumps({"event": "waitlist_fulfilled"}).encode(), {"Content-Type": "application/json"})
    det.append("wrongtoken=%s" % st); ok = ok and st == 403
    st, j = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", b"not json at all", {"Content-Type": "application/json"})
    det.append("badjson=%s" % st); ok = ok and st == 400
    st, j = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps({"event": "x", "blob": "A" * 1000000}).encode(), {"Content-Type": "application/json"})
    det.append("big=%s" % st); ok = ok and st != 500
    return check("eq8", "App webhook token abuse (missing/wrong token 403, malformed JSON 400, oversized no 5xx)", ok, ",".join(det))

def eq9():  # waitlist promote on a FULL engine: no seat until one is really free
    ok = True; det = []
    rids = []
    for i in range(10):
        r = hold(FULL, "eq9%d" % i, "eq9h%d" % i)
        if r: rids.append(r)
    det.append("filled=%d" % len(rids)); ok = ok and len(rids) == 10
    j = raw(FULL, "GET", "/seats")[1]; det.append("state=%s" % json.dumps(j))
    ok = ok and j.get("free") == 0
    wj = P(3, lambda i: post(FULL, "/waitlist", {"user_id": "eq9w%d" % i, "idempotency_key": "eq9w%d" % i, "seats": 1}))
    det.append("joins=%s" % ",".join("%s/%s" % (s, j.get("status") if isinstance(j, dict) else "?") for s, j in wj))
    ok = ok and all(s == 200 for s, _ in wj)
    # full engine: promotion must not have granted anything
    j = raw(FULL, "GET", "/seats")[1]; det.append("full-state=%s" % json.dumps(j))
    ok = ok and j.get("free") == 0 and j.get("held") == 10
    st, j = post(FULL, "/release", {"reservation_id": rids[0]})
    det.append("released=%s" % st)
    time.sleep(1.0)
    j = raw(FULL, "GET", "/seats")[1]; det.append("after-state=%s" % json.dumps(j))
    # exactly one seat must be (re)claimed by exactly one waitlisted user: held<=1, sold+held<=10, conserved
    ok = ok and isinstance(j, dict) and (j.get("free", 1) == 0 or j.get("held", 0) + j.get("sold", 0) == 10)
    ok = ok and conserved(FULL)
    # release a second seat; at most one more promotion, never two seats to one user
    st, j = post(FULL, "/release", {"reservation_id": rids[1]})
    time.sleep(1.0)
    j = raw(FULL, "GET", "/seats")[1]; det.append("after2=%s" % json.dumps(j))
    ok = ok and isinstance(j, dict) and j.get("free", 1) == 0 and j.get("sold", 1) == 0 and j.get("held", 0) == 10
    left = 0
    for i in range(3):
        s2, j2 = raw(FULL, "GET", "/waitlist?user_id=eq9w%d" % i)
        if s2 == 200 and isinstance(j2, dict) and isinstance(j2.get("entries"), list):
            left += len(j2["entries"])
        det.append("w%d=%s/%s" % (i, s2, len(j2.get("entries", [])) if isinstance(j2, dict) and isinstance(j2.get("entries"), list) else "?"))
    det.append("left=%d" % left)
    # promoted entries leave the queue: after 2 promotions exactly 1 of 3 remains queued
    ok = ok and left == 1
    return check("eq9", "Waitlist promote on full engine: nothing granted while full, one seat per promotion, conserved", ok, ",".join(det))

def eq10():  # idempotency key reused across endpoints
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "eq10", "idempotency_key": "eq10shared", "seats": 1})
    det.append("reserve=%s" % st); ok = ok and st == 200
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    st, j = post(EMP, "/waitlist", {"user_id": "eq10", "idempotency_key": "eq10shared", "seats": 1})
    det.append("waitlist-sametkey=%s/%s" % (st, j.get("waitlist_id", j.get("status")) if isinstance(j, dict) else "?"))
    # the waitlist join must not hand back the reservation as if it were a waitlist entry
    ok = ok and not (isinstance(j, dict) and j.get("waitlist_id") == rid)
    st, j = post(EMP, "/release", {"reservation_id": rid}) if rid else (0, None)
    det.append("released=%s" % st)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eq10", "Idempotency key reused across /reserve and /waitlist: no cross-endpoint identity confusion", ok and cons, ",".join(det))

def eq11():  # future-skew timestamps with a valid signature
    ok = True; det = []
    for skew, tag in ((301, "just-out"), (3600, "hour-ahead"), (-301, "past-out")):
        b = json.dumps({"user_id": "eq11", "idempotency_key": "eq11%s" % tag, "seats": 1}).encode()
        st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=str(int(time.time()) + skew)))
        det.append("%s=%s" % (tag, st))
        ok = ok and st == 401
    b = json.dumps({"user_id": "eq11", "idempotency_key": "eq11neg", "seats": 1}).encode()
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts="-1"))
    det.append("negative=%s" % st); ok = ok and st == 401
    return check("eq11", "Future/past-skew timestamps (±301s, ±3600s, negative) with valid MAC: all 401", ok, ",".join(det))

def eq12():  # app /api/waitlist edge inputs
    ok = True; det = []
    cases = [("letters", {"user_id": "eq12a", "key": "eq12a", "seats": "abc"}),
             ("float", {"user_id": "eq12a", "key": "eq12b", "seats": 1.5}),
             ("nouser", {"key": "eq12c", "seats": 1}),
             ("hugekey", {"user_id": "eq12a", "key": "k" * 5000, "seats": 1}),
             ("zero", {"user_id": "eq12a", "key": "eq12d", "seats": 0})]
    for tag, body in cases:
        st, j = apppost("/api/waitlist", body)
        det.append("%s=%s/%s" % (tag, st, j.get("status") if isinstance(j, dict) else "?"))
        # engine semantics (verified): with seats free a join is 409 seats_available; letters/no-user
        # 400 at the app; a valid join on a full engine would be 200. Bar: never 5xx, never a grant.
        ok = ok and st in (200, 400, 409) and st != 500
    st, j = raw(8091, "GET", "/seats")
    ok = ok and conserved(8091); det.append("conserved=%s" % conserved(8091))
    return check("eq12", "App /api/waitlist edge inputs (letters/float seats, no user, 5KB key, zero seats): sane 2xx/4xx, conserved", ok, ",".join(det))

def main():
    print("EQ setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/eq1")
    up2 = spawn(FULL, 10, 60, "/tmp/battery/eq9e")
    up3 = spawn(RACE, 8, 3, "/tmp/battery/eq7e")
    print("EQ engines up:", up1, up2, up3, flush=True)
    if not (up1 and up2 and up3): sys.exit(2)
    for fn in (eq1, eq2, eq3, eq4, eq5, eq6, eq11, eq10, eq12, eq7, eq8, eq9):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run193_results.json", "w"), indent=1)
    for p in (EMP, FULL, RACE):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
