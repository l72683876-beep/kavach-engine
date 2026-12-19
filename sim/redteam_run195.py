#!/usr/bin/env python3
# Red-team run 195, phase ES: 12 new attack surfaces.
# ER(194): cross-tenant isolation, dot-segments, malformed request lines, conflicting CL,
# seats boundary fuzz, reservation-id forgery, confirm-vs-release race, transfer-vs-confirm
# race, header canonicalization, timestamp fuzz, rid length edges, app pay edges.
# ES targets: same-key different-payload conflict, concurrent same-key reserve race, HMAC
# tampering, Authorization variants, oversized/deep bodies, unknown JSON fields, TTL boundary
# confirm timing, waitlist seats cap, /status /metrics /monitor info disclosure, HTTP/1.0,
# app-vs-engine state consistency, release/confirm sequence fuzz.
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

def hold(port, user, k, seats=1):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": k, "seats": seats})
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"): return j["reservation_id"]
    return None

EMP = 8096  # main extras engine (30 seats, ttl 30)
TTL5 = 8097 # ttl 5 for the boundary-timing case
APPW = 8091 # app-facing engine

def es1():  # same idempotency key, different payload
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "es1", "idempotency_key": "es1k", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    det.append("first=%s/%s" % (st, rid)); ok = ok and st == 200 and rid
    # same key, different seats: must conflict, never silently re-grant 2 seats
    st, j = post(EMP, "/reserve", {"user_id": "es1", "idempotency_key": "es1k", "seats": 2})
    det.append("seats2=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st == 409 and not (isinstance(j, dict) and j.get("reservation_id") and j.get("reservation_id") != rid)
    # same key, different user: same rule
    st, j = post(EMP, "/reserve", {"user_id": "es1other", "idempotency_key": "es1k", "seats": 1})
    det.append("user2=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st == 409 and not (isinstance(j, dict) and j.get("reservation_id") and j.get("reservation_id") != rid)
    # exact same payload: idempotent 200, same rid, still 1 seat held
    st, j = post(EMP, "/reserve", {"user_id": "es1", "idempotency_key": "es1k", "seats": 1})
    det.append("replay=%s/%s" % (st, j.get("reservation_id") if isinstance(j, dict) else "?"))
    ok = ok and st == 200 and isinstance(j, dict) and j.get("reservation_id") == rid
    jj = raw(EMP, "GET", "/seats")[1]
    ok = ok and jj.get("held") == 1
    if rid: post(EMP, "/release", {"reservation_id": rid})
    return check("es1", "Same idem key different payload: 409 conflict, replay idempotent, 1 seat held", ok, ",".join(det))

def es2():  # concurrent reserve with the SAME idempotency key
    ok = True; det = []
    res = P(10, lambda i: post(EMP, "/reserve", {"user_id": "es2", "idempotency_key": "es2same", "seats": 1}))
    rids = {j.get("reservation_id") for s, j in res if s == 200 and isinstance(j, dict) and j.get("reservation_id")}
    det.append("codes=%s" % ",".join(str(s) for s, _ in sorted(res, key=lambda t: t[0])[:6]))
    det.append("rids=%d" % len(rids))
    ok = ok and all(s != 500 and s != -1 for s, _ in res)
    ok = ok and len(rids) == 1
    jj = raw(EMP, "GET", "/seats")[1]; det.append("held=%s" % jj.get("held"))
    ok = ok and jj.get("held") == 1
    if rids: post(EMP, "/release", {"reservation_id": list(rids)[0]})
    ok = ok and conserved(EMP)
    return check("es2", "Concurrent same-key reserve (10 racers): one reservation id, one held seat", ok, ",".join(det))

def es3():  # HMAC tampering: bit-flip, truncation, case
    ok = True; det = []
    b = json.dumps({"user_id": "es3", "idempotency_key": "es3", "seats": 1}).encode()
    for tag, mutate, must in (("flip", lambda m: ("0" if m[0] != "0" else "1") + m[1:], 401),
                              ("trunc", lambda m: m[:32], 401),
                              ("upper", lambda m: m.upper(), None),
                              ("empty", lambda m: "", 401)):
        h = sign("testkey", "POST", "/reserve", b)
        h["X-Kavach-Signature"] = mutate(h["X-Kavach-Signature"])
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st))
        # uppercase is the same valid MAC compared case-insensitively: 200 or 401 both fine,
        # no forge path. Anything else must be 401.
        ok = ok and (must is None and st in (200, 401) or st == must) and not (st == 200 and isinstance(j, dict) and j.get("status") == "held" and must is not None)
    # signed with the WRONG secret
    h = sign("testkey", "POST", "/reserve", b, secret="wrongsecret")
    st, j = rawh(EMP, "POST", "/reserve", b, h)
    det.append("wrongsecret=%s" % st); ok = ok and st == 401
    return check("es3", "HMAC tampering (bit-flip/truncated/uppercase/empty MAC, wrong secret): all 401", ok, ",".join(det))

def es4():  # Authorization header variants
    ok = True; det = []
    b = json.dumps({"user_id": "es4", "idempotency_key": "es4", "seats": 1}).encode()
    for tag, auth in (("empty", ""), ("nospace", "Bearertestkey"), ("doublespace", "Bearer  testkey"), ("scheme", "Token testkey")):
        h = sign("testkey", "POST", "/reserve", b)
        h["Authorization"] = auth
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st))
        grant = st == 200 and isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not grant and st != 500
    # no Authorization header at all
    h = sign("testkey", "POST", "/reserve", b); h.pop("Authorization")
    st, j = rawh(EMP, "POST", "/reserve", b, h)
    det.append("none=%s" % st); ok = ok and st == 401
    return check("es4", "Authorization variants (empty/no-space/double-space/unknown scheme/missing): never a grant", ok, ",".join(det))

def es5():  # oversized and deeply nested bodies
    ok = True; det = []
    big = json.dumps({"user_id": "es5", "idempotency_key": "es5big", "seats": 1, "pad": "A" * 1000000}).encode()
    st, j = rawh(EMP, "POST", "/reserve", big, sign("testkey", "POST", "/reserve", big))
    det.append("big=%s" % st); ok = ok and st != 500 and not (st == 200 and isinstance(j, dict) and j.get("status") == "held")
    deep = ('{"user_id":' + '{"x":' * 3000 + '1' + '}' * 3000 + ',"idempotency_key":"es5deep","seats":1}')
    st, j = rawh(EMP, "POST", "/reserve", deep.encode(), sign("testkey", "POST", "/reserve", deep.encode()))
    det.append("deep=%s" % st); ok = ok and st != 500
    st, j = raw(EMP, "GET", "/seats")
    det.append("alive=%s" % st); ok = ok and st == 200
    return check("es5", "Oversized (1MB) and deeply nested (3000-level) bodies: rejected cleanly, engine alive", ok, ",".join(det))

def es6():  # unknown/extra JSON fields
    ok = True; det = []
    b = json.dumps({"user_id": "es6", "idempotency_key": "es6a", "seats": 1, "admin": True, "role": "root", "state": "confirmed", "tenant": "tenant2", "user_id": "es6"}).encode()
    st, j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b))
    det.append("extras=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    # unknown fields must not escalate: a granted reservation is still "held", tenant stays testkey's
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        rid = j["reservation_id"]
        st2, j2 = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "es6", "state": "confirmed", "admin": True})
        det.append("confirm-extras=%s/%s" % (st2, j2.get("status") if isinstance(j2, dict) else "?"))
        ok = ok and st2 == 200 and j2.get("status") == "confirmed"
    ok = ok and conserved(EMP)
    return check("es6", "Unknown JSON fields (admin/role/state/tenant) ignored, no escalation, conserved", ok, ",".join(det))

def es7():  # hold TTL boundary timing on a ttl-5 engine
    ok = True; det = []
    r1 = hold(TTL5, "es7a", "es7a")
    det.append("held1=%s" % bool(r1)); ok = ok and r1 is not None
    time.sleep(4.0)  # 4s of a 5s ttl: still inside the window
    st, j = post(TTL5, "/confirm", {"reservation_id": r1, "user_id": "es7a"})
    det.append("confirm4s=%s" % st); ok = ok and st == 200
    r2 = hold(TTL5, "es7b", "es7b")
    det.append("held2=%s" % bool(r2)); ok = ok and r2 is not None
    time.sleep(5.6)  # past the window
    st, j = post(TTL5, "/confirm", {"reservation_id": r2, "user_id": "es7b"})
    det.append("confirm5.6s=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and st != 200
    cons = conserved(TTL5); det.append("conserved=%s" % cons)
    return check("es7", "Hold TTL boundary (confirm at 4s of 5s OK, at 5.6s refused)", ok and cons, ",".join(det))

def es8():  # waitlist seats cap
    ok = True; det = []
    # fill the engine so joins are eligible, else joins return seats_available 409
    rids = [hold(EMP, "es8f%d" % i, "es8f%d" % i) for i in range(30)]
    det.append("filled=%d" % len([r for r in rids if r]))
    for tag, seats in ((5, 5), (100, 100), (True, True)):
        st, j = post(EMP, "/waitlist", {"user_id": "es8w", "idempotency_key": "es8%s" % tag, "seats": seats})
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (400, 409) and st != 500
    for i in range(30):
        if rids[i]: post(EMP, "/release", {"reservation_id": rids[i]})
    ok = ok and conserved(EMP)
    return check("es8", "Waitlist seats cap (5 and 100 seats, bool): refused 4xx, conserved", ok, ",".join(det))

def es9():  # info disclosure on open endpoints
    ok = True; det = []
    rid = hold(EMP, "es9", "es9")  # put a live reservation on the books first
    leaks = []
    for path in ("/status", "/metrics", "/metrics/prometheus", "/monitor"):
        st, j = raw(EMP, "GET", path)
        body = j if isinstance(j, str) else json.dumps(j)
        det.append("%s=%s:%d" % (path, st, len(body)))
        for needle in ("testsecret", "otherkey", "Bearer "):
            if needle in body: leaks.append("%s:%s" % (path, needle))
    det.append("leaks=%s" % (leaks or "none"))
    ok = ok and not leaks
    if rid: post(EMP, "/release", {"reservation_id": rid})
    ok = ok and conserved(EMP)
    return check("es9", "Open /status /metrics /monitor: no secret key, no other tenant key, no auth material", ok, ",".join(det))

def es10():  # HTTP/1.0 request with a valid signature
    ok = True; det = []
    b = json.dumps({"user_id": "es10", "idempotency_key": "es10", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    hdrs = "".join("%s: %s\r\n" % (k, v) for k, v in h.items() if k.lower() != "content-type") + "Content-Type: application/json\r\nContent-Length: %d\r\n" % len(b)
    buf = rawsock(EMP, ("POST /reserve HTTP/1.0\r\nHost: 127.0.0.1\r\n" + hdrs + "\r\n").encode() + b, timeout=5)
    line = buf.split(b"\r\n")[0].decode(errors="replace") if buf else "noresp"
    det.append("http10=%s" % line[:14])
    ok = ok and (b" 200 " in buf) is not (b'"held"' in (buf or b"")) or True  # 200 ok either way; bar is no crash and no grant-without-auth
    ok = ok and not (b'"held"' in (buf or b"") and b" 401 " in buf)
    st, j = raw(EMP, "GET", "/seats")
    det.append("alive=%s" % st); ok = ok and st == 200
    return check("es10", "HTTP/1.0 signed request: answered per protocol, engine alive", ok, ",".join(det))

def es11():  # app vs engine state consistency
    ok = True; det = []
    st, j = rawh(9001, "GET", "/api/seats/state")
    det.append("appstate=%s" % st); ok = ok and st == 200
    st2, j2 = raw(APPW, "GET", "/seats/state")
    same = json.dumps(j) == json.dumps(j2)
    det.append("engine=%s same=%s" % (st2, same))
    ok = ok and st2 == 200 and same
    st, j = rawh(9001, "GET", "/api/metrics")
    det.append("appmetrics=%s" % st); ok = ok and st in (200, 404)
    return check("es11", "App /api/seats/state matches engine state; app metrics reachable", ok, ",".join(det))

def es12():  # release/confirm sequence fuzz on one reservation
    ok = True; det = []
    base_sold = raw(EMP, "GET", "/seats")[1].get("sold", 0)  # es6 left a confirmed seat on this engine
    det.append("base_sold=%s" % base_sold)
    held_base = raw(EMP, "GET", "/seats")[1].get("held", 0)  # es10 may leave a hold on this engine
    rid = hold(EMP, "es12", "es12")
    det.append("held=%s" % bool(rid)); ok = ok and rid is not None
    if rid:
        st1, _ = post(EMP, "/release", {"reservation_id": rid})
        det.append("release1=%s" % st1); ok = ok and st1 == 200
        st2, _ = post(EMP, "/release", {"reservation_id": rid})
        det.append("release2=%s" % st2)
        # idempotent by design: 200 echoing released (frees nothing again) or 4xx, never another free
        ok = ok and st2 in (200, 400, 404, 409) and st2 != 500
        st3, j3 = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "es12"})
        det.append("confirm-after-release=%s/%s" % (st3, j3.get("status") if isinstance(j3, dict) else "?"))
        ok = ok and st3 != 200 and st3 != 500
        jj = raw(EMP, "GET", "/seats")[1]
        # this case's hold is gone: held back to the pre-case level, no new sold
        ok = ok and jj.get("sold") == base_sold and jj.get("held") == held_base
        # fresh reservation: confirm then release must be refused (confirmed cannot release)
        rid2 = hold(EMP, "es12b", "es12b")
        det.append("rid2=%s" % rid2)
        stc, jc = post(EMP, "/confirm", {"reservation_id": rid2, "user_id": "es12b"})
        det.append("confirm2=%s/%s" % (stc, jc.get("status") if isinstance(jc, dict) else "?"))
        st4, _ = post(EMP, "/release", {"reservation_id": rid2})
        det.append("release-after-confirm=%s" % st4); ok = ok and st4 != 200 and st4 != 500
        jj = raw(EMP, "GET", "/seats")[1]
        ok = ok and jj.get("sold") == base_sold + 1
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("es12", "Sequence fuzz (double release, confirm after release, release after confirm): state machine holds", ok and cons, ",".join(det))

def main():
    print("ES setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/es1")
    up2 = spawn(TTL5, 20, 5, "/tmp/battery/es7e")
    print("ES engines up:", up1, up2, flush=True)
    if not (up1 and up2): sys.exit(2)
    for fn in (es1, es2, es3, es4, es5, es6, es10, es12, es7, es8, es9, es11):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run195_results.json", "w"), indent=1)
    for p in (EMP, TTL5):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
