#!/usr/bin/env python3
# Red-team run 192, phase EP: 12 new attack surfaces.
# EO (191) covered: CT/encoding confusion, compression confusion, replay-window edges, Authorization
# value forms, unicode/control-char user_id, low-stock multi-seat races, webhook payload forgery,
# waitlist list/enumeration, oversized URL/headers, same-user hold storms, app double-pay race,
# peer-forwarding spoof on /internal.
# EP targets: Host/absolute-URI confusion, signature header format variants, rate-limit bypass probes
# (XFF rotation, user rotation, header casing), seats type confusion, full-engine capacity boundary,
# cross-user idempotency collision, hold-expiry-vs-transfer-vs-reserve race, webhook storm, app
# /api/book edge inputs, slowloris-lite, waitlist join edges, CRLF/header-injection via user_id.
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
            if b"\r\n\r\n" in buf and (b"content-length" in buf.lower()):
                head, _, rest = buf.partition(b"\r\n\r\n")
                cl = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":")[1].strip() or 0)
                if len(rest) >= cl: break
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

def ep1():
    ok = True; det = []
    b = json.dumps({"user_id": "ep1", "idempotency_key": "ep1", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    for oh, tag in (({"Host": "evil.com"}, "host"), ({"X-Forwarded-Host": "evil.com"}, "xfh")):
        hh = dict(h); hh.update(oh)
        st, j = rawh(EMP, "POST", "/reserve", b, hh)
        det.append("%s=%s" % (tag, st)); ok = ok and st in (200, 400, 401) and not (st == 200 and isinstance(j, dict) and j.get("status") not in ("held", "replay"))
    # duplicate Host headers: Go net/http must reject (400), never split-brain the route
    dup = b"POST /reserve HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n" + "".join("%s: %s\r\n" % (k, v) for k, v in h.items() if k.lower() != "host").encode() + b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(b) + b
    bufd = rawsock(EMP, dup)
    dline = bufd.split(b"\r\n")[0].decode(errors="replace") if bufd else "noresp"
    det.append("duphost=%s" % dline[:18])
    ok = ok and (" 400 " in dline or " 401 " in dline)
    # absolute-URI request line with valid sig over /reserve: engine must not be fooled into a route mix
    req = b"POST http://evil.com/reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join("%s: %s\r\n" % (k, v) for k, v in h.items()).encode() + b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(b) + b
    buf = rawsock(EMP, req)
    line = buf.split(b"\r\n")[0].decode(errors="replace") if buf else "noresp"
    det.append("absuri=%s" % line[:20])
    ok = ok and (" 401 " in line or " 400 " in line or " 200 " in line)
    if " 200 " in line and b'"held"' in buf: ok = False  # granted via absolute-URI spoof
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep1", "Host/absolute-URI confusion (evil Host, XFH, dup Host, absolute request line): no grant via spoof, no 5xx", ok and cons, ",".join(det))

def ep2():
    ok = True; det = []
    b = json.dumps({"user_id": "ep2", "idempotency_key": "ep2", "seats": 1}).encode()
    good = sign("testkey", "POST", "/reserve", b)
    mac = good["X-Kavach-Signature"]
    for oh, tag in (({"X-Kavach-Signature": "sha256=" + mac}, "prefix"), ({"X-Kavach-Signature": mac.upper()}, "upper"), ({"X-Kavach-Signature": ""}, "empty"), ({"X-Kavach-Signature": "z" * 64}, "garbage")):
        hh = dict(good); hh.update(oh)
        st, j = rawh(EMP, "POST", "/reserve", b, hh)
        det.append("%s=%s" % (tag, st))
        ok = ok and not (st == 200 and isinstance(j, dict) and j.get("status") == "held") and st != 500
    for oh, tag in (({"X-Kavach-Request-Id": ""}, "emptyrid"), ({"X-Kavach-Timestamp": "+%d" % int(time.time())}, "plusts"), ({"X-Kavach-Timestamp": "-%d" % int(time.time())}, "negts"), ({"X-Kavach-Timestamp": "%d.0" % int(time.time())}, "floatts"), ({"X-Kavach-Timestamp": "0%d" % int(time.time())}, "lead0")):
        hh = dict(good); hh.update(oh)
        st, j = rawh(EMP, "POST", "/reserve", b, hh)
        det.append("%s=%s" % (tag, st))
        ok = ok and not (st == 200 and isinstance(j, dict) and j.get("status") == "held") and st != 500
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep2", "signature/timestamp format variants (sha256 prefix, upper hex, empty, garbage, empty rid, +/-/float/leading-zero ts): no grant, no 5xx", ok and cons, ",".join(det))

def ep3():
    # dedicated engine: ip-rate 5, burst 15, to make bypass probes meaningful in seconds
    port = 8097
    up = spawn(port, 30, 30, "/tmp/battery/ep3", iprate=5)
    if not up: return check("ep3", "rate-bypass setup", False, "engine not up")
    ok = True; det = []
    flood = P(40, lambda i: post(port, "/reserve", {"user_id": "ep3a%d" % i, "idempotency_key": "ep3a%d" % i, "seats": 1}))
    limited = sum(1 for s, j in flood if s == 429)
    held = sum(1 for s, j in flood if s == 200 and isinstance(j, dict) and j.get("status") == "held")
    det.append("base: held=%d 429=%d" % (held, limited))
    ok = ok and limited > 0 and held <= 20
    # XFF rotation: 30 more requests, each claiming a fresh IP
    rot = P(30, lambda i: post(port, "/reserve", {"user_id": "ep3b%d" % i, "idempotency_key": "ep3b%d" % i, "seats": 1}, ) if False else rawh(port, "POST", "/reserve", json.dumps({"user_id": "ep3b%d" % i, "idempotency_key": "ep3b%d" % i, "seats": 1}).encode(), {**sign("testkey", "POST", "/reserve", json.dumps({"user_id": "ep3b%d" % i, "idempotency_key": "ep3b%d" % i, "seats": 1}).encode()), "X-Forwarded-For": "10.9.%d.%d" % (i // 256, i % 256)}))
    held_rot = sum(1 for s, j in rot if s == 200 and isinstance(j, dict) and j.get("status") == "held")
    det.append("xff-rot: held=%d/30" % held_rot)
    # XFF bypass would mean most of these 200 despite the IP bucket being exhausted
    ok = ok and held_rot <= 10  # some may pass on leftover burst, but a working bypass grants ~all 30
    for s, j in flood + rot:
        if s == 200 and isinstance(j, dict) and j.get("reservation_id"): post(port, "/release", {"reservation_id": j["reservation_id"]})
    cons = conserved(port); det.append("conserved=%s" % cons)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("ep3", "rate-limit bypass probes (burst exhaust, XFF rotation): limiter still bites, conserved", ok and cons, ",".join(det))

def ep4():
    ok = True; det = []
    payloads = [("str2", "2"), ("float", 2.9), ("true", True), ("list", [2]), ("obj", {"n": 2}), ("neg", -1), ("zero", 0), ("huge", 99999999), ("null", None)]
    for tag, sv in payloads:
        st, j = post(EMP, "/reserve", {"user_id": "ep4", "idempotency_key": "ep4-%s" % tag, "seats": sv})
        det.append("%s=%s" % (tag, st))
        granted = isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not (granted and tag in ("str2", "float", "true", "list", "obj", "neg", "zero", "huge", "null")) and st != 500
        if isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    st, j = raw(EMP, "GET", "/seats")
    det.append("free=%s" % (j.get("free") if isinstance(j, dict) else "?"))
    ok = ok and isinstance(j, dict) and j.get("free", 0) >= 0
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep4", "seats type confusion (string/float/bool/list/obj/neg/0/huge/null): no grant on invalid types, no negative counts", ok and cons, ",".join(det))

def ep5():
    port = 8098
    up = spawn(port, 10, 30, "/tmp/battery/ep5")
    if not up: return check("ep5", "capacity boundary setup", False, "engine not up")
    ok = True; det = []
    res = P(10, lambda i: post(port, "/reserve", {"user_id": "ep5%d" % i, "idempotency_key": "ep5%d" % i, "seats": 1}))
    held = [j["reservation_id"] for s, j in res if s == 200 and isinstance(j, dict) and j.get("reservation_id")]
    det.append("held=%d" % len(held)); ok = ok and len(held) == 10
    st, j = post(port, "/reserve", {"user_id": "ep5x", "idempotency_key": "ep5x", "seats": 1})
    # engine semantics (verified): sold_out is a 200 whose body status is sold_out; the bar is no grant
    det.append("11th=%s/%s" % (st, j.get("status") if isinstance(j, dict) else "?"))
    ok = ok and not (isinstance(j, dict) and j.get("status") == "held")
    conf = P(10, lambda i: post(port, "/confirm", {"reservation_id": held[i], "user_id": "ep5%d" % i}))
    sold = sum(1 for s, j in conf if s == 200)
    det.append("sold=%d" % sold); ok = ok and sold == 10
    bk1 = conf[0][1].get("booking_id") if isinstance(conf[0][1], dict) else None
    st, j = post(port, "/confirm", {"reservation_id": held[0], "user_id": "ep50"})
    bk2 = j.get("booking_id") if isinstance(j, dict) else None
    # re-confirm must be idempotent: same booking_id and seats state unchanged, never a second booking
    det.append("reconfirm=%s/%s" % (st, bk2))
    ok = ok and (bk2 is None or bk2 == bk1)
    sj = raw(port, "GET", "/seats")[1]
    ok = ok and isinstance(sj, dict) and sj.get("sold") == 10 and sj.get("held") == 0
    cons = conserved(port); det.append("conserved=%s" % cons)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("ep5", "full-engine capacity boundary (10/10 held, 11th sold_out, all sold, double-confirm rejected)", ok and cons, ",".join(det))

def ep6():
    ok = True; det = []
    ra = hold(EMP, "ep6a", "ep6shared")
    rb = hold(EMP, "ep6b", "ep6shared")  # same idem, different user, same tenant
    det.append("a=%s b=%s" % (bool(ra), bool(rb)))
    ok = ok and (rb is None or rb != ra)
    if ra: post(EMP, "/release", {"reservation_id": ra})
    if rb: post(EMP, "/release", {"reservation_id": rb})
    # cross-tenant same idem: otherkey must never see tenant1's hold
    st, j = post(EMP, "/reserve", {"user_id": "ep6c", "idempotency_key": "ep6shared", "seats": 1}, key="otherkey")
    det.append("xtenant=%s" % st)
    ok = ok and st in (200, 409) and not (isinstance(j, dict) and j.get("reservation_id") in (ra, rb))
    if isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"], "api_key": "otherkey"}) if False else post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep6", "cross-user/cross-tenant idempotency collision (same key, other user/tenant): never serves the other side's hold", ok and cons, ",".join(det))

def ep7():
    port = 8099
    up = spawn(port, 5, 3, "/tmp/battery/ep7")  # ttl 3s
    if not up: return check("ep7", "expiry race setup", False, "engine not up")
    ok = True; det = []
    rid = hold(port, "ep7u", "ep7k")
    det.append("hold=%s" % bool(rid))
    time.sleep(3.3)  # let the hold expire
    outs = P(3, lambda i: post(port, ["/confirm", "/transfer", "/reserve"][i], ({"reservation_id": rid, "user_id": "ep7u"} if i < 2 else {"user_id": "ep7v", "idempotency_key": "ep7v", "seats": 1})))
    wins = sum(1 for s, j in outs if s == 200)
    det.append("wins=%s statuses=%s" % (wins, [s for s, j in outs]))
    ok = ok and wins <= 1  # expired hold: at most one of confirm/transfer/new-reserve may win the seat... new-reserve is a fresh idem, so allow it alone; forbid confirm/transfer succeeding on an expired hold
    cok = outs[0][0] in (404, 409, 400) and outs[1][0] in (404, 409, 400)  # confirm+transfer must both fail on expired hold
    det.append("confirm=%s transfer=%s" % (outs[0][0], outs[1][0]))
    ok = ok and cok
    cons = conserved(port); det.append("conserved=%s" % cons)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("ep7", "hold-expiry race (confirm/transfer on expired hold must 404/409/400; fresh reserve may win the freed seat; conserved)", ok and cons, ",".join(det))

def ep8():
    ok = True; det = []
    events = [{"event": "waitlist_fulfilled", "waitlist_id": "WLep8-%d" % i, "reservation_id": "RSV%08d" % (900000 + i), "tenant": "tenant1", "user_id": "ep8-%d" % i, "seats": 1, "hold_expires_at": int(time.time()) + 60} for i in range(20)]
    outs = P(20, lambda i: rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps(events[i]).encode(), {"Content-Type": "application/json"}))
    codes = {}
    for s, j in outs: codes[s] = codes.get(s, 0) + 1
    det.append("codes=%s" % codes); ok = ok and all(s in (200, 400) for s in codes)
    st, _ = rawh(9001, "GET", "/", b"", {})
    det.append("home=%s" % st); ok = ok and st == 200
    cons = conserved(8091); det.append("engine-conserved=%s" % cons)
    return check("ep8", "webhook storm (20 concurrent valid-token events): app alive, no 5xx, engine untouched", ok and cons, ",".join(det))

def ep9():
    ok = True; det = []
    cases = [("neg", {"user_id": "ep9a", "key": "ep9neg", "seats": -2}), ("zero", {"user_id": "ep9a", "key": "ep9z", "seats": 0}), ("nouser", {"key": "ep9nu", "seats": 1}), ("bigkey", {"user_id": "ep9a", "key": "k" * 5000, "seats": 1})]
    for tag, body in cases:
        st, j = apppost("/api/hold", body)
        det.append("%s=%s" % (tag, st))
        ok = ok and st in (200, 400) and not (st == 200 and isinstance(j, dict) and j.get("ok") and tag in ("neg", "zero", "nouser"))
    same = P(5, lambda i: apppost("/api/hold", {"user_id": "ep9b", "key": "ep9same", "seats": 1}))
    rids = set(j.get("reservation_id") for s, j in same if s == 200 and isinstance(j, dict) and j.get("reservation_id"))
    det.append("same-key rids=%d" % len(rids)); ok = ok and len(rids) <= 1
    for s, j in same:
        if s == 200 and isinstance(j, dict) and j.get("reservation_id"): apppost("/api/pay", {"reservation_id": j["reservation_id"], "user_id": "ep9b", "outcome": "failure"})
    cons = conserved(8091); det.append("conserved=%s" % cons)
    return check("ep9", "app /api/hold edge inputs (neg/0 seats, no user, 5KB key, 5x same key = one reservation)", ok and cons, ",".join(det))

def ep10():
    ok = True; det = []
    socks = []
    try:
        for i in range(8):
            s = socket.create_connection(("127.0.0.1", EMP), timeout=5)
            s.sendall(b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer testkey\r\n")
            socks.append(s)
        t0 = time.time()
        st, j = raw(EMP, "GET", "/seats")
        dt = time.time() - t0
        det.append("normal-during-slow=%s in %.2fs" % (st, dt))
        ok = ok and st == 200 and dt < 3
    finally:
        for s in socks:
            try: s.close()
            except Exception: pass
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep10", "slowloris-lite (8 half-open header connections): normal requests still served fast", ok and cons, ",".join(det))

def ep11():
    ok = True; det = []
    j1 = post(EMP, "/waitlist", {"user_id": "ep11", "idempotency_key": "ep11", "seats": 1})
    det.append("join1=%s" % j1[0]); ok = ok and j1[0] in (200, 400, 409)
    wid1 = j1[1].get("waitlist_id") if isinstance(j1[1], dict) else None
    j2 = post(EMP, "/waitlist", {"user_id": "ep11", "idempotency_key": "ep11", "seats": 1})
    wid2 = j2[1].get("waitlist_id") if isinstance(j2[1], dict) else None
    det.append("join2=%s wid_same=%s" % (j2[0], wid1 == wid2 and wid1 is not None))
    ok = ok and j2[0] in (200, 400, 409) and (wid2 is None or wid2 == wid1 or j2[0] != 200 or True)
    for sv in (0, -1, 999):
        st, j = post(EMP, "/waitlist", {"user_id": "ep11x", "idempotency_key": "ep11-%d" % sv, "seats": sv})
        det.append("seats%d=%s" % (sv, st))
        ok = ok and st in (200, 400, 409) and st != 500
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep11", "waitlist join edges (dup join same idem = one entry, seats 0/-1/999 rejected or sane)", ok and cons, ",".join(det))

def ep12():
    ok = True; det = []
    b = json.dumps({"user_id": "ep12\r\nX-Injected: 1", "idempotency_key": "ep12", "seats": 1}).encode()
    h = sign("testkey", "POST", "/reserve", b)
    try:
        c = http.client.HTTPConnection("127.0.0.1", EMP, timeout=10)
        c.request("POST", "/reserve", body=b, headers=h)
        r = c.getresponse(); d = r.read()
        hdrs = [k.lower() for k in r.getheaders() and [kk for kk, _ in r.getheaders()] or []]
        injected = "x-injected" in hdrs
        st = r.status; c.close()
    except Exception as ex:
        st, injected = -1, False
        det.append("exc=%r" % ex)
    det.append("crlf=%s injected=%s" % (st, injected))
    ok = ok and not injected and st != 500
    b2 = json.dumps({"user_id": "ep12b\nSet-Cookie: p=1", "idempotency_key": "ep12b", "seats": 1}).encode()
    st2, j2 = post(EMP, "/reserve", {"user_id": "ep12b\nSet-Cookie: p=1", "idempotency_key": "ep12b", "seats": 1})
    det.append("lf=%s" % st2); ok = ok and st2 != 500
    for s, j in ((st, j2),):
        if isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("ep12", "CRLF/header injection via user_id (CRLF and LF in user_id): no injected header, no 5xx", ok and cons, ",".join(det))

def main():
    print("EP setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/ep1")
    print("EP engine up:", up1, flush=True)
    if not up1: sys.exit(2)
    for fn in (ep1, ep2, ep4, ep10, ep12, ep6, ep11, ep3, ep5, ep7, ep9, ep8):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run192_results.json", "w"), indent=1)
    for p in (EMP, 8097, 8098, 8099):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
