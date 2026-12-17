#!/usr/bin/env python3
# Red-team run 189, phase EM: 12 new attack surfaces.
# Run 188 (EL) covered: cross-endpoint/cross-tenant idem keys, unicode/ZWJ user_id, seats fuzz on /book,
# HMAC path normalization, idem-after-TTL, freed-seat race, transfer chain, /api/board fuzz,
# webhook same-event-diff-payload, XFF multi-IP, missing seats + 100KB key.
# EM targets surfaces the battery never touches: /reservation, /status, /internal/*, /metrics, /monitor,
# confirm replay, reserve-side seat fuzz, waitlist cancel-vs-promote race, concurrent transfer, sig-body
# mismatch combos, webhook auth variants, read-burst limiter, secret-leak scan.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys
from concurrent.futures import ThreadPoolExecutor

R = {"findings": []}
def check(name, desc, ok=None, detail=""):
    R["findings"].append({"name": name, "pass": bool(ok), "detail": str(detail)[:400]})
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)[:400]) if not ok else ""), flush=True)
    return bool(ok)

def sign(key, method, path, body, secret="testsecret"):
    ts = str(int(time.time())); rid = uuid.uuid4().hex
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}

def rawh(port, method, path, body=b"", headers=None):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request(method, path, body=body if body else None, headers=headers if headers else sign("testkey", method, path, body))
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
    return raw(port, "POST", path, b)

def spawn(port, seats, ttl, cwd):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.4)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(seats), "-workers", "4",
              "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
              "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", str(ttl),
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

EMP = 8096
APP = 9001

def em1():
    spawn(EMP, 5, 30, "/tmp/battery/em1")
    st1, j1 = post(EMP, "/reserve", {"user_id": "em1", "idempotency_key": "em1k", "seats": 1})
    rid = (j1 or {}).get("reservation_id") if isinstance(j1, dict) else None
    ok1 = st1 == 200 and rid
    st2, j2 = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "em1"})
    st3, j3 = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "em1"})
    rep = (st3 == st2) or (isinstance(j3, dict) and j3.get("status") in ("sold", "confirmed"))
    return check("confirm", "confirm replay: double-confirm no 500, idempotent or clean 4xx, conserved",
                 st1 == 200 and st2 != 500 and st3 != 500 and rep and conserved(EMP),
                 "reserve=%s confirm1=%s confirm2=%s rep=%s seats=%s" % (st1, st2, st3, rep, raw(EMP, "GET", "/seats")[1]))

def em2():
    st, j = raw(EMP, "GET", "/seats")
    base = j.get("free")
    cases = [0, 5, -1, "3", [2], 2.5, {}, True, 4.0]
    sts = []
    for v in cases:
        s, _ = post(EMP, "/reserve", {"user_id": "em2", "idempotency_key": "em2k%s" % uuid.uuid4().hex[:6], "seats": v})
        sts.append(s)
    st2, j2 = raw(EMP, "GET", "/seats")
    unchanged = st2 == 200 and j2.get("free") == base
    return check("fuzz", "reserve seat-count fuzz (0/5/-1/str/list/float/dict/bool): all 400, state unchanged",
                 all(s in (400, 422) for s in sts) and unchanged and conserved(EMP),
                 "sts=%s free %s->%s" % (sts, base, j2.get("free")))

def em3():
    spawn(8098, 5, 30, "/tmp/battery/em3")
    fills = {}
    for i in range(5):
        stf, jf = post(8098, "/reserve", {"user_id": "em3f%d" % i, "idempotency_key": "em3f%d" % i, "seats": 1})
        if isinstance(jf, dict): fills["em3f%d" % i] = jf.get("reservation_id")
    wids = {}
    for i in range(3):
        stw, jw = post(8098, "/waitlist", {"user_id": "em3w%d" % i, "idempotency_key": "em3w%d" % i, "seats": 1})
        if isinstance(jw, dict): wids[i] = jw.get("waitlist_id")
    def rel(_):
        return post(8098, "/release", {"reservation_id": fills.get("em3f0")})[0]
    def canc(_):
        return post(8098, "/waitlist/cancel", {"waitlist_id": wids.get(0)})[0]
    outs = P(2, lambda i: (rel, canc)[i](i))
    st, j = raw(8098, "GET", "/seats")
    ok = conserved(8098) and j.get("free") in (0, 1) and -1 not in outs
    return check("race", "waitlist cancel vs promote race: conserved, no crash, free in {0,1}",
                 ok, "outs=%s seats=%s" % (outs, j))

def em4():
    st, j = post(EMP, "/reserve", {"user_id": "em4t1", "idempotency_key": "em4k", "seats": 1})
    rid = (j or {}).get("reservation_id") if isinstance(j, dict) else None
    h2 = sign("otherkey", "GET", "/reservation?id=%s" % rid, b"")
    st2, j2 = rawh(EMP, "GET", "/reservation?id=%s" % rid, b"", h2)
    st3, _ = rawh(EMP, "GET", "/reservation", b"", h2)
    own = rawh(EMP, "GET", "/reservation?id=%s" % rid, b"", sign("testkey", "GET", "/reservation?id=%s" % rid, b""))
    leak = isinstance(j2, dict) and j2.get("reservation_id") == rid
    return check("authz", "cross-tenant /reservation?id= read denied; missing id rejected; owner read OK",
                 st2 in (403, 404) and st3 not in (200, 500, -1) and not leak and own[0] == 200,
                 "other=%s noid=%s owner=%s leak=%s" % (st2, st3, own[0], leak))

def em5():
    st, j = post(EMP, "/reserve", {"user_id": "em5", "idempotency_key": "em5k", "seats": 1})
    rid = (j or {}).get("reservation_id") if isinstance(j, dict) else None
    post(EMP, "/confirm", {"reservation_id": rid, "user_id": "em5"})
    outs = P(2, lambda i: post(EMP, "/transfer", {"reservation_id": rid, "user_id": "em5", "to_user": "em5x%d" % i})[0])
    stf, jf = rawh(EMP, "GET", "/reservation?id=%s" % rid, b"", sign("testkey", "GET", "/reservation?id=%s" % rid, b""))
    owner = (jf or {}).get("user_id") if isinstance(jf, dict) else None
    one = outs.count(200) == 1 and owner in ("em5x0", "em5x1")
    return check("race", "concurrent transfer of one confirmed booking to two users: exactly one winner",
                 one and 500 not in outs and conserved(EMP),
                 "outs=%s owner=%s" % (outs, owner))

def em6():
    body = json.dumps({"user_id": "em6", "idempotency_key": "em6k", "seats": 1}).encode()
    h = sign("testkey", "POST", "/book", body)
    a = rawh(EMP, "POST", "/reserve", body, h)[0]           # sig for /book used on /reserve
    b = rawh(EMP, "POST", "/book", json.dumps({"user_id": "em6b", "idempotency_key": "em6k2", "seats": 1}).encode(), h)[0]  # body swapped
    h2 = sign("testkey", "POST", "/book", body); h2["X-Kavach-Timestamp"] = str(int(time.time()) + 7)
    c = rawh(EMP, "POST", "/book", body, h2)[0]             # ts tampered
    h3 = sign("testkey", "POST", "/book", body); h3["X-Kavach-Request-Id"] = uuid.uuid4().hex
    d = rawh(EMP, "POST", "/book", body, h3)[0]             # rid swapped, sig kept
    h4 = sign("testkey", "POST", "/book", body); h4["Authorization"] = "Bearer otherkey"
    e = rawh(EMP, "POST", "/book", body, h4)[0]             # key swapped, sig kept
    sts = [a, b, c, d, e]
    return check("auth", "sig tamper combos (path/body/ts/rid/key swap): all rejected non-2xx",
                 all(s in (401, 403) for s in sts), "sts=%s" % sts)

def em7():
    st, j = post(EMP, "/reserve", {"user_id": "em7", "idempotency_key": "em7k", "seats": 1})
    h1 = sign("otherkey", "GET", "/status?idempotency_key=em7k", b"")
    a = rawh(EMP, "GET", "/status?idempotency_key=em7k", b"", h1)[0]
    big = "k" * 100000
    b = rawh(EMP, "GET", "/status?idempotency_key=%s" % big, b"", sign("testkey", "GET", "/status?idempotency_key=%s" % big, b""))[0]
    c = rawh(EMP, "GET", "/status?idempotency_key=", b"", sign("testkey", "GET", "/status?idempotency_key=", b""))[0]
    leak = rawh(EMP, "GET", "/status?idempotency_key=em7k", b"", sign("otherkey", "GET", "/status?idempotency_key=em7k", b""))[1]
    leaked = isinstance(leak, dict) and leak.get("user_id") == "em7"
    return check("authz", "cross-tenant /status?idem denied; huge/empty key no 500",
                 a in (403, 404) and b in (400, 404, 414, 422) and c in (400, 404, 422) and not leaked,
                 "other=%s big=%s empty=%s leaked=%s" % (a, b, c, leaked))

def em8():
    cases = ["limit=1e3", "offset=1e300", "limit=0x10", "offset=-0", "limit=%E0%A4%95", "limit=NaN"]
    sts = []
    for q in cases:
        s, _ = raw(APP, "GET", "/api/board?" + q)
        sts.append(s)
    alive = raw(APP, "GET", "/")[0] == 200
    return check("app", "app /api/board injection params: no 500, app alive",
                 alive and all(s in (400, 404, 422) for s in sts), "sts=%s alive=%s" % (sts, alive))

def em9():
    def wh(qs, body):
        try:
            c = http.client.HTTPConnection("127.0.0.1", APP, timeout=10)
            c.request("POST", "/api/kavach-webhook" + qs, body=body, headers={"Content-Type": "application/json"})
            r = c.getresponse(); d = r.read(); c.close()
            return r.status
        except Exception:
            return -1
    a = wh("", b'{"event":"booking.confirmed","event_id":"em9a"}')
    b = wh("?token=wrongtoken", b'{"event":"booking.confirmed","event_id":"em9b"}')
    c = wh("?token=whsec-redtest", b"")
    d = wh("?token=whsec-redtest&x=1", b'{"event":"booking.confirmed","event_id":"em9d"}')
    sts = [a, b, c, d]
    alive = raw(APP, "GET", "/")[0] == 200
    return check("app", "webhook auth variants (none/wrong/empty-body/extra-query): no 500, app alive",
                 alive and all(s in (200, 400, 401, 403) for s in sts), "sts=%s" % sts)

def em10():
    sts = [raw(EMP, "GET", "/seats")[0] for _ in range(200)]
    n429 = sts.count(429); n5xx = sum(1 for s in sts if s >= 500)
    st, j = raw(EMP, "GET", "/seats")
    return check("rate", "200x GET /seats burst: no 5xx, limiter sane, engine alive+conserved",
                 n5xx == 0 and st == 200 and conserved(EMP), "429=%d 5xx=%d final=%s" % (n429, n5xx, j))

def em11():
    g = json.dumps({"garbage": [1, 2, {"x": None}]}).encode()
    sts = []
    for path in ("/internal/replicate", "/internal/promote", "/internal/waitlist-serve"):
        sts.append(rawh(EMP, "POST", path, g, {"Content-Type": "application/json"})[0])
        sts.append(rawh(EMP, "GET", path, b"", {})[0])
    st, j = raw(EMP, "GET", "/seats")
    return check("internal", "unauth /internal/* POST+GET: all rejected, engine alive+conserved",
                 all(s not in (200, 201, 202, 204) for s in sts) and st == 200 and conserved(EMP),
                 "sts=%s" % sts)

def em12():
    blobs = []
    for path, method in (("/metrics", "GET"), ("/metrics/prometheus", "GET"), ("/status", "GET"), ("/monitor", "GET")):
        st, j = rawh(EMP, method, path, b"", {})
        blobs.append(str(j))
        st2, j2 = raw(EMP, method, path)
        blobs.append(str(j2))
    joined = " ".join(blobs)
    leaked = any(t in joined for t in ("testsecret", "testkey:tenant1", "otherkey:tenant2", "hmac-secret"))
    return check("leak", "metrics/status/monitor (auth+unauth) leak no secrets",
                 not leaked, ("LEAK" if leaked else "clean") + " sample=" + joined[:200])

def main():
    print("EXTRAS setup: spawning dedicated engines", flush=True)
    up = spawn(EMP, 30, 30, "/tmp/battery/em1")
    print("EM engine up:", up, flush=True)
    if not up: sys.exit(2)
    for fn in (em1, em2, em3, em4, em5, em6, em7, em8, em9, em10, em11, em12):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run189_results.json", "w"), indent=1)
    for f in R["findings"]:
        if not f["pass"]: print("FAIL " + f["name"] + " :: " + f["detail"], flush=True)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % EMP], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "addr 127.0.0.1:8098"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
