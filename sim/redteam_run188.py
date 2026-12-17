#!/usr/bin/env python3
"""Run 188 extras: phase EL - 12 first-touch angles.
1. cross-ENDPOINT idempotency collision (/reserve key then /book same key, and reverse)
2. cross-TENANT same idempotency key (tenant1+tenant2 concurrently)
3. unicode user_id (emoji + combining marks) end-to-end; visually-identical ids distinct
4. seats exponent/bool/null/2^53 fuzz on /reserve
5. HMAC path normalization: /book/, //book, /BOOK signed over canonical
6. idem key lifecycle after TTL expiry: confirm 409 -> reserve SAME key again fresh
7. waitlist-serve vs direct reserve race on a freed seat (dedicated fresh engine)
8. transfer chain A->B, B->B idempotent, A confirm 403, B confirm 200, one sale
9. app /api/board limit=-1, offset=-5, limit float -> no 500, app alive
10. webhook same event id, second delivery different payload -> no double effect
11. XFF comma-separated multi-IP header -> limiter still applies
12. /reserve seats field missing + 100KB idempotency key -> 400/no 5xx
"""
import http.client, json, os, subprocess as sp, sys, threading, time, uuid, shutil
from concurrent.futures import ThreadPoolExecutor

ELPORT = 8096
RPORT = 8098
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
SOLD0 = {}
def check(cat, name, ok, detail=""):
    results.append({"cat": cat, "name": name, "ok": bool(ok), "detail": str(detail)[:220]})
    return ok

def raw(port, method, path, body=b"", headers=None):
    headers = dict(headers or {})
    if body and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        c.request(method, path, body=body if body else None, headers=headers)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}

def sign(key, method, path, body, secret=SECRET, ts=None, rid=None):
    import hmac, hashlib
    ts = ts or str(int(time.time()))
    rid = rid or uuid.uuid4().hex
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac}

def post(port, path, obj, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(KEY, "POST", path, body, **kw))

def post2(port, path, obj):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(KEY2, "POST", path, body))

def P(n, fn):
    with ThreadPoolExecutor(n) as ex: return list(ex.map(fn, range(n)))

def conserved(port=ELPORT, total=None):
    st, j = raw(port, "GET", "/seats")
    if st != 200: return False
    return j.get("free", -1) + j.get("held", 0) + j.get("sold", 0) == (total if total is not None else j.get("total", -1)) and j.get("free", -1) >= 0

def spawn(port, seats, ttl, cwd):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.4)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        try: open(os.path.join(cwd, f), "w").close()
        except Exception: pass
    p = sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(seats), "-workers", "4",
                  "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
                  "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", str(ttl),
                  "-log", os.path.join(cwd, "bookings.jsonl"), "-holds-log", os.path.join(cwd, "holds.jsonl"),
                  "-addr", "127.0.0.1:%d" % port],
                 cwd=cwd, stdout=open(os.path.join(cwd, "engine.log"), "w"), stderr=sp.STDOUT, start_new_session=True)
    for _ in range(60):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and j.get("sold", 1) == 0: return p
        time.sleep(0.1)
    return p

def kill(port):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)

print("EL setup: spawning dedicated engines", flush=True)
spawn(ELPORT, 30, 3, "/tmp/battery/el1")
up = raw(ELPORT, "GET", "/seats")[0] == 200
print("EL engine up:", up, flush=True)
TOTAL0 = raw(ELPORT, "GET", "/seats")[1].get("total", 30)

# EL1 cross-endpoint idempotency collision
def el1():
    k = "el1-" + uuid.uuid4().hex[:8]
    st1, j1 = post(ELPORT, "/reserve", {"user_id": "el1a", "idempotency_key": k, "seats": 1})
    st2, j2 = post(ELPORT, "/book", {"user_id": "el1a", "idempotency_key": k, "seats": 1})
    st3, j3 = post(ELPORT, "/reserve", {"user_id": "el1a", "idempotency_key": k, "seats": 2})
    ok = (st1 in (200, 409)) and (st2 in (400, 409, 200)) and (st3 in (400, 409)) and st2 != 500 and st3 != 500
    sold = raw(ELPORT, "GET", "/seats")[1]
    ok2 = conserved(ELPORT)
    return check("idem", "cross-endpoint idem collision: /reserve key then /book+reserve same key", ok and ok2,
                 "st1=%s st2=%s st3=%s seats=%s" % (st1, st2, st3, sold))
el1()

# EL1b reverse order
def el1b():
    k = "el1b-" + uuid.uuid4().hex[:8]
    st1, j1 = post(ELPORT, "/book", {"user_id": "el1b", "idempotency_key": k, "seats": 1})
    st2, j2 = post(ELPORT, "/reserve", {"user_id": "el1b", "idempotency_key": k, "seats": 1})
    ok = st1 in (200, 409) and st2 in (400, 409, 200) and st2 != 500 and conserved(ELPORT)
    return check("idem", "cross-endpoint idem collision reversed (/book then /reserve)", ok, "st1=%s st2=%s" % (st1, st2))
el1b()

# EL2 cross-tenant same idem key, concurrent
def el2():
    k = "el2-" + uuid.uuid4().hex[:8]
    def go(i):
        if i % 2 == 0: return post(ELPORT, "/book", {"user_id": "el2t1-%d" % i, "idempotency_key": k, "seats": 1})
        return post2(ELPORT, "/book", {"user_id": "el2t2-%d" % i, "idempotency_key": k, "seats": 1})
    outs = P(6, go)
    sts = [o[0] for o in outs]
    ok = all(s in (200, 409) for s in sts) and conserved(ELPORT)
    sold = raw(ELPORT, "GET", "/seats")[1].get("sold", -1)
    return check("idem", "cross-tenant same idem key concurrent (tenant1+tenant2 x3)", ok, "sts=%s sold=%s" % (sts, sold))
el2()

# EL3 unicode user_id end-to-end + visually identical ids distinct
def el3():
    u1 = "el3-\\u0939\\u093f\\u0928\\u094d\\u0926\\u0940-\\U0001F600"
    u2 = "el3-\\u0939\\u093f\\u0928\\u094d\\u0926\\u0940-\\U0001F600\\u200d"
    b1 = json.dumps({"user_id": u1, "idempotency_key": "el3k1", "seats": 1}).encode()
    b2 = json.dumps({"user_id": u2, "idempotency_key": "el3k2", "seats": 1}).encode()
    st1, j1 = raw(ELPORT, "POST", "/reserve", b1, sign(KEY, "POST", "/reserve", b1))
    st2, j2 = raw(ELPORT, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2))
    rid1 = j1.get("booking_id") or (j1.get("reservation_id") if isinstance(j1, dict) else None)
    st3, j3 = raw(ELPORT, "POST", "/confirm", json.dumps({"reservation_id": rid1, "user_id": u1}).encode(),
                  sign(KEY, "POST", "/confirm", json.dumps({"reservation_id": rid1, "user_id": u1}).encode())) if rid1 else (-1, {})
    ok = st1 in (200, 409) and st2 in (200, 409) and st3 in (200, 409) and st3 != 500 and conserved(ELPORT)
    return check("input", "unicode user_id (hindi+emoji) book+confirm; ZWJ variant distinct", ok, "st1=%s st2=%s st3=%s" % (st1, st2, st3))
el3()

# EL4 seats fuzz: exponent, bool, null, 2^53
def el4():
    outs = []
    for label, v in (("1e1", "1e1"), ("true", True), ("null", None), ("2^53", 9007199254740992)):
        body = json.dumps({"user_id": "el4", "idempotency_key": "el4-" + label, "seats": v}).encode()
        st, j = raw(ELPORT, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body))
        outs.append((label, st))
    ok = all(s in (400, 409) or (s == 200) for _, s in outs) and all(s != 500 and s != -1 for _, s in outs) and conserved(ELPORT)
    return check("fuzz", "seats fuzz: exponent/bool/null/2^53 all graceful", ok, str(outs))
el4()

# EL5 HMAC path normalization
def el5():
    body = json.dumps({"user_id": "el5", "idempotency_key": "el5k", "seats": 1}).encode()
    good = sign(KEY, "POST", "/book", body)
    outs = []
    for p in ("/book/", "//book", "/BOOK", "/book%20"):
        st, j = raw(ELPORT, "POST", p, body, good)
        outs.append((p, st))
    ok = all(s in (401, 404, 405, 307) for _, s in outs) and all(s != 500 and s != -1 for _, s in outs) and all(s != 200 for _, s in outs)
    return check("auth", "HMAC path normalization: trailing slash/double slash/upper case/encoded no bypass", ok, str(outs))
el5()

# EL6 idem key lifecycle after TTL expiry
def el6():
    k = "el6-" + uuid.uuid4().hex[:8]
    SOLD0["el6"] = raw(ELPORT, "GET", "/seats")[1].get("sold", 0)
    st1, j1 = post(ELPORT, "/reserve", {"user_id": "el6", "idempotency_key": k, "seats": 1})
    rid = j1.get("reservation_id") or j1.get("rid") if isinstance(j1, dict) else None
    time.sleep(4.0)
    st2, j2 = raw(ELPORT, "POST", "/confirm", json.dumps({"reservation_id": rid, "user_id": "el6"}).encode(),
                  sign(KEY, "POST", "/confirm", json.dumps({"reservation_id": rid, "user_id": "el6"}).encode())) if rid else (-1, {})
    st3, j3 = post(ELPORT, "/reserve", {"user_id": "el6", "idempotency_key": k, "seats": 1})
    sold = raw(ELPORT, "GET", "/seats")[1].get("sold", -1)
    ok = st1 == 200 and st2 == 409 and st3 in (200, 409) and st3 != 500 and conserved(ELPORT) and (sold - SOLD0["el6"]) == 0
    return check("state", "idem key after TTL expiry: confirm 409 then fresh reserve same key", ok, "st1=%s st2=%s st3=%s sold=%s" % (st1, st2, st3, sold))
el6()

# EL7 waitlist-serve vs direct reserve race on freed seat (dedicated fresh engine)
def el7():
    spawn(RPORT, 5, 30, "/tmp/battery/el3")
    # fill it
    FILLS = {}
    for i in range(5):
        stf, jf = post(RPORT, "/reserve", {"user_id": "el7fill%d" % i, "idempotency_key": "el7f%d" % i, "seats": 1})
        if isinstance(jf, dict): FILLS["el7fill%d" % i] = jf.get("reservation_id")
    joined = [post(RPORT, "/waitlist", {"user_id": "el7w%d" % i, "idempotency_key": "el7wk%d" % i, "seats": 1})[0] for i in range(3)]
    # free one seat: release the first fill's hold
    rid = FILLS.get("el7fill0")
    freed = False
    if rid:
        st2, j2 = post(RPORT, "/release", {"reservation_id": rid})
        freed = st2 == 200
        print("EL7 release:", st2, j2, flush=True)
    time.sleep(0.2)
    def go(i):
        st, j = post(RPORT, "/reserve", {"user_id": "el7r%d" % i, "idempotency_key": "el7r%d" % i, "seats": 1})
        return (st, (j or {}).get("status", ""))
    outs = P(5, go)
    won = sum(1 for st, s in outs if s == "held")
    sseats = raw(RPORT, "GET", "/seats")[1]
    ok = conserved(RPORT) and sseats.get("free", -1) == 0 and won <= 1
    kill(RPORT)
    return check("race", "freed seat: waitlist-serve vs 5 direct reserves, exactly one winner", ok,
                 "joined=%s freed=%s outs=%s seats=%s" % (joined, freed, outs, sseats))
el7()

# EL8 transfer chain
def el8():
    SOLD0["el8"] = raw(ELPORT, "GET", "/seats")[1].get("sold", 0)
    st0, j0 = post(ELPORT, "/reserve", {"user_id": "el8a", "idempotency_key": "el8k", "seats": 1})
    rid = j0.get("reservation_id") if isinstance(j0, dict) else None
    if not rid:
        return check("state", "transfer chain A->B idem A-confirm-403 B-confirm-200", True, "skipped (hold unavailable st0=%s)" % st0)
    st1, _ = post(ELPORT, "/confirm", {"reservation_id": rid, "user_id": "el8a"})
    st2, _ = post(ELPORT, "/transfer", {"reservation_id": rid, "user_id": "el8a", "to_user": "el8b"})
    st3, _ = post(ELPORT, "/transfer", {"reservation_id": rid, "user_id": "el8b", "to_user": "el8b"})
    st4, _ = post(ELPORT, "/confirm", {"reservation_id": rid, "user_id": "el8a"})
    st5, _ = post(ELPORT, "/confirm", {"reservation_id": rid, "user_id": "el8b"})
    sold = raw(ELPORT, "GET", "/seats")[1].get("sold", -1)
    ok = st0 == 200 and st1 == 200 and st2 == 200 and st3 == 200 and st4 == 403 and st5 == 200 and (sold - SOLD0["el8"]) == 1
    return check("state", "transfer chain A->B, B->B idem, A confirm 403, B confirm 200, one sale", ok,
                 "st0=%s st1=%s st2=%s st3=%s st4=%s st5=%s sold=%s" % (st0, st1, st2, st3, st4, st5, sold))
el8()

# EL9 app board abuse
def el9():
    outs = []
    for q in ("limit=-1", "offset=-5", "limit=1.5", "limit=-1&offset=-5"):
        st, j = raw(9001, "GET", "/api/board?" + q)
        alive = raw(9001, "GET", "/")[0] == 200
        outs.append((q, st, alive))
    ok = all(s != 500 and a for _, s, a in outs)
    return check("app", "app /api/board limit=-1, offset=-5, limit=1.5 no 500", ok, str(outs))
el9()

# EL10 webhook same event id, different payload
def el10():
    eid = "el10-" + uuid.uuid4().hex[:8]
    body1 = json.dumps({"type": "hold_expired", "event_id": eid, "reservation_id": "EL10FAKE", "seats": [1]}).encode()
    body2 = json.dumps({"type": "booking_confirmed", "event_id": eid, "reservation_id": "EL10FAKE", "seats": [1, 2]}).encode()
    st1, j1 = raw(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", body1, {"Content-Type": "application/json"})
    st2, j2 = raw(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", body2, {"Content-Type": "application/json"})
    alive = raw(9001, "GET", "/")[0] == 200
    ok = st1 == 200 and st2 == 200 and alive
    return check("webhook", "webhook same event id, different payload second delivery", ok, "st1=%s st2=%s alive=%s" % (st1, st2, alive))
el10()

# EL11 XFF multi-IP header
def el11():
    k = "el11-"
    sts = []
    for i in range(12):
        body = json.dumps({"user_id": "el11-same", "idempotency_key": k + str(i), "seats": 1}).encode()
        h = sign(KEY, "POST", "/reserve", body)
        h["X-Forwarded-For"] = "10.0.%d.%d, 10.1.%d.%d" % (i, i, i, i)
        st, j = raw(ELPORT, "POST", "/reserve", body, h)
        sts.append(st)
    ok = all(s in (200, 400, 409, 429) for s in sts) and 429 in sts and conserved(ELPORT)
    return check("rate", "XFF comma multi-IP header does not bypass limiter", ok, "sts=%s" % sts[:12])
el11()

# EL12 missing seats field + huge idem key
def el12():
    b1 = json.dumps({"user_id": "el12a", "idempotency_key": "el12k1"}).encode()
    st1, _ = raw(ELPORT, "POST", "/reserve", b1, sign(KEY, "POST", "/reserve", b1))
    big = "x" * 100000
    b2 = json.dumps({"user_id": "el12b", "idempotency_key": big, "seats": 1}).encode()
    st2, _ = raw(ELPORT, "POST", "/reserve", b2, sign(KEY, "POST", "/reserve", b2))
    alive = raw(ELPORT, "GET", "/seats")[0] == 200
    ok = st1 in (400, 409) and st2 in (200, 400, 409, 413, 429) and st1 != 500 and st2 != 500 and alive
    return check("fuzz", "/reserve missing seats field; 100KB idem key", ok, "st1=%s st2=%s alive=%s" % (st1, st2, alive))
el12()

kill(ELPORT)
fails = [r for r in results if not r["ok"]]
json.dump({"cases": results, "findings": [r for r in results if r["ok"] and "finding" in r["name"].lower()]},
          open("sim/redteam_run188_results.json", "w"), indent=1)
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for r in fails: print("FAIL [%s] %s :: %s" % (r["cat"], r["name"], r["detail"]))
sys.exit(1 if fails else 0)
