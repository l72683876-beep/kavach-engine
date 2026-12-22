#!/usr/bin/env python3
# Red-team run 204, phase FB: 12 new attack surfaces.
# FA(203): cross-user waitlist cancel capability, idem reuse across users, transfer
# chain A->B->C, waitlist join > freed seats, cross-tenant reservation read, app hold
# bad seats, confirm extras, dup signature headers, ip-burst recovery, ttl expiry
# mid-confirm, webhook malformed JSON, release empty/missing rid.
# FB targets: MAC encoding variants (base64/0x/truncated/UTF-16), forward timestamp
# window edge (+299 pass vs +310 refuse), chained waitlist promotion one-per-release,
# cross-tenant waitlist LIST leak, app waitlist >4 seats + pay with someone else's
# reservation + webhook token in body, transfer edges (new user, transfer back,
# unicode to_user, expired hold), XFF-rotation limiter identity game, JSON body edge
# shapes (object user_id, string seats, NaN, 300-char idem key, control chars), ttl
# boundary confirm race (20 confirms spread over the expiry second), /book and
# /internal/waitlist-serve reachability, webhook token transport variants, info
# endpoints cross-tenant + secret-leak grep.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys, base64, re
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

def spawn_app_stack(engine_port, cwd):
    sp.run(["pkill", "-f", "app.py"], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.6)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    sp.Popen(["/workspace/kv/engine/kavach", "-seats", "50", "-workers", "4",
              "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
              "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "30",
              "-log", os.path.join(cwd, "bookings.jsonl"), "-holds-log", os.path.join(cwd, "holds.jsonl"),
              "-addr", "127.0.0.1:%d" % engine_port], cwd=cwd, stdout=open(cwd + "/engine.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    time.sleep(0.8)
    env = dict(os.environ, PORT="9001", KAVACH_URL="http://127.0.0.1:%d" % engine_port, KAVACH_KEY="testkey",
               KAVACH_SECRET="testsecret", KAVACH_WEBHOOK_TOKEN="whsec-redtest")
    sp.Popen(["python3", "app.py"], cwd="/workspace/kv/examples/demo-app", env=env,
             stdout=open(cwd + "/app.log", "w"), stderr=sp.STDOUT, start_new_session=True)
    for _ in range(80):
        st, _j = rawh(9001, "GET", "/api/seats/state")
        if st == 200: return True
        time.sleep(0.1)
    return False

def conserved(port):
    j = raw(port, "GET", "/seats")[1]
    return isinstance(j, dict) and j.get("free", -1) + j.get("held", -1) + j.get("sold", -1) == j.get("total", -2)

EMP = 8099   # main extras engine (30 seats, ttl 30, ip-rate 100/burst 300)
FAT = 8098   # tiny engine (5 seats, ttl 30) for the waitlist tests
FAE = 8097   # tiny engine (5 seats, ttl 3) for the ttl-boundary race

def fb_a():  # MAC encoding variants
    ok = True; det = []
    body = json.dumps({"user_id": "fba-a", "idempotency_key": "fba-a", "seats": 1}).encode()
    base = sign("testkey", "POST", "/reserve", body)
    variants = []
    mac = base["X-Kavach-Signature"]
    variants.append(("b64", {"Authorization": "Bearer testkey", "X-Kavach-Timestamp": base["X-Kavach-Timestamp"], "X-Kavach-Request-Id": base["X-Kavach-Request-Id"], "X-Kavach-Signature": base64.b64encode(bytes.fromhex(mac)).decode(), "Content-Type": "application/json"}))
    variants.append(("0x", {**base, "X-Kavach-Signature": "0x" + mac}))
    variants.append(("trunc", {**base, "X-Kavach-Signature": mac[:32]}))
    utf16 = hmac.new(b"testsecret", (base["X-Kavach-Timestamp"] + "\n" + base["X-Kavach-Request-Id"] + "\n" + "POST" + "\n" + "/reserve" + "\n" + "testkey" + "\n").encode("utf-16") + body, hashlib.sha256).hexdigest()
    variants.append(("utf16", {**base, "X-Kavach-Signature": utf16}))
    before = raw(EMP, "GET", "/seats")[1]
    for name, h in variants:
        st, j = rawh(EMP, "POST", "/reserve", body, h)
        det.append("%s=%s" % (name, st))
        ok = ok and st in (401, 400) and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == before.get("held") and conserved(EMP)  # no stray grant
    return check("fb_a", "MAC in base64, 0x-hex, truncated or UTF-16 form never authenticates", ok, ",".join(det))

def fb_b():  # forward timestamp window edge
    ok = True; det = []
    now = int(time.time())
    st, j = post(EMP, "/reserve", {"user_id": "fbb-a", "idempotency_key": "fbb-a", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("sanity=%s" % st); ok = ok and rid is not None
    if rid: post(EMP, "/release", {"reservation_id": rid})
    body = json.dumps({"user_id": "fbb-b", "idempotency_key": "fbb-b", "seats": 1}).encode()
    st, j = rawh(EMP, "POST", "/reserve", body, sign("testkey", "POST", "/reserve", body, ts=now + 299))
    det.append("t+299=%s" % st)
    ok = ok and st in (200, 201) and st != 500  # inside the window: works
    if isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    st, j = rawh(EMP, "POST", "/reserve", body, sign("testkey", "POST", "/reserve", body, ts=now + 310))
    det.append("t+310=%s" % st)
    ok = ok and st == 401 and st != 500  # beyond the window: refused
    ok = ok and conserved(EMP)
    return check("fb_b", "Forward timestamp honored inside +/-300s, refused beyond it", ok, ",".join(det))

def fb_c():  # chained waitlist promotion: exactly one per release
    ok = True; det = []
    held_rid = None
    for i in range(5):
        st, j = post(FAT, "/reserve", {"user_id": "fbc-b%d" % i, "idempotency_key": "fbc%d" % i, "seats": 1})
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        if rid is None: ok = ok and False
        elif i < 4: post(FAT, "/confirm", {"reservation_id": rid, "user_id": "fbc-b%d" % i})
        else: held_rid = rid  # the fifth stays HELD: it is the seat we will release
    eng = raw(FAT, "GET", "/seats")[1]
    det.append("soldout=%s/%s" % (eng.get("sold"), eng.get("held"))); ok = ok and eng.get("held") == 1
    wids = []
    for name in ("fbc-wa", "fbc-wb", "fbc-wc"):
        st, j = post(FAT, "/waitlist", {"user_id": name, "idempotency_key": name, "seats": 1})
        det.append("%s=%s" % (name[-2:], st)); ok = ok and st in (200, 201)
        wids.append(j.get("waitlist_id") if isinstance(j, dict) else None)
    st, j = post(FAT, "/release", {"reservation_id": held_rid})
    det.append("release1=%s" % st); ok = ok and st == 200
    time.sleep(0.8)
    st, j = raw(FAT, "GET", "/waitlist?user_id=fbc-wa")
    wa = j.get("entries", []) if isinstance(j, dict) else []
    det.append("wa-entries=%d" % len(wa))
    # exactly one of the three got promoted: exactly two remain queued across a/b/c
    remaining = 0
    for name in ("fbc-wa", "fbc-wb", "fbc-wc"):
        st, j = raw(FAT, "GET", "/waitlist?user_id=" + name)
        entries = j.get("entries", []) if isinstance(j, dict) else []
        remaining += len(entries)
    det.append("remaining=%d" % remaining)
    ok = ok and remaining == 2  # one promoted, two still queued
    eng = raw(FAT, "GET", "/seats")[1]
    det.append("held-after=%s" % eng.get("held")); ok = ok and eng.get("held") == 1 and conserved(FAT)  # the promoted waiter's hold
    return check("fb_c", "One released seat promotes exactly one waiter; others stay queued", ok, ",".join(det))

def fb_d():  # cross-tenant waitlist LIST on a fresh sold-out engine
    ok = True; det = []
    spawn(8094, 5, 30, "/tmp/battery/fbfb2")
    for i in range(5):
        st, j = post(8094, "/reserve", {"user_id": "fbd-b%d" % i, "idempotency_key": "fbdb%d" % i, "seats": 1})
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        if rid: post(8094, "/confirm", {"reservation_id": rid, "user_id": "fbd-b%d" % i})
    st, j = post(8094, "/waitlist", {"user_id": "fbd-w", "idempotency_key": "fbdw", "seats": 1})
    det.append("join-t1=%s" % st); ok = ok and st in (200, 201)
    st, j = rawh(8094, "GET", "/waitlist?user_id=fbd-w", None, sign("otherkey", "GET", "/waitlist?user_id=fbd-w", b""))
    entries = j.get("entries", []) if isinstance(j, dict) else []
    det.append("otherkey-sees=%d/%s" % (len(entries), st))
    ok = ok and len(entries) == 0 and st != 500  # tenant2 sees none of tenant1's queue
    st, j = rawh(8094, "GET", "/waitlist?user_id=fbd-w", None, sign("testkey", "GET", "/waitlist?user_id=fbd-w", b""))
    det.append("ownkey-sees=%d" % len((j.get("entries", []) if isinstance(j, dict) else []) ))
    ok = ok and len((j.get("entries", []) if isinstance(j, dict) else [])) == 1  # the owner still sees it
    sp.run(["pkill", "-f", "addr 127.0.0.1:8094"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("fb_d", "Waitlist list is tenant-scoped: another tenant's key sees no foreign entries", ok, ",".join(det))

def fb_e():  # app waitlist + pay-with-someone-else's-reservation on the app stack (FB1=8096 + app 9001)
    ok = True; det = []
    FB1 = 8096
    st, j = apppost("/api/waitlist", {"user_id": "fbe-a", "seats": 5})
    det.append("wl5=%s" % st); ok = ok and st in (400, 422) and st != 500
    st, j = apppost("/api/hold", {"user_id": "fbe-b", "seats": 1})
    det.append("hold=%s" % st); ok = ok and st == 200
    st, j = apppost("/api/waitlist", {"user_id": "fbe-c", "seats": 1})
    det.append("wl-seatsfree=%s" % st)  # 409 seats_available passthrough or queued; never a 500
    ok = ok and st in (200, 409) and st != 500
    st, j = apppost("/api/hold", {"user_id": "fbe-d1", "seats": 1})
    rid_own = j.get("reservation_id") if isinstance(j, dict) else None
    det.append("hold2=%s" % st); ok = ok and rid_own is not None
    st, j = apppost("/api/pay", {"user_id": "fbe-d2", "reservation_id": rid_own})
    det.append("pay-other=%s" % st)
    ok = ok and st in (400, 403, 409) and st != 500  # must not complete someone else's sale
    st, j = rawh(9001, "POST", "/api/kavach-webhook", b'{"type":"payment_captured"}', {"Content-Type": "application/json"})
    det.append("wh-bodytoken=%s" % st); ok = ok and st == 403  # token in body is not the token in query
    return check("fb_e", "App waitlist limits, foreign reservation pay refused, webhook token only via query", ok, ",".join(det))

def fb_f():  # transfer edges: confirmed booking, unicode new owner, transfer back, expired hold
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "fbf-a", "idempotency_key": "fbfa", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("reserve=%s" % st); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "fbf-a"})
        det.append("confirm=%s" % st); ok = ok and st == 200
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "fbf-a", "to_user": "fbf-new-user-\u0928\u092f\u093e"})
        det.append("to-new-unicode=%s" % st); ok = ok and st in (200, 201) and st != 500
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "fbf-a"})
        det.append("old-owner-confirm=%s" % st); ok = ok and st in (403, 400, 409)  # the old owner is out
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "fbf-new-user-\u0928\u092f\u093e"})
        det.append("new-owner-confirm=%s" % st); ok = ok and st == 200  # idempotent echo for the real owner
        st, j = post(EMP, "/transfer", {"reservation_id": rid, "user_id": "fbf-new-user-\u0928\u092f\u093e", "to_user": "fbf-a"})
        det.append("transfer-back=%s" % st); ok = ok and st in (200, 201, 409) and st != 500
    st, j = post(FAE, "/reserve", {"user_id": "fbf-e", "idempotency_key": "fbfe", "seats": 1})
    rid2 = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    if rid2:
        time.sleep(3.6)  # ttl 3s: the hold is gone
        st, j = post(FAE, "/transfer", {"reservation_id": rid2, "user_id": "fbf-e", "to_user": "fbf-f"})
        det.append("expired-transfer=%s" % st); ok = ok and st == 409 and st != 500
        st, j = post(FAE, "/confirm", {"reservation_id": rid2, "user_id": "fbf-e"})
        det.append("expired-confirm=%s" % st); ok = ok and st == 409
    ok = ok and conserved(EMP)
    return check("fb_f", "Transfer of a confirmed booking works, old owner locked out, expired hold refuses", ok, ",".join(det))

def fb_g():  # XFF rotation: does the limiter key on the key or on the forged IP?
    ok = True; det = []
    def one(i):
        b = json.dumps({"user_id": "fbg-%d" % (i % 40), "idempotency_key": "fbg-%d" % i, "seats": 1}).encode()
        h = sign("testkey", "POST", "/reserve", b)
        h["X-Forwarded-For"] = "10.%d.%d.%d" % ((i // 254) % 254 + 1, i % 254 + 1, (i * 7) % 254 + 1)
        return rawh(EMP, "POST", "/reserve", b, h)
    with ThreadPoolExecutor(max_workers=20) as ex:
        res = list(ex.map(one, range(120)))
    codes = {}
    for st, _ in res:
        codes[st] = codes.get(st, 0) + 1
    det.append("codes=%s" % ",".join("%s:%d" % (k, v) for k, v in sorted(codes.items())))
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s sold=%s" % (eng.get("held"), eng.get("sold")))
    # capacity is the hard line: never more grants than seats, never a 500, seats conserved
    ok = ok and eng.get("held", 999) <= 30 and eng.get("sold", 999) <= 30 and conserved(EMP) and not any(st == 500 for st, _ in res)
    n429 = codes.get(429, 0)
    det.append("rotating-429=%d" % n429)
    return check("fb_g", "XFF rotation cannot exceed capacity or crash the engine (limiter identity noted)", ok, ",".join(det))

def fb_h():  # JSON body edge shapes
    ok = True; det = []
    cases = [
        ("obj-user", b'{"user_id":{"nested":1},"idempotency_key":"fbh1","seats":1}'),
        ("ctrl-user", ('{"user_id":"fbh\\u0001\\u0002","idempotency_key":"fbh2","seats":1}').encode()),
        ("str-seats", b'{"user_id":"fbh-a","idempotency_key":"fbh3","seats":"1"}'),
        ("nan-seats", b'{"user_id":"fbh-b","idempotency_key":"fbh4","seats":NaN}'),
        ("long-idem", json.dumps({"user_id": "fbh-c", "idempotency_key": "x" * 300, "seats": 1}).encode()),
    ]
    before = raw(EMP, "GET", "/seats")[1]
    for name, b in cases:
        h = sign("testkey", "POST", "/reserve", b)
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (name, st))
        ok = ok and st in (400, 422) and st != 500
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("conserved=%s" % conserved(EMP)); ok = ok and conserved(EMP)
    return check("fb_h", "Object user_id, control chars, string/NaN seats and 300-char keys are all refused cleanly", ok, ",".join(det))

def fb_i():  # ttl boundary confirm race: 20 confirms spread over the expiry second
    ok = True; det = []
    st, j = post(FAE, "/reserve", {"user_id": "fbi-a", "idempotency_key": "fbia", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("reserve=%s" % st); ok = ok and rid is not None
    if rid:
        t_end = time.time() + 2.55  # ttl 3s: spread the confirm storm across the boundary
        def conf(i):
            delay = max(0.0, t_end + i * 0.055 - time.time())
            time.sleep(delay)
            return post(FAE, "/confirm", {"reservation_id": rid, "user_id": "fbi-a"})[0]
        with ThreadPoolExecutor(max_workers=20) as ex:
            codes = list(ex.map(conf, range(20)))
        from collections import Counter
        c = Counter(codes); det.append("codes=%s" % dict(c))
        n200 = sum(1 for code in codes if code == 200)
        eng = raw(FAE, "GET", "/seats")[1]
        det.append("n200=%d sold=%s held=%s" % (n200, eng.get("sold"), eng.get("held")))
        ok = ok and eng.get("sold") in (0, 1) and eng.get("held") == 0 and conserved(FAE)  # one final state
    return check("fb_i", "Confirm storm straddling the TTL boundary yields exactly one final state", ok, ",".join(det))

def fb_j():  # /book and /internal/waitlist-serve reachability
    ok = True; det = []
    st, j = rawh(EMP, "POST", "/book", b'{"user_id":"fbj-a","idempotency_key":"fbja","seats":1}', {"Content-Type": "application/json"})  # truly unsigned
    det.append("book-nosig=%s" % st); ok = ok and st in (401, 403) and st != 500
    before = raw(EMP, "GET", "/seats")[1]
    st, j = post(EMP, "/book", {"user_id": "fbj-a", "idempotency_key": "fbja", "seats": 1})
    det.append("book-signed=%s/%s" % (st, (j.get("status") if isinstance(j, dict) else "?")[:12]))
    ok = ok and st in (200, 201, 409, 429) and st != 500  # documented flow or clean refusal
    granted = 1 if isinstance(j, dict) and j.get("reservation_id") else 0  # 200 is ambiguous: grant OR sold_out
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held+sold=%d" % ((eng.get("held") or 0) + (eng.get("sold") or 0)))
    ok = ok and ((eng.get("held") or 0) + (eng.get("sold") or 0)) == ((before.get("held") or 0) + (before.get("sold") or 0) + granted)
    st, j = rawh(EMP, "GET", "/internal/waitlist-serve", b"")
    det.append("internal-get=%s" % st); ok = ok and st == 403 and st != 500  # peer-gated
    st, j = rawh(EMP, "POST", "/internal/waitlist-serve", b"{}", sign("testkey", "POST", "/internal/waitlist-serve", b"{}"))
    det.append("internal-sig=%s" % st); ok = ok and st == 403 and st != 500  # even a valid tenant signature is not a peer
    ok = ok and conserved(EMP)
    return check("fb_j", "/book is a signed documented flow; /internal/waitlist-serve refuses non-peers", ok, ",".join(det))

def fb_k():  # webhook token transport variants on the app stack (FB1=8096)
    ok = True; det = []
    FB1 = 8096
    st, j = rawh(9001, "GET", "/api/kavach-webhook?token=whsec-redtest", b"")
    det.append("get=%s" % st); ok = ok and st in (403, 404, 405) and st != 500
    st, j = rawh(9001, "POST", "/api/kavach-webhook", b'{"type":"payment_captured"}', {"Content-Type": "application/json", "X-Webhook-Token": "whsec-redtest"})
    det.append("hdr-token=%s" % st); ok = ok and st == 403
    st, j = rawh(9001, "POST", "/api/kavach-webhook?token=%77%68sec-redtest", b'{"type":"payment_captured"}', {"Content-Type": "application/json"})
    det.append("urlenc=%s" % st)  # 200 if the app URL-decodes (equivalent), else 403; neither is a leak
    ok = ok and st in (200, 403) and st != 500
    before = raw(FB1, "GET", "/seats")[1]
    st, j = appwh(json.dumps({"type": "totally_unknown_event", "reservation_id": "RSV00000001"}).encode())
    det.append("unknown-event=%s" % st); ok = ok and st in (200, 400, 404) and st != 500
    after = raw(FB1, "GET", "/seats")[1]
    same = (before.get("free"), before.get("held"), before.get("sold")) == (after.get("free"), after.get("held"), after.get("sold"))
    det.append("unchanged=%s" % same); ok = ok and same
    return check("fb_k", "Webhook token must ride the query string; unknown events are inert", ok, ",".join(det))

def fb_l():  # info endpoints cross-tenant + secret-leak grep
    ok = True; det = []
    blob = ""
    for path in ("/status", "/metrics", "/monitor", "/seats/state", "/seats"):
        for key in ("testkey", "otherkey"):
            if path == "/seats":
                st, j = rawh(EMP, "GET", path)
            else:
                st, j = rawh(EMP, "GET", path, b"", sign(key, "GET", path, b""))
            if path == "/status":  # resolve-timeout endpoint: needs idempotency_key, so bare is 400 by design
                det.append("status/%s=%s" % (key[-2:], st))
                ok = ok and st in (400, 401, 403) and st != 500
                q = path + "?idempotency_key=fb-l-probe"
                st, j = rawh(EMP, "GET", q, b"", sign(key, "GET", q, b""))
                det.append("status-keyed/%s=%s" % (key[-2:], st))
                ok = ok and st in (200, 404) and st != 500
                if isinstance(j, dict): blob += json.dumps(j)
                continue
            if isinstance(j, dict):
                blob += json.dumps(j)
            det.append("%s/%s=%s" % (path.split("/")[-1], key[-2:], st))
            ok = ok and st in (200, 401, 403, 404) and st != 500
    leaks = [s for s in ("testsecret", "otherkey:tenant2", "testkey:tenant1") if s in blob]
    det.append("leaks=%s" % (leaks or "none"))
    ok = ok and not leaks
    return check("fb_l", "Info endpoints answer or refuse, never leak keys or secrets cross-tenant", ok, ",".join(",".join(det[i:i+6]) for i in range(0, len(det), 6))[:400])

TESTS = [fb_a, fb_b, fb_c, fb_d, fb_e, fb_f, fb_g, fb_h, fb_i, fb_j, fb_k, fb_l]

def main():
    print("FB setup: spawning dedicated engines", flush=True)
    up = [spawn(EMP, 30, 30, "/tmp/battery/fbemp", iprate=100), spawn(FAT, 5, 30, "/tmp/battery/fbfat"), spawn(FAE, 5, 3, "/tmp/battery/fbfae")]
    up.append(spawn_app_stack(8096, "/tmp/battery/fbapp"))
    print("FB engines up:", up, flush=True)
    for t in TESTS:
        try: t()
        except Exception as e:
            check(t.__name__, t.__name__ + " crashed", False, repr(e)[:200])
    npass = sum(1 for f in R["findings"] if f["pass"])
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, len(R["findings"]) - npass), flush=True)
    json.dump(R, open("/tmp/battery/fb/extras_results.json", "w"), indent=1)
    for f in R["findings"]:
        if not f["pass"]: print("FINDING %s: %s" % (f["name"], f["detail"]), flush=True)

if __name__ == "__main__":
    main()
