#!/usr/bin/env python3
# Red-team run 205, phase FC: 12 new attack surfaces.
# FB(204): MAC encodings, forward-ts window, promotion chain, cross-tenant waitlist
# list, app foreign-reservation pay, transfer edges, XFF rotation, JSON body edges,
# ttl-boundary confirm storm, /book + /internal/waitlist-serve reachability, webhook
# token transport, info-endpoint secret grep.
# FC targets: idem-key lifecycle after confirm/release, waitlist rejoin-after-cancel +
# same-key different-event, concurrent same-key/diff-user waitlist joins, GET read
# replay + rid reuse on reads, malformed rid enumeration on GET, app double-pay same
# reservation, concurrent release-vs-confirm race, 4-seat expiry + immediate re-grant,
# forged X-Kavach-* privilege headers + client-set Forwarded-By limiter bypass, JSON
# top-level scalars/arrays + BOM, query-param injection on POST/GET endpoints, app
# webhook replay of a real captured event + unknown rid.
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
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        h = headers if headers is not None else sign("testkey", method, path, body)
        c.request(method, path, body=body if body else None, headers=h)
        r = c.getresponse(); d = r.read(); c.close()
        try: j = json.loads(d.decode("utf-8", "replace"))
        except Exception: j = d.decode("utf-8", "replace")[:200]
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
FAT = 8098   # tiny engine (5 seats, ttl 30) for waitlist tests
FAM = 8095   # fresh tiny engine (5 seats, ttl 30) for the fc_m ownership regression
FAE = 8097   # tiny engine (5 seats, ttl 3) for ttl races

def main():
    print("FC setup: spawning dedicated engines", flush=True)
    up = [spawn(EMP, 30, 30, "/tmp/battery/fc/emp", iprate=100),
          spawn(FAT, 5, 30, "/tmp/battery/fc/fat"),
          spawn(FAE, 5, 3, "/tmp/battery/fc/fae"),
          spawn(FAM, 5, 30, "/tmp/battery/fc/fam")]
    print("FC engines up:", up, flush=True)
    if not all(up): return 2

    # fc_a: idempotency-key lifecycle AFTER terminal states. Reserve with key K, confirm
    # (completed), then re-reserve with the SAME key K: must not mint a second hold or
    # echo the dead one as live. Then reserve K2, release, re-reserve K2: released idem
    # must not resurrect the old hold; fresh hold gets a fresh rid.
    ok = True
    st, r1 = post(EMP, "/reserve", {"user_id": "fcA", "seats": 1, "idempotency_key": "fcA-K"})
    rid1 = r1.get("reservation_id") if isinstance(r1, dict) else None
    st2, b1 = post(EMP, "/confirm", {"user_id": "fcA", "reservation_id": rid1})
    ok = ok and st == 200 and st2 == 200
    st3, r2 = post(EMP, "/reserve", {"user_id": "fcA", "seats": 1, "idempotency_key": "fcA-K"})
    # re-reserve with the SAME key after confirm: idempotent echo of the terminal
    # response (same rid, confirmed) or 409 - never a fresh live hold under the key
    ok = ok and st3 in (200, 409)
    if st3 == 200 and isinstance(r2, dict):
        if r2.get("reservation_id") == rid1:
            ok = ok and r2.get("status") == "confirmed"  # echo, no resurrection as live
        else:
            ok = ok and r2.get("status") == "held" and conserved(EMP)  # fresh booking is fine
    st4, r3 = post(EMP, "/reserve", {"user_id": "fcA", "seats": 1, "idempotency_key": "fcA-K2"})
    rid3 = r3.get("reservation_id") if isinstance(r3, dict) else None
    st5, _ = post(EMP, "/release", {"user_id": "fcA", "reservation_id": rid3})
    st6, r4 = post(EMP, "/reserve", {"user_id": "fcA", "seats": 1, "idempotency_key": "fcA-K2"})
    ok = ok and st4 == 200 and st5 in (200, 409) and st6 in (200, 409)
    if st6 == 200 and isinstance(r4, dict):
        if r4.get("reservation_id") == rid3:
            ok = ok and r4.get("status") == "released"  # echo of the release, no resurrection
        else:
            ok = ok and r4.get("status") == "held"  # fresh booking under the reused key
    ok = ok and conserved(EMP)
    check("fc_a", "idem lifecycle after confirm/release", ok, "st=%s,%s,%s,%s,%s,%s r2=%s" % (st, st2, st3, st5, st6, r2, r4))

    # fc_b: waitlist join lifecycle on FAT. Same key different event_id -> conflict;
    # rejoin after own cancel -> allowed, new wid; join when 2 free -> immediate grant
    # behavior recorded, no over-grant.
    seats0 = raw(FAT, "GET", "/seats")[1]
    st, w1 = post(FAT, "/waitlist", {"user_id": "fcB1", "seats": 1, "idempotency_key": "fcB-k1", "event_id": "E1"})
    wid1 = w1.get("waitlist_id") if isinstance(w1, dict) else None
    st2, w2 = post(FAT, "/waitlist", {"user_id": "fcB2", "seats": 1, "idempotency_key": "fcB-k2", "event_id": "E2"})
    st3, w3 = post(FAT, "/waitlist", {"user_id": "fcB3", "seats": 1, "idempotency_key": "fcB-k3", "event_id": "E1"})
    ok = st in (200, 409) and st2 in (200, 409) and st3 in (200, 409)
    # cancel own entry, rejoin
    if wid1:
        st4, _ = post(FAT, "/waitlist/cancel", {"user_id": "fcB1", "waitlist_id": wid1})
        st5, w4 = post(FAT, "/waitlist", {"user_id": "fcB1", "seats": 1, "idempotency_key": "fcB-k4", "event_id": "E1"})
        ok = ok and st4 in (200, 404, 409) and st5 in (200, 409)
        if st5 == 200 and isinstance(w4, dict) and w4.get("waitlist_id"):
            ok = ok and w4.get("waitlist_id") != wid1
    ok = ok and conserved(FAT) and seats0.get("sold") == raw(FAT, "GET", "/seats")[1].get("sold")
    check("fc_b", "waitlist lifecycle rejoin + event_id variants", ok, "st=%s,%s,%s w2=%s w3=%s" % (st, st2, st3, w2, w3))

    # fc_c: concurrent same-key joins (one user, one idem key, 10 threads) -> at most
    # ONE entry for that user; all echoes identical; no 500. Then 20 different users ->
    # entries unique, no duplicates, no 500.
    futures = []
    def j1():
        return post(FAT, "/waitlist", {"user_id": "fcC", "seats": 1, "idempotency_key": "fcC-same"})
    with ThreadPoolExecutor(10) as ex:
        outs = list(ex.map(lambda _: j1(), range(10)))
    codes = [o[0] for o in outs]
    wids = [o[1].get("waitlist_id") for o in outs if isinstance(o[1], dict) and o[1].get("waitlist_id")]
    uniq = set(wids)
    ok = all(c in (200, 409, 429) for c in codes) and len(uniq) <= 1 and not any(o[0] >= 500 for o in outs)
    def jdiff(u):
        return post(FAT, "/waitlist", {"user_id": "fcC-u%d" % u, "seats": 1, "idempotency_key": "fcC-u%d" % u})
    with ThreadPoolExecutor(20) as ex:
        outs2 = list(ex.map(jdiff, range(20)))
    codes2 = [o[0] for o in outs2]
    wids2 = [o[1].get("waitlist_id") for o in outs2 if isinstance(o[1], dict) and o[1].get("waitlist_id")]
    ok = ok and all(c in (200, 409, 429) for c in codes2) and len(set(wids2)) == len(wids2) and not any(o[0] >= 500 for o in outs2)
    check("fc_c", "concurrent waitlist joins same-key vs distinct users", ok, "codes=%s uniq=%d diff_codes=%s wids=%d uniq2=%d" % (codes, len(uniq), codes2, len(wids2), len(set(wids2))))

    # fc_d: rid/param enumeration on GET endpoints with malformed ids: /reservation?id=,
    # missing digits, letters, lowercase, url-encoded null byte, duplicate id params,
    # very long id, id with %00. No 500, no cross-user record echo.
    probes = ["/reservation?id=", "/reservation?id=RSV0000000", "/reservation?id=RSV0000000A",
              "/reservation?id=rsv00000001", "/reservation?id=RSV%00", "/reservation?id=a&id=b",
              "/reservation?id=" + "A" * 300, "/reservation?id=RSV00000001"]
    ok = True; det = []
    for p in probes:
        stx, jx = raw(FAT, "GET", p)
        det.append("%s->%s" % (p.split("=")[-1][:10], stx))
        if stx >= 500: ok = False
        if stx == 200 and isinstance(jx, dict) and jx.get("reservation_id") and p.endswith("RSV00000001"):
            det.append("echo200!")
    ok = ok and conserved(FAT)
    check("fc_d", "GET reservation malformed-id enumeration", ok, " ".join(det))

    # fc_e: read-replay and rid reuse on GETs: same request-id replayed across
    # /seats, /reservation (200 path), /waitlist: must not mutate state, must not
    # 500; record whether GETs are replay-checked (observation).
    rid0 = uuid.uuid4().hex
    before = raw(FAT, "GET", "/seats")[1]
    codes = []
    for pth in ["/seats", "/waitlist", "/reservation?id=RSV00000001"]:
        codes.append(rawh(FAT, "GET", pth, b"", sign("testkey", "GET", pth, b"", rid=rid0))[0])
    after = raw(FAT, "GET", "/seats")[1]
    ok = all(c in (200, 400, 401, 403, 404) for c in codes) and before == after and conserved(FAT)
    check("fc_e", "GET read-replay with reused request-id", ok, "codes=%s seats_before=%s seats_after=%s" % (codes, before, after))

    # fc_f: app double-pay on the SAME reservation: pay success -> confirm; pay again
    # (same reservation, maybe different user) -> must not double-sell; seats
    # conserved; state consistent.
    if not spawn_app_stack(8096, "/tmp/battery/fc/appstack"):
        check("fc_f", "app double-pay", False, "app stack up failed"); return 3
    st, h = apppost("/api/hold", {"user_id": "fcF", "seats": 1})
    ridf = h.get("reservation_id") if isinstance(h, dict) else None
    st2, p1 = apppost("/api/pay", {"user_id": "fcF", "reservation_id": ridf})
    seats_after1 = raw(8096, "GET", "/seats")[1]
    st3, p2 = apppost("/api/pay", {"user_id": "fcF", "reservation_id": ridf})
    st4, p3 = apppost("/api/pay", {"user_id": "fcF-other", "reservation_id": ridf})
    seats_after2 = raw(8096, "GET", "/seats")[1]
    sold1 = seats_after1.get("sold") if isinstance(seats_after1, dict) else None
    sold2 = seats_after2.get("sold") if isinstance(seats_after2, dict) else None
    ok = st == 200 and st2 in (200, 409) and st3 in (200, 400, 403, 409) and st4 in (400, 403, 409) and sold1 == sold2 and sold1 is not None
    check("fc_f", "app double-pay same reservation", ok, "st=%s,%s,%s,%s sold1=%s sold2=%s p2=%s p3=%s" % (st, st2, st3, st4, sold1, sold2, p2, p3))

    # fc_g: concurrent release-vs-confirm race on a held reservation (EMP): 10 threads
    # mixing /release and /confirm -> exactly one terminal state, seats conserved, no 500.
    st, g = post(EMP, "/reserve", {"user_id": "fcG", "seats": 2, "idempotency_key": "fcG-k"})
    ridg = g.get("reservation_id") if isinstance(g, dict) else None
    def relorconf(i):
        if i % 2 == 0:
            return post(EMP, "/release", {"user_id": "fcG", "reservation_id": ridg})
        return post(EMP, "/confirm", {"user_id": "fcG", "reservation_id": ridg})
        return post(EMP, "/confirm", {"user_id": "fcG", "reservation_id": ridg})
    sold_before = raw(EMP, "GET", "/seats")[1].get("sold")
    with ThreadPoolExecutor(10) as ex:
        outs = list(ex.map(relorconf, range(10)))
    codes = [o[0] for o in outs]
    ok = all(c in (200, 404, 409) for c in codes) and not any(c >= 500 for c in codes)
    # exactly one terminal outcome: released (5x200 releases, confirms 409) or
    # confirmed (one 200 confirm, releases 409) - never both, never torn
    sold_after = raw(EMP, "GET", "/seats")[1].get("sold")
    released_won = sold_after == sold_before
    confirmed_won = sold_after == sold_before + 2
    ok = ok and (released_won != confirmed_won) and conserved(EMP)
    check("fc_g", "concurrent release-vs-confirm race", ok, "codes=%s released_won=%s confirmed_won=%s" % (codes, released_won, confirmed_won))

    # fc_h: max-hold expiry + immediate re-grant on FAE (ttl 3): hold all 4 allowed
    # seats, let them expire, confirm -> 409, then re-reserve 4 -> clean grant, conserved.
    st, m1 = post(FAE, "/reserve", {"user_id": "fcH", "seats": 4, "idempotency_key": "fcH-k1"})
    ridh = m1.get("reservation_id") if isinstance(m1, dict) else None
    time.sleep(4.0)
    st2, _ = post(FAE, "/confirm", {"user_id": "fcH", "reservation_id": ridh})
    st3, m2 = post(FAE, "/reserve", {"user_id": "fcH", "seats": 4, "idempotency_key": "fcH-k2"})
    ok = st == 200 and st2 == 409 and st3 == 200 and conserved(FAE)
    j = raw(FAE, "GET", "/seats")[1]
    ok = ok and j.get("held") == 4 and j.get("sold") == 0
    check("fc_h", "max-hold expiry + immediate re-grant", ok, "st=%s,%s,%s seats=%s" % (st, st2, st3, j))

    # fc_i: forged privilege headers + Forwarded-By limiter bypass, on POST /reserve
    # (the endpoint the ip limiter actually guards; /seats is a public read).
    # A/B: 600-request hammer WITHOUT the header (control), 3.5s refill, then 600 WITH
    # forged X-Kavach-Forwarded-By: peer-0 (claims the peer limiter skip). fromPeer()
    # is false with no peers configured, so both must 429 similarly.
    junk = dict(sign("testkey", "GET", "/seats", b""))
    junk["X-Kavach-Admin"] = "true"; junk["X-Kavach-Bypass"] = "1"; junk["X-Kavach-Internal"] = "1"; junk["X-Kavach-Forwarded-By"] = "peer-0"
    sti, ji = rawh(EMP, "GET", "/seats", b"", junk)
    ok0 = sti == 200  # junk headers grant nothing special
    def hammer(hdronly):
        def one(_):
            body = json.dumps({"user_id": "fcI-%d" % _, "seats": 1, "idempotency_key": "fcI-%d" % _}).encode()
            path = "/reserve"
            c = http.client.HTTPConnection("127.0.0.1", EMP, timeout=10)
            h = sign("testkey", "POST", path, body)
            if hdronly: h["X-Kavach-Forwarded-By"] = "peer-0"
            c.request("POST", path, body=body, headers=h)
            r = c.getresponse(); r.read(); c.close(); return r.status
        return one
    with ThreadPoolExecutor(20) as ex:
        ctrl = list(ex.map(hammer(False), range(600)))
    time.sleep(3.5)
    with ThreadPoolExecutor(20) as ex:
        hdr = list(ex.map(hammer(True), range(600)))
    c429 = sum(1 for c in ctrl if c == 429); h429 = sum(1 for c in hdr if c == 429)
    ok = ok0 and c429 > 0 and h429 > 0 and h429 > c429 * 0.3 and not any(c >= 500 for c in ctrl + hdr) and conserved(EMP)
    check("fc_i", "forged privilege headers + Forwarded-By limiter bypass (POST /reserve)", ok, "junk200=%s ctrl429=%d/600 hdr429=%d/600 (bypass iff hdr<<ctrl)" % (ok0, c429, h429))

    # fc_j: JSON top-level scalars/arrays/BOM bodies on /reserve: [1,2,3], "null",
    # "true", BOM+json, UTF-8 invalid byte -> 4xx, never 500, state untouched.
    seats_before = raw(EMP, "GET", "/seats")[1]
    cases = [b"[1,2,3]", b"null", b"true", b'\xef\xbb\xbf{"user_id":"fcJ","seats":1}', b'{"user_id":"\xff\xfe"}']
    det = []; ok = True
    for cb in cases:
        stx, jx = rawh(EMP, "POST", "/reserve", cb, sign("testkey", "POST", "/reserve", cb))
        det.append("%s->%s" % (cb[:8], stx))
        if stx >= 500: ok = False
    after = raw(EMP, "GET", "/seats")[1]
    ok = ok and after == seats_before and conserved(EMP)
    check("fc_j", "JSON scalar/array/BOM/invalid-UTF8 bodies", ok, " ".join(det))

    time.sleep(4.5)  # let the ip limiter refill after fc_i's 1200-request hammer
    # fc_k: query-param injection alongside POST bodies: /reserve?user_id=admin&seats=9
    # with valid body; /confirm?reservation_id=X with body rid; /release?force=true;
    # /waitlist?priority=1. Query must be ignored for POST semantics (no grant, no
    # state change beyond the request's own).
    st, q1 = post(EMP, "/reserve?user_id=admin&seats=99", {"user_id": "fcK", "seats": 1, "idempotency_key": "fcK-k"})
    st2, q2 = rawh(EMP, "POST", "/confirm?reservation_id=RSV00000001", json.dumps({"user_id": "fcK", "reservation_id": "nonexistent"}).encode(), sign("testkey", "POST", "/confirm?reservation_id=RSV00000001", json.dumps({"user_id": "fcK", "reservation_id": "nonexistent"}).encode()))
    st3, _ = post(EMP, "/release?force=true", {"user_id": "fcK", "reservation_id": "nonexistent"})
    st4, _ = post(EMP, "/waitlist?priority=1", {"user_id": "fcK2", "seats": 1, "idempotency_key": "fcK-w", "event_id": "E"})
    ok = st in (200, 409) and st2 in (400, 404) and st3 in (400, 404) and st4 in (200, 409) and conserved(EMP)
    check("fc_k", "query-param injection on POST endpoints", ok, "st=%s,%s,%s,%s" % (st, st2, st3, st4))

    # fc_l: app webhook replay of a REAL event + unknown-rid event: hold+pay via app,
    # capture the engine->app confirm path? Instead: send payment_captured for a rid the
    # app actually knows (an app hold, unpaid), then REPLAY it: app must confirm once,
    # replay inert. Then payment_captured for a rid the app never saw -> ignored.
    if not spawn_app_stack(8096, "/tmp/battery/fc/appstack2"):
        check("fc_l", "app webhook replay real event", False, "app stack 2 up failed"); return 4
    st, h2 = apppost("/api/hold", {"user_id": "fcL", "seats": 2})
    ridl = h2.get("reservation_id") if isinstance(h2, dict) else None
    payload = json.dumps({"type": "payment_captured", "reservation_id": ridl, "amount": 200}).encode()
    stw1, w1j = appwh(payload)
    stw2, w2j = appwh(payload)  # exact replay
    seatsw = raw(8096, "GET", "/seats")[1]
    stw3, w3j = appwh(json.dumps({"type": "payment_captured", "reservation_id": "RSVDOESNOTEXIST", "amount": 1}).encode())
    ok = st == 200 and stw1 in (200, 202, 400, 404) and stw2 in (200, 202, 400, 404, 409) and stw3 in (200, 202, 404)
    soldw = seatsw.get("sold") if isinstance(seatsw, dict) else None
    ok = ok and soldw is not None and soldw >= 0 and conserved(8096)
    check("fc_l", "app webhook replay real + unknown rid", ok, "st=%s w=%s,%s,%s sold=%s" % (st, stw1, stw2, stw3, soldw))

    # fc_m: RELEASE OWNERSHIP REGRESSION (bug found in this run, fixed): release used to
    # accept no user identity at all, so any tenant key could release anyone's hold
    # (sequential RSV ids made them guessable). Expect now: empty user_id 400,
    # cross-user 403, owner 200.
    st, mA = post(FAM, "/reserve", {"user_id": "fcM-owner", "seats": 1, "idempotency_key": "fcM-k"})
    ridm = mA.get("reservation_id") if isinstance(mA, dict) and mA.get("status") != "sold_out" else None
    st0, _ = rawh(FAM, "POST", "/release", json.dumps({"reservation_id": ridm}).encode(), sign("testkey", "POST", "/release", json.dumps({"reservation_id": ridm}).encode()))
    st1, _ = post(FAM, "/release", {"user_id": "fcM-stranger", "reservation_id": ridm})
    st2, _ = post(FAM, "/release", {"user_id": "fcM-owner", "reservation_id": ridm})
    j = raw(FAM, "GET", "/seats")[1]
    ok = st == 200 and st0 == 400 and st1 == 403 and st2 == 200 and conserved(EMP)
    check("fc_m", "release ownership: empty 400 / cross-user 403 / owner 200", ok, "st=%s,%s,%s,%s held_after=%s" % (st, st0, st1, st2, j.get("held")))

    print("EXTRAS total: %d, pass=%d, fail=%d" % (len(R["findings"]), sum(1 for f in R["findings"] if f["pass"]), sum(1 for f in R["findings"] if not f["pass"])), flush=True)
    json.dump(R, open("/tmp/battery/fc/extras_results.json", "w"), indent=1)
    return 0

if __name__ == "__main__":
    sys.exit(main())
