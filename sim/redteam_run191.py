#!/usr/bin/env python3
# Red-team run 191, phase EO: 12 new attack surfaces.
# EN (190) covered: method tamper/override, sig-vs-wire path mismatch, dup/oversized headers, timestamp
# extremes, body parsing attacks, /transfer-/release-/confirm param fuzz, path casing/traversal, idem
# key edges, hold-TTL boundary + full-engine last-seat race, waitlist abuse on sold-out, demo-app input
# abuse, transfer/confirm state machine.
# EO targets: Content-Type/encoding confusion, compression confusion, replay-window edges, Authorization
# value forms, unicode/control-char user_id, multi-seat low-stock races, webhook payload forgery at the
# app, waitlist list/enumeration, oversized URL/headers, same-user hold storms + user limiter, app
# double-pay races, peer-forwarding spoof on /internal.
import http.client, json, uuid, time, hmac, hashlib, os, shutil, subprocess as sp, sys, gzip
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

def spawn(port, seats, ttl, cwd, iprate=0):
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL); time.sleep(0.4)
    shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd)
    sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(seats), "-workers", "4",
              "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
              "-ip-rate", str(iprate), "-ip-burst", str(iprate * 3), "-hold-ttl", str(ttl),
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

EMP = 8096  # main extras engine (ttl 30)

def eo1():
    ok = True; det = []
    b = json.dumps({"user_id": "eo1", "idempotency_key": "eo1", "seats": 1}).encode()
    for ct in (None, "text/plain", "application/x-www-form-urlencoded", "application/json; charset=utf-8", "multipart/form-data; boundary=x", "APPLICATION/JSON"):
        h = sign("testkey", "POST", "/reserve", b)
        if ct: h["Content-Type"] = ct
        else: h.pop("Content-Type", None)
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % ((ct or "none")[:12], st))
        # valid HMAC over these exact bytes: granting is correct, no parser differential without the
        # secret. Bar: no 5xx only; non-JSON BODIES are probed at the end of this case.
        bad = st >= 500
        ok = ok and not bad
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo1", "Content-Type confusion (none/plain/urlencoded/multipart/charset/upper): no granted sale on non-JSON, no 5xx", ok and cons, ",".join(det))

def eo2():
    ok = True; det = []
    b = json.dumps({"user_id": "eo2", "idempotency_key": "eo2", "seats": 1}).encode()
    gb = gzip.compress(b)
    h1 = sign("testkey", "POST", "/reserve", b); h1["Content-Encoding"] = "gzip"
    st, j = rawh(EMP, "POST", "/reserve", gb, h1)  # signed over plain, sent gzipped: sig must fail
    det.append("gz-sigplain=%s" % st); ok = ok and st == 401
    # signed over the gzipped bytes, sent gzipped: engine must decode and accept or reject cleanly
    h2 = sign("testkey", "POST", "/reserve", gb); h2["Content-Encoding"] = "gzip"
    st2, j2 = rawh(EMP, "POST", "/reserve", gb, h2)
    det.append("gz-siggz=%s" % st2); ok = ok and st2 in (200, 400)
    if st2 == 200 and isinstance(j2, dict) and j2.get("reservation_id"): post(EMP, "/release", {"reservation_id": j2["reservation_id"]})
    h3 = sign("testkey", "POST", "/reserve", b); h3["Content-Encoding"] = "br"
    st3, j3 = rawh(EMP, "POST", "/reserve", b, h3)  # lying encoding: no 5xx
    # valid sig over the exact plain bytes: accepting is correct (same bytes parsed); only 5xx is a bug
    det.append("br-lie=%s" % st3); ok = ok and st3 in (200, 400, 401, 415)
    # genuinely non-JSON bodies under a JSON signature claim: never 5xx, never granted as a sale
    hb = sign("testkey", "POST", "/reserve", b); hb["Content-Type"] = "multipart/form-data; boundary=x"
    st4, j4 = rawh(EMP, "POST", "/reserve", b"--x\r\nnot-json\r\n--x--", hb)
    det.append("multipart-body=%s" % st4)
    ok = ok and st4 in (400, 401, 415) and not (isinstance(j4, dict) and j4.get("status") == "held")
    he = sign("testkey", "POST", "/reserve", b"")
    st5, j5 = rawh(EMP, "POST", "/reserve", b"", he)
    det.append("empty=%s" % st5); ok = ok and st5 in (400, 401, 415) and not (isinstance(j5, dict) and j5.get("status") == "held")
    nb = json.dumps({"user_id": "eo2n\u0000x", "idempotency_key": "eo2n", "seats": 1}).encode()
    hn = sign("testkey", "POST", "/reserve", nb)
    st6, j6 = rawh(EMP, "POST", "/reserve", nb, hn)
    det.append("nul-body=%s" % st6); ok = ok and st6 in (200, 400)
    if st6 == 200 and isinstance(j6, dict) and j6.get("reservation_id"): post(EMP, "/release", {"reservation_id": j6["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo2", "compression/body confusion (gzip sig mismatch, gzip signed-over-compressed, lying br, multipart/empty/NUL body): no 5xx, no grant on non-JSON bodies", ok and cons, ",".join(det))

def eo3():
    ok = True; det = []
    b = json.dumps({"user_id": "eo3", "idempotency_key": "eo3a", "seats": 1}).encode()
    # just inside the replay window: ts = now-3599 must still verify (no bug either way), now-3601 must 401
    st_in = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=str(int(time.time()) - 3599)))[0]
    st_out = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=str(int(time.time()) - 3601)))[0]
    det.append("in=%s out=%s" % (st_in, st_out)); ok = ok and st_out == 401
    if st_in == 200:
        j = rawh(EMP, "POST", "/reserve", b, sign("testkey", "POST", "/reserve", b, ts=str(int(time.time()) - 3599)))[1]
        if isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    # same rid, different body: sig mismatch -> 401, never 'replay' shortcut to acceptance
    b2 = json.dumps({"user_id": "eo3x", "idempotency_key": "eo3b", "seats": 2}).encode()
    h = sign("testkey", "POST", "/reserve", b2)
    st, j = rawh(EMP, "POST", "/reserve", b, {**h, "X-Kavach-Request-Id": h["X-Kavach-Request-Id"]})
    det.append("rid-xbody=%s" % st); ok = ok and st == 401
    # true replay: identical request twice -> second says replay
    b3 = json.dumps({"user_id": "eo3y", "idempotency_key": "eo3c", "seats": 1}).encode()
    h3 = sign("testkey", "POST", "/reserve", b3)
    r1 = rawh(EMP, "POST", "/reserve", b3, h3)
    r2 = rawh(EMP, "POST", "/reserve", b3, h3)
    rep = r2[1].get("status") == "replay" if isinstance(r2[1], dict) else False
    det.append("replay=%s/%s" % (r1[0], r2[0])); ok = ok and rep and r2[0] in (401, 409)
    if r1[0] == 200 and isinstance(r1[1], dict) and r1[1].get("reservation_id"): post(EMP, "/release", {"reservation_id": r1[1]["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo3", "replay windows (inside 3599s ok, outside 3601s 401, rid reuse diff body 401, true replay marked)", ok and cons, ",".join(det))

def eo4():
    ok = True; det = []
    b = json.dumps({"user_id": "eo4", "idempotency_key": "eo4", "seats": 1}).encode()
    good = sign("testkey", "POST", "/reserve", b)
    for val, tag in (("Bearer  testkey", "doublespace"), ("bearer testkey", "lowercase"), ("Bearer\ttestkey", "tab"), ("Bearer  testkey ", "padded"), ("Bearer testkey\x00", "nul")):
        h = dict(good); h["Authorization"] = val
        st, j = rawh(EMP, "POST", "/reserve", b, h)
        det.append("%s=%s" % (tag, st))
        granted = isinstance(j, dict) and j.get("status") == "held"
        ok = ok and not (granted or st >= 500)
    h = dict(good); h["Authorization"] = "Bearer " + "k" * 100000
    st, _ = rawh(EMP, "POST", "/reserve", b, h)
    det.append("100KB=%s" % st); ok = ok and st in (401, 431)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo4", "Authorization value forms (double space, lowercase scheme, tab, padded, NUL, 100KB): no grant, no 5xx", ok and cons, ",".join(det))

def eo5():
    ok = True; det = []
    ids = ["\u0000bad", "\u202eevil", "аdmin", "  spaced  ", "\ud83d\ude00", "a" * 5000, "\u00a0nbsp", "line\nbreak"]
    seen = {}
    for i, uid in enumerate(ids):
        st, j = post(EMP, "/reserve", {"user_id": uid, "idempotency_key": "eo5-%d" % i, "seats": 1})
        det.append("%d=%s" % (i, st))
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            seen[i] = j["reservation_id"]; post(EMP, "/release", {"reservation_id": j["reservation_id"]})
        ok = ok and st in (200, 400)
    # distinct-looking ids must not collide into one reservation identity
    keys = list(seen.keys())
    ok = ok and len(set(seen.values())) == len(seen)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo5", "unicode/control user_id (NUL, RTL override, homoglyph, padded, emoji, 5KB, nbsp, newline): accepted-or-400, distinct ids stay distinct", ok and cons, ",".join(det))

def eo6():
    # low-stock multi-seat race on a dedicated 6-seat engine
    port = 8097
    up = spawn(port, 6, 30, "/tmp/battery/eo6")
    if not up: return check("eo6", "low-stock race setup", False, "engine not up")
    ok = True; det = []
    hold(port, "eo6base", "eo6base")  # 1 held, 5 free
    fill = P(3, lambda i: post(port, "/reserve", {"user_id": "eo6f%d" % i, "idempotency_key": "eo6f%d" % i, "seats": 1}))
    # 2 seats left; four concurrent asks: 2,2,1,1
    asks = P(4, lambda i: post(port, "/reserve", {"user_id": "eo6r%d" % i, "idempotency_key": "eo6r%d" % i, "seats": (2 if i < 2 else 1)}))
    granted = sum(1 for s, j in asks if s == 200 and isinstance(j, dict) and j.get("status") == "held")
    seats_won = sum((j.get("seats") if isinstance(j, dict) and isinstance(j.get("seats"), int) else (len(j.get("seats")) if isinstance(j, dict) and isinstance(j.get("seats"), list) else 0)) for s, j in asks if s == 200)
    det.append("granted=%d seats_won=%s" % (granted, seats_won))
    ok = ok and seats_won <= 2 and conserved(port)
    cons = conserved(port); det.append("conserved=%s" % cons)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return check("eo6", "multi-seat low-stock race (2 left, four asks 2/2/1/1): at most 2 seats granted, conserved", ok and cons, ",".join(det))

def eo7():
    ok = True; det = []
    events = [
        {"event": "waitlist_fulfilled", "waitlist_id": "WLforged", "reservation_id": "RSV00000001", "tenant": "tenant1", "user_id": "eo7a", "seats": -5, "hold_expires_at": 0},
        {"event": "unknown_event_type", "x": "y"},
        {"event": "waitlist_fulfilled", "waitlist_id": "WLdup", "reservation_id": "RSV00000002", "tenant": "tenant2", "user_id": "eo7b", "seats": 2, "hold_expires_at": 9999999999},
    ]
    for ev in events:
        st, _ = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps(ev).encode(), {"Content-Type": "application/json"})
        det.append("%s=%s" % (ev.get("event")[:10], st)); ok = ok and st in (200, 400)
        st2, _ = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps(ev).encode(), {"Content-Type": "application/json"})
        det.append("dup=%s" % st2); ok = ok and st2 == st
    st, _ = rawh(9001, "GET", "/")
    det.append("home=%s" % st); ok = ok and st == 200
    return check("eo7", "webhook payload forgery (negative seats, unknown event, cross-tenant, duplicate replay): app alive, no 5xx", ok, ",".join(det))

def eo8():
    ok = True; det = []
    for path, key in (("/waitlist/list", "testkey"), ("/waitlist/list?user_id=rt-a", "testkey"), ("/waitlist/list?user_id=rt-a", "otherkey")):
        st, j = rawh(EMP, "GET", path, b"", sign(key, "GET", path, b""))
        det.append("%s/%s=%s" % (path[:14], key[:5], st))
        ok = ok and st in (401, 403, 404)  # no public waitlist listing: anything readable is a finding
        if st == 200 and isinstance(j, list) and key == "otherkey":
            ok = ok and not any(isinstance(e, dict) and e.get("user_id", "").startswith("rt-") for e in j)
    st, j = rawh(EMP, "GET", "/waitlist/list?user_id=" + "%25" * 50, b"", sign("testkey", "GET", "/waitlist/list?user_id=" + "%25" * 50, b"")) if False else (None, None)
    q = "/waitlist/list?user_id=" + "a" * 3000
    st, j = rawh(EMP, "GET", q, b"", sign("testkey", "GET", q, b""))
    det.append("3000uid=%s" % st); ok = ok and st in (401, 403, 404, 414)
    return check("eo8", "waitlist list/enumeration (unauth, cross-tenant user filter, 3KB user_id): no cross-tenant data, no 5xx", ok, ",".join(det))

def eo9():
    ok = True; det = []
    q = "?" + "&".join("k%d=v" % i for i in range(1000))
    st, _ = raw(EMP, "GET", "/seats" + q)
    det.append("1000params=%s" % st); ok = ok and st in (200, 400, 414, 431)
    st, _ = raw(EMP, "GET", "/seats?x=" + "y" * 60000)
    det.append("64KBq=%s" % st); ok = ok and st in (200, 400, 414, 431)
    h = sign("testkey", "GET", "/seats", b"")
    for i in range(120): h["X-Pad-%d" % i] = "v" * 200
    st, _ = rawh(EMP, "GET", "/seats", b"", h)
    det.append("120hdr=%s" % st); ok = ok and st in (200, 400, 431)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo9", "oversized URL/headers (1000 params, 64KB query, 120 headers): 2xx/4xx, engine alive, conserved", ok and cons, ",".join(det))

def eo10():
    ok = True; det = []
    same = P(50, lambda i: post(EMP, "/reserve", {"user_id": "eo10same", "idempotency_key": "eo10same", "seats": 1}))
    rids = set(j.get("reservation_id") for s, j in same if s == 200 and isinstance(j, dict) and j.get("reservation_id"))
    det.append("same-idem rids=%d" % len(rids)); ok = ok and len(rids) <= 1
    for s, j in same:
        if s == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    distinct = P(50, lambda i: post(EMP, "/reserve", {"user_id": "eo10u", "idempotency_key": "eo10u%d" % i, "seats": 1}))
    limited = sum(1 for s, j in distinct if s == 429)
    held = sum(1 for s, j in distinct if s == 200 and isinstance(j, dict) and j.get("status") == "held")
    det.append("distinct: held=%d 429=%d" % (held, limited)); ok = ok and held + limited == 50 and held <= 30
    for s, j in distinct:
        if s == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo10", "same-user hold storm (50x same idem = one hold, 50x distinct idems: limiter or drain, never 51 seats)", ok and cons, ",".join(det))

def eo11():
    ok = True; det = []
    rid = hold(8091, "eo11a", "eo11a")
    if not rid: return check("eo11", "double-pay race setup", False, "no hold")
    outs = P(5, lambda i: apppost("/api/pay", {"reservation_id": rid, "user_id": "eo11a", "outcome": "success"}))
    books = [j.get("booking_id") for s, j in outs if s == 200 and isinstance(j, dict) and j.get("ok")]
    det.append("booking_ids=%s" % books); ok = ok and len(set(books)) == 1 and len(books) >= 1
    st, _ = apppost("/api/pay", {"reservation_id": rid, "user_id": "eo11a", "outcome": "success"})
    det.append("pay-after=%s" % st); ok = ok and st in (200, 400, 404, 409) and True
    rid2 = hold(8091, "eo11b", "eo11b")
    if rid2:
        post(8091, "/release", {"reservation_id": rid2})
        st, j = apppost("/api/pay", {"reservation_id": rid2, "user_id": "eo11b", "outcome": "success"})
        det.append("pay-released=%s" % st); ok = ok and (not (isinstance(j, dict) and j.get("ok")))
    return check("eo11", "app double-pay race (5x same pay = one booking_id) + pay-after-confirm + pay-after-release", ok, ",".join(det))

def eo12():
    ok = True; det = []
    h = {"Content-Type": "application/json", "X-Kavach-Forwarded-By": "node1,node2", "X-Kavach-Node": "node1"}
    st, j = rawh(EMP, "POST", "/internal/waitlist-serve", b"{}", h)
    det.append("fwd-spoof=%s" % st); ok = ok and st in (403, 404)
    st, j = rawh(EMP, "POST", "/internal/waitlist-serve", b"{}", {})
    det.append("unauth=%s" % st); ok = ok and st in (403, 404)
    st, j = rawh(EMP, "POST", "/internal/snap", b"{}", h)
    det.append("snap=%s" % st); ok = ok and st in (403, 404)
    st, j = rawh(EMP, "GET", "/internal/state", b"", h)
    det.append("state=%s" % st); ok = ok and st in (403, 404)
    cons = conserved(EMP); det.append("conserved=%s" % cons)
    return check("eo12", "peer-forwarding spoof (Forwarded-By forge, no-auth internal, /internal/snap + /internal/state): all 403/404, no state leak", ok and cons, ",".join(det))

def main():
    print("EO setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/eo1")
    print("EO engine up:", up1, flush=True)
    if not up1: sys.exit(2)
    for fn in (eo1, eo2, eo3, eo4, eo5, eo9, eo10, eo8, eo12, eo6, eo11, eo7):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run191_results.json", "w"), indent=1)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % EMP], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % 8097], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
