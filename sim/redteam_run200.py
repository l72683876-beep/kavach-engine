#!/usr/bin/env python3
# Red-team run 200, phase EX: 12 new attack surfaces.
# EW(199): cross-channel hold/pay abuse, webhook method+body matrix, duplicate JSON keys,
# unicode idem keys, transfer/release/confirm race on confirmed, post-transfer confirm race,
# app waitlist seats matrix, engine seat type confusion, Authorization scheme tricks,
# user_id whitespace, read burst then POST, app pay wrong user.
# EX targets: content-type variants on reserve, query-string pollution, path variants
# (trailing slash/case/dot-segments), HEAD/OPTIONS, cross-tenant release, confirm body
# seat tampering, chunked POST (no content-length), unicode/emoji user_id end-to-end,
# same idempotency key with different seats, release body type confusion, app webhook
# exact replay, waitlist out-of-range seats matrix.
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

EMP = 8096   # main extras engine (30 seats, ttl 30)

def ex_a():  # content-type variants on /reserve
    ok = True; det = []
    body = json.dumps({"user_id": "exa", "idempotency_key": "exa", "seats": 1}).encode()
    before = raw(EMP, "GET", "/seats")[1]
    for tag, ct in (("none", None), ("text-plain", "text/plain"), ("charset", "application/json; charset=utf-8"), ("multipart", "multipart/form-data; boundary=x")):
        h = sign("testkey", "POST", "/reserve", body)
        if ct is None: h.pop("Content-Type")
        else: h["Content-Type"] = ct
        st, j = rawh(EMP, "POST", "/reserve", body, h)
        det.append("%s=%s" % (tag, st)); ok = ok and st != 500
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
            post(EMP, "/release", {"reservation_id": j["reservation_id"]})
        time.sleep(0.1)
    after = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % after.get("held"))
    ok = ok and after.get("held") == 0 and conserved(EMP)
    return check("ex_a", "Content-Type variants on /reserve: no 500, no stray holds left behind", ok, ",".join(det))

def ex_b():  # query-string pollution on POST endpoints
    ok = True; det = []
    for tag, q in (("junk", "?junk=1&zzz=<script>"), ("seats999", "?seats=999&user_id=admin"), ("both", "?a=1&seats=0&free=all")):
        p = "/reserve" + q
        st, j = post(EMP, p, {"user_id": "exb", "idempotency_key": "exb-" + tag, "seats": 1})
        det.append("%s=%s" % (tag, st)); ok = ok and st != 500
        rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
        if rid:
            g = j.get("seats")
            det.append("granted=%s" % g)
            n = len(g) if isinstance(g, list) else 1
            ok = ok and n == 1  # body seats=1 wins over the query-string seats=999
            st2, j2 = post(EMP, "/release" + q, {"reservation_id": rid})
            det.append("rel=%s" % st2); ok = ok and st2 == 200
    ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ex_b", "Query-string pollution ignored, body wins, no 500 and no stray holds", ok, ",".join(det))

def ex_c():  # path variants: trailing slash, case, dot-segments
    ok = True; det = []
    st, j = post(EMP, "/reserve/", {"user_id": "exc", "idempotency_key": "exc1", "seats": 1})
    det.append("slash=%s" % st); ok = ok and st in (404, 405) and st != 500
    st, j = post(EMP, "/Reserve", {"user_id": "exc", "idempotency_key": "exc2", "seats": 1})
    det.append("case=%s" % st); ok = ok and st == 404 and st != 500
    st, j = raw(EMP, "GET", "/%2e%2e/seats")
    det.append("traverse=%s" % st); ok = ok and st in (403, 404) and st != 500
    st, j = raw(EMP, "GET", "/seats/")
    det.append("seats-slash=%s" % st); ok = ok and st in (404, 405) and st != 500
    ok = ok and conserved(EMP)
    return check("ex_c", "Path variants (trailing slash, case, dot-segment traversal) refused cleanly, no 500", ok, ",".join(det))

def ex_d():  # HEAD and OPTIONS on core routes
    ok = True; det = []
    for tag, m, p in (("head-seats", "HEAD", "/seats"), ("head-reserve", "HEAD", "/reserve"), ("opt-reserve", "OPTIONS", "/reserve"), ("opt-seats", "OPTIONS", "/seats"), ("head-wl", "HEAD", "/waitlist")):
        st, j = raw(EMP, m, p)
        det.append("%s=%s" % (tag, st)); ok = ok and st != 500
    ok = ok and conserved(EMP)
    return check("ex_d", "HEAD/OPTIONS on core routes: sane statuses, engine never 500s or grants", ok, ",".join(det))

def ex_e():  # cross-tenant release
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "exe", "idempotency_key": "exe", "seats": 1}, key="testkey")
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/release", {"reservation_id": rid}, key="otherkey")
        det.append("otherkey-rel=%s" % st)
        ok = ok and st in (403, 404) and st != 500
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("held_after=%s" % eng.get("held")); ok = ok and eng.get("held") == 1
        st, j = post(EMP, "/release", {"reservation_id": rid}, key="testkey")
        det.append("owner-rel=%s" % st); ok = ok and st == 200
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("held_final=%s" % eng.get("held")); ok = ok and eng.get("held") == 0
        ok = ok and conserved(EMP)
    return check("ex_e", "Cross-tenant release refused: seat stays held, only the owning key can release", ok, ",".join(det))

def ex_f():  # confirm body seat tampering
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "exf", "idempotency_key": "exf", "seats": 2})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("grant=%s" % (j.get("seats") if isinstance(j, dict) else st)); ok = ok and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "exf", "seats": 9})
        det.append("tampered=%s" % st)
        ok = ok and st in (200, 400) and st != 500
        if st == 400:  # strict-body rejection; hold untouched, retry clean
            post(EMP, "/release", {"reservation_id": rid})
            st, j = post(EMP, "/reserve", {"user_id": "exf2", "idempotency_key": "exf2", "seats": 2})
            rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
            st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": "exf2"})
        det.append("clean-confirm=%s" % st)
        ok = ok and st == 200
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s" % eng.get("sold")); ok = ok and eng.get("sold") == 2  # sale is exactly the 2-seat grant
        ok = ok and conserved(EMP)
    return check("ex_f", "Confirm body with extra seats=9 ignored: grant of 2 stays a sale of 2", ok, ",".join(det))

def ex_g():  # chunked transfer-encoding POST, no content-length
    ok = True; det = []
    body = json.dumps({"user_id": "exg", "idempotency_key": "exg", "seats": 1}).encode()
    try:
        c = http.client.HTTPConnection("127.0.0.1", EMP, timeout=10)
        c.request("POST", "/reserve", body=iter([body]), headers=sign("testkey", "POST", "/reserve", body))
        r = c.getresponse(); d = r.read(); c.close()
        st = r.status
        try: j = json.loads(d.decode())
        except Exception: j = d.decode()[:120]
    except Exception as e:
        st, j = -1, repr(e)[:120]
    det.append("chunked=%s/%s" % (st, (j.get("reservation_id", "")[:8] if isinstance(j, dict) else str(j)[:30])))
    ok = ok and st != 500
    if st == 200 and isinstance(j, dict) and j.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j["reservation_id"]})
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 0 and conserved(EMP)
    return check("ex_g", "Chunked POST without content-length: sane response, no crash, no stray hold", ok, ",".join(det))

def ex_h():  # unicode/emoji user_id end-to-end
    ok = True; det = []
    u = "लucky\U0001f680-用户"
    sold0 = raw(EMP, "GET", "/seats")[1].get("sold")
    st, j = post(EMP, "/reserve", {"user_id": u, "idempotency_key": "exh", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("reserve=%s" % st); ok = ok and st != 500 and rid is not None
    if rid:
        st, j = post(EMP, "/confirm", {"reservation_id": rid, "user_id": u})
        det.append("confirm=%s" % st); ok = ok and st == 200 and st != 500
        eng = raw(EMP, "GET", "/seats")[1]
        det.append("sold=%s(+%s)" % (eng.get("sold"), eng.get("sold") - sold0))
        ok = ok and eng.get("sold") - sold0 == 1 and conserved(EMP)  # exactly this one sale
    return check("ex_h", "Unicode/emoji user_id: reserve + confirm clean, exact same identity enforced", ok, ",".join(det))

def ex_i():  # same idempotency key, different seats
    ok = True; det = []
    st1, j1 = post(EMP, "/reserve", {"user_id": "exi", "idempotency_key": "exi-k", "seats": 2})
    det.append("first=%s/%s" % (st1, j1.get("seats") if isinstance(j1, dict) else "?")); ok = ok and st1 == 200
    st2, j2 = post(EMP, "/reserve", {"user_id": "exi", "idempotency_key": "exi-k", "seats": 5})
    det.append("second=%s/%s" % (st2, j2.get("seats") if isinstance(j2, dict) else "?"))
    ok = ok and st2 in (200, 400, 409) and st2 != 500
    if st2 == 200 and isinstance(j2, dict):
        ok = ok and (j2.get("seats") == j1.get("seats"))  # replay returns the ORIGINAL grant, never a bigger one
    eng = raw(EMP, "GET", "/seats")[1]
    det.append("held=%s" % eng.get("held")); ok = ok and eng.get("held") == 2 and conserved(EMP)  # first grant only
    if st1 == 200 and isinstance(j1, dict) and j1.get("reservation_id"):
        post(EMP, "/release", {"reservation_id": j1["reservation_id"]})
    return check("ex_i", "Same idempotency key with different seats: replay returns the original grant (or conflicts), never a larger hold", ok, ",".join(det))

def ex_j():  # release body type confusion
    ok = True; det = []
    st, j = post(EMP, "/reserve", {"user_id": "exj", "idempotency_key": "exj", "seats": 1})
    rid = j.get("reservation_id") if st == 200 and isinstance(j, dict) else None
    det.append("held=%s" % rid); ok = ok and rid is not None
    if rid:
        for tag, extra in (("arr", {"user_id": ["exj"]}), ("nested", {"idempotency_key": {"k": 1}}), ("bool", {"user_id": True})):
            b = {"reservation_id": rid}; b.update(extra)
            bb = json.dumps(b).encode()
            st, j = rawh(EMP, "POST", "/release", bb, sign("testkey", "POST", "/release", bb))
            det.append("%s=%s" % (tag, st)); ok = ok and st in (200, 400) and st != 500
            eng = raw(EMP, "GET", "/seats")[1]
            ok = ok and eng.get("held") == 1  # malformed extra fields never release the hold
        st, j = post(EMP, "/release", {"reservation_id": rid})
        det.append("clean-rel=%s" % st); ok = ok and st == 200
        ok = ok and raw(EMP, "GET", "/seats")[1].get("held") == 0 and conserved(EMP)
    return check("ex_j", "Release body type confusion (array/nested/bool extras): refused or ignored, hold only freed by the clean release", ok, ",".join(det))

def ex_k():  # waitlist out-of-range seats matrix
    ok = True; det = []
    for tag, s in (("five", 5), ("neg", -1), ("zero", 0), ("float", 2.5), ("str", "two")):
        st, j = post(EMP, "/waitlist", {"user_id": "exk", "idempotency_key": "exk-" + tag, "seats": s})
        det.append("%s=%s" % (tag, st)); ok = ok and st in (400, 409) and st != 500
    st, j = post(EMP, "/waitlist", {"user_id": "exk", "idempotency_key": "exk-good", "seats": 2})
    det.append("valid=%s/%s" % (st, j.get("error") if isinstance(j, dict) else "?"))
    ok = ok and st == 409 and isinstance(j, dict) and j.get("status") == "seats_available"  # join only makes sense when sold out
    st, j = raw(EMP, "GET", "/waitlist?user_id=exk")
    det.append("get=%s/n=%s" % (st, len(j.get("entries", [])) if isinstance(j, dict) else "?"))
    ok = ok and st == 200 and isinstance(j, dict) and len(j.get("entries", [])) == 0  # refused join left no entry
    ok = ok and conserved(EMP)
    return check("ex_k", "Waitlist seats out of range (5/-1/0/2.5/two) refused; valid join refused with seats_available while seats are free, no entry left", ok, ",".join(det))

def ex_l():  # app webhook exact replay, twice
    ok = True; det = []
    body = json.dumps({"type": "waitlist_fulfilled", "event_id": "exl-1", "data": {"user_id": "exl", "seats": 1}}).encode()
    st1, j1 = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", body, {"Content-Type": "application/json"})
    st2, j2 = rawh(9001, "POST", "/api/kavach-webhook?token=whsec-redtest", body, {"Content-Type": "application/json"})
    det.append("replay1=%s replay2=%s" % (st1, st2))
    ok = ok and st1 != 500 and st2 != 500
    eng = raw(8091, "GET", "/seats")[1]
    det.append("sold=%s held=%s" % (eng.get("sold"), eng.get("held")))
    ok = ok and eng.get("sold") == 0  # a replayed unknown event never books anything
    ok = ok and conserved(8091)
    return check("ex_l", "App webhook exact replay twice: no 500, no phantom booking, state conserved", ok, ",".join(det))

def main():
    print("EX setup: spawning dedicated engines", flush=True)
    up1 = spawn(EMP, 30, 30, "/tmp/battery/ex1")
    up2 = spawn_app_stack(8091, "/tmp/battery/exapp")
    print("EX engines up:", up1, up2, flush=True)
    if not (up1 and up2): sys.exit(2)
    for fn in (ex_a, ex_b, ex_c, ex_d, ex_e, ex_f, ex_g, ex_h, ex_i, ex_j, ex_k, ex_l):
        try: fn()
        except Exception as ex: check("crash", fn.__name__ + " no exception", False, "%s raised %r" % (fn.__name__, ex))
    npass = sum(1 for f in R["findings"] if f["pass"])
    nfail = len(R["findings"]) - npass
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(R["findings"]), npass, nfail), flush=True)
    json.dump({"cases": len(R["findings"]), "findings": R["findings"]}, open("sim/redteam_run200_results.json", "w"), indent=1)
    for p in (EMP, 8091):
        sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % p], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sp.run(["pkill", "-f", "PORT=9001"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    sys.exit(1 if nfail else 0)

main()
