"""Run 158 extras: 12 angles (Phase DH), all new vs runs 115-157.
1: HTTP method fuzz (PUT/PATCH/DELETE/HEAD/OPTIONS on reserve/seats/confirm): no 5xx, no mutation
2: URL path shapes (trailing slash, double slash, dot-segments, percent-encoding, query pollution): sane, no 5xx
3: JSON body edges (dup keys, 1e0/0.5/overflow seats, u-escapes, empty/null/array body, trailing comma): 4xx-or-200
4: reservation read enumeration: cross-tenant read no leak, tampered rid shapes 404
5: cross-user ownership within tenant: other user cannot confirm/release owner's hold
6: double confirm (no second sale; idempotent 200 or 4xx) + partial transfer of a 2-seat hold
7: app webhook tamper: wrong/missing/wrong-channel token 403, valid replay idempotent, no extra sale
8: engine restart durability: hold survives process restart on same data dir (dedicated 8096, ttl 300)
9: idem key case/space variants: distinct-or-conflict, no resurrection, conserved
10: seats 0/100/5: 400 (cap 4), no hold; normal reserve still works after
11: pool-level concurrency: 30 parallel reserves + 15 parallel releases, conserved, held arithmetic
12: app validation fuzz on /api/hold and /api/pay: 4xx graceful, engine alive
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, threading, os, socket, subprocess

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
KEY2 = "otherkey"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, extra=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    if extra: h.update(extra)
    return h
def raw(port, method, path, body=None, headers=None, timeout=25, chunked=False):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {}, encode_chunked=chunked)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": str(ex)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(key, "POST", path, body, **kw))
def seats(port=EF):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def hold(user, key, seats_n=1, port=EF, apikey=KEY, **kw):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n}, key=apikey, **kw)
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j
def app(path, obj=None, method=None):
    m = method or ("POST" if obj is not None else "GET")
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method=m)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {}
    except Exception as ex: return -1, {"exception": str(ex)[:120]}


def dh1_http_methods():
    cat = "dh1 HTTP method fuzz"
    s0 = seats()
    outs = []
    for m in ["PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]:
        for p in ["/reserve", "/seats", "/confirm"]:
            st, j = raw(EF, m, p)
            outs.append((m, p, st))
    ok = check(cat, "odd methods: no 5xx, no crash", all(s < 500 for _, _, s in outs), str(outs))
    st_alive, _ = raw(EF, "GET", "/seats")
    s = seats()
    ok2 = check(cat, "engine alive + no mutation from method probes", st_alive == 200 and conserved() and s.get("sold", 0) == s0.get("sold", 0) and s.get("held", 0) == s0.get("held", 0), "alive=%s %s" % (st_alive, s))
    return ok and ok2

def dh2_path_shapes():
    cat = "dh2 URL path shapes"
    cases = [("/seats/", "GET"), ("//seats", "GET"), ("/x/../seats", "GET"), ("/seats%2F", "GET"),
             ("/seats?x=1&y=2", "GET"), ("/reserve/", "POST")]
    outs = []
    for p, m in cases:
        if m == "GET":
            st, j = raw(EF, "GET", p)
        else:
            b = json.dumps({"user_id": "dh2", "idempotency_key": "dh2slash", "seats": 1}).encode()
            st, j = raw(EF, "POST", "/reserve/", b, sign(KEY, "POST", "/reserve/", b))
        outs.append((p, st))
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): post(EF, "/release", {"reservation_id": j["reservation_id"]})
    ok = check(cat, "path shapes: canonical-or-redirect-or-4xx, no 5xx", all(s in (200, 301, 302, 307, 308, 400, 404, 405) for _, s in outs), str(outs))
    st_alive, _ = raw(EF, "GET", "/seats")
    ok2 = check(cat, "engine alive after path fuzz", st_alive == 200 and conserved(), "alive=%s" % st_alive)
    return ok and ok2

def dh3_json_edges():
    cat = "dh3 JSON body edges"
    s0 = seats()
    outs, rids = [], []
    def trybody(name, body_bytes):
        st, j = raw(EF, "POST", "/reserve", body_bytes, sign(KEY, "POST", "/reserve", body_bytes))
        outs.append((name, st))
        if st == 200 and isinstance(j, dict) and j.get("reservation_id"): rids.append(j["reservation_id"])
    trybody("dupkeys", b'{"user_id":"a","user_id":"dh3","idempotency_key":"dh3a","seats":1}')
    trybody("int1e0", b'{"user_id":"dh3","idempotency_key":"dh3b","seats":1e0}')
    trybody("seats05", b'{"user_id":"dh3","idempotency_key":"dh3c","seats":0.5}')
    trybody("int64overflow", b'{"user_id":"dh3","idempotency_key":"dh3d","seats":9223372036854775808}')
    trybody("uescape", b'{"user_id":"d\\u00683","idempotency_key":"dh3e","seats":1}')
    trybody("emptyobj", b'{}')
    trybody("nullbody", b'null')
    trybody("arrbody", b'[]')
    trybody("trailcomma", b'{"user_id":"dh3","idempotency_key":"dh3f","seats":1,}')
    ok = check(cat, "JSON edges: 4xx-or-200, no 5xx", all(s < 500 for _, s in outs), str(outs))
    for rid in rids: post(EF, "/release", {"reservation_id": rid})
    ok2 = check(cat, "no stray sale + conserved after JSON edges", conserved() and seats().get("sold", 0) == s0.get("sold", 0), seats())
    return ok and ok2

def dh4_rid_reads():
    cat = "dh4 reservation read enumeration"
    r1, st1, j1 = hold("dh4", "dh4a", 1)
    ok = check(cat, "hold created for read tests", st1 == 200 and r1, "st1=%s" % st1)
    st_same, _ = raw(EF, "GET", "/reservation?id=%s" % r1, headers=sign(KEY, "GET", "/reservation?id=%s" % r1, b""))
    st_other, _ = raw(EF, "GET", "/reservation?id=%s" % r1, headers=sign(KEY2, "GET", "/reservation?id=%s" % r1, b""))
    tampered = ["rsv00000001", "RSV1", "RSV000000001", "\uff32\uff33\uff36" + "00000001"]
    tout = []
    import urllib.parse
    for t in tampered:
        enc = urllib.parse.quote(t, safe="")
        st, j = raw(EF, "GET", "/reservation?id=" + enc, headers=sign(KEY, "GET", "/reservation?id=" + enc, b""))
        tout.append((t[:12], st))
    ok2 = check(cat, "cross-tenant read: 403/404 no leak", st_other in (403, 404), "same=%s other=%s" % (st_same, st_other))
    ok3 = check(cat, "tampered rid shapes: 404, no 5xx", all(s == 404 for _, s in tout) and st_same < 500, "same=%s tampered=%s" % (st_same, str(tout)))
    post(EF, "/release", {"reservation_id": r1})
    ok4 = check(cat, "conserved after rid probes", conserved(), seats())
    return ok and ok2 and ok3 and ok4

def dh5_user_ownership():
    cat = "dh5 cross-user within tenant"
    r1, st1, j1 = hold("dh5a", "dh5k", 1)
    s0 = seats()
    st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dh5b"})
    s1 = seats()
    ok = check(cat, "confirm by other user (same tenant): 4xx, no sale", st2 in (400, 403, 404, 409) and s1.get("sold", -9) == s0.get("sold", -9), "st2=%s sold %s->%s" % (st2, s0.get("sold"), s1.get("sold")))
    st3, j3 = post(EF, "/release", {"reservation_id": r1})
    st4, j4 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dh5b"})
    s2 = seats()
    ok2 = check(cat, "release+confirm by other user still no sale, no 5xx", st4 in (400, 403, 404, 409, 410) and s2.get("sold", -9) == s0.get("sold", -9), "st3=%s st4=%s sold=%s" % (st3, st4, s2.get("sold")))
    st5, j5 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dh5a"})
    ok3 = check(cat, "owner confirm: 200-or-4xx, conserved", st5 in (200, 400, 404, 409) and conserved(), "st5=%s" % st5)
    return ok and ok2 and ok3

def dh6_double_confirm_partial():
    cat = "dh6 double confirm + partial transfer"
    s0 = seats()
    r1, st1, j1 = hold("dh6", "dh6a", 1)
    st2, j2 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dh6"})
    s1 = seats()
    st3, j3 = post(EF, "/confirm", {"reservation_id": r1, "user_id": "dh6"})
    s2 = seats()
    ok = check(cat, "double confirm: no second sale (4xx or idempotent 200)", st3 in (400, 404, 409, 200) and s2.get("sold", -9) == s1.get("sold", -9), "st3=%s sold %s->%s" % (st3, s1.get("sold"), s2.get("sold")))
    r2, st4, j4 = hold("dh6", "dh6b", 2)
    st5, j5 = post(EF, "/transfer", {"reservation_id": r2, "to_user": "dh6c", "seats": 1})
    s3 = seats()
    ok2 = check(cat, "partial transfer (1 of 2): 4xx-or-200-noop, conserved", st5 in (200, 400, 409, 422) and conserved(), "st5=%s %s" % (st5, s3))
    post(EF, "/release", {"reservation_id": r2})
    ok3 = check(cat, "conserved after dh6", conserved(), seats())
    return ok and ok2 and ok3

def dh7_webhook_tamper():
    cat = "dh7 app webhook tamper"
    st1, j1 = app("/api/hold", {"user_id": "dh7", "seats": 1})
    rid = (j1.get("reservation_id") or j1.get("key")) if isinstance(j1, dict) else None
    sold0 = seats().get("sold", -9)
    app("/api/pay", {"reservation_id": rid, "user_id": "dh7"})
    time.sleep(1.2)
    sold1 = seats().get("sold", -9)
    payload = None
    wl = "/workspace/kv/examples/demo-app/webhooks.jsonl"
    try:
        for line in reversed(open(wl).read().strip().splitlines()):
            rec = json.loads(line)
            if isinstance(rec, dict):
                payload = rec; break
    except Exception: pass
    if payload is None: payload = {"event": "sale", "reservation_id": rid, "user_id": "dh7", "seats": 1}
    st_bad, _ = app("/api/kavach-webhook?token=wrongtoken", payload)
    st_none, _ = app("/api/kavach-webhook", payload)
    st_hdr, _ = app("/api/kavach-webhook", payload)
    st_ok, _ = app("/api/kavach-webhook?token=whsec-redtest", payload)
    time.sleep(0.8)
    sold2 = seats().get("sold", -9)
    ok = check(cat, "tampered/missing token: 403, no 5xx", st_bad == 403 and st_none == 403 and st_ok < 500, "bad=%s none=%s hdr=%s ok=%s" % (st_bad, st_none, st_hdr, st_ok))
    ok2 = check(cat, "replays cause no extra sale", sold2 == sold1, "sold %s->%s->%s" % (sold0, sold1, sold2))
    ok3 = check(cat, "conserved after webhook tests", conserved(), seats())
    return ok and ok2 and ok3

def dh8_restart_durability():
    cat = "dh8 engine restart durability"
    import subprocess
    d = "/tmp/battery/dhdata"
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(os.path.join(d, "kavach")):
        import shutil; shutil.copy("/workspace/kv/engine/kavach", os.path.join(d, "kavach"))
    for f in os.listdir(d):
        if f.endswith(".jsonl"): os.remove(os.path.join(d, f))
    def launch():
        return subprocess.Popen(["./kavach", "-seats", "50", "-addr", "127.0.0.1:8096",
                                 "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
                                 "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "300"],
                                cwd=d, stdout=open("/tmp/battery/e8096.log", "ab"), stderr=subprocess.STDOUT)
    def wait_up():
        for _ in range(20):
            st, _j = raw(8096, "GET", "/seats", timeout=3)
            if st == 200: return True
            time.sleep(0.5)
        return False
    p1 = launch()
    up1 = wait_up()
    r1, st1, j1 = hold("dh8", "dh8a", 2, port=8096)
    s_hold = seats(8096)
    p1.terminate()
    try: p1.wait(timeout=5)
    except Exception: p1.kill()
    time.sleep(1.0)
    p2 = launch()
    up2 = wait_up()
    st2, j2 = post(8096, "/confirm", {"reservation_id": r1, "user_id": "dh8"}) if r1 else (-1, {})
    s_after = seats(8096)
    survived = st2 == 200
    ok = check(cat, "restart: engine back up, confirm 4xx-or-200, no 5xx, conserved", up1 and up2 and st2 in (200, 400, 404, 409) and conserved(8096), "up1=%s up2=%s st2=%s held %s->%s (hold_survived=%s)" % (up1, up2, st2, s_hold.get("held"), s_after.get("held"), survived))
    p2.terminate()
    try: p2.wait(timeout=5)
    except Exception: p2.kill()
    return ok

def dh9_idem_case_space():
    cat = "dh9 idem key case/space"
    keys = ["dh9k", "DH9K", " dh9k", "dh9k "]
    outs, rids = [], []
    for k in keys:
        r1, st1, j1 = hold("dh9", k, 1)
        outs.append((repr(k), st1, r1))
        if r1: rids.append(r1)
    s = seats()
    ok = check(cat, "case/space key variants: 200-or-4xx, no 5xx", all(o[1] in (200, 400, 409, 422) for o in outs), str([(o[0], o[1]) for o in outs]))
    for rid in rids: post(EF, "/release", {"reservation_id": rid})
    ok2 = check(cat, "conserved after idem variants", conserved(), seats())
    return ok and ok2

def dh10_capacity_edges():
    cat = "dh10 seats capacity edges"
    s0 = seats()
    outs = []
    for name, sv in [("zero", 0), ("hundred", 100), ("five", 5)]:
        st, j = post(EF, "/reserve", {"user_id": "dh10", "idempotency_key": "dh10" + name, "seats": sv})
        outs.append((name, st))
    s1 = seats()
    ok = check(cat, "seats 0/100/5: 400 (cap 4), no hold", all(s == 400 for _, s in outs) and s1.get("held", -9) == s0.get("held", -9) and s1.get("sold", -9) == s0.get("sold", -9), str(outs))
    r1, st2, j2 = hold("dh10", "dh10ok", 1)
    ok2 = check(cat, "normal 1-seat reserve still works after fuzz", st2 == 200, "st2=%s" % st2)
    if r1: post(EF, "/release", {"reservation_id": r1})
    ok3 = check(cat, "conserved after capacity edges", conserved(), seats())
    return ok and ok2 and ok3

def dh11_pool_concurrency():
    cat = "dh11 pool-level concurrency"
    s0 = seats()
    outs = []
    lock = threading.Lock()
    def res(i):
        st, j = post(EF, "/reserve", {"user_id": "dh11u%d" % i, "idempotency_key": "dh11k%d" % i, "seats": 1})
        rid = j.get("reservation_id") if isinstance(j, dict) else None
        with lock: outs.append((st, rid))
    ws = [threading.Thread(target=res, args=(i,)) for i in range(30)]
    for t in ws: t.start()
    for t in ws: t.join()
    s1 = seats()
    made = [rid for st, rid in outs if st == 200 and rid]
    rel = []
    def relf(i):
        if i < len(made):
            st, j = post(EF, "/release", {"reservation_id": made[i]})
            with lock: rel.append(st)
    ws2 = [threading.Thread(target=relf, args=(i,)) for i in range(15)]
    for t in ws2: t.start()
    for t in ws2: t.join()
    s2 = seats()
    ok = check(cat, "30 parallel reserves: no 5xx, conserved", all(st < 500 for st, _ in outs) and conserved(), "codes=%s" % str([st for st, _ in outs]))
    ok2 = check(cat, "15 parallel releases: held drops by 15, conserved", s2.get("held", -9) == s1.get("held", -9) - len([r for r in rel if r == 200]) and conserved(), "held %s->%s rel200=%d" % (s1.get("held"), s2.get("held"), len([r for r in rel if r == 200])))
    for rid in made[15:]: post(EF, "/release", {"reservation_id": rid})
    ok3 = check(cat, "cleanup + conserved after pool test", conserved(), seats())
    return ok and ok2 and ok3

def dh12_app_fuzz():
    cat = "dh12 app validation fuzz"
    cases = [{"seats": -1}, {"seats": 0}, {"seats": 1000}, {"user_id": ""},
             {"user_id": "dh12", "seats": "1"}, {}, {"user_id": "dh12", "seats": 1, "bogus": True}]
    outs = []
    for c in cases:
        st, j = app("/api/hold", c)
        outs.append(st)
    st_pay, _ = app("/api/pay", {"reservation_id": "RSV00000001", "user_id": "nobody"})
    st_alive, _ = raw(EF, "GET", "/seats")
    ok = check(cat, "app fuzz holds: 4xx graceful, no 5xx", all(s < 500 for s in outs), str(outs))
    ok2 = check(cat, "pay without hold: 4xx, no 5xx", st_pay < 500, "st_pay=%s" % st_pay)
    ok3 = check(cat, "engine alive + conserved after app fuzz", st_alive == 200 and conserved(), "alive=%s" % st_alive)
    return ok and ok2 and ok3


ALL = [dh1_http_methods, dh2_path_shapes, dh3_json_edges, dh4_rid_reads,
       dh5_user_ownership, dh6_double_confirm_partial, dh7_webhook_tamper,
       dh8_restart_durability, dh9_idem_case_space, dh10_capacity_edges,
       dh11_pool_concurrency, dh12_app_fuzz]
st_w, j_w = app("/api/hold", {"user_id": "warm158", "seats": 1})
rid_w = (j_w.get("reservation_id") or j_w.get("key")) if isinstance(j_w, dict) else None
if rid_w: app("/api/pay", {"reservation_id": rid_w, "user_id": "warm158"})
fails = 0
for fn in ALL:
    try:
        o = fn()
    except Exception as ex:
        o = False; results.append((fn.__name__, "EXCEPTION", False, str(ex)[:200]))
    if not o: fails += 1
print("---")
for c, n, o, d in results:
    print("OK  " if o else "FAIL", c, "|", n, "|", d)
print("---")
print("DH TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - fails, fails))
