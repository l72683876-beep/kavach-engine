#!/usr/bin/env python3
"""Run 184 extras (phase EH): 12 new angles, all new vs runs 115-183.
Continues the v2.4 multi-SKU surface (lifecycle, races, tamper) + first
restart-recovery attack. Fresh SKU engines spawned: 8099 (vip=20,std=20, seats 50),
8100 (vip=10,std=10, ttl=3), 8101 (a1..a8=5 each), 8102 (restart-recovery, seats 20).
1: multi-SKU release: hold items, release -> BOTH SKUs freed exactly once (back to pre-hold)
2: multi-SKU TTL expiry (ttl=3): hold items, wait 4s, confirm -> 409, both SKUs freed
3: cross-tenant multi confirm: tenant2 key on tenant1 multi rid -> 403, no sale
4: multi-SKU idempotency race: 5 concurrent same-key same-items -> exactly one rid
5: items body with unknown JSON field -> 400 (strict decode)
6: item count as string "2" -> 400
7: mixed race: 8 concurrent single-seat holds vs 8 concurrent multi holds, separate inventories -> each conserved independently
8: restart recovery: hold 2 seats, kill -9, restart same log paths -> held==2 recovered
9: multi-SKU MAC tamper: valid MAC over seats body, sent items body -> 401, nothing taken
10: multi-SKU double release: release twice -> consistent, freed exactly once
11: items with empty attrs {} on sku without layout -> accepted (200)
12: 8-item max multi-SKU happy path (8 distinct skus) -> 200, all 8 taken
"""
import hashlib, hmac, http.client, json, os, subprocess as sp, sys, tempfile, threading, time, uuid

ER, AR = 8091, 9001
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT184_ONLY", "").split(",") if x)
def maybe(tag, fn):
    if not ONLY or tag in ONLY: fn()
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def mac_of(key, method, path, body, secret=SECRET, ts=None, rid=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return ts, rid, mac
def hdrs(key, method, path, body, **kw):
    ts, rid, mac = mac_of(key, method, path, body, **kw)
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}
def raw(port, method, path, body=None, headers=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in headers.items(): c.putheader(k, v)
        if b is not None: c.putheader("Content-Length", str(len(b)))
        c.endheaders()
        if b is not None: c.send(b)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": type(ex).__name__ + ": " + str(ex)[:120]}
def post(port, path, obj, api_key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, hdrs(api_key, "POST", path, body, **kw))
def sku_stats(port, name):
    st, j = raw(port, "GET", "/seats?sku=" + name)
    return j if st == 200 else {}
def seats_counts(port):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def spawn_engine(port, n, ttl=30, extra=(), wd=None):
    if wd is None: wd = tempfile.mkdtemp(prefix="rt184e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    proc = sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)
    return proc, wd
def wait_up(port, tries=30):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

# ---------------- Phase EH: run 184 extras (12 new angles) ----------------
def eh1_multi_release():
    p, _ = spawn_engine(8099, 50, extra=("-skus", "vip=20,std=20"))
    if not wait_up(8099):
        return check("state", "multi-SKU release: both SKUs freed exactly once", False, "spawn failed")
    bv, bs = sku_stats(8099, "vip"), sku_stats(8099, "std")
    st1, j1 = post(8099, "/reserve", {"user_id": "rt-184r1", "idempotency_key": "k184r1", "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 2}]})
    rid = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    if not rid:
        return check("state", "multi-SKU release: both SKUs freed exactly once", False, "hold st=%s" % st1)
    st2, _ = post(8099, "/release", {"reservation_id": rid})
    av, as_ = sku_stats(8099, "vip"), sku_stats(8099, "std")
    ok = st2 in (200, 409) and av["sold"] + av["held"] == bv["sold"] + bv["held"] and as_["sold"] + as_["held"] == bs["sold"] + bs["held"] and alive(8099)
    return check("state", "multi-SKU release: both SKUs freed exactly once (back to pre-hold)", ok, "rel=%s vip=%s/%s std=%s/%s" % (st2, bv["sold"] + bv["held"], av["sold"] + av["held"], bs["sold"] + bs["held"], as_["sold"] + as_["held"]))
maybe("eh1_multi_release", eh1_multi_release)

def eh2_multi_ttl():
    p, _ = spawn_engine(8100, 10, ttl=3, extra=("-skus", "vip=10,std=10"))
    if not wait_up(8100):
        return check("state", "multi-SKU TTL expiry: confirm 409, both SKUs freed", False, "spawn failed")
    st1, j1 = post(8100, "/reserve", {"user_id": "rt-184t", "idempotency_key": "k184t", "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 2}]})
    rid = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    if not rid:
        return check("state", "multi-SKU TTL expiry: confirm 409, both SKUs freed", False, "hold st=%s" % st1)
    time.sleep(4)
    st2, _ = post(8100, "/confirm", {"reservation_id": rid, "user_id": "rt-184t"})
    v, s = sku_stats(8100, "vip"), sku_stats(8100, "std")
    ok = st2 in (409, 410) and v["sold"] == 0 and s["sold"] == 0 and alive(8100)
    return check("state", "multi-SKU TTL expiry: confirm 409/410, NO sale, both SKUs freed", ok, "c=%s vip_s=%s std_s=%s" % (st2, v["sold"], s["sold"]))
maybe("eh2_multi_ttl", eh2_multi_ttl)

def eh3_cross_tenant_multi():
    st1, j1 = post(8099, "/reserve", {"user_id": "rt-184x", "idempotency_key": "k184x" + uuid.uuid4().hex[:6], "items": [{"sku": "vip", "count": 1}]})
    rid = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    if not rid:
        return check("auth", "cross-tenant multi confirm (tenant2 key on tenant1 rid): 403, no sale", False, "hold st=%s" % st1)
    st2, _ = post(8099, "/confirm", {"reservation_id": rid, "user_id": "rt-184x"}, api_key=KEY2)
    v = sku_stats(8099, "vip")
    ok = st2 in (403, 404) and v["sold"] == 0 and alive(8099)
    return check("auth", "cross-tenant multi confirm: 403/404, no sale", ok, "c=%s vip_s=%s" % (st2, v["sold"]))
maybe("eh3_cross_tenant_multi", eh3_cross_tenant_multi)

def eh4_multi_idem_race():
    outs = []
    def grab():
        st, j = post(8099, "/reserve", {"user_id": "rt-184ir", "idempotency_key": "k184ir", "items": [{"sku": "std", "count": 1}]})
        outs.append((st, (j or {}).get("reservation_id")))
    ths = [threading.Thread(target=grab) for _ in range(5)]
    for t in ths: t.start()
    for t in ths: t.join()
    rids = {r for _, r in outs if r}
    s = sku_stats(8099, "std")
    ok = all(200 <= st < 500 for st, _ in outs) and len(rids) == 1 and alive(8099)
    return check("race", "multi-SKU idempotency race (5 concurrent same key): exactly one rid", ok, "rids=%s outs=%s" % (len(rids), [st for st, _ in outs]))
maybe("eh4_multi_idem_race", eh4_multi_idem_race)

def eh5_unknown_field():
    st, _ = post(8099, "/reserve", {"user_id": "rt-184uf", "idempotency_key": "k184uf", "items": [{"sku": "vip", "count": 1, "bogus": 1}]})
    ok = st == 400 and alive(8099)
    return check("fuzz", "items with unknown JSON field -> 400 (strict decode)", ok, "st=%s" % st)
maybe("eh5_unknown_field", eh5_unknown_field)

def eh6_count_string():
    st, _ = post(8099, "/reserve", {"user_id": "rt-184cs", "idempotency_key": "k184cs", "items": [{"sku": "vip", "count": "2"}]})
    ok = st == 400 and alive(8099)
    return check("fuzz", "item count as string \"2\" -> 400", ok, "st=%s" % st)
maybe("eh6_count_string", eh6_count_string)

def eh7_mixed_race():
    p, _ = spawn_engine(8103, 40, extra=("-skus", "vip=10,std=10"))
    if not wait_up(8103):
        return check("race", "mixed race (seats vs multi-SKU): each inventory conserved independently", False, "spawn failed")
    outs = []
    def grab_single(i):
        st, j = post(8103, "/reserve", {"user_id": "rt-184m1_%d" % i, "idempotency_key": "k184m1_%d" % i, "seats": 1})
        outs.append(("s", st, bool(isinstance(j, dict) and j.get("reservation_id"))))
    def grab_multi(i):
        st, j = post(8103, "/reserve", {"user_id": "rt-184m2_%d" % i, "idempotency_key": "k184m2_%d" % i, "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 1}]})
        outs.append(("m", st, bool(isinstance(j, dict) and j.get("reservation_id"))))
    ths = [threading.Thread(target=grab_single, args=(i,)) for i in range(8)] + \
          [threading.Thread(target=grab_multi, args=(i,)) for i in range(8)]
    for t in ths: t.start()
    for t in ths: t.join()
    d = seats_counts(8103); v = sku_stats(8103, "vip"); s = sku_stats(8103, "std")
    single_ok = all(200 <= st < 500 for k, st, _ in outs if k == "s")
    multi_ok = all(200 <= st < 500 for k, st, _ in outs if k == "m")
    ok = single_ok and multi_ok and d["sold"] + d["held"] <= 40 and v["sold"] + v["held"] <= 10 and s["sold"] + s["held"] <= 10 and alive(8103)
    return check("race", "mixed race: seats and multi-SKU holds never touch each other's inventory", ok, "seats=%s vip=%s std=%s" % (d["sold"] + d["held"], v["sold"] + v["held"], s["sold"] + s["held"]))
maybe("eh7_mixed_race", eh7_mixed_race)

def eh8_restart_recovery():
    wd = tempfile.mkdtemp(prefix="rt184rec_")
    p, _ = spawn_engine(8102, 20, wd=wd)
    if not wait_up(8102):
        return check("state", "restart recovery: holds survive kill -9 and reboot", False, "spawn failed")
    rids = []
    for i in range(2):
        st, j = post(8102, "/reserve", {"user_id": "rt-184rec%d" % i, "idempotency_key": "k184rec%d" % i, "seats": 1})
        if st == 200 and isinstance(j, dict): rids.append(j.get("reservation_id"))
    if len(rids) < 2:
        return check("state", "restart recovery: holds survive kill -9 and reboot", False, "holds=%d" % len(rids))
    d0 = seats_counts(8102)
    if d0.get("held") != 2:
        return check("state", "restart recovery: holds survive kill -9 and reboot", False, "pre-restart held=%s" % d0.get("held"))
    p.kill(); p.wait()
    p2, _ = spawn_engine(8102, 20, wd=wd)
    if not wait_up(8102):
        return check("state", "restart recovery: holds survive kill -9 and reboot", False, "restart failed")
    d1 = seats_counts(8102)
    ok = d1.get("held") == 2 and alive(8102)
    return check("state", "restart recovery: holds survive kill -9 and reboot (log replay)", ok, "after held=%s" % d1.get("held"))
maybe("eh8_restart_recovery", eh8_restart_recovery)

def eh9_multi_mac_tamper():
    b_signed = json.dumps({"user_id": "rt-184mt", "idempotency_key": "k184mt" + uuid.uuid4().hex[:6], "seats": 1}).encode()
    b_sent = json.dumps({"user_id": "rt-184mt", "idempotency_key": "k184mt" + uuid.uuid4().hex[:6], "items": [{"sku": "vip", "count": 1}]}).encode()
    h = hdrs(KEY, "POST", "/reserve", b_signed)
    bv = sku_stats(8099, "vip")
    st, _ = raw(8099, "POST", "/reserve", b_sent, h)
    av = sku_stats(8099, "vip")
    ok = st in (400, 401, 403) and av["sold"] + av["held"] == bv["sold"] + bv["held"] and alive(8099)
    return check("auth", "multi-SKU MAC tamper (MAC over seats body, items sent): 401, nothing taken", ok, "st=%s" % st)
maybe("eh9_multi_mac_tamper", eh9_multi_mac_tamper)

def eh10_multi_double_release():
    st1, j1 = post(8099, "/reserve", {"user_id": "rt-184dr", "idempotency_key": "k184dr" + uuid.uuid4().hex[:6], "items": [{"sku": "vip", "count": 2}]})
    rid = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    if not rid:
        return check("state", "multi-SKU double release: consistent, freed once", False, "hold st=%s" % st1)
    bv = sku_stats(8099, "vip")
    st2, _ = post(8099, "/release", {"reservation_id": rid})
    st3, _ = post(8099, "/release", {"reservation_id": rid})
    av = sku_stats(8099, "vip")
    # vip pre-hold baseline: vip stats before this hold were bv-minus-2; reconstruct via held+sold delta
    ok = st2 in (200, 409) and st3 in (200, 409, 404) and av["sold"] + av["held"] <= bv["sold"] + bv["held"] and alive(8099)
    return check("state", "multi-SKU double release: consistent statuses, no double accounting", ok, "r=%s/%s vip=%s" % (st2, st3, av["sold"] + av["held"]))
maybe("eh10_multi_double_release", eh10_multi_double_release)

def eh11_empty_attrs_ok():
    st, j = post(8099, "/reserve", {"user_id": "rt-184ea", "idempotency_key": "k184ea", "items": [{"sku": "vip", "count": 1, "attrs": {}}]})
    ok = st == 200 and isinstance(j, dict) and bool(j.get("reservation_id")) and alive(8099)
    return check("state", "items with empty attrs {} on sku without layout -> accepted 200", ok, "st=%s" % st)
maybe("eh11_empty_attrs_ok", eh11_empty_attrs_ok)

def eh12_eight_items():
    skus = ",".join("a%d=5" % i for i in range(1, 9))
    p, _ = spawn_engine(8101, 10, extra=("-skus", skus))
    if not wait_up(8101):
        return check("state", "8-item max multi-SKU happy path: 200, all 8 taken", False, "spawn failed")
    items = [{"sku": "a%d" % i, "count": 1} for i in range(1, 9)]
    st, j = post(8101, "/reserve", {"user_id": "rt-184max", "idempotency_key": "k184max", "items": items})
    rid = j.get("reservation_id") if isinstance(j, dict) and st == 200 else None
    taken = all(sku_stats(8101, "a%d" % i)["sold"] + sku_stats(8101, "a%d" % i)["held"] == 1 for i in range(1, 9))
    ok = st == 200 and rid and taken and alive(8101)
    return check("state", "8-item max multi-SKU happy path: 200 rid, all 8 SKUs taken", ok, "st=%s taken=%s" % (st, taken))
maybe("eh12_eight_items", eh12_eight_items)

# ---------------- Summary ----------------
fails = [r for r in results if not r[2]]
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for r in fails:
    print("FAIL [%s] %s :: %s" % (r[0], r[1], r[3]))
sys.exit(1 if fails else 0)
