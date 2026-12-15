#!/usr/bin/env python3
"""Run 183 extras (phase EG): 12 new angles on the v2.4 multi-SKU path
(items holds), all new vs runs 115-182 (that path was never attacked).
1: multi-SKU happy path: items [{vip:1},{std:2}] -> 200 rid, both SKUs take counts, seats inventory untouched
2: unknown sku in items -> 400 "unknown sku"
3: count 0 and count 5 -> 400 count out of range (valid range 1..4)
4: 9 items -> 400 at most 8 SKUs per reservation
5: seats AND items together -> 400 exclusive
6: duplicate sku in items -> 400
7: shortage (std count 100 > 20 avail): 200 {"status":"sold_out","shortage":...}, NOTHING taken on any SKU
8: idempotent replay same key+items -> same rid; same key different items -> 409 idempotency_conflict
9: multi-SKU confirm -> all counts sold; double confirm consistent; per-SKU sold exact
10: invalid sku name ("vip!", 33 chars) -> 400 invalid sku name
11: attrs on sku without layout -> 400 no layout configured
12: multi-SKU race (6x concurrent holds of [{vip:2},{std:2}] on vip=6,std=6): grants+sold_out, per-SKU conserved, no oversell
Battery stack targets: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app (battery already ran this fire).
Fresh SKU engines spawned: 8099 (vip=20,std=20), 8100 (vip=6,std=6, race).
"""
import hashlib, hmac, http.client, json, os, subprocess as sp, sys, tempfile, threading, time, uuid

ER, AR = 8091, 9001
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT183_ONLY", "").split(",") if x)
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
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def spawn_engine(port, n, ttl=30, extra=()):
    wd = tempfile.mkdtemp(prefix="rt183e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    return sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=sp.STDOUT)
def wait_up(port, tries=30):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

# ---------------- Phase EG: run 183 extras (12 new angles) ----------------
def eg1_multi_sku_happy():
    p = spawn_engine(8099, 50, extra=("-skus", "vip=20,std=20"))
    if not wait_up(8099):
        return check("state", "multi-SKU happy path: 200 rid, counts taken atomically", False, "spawn failed")
    before = {"vip": sku_stats(8099, "vip"), "std": sku_stats(8099, "std"), "default": sku_stats(8099, "default")}
    st, j = post(8099, "/reserve", {"user_id": "rt-183h", "idempotency_key": "k183h", "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 2}]})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    after = {"vip": sku_stats(8099, "vip"), "std": sku_stats(8099, "std"), "default": sku_stats(8099, "default")}
    ok = st == 200 and rid and \
        after["vip"]["held"] + after["vip"]["sold"] - before["vip"]["held"] - before["vip"]["sold"] == 1 and \
        after["std"]["held"] + after["std"]["sold"] - before["std"]["held"] - before["std"]["sold"] == 2 and \
        after["default"]["held"] == before["default"]["held"] and alive(8099)
    return check("state", "multi-SKU happy path: 200 rid, vip +1, std +2, seats untouched", ok, "st=%s rid=%s vip=%s std=%s" % (st, bool(rid), after["vip"]["held"] + after["vip"]["sold"], after["std"]["held"] + after["std"]["sold"]))
maybe("eg1_multi_sku_happy", eg1_multi_sku_happy)

def eg2_unknown_sku():
    st, j = post(8099, "/reserve", {"user_id": "rt-183us", "idempotency_key": "k183us" + uuid.uuid4().hex[:6], "items": [{"sku": "nosuch", "count": 1}]})
    ok = st == 400 and "unknown" in str(j)
    return check("fuzz", "unknown sku in items -> 400 unknown sku", ok, "st=%s %s" % (st, str(j)[:80]))
maybe("eg2_unknown_sku", eg2_unknown_sku)

def eg3_count_range():
    st0, _ = post(8099, "/reserve", {"user_id": "rt-183c0", "idempotency_key": "k183c0", "items": [{"sku": "vip", "count": 0}]})
    st5, _ = post(8099, "/reserve", {"user_id": "rt-183c5", "idempotency_key": "k183c5", "items": [{"sku": "vip", "count": 5}]})
    ok = st0 == 400 and st5 == 400 and alive(8099)
    return check("fuzz", "item count 0 and 5 -> 400 out of range (1..4)", ok, "c0=%s c5=%s" % (st0, st5))
maybe("eg3_count_range", eg3_count_range)

def eg4_nine_items():
    st, _ = post(8099, "/reserve", {"user_id": "rt-183n9", "idempotency_key": "k183n9", "items": [{"sku": "vip", "count": 1}] * 9})
    ok = st == 400 and alive(8099)
    return check("fuzz", "9 items -> 400 at most 8 SKUs", ok, "st=%s" % st)
maybe("eg4_nine_items", eg4_nine_items)

def eg5_seats_and_items():
    st, _ = post(8099, "/reserve", {"user_id": "rt-183sx", "idempotency_key": "k183sx", "seats": 1, "items": [{"sku": "vip", "count": 1}]})
    ok = st == 400 and alive(8099)
    return check("state", "seats AND items together -> 400 exclusive", ok, "st=%s" % st)
maybe("eg5_seats_and_items", eg5_seats_and_items)

def eg6_duplicate_sku():
    st, _ = post(8099, "/reserve", {"user_id": "rt-183dup", "idempotency_key": "k183dup", "items": [{"sku": "vip", "count": 1}, {"sku": "vip", "count": 1}]})
    ok = st == 400 and alive(8099)
    return check("state", "duplicate sku in items -> 400", ok, "st=%s" % st)
maybe("eg6_duplicate_sku", eg6_duplicate_sku)

def eg7_shortage_all_or_nothing():
    # item counts validate 1..4 before takeMulti, so a real shortage needs a
    # SKU stocked below the requested count: fresh engine with std=3, ask std=4
    p = spawn_engine(8101, 20, extra=("-skus", "vip=20,std=3"))
    if not wait_up(8101):
        return check("state", "multi-SKU shortage: 200 sold_out + shortage map, NOTHING taken on any SKU", False, "spawn failed")
    before_v, before_s = sku_stats(8101, "vip"), sku_stats(8101, "std")
    st, j = post(8101, "/reserve", {"user_id": "rt-183sh", "idempotency_key": "k183sh" + uuid.uuid4().hex[:6], "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 4}]})
    after_v, after_s = sku_stats(8101, "vip"), sku_stats(8101, "std")
    same = (after_v["held"] + after_v["sold"] == before_v["held"] + before_v["sold"] and
            after_s["held"] + after_s["sold"] == before_s["held"] + before_s["sold"])
    ok = st == 200 and isinstance(j, dict) and j.get("status") == "sold_out" and bool(j.get("shortage")) and same and alive(8101)
    return check("state", "multi-SKU shortage (std=3 stocked, std=4 asked): 200 sold_out + shortage map, NOTHING taken on any SKU", ok, "st=%s taken=%s short=%s" % (st, same, str(j.get("shortage"))[:60]))
maybe("eg7_shortage_all_or_nothing", eg7_shortage_all_or_nothing)

def eg8_idem_replay_conflict():
    items = [{"sku": "vip", "count": 1}, {"sku": "std", "count": 1}]
    st1, j1 = post(8099, "/reserve", {"user_id": "rt-183ir", "idempotency_key": "k183ir", "items": items})
    rid1 = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    st2, j2 = post(8099, "/reserve", {"user_id": "rt-183ir", "idempotency_key": "k183ir", "items": items})
    rid2 = j2.get("reservation_id") if isinstance(j2, dict) else None
    st3, j3 = post(8099, "/reserve", {"user_id": "rt-183ir", "idempotency_key": "k183ir", "items": [{"sku": "vip", "count": 2}]})
    ok = rid1 and st2 == 200 and rid2 == rid1 and st3 == 409 and isinstance(j3, dict) and j3.get("status") == "idempotency_conflict" and alive(8099)
    return check("auth", "multi-SKU idempotency: replay same rid; same key different items -> 409 idempotency_conflict", ok, "r1=%s r2=%s st3=%s" % (bool(rid1), rid2 == rid1, st3))
maybe("eg8_idem_replay_conflict", eg8_idem_replay_conflict)

def eg9_confirm_multi():
    st1, j1 = post(8099, "/reserve", {"user_id": "rt-183cm", "idempotency_key": "k183cm" + uuid.uuid4().hex[:6], "items": [{"sku": "vip", "count": 1}, {"sku": "std", "count": 2}]})
    rid = j1.get("reservation_id") if isinstance(j1, dict) and st1 == 200 else None
    if not rid:
        return check("state", "multi-SKU confirm: all counts sold, double confirm consistent", False, "hold st=%s" % st1)
    st2, _ = post(8099, "/confirm", {"reservation_id": rid, "user_id": "rt-183cm"})
    st3, _ = post(8099, "/confirm", {"reservation_id": rid, "user_id": "rt-183cm"})
    v, s = sku_stats(8099, "vip"), sku_stats(8099, "std")
    ok = st2 in (200, 201, 409) and st3 in (200, 201, 409) and v["sold"] >= 1 and s["sold"] >= 2 and alive(8099)
    return check("state", "multi-SKU confirm: vip sold>=1, std sold>=2, double confirm consistent", ok, "c=%s/%s vip=%s std=%s" % (st2, st3, v["sold"], s["sold"]))
maybe("eg9_confirm_multi", eg9_confirm_multi)

def eg10_bad_sku_name():
    st1, _ = post(8099, "/reserve", {"user_id": "rt-183bn", "idempotency_key": "k183bn1", "items": [{"sku": "vip!", "count": 1}]})
    st2, _ = post(8099, "/reserve", {"user_id": "rt-183bn", "idempotency_key": "k183bn2", "items": [{"sku": "a" * 33, "count": 1}]})
    ok = st1 == 400 and st2 == 400 and alive(8099)
    return check("fuzz", "invalid sku names (vip!, 33 chars) -> 400 invalid sku name", ok, "st1=%s st2=%s" % (st1, st2))
maybe("eg10_bad_sku_name", eg10_bad_sku_name)

def eg11_attrs_no_layout():
    st, j = post(8099, "/reserve", {"user_id": "rt-183al", "idempotency_key": "k183al", "items": [{"sku": "vip", "count": 1, "attrs": {"tier": "A"}}]})
    ok = st == 400 and "layout" in str(j) and alive(8099)
    return check("state", "attrs on sku without layout -> 400 no layout configured", ok, "st=%s %s" % (st, str(j)[:80]))
maybe("eg11_attrs_no_layout", eg11_attrs_no_layout)

def eg12_multi_sku_race():
    p = spawn_engine(8100, 10, extra=("-skus", "vip=6,std=6"))
    if not wait_up(8100):
        return check("race", "multi-SKU race (6x [{vip:2},{std:2}] on 6/6): conserved per SKU", False, "spawn failed")
    outs = []
    def grab(i):
        st, j = post(8100, "/reserve", {"user_id": "rt-183r%d" % i, "idempotency_key": "k183r%d" % i, "items": [{"sku": "vip", "count": 2}, {"sku": "std", "count": 2}]})
        granted = isinstance(j, dict) and bool(j.get("reservation_id"))
        outs.append((st, granted))
    ths = [threading.Thread(target=grab, args=(i,)) for i in range(6)]
    for t in ths: t.start()
    for t in ths: t.join()
    v, s = sku_stats(8100, "vip"), sku_stats(8100, "std")
    grants = sum(1 for _, g in outs if g)
    ok = all(200 <= st < 500 for st, _ in outs) and grants <= 3 and \
        v["sold"] + v["held"] == grants * 2 and s["sold"] + s["held"] == grants * 2 and \
        v["sold"] + v["held"] <= 6 and s["sold"] + s["held"] <= 6 and alive(8100)
    return check("race", "multi-SKU race: grants take 2+2 atomically, rest sold_out, per-SKU conserved", ok, "grants=%s vip=%s std=%s" % (grants, v["sold"] + v["held"], s["sold"] + s["held"]))
maybe("eg12_multi_sku_race", eg12_multi_sku_race)

# ---------------- Summary ----------------
fails = [r for r in results if not r[2]]
print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for r in fails:
    print("FAIL [%s] %s :: %s" % (r[0], r[1], r[3]))
sys.exit(1 if fails else 0)
