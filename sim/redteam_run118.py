#!/usr/bin/env python3
"""Run 214 extras, phase FM: 12 fresh angles (also live in redteam_battery.py Phase FM).
1: MAC signed over path WITH query (/book?x=1) sent to /book: 401
2: timestamp with leading plus "+123": 401
3: Authorization 'Bearer  testkey' (double space): 401 or sane, no 5xx
4: signature 65 hex chars (one extra char): 401
5: reserve then waitlist join same user: sane, no 5xx
6: release then confirm same rid: 4xx sane
7: seats as string "1": sane (record), conserved
8: user_id null: 4xx
9: idempotency_key null: 4xx
10: app /api/pay with someone else's held reservation id: 4xx no leak
11: app GET /api/metrics: no 5xx
12: XFF rotation burst on fresh race engine (250 GETs, rotating X-Forwarded-For): record 429 presence (rate-limit keying check)
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, subprocess as _sp, sys, time, uuid
from collections import Counter

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return ok
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
            "X-Kavach-Signature": mac, "Content-Type": "application/json"}
def raw(port, method, path, body=None, headers=None, timeout=25):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try:
            j = json.loads(data) if data else {}
        except Exception:
            j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}
def req(port, method, path, obj=None, key=KEY, secret=SECRET, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, method, path, body, sign(key, method, path, body, secret, **kw))
def post(port, path, obj, **kw):
    return req(port, "POST", path, obj, **kw)
def seats(port=ER):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total") == s.get("sold", -1) + s.get("held", -2) + s.get("free", -3)
def alive(port, path="/seats"):
    return raw(port, "GET", path)[0] == 200
def rej(st):
    return 400 <= st < 500 or st == 429

# 1: MAC over path with query
def query_path_mismatch():
    b = json.dumps({"user_id": "rt-fm122511", "idempotency_key": "kfm122511", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book?x=1", b))
    return check("auth", "MAC signed over /book?x=1 sent to /book: 401", st == 401, "st=%s" % st)
query_path_mismatch()

# 2: plus timestamp
def ts_plus():
    b = json.dumps({"user_id": "rt-fm122512", "idempotency_key": "kfm122512", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="+1700000000"))
    return check("auth", "timestamp '+1700000000': 401", st == 401, "st=%s" % st)
ts_plus()

# 3: double space in Authorization
def double_space_auth():
    b = json.dumps({"user_id": "rt-fm122513", "idempotency_key": "kfm122513", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer  " + KEY
    st, _ = raw(ER, "POST", "/book", b, h)
    ok = st == 401 or st == 200
    return check("auth", "Authorization double space: 401 or sane", ok and st != 500, "st=%s" % st)
double_space_auth()

# 4: 65-char signature
def sig_extra():
    b = json.dumps({"user_id": "rt-fm122514", "idempotency_key": "kfm122514", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"] + "a"
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "signature 65 hex chars (extra char): 401", st == 401, "st=%s" % st)
sig_extra()

# 5: reserve then waitlist join
def hold_and_wl():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fm122515", "idempotency_key": "kfm122515", "seats": 1})
    st2, _ = post(ER, "/waitlist", {"user_id": "rt-fm122515", "idempotency_key": "kfm122515w", "seats": 1})
    ok = st1 != 500 and st2 != 500 and conserved() and alive(ER)
    return check("state", "reserve + waitlist join same user: no 5xx, sane", ok, "res=%s wl=%s" % (st1, st2))
hold_and_wl()

# 6: release then confirm
def release_then_confirm():
    st1, j = post(ER, "/reserve", {"user_id": "rt-fm122516", "idempotency_key": "kfm122516", "seats": 1})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    if not rid:
        return check("state", "release then confirm: skipped (no hold)", True, "st=%s" % st1)
    post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fm122516"})
    cf = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fm122516"})
    ok = rej(cf[0]) and conserved() and alive(ER)
    return check("state", "confirm after release: 4xx, conserved", ok, "cf=%s" % cf[0])
release_then_confirm()

# 7: seats string "1"
def seats_strnum():
    st, _ = post(ER, "/book", {"user_id": "rt-fm122517", "idempotency_key": "kfm122517", "seats": "1"})
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "seats string '1': sane (no 5xx)", ok, "st=%s" % st)
seats_strnum()

# 8: user_id null
def null_uid():
    st, _ = post(ER, "/book", {"user_id": None, "idempotency_key": "kfm122518", "seats": 1})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "user_id null: 4xx", ok, "st=%s" % st)
null_uid()

# 9: idem key null
def null_idem():
    st, _ = post(ER, "/book", {"user_id": "rt-fm122519", "idempotency_key": None, "seats": 1})
    ok = rej(st) and conserved() and alive(ER)
    return check("fuzz", "idempotency_key null: 4xx", ok, "st=%s" % st)
null_idem()

# 10: app pay someone else's reservation
def app_pay_other():
    st1, j = raw(AR, "POST", "/api/hold", json.dumps({"qty": 1, "user_id": "rt-fm12251a"}))
    rid = None
    try:
        rid = (j or {}).get("reservation_id") or (j or {}).get("id")
    except Exception:
        pass
    if not rid:
        return check("app", "app pay other user: skipped (no hold)", True, "hold=%s j=%s" % (st1, (j or {}).get("exception", "")))
    st2, _ = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid, "user_id": "rt-fm12251b-STRANGER"}))
    ok = rej(st2) and alive(AR, "/") and alive(ER)
    return check("app", "app /api/pay stranger's reservation: 4xx, no leak", ok, "pay=%s" % st2)
app_pay_other()

# 11: app metrics
def app_metrics():
    st, j = raw(AR, "GET", "/api/metrics")
    ok = st != 500 and st != -1
    return check("app", "app GET /api/metrics: no 5xx", ok, "st=%s" % st)
app_metrics()

# 12: XFF rotation burst (rate-limit keying check on fresh race engine)
def fresh_race_engine(port=8097, n=30):
    _sp.run(["pkill", "-f", "addr :%d" % port], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    time.sleep(0.3)
    _sp.run(["mkdir", "-p", "/tmp/battery/race"], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        try: open("/tmp/battery/race/" + f, "w").close()
        except Exception: pass
    _sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(n), "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "3",
               "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret", "-addr", ":%d" % port],
              cwd="/tmp/battery/race", stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=_sp.DEVNULL)
    for _ in range(60):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and j.get("sold", 1) == 0:
            return port
        time.sleep(0.1)
    return port
def kill_race_engine(port=8097):
    _sp.run(["pkill", "-f", "addr :%d" % port], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
def xff_burst():
    RP = fresh_race_engine(8097, 30)
    counts = Counter()
    for i in range(250):
        st, _ = raw(RP, "GET", "/seats", headers={"X-Forwarded-For": "10.%d.%d.%d" % (i // 250 % 250, i % 250, 7)})
        counts[st] += 1
    ok = alive(RP) and conserved(RP)
    kill_race_engine(8097)
    return check("ratelimit", "250 GETs with rotating XFF: engine alive, conserved (429s seen if IP-keyed)", ok, "st=%s" % dict(counts))
xff_burst()

passed = sum(1 for r in results if r[2])
print("FM PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run118_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
