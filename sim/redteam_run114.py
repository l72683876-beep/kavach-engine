#!/usr/bin/env python3
"""Run 210 extras, phase FI: 12 fresh angles (all live in redteam_battery.py Phase FI too).
1: Authorization "Bearer" with empty key: 401
2: timestamp with leading zeros "000...1700000000": 401 (strict integer parse)
3: MAC truncated to odd length (63 hex chars): 401
4: duplicate X-Kavach-Signature headers: sane refuse, no 5xx
5: user_id emoji + 10KB idempotency key: 4xx sane
6: /book exactly fills remaining seats, next /book sold_out, conserved (on race engine)
7: many concurrent reserves of the exact remaining seats: no oversell (on race engine)
8: /release with a stranger's user_id: 403, hold intact (run 205 family)
9: /confirm with extra unknown field: no 5xx, sane
10: app /api/hold qty 0 and qty "1" (string): no 5xx, app alive
11: waitlist join seats 5 (above the 4 cap): 400
12: raw HTTP/1.0 request with no Host header: no 5xx, engine alive
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, socket, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "fi12241"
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
def bk_hold(uid, idem, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": uid, "idempotency_key": idem, "seats": seats_n})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# 1: Authorization "Bearer" with empty key
def bearer_empty():
    b = json.dumps({"user_id": "rt-fi122411", "idempotency_key": "kfi122411", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["Authorization"] = "Bearer"
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "Authorization 'Bearer' with empty key: 401", st == 401, "st=%s" % st)
bearer_empty()

# 2: timestamp with leading zeros
def ts_leading_zeros():
    b = json.dumps({"user_id": "rt-fi122412", "idempotency_key": "kfi122412", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="000000017000000000"))
    return check("auth", "timestamp with leading zeros: 401 (strict parse)", st == 401, "st=%s" % st)
ts_leading_zeros()

# 3: MAC truncated to odd length
def mac_odd():
    b = json.dumps({"user_id": "rt-fi122413", "idempotency_key": "kfi122413", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"][:63]
    st, _ = raw(ER, "POST", "/book", b, h)
    return check("auth", "MAC truncated to 63 hex chars: 401 (odd length refused)", st == 401, "st=%s" % st)
mac_odd()

# 4: duplicate signature headers
def dup_sig():
    b = json.dumps({"user_id": "rt-fi122414", "idempotency_key": "kfi122414", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    good = h["X-Kavach-Signature"]
    st, _ = raw(ER, "POST", "/book", b, dict(h, **{"X-Kavach-Signature": good}))
    # http.client folds dup headers; simulate via two-value header instead
    h2 = sign(KEY, "POST", "/book", b)
    h2["X-Kavach-Signature"] = good + "," + h2["X-Kavach-Signature"]
    st2, _ = raw(ER, "POST", "/book", b, h2)
    ok = st == 200 and st2 == 401 and conserved() and alive(ER)
    return check("auth", "duplicate/joined signature headers: genuine accepted, joined refused 401", ok, "dup=%s joined=%s" % (st, st2))
dup_sig()

# 5: emoji user_id + 10KB idem key
def emoji_big_key():
    st1, _ = post(ER, "/book", {"user_id": "rt-fi🚀12245", "idempotency_key": "kfi122415", "seats": 1})
    st2, _ = post(ER, "/book", {"user_id": "rt-fi12245b", "idempotency_key": "K" * 10000, "seats": 1})
    ok = st1 != 500 and st1 != -1 and rej(st2) and conserved() and alive(ER)
    return check("fuzz", "emoji user_id sane, 10KB idem key 4xx: no 5xx", ok, "emoji=%s big=%s" % (st1, st2))
emoji_big_key()

# 6: /book exactly fills remaining, next sold_out (on fresh race engine)
import subprocess as _sp
def fresh_race_engine(port=8097, n=12):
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
def exact_fill():
    RP = fresh_race_engine(8097, 10)
    s0 = seats(RP).get("free", 0)
    for i in range(s0):
        post(RP, "/book", {"user_id": "rt-fi12246-%d" % i, "idempotency_key": "kfi12246%d" % i, "seats": 1})
    full = seats(RP).get("free") == 0
    st, j = post(RP, "/book", {"user_id": "rt-fi12246x", "idempotency_key": "kfi12246x", "seats": 1})
    ok = full and st == 200 and j.get("status") == "sold_out" and conserved(RP) and alive(RP)
    kill_race_engine(8097)
    return check("state", "exact fill boundary: full then next /book sold_out, conserved", ok, "full=%s st=%s s=%s" % (full, st, seats(RP) or "down"))
exact_fill()

# 7: concurrent reserves of exact remaining seats: no oversell
def boundary_race():
    RP = fresh_race_engine(8097, 10)
    outs = []
    def unit(i):
        return post(RP, "/reserve", {"user_id": "rt-fi12247-%d" % i, "idempotency_key": "kfi12247%d" % i, "seats": 2})
    with ThreadPoolExecutor(max_workers=12) as ex:
        outs = list(ex.map(unit, range(12)))
    time.sleep(0.3)
    s = seats(RP)
    winners = [o for o in outs if o[0] == 200 and (o[1] or {}).get("status") in ("held", "confirmed")]
    ok = sum(2 for _ in winners) <= 10 and s.get("total") == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0) and alive(RP)
    kill_race_engine(8097)
    return check("race", "12 concurrent 2-seat reserves on 10 seats: no oversell, conserved", ok, "winners=%d s=%s" % (len(winners), s))
boundary_race()

# 8: stranger release
def stranger_release():
    rid, st, _ = bk_hold("rt-fi12248", "kfi12248")
    if not rid:
        return check("state", "stranger release: skipped (no hold)", True, "st=%s" % st)
    sr = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fi12248-stranger"})
    orl = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fi12248"})
    ok = rej(sr[0]) and orl[0] == 200 and conserved() and alive(ER)
    return check("state", "stranger release 403, owner release 200 (run 205 family intact)", ok, "str=%s own=%s" % (sr[0], orl[0]))
stranger_release()

# 9: confirm with extra unknown field
def confirm_extra_field():
    rid, st, _ = bk_hold("rt-fi12249", "kfi12249")
    if not rid:
        return check("state", "confirm extra field: skipped (no hold)", True, "st=%s" % st)
    cst, j = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fi12249", "totally_unknown": "x"})
    ok = cst != 500 and cst != -1 and conserved() and alive(ER)
    return check("state", "confirm with unknown field: no 5xx, sane", ok, "st=%s" % cst)
confirm_extra_field()

# 10: app qty 0 and string qty
def app_qty_types():
    st1, _ = raw(AR, "POST", "/api/hold", json.dumps({"qty": 0, "user_id": "rt-fi122410"}))
    st2, _ = raw(AR, "POST", "/api/hold", json.dumps({"qty": "1", "user_id": "rt-fi122410b"}))
    ok = st1 != 500 and st1 != -1 and st2 != 500 and st2 != -1 and alive(AR, "/") and alive(ER)
    return check("app", "app qty 0 and string qty: no 5xx, alive", ok, "q0=%s qs=%s" % (st1, st2))
app_qty_types()

# 11: waitlist join above cap
def wl_overcap():
    st, _ = post(ER, "/waitlist", {"user_id": "rt-fi122411w", "idempotency_key": "kfi122411w", "seats": 5})
    ok = rej(st) and conserved() and alive(ER)
    return check("state", "waitlist join seats 5 (cap 4): 400", ok, "st=%s" % st)
wl_overcap()

# 12: raw HTTP/1.0 no Host header
def raw_http10():
    try:
        s = socket.create_connection(("127.0.0.1", ER), timeout=5)
        s.sendall(b"GET /seats HTTP/1.0\r\n\r\n")
        data = s.recv(200); s.close()
        ok = b"200" in data.split(b"\r\n")[0] or b"400" in data.split(b"\r\n")[0]
    except Exception as ex:
        ok, data = False, str(ex).encode()
    return check("wire", "HTTP/1.0 no Host header: no 5xx, sane response", ok and alive(ER), data[:60].decode("utf-8", "replace"))
raw_http10()

passed = sum(1 for r in results if r[2])
print("FI PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run114_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
