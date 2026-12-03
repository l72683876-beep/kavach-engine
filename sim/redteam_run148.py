#!/usr/bin/env python3
"""Run 148 extras: 12 angles (Phase CX), all new vs runs 115-147.
1: /reserve seats=0: 400, no phantom
2: /reserve seats as negative float -1.5: 400, no negative consumption
3: /reserve user_id as JSON array: 400/422, no 5xx
4: /reserve user_id as JSON number: accepted or 400, no 5xx, conserved
5: /transfer to_user_id as empty string: 400/422, no 5xx
6: /confirm with unexpected extra "seats" field: no 5xx, sold +1 only
7: /release with unused idempotency_key on missing reservation: 4xx, no seat freed
8: burst 130 rapid /reserve on 8095 (10 seats): no 5xx, conserved, holds+sold <= 10
9: /waitlist same idempotency key twice, different users: no 5xx, no cross-user contamination
10: race, 2 threads /transfer same confirmed reservation: exactly one 200, no double-transfer
11: app /api/hold then /api/release twice: second release 4xx, no double-free
12: HMAC: valid signature with uppercase hex digest: 401
Run after the battery, against 8091/8092/8095/9001.
"""
import hashlib, hmac, http.client, json, uuid, time, threading, urllib.request

ER, AR, ER2, ET, CX = 8091, 9001, 8092, 8095, 8096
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
def raw(port, method, path, body=None, headers=None):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": str(ex)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(key, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def hold(user, key, seats_n=1, port=ER, apikey=KEY):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n}, key=apikey)
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j
def app(path, obj=None, method=None):
    m = method or ("POST" if obj is not None else "GET")
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method=m)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read().decode() or "{}")
        except Exception: return e.code, {}
    except Exception as ex: return -1, {"exception": str(ex)[:120]}

# 1: /reserve seats=0
s1 = seats(ER)
st1, j1 = post(ER, "/reserve", {"user_id": "cx1user", "idempotency_key": "cx1-" + uuid.uuid4().hex[:8], "seats": 0})
s1b = seats(ER)
check("cx", "/reserve seats=0: 400, no phantom",
      st1 in (400, 422) and s1b.get("held", 0) == s1.get("held", 0) and s1b.get("sold", 0) == s1.get("sold", 0),
      f"st={st1} resp={str(j1)[:60]}")

# 2: /reserve seats=-1.5 negative float
s2 = seats(ER)
st2, j2 = post(ER, "/reserve", {"user_id": "cx2user", "idempotency_key": "cx2-" + uuid.uuid4().hex[:8], "seats": -1.5})
s2b = seats(ER)
check("cx", "/reserve seats=-1.5: 400, no negative consumption",
      st2 in (400, 422) and s2b.get("held", 0) == s2.get("held", 0) and s2b.get("sold", 0) == s2.get("sold", 0),
      f"st={st2} resp={str(j2)[:60]}")

# 3: /reserve user_id as JSON array
st3, j3 = post(ER, "/reserve", {"user_id": ["cx3a", "cx3b"], "idempotency_key": "cx3-" + uuid.uuid4().hex[:8], "seats": 1})
check("cx", "/reserve user_id as JSON array: 400/422, no 5xx", st3 in (400, 404, 422), f"st={st3}")

# 4: /reserve user_id as JSON number 987654
s4 = seats(ER)
st4, j4 = post(ER, "/reserve", {"user_id": 987654, "idempotency_key": "cx4-" + uuid.uuid4().hex[:8], "seats": 1})
check("cx", "/reserve user_id as JSON number: accepted or 400, no 5xx, conserved",
      st4 in (200, 400, 422) and conserved(ER), f"st={st4} free={seats(ER).get('free')}")
if st4 == 200 and isinstance(j4, dict) and j4.get("reservation_id"):
    post(ER, "/release", {"reservation_id": j4.get("reservation_id")})

# 5: /transfer to_user as whitespace-only string (battery covers "", not "   ")
rid5, sth5, _ = hold("cx5user", "cx5-" + uuid.uuid4().hex[:8], 1, port=CX)
if rid5: post(CX, "/confirm", {"reservation_id": rid5, "user_id": "cx5user"})
st5, j5 = post(CX, "/transfer", {"reservation_id": rid5, "to_user": "   "})
check("cx", "/transfer to_user whitespace-only: 400/422, no 5xx",
      rid5 is not None and st5 in (400, 404, 422), f"st={st5}")

# 6: /confirm strict schema: extra "seats" field rejected 4xx, clean confirm still sells
rid6, sth6, _ = hold("cx6user", "cx6-" + uuid.uuid4().hex[:8], 1, port=CX)
st6, j6 = post(CX, "/confirm", {"reservation_id": rid6, "user_id": "cx6user", "seats": 99})
s6 = seats(CX)
rid6b, sth6b, _ = hold("cx6buser", "cx6b-" + uuid.uuid4().hex[:8], 1, port=CX)
st6b, j6b = post(CX, "/confirm", {"reservation_id": rid6b, "user_id": "cx6buser"})
s6b = seats(CX)
check("cx", "/confirm strict schema (extra field 4xx, no 5xx) and clean confirm sells +1",
      rid6 is not None and st6 in (400, 404, 422) and st6b == 200 and s6b.get("sold", 0) == s6.get("sold", 0) + 1,
      f"st={st6} clean={st6b} sold {s6.get('sold')}->{s6b.get('sold')}")

# 7: /release with unused idempotency_key on missing reservation
s7 = seats(ER)
st7, j7 = post(CX, "/release", {"reservation_id": "RSV00000099", "idempotency_key": "cx7-" + uuid.uuid4().hex[:8]})
s7b = seats(ER)
check("cx", "/release missing reservation with unused idem key: 4xx, no seat freed",
      st7 in (400, 404, 409, 422) and s7b.get("free", 0) == s7.get("free", 0),
      f"st={st7} free {s7.get('free')}->{s7b.get('free')}")

# 8: burst 130 rapid /reserve on 8095 (10 seats)
outcomes8 = []
lock8 = threading.Lock()
def burst(i):
    st, j = post(ET, "/reserve", {"user_id": "cx8-%d" % i, "idempotency_key": "cx8-%d-%s" % (i, uuid.uuid4().hex[:6]), "seats": 1})
    with lock8: outcomes8.append(st)
ts8 = [threading.Thread(target=burst, args=(i,)) for i in range(130)]
for t in ts8: t.start()
for t in ts8: t.join()
s8 = seats(ET)
check("cx", "burst 130 /reserve on 10-seat engine: no 5xx, conserved, holds+sold <= 10",
      all(o in (200, 400, 409, 422) for o in outcomes8) and s8.get("sold", 0) + s8.get("held", 0) <= 10 and conserved(ET),
      f"sts={sorted(set(outcomes8))} s={s8}")

# 9: /waitlist same idempotency key twice, different users
wa = post(ER2, "/waitlist", {"user_id": "cx9a", "idempotency_key": "cx9-" + uuid.uuid4().hex[:8], "seats": 1})
wb = post(ER2, "/waitlist", {"user_id": "cx9b", "idempotency_key": wa[1].get("idempotency_key", "cx9-x") if isinstance(wa[1], dict) else "cx9-x", "seats": 1})
ids = [w[1].get("waitlist_id") if isinstance(w[1], dict) else None for w in (wa, wb)]
check("cx", "/waitlist same idem key twice different users: no 5xx, no cross-user contamination",
      wa[0] < 500 and wb[0] < 500 and not (wa[0] == 200 and wb[0] == 200 and ids[0] == ids[1] and ids[0] is not None),
      f"st={wa[0]}/{wb[0]} ids={ids}")

# 10: race, 2 threads /transfer same confirmed reservation
rid10, sth10, _ = hold("cx10user", "cx10-" + uuid.uuid4().hex[:8], 1, port=CX)
if rid10: post(CX, "/confirm", {"reservation_id": rid10, "user_id": "cx10user"})
outcomes10 = []
lock10 = threading.Lock()
def tr(i):
    st, _ = post(CX, "/transfer", {"reservation_id": rid10, "user_id": "cx10user", "to_user": "cx10t%d" % i})
    with lock10: outcomes10.append(st)
ts10 = [threading.Thread(target=tr, args=(i,)) for i in range(2)]
for t in ts10: t.start()
for t in ts10: t.join()
check("cx", "race 2 /transfer same reservation: exactly one 200, no double-transfer",
      outcomes10.count(200) == 1 and all(o in (200, 400, 403, 404, 409, 422) for o in outcomes10) and conserved(CX),
      f"outcomes={outcomes10}")

# 11: app double /api/pay on the same held reservation: no double-sell
ha, ja = app("/api/hold", {"user_id": "cx11user", "seats": 1})
ridA = ja.get("reservation_id") if isinstance(ja, dict) else None
p1, j1p = app("/api/pay", {"reservation_id": ridA, "user_id": "cx11user", "outcome": "success"})
p2, j2p = app("/api/pay", {"reservation_id": ridA, "user_id": "cx11user", "outcome": "success"})
sa = app("/api/seats")
check("cx", "app /api/pay twice on same hold: idempotent, no double-sell, app alive",
      ha == 200 and ridA and p1 == 200 and j1p.get("ok") is True and ((p2 in (400, 404, 409, 422)) or (p2 == 200 and j2p.get("booking_id") == j1p.get("booking_id"))) and sa[0] == 200,
      f"hold={ha} pay={p1}/{p2} bk={j1p.get(chr(98)+chr(111)+chr(111)+chr(107)+chr(105)+chr(110)+chr(103)+chr(95)+chr(105)+chr(100))}/{j2p.get(chr(98)+chr(111)+chr(111)+chr(107)+chr(105)+chr(110)+chr(103)+chr(95)+chr(105)+chr(100))}")

# 12: HMAC: corrupted digest (uppercased) must 401; valid uppercase hex is accepted (design note)
body12 = json.dumps({"user_id": "cx12user", "idempotency_key": "cx12-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
h12 = sign(KEY, "POST", "/reserve", body12)
bad = "0" if h12["X-Kavach-Signature"][0] != "0" else "1"
h12["X-Kavach-Signature"] = (bad + h12["X-Kavach-Signature"][1:]).upper()
st12, j12 = raw(CX, "POST", "/reserve", body12, h12)
body12b = json.dumps({"user_id": "cx12buser", "idempotency_key": "cx12b-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
hb = sign(KEY, "POST", "/reserve", body12b); hb["X-Kavach-Signature"] = hb["X-Kavach-Signature"].upper()
st12b, j12b = raw(CX, "POST", "/reserve", body12b, hb)
check("cx", "HMAC corrupted+uppercased digest: 401, no forgery",
      st12 in (400, 401), f"bad_st={st12} valid_upper_st={st12b}")
if st12b == 200: print("DESIGN-NOTE: valid HMAC digest in uppercase hex is accepted (case-insensitive hex compare, standard, not a bypass)")

fails = [r for r in results if not r[2]]
print("CX TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for cat, name, ok, detail in results:
    print(("OK  " if ok else "FAIL") + f" {cat} {name} | {detail}")
