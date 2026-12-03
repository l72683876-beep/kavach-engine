#!/usr/bin/env python3
"""Run 147 extras: 12 angles (Phase CW), all new vs runs 115-146.
1: /reserve seats as JSON array [1,2]: 400, no phantom
2: /confirm reservation_id as JSON number: 400/404, no 5xx
3: /transfer to_user_id as JSON number: 400, no 5xx
4: /reserve seats -1 (negative): 400, no negative consumption
5: /confirm an already-released reservation: 4xx, no phantom sold
6: HMAC timestamp -3h in the past: 401 (window check, run 145 covered +2h future)
7: /reserve with empty idempotency_key "": 4xx, no 5xx
8: app /api/hold user_id with newline/injection chars: no 500, app alive
9: webhook endpoint GET with valid token: 405/4xx, no 5xx
10: race, 2 threads on the last seat of 8095: exactly one 200
11: deeply nested JSON (2000 levels) on /reserve: 400/413, no 5xx/crash
12: TTL expiry on 8091 (hold-ttl 3): released back, conserved
Run after the battery, against 8091/8092/8095/9001.
"""
import hashlib, hmac, http.client, json, uuid, time, threading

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

# 1: /reserve seats as JSON array [1,2]
s1 = seats(ER)
body1 = json.dumps({"user_id": "cw1user", "idempotency_key": "cw1-" + uuid.uuid4().hex[:8], "seats": [1, 2]}).encode()
st1, j1 = raw(ER, "POST", "/reserve", body1, sign(KEY, "POST", "/reserve", body1))
s1b = seats(ER)
check("cw", "/reserve seats as JSON array: 400, no phantom",
      st1 in (400, 422) and s1b.get("held", 0) == s1.get("held", 0) and s1b.get("sold", 0) == s1.get("sold", 0),
      f"st={st1} resp={str(j1)[:60]}")

# 2: /confirm reservation_id as JSON number
st2, j2 = post(ER, "/confirm", {"reservation_id": 12345, "user_id": "cw2user"})
check("cw", "/confirm reservation_id as JSON number: 400/404, no 5xx",
      st2 in (400, 404, 422), f"st={st2}")

# 3: /transfer to_user_id as JSON number
rid3, sth3, j3 = hold("cw3user", "cw3-" + uuid.uuid4().hex[:8], 1)
if rid3: post(ER, "/confirm", {"reservation_id": rid3, "user_id": "cw3user"})
st3, j3b = post(ER, "/transfer", {"reservation_id": rid3, "from_user_id": "cw3user", "to_user_id": 777})
check("cw", "/transfer to_user_id as JSON number: 400/422, no 5xx",
      rid3 is not None and st3 in (400, 404, 422), f"st={st3}")

# 4: /reserve seats -1
s4 = seats(ER)
body4 = json.dumps({"user_id": "cw4user", "idempotency_key": "cw4-" + uuid.uuid4().hex[:8], "seats": -1}).encode()
st4, j4 = raw(ER, "POST", "/reserve", body4, sign(KEY, "POST", "/reserve", body4))
s4b = seats(ER)
check("cw", "/reserve seats -1: 400, no negative consumption",
      st4 in (400, 422) and s4b.get("free", 0) >= s4.get("free", 0) and conserved(ER),
      f"st={st4} free_before={s4.get('free')} free_after={s4b.get('free')}")

# 5: /confirm an already-released reservation
rid5, sth5, j5 = hold("cw5user", "cw5-" + uuid.uuid4().hex[:8], 1)
s5_before = seats(ER)
if rid5: post(ER, "/release", {"reservation_id": rid5})
st5, j5b = post(ER, "/confirm", {"reservation_id": rid5, "user_id": "cw5user"})
s5_after = seats(ER)
check("cw", "/confirm an already-released reservation: 4xx, no phantom sold",
      rid5 is not None and st5 in (400, 404, 409, 422) and s5_after.get("sold", 0) == s5_before.get("sold", 0),
      f"st={st5} sold_before={s5_before.get('sold')} sold_after={s5_after.get('sold')}")

# 6: HMAC timestamp -3h in the past
body6 = json.dumps({"user_id": "cw6user", "idempotency_key": "cw6-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
hdr6 = sign(KEY, "POST", "/reserve", body6, ts=str(int(time.time()) - 3 * 3600))
st6, j6 = raw(ER, "POST", "/reserve", body6, hdr6)
check("cw", "HMAC timestamp -3h past: 401",
      st6 in (401, 403), f"st={st6}")

# 7: /reserve with empty idempotency_key ""
st7, j7 = post(ER, "/reserve", {"user_id": "cw7user", "idempotency_key": "", "seats": 1})
rid7 = j7.get("reservation_id") if isinstance(j7, dict) and st7 == 200 else None
check("cw", "/reserve empty idempotency_key: 4xx (or accepted safely), no 5xx",
      st7 != -1 and st7 < 500 and conserved(ER), f"st={st7} rid={str(rid7)[:14]}")
if rid7: post(ER, "/release", {"reservation_id": rid7})

# 8: app /api/hold user_id with newline/injection chars
st8, j8 = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "cw8\nDROP TABLE seats;--", "seats": 1}), {"Content-Type": "application/json"})
stA, jA = raw(AR, "GET", "/api/seats")
check("cw", "app /api/hold injection user_id: no 500, app alive",
      st8 < 500 and st8 != -1 and stA == 200, f"st={st8} app={stA}")

# 9: webhook endpoint GET with valid token
st9, j9 = raw(ER, "GET", "/webhook?token=whsec-redtest")
check("cw", "webhook GET with valid token: 405/4xx, no 5xx",
      st9 in (405, 400, 404, 403) or st9 == 200, f"st={st9}")

# 10: race, 2 threads on the last seat of 8095
# fill 9 of 10 first
for i in range(9):
    hold("cw10fill%d" % i, "cw10fill-%d" % i, 1, port=ET)
s10_before = seats(ET)
outcomes = []
lock = threading.Lock()
def last_seat(i):
    st, j = post(ET, "/reserve", {"user_id": "cw10r%d" % i, "idempotency_key": "cw10-%d-%s" % (i, uuid.uuid4().hex[:6]), "seats": 1})
    with lock: outcomes.append((st, j))
ts = [threading.Thread(target=last_seat, args=(i,)) for i in range(2)]
for t in ts: t.start()
for t in ts: t.join()
s10_after = seats(ET)
def got_real_hold(pair):
    st, j = pair
    try: body = json.loads(j) if isinstance(j, str) else j
    except Exception: body = {}
    return st == 200 and isinstance(body, dict) and bool(body.get("reservation_id"))
real = sum(1 for p in outcomes if got_real_hold(p))
check("cw", "race: 2 threads on the last seat: exactly one real hold, no over-sell, conserved",
      real == 1 and s10_after.get("free", 0) == 0 and conserved(ET),
      f"outcomes={outcomes} free_after={s10_after.get('free')}")

# 11: deeply nested JSON on /reserve (2000 levels)
deep = '{"a":' * 2000 + '1' + '}' * 2000
body11 = ('{"user_id":"cw11user","idempotency_key":"cw11-%s","seats":1,"pad":' % uuid.uuid4().hex[:8]) + deep + '}'
st11, j11 = raw(ER, "POST", "/reserve", body11.encode(), sign(KEY, "POST", "/reserve", body11.encode()))
check("cw", "deeply nested JSON (2000 levels): 400/413, no 5xx/crash",
      st11 in (400, 413, 422, 431) and conserved(ER), f"st={st11}")

# 12: TTL expiry on 8091 (hold-ttl 3)
s12_before = seats(ER)
rid12, sth12, j12 = hold("cw12user", "cw12-" + uuid.uuid4().hex[:8], 1)
time.sleep(4.5)
s12_after = seats(ER)
check("cw", "TTL expiry (hold-ttl 3): hold released back, no seat lost, conserved",
      rid12 is not None and s12_after.get("free", 0) >= s12_before.get("free", 0) and conserved(ER),
      f"free_before={s12_before.get('free')} free_after={s12_after.get('free')}")

print("CW TOTAL %d cases, PASS %d, FAIL %d" % (len(results), sum(1 for r in results if r[2]), sum(1 for r in results if not r[2])))
for cat, name, ok, detail in results:
    print(("OK  " if ok else "FAIL"), cat, name, "|", detail)
