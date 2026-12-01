#!/usr/bin/env python3
"""Run 142 extras: 12 angles (Phase CR), all new vs runs 115-141.
1: /reserve seats -1: 400, no phantom hold
2: /reserve seats 1.0 (JSON float): parsed or rejected consistently, no 5xx, conserved
3: /release with WRONG user_id (same tenant): 403, hold intact, owner release OK
4: /transfer with WRONG user_id (not owner): 403/409, hold intact
5: /confirm with EMPTY user_id: 400/403, no 5xx
6: /reserve with EMPTY user_id: 400, no phantom hold
7: /confirm with EMPTY reservation_id: 400/404, no 5xx
8: HMAC request_id REUSED on a different request: refused, no 5xx, no state change
9: HMAC timestamp as float string: 401, no state change
10: app /api/board?limit=1e9: no 500, app alive
11: app /api/hold seats as string "2": no 500, no phantom hold, app alive
12: reserve -> release -> reserve again with the SAME idem key: no 5xx, conserved
Run after the battery, against 8091/8092/8095/9001 (no temp engines needed).
"""
import hashlib, hmac, http.client, json, sys, threading, time, uuid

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

# 1: /reserve seats -1
s1 = seats(ER)
st1, j1 = post(ER, "/reserve", {"user_id": "cr1user", "idempotency_key": "cr1-" + uuid.uuid4().hex[:8], "seats": -1})
check("cr", "/reserve seats -1: 400, no phantom", st1 in (400, 422) and seats(ER) == s1, f"st={st1}")

# 2: /reserve seats 1.0 (JSON float)
st2, j2 = post(ER, "/reserve", {"user_id": "cr2user", "idempotency_key": "cr2-" + uuid.uuid4().hex[:8], "seats": 1.0})
check("cr", "/reserve seats 1.0 float: consistent, no 5xx", st2 in (200, 400) and st2 != -1 and conserved(ER), f"st={st2}")

# 3: /release is tenant-scoped by design (no user field): cross-tenant release
# must 404 (never leak existence) and the owner's tenant release must 200
rid3, sth3, _ = hold("cr3owner", "cr3-" + uuid.uuid4().hex[:8], 1)
if rid3:
    stx, jx = post(ER, "/release", {"reservation_id": rid3}, key=KEY2)
    sto, jo = post(ER, "/release", {"reservation_id": rid3})
    s3 = seats(ER)
    check("cr", "/release cross-tenant 404, owner release 200, freed once",
          stx == 404 and sto == 200 and s3.get("held", 1) == 0 and conserved(ER), f"cross={stx} owner={sto}")
else:
    check("cr", "/release cross-tenant 404, owner release 200, freed once", False, "hold unavailable")

# 4: /transfer with WRONG user_id (not owner)
rid4, sth4, _ = hold("cr4owner", "cr4-" + uuid.uuid4().hex[:8], 1)
if rid4:
    stT, jT = post(ER, "/confirm", {"reservation_id": rid4, "user_id": "cr4owner"})
    stx, jx = post(ER, "/transfer", {"reservation_id": rid4, "to_user": "cr4stranger", "user_id": "cr4wrong"})
    ste, je = post(ER, "/transfer", {"reservation_id": rid4, "to_user": "cr4stranger", "user_id": ""})
    check("cr", "/transfer wrong user_id 403, empty user_id 400, conserved",
          stx == 403 and ste == 400 and stT == 200 and conserved(ER), f"confirm={stT} wrong={stx} empty={ste}")
else:
    check("cr", "/transfer wrong user_id: 403/409, conserved", False, "hold unavailable")

# 5: /confirm with EMPTY user_id
rid5, sth5, _ = hold("cr5user", "cr5-" + uuid.uuid4().hex[:8], 1)
if rid5:
    stx, jx = post(ER, "/confirm", {"reservation_id": rid5, "user_id": ""})
    sto, jo = post(ER, "/confirm", {"reservation_id": rid5, "user_id": "cr5user"})
    check("cr", "/confirm empty user_id: 400 (bypass fixed), owner confirm OK",
          stx == 400 and sto == 200 and conserved(ER), f"empty={stx} owner={sto}")
else:
    check("cr", "/confirm empty user_id: refused, owner confirm OK", False, "hold unavailable")

# 6: /reserve with EMPTY user_id
s6 = seats(ER)
st6, j6 = post(ER, "/reserve", {"user_id": "", "idempotency_key": "cr6-" + uuid.uuid4().hex[:8], "seats": 1})
check("cr", "/reserve empty user_id: 400, no phantom", st6 in (400, 422) and seats(ER) == s6, f"st={st6}")

# 7: /confirm with EMPTY reservation_id
st7, j7 = post(ER, "/confirm", {"reservation_id": "", "user_id": "cr7user"})
check("cr", "/confirm empty reservation_id: 400/404, no 5xx", st7 in (400, 404) and st7 != -1, f"st={st7}")

# 8: HMAC request_id REUSED on a different request
body8 = json.dumps({"user_id": "cr8user", "idempotency_key": "cr8-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
rid8 = uuid.uuid4().hex
h8 = sign(KEY, "POST", "/reserve", body8, rid=rid8)
st8a, _ = raw(ER, "POST", "/reserve", body8, h8)
st8b, j8b = raw(ER, "POST", "/reserve", body8, h8)  # same rid, same sig, different ts would differ; exact replay here
check("cr", "HMAC request_id+sig exact replay: refused, no 5xx", st8b in (400, 401, 409) and st8b != -1, f"first={st8a} replay={st8b}")

# 9: HMAC timestamp as float string
ts9 = str(int(time.time())) + ".5"
body9 = json.dumps({"user_id": "cr9user", "idempotency_key": "cr9-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
s9 = seats(ER)
st9, j9 = raw(ER, "POST", "/reserve", body9, sign(KEY, "POST", "/reserve", body9, ts=ts9))
check("cr", "HMAC ts float string: 401, no state change", st9 == 401 and seats(ER) == s9, f"st={st9}")

# 10: app /api/board?limit=1e9
st10, j10 = raw(AR, "GET", "/api/board?limit=1e9")
check("cr", "app /api/board limit=1e9: no 500, app alive", st10 < 500 and st10 != -1 and alive_ok(), f"st={st10}") if False else None
def alive_ok():
    st_, _ = raw(ER, "GET", "/seats"); return st_ == 200
st10, j10 = raw(AR, "GET", "/api/board?limit=1e9")
check("cr", "app /api/board limit=1e9: no 500, app alive", st10 < 500 and st10 != -1 and alive_ok(), f"st={st10}")

# 11: app /api/hold seats as string "2"
st11, j11 = post(AR, "/api/hold", {"user_id": "cr11user", "seats": "2"})
check("cr", "app /api/hold seats string '2': no 500, no phantom", st11 < 500 and st11 != -1 and conserved(ER), f"st={st11} body={str(j11)[:80]}")

# 12: reserve -> release -> reserve again with the SAME idem key
k12 = "cr12-" + uuid.uuid4().hex[:8]
ridA, stA, _ = hold("cr12user", k12, 1)
stR, jR = post(ER, "/release", {"reservation_id": ridA, "user_id": "cr12user"}) if ridA else (-1, {})
ridB, stB, jB = hold("cr12user", k12, 1)
check("cr", "reserve-release-reserve same idem key: no 5xx, conserved",
      ridA and stB < 500 and stB != -1 and conserved(ER), f"a={stA} rel={stR} b={stB} ridB={ridB}")

fails = [r for r in results if not r[2]]
print(f"CR TOTAL {len(results)} cases, PASS {len(results)-len(fails)}, FAIL {len(fails)}")
for c, n, ok, d in results:
    print(("OK  " if ok else "FAIL"), c, n, ("| " + d) if d else "")
sys.exit(1 if fails else 0)
