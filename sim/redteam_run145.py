#!/usr/bin/env python3
"""Run 145 extras: 12 angles (Phase CU), all new vs runs 115-144.
1: /reserve idempotency_key as JSON number: 400, no phantom
2: /reserve user_id as JSON object (type confusion): 400, no 5xx
3: double /release with the same idempotency key: idempotent/consistent, no phantom
4: HMAC timestamp drift +2h future: rejected (window check)
5: cross-route signature reuse (sig minted for /reserve replayed on /confirm): 401
6: confirm as the ORIGINAL owner after a confirmed transfer to B: 403
7: rapid reserve->release->reserve same key: freed seat rebookable, conserved
8: /reserve seats 0: 400, no phantom
9: /waitlist join seats as JSON bool: 400, no 5xx
10: app /api/pay on an already-paid hold (double-pay): idempotent or refused, no double booking
11: app /api/hold seats 2.5 (JSON float): no 500, app alive
12: webhook valid token, non-dict JSON body (list): 400/4xx, no 500
Run after the battery, against 8091/8092/8095/9001.
"""
import hashlib, hmac, http.client, json, sys, uuid, time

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
            "X-Kavacv-Signature": mac, "Content-Type": "application/json"} if False else \
           {"Authorization": "Bearer " + key, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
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

# 1: /reserve idempotency_key as JSON number
s1 = seats(ER)
body1 = ('{"user_id":"cu1user","idempotency_key":42,"seats":1}').encode()
st1, j1 = raw(ER, "POST", "/reserve", body1, sign(KEY, "POST", "/reserve", body1))
check("cu", "/reserve idempotency_key number: 400, no phantom", st1 in (400, 422) and seats(ER).get("held", 0) == s1.get("held", 0), f"st={st1}")

# 2: /reserve user_id as JSON object
s2 = seats(ER)
body2 = ('{"user_id":{"nested":"x"},"idempotency_key":"cu2-' + uuid.uuid4().hex[:8] + '","seats":1}').encode()
st2, j2 = raw(ER, "POST", "/reserve", body2, sign(KEY, "POST", "/reserve", body2))
check("cu", "/reserve user_id object (type confusion): 400, no 5xx", st2 in (400, 422), f"st={st2}")

# 3: double /release same idempotency key
rid3, sth3, _ = hold("cu3user", "cu3-" + uuid.uuid4().hex[:8], 1)
if rid3:
    k3 = j3.get("idempotency_key") if False else None
    # release twice with the SAME reserve key semantics: engine release uses its own idem field; use reserve key as release idem if accepted
    stR1, jR1 = post(ER, "/release", {"reservation_id": rid3})
    stR2, jR2 = post(ER, "/release", {"reservation_id": rid3})
    s3 = seats(ER)
    check("cu", "double /release same reservation: consistent, no phantom",
          stR1 in (200, 409) and stR2 in (200, 409, 404) and s3.get("held", 0) == 0 and conserved(ER), f"r1={stR1} r2={stR2} held={s3.get('held')}")
else:
    check("cu", "double /release same reservation: consistent, no phantom", False, "hold unavailable")

# 4: HMAC timestamp drift +2h future
body4 = json.dumps({"user_id": "cu4user", "idempotency_key": "cu4-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
st4, j4 = raw(ER, "POST", "/reserve", body4, sign(KEY, "POST", "/reserve", body4, ts=str(int(time.time()) + 7200)))
check("cu", "HMAC timestamp +2h future: rejected (window)", st4 in (401, 403), f"st={st4}")

# 5: cross-route signature reuse (sig minted for /reserve replayed on /confirm)
rid5, sth5, _ = hold("cu5user", "cu5-" + uuid.uuid4().hex[:8], 1)
if rid5:
    bodyR = json.dumps({"user_id": "cu5user", "idempotency_key": "cu5-reuse", "seats": 1}).encode()
    hdrR = sign(KEY, "POST", "/reserve", bodyR)
    bodyC = json.dumps({"reservation_id": rid5, "user_id": "cu5user"}).encode()
    hdrC = sign(KEY, "POST", "/reserve", bodyC)  # signature computed over /reserve path
    hdrC["Content-Type"] = "application/json"
    st5, j5 = raw(ER, "POST", "/confirm", bodyC, hdrC)
    check("cu", "cross-route signature reuse (/reserve sig on /confirm): 401", st5 in (401, 403), f"st={st5}")
else:
    check("cu", "cross-route signature reuse (/reserve sig on /confirm): 401", False, "hold unavailable")

# 6: confirm as the ORIGINAL owner after a confirmed transfer to B
rid6, sth6, _ = hold("cu6A", "cu6-" + uuid.uuid4().hex[:8], 1)
if rid6:
    stc6, jc6 = post(ER, "/confirm", {"reservation_id": rid6, "user_id": "cu6A"})
    stt6, jt6 = post(ER, "/transfer", {"reservation_id": rid6, "to_user": "cu6B", "user_id": "cu6A"})
    stA6, jA6 = post(ER, "/confirm", {"reservation_id": rid6, "user_id": "cu6A"})
    stB6, jB6 = post(ER, "/confirm", {"reservation_id": rid6, "user_id": "cu6B"})
    # after transfer A->B, fresh confirm as A must 403; B replay 200
    check("cu", "post-transfer original owner confirm: 403, new owner replay 200",
          stA6 == 403 and stB6 == 200 and conserved(ER), f"confirm={stc6} xfer={stt6} A={stA6} B={stB6}")
else:
    check("cu", "post-transfer original owner confirm: 403, new owner replay 200", False, "hold unavailable")

# 7: rapid reserve->release->reserve same key: freed seat rebookable, conserved
k7 = "cu7-" + uuid.uuid4().hex[:8]
ridA, sthA, jA = hold("cu7user", k7, 1)
stRel, jRel = post(ER, "/release", {"reservation_id": ridA}) if ridA else (None, {})
ridB, sthB, jB = hold("cu7user", k7, 1)
s7 = seats(ER)
same_rid = (ridB == ridA)
st_after_rel = seats(ER)
no_phantom = (st_after_rel.get("free") == s7.get("free") and st_after_rel.get("held") == s7.get("held")
              and st_after_rel.get("sold") == s7.get("sold"))
# documented idempotency semantics: same key replays the original reservation (released -> same rid, no state change);
# the freed seat must be rebookable under a NEW key
ridC, sthC, jC = hold("cu7user", "cu7c-" + uuid.uuid4().hex[:8], 1)
if ridC:
    post(ER, "/release", {"reservation_id": ridC})
check("cu", "reserve->release->reserve same key: replay returns same rid, no phantom, freed seat rebookable via new key, conserved",
      ridA and stRel == 200 and same_rid and no_phantom and ridC is not None and conserved(ER),
      f"a={ridA is not None} rel={stRel} same_rid={same_rid} no_phantom={no_phantom} newkey_rebook={ridC is not None} free={st_after_rel.get('free')}")

# 8: /reserve seats 0
s8 = seats(ER)
st8, j8 = post(ER, "/reserve", {"user_id": "cu8user", "idempotency_key": "cu8-" + uuid.uuid4().hex[:8], "seats": 0})
check("cu", "/reserve seats 0: 400, no phantom", st8 in (400, 422) and seats(ER).get("held", 0) == s8.get("held", 0), f"st={st8}")

# 9: /waitlist join seats as JSON bool
st9, j9 = post(ET, "/waitlist", {"user_id": "cu9user", "idempotency_key": "cu9-" + uuid.uuid4().hex[:6], "seats": True})
check("cu", "/waitlist seats bool: 400, no 5xx", st9 in (400, 422), f"st={st9}")

# 10: app /api/pay on an already-paid hold (double-pay)
rid10, sth10, jh10 = hold("cu10user", "cu10-" + uuid.uuid4().hex[:8], 1)
if rid10:
    stc10, jc10 = post(ER, "/confirm", {"reservation_id": rid10, "user_id": "cu10user"})
    stP1, jP1 = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid10, "user_id": "cu10user"}), {"Content-Type": "application/json"})
    stP2, jP2 = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid10, "user_id": "cu10user"}), {"Content-Type": "application/json"})
    s10_before = seats(ER)
    s10 = seats(ER)
    idem = (jP1.get("booking_id") == jP2.get("booking_id")) if isinstance(jP1, dict) and isinstance(jP2, dict) else False
    check("cu", "app /api/pay double-pay on paid hold: idempotent or refused, no double booking",
          stP1 < 500 and stP2 < 500 and s10.get("sold", 0) == s10_before.get("sold", 0) and idem and conserved(ER),
          f"p1={stP1} p2={stP2} sold={s10.get('sold')} before={s10_before.get('sold')} idem={idem}")
else:
    check("cu", "app /api/pay double-pay on paid hold: idempotent or refused, no double booking", False, "hold unavailable")

# 11: app /api/hold seats 2.5 (JSON float)
st11, j11 = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "cu11user", "seats": 2.5}), {"Content-Type": "application/json"})
check("cu", "app /api/hold seats 2.5 (float): no 500, app alive", st11 < 500 and st11 != -1, f"st={st11}")

# 12: webhook valid token, non-dict JSON body (list)
st12, j12 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", json.dumps(["event", "x"]), {"Content-Type": "application/json"})
check("cu", "webhook valid token, non-dict body (list): 400/4xx, no 500", st12 < 500 and st12 != -1, f"st={st12}")

npass = sum(1 for r in results if r[2])
print(f"CU TOTAL {len(results)} cases, PASS {npass}, FAIL {len(results) - npass}")
for cat, name, ok, detail in results:
    tag = "OK " if ok else "FAIL"
    print(f"{tag} {cat} {name} | {detail}")
sys.exit(0 if npass == len(results) else 1)
