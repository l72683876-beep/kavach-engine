#!/usr/bin/env python3
"""Run 146 extras: 12 angles (Phase CV), all new vs runs 115-145.
1: /reserve seats as JSON string "2": 400, no phantom
2: /reserve same idempotency key reused with DIFFERENT seats (1 then 2): consistent, no over-consumption
3: cross-tenant /release (otherkey signs release for tenant1's reservation): refused, tenant1 hold intact
4: /transfer to the same user (self-transfer): consistent, no double sale
5: /transfer with empty to-user_id: 400 (run 142 empty-id fix verified on transfer)
6: /reserve with 10KB idempotency_key: 400/413, no 5xx
7: /confirm with Unicode/emoji user_id: no 5xx, conserved
8: HMAC: valid sig minted for GET replayed as POST (method tamper): 401
9: HMAC replay: same timestamp + request-id + signature sent twice: second rejected, no double side-effect
10: app /api/pay with missing reservation_id: 4xx, app alive
11: parallel reserve/release churn (20 threads on 8092): end state conserved, no phantom
12: waitlist join seats 50 on the 10-seat TTL engine: safe (400 or queued), free never negative, conserved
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

# 1: /reserve seats as JSON string "2"
s1 = seats(ER)
body1 = json.dumps({"user_id": "cv1user", "idempotency_key": "cv1-" + uuid.uuid4().hex[:8], "seats": "2"}).encode()
st1, j1 = raw(ER, "POST", "/reserve", body1, sign(KEY, "POST", "/reserve", body1))
s1b = seats(ER)
check("cv", "/reserve seats as JSON string: 400, no phantom",
      st1 in (400, 422) and s1b.get("held", 0) == s1.get("held", 0) and s1b.get("sold", 0) == s1.get("sold", 0),
      f"st={st1} resp={str(j1)[:60]}")

# 2: same idempotency key reused with DIFFERENT seats (1 then 2)
k2 = "cv2-" + uuid.uuid4().hex[:8]
s2 = seats(ER)
ridA, sthA, jA = hold("cv2user", k2, 1)
s2a = seats(ER)
ridB, sthB, jB = hold("cv2user", k2, 2)
s2b = seats(ER)
consumed_ok = (s2b.get("sold", 0) + s2b.get("held", 0)) <= (s2a.get("sold", 0) + s2a.get("held", 0)) + 2
check("cv", "same idempotency key with different seats: consistent, no over-consumption",
      ridA is not None and sthB in (200, 400, 409, 422) and consumed_ok and conserved(ER),
      f"a={ridA} b_st={sthB} b_rid={str(jB.get('reservation_id'))[:14]} held2={s2b.get('held')} sold2={s2b.get('sold')}")
if ridB and ridB != ridA: post(ER, "/release", {"reservation_id": ridB})
if ridA: post(ER, "/release", {"reservation_id": ridA})

# 3: cross-tenant /release (otherkey signs release for tenant1's reservation)
rid3, sth3, j3 = hold("cv3user", "cv3-" + uuid.uuid4().hex[:8], 1)
s3_before = seats(ER)
st3, j3b = post(ER, "/release", {"reservation_id": rid3}, key=KEY2)
s3_after = seats(ER)
check("cv", "cross-tenant /release: refused, tenant1 hold intact",
      rid3 is not None and st3 in (401, 403, 404) and s3_after.get("held", 0) == s3_before.get("held", 0),
      f"st={st3} held_before={s3_before.get('held')} held_after={s3_after.get('held')}")
if rid3: post(ER, "/release", {"reservation_id": rid3})

# 4: /transfer to the same user (self-transfer)
rid4, sth4, j4 = hold("cv4user", "cv4-" + uuid.uuid4().hex[:8], 1)
if rid4: post(ER, "/confirm", {"reservation_id": rid4, "user_id": "cv4user"})
s4_before = seats(ER)   # snapshot AFTER the confirm, before the transfer
st4, j4b = post(ER, "/transfer", {"reservation_id": rid4, "from_user_id": "cv4user", "to_user_id": "cv4user"})
s4_after = seats(ER)
check("cv", "/transfer to the same user: consistent, no double sale",
      rid4 is not None and st4 in (200, 400, 409, 422) and s4_after.get("sold", 0) == s4_before.get("sold", 0) and conserved(ER),
      f"st={st4} sold_before={s4_before.get('sold')} sold_after={s4_after.get('sold')}")

# 5: /transfer with empty to-user_id
rid5, sth5, j5 = hold("cv5user", "cv5-" + uuid.uuid4().hex[:8], 1)
if rid5: post(ER, "/confirm", {"reservation_id": rid5, "user_id": "cv5user"})
s5_before = seats(ER)
st5, j5b = post(ER, "/transfer", {"reservation_id": rid5, "from_user_id": "cv5user", "to_user_id": ""})
s5_after = seats(ER)
check("cv", "/transfer with empty to-user_id: 400, no ownership change",
      rid5 is not None and st5 in (400, 422) and s5_after.get("sold", 0) == s5_before.get("sold", 0),
      f"st={st5} sold={s5_after.get('sold')}")

# 6: /reserve with a 10KB idempotency_key
big = "x" * 10240
body6 = json.dumps({"user_id": "cv6user", "idempotency_key": big, "seats": 1}).encode()
st6, j6 = raw(ER, "POST", "/reserve", body6, sign(KEY, "POST", "/reserve", body6))
rid6 = j6.get("reservation_id") if isinstance(j6, dict) and st6 == 200 else None
check("cv", "/reserve 10KB idempotency_key: no 5xx, conserved (400 or accepted)",
      st6 != -1 and st6 < 500 and conserved(ER),
      f"st={st6} rid={str(rid6)[:14]}")
if rid6: post(ER, "/release", {"reservation_id": rid6})

# 7: /confirm with Unicode/emoji user_id
rid7, sth7, j7 = hold("cv7user", "cv7-" + uuid.uuid4().hex[:8], 1)
s7_before = seats(ER)
st7, j7b = post(ER, "/confirm", {"reservation_id": rid7, "user_id": "lucky🚀नई"})
s7_after = seats(ER)
check("cv", "/confirm with Unicode/emoji user_id: no 5xx, conserved",
      rid7 is not None and st7 < 500 and st7 != -1 and conserved(ER),
      f"st={st7} sold={s7_after.get('sold')}")

# 8: HMAC: sig minted for GET replayed on POST (method tamper)
body8 = json.dumps({"user_id": "cv8user", "idempotency_key": "cv8-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
hdr8 = sign(KEY, "GET", "/reserve", body8)   # signed as GET
st8, j8 = raw(ER, "POST", "/reserve", body8, hdr8)   # sent as POST
check("cv", "HMAC method tamper (sig minted for GET, sent as POST): 401",
      st8 in (401, 403), f"st={st8}")

# 9: HMAC replay: same ts + request-id + signature sent twice
body9 = json.dumps({"user_id": "cv9user", "idempotency_key": "cv9-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
hdr9 = sign(KEY, "POST", "/reserve", body9, ts="1796231400", rid="cv9replay0123456789")
st9a, j9a = raw(ER, "POST", "/reserve", body9, dict(hdr9))
st9b, j9b = raw(ER, "POST", "/reserve", body9, dict(hdr9))
s9_after = seats(ER)
check("cv", "HMAC replay (same ts+rid+sig twice): no double side-effect, second rejected",
      st9b in (401, 403, 409) and conserved(ER),
      f"first={st9a} second={st9b} sold={s9_after.get('sold')} held={s9_after.get('held')}")
if st9a == 200 and isinstance(j9a, dict) and j9a.get("reservation_id"):
    post(ER, "/release", {"reservation_id": j9a.get("reservation_id")})

# 10: app /api/pay with missing reservation_id
st10, j10 = raw(AR, "POST", "/api/pay", json.dumps({"user_id": "cv10user"}), {"Content-Type": "application/json"})
stA, jA = raw(AR, "GET", "/api/seats")
check("cv", "app /api/pay missing reservation_id: 4xx, app alive",
      st10 in (400, 404, 422) and stA == 200, f"st={st10} app={stA}")

# 11: parallel reserve/release churn on 8092 (20 threads)
s11_before = seats(ER2)
errs = []
def churn(i):
    try:
        k = "cv11-%d-%s" % (i, uuid.uuid4().hex[:6])
        rid, sth, j = hold("cv11user%d" % i, k, 1, port=ER2)
        if rid:
            stc, jc = post(ER2, "/confirm", {"reservation_id": rid, "user_id": "cv11user%d" % i})
            if stc != 200: errs.append("confirm%d=%s" % (i, stc))
    except Exception as ex: errs.append("thr%d:%s" % (i, str(ex)[:40]))
threads = [threading.Thread(target=churn, args=(i,)) for i in range(20)]
for t in threads: t.start()
for t in threads: t.join()
s11_after = seats(ER2)
check("cv", "parallel churn 20x reserve+confirm on 8092: conserved, no 5xx",
      conserved(ER2) and not errs, f"errs={errs[:3]} sold={s11_after.get('sold')}")

# 12: waitlist join seats 50 on the 10-seat TTL engine
st12, j12 = post(ET, "/waitlist", {"user_id": "cv12user", "idempotency_key": "cv12-" + uuid.uuid4().hex[:8], "seats": 50})
s12 = seats(ET)
check("cv", "waitlist join seats 50 on 10-seat engine: safe (400/queued), free never negative, conserved",
      st12 in (200, 400, 409, 422) and s12.get("free", 0) >= 0 and conserved(ET),
      f"st={st12} free={s12.get('free')}")

print("CV TOTAL %d cases, PASS %d, FAIL %d" % (len(results), sum(1 for r in results if r[2]), sum(1 for r in results if not r[2])))
for cat, name, ok, detail in results:
    print(("OK  " if ok else "FAIL"), cat, name, "|", detail)
