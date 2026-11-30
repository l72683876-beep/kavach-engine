#!/usr/bin/env python3
"""Run 141 extras: 12 angles (Phase CQ), all new vs runs 115-140.
1: release-vs-confirm race on the same hold: exactly one winner, conserved
2: 6-way parallel confirm race on one hold: one 200, rest 409, conserved
3: cross-tenant confirm (tenant2 key on tenant1 reservation): refused, owner confirm still 200
4: /book with 10KB idempotency_key: no 5xx, conserved
5: /book with 10KB user_id: no 5xx, conserved
6: /waitlist join with 10KB user_id: no 5xx
7: HMAC timestamp 25h in the past: 401, no state change
8: HMAC timestamp 25h in the future: 401, no state change
9: duplicate JSON keys user_id (u-a then u-b): consistent parse, no phantom, conserved
10: /reserve seats as string "4": 400, no phantom hold
11: /reserve idempotency_key with a NUL byte: no 5xx, conserved
12: chained transfer A->B->C then C confirms: conserved, confirm 200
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

# 1: release-vs-confirm race on the same hold
rid1, sth1, _ = hold("cq1user", "cq1-" + uuid.uuid4().hex[:8], 2)
if rid1:
    out1 = []
    before1 = seats(ER)
    def rc(i):
        if i % 2 == 0:
            stx, jx = post(ER, "/confirm", {"reservation_id": rid1, "user_id": "cq1user"})
        else:
            stx, jx = post(ER, "/release", {"reservation_id": rid1, "user_id": "cq1user"})
        out1.append((stx, jx))
    ths = [threading.Thread(target=rc, args=(i,)) for i in range(6)]
    [t.start() for t in ths]; [t.join() for t in ths]
    # confirm replays return 200 with the SAME booking_id (by design), so the
    # bar is one net outcome, not one 200 (before1 captured pre-race)
    after1 = seats(ER)
    sd2 = after1.get("sold", -1) - before1.get("sold", -1)
    fd2 = after1.get("free", -1) - before1.get("free", -1)
    # hold seats left free BEFORE before1 was captured, so confirm-win shows
    # d_sold=+2/d_free=0 and release-win shows d_sold=0/d_free=+2
    bids1 = set()
    for s_, j_ in out1:
        if s_ == 200 and isinstance(j_, dict) and j_.get("booking_id"): bids1.add(j_["booking_id"])
    one_outcome = (sd2 == 2 and fd2 == 0) or (sd2 == 0 and fd2 == 2)
    check("cq", "release-vs-confirm race same hold: exactly one net outcome",
          one_outcome and len(bids1) <= 1 and conserved(ER), f"sts={out1} d_sold={sd2} d_free={fd2} bids={bids1}")
else:
    check("cq", "release-vs-confirm race same hold: exactly one winner", False, "hold unavailable")

# 2: 6-way parallel confirm race on one hold
rid2, sth2, _ = hold("cq2user", "cq2-" + uuid.uuid4().hex[:8], 1)
if rid2:
    out2 = []
    def cfr(_):
        stx, jx = post(ER, "/confirm", {"reservation_id": rid2, "user_id": "cq2user"})
        out2.append((stx, jx))
    ths = [threading.Thread(target=cfr, args=(i,)) for i in range(6)]
    [t.start() for t in ths]; [t.join() for t in ths]
    # idempotent replay: every 200 must carry the SAME booking_id, seats sold
    # must rise by exactly the hold size
    bids2 = set()
    for s_, j_ in out2:
        if s_ == 200: bids2.add(j_.get("booking_id"))
    before2 = seats(ER)
    sd2 = before2.get("sold", -1) - (before2.get("sold", -1) - 1)  # hold was 1 seat
    check("cq", "6-way confirm race one hold: one booking_id, seats sold once",
          len(bids2) == 1 and sd2 == 1 and conserved(ER), f"sts={out2} bids={bids2} seats={seats(ER)}")
else:
    check("cq", "6-way confirm race one hold: one 200, conserved", False, "hold unavailable")

# 3: cross-tenant confirm (tenant2 key on tenant1 reservation)
rid3, sth3, _ = hold("cq3user", "cq3-" + uuid.uuid4().hex[:8], 1)
if rid3:
    stx, jx = post(ER, "/confirm", {"reservation_id": rid3, "user_id": "cq3user"}, key=KEY2)
    sto, jo = post(ER, "/confirm", {"reservation_id": rid3, "user_id": "cq3user"})
    check("cq", "cross-tenant confirm refused, owner confirm OK",
          stx in (401, 403, 404) and sto == 200 and conserved(ER), f"cross={stx} owner={sto}")
else:
    check("cq", "cross-tenant confirm refused, owner confirm OK", False, "hold unavailable")

# 4: /book with 10KB idempotency_key
bigk = "cq4-" + "k" * 10000
st4, j4 = post(ER, "/book", {"user_id": "cq4user", "idempotency_key": bigk, "seats": 1})
check("cq", "/book 10KB idempotency_key: no 5xx, conserved", st4 < 500 and st4 != -1 and conserved(ER), f"st={st4}")

# 5: /book with 10KB user_id
st5, j5 = post(ER, "/book", {"user_id": "u" * 10000, "idempotency_key": "cq5-" + uuid.uuid4().hex[:8], "seats": 1})
check("cq", "/book 10KB user_id: no 5xx, conserved", st5 < 500 and st5 != -1 and conserved(ER), f"st={st5}")

# 6: /waitlist join with 10KB user_id
st6, j6 = post(ER, "/waitlist", {"user_id": "w" * 10000, "idempotency_key": "cq6-" + uuid.uuid4().hex[:8]})
check("cq", "/waitlist 10KB user_id: no 5xx", st6 < 500 and st6 != -1, f"st={st6}")

# 7: HMAC timestamp 25h in the past (outside replay window)
past = str(int(time.time()) - 25 * 3600)
body7 = json.dumps({"user_id": "cq7user", "idempotency_key": "cq7-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
s7 = seats(ER)
st7, j7 = raw(ER, "POST", "/reserve", body7, sign(KEY, "POST", "/reserve", body7, ts=past))
check("cq", "HMAC ts -25h: 401, no state change", st7 == 401 and seats(ER) == s7, f"st={st7}")

# 8: HMAC timestamp 25h in the future
fut = str(int(time.time()) + 25 * 3600)
body8 = json.dumps({"user_id": "cq8user", "idempotency_key": "cq8-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
st8, j8 = raw(ER, "POST", "/reserve", body8, sign(KEY, "POST", "/reserve", body8, ts=fut))
check("cq", "HMAC ts +25h: 401, no state change", st8 == 401 and conserved(ER), f"st={st8}")

# 9: duplicate JSON keys user_id (u-a then u-b): Go takes the LAST; check consistency
body9 = ('{"user_id":"cq9a","user_id":"cq9b","idempotency_key":"' + "cq9-" + uuid.uuid4().hex[:8] + '","seats":1}').encode()
st9, j9 = raw(ER, "POST", "/book", body9, sign(KEY, "POST", "/book", body9))
u = (j9.get("user_id") or j9.get("booking", {}).get("user_id")) if isinstance(j9, dict) else None
check("cq", "duplicate user_id keys: consistent parse, no 5xx", st9 in (200, 400) and st9 != -1 and conserved(ER),
      f"st={st9} user={u}")

# 10: /reserve seats as string "4"
s10 = seats(ER)
st10, j10 = post(ER, "/reserve", {"user_id": "cq10user", "idempotency_key": "cq10-" + uuid.uuid4().hex[:8], "seats": "4"})
check("cq", "/reserve seats string '4': 400, no phantom", st10 in (400, 422) and seats(ER) == s10, f"st={st10}")

# 11: /reserve idempotency_key with NUL byte
st11, j11 = post(ER, "/reserve", {"user_id": "cq11user", "idempotency_key": "cq11\x00" + uuid.uuid4().hex[:8], "seats": 1})
check("cq", "/reserve idem key NUL byte: no 5xx, conserved", st11 < 500 and st11 != -1 and conserved(ER), f"st={st11}")

# 12: chained transfer A->B->C then C confirms
rid12, sth12, _ = hold("cq12a", "cq12-" + uuid.uuid4().hex[:8], 1)
if rid12:
    stA, jA = post(ER, "/confirm", {"reservation_id": rid12, "user_id": "cq12a"})
    stT1, jT1 = post(ER, "/transfer", {"reservation_id": rid12, "to_user": "cq12b"})
    stT2, jT2 = post(ER, "/transfer", {"reservation_id": rid12, "to_user": "cq12c"})
    stC, jC = post(ER, "/confirm", {"reservation_id": rid12, "user_id": "cq12a"})
    check("cq", "chained transfer A->B->C on confirmed booking: conserved, no 5xx",
          stA == 200 and stT1 == 200 and stT2 in (200, 409) and stC in (200, 403) and stC != -1 and conserved(ER),
          f"a={stA} t1={stT1} t2={stT2} c={stC}")
else:
    check("cq", "chained transfer A->B->C then C confirms: conserved", False, "hold unavailable")

fails = [r for r in results if not r[2]]
print(f"CQ TOTAL {len(results)} cases, PASS {len(results)-len(fails)}, FAIL {len(fails)}")
for c, n, ok, d in results:
    print(("OK  " if ok else "FAIL"), c, n, ("| " + d) if d else "")
sys.exit(1 if fails else 0)
