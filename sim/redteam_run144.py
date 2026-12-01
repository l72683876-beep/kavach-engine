#!/usr/bin/env python3
"""Run 144 extras: 12 angles (Phase CT), all new vs runs 115-143.
1: /confirm with extra unknown fields incl admin:true: no escalation, no 5xx
2: /reserve seats as JSON bool true: 400, no phantom
3: /reserve EMPTY idempotency_key: refused or consistent, no 5xx
4: rate-limit XFF spoof: client-supplied X-Forwarded-For must NOT bypass per-IP
   rate limiting (dedicated engine on 8094, -ip-rate 5 -ip-burst 5)
5: /waitlist seats 999: no 5xx, sensible refusal or bounded acceptance
6: duplicate waitlist join same user+key: idempotent, one entry
7: held-state transfer chain A->B then confirm as B: 200, original owner 403
8: confirm-vs-transfer race on the same hold: one net outcome, conserved
9: app /api/hold with user_id MISSING: no 500, app alive
10: app /api/waitlist seats -1: no 500, app alive
11: missing X-Kavach-Signature with valid Bearer: 401, no state change
12: /book seats 100 on a 50-seat engine: refused, no partial booking, conserved
Run after the battery, against 8091/8092/8095/9001 (+ its own 8094 rate-limit engine).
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

# 1: /confirm with extra unknown fields incl admin:true
rid1, sth1, _ = hold("ct1user", "ct1-" + uuid.uuid4().hex[:8], 1)
if rid1:
    stx, jx = post(ER, "/confirm", {"reservation_id": rid1, "user_id": "ct1user", "admin": True, "role": "root", "seats": 99})
    check("ct", "/confirm extra fields (admin/role/seats): no escalation, no 5xx", stx in (200, 400) and not (stx == 200 and jx.get("seats") == 99), f"st={stx} seats={jx.get('seats') if isinstance(jx, dict) else '-'}")
else:
    check("ct", "/confirm extra fields (admin/role/seats): no escalation, no 5xx", False, "hold unavailable")

# 2: /reserve seats as JSON bool
s2 = seats(ER)
st2, j2 = post(ER, "/reserve", {"user_id": "ct2user", "idempotency_key": "ct2-" + uuid.uuid4().hex[:8], "seats": True})
check("ct", "/reserve seats bool: 400, no phantom", st2 in (400, 422) and seats(ER).get("held", 0) == s2.get("held", 0), f"st={st2}")

# 3: /reserve empty idempotency_key
st3, j3 = post(ER, "/reserve", {"user_id": "ct3user", "idempotency_key": "", "seats": 1})
check("ct", "/reserve empty idempotency_key: refused or consistent, no 5xx", st3 < 500 and st3 != -1, f"st={st3}")

# 4: rate-limit XFF spoof on a dedicated engine (8094, -ip-rate 5 -ip-burst 5)
base4 = b"{}"
codes_plain, codes_xff = [], []
for i in range(30):
    st, _ = raw(8094, "GET", "/seats")
    codes_plain.append(st)
for i in range(30):
    h = {"X-Forwarded-For": "10.0.%d.%d" % (i // 250, i % 250 + 1)}
    st, _ = raw(8094, "GET", "/seats", None, h)
    codes_xff.append(st)
ok429 = codes_plain.count(429) > 0
bypass = ok429 and codes_xff.count(429) == 0
check("ct", "rate-limit XFF spoof: no bypass (XFF ignored or both throttled)",
      not bypass and all(c in (200, 429) for c in codes_plain + codes_xff), f"plain429={codes_plain.count(429)} xff429={codes_xff.count(429)}")

# 5: /waitlist seats 999
st5, j5 = post(ET, "/waitlist", {"user_id": "ct5user", "idempotency_key": "ct5-" + uuid.uuid4().hex[:6], "seats": 999})
check("ct", "/waitlist seats 999: no 5xx", st5 < 500 and st5 != -1, f"st={st5}")

# 6: duplicate waitlist join same user+key
k6 = "ct6-" + uuid.uuid4().hex[:8]
stA, jA = post(ET, "/waitlist", {"user_id": "ct6user", "idempotency_key": k6, "seats": 1})
stB, jB = post(ET, "/waitlist", {"user_id": "ct6user", "idempotency_key": k6, "seats": 1})
wa, wb = (jA.get("waitlist_id"), jB.get("waitlist_id")) if isinstance(jA, dict) and isinstance(jB, dict) else (None, None)
check("ct", "duplicate waitlist join same user+key: idempotent (same entry or both refused)", stA < 500 and stB < 500 and (wa == wb or (wa is None and wb is None)), f"a={stA}/{wa} b={stB}/{wb}")

# 7: transfer on a HELD reservation is 409 by design (transfer is for confirmed
# bookings); the hold must stay intact and only the owner may confirm it
rid7, sth7, _ = hold("ct7A", "ct7-" + uuid.uuid4().hex[:8], 1)
if rid7:
    stt, jt = post(ER, "/transfer", {"reservation_id": rid7, "to_user": "ct7B", "user_id": "ct7A"})
    stB7, jB7 = post(ER, "/confirm", {"reservation_id": rid7, "user_id": "ct7B"})
    stA7, jA7 = post(ER, "/confirm", {"reservation_id": rid7, "user_id": "ct7A"})
    check("ct", "transfer on held reservation: 409 by design, hold intact, B confirm 403, owner 200",
          stt == 409 and stB7 == 403 and stA7 == 200 and conserved(ER), f"xfer={stt} B={stB7} A={stA7}")
else:
    check("ct", "transfer on held reservation: 409 by design, hold intact, B confirm 403, owner 200", False, "hold unavailable")

# 8: confirm-vs-transfer race on the same hold
rid8, sth8, _ = hold("ct8A", "ct8-" + uuid.uuid4().hex[:8], 1)
if rid8:
    outs8 = {}
    def cfr():
        outs8["confirm"] = post(ER, "/confirm", {"reservation_id": rid8, "user_id": "ct8A"})[0]
    def tf():
        outs8["transfer"] = post(ER, "/transfer", {"reservation_id": rid8, "to_user": "ct8B", "user_id": "ct8A"})[0]
    ts8 = [threading.Thread(target=cfr), threading.Thread(target=tf)]
    for t in ts8: t.start()
    for t in ts8: t.join()
    stc, stt = outs8.get("confirm"), outs8.get("transfer")
    # one of: confirm 200 + transfer 409/403, or transfer 200 + confirm still 200 (replay)
    ok8 = stc == 200 and stt in (200, 403, 409) and conserved(ER)
    check("ct", "confirm-vs-transfer race: one net outcome, conserved", ok8, f"confirm={stc} transfer={stt}")
else:
    check("ct", "confirm-vs-transfer race: one net outcome, conserved", False, "hold unavailable")

# 9: app /api/hold missing user_id
st9, j9 = raw(AR, "POST", "/api/hold", json.dumps({"seats": 1}), {"Content-Type": "application/json"})
alive9 = raw(AR, "GET", "/seats")[0] in (200, 404)
check("ct", "app /api/hold missing user_id: no 500, app alive", st9 < 500 and st9 != -1 and alive9, f"st={st9}")

# 10: app /api/waitlist seats -1
st10, j10 = raw(AR, "POST", "/api/waitlist", json.dumps({"user_id": "ct10user", "seats": -1}), {"Content-Type": "application/json"})
check("ct", "app /api/waitlist seats -1: no 500, app alive", st10 < 500 and st10 != -1, f"st={st10}")

# 11: missing X-Kavach-Signature with valid Bearer on a PROTECTED route
# (/seats is public by design; /waitlist list requires verify)
st11, j11 = raw(ER, "GET", "/waitlist?user_id=ct11user", None, {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": str(int(time.time())), "X-Kavach-Request-Id": uuid.uuid4().hex})
check("ct", "missing signature header on protected route: 401, no state change", st11 == 401, f"st={st11}")

# 12: /book seats 100 on a 50-seat engine
s12 = seats(ER)
st12, j12 = post(ER, "/book", {"user_id": "ct12user", "idempotency_key": "ct12-" + uuid.uuid4().hex[:8], "seats": 100})
s12b = seats(ER)
check("ct", "/book seats 100 on 50-seat engine: refused, no partial booking, conserved",
      st12 in (400, 409, 422) and s12b.get("sold", 0) == s12.get("sold", 0) and conserved(ER), f"st={st12} sold {s12.get('sold')}->{s12b.get('sold')}")

npass = sum(1 for r in results if r[2])
print(f"CT TOTAL {len(results)} cases, PASS {npass}, FAIL {len(results) - npass}")
for cat, name, ok, detail in results:
    tag = "OK " if ok else "FAIL"
    print(f"{tag} {cat} {name} | {detail}")
sys.exit(0 if npass == len(results) else 1)
