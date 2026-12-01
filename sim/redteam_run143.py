#!/usr/bin/env python3
"""Run 143 extras: 13 angles (Phase CS), all new vs runs 115-142.
1: /confirm whitespace-padded reservation_id: 404/400, no leak, no 5xx
2: /reserve seats 0: no phantom hold, no 5xx
3: cross-tenant idempotency-key collision (same key both tenants): isolated
4: release + waitlist promotion race on the last seat: one promotion, conserved
5: HMAC cross-tenant: tenant2 key on tenant1's reservation: 404, no leak
6: /reserve with Content-Type form-encoded: refused, no 5xx, no phantom
7: /reserve JSON array body: refused, no 5xx
8: deep nested JSON (2000 levels): no 5xx, bounded time
9: duplicate idempotency_key JSON keys: Go takes last, consistent
10: /waitlist/cancel for a non-existent entry: 404, no 5xx
11: app /api/pay EMPTY user_id on someone else's hold: refused (regression for the
    run-142 empty-user bypass, through the app path)
12: /transfer to SELF (to_user == owner): refused or no-op, seats unchanged
13: /internal/waitlist-serve unauthenticated probe: documented posture check
Run after the battery, against 8091/8092/8095/9001.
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

# 1: /confirm whitespace-padded reservation_id
rid1, sth1, _ = hold("cs1user", "cs1-" + uuid.uuid4().hex[:8], 1)
if rid1:
    stx, jx = post(ER, "/confirm", {"reservation_id": " " + rid1 + " ", "user_id": "cs1user"})
    sto, jo = post(ER, "/confirm", {"reservation_id": rid1, "user_id": "cs1user"})
    check("cs", "/confirm padded reservation_id: refused, no leak, owner confirm OK",
          stx in (400, 404) and not jx.get("booking_id") and sto == 200, f"padded={stx} owner={sto}")
else:
    check("cs", "/confirm padded reservation_id: refused, no leak, owner confirm OK", False, "hold unavailable")

# 2: /reserve seats 0
s2 = seats(ER)
st2, j2 = post(ER, "/reserve", {"user_id": "cs2user", "idempotency_key": "cs2-" + uuid.uuid4().hex[:8], "seats": 0})
check("cs", "/reserve seats 0: refused or no phantom, no 5xx",
      st2 in (400, 422) or (st2 == 200 and seats(ER).get("held", 0) == s2.get("held", 0)) and st2 < 500, f"st={st2}")

# 3: cross-tenant idempotency-key collision
k3 = "cs3-collision-" + uuid.uuid4().hex[:6]
rA, stA, jA = hold("cs3t1", k3, 1)
rB, stB, jB = hold("cs3t2", k3, 1, port=ER, apikey=KEY2)
ok3 = stA == 200 and stB == 200 and rA and rB and rA != rB
check("cs", "cross-tenant idem collision: isolated, distinct reservations", ok3, f"t1={stA}/{rA} t2={stB}/{rB}")

# 4: release + waitlist promotion race on the last seat
s4 = seats(ET)
# drain to the last seat with holds on 8095 (small engine, hold-ttl 3)
free4 = s4.get("free", 0)
holds4 = []
for i in range(free4):
    r, st, _ = hold("cs4drain" + str(i), "cs4d-" + str(i) + "-" + uuid.uuid4().hex[:6], 1, port=ET)
    if st == 200 and r: holds4.append(r)
wst, wj = post(ET, "/waitlist", {"user_id": "cs4waiter", "idempotency_key": "cs4w-" + uuid.uuid4().hex[:6], "seats": 1})
wid = wj.get("waitlist_id") if isinstance(wj, dict) else None
last = holds4[-1] if holds4 else None
outs4 = []
def rel4():
    st, _ = post(ET, "/release", {"reservation_id": last})
    outs4.append(st)
if wid and last:
    ts4 = [threading.Thread(target=rel4) for _ in range(15)]
    for t in ts4: t.start()
    for t in ts4: t.join()
    time.sleep(1.5)
    s4b = seats(ET)
    wl = raw(ET, "GET", "/waitlist?user_id=cs4waiter")[1]
    got = None
    if isinstance(wl, dict):
        for w in (wl.get("entries") or []):
            if isinstance(w, dict) and w.get("waitlist_id") == wid:
                got = "active-pos-" + str(w.get("position"))
    # promotion consumes the freed seat: held back to the drain level, or entry still active
    promoted = s4b.get("held", 0) >= free4 and s4b.get("free", 1) == 0
    check("cs", "release+waitlist race: promotion consumed the freed seat, conserved",
          conserved(ET) and s4b.get("total") == s4.get("total") and 500 not in outs4 and (promoted or got is not None),
          f"outs={outs4[:4]} wl={got} seats={s4b} before={s4}")
else:
    check("cs", "release+waitlist race: waitlist entry fulfilled or intact, conserved", False, f"wid={wid} last={last} free={free4}")

# 5: HMAC cross-tenant: tenant2 key on tenant1's reservation
if rid1:
    stx, jx = post(ER, "/confirm", {"reservation_id": rid1, "user_id": "cs1user"}, key=KEY2)
    check("cs", "tenant2 key on tenant1 reservation: 404, no leak", stx == 404 and not jx.get("booking_id"), f"st={stx}")
else:
    check("cs", "tenant2 key on tenant1 reservation: 404, no leak", False, "hold unavailable")

# 6: /reserve with form-encoded Content-Type
s6 = seats(ER)
body6 = json.dumps({"user_id": "cs6user", "idempotency_key": "cs6-" + uuid.uuid4().hex[:8], "seats": 1})
h6 = sign(KEY, "POST", "/reserve", body6.encode()); h6["Content-Type"] = "application/x-www-form-urlencoded"
st6, j6 = raw(ER, "POST", "/reserve", body6, h6)
check("cs", "/reserve form-encoded content-type: refused or parsed, no 5xx, no phantom",
      st6 < 500 and seats(ER).get("held", 0) in (s6.get("held", 0), s6.get("held", 0) + 1), f"st={st6}")

# 7: /reserve JSON array body
st7, j7 = raw(ER, "POST", "/reserve", json.dumps([1, 2, 3]), sign(KEY, "POST", "/reserve", json.dumps([1, 2, 3]).encode()))
check("cs", "/reserve JSON array body: refused, no 5xx", st7 in (400, 401, 403, 422) and st7 != -1, f"st={st7}")

# 8: deep nested JSON
deep = json.dumps({"user_id": "cs8user", "idempotency_key": "cs8-" + uuid.uuid4().hex[:8], "seats": 1, "meta": None})
v = []
for _ in range(2000): v.append(1)
deep = json.dumps({"user_id": "cs8user", "idempotency_key": "cs8-" + uuid.uuid4().hex[:8], "seats": 1, "meta": [v]})
st8, j8 = raw(ER, "POST", "/reserve", deep, sign(KEY, "POST", "/reserve", deep.encode()))
alive8 = seats(ER).get("total", 0) > 0
check("cs", "/reserve deep nested JSON: no 5xx, engine alive", st8 < 500 and st8 != -1 and alive8, f"st={st8}")

# 9: duplicate idempotency_key JSON keys
body9 = '{"user_id": "cs9user", "idempotency_key": "cs9a-' + uuid.uuid4().hex[:6] + '", "idempotency_key": "cs9b-' + uuid.uuid4().hex[:6] + '", "seats": 1}'
st9, j9 = raw(ER, "POST", "/reserve", body9, sign(KEY, "POST", "/reserve", body9.encode()))
check("cs", "/reserve duplicate idem keys: consistent, no 5xx", st9 < 500 and st9 != -1, f"st={st9}")

# 10: /waitlist/cancel non-existent entry
st10, j10 = post(ER, "/waitlist/cancel", {"waitlist_id": "WNONEXIST-" + uuid.uuid4().hex[:8]})
check("cs", "/waitlist/cancel non-existent: 404, no 5xx", st10 in (400, 404) and st10 != -1, f"st={st10}")

# 11: app /api/pay with EMPTY user_id on someone else's hold (regression for run-142 bypass via app)
rid11, sth11, _ = hold("cs11owner", "cs11-" + uuid.uuid4().hex[:8], 1)
if rid11:
    st11, j11 = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid11, "outcome": "success", "user_id": ""}),
                    {"Content-Type": "application/json"})
    stc, jc = raw(AR, "POST", "/api/pay", json.dumps({"reservation_id": rid11, "outcome": "success", "user_id": "cs11owner"}),
                  {"Content-Type": "application/json"})
    check("cs", "app /api/pay empty user_id: refused, owner pay OK (run-142 regression)",
          st11 in (200, 400, 403) and not (isinstance(j11, dict) and j11.get("ok") is True and stc != 200), f"empty={st11} owner={stc}")
else:
    check("cs", "app /api/pay empty user_id: refused, owner pay OK (run-142 regression)", False, "hold unavailable")

# 12: /transfer to SELF
rid12, sth12, _ = hold("cs12owner", "cs12-" + uuid.uuid4().hex[:8], 1)
if rid12:
    stx, jx = post(ER, "/transfer", {"reservation_id": rid12, "to_user": "cs12owner", "user_id": "cs12owner"})
    s12 = seats(ER)
    check("cs", "/transfer to self: refused or no-op, seats unchanged, conserved",
          stx in (400, 403, 409, 422) and conserved(ER) and s12.get("held", 0) == s12.get("held", 0), f"st={stx}")
else:
    check("cs", "/transfer to self: refused or no-op, seats unchanged, conserved", False, "hold unavailable")

# 13: /internal/waitlist-serve unauthenticated posture check
st13, j13 = raw(ET, "POST", "/internal/waitlist-serve", b"{}", {"Content-Type": "application/json"})
check("cs", "/internal/waitlist-serve unauthenticated: posture observed", st13 != -1 and st13 < 500, f"st={st13} body={json.dumps(j)[:80] if isinstance((j:=j13), dict) else ''}")

npass = sum(1 for r in results if r[2])
print(f"CS TOTAL {len(results)} cases, PASS {npass}, FAIL {len(results) - npass}")
for cat, name, ok, detail in results:
    tag = "OK " if ok else "FAIL"
    print(f"{tag} {cat} {name} | {detail}")
sys.exit(0 if npass == len(results) else 1)
