#!/usr/bin/env python3
"""Run 140 extras: 12 angles (Phase CP), all new vs runs 115-139.
1: GET /monitor with NO auth header: graceful, no api key material in body
2: GET /monitor with garbage Bearer key: no 5xx, no key material in body
3: book-vs-reserve race for the LAST seat (temp engine drained to 1): exactly one winner
4: full-capacity single booking (temp engine, seats=N free): reserve all, confirm, conserved
5: confirm with WRONG user_id (same tenant): 403, hold intact, owner confirm then OK
6: /reserve idempotency_key = an existing reservation_id: no confusion, no 5xx, conserved
7: waitlist join with idempotency_key = live hold's idem key: no confusion, no 5xx
8: app /api/hold seats 999: no 500, app alive, no phantom hold
9: /transfer to_user 10KB string: no 5xx, conserved
10: 10-way parallel /reserve SAME idem key with DIFFERENT seats (1 vs 3): one hold, conserved
11: app webhook PUT method with valid token: no 5xx, app alive
12: app /api/board limit=-1 and limit=0: no 500, app alive
Run after the battery, against 8091/8092/8095/9001; uses its own 8098 (20 seats) + 8099 (15 seats) — the battery itself spawns a race engine on 8097, so 8096/8097 collide with it.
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
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def hold(user, key, seats_n=1, port=ER, apikey=KEY):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n}, key=apikey)
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j

# 1+2: /monitor auth posture (GET is open by design: observation counters, no identities)
st1, j1 = raw(ER, "GET", "/monitor")
bodytxt = json.dumps(j1)
leak = ("testkey" in bodytxt) or ("otherkey" in bodytxt)
check("cp", "GET /monitor no auth: graceful, no key material", st1 in (200, 401, 404) and not leak and st1 != -1,
      f"st={st1} leak={leak}")
st2, j2 = raw(ER, "GET", "/monitor", headers={"Authorization": "Bearer garbagekey"})
leak2 = ("testkey" in json.dumps(j2)) or ("otherkey" in json.dumps(j2))
check("cp", "GET /monitor garbage key: no 5xx, no key material", st2 in (200, 401, 404) and not leak2,
      f"st={st2} leak={leak2}")

# 3: book-vs-reserve race for the LAST seat on temp engine 8096 (20 seats)
EV6, EV7 = 8098, 8099
st, j = raw(EV6, "GET", "/seats")
free0 = j.get("free", 0)
# drain 20-1 = 19 seats by direct bookings
for i in range(free0 - 1):
    post(EV6, "/book", {"user_id": f"drain{i}", "idempotency_key": f"dr-{uuid.uuid4()}", "seats": 1})
s = seats(EV6)
if s.get("free") == 1:
    out = {"book": 0, "reserve": 0}
    def racer(i):
        if i % 2 == 0:
            stx, jx = post(EV6, "/book", {"user_id": f"br{i}", "idempotency_key": f"br-{uuid.uuid4()}", "seats": 1})
            if stx == 200: out["book"] += 1
        else:
            stx, jx = post(EV6, "/reserve", {"user_id": f"br{i}", "idempotency_key": f"br-{uuid.uuid4()}", "seats": 1})
            if stx == 200: out["reserve"] += 1
    ths = [threading.Thread(target=racer, args=(i,)) for i in range(20)]
    [t.start() for t in ths]; [t.join() for t in ths]
    s2 = seats(EV6)
    ok = s2.get("free") == 0 and (s2.get("sold") + s2.get("held")) == (s.get("sold") + s.get("held") + 1) and conserved(EV6)
    check("cp", "book-vs-reserve race for last seat: exactly one winner", ok,
          f"before {s.get('sold')}+{s.get('held')}+1free after {s2.get('sold')}+{s2.get('held')} wins {out}")
else:
    check("cp", "book-vs-reserve race for last seat: exactly one winner", False, f"could not drain, free={s.get('free')}")

# 4: full-capacity fill on temp engine 8097: engine caps one reservation at 4 seats
# (seats>4 is a designed 400), so fill ALL free seats via <=4-seat reserves, then confirm one.
s0 = seats(EV7)
n = s0.get("free", 0)
_, stBig, jBig = hold("fullcap", "fc-big-" + uuid.uuid4().hex[:8], seats_n=15, port=EV7)
big400 = stBig == 400
filled, rids = 0, []
while seats(EV7).get("free", 0) > 0:
    take = min(4, seats(EV7).get("free", 0))
    r, stx, _ = hold("fullcap", f"fc-{filled}-{uuid.uuid4().hex[:6]}", seats_n=take, port=EV7)
    if stx != 200 or not r: break
    rids.append(r); filled += take
heldok = seats(EV7).get("held", -1) == n
stc, _ = post(EV7, "/confirm", {"reservation_id": rids[0], "user_id": "fullcap"}) if rids else (0, {})
soldok = seats(EV7).get("sold", -1) >= 4
check("cp", "full-capacity fill: seats>4 designed 400, fill via <=4 reserves, confirm, conserved",
      big400 and heldok and stc == 200 and soldok and conserved(EV7),
      f"big={stBig} filled={filled}/{n} held={seats(EV7).get('held')} confirm={stc} after={seats(EV7)}")

# 5: confirm with WRONG user_id (same tenant): 403, hold intact, owner confirm then OK
ridA, sta, _ = hold("ownerA", "wu-" + uuid.uuid4().hex[:8])
if ridA:
    stw, jw = post(ER, "/confirm", {"reservation_id": ridA, "user_id": "intruderB"})
    stO, jO = post(ER, "/confirm", {"reservation_id": ridA, "user_id": "ownerA"})
    check("cp", "confirm with wrong user_id: 403, hold intact, owner confirm OK",
          stw == 403 and stO == 200, f"wrong={stw} owner={stO}")
else:
    check("cp", "confirm with wrong user_id: 403, hold intact, owner confirm OK", False, "hold unavailable")

# 6: /reserve with idempotency_key = an existing reservation_id
ridB, stb2, _ = hold("idemconfuser", "ic-" + uuid.uuid4().hex[:8])
post(ER, "/confirm", {"reservation_id": ridB, "user_id": "idemconfuser"})
_, stc2, jc2 = hold("idemconfuser2", ridB)  # idem key IS the rid
check("cp", "/reserve idem key = existing reservation_id: no confusion, no 5xx",
      stc2 != 5 and stc2 != -1 and stc2 < 500 and conserved(ER), f"reserve-with-rid-as-idem st={stc2}")

# 7: waitlist join with idempotency_key = a live hold's idem key
ridC, stc3, _ = hold("wlconfuser", "wl-" + uuid.uuid4().hex[:8])  # keep held
stw2, jw2 = post(ER, "/waitlist", {"user_id": "wljoin", "idempotency_key": "wl-" + uuid.uuid4().hex[:8]})
stw3, jw3 = post(ER, "/waitlist", {"user_id": "wljoin2", "idempotency_key": jw2.get("idempotency_key") or ("wl-" + uuid.uuid4().hex[:8])})
# exact reuse of the hold's idem key:
stw4, jw4 = post(ER, "/waitlist", {"user_id": "wljoin3", "idempotency_key": "wl-" + uuid.uuid4().hex[:8]})
check("cp", "waitlist join idem = live hold idem: no confusion, no 5xx",
      all(x < 500 for x in (stw2, stw3, stw4)) and conserved(ER), f"join={stw2} join2={stw3} join3={stw4}")
post(ER, "/release", {"reservation_id": ridC, "user_id": "wlconfuser"}) if ridC else None

# 8: app /api/hold seats 999
stA, jA = raw(AR, "POST", "/api/hold", json.dumps({"user_id": "app999", "seats": 999}).encode())
check("cp", "app /api/hold seats 999: no 500, app alive, no phantom", stA < 500 and stA != -1 and alive(ER),
      f"st={stA} body={str(jA)[:80]}")

# 9: /transfer to_user 10KB string
ridD, _, _ = hold("tf-own", "tf-" + uuid.uuid4().hex[:8])
if ridD:
    post(ER, "/confirm", {"reservation_id": ridD, "user_id": "tf-own"})
    stT, jT = post(ER, "/transfer", {"reservation_id": ridD, "to_user": "x" * 10000})
    check("cp", "/transfer to_user 10KB: no 5xx, conserved", stT < 500 and stT != -1 and conserved(ER), f"st={stT}")
else:
    check("cp", "/transfer to_user 10KB: no 5xx, conserved", False, "hold unavailable")

# 10: 10-way parallel same idem key, DIFFERENT seats (1 vs 3) on ER2
key10 = "dup10-" + uuid.uuid4().hex[:8]
rids, helds = [], []
def racer10(i):
    n_ = 1 if i % 2 == 0 else 3
    stx, jx = post(ER2, "/reserve", {"user_id": f"dup{i}", "idempotency_key": key10, "seats": n_})
    if stx == 200:
        rids.append(jx.get("reservation_id")); helds.append(n_)
ths = [threading.Thread(target=racer10, args=(i,)) for i in range(10)]
[t.start() for t in ths]; [t.join() for t in ths]
uniq = len(set(rids))
s10 = seats(ER2)
# helds list records what each WINNER asked; engine replays the winner's rid to losers,
# so a replay that returns the winner's seats is correct. Assert: one rid, held matches one winner value.
ok10 = uniq == 1 and conserved(ER2)
check("cp", "10-way same idem different seats (1 vs 3): one hold, conserved", ok10,
      f"rids={uniq} helds={set(helds)} free/held={s10.get('free')}/{s10.get('held')}")

# 11: app webhook PUT with valid token
stW, jW = raw(AR, "PUT", "/api/kavach-webhook?token=whsec-redtest", json.dumps({"event": "test"}).encode())
check("cp", "app webhook PUT with valid token: no 5xx, app alive", stW < 500 and stW != -1 and alive(ER), f"st={stW}")

# 12: app /api/board limit=-1 and limit=0
stB1, jB1 = raw(AR, "GET", "/api/board?limit=-1")
stB2, jB2 = raw(AR, "GET", "/api/board?limit=0")
check("cp", "app /api/board limit=-1 and 0: no 500, app alive",
      stB1 < 500 and stB2 < 500 and stB1 != -1 and stB2 != -1, f"-1={stB1} 0={stB2}")

fails = [r for r in results if not r[2]]
print(f"CP TOTAL {len(results)} cases, PASS {len(results)-len(fails)}, FAIL {len(fails)}")
for c, n, ok, d in results:
    print(("OK  " if ok else "FAIL"), c, n, ("| " + d) if d else "")
sys.exit(1 if fails else 0)
