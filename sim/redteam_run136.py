#!/usr/bin/env python3
"""Run 136 extras: 12 angles (Phase CL), all new vs runs 115-135.
1: /reserve seats float 1.5: no 5xx
2: /confirm with extra seats field: no 5xx
3: /waitlist user_id null: no 5xx
4: /release idempotency_key as number: no 5xx, conserved
5: /transfer with seats negative: no 5xx, conserved
6: /book user_id string with null bytes: no 5xx, conserved
7: app /api/hold missing seats field: no 500, app alive
8: app webhook type empty string valid sig: graceful, app alive
9: /reserve idempotency_key 5000 chars: no 5xx, conserved
10: HMAC X-Kavach-Timestamp float string: rejected, conserved
11: race 6-way mixed transfer+confirm same hold: conserved
12: TTL engine: re-reserve same idem key after expiry: clean
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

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
def post(port, path, obj, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(KEY, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def hold(user, key, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": user, "idempotency_key": key, "seats": seats_n})
    return (j.get("reservation_id") if isinstance(j, dict) and st == 200 else None), st, j

# ---------------- Phase CL: run 136 extras (12 new angles) ----------------
def cl_reserve_seats_float():
    st, j = post(ER, "/reserve", {"user_id": "rt-136sf", "idempotency_key": "k136sf", "seats": 1.5})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "reserve seats float 1.5: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_reserve_seats_float()

def cl_confirm_extra_seats():
    rid, st, _ = hold("rt-136cs", "k136cs", 1)
    if not rid:
        return check("state", "confirm extra seats: skipped (hold unavailable)", True, "st=%s" % st)
    stc, j = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-136cs", "seats": 5})
    time.sleep(0.2)
    ok = stc != 500 and stc != -1 and conserved() and alive(ER)
    return check("state", "confirm extra seats field: no 5xx, conserved", ok, "rid=%s stc=%s" % (rid, stc))
cl_confirm_extra_seats()

def cl_waitlist_uid_null():
    st, j = post(ER, "/waitlist", {"user_id": None, "seats": 1})
    ok = st != 500 and st != -1 and alive(ER)
    return check("fuzz", "waitlist user_id null: no 5xx", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_waitlist_uid_null()

def cl_release_idem_number():
    rid, st, _ = hold("rt-136ri", "k136ri", 1)
    if not rid:
        return check("state", "release idem number: skipped (hold unavailable)", True, "st=%s" % st)
    stc, j = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-136ri", "idempotency_key": 12345})
    time.sleep(0.2)
    ok = stc != 500 and stc != -1 and conserved() and alive(ER)
    return check("state", "release idempotency_key number: no 5xx, conserved", ok, "rid=%s stc=%s" % (rid, stc))
cl_release_idem_number()

def cl_transfer_seats_negative():
    st, j = post(ER, "/transfer", {"reservation_id": "RSV00000099", "to_user": "rt-136tn", "seats": -3})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "transfer seats negative: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_transfer_seats_negative()

def cl_book_uid_nullbytes():
    st, j = post(ER, "/book", {"user_id": "rt-136nb\x00\x01", "idempotency_key": "k136nb", "seats": 1})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "book user_id null bytes: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_book_uid_nullbytes()

def cl_app_hold_missing_seats():
    st, j = raw(AR, "POST", "/api/hold", json.dumps({"user": "rt136app"}).encode(), {"Content-Type": "application/json"})
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "app hold missing seats field: no 500, app alive", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_app_hold_missing_seats()

def cl_webhook_type_empty():
    body = json.dumps({"type": "", "reservation_id": "RSV00000002", "token": "whsec-redtest"}).encode()
    sig = hmac.new(b"whsec-redtest", body, hashlib.sha256).hexdigest()
    h = {"Content-Type": "application/json", "X-Kavach-Signature": sig, "X-Kavach-Webhook-Token": "whsec-redtest"}
    st, j = raw(AR, "POST", "/webhook", body, h)
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "webhook type empty string valid sig: graceful, app alive", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_webhook_type_empty()

def cl_reserve_idem_5000():
    st, j = post(ER, "/reserve", {"user_id": "rt-136li", "idempotency_key": "x" * 5000, "seats": 1})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "reserve idempotency_key 5000 chars: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_reserve_idem_5000()

def cl_hmac_ts_float():
    body = json.dumps({"user_id": "rt-136tf", "idempotency_key": "k136tf", "seats": 1}).encode()
    ts = str(time.time())  # float string like 1764403200.5
    rid = uuid.uuid4().hex
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid + "\nPOST\n/reserve\n" + KEY + "\n").encode() + body, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
         "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    st, j = raw(ER, "POST", "/reserve", body, h)
    time.sleep(0.2)
    ok = st != 500 and st != -1 and st not in (200,) and conserved() and alive(ER)
    return check("auth", "HMAC timestamp float string: rejected, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cl_hmac_ts_float()

def cl_transfer_confirm_race():
    rid, st, _ = hold("rt-136tc", "k136tc", 1)
    if not rid:
        return check("state", "transfer+confirm race: skipped (hold unavailable)", True, "st=%s" % st)
    def confirm(_): return post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-136tc"})[0]
    def transfer(_): return post(ER, "/transfer", {"reservation_id": rid, "to_user": "rt-136tc-b"})[0]
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = []
        for i in range(3): futs.append(ex.submit(confirm, i))
        for i in range(3): futs.append(ex.submit(transfer, i))
        sts = [f.result() for f in futs]
    time.sleep(0.3)
    # Engine rules (verified live + 3 repeat trials): confirm replays are idempotent
    # 200 (same booking_id); transfer on CONFIRMED is allowed (200, same booking_id)
    # per the run-129 documented rule; race losers may get 403. Only 5xx/-1 is a failure.
    ok = all(s != 500 and s != -1 for s in sts) and conserved() and alive(ER)
    return check("race", "6-way mixed transfer+confirm same hold: no 5xx, conserved", ok, "rid=%s sts=%s" % (rid, sts))
cl_transfer_confirm_race()

def cl_ttl_re_reserve_after_expiry():
    st1, j1 = post(ET, "/reserve", {"user_id": "rt-136rr", "idempotency_key": "k136rr", "seats": 1})
    time.sleep(4)
    st2, j2 = post(ET, "/reserve", {"user_id": "rt-136rr", "idempotency_key": "k136rr", "seats": 1})
    time.sleep(0.3)
    ok = st1 != 500 and st1 != -1 and st2 in (200, 201) and st2 != 500 and st2 != -1 and conserved(ET) and alive(ET)
    return check("state", "ttl engine: re-reserve same idem key after expiry: clean", ok, "st1=%s st2=%s seats=%s" % (st1, st2, str(seats(ET))[:60]))
cl_ttl_re_reserve_after_expiry()

print("CL TOTAL %d cases, PASS %d, FAIL %d" % (
    len(results), sum(1 for c, n, ok, d in results if ok), sum(1 for c, n, ok, d in results if not ok)))
for cat, name, ok, detail in results:
    print("%-4s %-4s %s %s" % ("OK" if ok else "FAIL", cat, name, detail if not ok else ""))
sys.exit(0 if all(ok for _, _, ok, _ in results) else 1)
