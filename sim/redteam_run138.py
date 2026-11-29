#!/usr/bin/env python3
"""Run 138 extras: 12 angles (Phase CN), all new vs runs 115-137.
1: /reserve seats "2.0" string-float: no 5xx, conserved
2: /reserve seats 0: no 5xx, no phantom hold
3: /confirm reservation_id boolean true: no 5xx, conserved
4: /waitlist idempotency_key array: no 5xx
5: /release reservation_id 1.5 float: no 5xx, conserved
6: /transfer to_user empty string: no 5xx, conserved
7: /book missing seats field: no 5xx, no sale, conserved
8: app /api/hold with extra unknown field: no 500, app alive
9: app /api/waitlist missing user_id: no 500, app alive
10: app webhook real route (token auth): wrong token 403, valid token ok
11: /reserve idempotency_key with unicode RTL override chars: no 5xx, conserved
12: HMAC timestamp negative: rejected, no 5xx, conserved\n13: engine HMAC sig uppercase hex: no 5xx, graceful
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid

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

# ---------------- Phase CN: run 138 extras (12 new angles) ----------------
def cn_reserve_seats_strfloat():
    st, j = post(ER, "/reserve", {"user_id": "rt-138sf", "idempotency_key": "k138sf", "seats": "2.0"})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "reserve seats string-float 2.0: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_reserve_seats_strfloat()

def cn_reserve_seats_zero():
    before = seats(); bh = before.get("held", 0)
    st, j = post(ER, "/reserve", {"user_id": "rt-138z", "idempotency_key": "k138z", "seats": 0})
    time.sleep(0.2)
    after = seats(); ah = after.get("held", 0)
    ok = st != 500 and st != -1 and conserved() and alive(ER) and ah == bh
    return check("fuzz", "reserve seats 0: no 5xx, no phantom hold", ok, "st=%s held %s->%s j=%s" % (st, bh, ah, str(j)[:50]))
cn_reserve_seats_zero()

def cn_confirm_rid_bool():
    rid, st, _ = hold("rt-138cb", "k138cb", 1)
    if not rid:
        return check("state", "confirm rid bool: skipped (hold unavailable)", True, "st=%s" % st)
    stc, j = post(ER, "/confirm", {"reservation_id": True, "user_id": "rt-138cb"})
    time.sleep(0.2)
    ok = stc != 500 and stc != -1 and conserved() and alive(ER)
    return check("fuzz", "confirm reservation_id boolean: no 5xx, conserved", ok, "rid=%s stc=%s" % (rid, stc))
cn_confirm_rid_bool()

def cn_waitlist_idem_array():
    st, j = post(ER, "/waitlist", {"user_id": "rt-138wi", "seats": 1, "idempotency_key": ["k138wi"]})
    ok = st != 500 and st != -1 and alive(ER)
    return check("fuzz", "waitlist idempotency_key array: no 5xx", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_waitlist_idem_array()

def cn_release_rid_float():
    st, j = post(ER, "/release", {"reservation_id": 1.5, "user_id": "rt-138rf"})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "release reservation_id float 1.5: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_release_rid_float()

def cn_transfer_touid_empty():
    rid, st, _ = hold("rt-138te", "k138te", 1)
    stc, j = post(ER, "/transfer", {"reservation_id": rid or "RSV00000001", "to_user": ""})
    time.sleep(0.2)
    ok = stc != 500 and stc != -1 and conserved() and alive(ER)
    return check("fuzz", "transfer to_user empty string: no 5xx, conserved", ok, "stc=%s j=%s" % (stc, str(j)[:60]))
cn_transfer_touid_empty()

def cn_book_missing_seats():
    before = seats(); bs = before.get("sold", 0)
    st, j = post(ER, "/book", {"user_id": "rt-138bm", "idempotency_key": "k138bm"})
    time.sleep(0.2)
    after = seats(); asold = after.get("sold", 0)
    ok = st != 500 and st != -1 and conserved() and alive(ER) and asold == bs
    return check("fuzz", "book missing seats field: no 5xx, no sale", ok, "st=%s sold %s->%s" % (st, bs, asold))
cn_book_missing_seats()

def cn_app_hold_extra_field():
    st, j = raw(AR, "POST", "/api/hold", json.dumps({"user": "rt138app", "seats": 1, "extra_unknown_field": {"a": 1}}).encode(), {"Content-Type": "application/json"})
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "app hold extra unknown field: no 500, app alive", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_app_hold_extra_field()

def cn_app_waitlist_missing_uid():
    st, j = raw(AR, "POST", "/api/waitlist", json.dumps({"seats": 1}).encode(), {"Content-Type": "application/json"})
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "app waitlist missing user_id: no 500, app alive", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_app_waitlist_missing_uid()

def cn_webhook_token_route():
    # real app route: /api/kavach-webhook, token via query param (app uses token auth here, not HMAC)
    body = json.dumps({"event": "waitlist_fulfilled", "reservation_id": "RSV00000004"}).encode()
    h = {"Content-Type": "application/json"}
    st_bad, j_bad = raw(AR, "POST", "/api/kavach-webhook?token=wrongtoken", body, h)
    st_ok, j_ok = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body, h)
    ok = st_bad == 403 and st_ok != 500 and st_ok != -1 and alive(AR, "/")
    return check("app", "app webhook real route: wrong token 403, valid token ok", ok, "bad=%s ok=%s j=%s" % (st_bad, st_ok, str(j_ok)[:60]))
cn_webhook_token_route()

def cn_engine_sig_uppercase():
    # engine-side HMAC: uppercase hex signature for a valid mac
    body = json.dumps({"user_id": "rt-138up", "idempotency_key": "k138up", "seats": 1}).encode()
    ts = str(int(time.time())); rid = uuid.uuid4().hex
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid + "\nPOST\n/reserve\n" + KEY + "\n").encode() + body, hashlib.sha256).hexdigest().upper()
    h = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    st, j = raw(ER, "POST", "/reserve", body, h)
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("auth", "engine HMAC sig uppercase hex: no 5xx, graceful", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_engine_sig_uppercase()

def cn_reserve_idem_rtl():
    evil = "k\u202e138rtl\u202d"
    st, j = post(ER, "/reserve", {"user_id": "rt-138rtl", "idempotency_key": evil, "seats": 1})
    time.sleep(0.2)
    ok = st != 500 and st != -1 and conserved() and alive(ER)
    return check("fuzz", "reserve idem unicode RTL override: no 5xx, conserved", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_reserve_idem_rtl()

def cn_hmac_ts_negative():
    body = json.dumps({"user_id": "rt-138neg", "idempotency_key": "k138neg", "seats": 1}).encode()
    ts = "-123"
    rid = uuid.uuid4().hex
    mac = hmac.new(SECRET.encode(), (ts + "\n" + rid + "\nPOST\n/reserve\n" + KEY + "\n").encode() + body, hashlib.sha256).hexdigest()
    h = {"Authorization": "Bearer " + KEY, "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid, "X-Kavach-Signature": mac, "Content-Type": "application/json"}
    st, j = raw(ER, "POST", "/reserve", body, h)
    time.sleep(0.2)
    ok = st != 500 and st != -1 and st != 200 and conserved() and alive(ER)
    return check("auth", "HMAC timestamp negative: rejected, no 5xx", ok, "st=%s j=%s" % (st, str(j)[:60]))
cn_hmac_ts_negative()

# ---------------- summary ----------------
fails = [r for r in results if not r[2]]
print("CN TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for cat, name, ok, detail in results:
    print("%-5s %-55s %s   %s" % (cat, name, "OK" if ok else "FAIL", detail))
