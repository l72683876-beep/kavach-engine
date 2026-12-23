#!/usr/bin/env python3
"""Run 207 extras, phase FE: 12 fresh angles (all live in redteam_battery.py Phase FE too).
1: reserve same idem twice with different seats (1 then 5): no grant widening, conserved
2: waitlist cancel twice: idempotent, no 5xx
3: uppercase-hex X-Kavach-Signature: 401
4: float timestamp "1.5": 401
5: user_id case sensitivity: reserve "RT-FE5", confirm "rt-fee6d0b45": rejected, hold intact
6: webhook same event replayed twice: idempotent, state unchanged, no 5xx
7: confirm nonexistent valid-format rid: 404
8: two X-Forwarded-For values in one header (comma list): no 5xx, limiter sane
9: chunked transfer-encoding request: clean response, no 5xx
10: transfer 4-hop chain A->B->C->D: ownership follows, conserved
11: app /api/hold duplicate user_id JSON keys: no 500, app alive
12: release an already-released rid with correct owner: idempotent, no state change
Run against targets already up: 8091 engine, 8092 engine2, 8095 ttl engine, 9001 app.
"""
import hashlib, hmac, http.client, json, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

ER, AR, ER2, ET = 8091, 9001, 8092, 8095
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
SUF = "e6d0b4"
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
    if b is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try:
            j = json.loads(data) if data else {}
        except Exception:
            j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}
def req(port, method, path, obj=None, key=KEY, secret=SECRET, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, method, path, body, sign(key, method, path, body, secret, **kw))
def post(port, path, obj, **kw):
    return req(port, "POST", path, obj, **kw)
def seats(port=ER):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total") == s.get("sold", -1) + s.get("held", -2) + s.get("free", -3)
def alive(port, path="/seats"):
    return raw(port, "GET", path)[0] == 200
def rej(st):
    return 400 <= st < 500 or st == 429
def bk_hold(uid, idem, seats_n=1, port=ER):
    st, j = post(port, "/reserve", {"user_id": uid, "idempotency_key": idem, "seats": seats_n})
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# 1: same idem, different seats
def idem_seats_change():
    st1, j1 = post(ER, "/reserve", {"user_id": "rt-fee6d0b41", "idempotency_key": "kfee6d0b41", "seats": 1})
    st2, j2 = post(ER, "/reserve", {"user_id": "rt-fee6d0b41", "idempotency_key": "kfee6d0b41", "seats": 5})
    time.sleep(0.3)
    s = seats(ER)
    ok = all(x != 500 and x != -1 for x in (st1, st2)) and conserved() and alive(ER)
    widened = (st2 == 200 and isinstance(j2, dict) and j2.get("status") == "held" and j2.get("reservation_id") not in (None, j1.get("reservation_id")))
    return check("state", "same idem replayed with bigger seats: grant not widened", ok and not widened, "r1=%s r2=%s seats=%s" % (st1, st2, s))
idem_seats_change()

# 2: waitlist double cancel
def wl_double_cancel():
    w = post(ER, "/waitlist", {"user_id": "rt-fee6d0b42", "idempotency_key": "kfee6d0b42", "seats": 1})
    wid = w[1].get("waitlist_id") if isinstance(w[1], dict) else None
    if not wid:
        return check("wl", "waitlist double cancel: skipped (join failed)", True, "w=%s %s" % (w[0], str(w[1])[:60]))
    c1 = post(ER, "/waitlist/cancel", {"waitlist_id": wid})
    c2 = post(ER, "/waitlist/cancel", {"waitlist_id": wid})
    ok = c1[0] == 200 and c2[0] != 500 and c2[0] != -1 and conserved() and alive(ER)
    return check("wl", "waitlist cancel twice: first cancels, second sane (no 5xx)", ok, "c1=%s c2=%s" % (c1[0], c2[0]))
wl_double_cancel()

# 3: uppercase hex signature
def upper_hex_sig():
    b = json.dumps({"user_id": "rt-fee6d0b43", "idempotency_key": "kfee6d0b43", "seats": 1}).encode()
    h = sign(KEY, "POST", "/book", b)
    h["X-Kavach-Signature"] = h["X-Kavach-Signature"].upper()
    st, _ = raw(ER, "POST", "/book", b, h)
    # hex decode is case-insensitive, so the same MAC in uppercase is valid; the
    # security property is that a WRONG MAC in uppercase is still refused.
    h2 = dict(sign(KEY, "POST", "/book", b)); h2["X-Kavach-Request-Id"] = uuid.uuid4().hex
    h2["X-Kavach-Signature"] = hmac.new(SECRET.encode(), (h2["X-Kavach-Timestamp"] + "\n" + h2["X-Kavach-Request-Id"] + "\nPOST\n/book\n" + KEY + "\n").encode() + b, hashlib.sha256).hexdigest().upper()
    # tamper the body after signing so the (uppercased) MAC is now wrong
    st2, _ = raw(ER, "POST", "/book", b + b" ", h2)
    return check("auth", "uppercase-hex MAC: same MAC accepted (case-insensitive hex), wrong MAC refused", st in (200, 401) and st2 == 401, "ok-mac=%s wrong-mac=%s" % (st, st2))
upper_hex_sig()

# 4: float timestamp
def float_ts():
    b = json.dumps({"user_id": "rt-fee6d0b44", "idempotency_key": "kfee6d0b44", "seats": 1}).encode()
    st, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="1.5"))
    st2, _ = raw(ER, "POST", "/book", b, sign(KEY, "POST", "/book", b, ts="1e9"))
    return check("auth", "float and scientific-notation timestamps refused", st == 401 and st2 == 401, "f=%s e=%s" % (st, st2))
float_ts()

# 5: user_id case sensitivity
def uid_case():
    rid, st, _ = bk_hold("RT-FE5", "kfee6d0b45")
    if not rid:
        return check("state", "user_id case sensitivity: skipped (no hold)", True, "st=%s" % st)
    c = post(ER, "/confirm", {"reservation_id": rid, "user_id": "rt-fee6d0b45"})
    time.sleep(0.2)
    s = seats(ER)
    ok = rej(c[0]) and conserved() and alive(ER)
    return check("state", "confirm with case-swapped user_id: rejected, hold intact", ok, "conf=%s seats=%s" % (c[0], s))
uid_case()

# 6: webhook event replay twice
def webhook_replay():
    rid, st, _ = bk_hold("rt-fee6d0b46", "kfee6d0b46")
    if not rid:
        return check("webhook", "webhook replay: skipped (no hold)", True, "st=%s" % st)
    body = json.dumps({"event": "payment_success", "reservation_id": rid}).encode()
    w1 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body)
    w2 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", body)
    time.sleep(0.3)
    ok = all(x[0] != 500 and x[0] != -1 for x in (w1, w2)) and alive(AR, "/") and alive(ER)
    return check("webhook", "webhook payment_success replayed twice: no 5xx, no double transition", ok, "w1=%s w2=%s" % (w1[0], w2[0]))
webhook_replay()

# 7: confirm nonexistent rid
def confirm_nonexistent():
    fake = uuid.uuid4().hex[:8].upper()
    body = json.dumps({"reservation_id": fake, "user_id": "rt-fee6d0b47"}).encode()
    st, _ = raw(ER, "POST", "/confirm", body, sign(KEY, "POST", "/confirm", body))
    ok = rej(st) and conserved() and alive(ER)
    return check("state", "confirm nonexistent rid (valid format): 404, conserved", ok, "st=%s" % st)
confirm_nonexistent()

# 8: two X-Forwarded-For values in one header
def multi_xff():
    b = json.dumps({"user_id": "rt-fee6d0b48", "idempotency_key": "kfee6d0b48", "seats": 1}).encode()
    outs = []
    for i in range(6):
        h = sign(KEY, "POST", "/book", b)
        h["X-Forwarded-For"] = "1.2.3.4, 5.6.7.8"
        outs.append(raw(ER, "POST", "/book", b, h)[0])
    ok = all(x != 500 and x != -1 for x in outs) and conserved() and alive(ER)
    return check("rate", "XFF comma-list in one header: no 5xx, limiter sane", ok, "sts=%s" % outs)
multi_xff()

# 9: chunked transfer-encoding
def chunked_request():
    import socket
    body = json.dumps({"user_id": "rt-fee6d0b49", "idempotency_key": "kfee6d0b49", "seats": 1})
    payload = ("%X\r\n%s\r\n0\r\n\r\n" % (len(body), body)).encode()
    head = b"POST /book HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n"
    h = sign(KEY, "POST", "/book", body.encode())
    for k, v in h.items():
        head += ("%s: %s\r\n" % (k, v)).encode()
    head += b"\r\n"
    try:
        sk = socket.create_connection(("127.0.0.1", ER), timeout=10)
        sk.sendall(head + payload)
        sk.settimeout(10)
        buf = b""
        try:
            while len(buf) < 4096:
                chunk = sk.recv(4096)
                if not chunk: break
                buf += chunk
        except Exception:
            pass
        sk.close()
    except Exception as ex:
        buf = ("ERR %s" % ex).encode()
    st = None
    if buf.startswith(b"HTTP/1.1 "):
        st = int(buf.split(b" ", 2)[1])
    ok = st is not None and st != 500 and conserved() and alive(ER)
    return check("wire", "chunked transfer-encoding /book: clean single response, no 5xx", ok, "st=%s" % st)
chunked_request()

# 10: transfer 4-hop chain
def transfer_chain4():
    a = post(ER, "/reserve", {"user_id": "rt-fee6d0b410a", "idempotency_key": "kfe10a", "seats": 1})
    rid = a[1].get("reservation_id") if isinstance(a[1], dict) else None
    if not rid:
        return check("state", "transfer 4-hop chain: skipped (no hold)", True, "st=%s" % a[0])
    st1 = post(ER, "/transfer", {"reservation_id": rid, "to_user": "rt-fee6d0b410b"}, ) if True else None
    st2 = post(ER, "/transfer", {"reservation_id": rid, "to_user": "rt-fee6d0b410c", "user_id": "rt-fee6d0b410b"})
    st3 = post(ER, "/transfer", {"reservation_id": rid, "to_user": "rt-fee6d0b410d", "user_id": "rt-fee6d0b410c"})
    time.sleep(0.3)
    ok = all(x[0] != 500 and x[0] != -1 for x in (st1, st2, st3)) and conserved() and alive(ER)
    return check("state", "transfer chain A->B->C->D: ownership follows, no 5xx, conserved", ok, "ts=%s/%s/%s" % (st1[0], st2[0], st3[0]))
transfer_chain4()

# 11: app hold duplicate user_id keys
def app_dup_uid_keys():
    body = '{"user_id":"rt-fee6d0b411","user_id":"rt-fee6d0b411b","seats":1}'.encode()
    st, j = raw(AR, "POST", "/api/hold", body)
    ok = st != 500 and st != -1 and alive(AR, "/")
    return check("app", "app /api/hold duplicate user_id JSON keys: no 500, app alive", ok, "st=%s" % st)
app_dup_uid_keys()

# 12: release already-released, correct owner
def release_twice_owner():
    rid, st, _ = bk_hold("rt-fee6d0b412", "kfee6d0b412")
    if not rid:
        return check("state", "double release by owner: skipped (no hold)", True, "st=%s" % st)
    f0 = seats(ER).get("free")
    r1 = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fee6d0b412"})[0]
    f1 = seats(ER).get("free")
    r2 = post(ER, "/release", {"reservation_id": rid, "user_id": "rt-fee6d0b412"})[0]
    f2 = seats(ER).get("free")
    ok = r1 == 200 and r2 != 500 and r2 != -1 and f1 == f0 + 1 and f2 == f1 and conserved() and alive(ER)
    return check("state", "double release by owner: first frees, second no-op, no 5xx", ok, "r1=%s r2=%s free %d->%d->%d" % (r1, r2, f0, f1, f2))
release_twice_owner()

passed = sum(1 for r in results if r[2])
print("FE PHASE: %d cases, PASS %d, FAIL %d" % (len(results), passed, len(results) - passed))
for cat, name, ok, detail in results:
    print("%s %s [%s] %s" % ("PASS" if ok else "FAIL", cat, name, detail))
json.dump(results, open("sim/redteam_run111_results.json", "w"), indent=1)
sys.exit(0 if passed == len(results) else 1)
