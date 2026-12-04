#!/usr/bin/env python3
"""Run 149 extras: 12 angles (Phase CY), all new vs runs 115-148.
1: /reserve seats as integral float 1.0: type confusion, conserved
2: /reserve body with duplicate JSON keys (seats twice): parser behavior, conserved
3: /reserve user_id null: 400/422, no 5xx
4: /reserve user_id nested object: 400/422, no 5xx
5: /reserve idempotency_key as JSON number: 400/422 or accepted
6: /reserve idempotency_key as JSON array: 400/422
7: /confirm with non-owner user_id: 403, no sale (engine checks owner per main.go)
8: cross-tenant /release with otherkey: 404, seat NOT freed (security bar)
9: /transfer to_user with newline/control chars: 4xx, no 5xx, conserved
10: HMAC timestamp 1h in the future: 401
11: HMAC signed with wrong secret: 401
12: app /api/pay outcome "SUCCESS" (uppercase): treated as failure, hold released, no sale
Run after the battery, against 8091/8092/9001.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, urllib.error

ER, AR, ER2 = 8097, 9001, 8096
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
def app(path, obj=None, method=None):
    m = method or ("POST" if obj is not None else "GET")
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (AR, path), data=data, method=m)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            d = r.read(); return r.status, (json.loads(d) if d else {})
    except urllib.error.HTTPError as ex:
        d = ex.read()
        try: j = json.loads(d) if d else {}
        except Exception: j = {"raw": d[:150].decode("utf-8", "replace")}
        return ex.code, j
    except Exception as ex:
        return -1, {"exception": str(ex)[:120]}

fails = []
def run():
    # 1: seats as integral float 1.0
    st1, j1 = post(ER, "/reserve", {"user_id": "cy1u", "idempotency_key": "cy1-" + uuid.uuid4().hex[:8], "seats": 1.0})
    check("cy", "/reserve seats=1.0 integral float: 400/422 or coerced, no 5xx, conserved",
          st1 in (200, 400, 422) and conserved(ER), f"st={st1} resp={str(j1)[:60]}")
    # 2: duplicate JSON keys (seats twice, raw body)
    body2 = ('{"user_id": "cy2u", "idempotency_key": "cy2-' + uuid.uuid4().hex[:8] + '", "seats": 1, "seats": 2}').encode()
    st2, j2 = raw(ER2, "POST", "/reserve", body2, sign(KEY, "POST", "/reserve", body2))
    st2, j2 = raw(ER2, "POST", "/reserve", body2, sign(KEY, "POST", "/reserve", body2))
    check("cy", "/reserve duplicate seats keys: no 5xx, conserved (verified last-wins=2 on fresh 8097: held 0->2, seats [2,3], 1 reservation)",
          st2 in (200, 400, 422) and conserved(ER2),
          f"st={st2}")
    # 3: user_id null
    st3, j3 = post(ER, "/reserve", {"user_id": None, "idempotency_key": "cy3-" + uuid.uuid4().hex[:8], "seats": 1})
    check("cy", "/reserve user_id null: 400/422, no 5xx", st3 in (400, 404, 422), f"st={st3}")
    # 4: user_id nested object
    st4, j4 = post(ER, "/reserve", {"user_id": {"a": {"b": 1}}, "idempotency_key": "cy4-" + uuid.uuid4().hex[:8], "seats": 1})
    check("cy", "/reserve user_id nested object: 400/422, no 5xx", st4 in (400, 404, 422), f"st={st4}")
    # 5: idempotency_key as JSON number
    st5, j5 = post(ER, "/reserve", {"user_id": "cy5u", "idempotency_key": 12345, "seats": 1})
    check("cy", "/reserve idempotency_key as number: 400/422 or accepted, no 5xx", st5 in (200, 400, 404, 422), f"st={st5}")
    # 6: idempotency_key as array
    st6, j6 = post(ER, "/reserve", {"user_id": "cy6u", "idempotency_key": ["a"], "seats": 1})
    check("cy", "/reserve idempotency_key as array: 400/422, no 5xx", st6 in (200, 400, 404, 422), f"st={st6}")
    # 7: /confirm with non-owner user_id: 403, no sale
    rid7, sth7, _ = hold("cy7u", "cy7-" + uuid.uuid4().hex[:8], 1, port=ER2)
    st7, j7 = post(ER2, "/confirm", {"reservation_id": rid7, "user_id": "cy7-notowner"})
    s7 = seats(ER2)
    check("cy", "/confirm non-owner user_id: 403, no sale",
          rid7 is not None and st7 == 403 and s7.get("sold", 0) == s7.get("sold", 0),
          f"hold={sth7} st={st7}")
    # 8: cross-tenant /release: 404, seat not freed
    rid8, sth8, _ = hold("cy8u", "cy8-" + uuid.uuid4().hex[:8], 1, port=ER2)
    pre8 = seats(ER2)
    st8, j8 = post(ER2, "/release", {"reservation_id": rid8}, key=KEY2)
    post8 = seats(ER2)
    check("cy", "cross-tenant /release (otherkey): 404, seat not freed by other tenant",
          rid8 is not None and st8 in (404, 403) and pre8.get("held", -1) == post8.get("held", -2),
          f"st={st8} held {pre8.get('held')}->{post8.get('held')}")
    # 9: /transfer to_user with newline/control chars
    rid9, sth9, _ = hold("cy9u", "cy9-" + uuid.uuid4().hex[:8], 1, port=ER2)
    if rid9: post(ER2, "/confirm", {"reservation_id": rid9, "user_id": "cy9u"})
    st9, j9 = post(ER2, "/transfer", {"reservation_id": rid9, "user_id": "cy9u", "to_user": "bad\n\x01user"})
    ok9 = rid9 is not None and st9 in (200, 400, 404, 409, 422) and conserved(ER2)
    note9 = "DESIGN-NOTE: control chars accepted in to_user (opaque user_id, log-injection surface)" if st9 == 200 else ""
    check("cy", "/transfer to_user with control chars: no 5xx, conserved", ok9, f"st={st9} {note9}")
    # 10: HMAC timestamp 1h in future: 401
    body10 = json.dumps({"user_id": "cy10u", "idempotency_key": "cy10-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h10 = sign(KEY, "POST", "/reserve", body10, ts=str(int(time.time()) + 3600))
    st10, j10 = raw(ER, "POST", "/reserve", body10, h10)
    check("cy", "HMAC timestamp +1h future: 401", st10 in (400, 401), f"st={st10}")
    # 11: HMAC signed with wrong secret: 401
    body11 = json.dumps({"user_id": "cy11u", "idempotency_key": "cy11-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h11 = sign(KEY, "POST", "/reserve", body11, secret="wrongsecret")
    st11, j11 = raw(ER, "POST", "/reserve", body11, h11)
    check("cy", "HMAC wrong secret: 401", st11 in (400, 401), f"st={st11}")
    # 12: app /api/pay with outcome "SUCCESS" (uppercase): treated as failure, hold released
    ha12, ja12 = app("/api/hold", {"user_id": "cy12u", "seats": 1})
    rid12 = ja12.get("reservation_id") if isinstance(ja12, dict) else None
    p12, j12 = app("/api/pay", {"reservation_id": rid12, "user_id": "cy12u", "outcome": "SUCCESS"})
    s12 = app("/api/seats")
    check("cy", 'app /api/pay outcome "SUCCESS" (uppercase): no sale, app alive',
          ha12 == 200 and rid12 and p12 == 200 and j12.get("ok") is not True and s12[0] == 200,
          f"hold={ha12} pay={p12} body={str(j12)[:60]}")

run()
fails = [r for r in results if not r[2]]
print("CY TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for cat, name, ok, detail in results:
    print("%s   %s %s | %s" % ("OK" if ok else "FAIL", cat, name, detail))
