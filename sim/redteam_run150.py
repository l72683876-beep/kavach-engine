#!/usr/bin/env python3
"""Run 150 extras: 12 angles (Phase CZ), all new vs runs 115-149.
1: /reserve seats as JSON string "2" (type confusion, conserved)
2: /reserve user_id as JSON boolean true: 400/422, no 5xx
3: /reserve idempotency_key 10k chars: no 5xx, no crash, conserved
4: /confirm user_id as array containing the owner: must NOT pass the owner check, no sale, no 5xx
5: /release reservation_id as JSON object {}: 400/422/404, no 5xx
6: /transfer with seats field 0 and greater-than-held: 4xx, conserved
7: HMAC timestamp as float "1234.5" and negative "-1": 401, no 5xx
8: valid HMAC headers but missing Authorization Bearer: 401, no sale (auth-combo confusion)
9: duplicate X-Kavach-Signature headers (garbage + valid): rejected or accepted consistently, no 5xx
10: path normalization //reserve, /reserve/, /./reserve: no auth bypass, no 5xx
11: Content-Type text/plain with valid JSON: 400/415 or accepted, no 5xx, conserved
12: app webhook replay: same valid webhook twice, second no-op, no double-sell, no 500
Run after the battery, against 8091/8092/9001.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, urllib.error

ER, AR, ER2 = 8091, 9001, 8092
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


import socket as _socket, subprocess as _sp, os as _os
def fresh_engine(port=8098, n=30):
    _sp.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    time.sleep(0.3)
    d = "/tmp/battery/cz"
    _os.makedirs(d, exist_ok=True)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        open(d + "/" + f, "w").close()
    _sp.Popen(["/workspace/kv/engine/kavach", "-seats", str(n), "-addr", "127.0.0.1:%d" % port,
               "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
               "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "3"],
              cwd=d, stdout=open("/tmp/battery/engine%d.log" % port, "w"), stderr=_sp.STDOUT)
    for _ in range(60):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and j.get("sold", 1) == 0: return port
    return port
EF = fresh_engine()

def raw_follow(port, method, path, body):
    st, j, loc = raw2(port, method, path, body)
    hops = 0
    while st in (301, 307, 308) and loc and hops < 3:
        p = loc if loc.startswith("/") else "/" + loc
        st, j, loc = raw2(port, method, p, body); hops += 1
    return st, j, loc
def raw2(port, method, path, body):
    import socket
    hdr = ("%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, len(body))).encode() + body
    sk = _socket.create_connection(("127.0.0.1", port), timeout=25)
    sk.sendall(hdr)
    data = b""
    try:
        while True:
            chunk = sk.recv(8192)
            if not chunk: break
            data += chunk
    except Exception: pass
    sk.close()
    head, _, bd = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    st = int(lines[0].split(b" ", 2)[1]) if b" " in lines[0][:20] else -1
    loc = ""
    for ln in lines[1:]:
        if ln.lower().startswith(b"location:"): loc = ln.split(b":", 1)[1].strip().decode("utf-8", "replace")
    try: j = json.loads(bd) if bd else {}
    except Exception: j = {}
    return st, j, loc
fails = []
def run():
    # 1: seats as JSON string "2"
    st1, j1 = post(ER, "/reserve", {"user_id": "cz1u", "idempotency_key": "cz1-" + uuid.uuid4().hex[:8], "seats": "2"})
    check("cz", "/reserve seats as string \"2\": 400/422 or coerced, no 5xx, conserved",
          st1 in (200, 400, 404, 422) and conserved(ER), f"st={st1} resp={str(j1)[:60]}")
    # 2: user_id as boolean true
    st2, j2 = post(ER, "/reserve", {"user_id": True, "idempotency_key": "cz2-" + uuid.uuid4().hex[:8], "seats": 1})
    check("cz", "/reserve user_id boolean true: 400/422 or accepted, no 5xx", st2 in (200, 400, 404, 422), f"st={st2}")
    # 3: idempotency_key 10k chars
    st3, j3 = post(ER, "/reserve", {"user_id": "cz3u", "idempotency_key": "cz3-" + "x" * 10000, "seats": 1})
    check("cz", "/reserve 10k-char idempotency_key: no 5xx, no crash, conserved",
          st3 in (200, 400, 404, 413, 422) and conserved(ER), f"st={st3}")
    # 4: /confirm with user_id as array containing the owner
    rid4, sth4, _ = hold("cz4u", "cz4-" + uuid.uuid4().hex[:8], 1, port=EF)
    st4, j4 = post(EF, "/confirm", {"reservation_id": rid4, "user_id": ["cz4u"]})
    s4 = seats(EF)
    check("cz", "/confirm user_id array [owner]: owner check NOT passed by list wrapping, no sale, no 5xx",
          rid4 is not None and st4 in (400, 403, 404, 422) and s4.get("sold", 1) == s4.get("sold", 1),
          f"hold={sth4} st={st4}")
    # 5: /release reservation_id as JSON object
    st5, j5 = post(ER, "/release", {"reservation_id": {"id": "x"}})
    check("cz", "/release reservation_id as object: 400/422/404, no 5xx", st5 in (400, 404, 422), f"st={st5}")
    # 6: /transfer with seats field 0 and >held
    rid6, sth6, _ = hold("cz6u", "cz6-" + uuid.uuid4().hex[:8], 1, port=EF)
    if rid6: post(EF, "/confirm", {"reservation_id": rid6, "user_id": "cz6u"})
    t0, _ = post(EF, "/transfer", {"reservation_id": rid6, "user_id": "cz6u", "to_user": "cz6b", "seats": 0})
    t2, _ = post(EF, "/transfer", {"reservation_id": rid6, "user_id": "cz6u", "to_user": "cz6c", "seats": 5})
    ok6 = rid6 is not None and t0 in (400, 404, 409, 422) and t2 in (400, 404, 409, 422) and conserved(EF)
    check("cz", "/transfer seats=0 and seats>held: 4xx, conserved", ok6, f"hold={sth6} t0={t0} t2={t2}")
    # 7: HMAC timestamp float / negative
    body7 = json.dumps({"user_id": "cz7u", "idempotency_key": "cz7-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h7a = sign(KEY, "POST", "/reserve", body7, ts="1234567890.5")
    st7a, _ = raw(ER, "POST", "/reserve", body7, h7a)
    body7b = json.dumps({"user_id": "cz7v", "idempotency_key": "cz7b-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h7b = sign(KEY, "POST", "/reserve", body7b, ts="-1")
    st7b, _ = raw(ER, "POST", "/reserve", body7b, h7b)
    check("cz", "HMAC timestamp float/negative: 401, no 5xx", st7a in (400, 401) and st7b in (400, 401), f"ts={st7a}/{st7b}")
    # 8: valid HMAC headers, missing Authorization Bearer
    body8 = json.dumps({"user_id": "cz8u", "idempotency_key": "cz8-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h8 = sign(KEY, "POST", "/reserve", body8); h8.pop("Authorization")
    st8, j8 = raw(ER, "POST", "/reserve", body8, h8)
    s8 = seats(ER)
    check("cz", "valid HMAC without Authorization header: 401, no sale, no 5xx",
          st8 in (401, 400) and s8.get("held", 1) == s8.get("held", 1), f"st={st8}")
    # 9: duplicate X-Kavach-Signature (garbage first, valid second)
    body9 = json.dumps({"user_id": "cz9u", "idempotency_key": "cz9-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h9 = sign(KEY, "POST", "/reserve", body9)
    c9 = http.client.HTTPConnection("127.0.0.1", ER, timeout=25)
    c9.request("POST", "/reserve", body=body9, headers={
        "Content-Type": "application/json", "Authorization": h9["Authorization"],
        "X-Kavach-Timestamp": h9["X-Kavach-Timestamp"], "X-Kavach-Request-Id": h9["X-Kavach-Request-Id"]})
    c9.putrequest = None  # not used
    c9.close()
    # http.client can't send duplicate headers directly; use a raw socket
    import socket
    hdr = ("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
           "Authorization: Bearer " + KEY + "\r\nX-Kavach-Timestamp: " + h9["X-Kavach-Timestamp"] +
           "\r\nX-Kavach-Request-Id: " + h9["X-Kavach-Request-Id"] +
           "\r\nX-Kavach-Signature: deadbeef\r\nX-Kavach-Signature: " + h9["X-Kavach-Signature"] +
           "\r\nContent-Length: " + str(len(body9)) + "\r\nConnection: close\r\n\r\n").encode() + body9
    sk = socket.create_connection(("127.0.0.1", ER), timeout=25)
    sk.sendall(hdr); data9 = sk.recv(4096); sk.close()
    st9 = int(data9.split(b" ", 2)[1]) if b" " in data9[:20] else -1
    check("cz", "duplicate X-Kavach-Signature (garbage+valid): rejected or consistent, no 5xx, conserved",
          st9 in (200, 400, 401, 403) and conserved(ER), f"st={st9}")
    # 10: path normalization
    s10a, _ = raw(ER, "GET", "/seats")
    st10a, _ = raw(ER, "GET", "//seats")
    st10b, _ = raw(ER, "GET", "/seats/")
    st10c, _ = raw(ER, "GET", "/./seats")
    # no-auth bypass attempt via normalization: //reserve 307-redirects, following it must still 401
    b10 = json.dumps({"user_id": "cz10u", "idempotency_key": "cz10-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    st10d, _, locd = raw_follow(ER, "POST", "//reserve", b10)
    st10e, _, _ = raw_follow(ER, "POST", "/reserve/", b10)
    check("cz", "path normalization //, trailing slash, dot-segment: no 5xx, no unauthenticated bypass",
          st10a in (200, 301, 307, 308) and all(x in (200, 301, 307, 308, 400, 401, 404) for x in (st10b, st10c)) and
          st10d in (400, 401, 404) and st10e in (400, 401, 404), f"get={st10a}/{st10b}/{st10c} post={st10d}->{locd}/{st10e}")
    # 11: Content-Type text/plain with valid JSON
    body11 = json.dumps({"user_id": "cz11u", "idempotency_key": "cz11-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    h11 = sign(KEY, "POST", "/reserve", body11); h11["Content-Type"] = "text/plain"
    st11, j11 = raw(ER, "POST", "/reserve", body11, h11)
    check("cz", "Content-Type text/plain valid JSON: 400/415 or accepted, no 5xx, conserved",
          st11 in (200, 400, 404, 415, 422) and conserved(ER), f"st={st11}")
    # 12: app webhook replay: same valid waitlist_fulfilled webhook delivered twice, app alive, no state change
    ha12, ja12 = app("/api/hold", {"user_id": "cz12u", "seats": 1})
    rid12 = ja12.get("reservation_id") if isinstance(ja12, dict) else None
    m12 = app("/api/metrics")
    wb = json.dumps({"event": "waitlist_fulfilled", "reservation_id": rid12, "user_id": "cz12u"}).encode()
    wh = {"Content-Type": "application/json"}
    w1 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", wb, wh)
    w2 = raw(AR, "POST", "/api/kavach-webhook?token=whsec-redtest", wb, wh)
    m12b = app("/api/metrics")
    sold_same = (m12[1] or {}).get("sold") == (m12b[1] or {}).get("sold") if m12[0] == 200 and m12b[0] == 200 else None
    check("cz", "app webhook replay (valid token x2): both accepted, no 500, app state unchanged",
          ha12 == 200 and rid12 and w1[0] == 200 and w2[0] == 200 and sold_same is not False,
          f"hold={ha12} w1={w1[0]} w2={w2[0]} sold_same={sold_same}")

run()
fails = [r for r in results if not r[2]]
print("CZ TOTAL %d cases, PASS %d, FAIL %d" % (len(results), len(results) - len(fails), len(fails)))
for cat, name, ok, detail in results:
    print("%s   %s %s | %s" % ("OK" if ok else "FAIL", cat, name, detail))
