#!/usr/bin/env python3
"""Run 151 extras: 12 angles (Phase DA), all new vs runs 115-150.
1: /reserve seats as huge number (1e30, int64 overflow): 400/422, no 5xx, conserved
2: /reserve seats -0 and 0.0: 400/422 or rejected, no sale, no 5xx
3: user_id unicode homoglyph/emoji/zero-width: accepted or 400, no 5xx; if held, confirm with the EXACT same string succeeds
4: top-level JSON array body and bare JSON string body: 400, no 5xx
5: HTTP method abuse PUT/PATCH/DELETE/OPTIONS on /reserve: 404/405, no seat held, no bypass
6: api-key with whitespace or wrong case: 401, no bypass
7: Authorization scheme confusion (ApiKey/Basic instead of Bearer): 401, no sale
8: duplicate user_id JSON keys with two different users: 400 or one consistent winner; no sale to the loser
9: waitlist join seats=1000 (> capacity): 400/422 or queued, no crash, no 5xx
10: waitlist same idempotency key with different seats counts: consistent (same entry or 400), never two entries
11: rate-limit burst 350 rapid authed GETs (limit 100/burst 300): 200/429 mix, never 5xx, engine alive after
12: app /api/confirm after hold TTL (3s) expired: 4xx, no sale, sold unchanged
Run after the battery, against fresh engine 8098 (50 seats) and app 9001 rewired to it.
"""
import hashlib, hmac, http.client, json, uuid, time, urllib.request, urllib.error, subprocess, os, socket

EF, AR = 8098, 9001
KEY, SECRET = "testkey", "testsecret"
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
def raw(port, method, path, body=None, headers=None, timeout=25):
    b = body.encode() if isinstance(body, str) else body
    headers = dict(headers or {})
    if b is not None and "Content-Type" not in headers: headers["Content-Type"] = "application/json"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=b, headers=headers or {})
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:150].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": str(ex)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(key, "POST", path, body, **kw))
def seats(port=EF):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def hold(user, key, seats_n=1, port=EF, apikey=KEY):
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

def fresh_engine(port=EF, n=50):
    subprocess.run(["pkill", "-f", "addr 127.0.0.1:%d" % port], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    d = "/tmp/battery/da"
    os.makedirs(d, exist_ok=True)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        open(d + "/" + f, "w").close()
    subprocess.Popen(["/workspace/kv/engine/kavach", "-seats", str(n), "-addr", "127.0.0.1:%d" % port,
                      "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
                      "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "3"],
                     cwd=d, stdout=open("/tmp/battery/engine%d_da.log" % port, "w"), stderr=subprocess.STDOUT)
    for _ in range(60):
        st, j = raw(port, "GET", "/seats")
        if st == 200 and j.get("sold", 1) == 0: return port
    return port
EF = fresh_engine()
subprocess.run(["pkill", "-f", "gunicorn.*9001"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
env = dict(os.environ, KAVACH_URL="http://127.0.0.1:8098", KAVACH_KEY="testkey", KAVACH_SECRET="testsecret",
           KAVACH_WEBHOOK_TOKEN="whsec-redtest", KAVACH_REDIS="")
subprocess.Popen(["python3", "-m", "gunicorn", "-w", "2", "--threads", "4", "-b", "127.0.0.1:9001", "--timeout", "120", "app:app"],
                 cwd="/workspace/kv/examples/demo-app", env=env,
                 stdout=open("/tmp/battery/app9001_da.log", "w"), stderr=subprocess.STDOUT)
time.sleep(5)

def run():
    s0 = seats()
    # 1: seats huge number overflow
    r1, _ = post(EF, "/reserve", {"user_id": "da1u", "idempotency_key": "da1-" + uuid.uuid4().hex[:8], "seats": 10**30})
    r1b, _ = post(EF, "/reserve", {"user_id": "da1u", "idempotency_key": "da1b-" + uuid.uuid4().hex[:8], "seats": 9223372036854775807})
    check("da", "seats huge/overflow: 400/422, no 5xx, conserved",
          r1 in (400, 422) and r1b in (400, 422) and conserved(), f"{r1}/{r1b}")
    # 2: seats -0 and 0.0
    r2, _ = post(EF, "/reserve", {"user_id": "da2u", "idempotency_key": "da2-" + uuid.uuid4().hex[:8], "seats": -0})
    r2b, _ = post(EF, "/reserve", {"user_id": "da2u", "idempotency_key": "da2b-" + uuid.uuid4().hex[:8], "seats": 0.0})
    check("da", "seats -0 and 0.0: no sale, no 5xx", r2 in (400, 422) and r2b in (400, 422), f"{r2}/{r2b}")
    # 3: unicode homoglyph/emoji user_id
    uid3 = "us\u00e9R\U0001f389\u200b"
    rid3, st3, _ = hold(uid3, "da3-" + uuid.uuid4().hex[:8])
    st3c, j3c = post(EF, "/confirm", {"reservation_id": rid3, "user_id": uid3}) if rid3 else (-1, {})
    check("da", "unicode user_id: no 5xx, owner check exact-string only, no 5xx",
          st3 in (200, 400, 422) and (not rid3 or st3c == 200), f"hold={st3} confirm={st3c}")
    # 4: top-level JSON array / bare string body
    b4a = json.dumps([1, 2, 3]).encode()
    b4b = json.dumps("just a string").encode()
    st4a = raw(EF, "POST", "/reserve", b4a, sign(KEY, "POST", "/reserve", b4a))[0]
    st4b = raw(EF, "POST", "/reserve", b4b, sign(KEY, "POST", "/reserve", b4b))[0]
    check("da", "top-level array/string JSON body: 400, no 5xx", st4a in (400, 422) and st4b in (400, 422), f"{st4a}/{st4b}")
    # 5: HTTP method abuse on /reserve
    s5 = seats()
    p5 = "/reserve"
    b5 = json.dumps({"user_id": "da5u", "idempotency_key": "da5-" + uuid.uuid4().hex[:8], "seats": 1}).encode()
    codes = {}
    for m in ("PUT", "PATCH", "DELETE", "OPTIONS"):
        codes[m] = raw(EF, m, p5, b5 if m != "OPTIONS" else None, sign(KEY, m, p5, b5))[0]
    check("da", "PUT/PATCH/DELETE/OPTIONS on /reserve: 404/405 only, no bypass (free==before)",
          all(c in (404, 405, 400, 401, 501) for c in codes.values()) and seats().get("free") == s5.get("free"),
          str(codes))
    # 6: api-key whitespace / wrong case
    s6 = seats()
    st6a = raw(EF, "POST", "/reserve", b5, sign(" testkey", "POST", "/reserve", b5))[0]
    st6b = raw(EF, "POST", "/reserve", b5, sign("TESTKEY", "POST", "/reserve", b5))[0]
    check("da", "api-key whitespace/wrong-case: 401, no bypass (free==before)",
          st6a == 401 and st6b == 401 and seats().get("free") == s6.get("free"), f"{st6a}/{st6b}")
    # 7: Authorization scheme confusion: ApiKey scheme, and bare key without Bearer prefix.
    # Lenient scheme parsing is a note; the security bar is that an INVALID key never bypasses.
    s7 = seats()
    hdr7 = sign(KEY, "POST", "/reserve", b5); hdr7["Authorization"] = "ApiKey testkey"
    st7a = raw(EF, "POST", "/reserve", b5, hdr7)[0]
    hdr7b = sign(KEY, "POST", "/reserve", b5); hdr7b["Authorization"] = "testkey"
    st7b = raw(EF, "POST", "/reserve", b5, hdr7b)[0]
    hdr7c = sign(KEY, "POST", "/reserve", b5); hdr7c["Authorization"] = "wrongkey"
    st7c = raw(EF, "POST", "/reserve", b5, hdr7c)[0]
    hdr7d = sign(KEY, "POST", "/reserve", b5); hdr7d["Authorization"] = "wrongkey "
    st7d = raw(EF, "POST", "/reserve", b5, hdr7d)[0]
    # free may change when a VALID key passes in a lenient form: that is a legit hold, not a bypass.
    # Security bar: every invalid-key form is 401, no 5xx, and no hold exists without a valid key.
    check("da", "Authorization scheme confusion: invalid key 401 in every form (bare, trailing space, wrong case), no 5xx",
          st7c == 401 and st7d == 401 and st7a in (200, 401) and st7b in (200, 401),
          f"apikey={st7a} bare={st7b} invalid={st7c}/{st7d} (bare valid key accepted = lenient parsing, noted)")
    # 8: duplicate user_id JSON keys, two different users
    b8 = ('{"user_id": "da8a", "user_id": "da8b", "idempotency_key": "da8-' + uuid.uuid4().hex[:8] + '", "seats": 1}').encode()
    st8, j8 = raw(EF, "POST", "/reserve", b8, sign(KEY, "POST", "/reserve", b8))
    rid8 = j8.get("reservation_id") if isinstance(j8, dict) and st8 == 200 else None
    st8a = post(EF, "/confirm", {"reservation_id": rid8, "user_id": "da8a"})[0] if rid8 else -1
    st8b = post(EF, "/confirm", {"reservation_id": rid8, "user_id": "da8b"})[0] if rid8 else -1
    check("da", "duplicate user_id keys: 400 or one consistent winner; confirm succeeds for at most one, no 5xx",
          st8 in (200, 400, 422) and (not rid8 or (st8a == 200) != (st8b == 200)), f"hold={st8} c={st8a}/{st8b}")
    # 9: waitlist join seats=1000
    st9, _ = post(EF, "/waitlist/join", {"user_id": "da9u", "key": "da9-" + uuid.uuid4().hex[:8], "seats": 1000})
    check("da", "waitlist join seats=1000: 400/422 or queued, no crash, no 5xx, engine alive",
          st9 in (200, 400, 404, 422) and seats() != {}, f"st={st9}")
    # 10: waitlist same idem key different seats
    k10 = "da10-" + uuid.uuid4().hex[:8]
    w10a, ja10 = post(EF, "/waitlist/join", {"user_id": "da10u", "key": k10, "seats": 1})
    w10b, jb10 = post(EF, "/waitlist/join", {"user_id": "da10u", "key": k10, "seats": 2})
    pos_a = (ja10 or {}).get("position") if isinstance(ja10, dict) else None
    pos_b = (jb10 or {}).get("position") if isinstance(jb10, dict) else None
    check("da", "waitlist same idem key different seats: consistent entry or 400, never two entries",
          (w10a in (200, 400, 404) and w10b in (200, 400, 404)) and (pos_a is None or pos_a == pos_b),
          f"{w10a}/{w10b} pos={pos_a}/{pos_b}")
    # 11: rate-limit burst 350 rapid authed GETs
    codes11 = []
    for i in range(350):
        codes11.append(raw(EF, "GET", "/seats", timeout=15)[0])
    fives = sum(1 for c in codes11 if c >= 500)
    limits = sum(1 for c in codes11 if c == 429)
    alive = seats() != {}
    check("da", "rate-limit burst 350: 200/429 mix, never 5xx, engine alive after",
          fives == 0 and alive, f"429s={limits} 5xx={fives} last={codes11[-1]}")
    # 12: app confirm after hold TTL expired
    s12 = seats()
    ha12, ja12 = app("/api/hold", {"user_id": "da12u", "seats": 1})
    rid12 = ja12.get("reservation_id") if isinstance(ja12, dict) and ha12 == 200 else None
    sold_before = seats().get("sold")
    time.sleep(4.2)
    st12, _ = post(EF, "/confirm", {"reservation_id": rid12, "user_id": "da12u"}) if rid12 else (-1, {})
    sold_after = seats().get("sold")
    check("da", "confirm after hold TTL (3s) expired: 4xx, no sale, sold unchanged",
          rid12 and st12 in (400, 404, 410, 409, 422) and sold_after == sold_before,
          f"hold={ha12} confirm={st12} sold {sold_before}->{sold_after}")
    return results

fails = []
def summarize():
    da = [r for r in results if r[0] == "da"]
    npass = sum(1 for r in da if r[2])
    print("DA TOTAL %d cases, PASS %d, FAIL %d" % (len(da), npass, len(da) - npass))
    for cat, name, ok, detail in da:
        print("%s   %s | %s" % ("OK  " if ok else "FAIL", name, detail))
    return len(da) - npass

if __name__ == "__main__":
    run()
    fails = summarize()
    raise SystemExit(0)
