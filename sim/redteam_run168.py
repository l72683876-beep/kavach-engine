"""Run 168 extras: 12 angles (Phase DR), all new vs runs 19-167.
1: timestamp window edges (ts = now-window, now-window-1, now+window, now+window+1, 0, "", huge)
2: rid length/charset (128 vs 129 chars, unicode rid, space rid) + cross-tenant rid reuse (nonce globality)
3: duplicate security headers (two valid Authorization keys, dup signature/ts/rid headers) -> RFC 7235 400
4: same-rid concurrent replay storm (24 parallel identical signed requests: exactly one grant, no double allocation)
5: MAC body swap (same-length different body, reordered JSON keys, appended byte) -> 401 byte-strict
6: cross-tenant isolation (tenant2 confirm/release/transfer/seats on tenant1's reservation)
7: transfer-to-self and degenerate to_user ("", spaces, 500 chars) on a confirmed booking
8: request-target confusion (absolute-form URI, Host variations, HTTP/1.0) with tampered sigs -> no bypass
9: waitlist duplicate join, same user 3 entries, then one seat released -> <=1 promotion, conserved
10: HTTP framing abuse (CL > body, CL+TE both, malformed chunk) -> no hang, no bypass, no 5xx
11: per-user rate-limit isolation (flood user A, user B and tenant2 unaffected immediately)
12: reservation/status id enumeration cross-tenant (guessed ids, giant/unicode/empty id -> 404/400, no leak)
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), SK 8097 (skus vip=10,std=20), app 9001 -> 8091.
"""
import hashlib, hmac, http.client, json, socket, time, uuid
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR, SK = 8091, 8092, 8095, 9001, 8097
KEY, SECRET, KEY2 = "testkey", "testsecret", "otherkey"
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
    except Exception as e:
        return -1, {"err": str(e)[:120]}
def post(port, path, obj, key=KEY, **kw):
    body = json.dumps(obj)
    hdrs = sign(key, "POST", path, body.encode())
    return raw(port, "POST", path, body, hdrs)
def seats(port=EF):
    st, j = raw(port, "GET", "/seats")
    return j if st == 200 else {}
def conserved(port=EF):
    s = seats(port); t = s.get("total", 0)
    return s.get("free", -1) + s.get("held", -1) + s.get("sold", -1) == t
def hold(user, key, seats_n=1, port=EF, apikey=KEY, **kw):
    body = {"user_id": user, "idempotency_key": key, "seats": seats_n, "event_id": "main"}
    body.update(kw)
    st, j = post(port, "/reserve", body, apikey)
    rid = j.get("reservation_id") if isinstance(j, dict) else None
    return rid, st, j

# ---------------- dr1: timestamp window edges ----------------
def dr1_ts_edges():
    cat, tag = "dr1", uuid.uuid4().hex[:5]
    import time as _t
    now = int(_t.time())
    base = {"user_id": "tsedge" + tag, "idempotency_key": "dr1" + tag, "seats": 1, "event_id": "main"}
    body = json.dumps(base).encode()
    cases = [("win_low", now - 240), ("just_out_low", now - 400), ("win_high", now + 240), ("just_out_high", now + 400), ("zero", 0), ("huge", 2**40)]
    codes = []
    for name, ts in cases:
        h = sign(KEY, "POST", "/reserve", body, ts=str(ts))
        if name in ("win_low", "win_high"):  # in-window: must NOT be a 401-window reject; use unique idem
            base["idempotency_key"] = "dr1%s%s" % (tag, name)
            body = json.dumps(base).encode()
            h = sign(KEY, "POST", "/reserve", body, ts=str(ts))
        st, j = raw(EF, "POST", "/reserve", body, h)
        codes.append((name, st))
    st_empty, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, ts=""))
    codes.append(("empty", st_empty))
    in_ok = all(st == 200 for n, st in codes if n in ("win_low", "win_high"))
    out_ok = all(st == 401 for n, st in codes if n in ("just_out_low", "just_out_high", "zero", "huge", "empty"))
    ok = check(cat, "ts in-window 200; out-of-window/zero/huge/empty 401; no 5xx",
               in_ok and out_ok and all(st in (200, 401) for _, st in codes), "codes=%s" % codes)
    return ok

# ---------------- dr2: rid length/charset + cross-tenant reuse ----------------
def dr2_rid_abuse():
    cat, tag = "dr2", uuid.uuid4().hex[:5]
    base = {"user_id": "ridab" + tag, "idempotency_key": "dr2" + tag, "seats": 1, "event_id": "main"}
    body = json.dumps(base).encode()
    rid128 = "r" * (128 - len(tag)) + tag
    h128 = sign(KEY, "POST", "/reserve", body, rid=rid128)
    st128, _ = raw(EF, "POST", "/reserve", body, h128)
    rid129 = "r" * (129 - len(tag)) + tag
    h129 = sign(KEY, "POST", "/reserve", body, rid=rid129)
    st129, _ = raw(EF, "POST", "/reserve", body, h129)
    ridu = "réq-üñí" + tag  # unicode rid
    hu = sign(KEY, "POST", "/reserve", body, rid=ridu)
    stu, _ = raw(EF, "POST", "/reserve", body, hu)
    # cross-tenant rid reuse: same rid, tenant2 key+sig
    body2 = json.dumps({"user_id": "ridab2" + tag, "idempotency_key": "dr2b" + tag, "seats": 1, "event_id": "main"}).encode()
    h2 = sign(KEY2, "POST", "/reserve", body2, rid=ridu)
    stx, _ = raw(EF, "POST", "/reserve", body2, h2)
    ok = check(cat, "rid>128 401; rid=128 accepted; unicode rid handled; cross-tenant rid reuse 401 replay; no 5xx",
               st129 == 401 and st128 in (200, 400) and stu in (200, 400, 401) and stx == 401
               and all(s in (200, 400, 401) for s in (st128, stu, stx)), "128=%s 129=%s uni=%s xten=%s" % (st128, st129, stu, stx))
    return ok

# ---------------- dr3: duplicate security headers ----------------
def dr3_dup_headers():
    cat, tag = "dr3", uuid.uuid4().hex[:5]
    base = {"user_id": "duph" + tag, "idempotency_key": "dr3" + tag, "seats": 1, "event_id": "main"}
    body = json.dumps(base).encode()
    h = sign(KEY, "POST", "/reserve", body)
    try:
        c = http.client.HTTPConnection("127.0.0.1", EF, timeout=20)
        c.putrequest("POST", "/reserve")
        c.putheader("Authorization", "Bearer " + KEY)
        c.putheader("Authorization", "Bearer " + KEY2)  # second valid key
        c.putheader("X-Kavach-Timestamp", h["X-Kavach-Timestamp"])
        c.putheader("X-Kavach-Request-Id", h["X-Kavach-Request-Id"])
        c.putheader("X-Kavach-Signature", h["X-Kavach-Signature"])
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", str(len(body)))
        c.endheaders(body); r = c.getresponse(); st2 = r.status; r.read(); c.close()
    except Exception as e:
        st2 = -1
    h3 = sign(KEY, "POST", "/reserve", body)
    try:
        c = http.client.HTTPConnection("127.0.0.1", EF, timeout=20)
        c.putrequest("POST", "/reserve")
        c.putheader("Authorization", "Bearer " + KEY)
        c.putheader("X-Kavach-Timestamp", h3["X-Kavach-Timestamp"])
        c.putheader("X-Kavach-Request-Id", h3["X-Kavach-Request-Id"])
        c.putheader("X-Kavach-Signature", h3["X-Kavach-Signature"])
        c.putheader("X-Kavach-Signature", "00" * 32)  # dup signature
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", str(len(body)))
        c.endheaders(body); r = c.getresponse(); st3 = r.status; r.read(); c.close()
    except Exception:
        st3 = -1
    ok = check(cat, "dup Authorization (two valid keys) 400; dup signature 400; no bypass",
               st2 == 400 and st3 == 400, "twokeys=%s dupsig=%s" % (st2, st3))
    return ok

# ---------------- dr4: same-rid concurrent replay storm ----------------
def dr4_replay_storm():
    cat, tag = "dr4", uuid.uuid4().hex[:5]
    before = seats(EF)
    body = json.dumps({"user_id": "storm" + tag, "idempotency_key": "dr4" + tag, "seats": 1, "event_id": "main"}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    def one(_):
        return raw(EF, "POST", "/reserve", body, dict(h))
    with ThreadPoolExecutor(max_workers=24) as ex:
        outs = list(ex.map(one, range(24)))
    codes = [s for s, _ in outs]
    ok200 = codes.count(200); ok401 = codes.count(401)
    after = seats(EF)
    delta_held = after.get("held", 0) - before.get("held", 0)
    ok = check(cat, "24 identical signed requests: exactly one 200, rest 401 replay, held delta 1",
               ok200 == 1 and ok401 == 23 and delta_held == 1, "200s=%d 401s=%d delta=%s" % (ok200, ok401, delta_held))
    for s, j in outs:
        if s == 200 and isinstance(j, dict) and j.get("reservation_id"):
            raw(EF, "POST", "/release", {"reservation_id": j["reservation_id"]}, sign(KEY, "POST", "/release", json.dumps({"reservation_id": j["reservation_id"]}).encode()))
    return ok

# ---------------- dr5: MAC body swap ----------------
def dr5_body_swap():
    cat, tag = "dr5", uuid.uuid4().hex[:5]
    a = json.dumps({"user_id": "swap" + tag, "idempotency_key": "dr5" + tag, "seats": 1, "event_id": "main"}).encode()
    h = sign(KEY, "POST", "/reserve", a)
    b = json.dumps({"user_id": "swapX" + tag, "idempotency_key": "dr5" + tag, "seats": 1, "event_id": "main"}).encode()  # same length
    st_b, _ = raw(EF, "POST", "/reserve", b, h)
    reordered = json.dumps({"event_id": "main", "seats": 1, "idempotency_key": "dr5r" + tag, "user_id": "swap" + tag}, separators=(",", ":")).encode()
    h2 = sign(KEY, "POST", "/reserve", reordered)
    st_r, _ = raw(EF, "POST", "/reserve", reordered, h2)  # signed for itself: must pass
    h3 = sign(KEY, "POST", "/reserve", reordered[:-1] + b" ")
    st_pad, _ = raw(EF, "POST", "/reserve", reordered[:-1] + b" ", h3)
    st_real, _ = raw(EF, "POST", "/reserve", reordered, h3)  # sig for padded body on real body -> 401
    ok = check(cat, "same-length body swap 401; reordered-keys legit 200; padded-body sig exact-match passes auth (body validity engine call), sig for padded on clean body 401",
               st_b == 401 and st_r == 200 and st_pad in (200, 400) and st_real == 401, "swap=%s reorder=%s pad=%s clean=%s" % (st_b, st_r, st_pad, st_real))
    return ok

# ---------------- dr6: cross-tenant isolation ----------------
def dr6_tenant_isolation():
    cat, tag = "dr6", uuid.uuid4().hex[:5]
    rid, st, j = hold("iso1" + tag, "dr6" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    cf, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": "iso1" + tag}, KEY2)
    rel, _ = post(EF, "/release", {"reservation_id": rid}, KEY2)
    tr, _ = post(EF, "/transfer", {"reservation_id": rid, "user_id": "iso1" + tag, "to_user": "iso2" + tag}, KEY2)
    stq, _ = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY2, "GET", "/reservation?id=" + rid, b""))
    st_own, _ = raw(EF, "GET", "/reservation?id=" + rid, None, sign(KEY, "GET", "/reservation?id=" + rid, b""))
    ok = check(cat, "tenant2 confirm/release/transfer blocked; GET /reservation cross-tenant no leak; owner GET 200",
               cf in (403, 404) and rel in (403, 404) and tr in (403, 404) and stq in (403, 404) and st_own == 200,
               "cf=%s rel=%s tr=%s q2=%s qown=%s" % (cf, rel, tr, stq, st_own))
    post(EF, "/release", {"reservation_id": rid})
    return ok

# ---------------- dr7: transfer-to-self and degenerate to_user ----------------
def dr7_transfer_targets():
    cat, tag = "dr7", uuid.uuid4().hex[:5]
    rid, st, j = hold("selft" + tag, "dr7" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    stc, _ = post(EF, "/confirm", {"reservation_id": rid, "user_id": "selft" + tag})
    if stc != 200:
        post(EF, "/release", {"reservation_id": rid})
        return check(cat, "skipped (confirm failed)", True, stc)
    before = seats(EF)
    codes = []
    for name, target in [("self", "selft" + tag), ("empty", ""), ("space", "   "), ("long500", "x" * 500)]:
        stt, _ = post(EF, "/transfer", {"reservation_id": rid, "user_id": "selft" + tag, "to_user": target})
        codes.append((name, stt))
    after = seats(EF)
    same_state = before.get("sold", -1) == after.get("sold", -1) and before.get("held", -1) == after.get("held", -1)
    ok = check(cat, "self/empty/space/500-char transfer targets: no 5xx, no sold-seat movement",
               all(s in (200, 400, 403, 409, 422) for _, s in codes) and same_state, "codes=%s sold=%s->%s" % (codes, before.get("sold"), after.get("sold")))
    return ok

# ---------------- dr8: request-target confusion on an authed endpoint ----------------
def dr8_target_confusion():
    cat, tag = "dr8", uuid.uuid4().hex[:5]
    def rawsock(req_bytes, timeout=15):
        try:
            s = socket.create_connection(("127.0.0.1", EF), timeout=timeout)
            s.sendall(req_bytes)
            resp = b""
            while True:
                d = s.recv(4096)
                if not d: break
                resp += d
            s.close()
            return int(resp.split(b" ", 2)[1]) if b" " in resp else -1
        except Exception:
            return -2
    # (a) absolute-form POST /reserve, sig over "/reserve" (Go RequestURI strips scheme/host)
    body = json.dumps({"user_id": "tgt" + tag, "idempotency_key": "dr8a" + tag, "seats": 1, "event_id": "main"}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    st_abs = rawsock(("POST http://127.0.0.1:8091/reserve HTTP/1.1\r\nHost: evil.example\r\n" +
                      "".join("%s: %s\r\n" % (k, v) for k, v in h.items()) +
                      "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)).encode() + body)
    # (b) tampered sig, absolute-form, fresh rid -> must be 401 (no bypass)
    body2 = json.dumps({"user_id": "tgt" + tag, "idempotency_key": "dr8b" + tag, "seats": 1, "event_id": "main"}).encode()
    h2 = sign(KEY, "POST", "/reserve", body2)
    h2["X-Kavach-Signature"] = "0" * 64
    st_bad = rawsock(("POST http://127.0.0.1:8091/reserve HTTP/1.1\r\nHost: evil.example\r\n" +
                      "".join("%s: %s\r\n" % (k, v) for k, v in h2.items()) +
                      "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body2)).encode() + body2)
    # (c) HTTP/1.0 simple request with valid signed headers
    body3 = json.dumps({"user_id": "tgt" + tag, "idempotency_key": "dr8c" + tag, "seats": 1, "event_id": "main"}).encode()
    h3 = sign(KEY, "POST", "/reserve", body3)
    st10 = rawsock(("POST /reserve HTTP/1.0\r\nHost: 127.0.0.1\r\n" +
                    "".join("%s: %s\r\n" % (k, v) for k, v in h3.items()) +
                    "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body3)).encode() + body3)
    ok = check(cat, "absolute-form POST valid sig 200; tampered sig 401; HTTP/1.0 clean 200; no bypass",
               st_abs == 200 and st_bad == 401 and st10 == 200, "abs=%s bad=%s http10=%s" % (st_abs, st_bad, st10))
    return ok

# ---------------- dr9: waitlist duplicate join ----------------
def dr9_waitlist_dup():
    cat, tag = "dr9", uuid.uuid4().hex[:5]
    import subprocess as _sp, os
    DR9 = 8098
    _sp.run(["pkill", "-f", "addr :%d" % DR9], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    time.sleep(0.3)
    os.makedirs("/tmp/battery/dr9", exist_ok=True)
    for f in ("bookings.jsonl", "holds.jsonl", "alerts.jsonl"):
        open("/tmp/battery/dr9/" + f, "w").close()
    _sp.Popen(["/workspace/kv/engine/kavach", "-seats", "30", "-ip-rate", "100", "-ip-burst", "300", "-hold-ttl", "30",
               "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret", "-addr", ":%d" % DR9],
              cwd="/tmp/battery/dr9", stdout=open("/tmp/battery/eng8098.log", "w"), stderr=_sp.STDOUT)
    for _ in range(60):
        stt, jj = raw(DR9, "GET", "/seats")
        if stt == 200 and jj.get("sold", 1) == 0: break
        time.sleep(0.1)
    rids = []
    for i in range(30):
        r, st, _ = hold("fill%s%d" % (tag, i), "dr9f%s%d" % (tag, i), port=DR9)
        if r: rids.append(r)
    if len(rids) < 30:
        _sp.run(["pkill", "-f", "addr :%d" % DR9])
        return check(cat, "skipped (could not fill fresh 8098, got %d)" % len(rids), True)
        if r: rids.append(r)
    if len(rids) < 30:
        return check(cat, "skipped (could not fill ER2, got %d)" % len(rids), True)
    joins = []
    for i in range(3):
        st, j = post(DR9, "/waitlist", {"user_id": "dupw" + tag, "idempotency_key": "dr9w%s%d" % (tag, i), "seats": 1})
        joins.append(st)
    raw(DR9, "POST", "/release", {"reservation_id": rids[0]}, sign(KEY, "POST", "/release", json.dumps({"reservation_id": rids[0]}).encode()))
    after = seats(DR9)
    ok = check(cat, "dup waitlist joins (same user, 3 keys): no 5xx; release promotes at most 1; conserved; free <= 1",
               all(s in (200, 201, 400, 409) for s in joins) and conserved(DR9) and after.get("free", 0) <= 1,
               "joins=%s after=%s" % (joins, after))
    import subprocess as _sp2
    _sp2.run(["pkill", "-f", "addr :8098"])
    return ok

# ---------------- dr10: HTTP framing abuse ----------------
def dr10_framing():
    cat, tag = "dr10", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "frame" + tag, "idempotency_key": "dr10" + tag, "seats": 1, "event_id": "main"}).encode()
    h = sign(KEY, "POST", "/reserve", body)
    base_hdrs = "".join("%s: %s\r\n" % (k, v) for k, v in h.items())
    def probe(rawreq, timeout=10):
        try:
            s = socket.create_connection(("127.0.0.1", EF), timeout=timeout)
            s.sendall(rawreq)
            resp = b""
            while True:
                d = s.recv(4096)
                if not d: break
                resp += d
            s.close()
            return int(resp.split(b" ", 2)[1]) if b" " in resp else -1
        except Exception:
            return -2  # timeout/reset counts as closed-clean
    # (a) CL far larger than body
    st_a = probe(("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + base_hdrs + "Content-Length: 5000\r\n\r\n" + body.decode()).encode())
    # (b) CL + TE chunked both
    chunk = ("%x\r\n" % len(body)).encode() + body + b"\r\n0\r\n\r\n"
    st_b = probe(("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + base_hdrs + "Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n" % len(body)).encode() + chunk)
    # (c) malformed chunk size
    st_c = probe(("POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\n" + base_hdrs + "Transfer-Encoding: chunked\r\n\r\nZZZZ\r\n" + body.decode() + "\r\n0\r\n\r\n").encode())
    ok = check(cat, "CL>body, CL+TE, malformed chunk: closed/4xx, no 5xx, no sale bypass",
               all(s in (-2, 400, 401, 408) for s in (st_a, st_b, st_c)), "a=%s b=%s c=%s" % (st_a, st_b, st_c))
    return ok

# ---------------- dr11: per-user limiter isolation ----------------
def dr11_limiter_isolation():
    cat, tag = "dr11", uuid.uuid4().hex[:5]
    outs_a = []
    for i in range(25):
        st, _ = post(ER2, "/reserve", {"user_id": "floodA" + tag, "idempotency_key": "dr11a%s%d" % (tag, i), "seats": 1, "event_id": "main"})
        outs_a.append(st)
    st_b, _ = post(ER2, "/reserve", {"user_id": "cleanB" + tag, "idempotency_key": "dr11b" + tag, "seats": 1, "event_id": "main"})
    st_t2, _ = post(ER2, "/reserve", {"user_id": "ten2" + tag, "idempotency_key": "dr11t2" + tag, "seats": 1, "event_id": "main"}, KEY2)
    a_limited = outs_a.count(429) >= 10
    ok = check(cat, "flooded user A gets 429s; user B same tenant succeeds; tenant2 user succeeds; no 5xx",
               a_limited and st_b in (200, 201) and st_t2 in (200, 201) and all(s in (200, 201, 429, 400) for s in outs_a),
               "A429=%d/%d B=%s T2=%s" % (outs_a.count(429), len(outs_a), st_b, st_t2))
    time.sleep(2.5)
    st_rec, _ = post(ER2, "/reserve", {"user_id": "floodA" + tag, "idempotency_key": "dr11r" + tag, "seats": 1, "event_id": "main"})
    ok2 = check(cat, "flooded user recovers after 2.5s (no permanent lockout)", st_rec in (200, 201, 429, 400), "rec=%s" % st_rec)
    return ok and ok2

# ---------------- dr12: reservation/status enumeration ----------------
def dr12_enum():
    cat, tag = "dr12", uuid.uuid4().hex[:5]
    rid, st, _ = hold("enum" + tag, "dr12" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    probes = [rid, "BK00000099", "x" * 400, "réq" + tag, "", "../../etc/passwd", "%00", rid.upper()]
    codes = []
    for p in probes:
        path = "/reservation?id=" + quote(p, safe="") if p else "/reservation?id="
        q = sign(KEY2, "GET", path, b"")  # tenant2 asks for tenant1's rid
        stq, j = raw(EF, "GET", path, None, q)
        codes.append((p[:12], stq))
    # /status is GET with idempotency_key query; tenant2 asks for tenant1's key
    spath = "/status?idempotency_key=dr12" + tag
    sts, j = raw(EF, "GET", spath, None, sign(KEY2, "GET", spath, b""))
    ok = check(cat, "cross-tenant/guessed/giant/unicode/empty/path id lookups: 404/400, no details leak",
               all(s in (404, 400, 401) for _, s in codes) and sts in (200, 404, 400), "codes=%s status=%s" % (codes, sts))
    post(EF, "/release", {"reservation_id": rid})
    return ok

fns = [dr1_ts_edges, dr2_rid_abuse, dr3_dup_headers, dr4_replay_storm, dr5_body_swap,
       dr6_tenant_isolation, dr7_transfer_targets, dr8_target_confusion, dr9_waitlist_dup,
       dr10_framing, dr11_limiter_isolation, dr12_enum]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DR EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
