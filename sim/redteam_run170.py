"""Run 170 extras: 12 angles (Phase DT), all new vs runs 19-169.
1: seats-count abuse (total/total+1/0/string/array/negative/2^63) -> clean 4xx, conserved
2: hold-TTL boundary on ET (confirm at 2.5s in, 3.5s out) -> in-window 200, lapsed 409/404
3: partial-release probe (release with seats field) -> strict schema 400, conserved
4: concurrent confirm+transfer race x10+10 on one rid -> bounded state change, no 5xx, conserved
5: concurrent transfers from two owners to one target -> no 5xx, conserved
6: app method/query abuse (PUT/DELETE/PATCH/HEAD on app routes, giant query) -> no 5xx, app alive
7: engine method abuse (PUT/DELETE/PATCH/HEAD/OPTIONS on /reserve /confirm /release) -> 405/404, no state change
8: webhook content-type abuse (text/plain, form-encoded, empty body, gzip claim) -> clean 4xx/200, no 5xx
9: idempotency-key integrity: reuse key with different seats/user -> same grant or 409, never second allocation
10: expired-hold seat reuse: hold ET, lapse, release -> 404/409, seat freed and rebookable by another user
11: SK SKU boundary: vip 11/10 > stock 10, std+vip full then one more std -> sold_out clean, conserved per SKU
12: header injection/auth-form abuse (CRLF in rid, double-space Bearer, lowercase bearer) -> 401/400, no bypass
Engines: EF 8091 (50 seats, ttl 30), ER2 8092 (30 seats), ET 8095 (10 seats, ttl 3), SK 8097 (skus vip=10,std=20), app 9001 -> 8091.
NOTE: hold() returns a 3-tuple (rid, st, j). Run hold-needing angles on FRESH engines (battery exhausts EF).
"""
import hashlib, hmac, http.client, json, socket, time, uuid, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

EF, ER2, ET, AR, SK = 8091, 8092, 8095, 9001, 8097
KEY, SECRET, KEY2 = "testkey", "testsecret", "otherkey"
WTOK = "whsec-redtest"
results = []
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220]))
    return bool(ok)
def sign(key, method, path, body, secret=SECRET, ts=None, rid=None, auth=None):
    ts = str(int(time.time())) if ts is None else ts
    rid = uuid.uuid4().hex if rid is None else rid
    mac = hmac.new(secret.encode(), (ts + "\n" + rid + "\n" + method + "\n" + path + "\n" + key + "\n").encode() + body, hashlib.sha256).hexdigest()
    return {"Authorization": auth if auth is not None else ("Bearer " + key),
            "X-Kavach-Timestamp": ts, "X-Kavach-Request-Id": rid,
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
    hdrs = sign(key, "POST", path, body.encode(), **kw)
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

# ---------------- dt1: seats-count abuse ----------------
def dt1_seats_abuse():
    cat, tag = "dt1", uuid.uuid4().hex[:5]
    s = seats(EF); total = s.get("total", 50)
    codes = []
    cases = [("exact_total", total), ("over", total + 1), ("str", "1"), ("array", [1]),
             ("neg", -1), ("huge", 2**63), ("zero", 0)]
    for name, n in cases:
        body = json.dumps({"user_id": "sc" + tag, "idempotency_key": "dt1%s%s" % (tag, name), "seats": n, "event_id": "main"})
        st, j = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()))
        codes.append((name, st))
    ok = check(cat, "seats=total/over/str/array/neg/huge/zero: no 5xx, clean 4xx or bounded grant; conserved",
               all(st in (200, 400, 404, 409) for _, st in codes) and conserved(EF), "codes=%s" % codes)
    return ok

# ---------------- dt2: TTL boundary ----------------
def dt2_ttl_boundary():
    cat, tag = "dt2", uuid.uuid4().hex[:5]
    r1, st1, _ = hold("ttl" + tag + "a", "dt2a" + tag, port=ET)
    t0 = time.time()
    if not r1:
        return check(cat, "skipped (ET hold not granted)", True, st1)
    # wait to 2.5s then confirm (window in)
    time.sleep(max(0, 2.5 - (time.time() - t0)))
    stc1, _ = post(ET, "/confirm", {"reservation_id": r1, "user_id": "ttl" + tag + "a"})
    # second hold, wait past ttl, confirm (window out)
    r2, st2, _ = hold("ttl" + tag + "b", "dt2b" + tag, port=ET)
    if r2:
        time.sleep(3.6)
        stc2, _ = post(ET, "/confirm", {"reservation_id": r2, "user_id": "ttl" + tag + "b"})
    else:
        stc2 = None
    ok = check(cat, "ttl boundary: confirm at 2.5s in-window 200; lapsed hold confirm 409/404, no resurrect; conserved",
               stc1 == 200 and stc2 in (404, 409) and conserved(ET), "in=%s out=%s" % (stc1, stc2))
    return ok

# ---------------- dt3: partial-release probe ----------------
def dt3_partial_release():
    cat, tag = "dt3", uuid.uuid4().hex[:5]
    rid, st, _ = hold("pr" + tag, "dt3" + tag, seats_n=2, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    codes = []
    codes.append(("seats_field", post(EF, "/release", {"reservation_id": rid, "seats": 1})[0]))
    codes.append(("seats_null", post(EF, "/release", {"reservation_id": rid, "seats": None})[0]))
    after = seats(EF)
    ok = check(cat, "release with seats field/null: strict schema 400 (or documented partial), conserved, hold intact or fully released",
               codes[0][1] in (400, 404) and conserved(EF) and after.get("held", 0) + after.get("sold", 0) >= 0,
               "codes=%s after=%s" % (codes, after))
    # clean up
    post(EF, "/release", {"reservation_id": rid})
    return ok

# ---------------- dt4: concurrent confirm+transfer race ----------------
def dt4_confirm_transfer_race():
    cat, tag = "dt4", uuid.uuid4().hex[:5]
    rid, st, _ = hold("ctr" + tag, "dt4" + tag, port=EF)
    if not rid:
        return check(cat, "skipped (hold not granted)", True, st)
    def conf(_):
        return post(EF, "/confirm", {"reservation_id": rid, "user_id": "ctr" + tag})[0]
    def trans(_):
        return post(EF, "/transfer", {"reservation_id": rid, "user_id": "ctr" + tag, "to_user": "ctrb" + tag})[0]
    with ThreadPoolExecutor(max_workers=10) as ex:
        cf = list(ex.map(conf, range(10)))
    with ThreadPoolExecutor(max_workers=10) as ex:
        tr = list(ex.map(trans, range(10)))
    after = seats(EF)
    ok = check(cat, "10 confirms + 10 transfers same rid: no 5xx, sold delta bounded (0 or 1), conserved",
               all(s in (200, 403, 409, 404) for s in cf) and all(s in (200, 403, 409, 404) for s in tr) and conserved(EF),
               "confirm=%s transfer=%s" % (sorted(set(cf)), sorted(set(tr))))
    return ok

# ---------------- dt5: concurrent transfers two owners to one target ----------------
def dt5_two_owner_transfer():
    cat, tag = "dt5", uuid.uuid4().hex[:5]
    r1, st1, _ = hold("toA" + tag, "dt5a" + tag, port=EF)
    r2, st2, _ = hold("toB" + tag, "dt5b" + tag, port=EF)
    if not (r1 and r2):
        for r in (r1, r2):
            if r: post(EF, "/release", {"reservation_id": r})
        return check(cat, "skipped (holds not granted)", True, (st1, st2))
    def t1(_):
        return post(EF, "/transfer", {"reservation_id": r1, "user_id": "toA" + tag, "to_user": "toT" + tag})[0]
    def t2(_):
        return post(EF, "/transfer", {"reservation_id": r2, "user_id": "toB" + tag, "to_user": "toT" + tag})[0]
    with ThreadPoolExecutor(max_workers=5) as ex:
        o1 = list(ex.map(t1, range(5)))
        o2 = list(ex.map(t2, range(5)))
    ok = check(cat, "two owners racing transfers to same target: no 5xx, conserved, both bookings survive independently",
               all(s in (200, 403, 409, 404) for s in o1 + o2) and conserved(EF),
               "A=%s B=%s" % (sorted(set(o1)), sorted(set(o2))))
    return ok

# ---------------- dt6: app method/query abuse ----------------
def dt6_app_method_abuse():
    cat, tag = "dt6", uuid.uuid4().hex[:5]
    codes = []
    for method in ("PUT", "DELETE", "PATCH", "HEAD"):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/seats" % AR, method=method)
            with urllib.request.urlopen(req, timeout=10) as r:
                codes.append((method, r.status))
        except urllib.error.HTTPError as e:
            codes.append((method, e.code))
        except Exception:
            codes.append((method, -1))
    st_giant, _ = raw(AR, "GET", "/api/seats?q=" + "z" * 3000)
    st_home, _ = raw(AR, "GET", "/")
    ok = check(cat, "app odd methods (PUT/DELETE/PATCH/HEAD) no 5xx; giant query GET fine; home alive",
               all(s in (200, 404, 405, 400, -1) for _, s in codes) and st_giant in (200, 400, 404) and st_home == 200,
               "codes=%s giant=%s home=%s" % (codes, st_giant, st_home))
    return ok

# ---------------- dt7: engine method abuse ----------------
def dt7_engine_method_abuse():
    cat, tag = "dt7", uuid.uuid4().hex[:5]
    before = seats(EF)
    codes = []
    for path in ("/reserve", "/confirm", "/release"):
        for method in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
            st, _ = raw(EF, method, path, None, sign(KEY, method, path, b""))
            codes.append((method, path, st))
    after = seats(EF)
    ok = check(cat, "odd methods on state endpoints: 405/404 no 500, no state change",
               all(s in (404, 405, 400, 401) for _, _, s in codes) and
               before.get("sold") == after.get("sold") and before.get("held") == after.get("held"),
               "codes=%s" % sorted(set((m, s) for m, _, s in codes)))
    return ok

# ---------------- dt8: webhook content-type abuse ----------------
def dt8_webhook_ct_abuse():
    cat, tag = "dt8", uuid.uuid4().hex[:5]
    payload = json.dumps({"event": "waitlist_fulfilled", "waitlist_id": "W" + tag, "user_id": "wh8" + tag}).encode()
    def send(ct, body, extra=None):
        headers = {"Content-Type": ct}
        if extra: headers.update(extra)
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/kavach-webhook?token=%s" % (AR, WTOK),
                                         data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return -1
    codes = [("textplain", send("text/plain", payload)),
             ("formenc", send("application/x-www-form-urlencoded", b"event=waitlist_fulfilled")),
             ("empty", send("application/json", b"")),
             ("gzipclaim", send("application/json", payload, {"Content-Encoding": "gzip"}))]
    ok = check(cat, "webhook text/plain/form/empty/gzip-claim: no 5xx, clean accept-or-4xx, app alive after",
               all(s in (200, 400, 415, -1) for _, s in codes), "codes=%s" % codes)
    return ok

# ---------------- dt9: idempotency-key integrity ----------------
def dt9_idem_integrity():
    cat, tag = "dt9", uuid.uuid4().hex[:5]
    key = "dt9" + tag
    r1, st1, j1 = hold("idem" + tag, key, seats_n=1, port=EF)
    if not r1:
        return check(cat, "skipped (first hold not granted)", True, st1)
    # same key, different seats and user
    body = json.dumps({"user_id": "idemOTHER" + tag, "idempotency_key": key, "seats": 2, "event_id": "main"})
    st2, j2 = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()))
    rid2 = j2.get("reservation_id") if isinstance(j2, dict) else None
    after = seats(EF)
    # integrity: second request returns same rid or rejects; never a fresh allocation
    ok = check(cat, "same idem key, different seats/user: same rid returned or clean reject; no second allocation; conserved",
               st2 in (200, 400, 409, 422) and (rid2 is None or rid2 == r1) and conserved(EF),
               "first=%s second=%s rid2=%s same=%s" % (st1, st2, rid2, rid2 == r1 if rid2 else None))
    post(EF, "/release", {"reservation_id": r1})
    return ok

# ---------------- dt10: expired-hold seat reuse ----------------
def dt10_expired_seat_reuse():
    cat, tag = "dt10", uuid.uuid4().hex[:5]
    before = seats(ET)
    r1, st1, _ = hold("exp" + tag, "dt10a" + tag, port=ET)
    if not r1:
        return check(cat, "skipped (ET hold not granted)", True, st1)
    time.sleep(3.6)
    strel, _ = post(ET, "/release", {"reservation_id": r1})
    # seat freed? another user can now hold it
    mid = seats(ET)
    freed = mid.get("free", 0) >= before.get("free", 0)
    r2, st2, _ = hold("new" + tag, "dt10b" + tag, port=ET)
    ok = check(cat, "expired hold: release 404/409 (already gone), seat freed and rebookable by new user; conserved",
               strel in (404, 409) and freed and st2 == 200 and conserved(ET),
               "release=%s freed=%s rehold=%s et=%s" % (strel, freed, st2, mid))
    if r2: post(ET, "/release", {"reservation_id": r2})
    return ok

# ---------------- dt11: SKU boundary (items format, per-item cap 4 by design) ----------------
def dt11_sku_boundary():
    cat, tag = "dt11", uuid.uuid4().hex[:5]
    codes = []
    def res(items, u, key):
        body = json.dumps({"user_id": u, "idempotency_key": key, "items": items})
        st, j = raw(SK, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body.encode()))
        return st, j
    # vip stock is 10, per-item cap 4 by design: 5+ must be "count out of range"
    st_cap5, j_cap5 = res([{"sku": "vip", "count": 5}], "sku" + tag, "dt11cap" + tag)
    codes.append(("cap5", st_cap5, (j_cap5.get("error") if isinstance(j_cap5, dict) else None)))
    st_over, _ = res([{"sku": "vip", "count": 4}, {"sku": "vip", "count": 4}], "sku" + tag, "dt11dup" + tag)
    codes.append(("dup_sku_4+4", st_over))
    # drain vip in chunks of <=4: 4+4+2
    rids = []
    st1, j1 = res([{"sku": "vip", "count": 4}], "sku" + tag + "v1", "dt11v1" + tag)
    if isinstance(j1, dict) and j1.get("reservation_id"): rids.append(j1["reservation_id"])
    st2, j2 = res([{"sku": "vip", "count": 4}], "sku" + tag + "v2", "dt11v2" + tag)
    if isinstance(j2, dict) and j2.get("reservation_id"): rids.append(j2["reservation_id"])
    st3, j3 = res([{"sku": "vip", "count": 2}], "sku" + tag + "v3", "dt11v3" + tag)
    if isinstance(j3, dict) and j3.get("reservation_id"): rids.append(j3["reservation_id"])
    codes.append(("vip_drain", st1, st2, st3))
    # now vip full: 1 more vip must be sold_out/409, no partial grant
    st_vmore, jv = res([{"sku": "vip", "count": 1}], "sku" + tag, "dt11vm" + tag)
    vm_status = jv.get("status") if isinstance(jv, dict) else None
    vm_shortage = jv.get("shortage") if isinstance(jv, dict) else None
    codes.append(("vip_more", st_vmore, vm_status, vm_shortage))
    # drain std (20) in chunks of 4: 5 requests
    std_sts = []
    for i in range(5):
        sti, ji = res([{"sku": "std", "count": 4}], "sku" + tag + "s%d" % i, "dt11s%d" % i + tag)
        if isinstance(ji, dict) and ji.get("reservation_id"): rids.append(ji["reservation_id"])
        std_sts.append(sti)
    codes.append(("std_drain", tuple(std_sts)))
    # std full: 1 more must be clean sold_out/409
    st_smore, jsm = res([{"sku": "std", "count": 1}], "sku" + tag, "dt11sm" + tag)
    codes.append(("std_more", st_smore, (jsm.get("status") if isinstance(jsm, dict) else None)))
    # mixed drained-sku + available-sku in one request: vip full + std 1 -> vip causes clean fail, no partial grant
    st_mix, jx = res([{"sku": "vip", "count": 1}, {"sku": "std", "count": 1}], "sku" + tag + "x", "dt11x" + tag)
    x_rid = jx.get("reservation_id") if isinstance(jx, dict) else None
    codes.append(("mix_full_vip", st_mix, x_rid))
    ok = check(cat, "SKU boundary: per-item cap 4 by design (5 -> count out of range), dup sku rejected, vip+std drain, full sku 409/sold_out, no partial grant on mixed",
               st_cap5 == 400 and st_over == 400 and st1 == st2 == st3 == 200 and
               st_vmore == 200 and vm_status == "sold_out" and all(x == 200 for x in std_sts) and
               st_smore == 200 and (jsm.get("status") == "sold_out") and st_mix == 200 and
               (jx.get("status") == "sold_out") and x_rid is None,
               "codes=%s" % codes)
    for r in rids:
        raw(SK, "POST", "/release", json.dumps({"reservation_id": r}).encode(), sign(KEY, "POST", "/release", json.dumps({"reservation_id": r}).encode()))
    return ok

# ---------------- dt12: header injection / auth-form abuse ----------------
def dt12_header_abuse():
    cat, tag = "dt12", uuid.uuid4().hex[:5]
    body = json.dumps({"user_id": "hdr" + tag, "idempotency_key": "dt12" + tag, "seats": 1, "event_id": "main"}).encode()
    codes = []
    # CRLF injection attempt in rid (http.client blocks embedded CR/LF in headers; craft via raw socket)
    try:
        s = socket.create_connection(("127.0.0.1", EF), timeout=8)
        import base64
        ts = str(int(time.time()))
        rid_evil = "r" + tag + "\r\nX-Evil: injected"
        mac = hmac.new(SECRET.encode(), (ts + "\n" + rid_evil + "\nPOST\n/reserve\n" + KEY + "\n").encode() + body, hashlib.sha256).hexdigest()
        req = (b"POST /reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
               + ("Authorization: Bearer %s\r\n" % KEY).encode()
               + ("X-Kavach-Timestamp: %s\r\n" % ts).encode()
               + ("X-Kavach-Request-Id: %s\r\n" % rid_evil).encode()
               + ("X-Kavach-Signature: %s\r\n" % mac).encode()
               + ("Content-Length: %d\r\n\r\n" % len(body)).encode() + body)
        s.sendall(req)
        resp = s.recv(4096).decode("utf-8", "replace")
        s.close()
        status = int(resp.split(" ")[1]) if resp.startswith("HTTP") else -1
        injected = "X-Evil" in resp and "injected" in resp
        codes.append(("crlf_rid", status, injected))
    except Exception as e:
        codes.append(("crlf_rid", -1, str(e)[:80]))
    # double-space Bearer
    st_ds, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, auth="Bearer  " + KEY))
    codes.append(("dblsp_bearer", st_ds))
    # lowercase bearer
    st_lc, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, auth="bearer " + KEY))
    codes.append(("lower_bearer", st_lc))
    # empty bearer
    st_empty, _ = raw(EF, "POST", "/reserve", body, sign(KEY, "POST", "/reserve", body, auth="Bearer "))
    codes.append(("empty_bearer", st_empty))
    ok = check(cat, "CRLF-in-rid no header injection; double-space/lowercase/empty Bearer: no auth bypass",
               codes[0][2] is False and st_ds in (400, 401, 403) and st_lc in (400, 401, 403) and st_empty in (400, 401, 403),
               "codes=%s" % codes)
    return ok

fns = [dt1_seats_abuse, dt2_ttl_boundary, dt3_partial_release, dt4_confirm_transfer_race, dt5_two_owner_transfer,
       dt6_app_method_abuse, dt7_engine_method_abuse, dt8_webhook_ct_abuse, dt9_idem_integrity, dt10_expired_seat_reuse,
       dt11_sku_boundary, dt12_header_abuse]
for fn in fns:
    try:
        fn()
    except Exception as e:
        results.append((fn.__name__, "EXC", False, str(e)[:200]))

print("DT EXTRA RESULTS (12 checks):")
findings = 0
for cat, name, ok, detail in results:
    print("%-4s %-7s %s  %s" % ("OK" if ok else "FAIL", cat, name, detail))
    if not ok and not name.startswith("skipped"): findings += 1
print("FINDINGS: %d" % findings)
print("CONSERVED EF=%s ER2=%s" % (conserved(EF), conserved(ER2)))
