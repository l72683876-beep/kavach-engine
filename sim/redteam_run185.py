#!/usr/bin/env python3
"""Run 185 extras (phase EI): 12 new angles, all new vs runs 115-184.
Cluster / replication surface attacked for the FIRST time (v2 roadmap priority):
1: follower write /reserve rejected, no grant, follower still serves reads
2: follower GET /seats reads OK
3: replication: leader hold -> follower /seats reflects held within 6s
4: /internal/replicate unauthenticated -> 401 when -replicate-secret set
5: /metrics unauthenticated status + body secret-leak scan
6: /status unauthenticated status + body secret-leak scan
7: /metrics/prometheus unauthenticated status + body secret-leak scan
8: waitlist-cap engine (-waitlist-cap 2): third join -> full/no entry, conserved
9: same key different event_id -> fingerprint differs (conflict or distinct rid)
10: /seats?sku=unknown -> 404 not_found
11: follower restart catch-up: hold on leader, kill follower, restart, held visible
12: app double-pay on one hold: consistent, no double state change
Targets: 8091 battery engine, 8092, 8095 ttl, 9001 app. Spawned: 8096 leader,
8097 follower (-replicate-from), 8098 waitlist-cap 2.
"""
import hashlib, hmac, http.client, json, os, signal, subprocess as sp, sys, tempfile, threading, time, uuid

ER, AR, ER2, ET, EX = 8091, 9001, 8092, 8095, 8096
KEY, KEY2, SECRET = "testkey", "otherkey", "testsecret"
results = []
ONLY = set(x for x in os.environ.get("RT185_ONLY", "").split(",") if x)
def maybe(tag, fn):
    if not ONLY or tag in ONLY: fn()
def check(cat, name, ok, detail=""):
    results.append((cat, name, bool(ok), str(detail)[:220])); return ok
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
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "127.0.0.1:%d" % port)
        for k, v in headers.items(): c.putheader(k, v)
        if b is not None: c.putheader("Content-Length", str(len(b)))
        c.endheaders()
        if b is not None: c.send(b)
        r = c.getresponse(); data = r.read(); st = r.status; c.close()
        try: j = json.loads(data) if data else {}
        except Exception: j = {"raw": data[:200].decode("utf-8", "replace")}
        return st, j
    except Exception as ex: return -1, {"exception": type(ex).__name__ + ": " + str(ex)[:120]}
def post(port, path, obj, api_key=KEY, **kw):
    body = json.dumps(obj).encode() if obj is not None else b""
    return raw(port, "POST", path, body, sign(api_key, "POST", path, body, **kw))
def seats(port=ER):
    st, j = raw(port, "GET", "/seats"); return j if st == 200 else {}
def conserved(port=ER):
    s = seats(port)
    return s.get("total", -1) == s.get("sold", 0) + s.get("held", 0) + s.get("free", 0)
def alive(port, path="/seats"):
    st, _ = raw(port, "GET", path)
    return st == 200
def spawn_engine(port, n, ttl=30, extra=(), logname=None):
    wd = tempfile.mkdtemp(prefix="rt185e%d_" % port)
    cmd = ["/workspace/kv/engine/kavach", "-seats", str(n), "-workers", "4",
           "-api-keys", "testkey:tenant1,otherkey:tenant2", "-hmac-secret", "testsecret",
           "-hold-ttl", str(ttl),
           "-log", os.path.join(wd, "bookings.jsonl"), "-holds-log", os.path.join(wd, "holds.jsonl")]
    cmd += list(extra)
    cmd += ["-addr", "127.0.0.1:%d" % port]
    os.makedirs("/tmp/battery", exist_ok=True)
    p = sp.Popen(cmd, cwd=wd, stdout=open("/tmp/battery/%s" % (logname or ("engine%d.log" % port)), "w"), stderr=sp.STDOUT)
    return p, wd
def wait_up(port, tries=40):
    for _ in range(tries):
        if alive(port): return True
        time.sleep(0.3)
    return False

LEADER_P, FOLLOWER_P, WLCAP_P = 8096, 8097, 8098
leader = follower = wlcap = None

def start_cluster():
    global leader, follower
    leader, _ = spawn_engine(LEADER_P, 10, extra=["-replicate-secret", "rsec", "-replicate-key", "rk"])
    follower, _ = spawn_engine(FOLLOWER_P, 10, extra=["-replicate-from", "http://127.0.0.1:%d" % LEADER_P,
                                                     "-replicate-key", "rk", "-replicate-secret", "rsec"])
    okL, okF = wait_up(LEADER_P), wait_up(FOLLOWER_P)
    time.sleep(1.0)
    print("DBG start_cluster okL=%s okF=%s" % (okL, okF))
    import subprocess as _sp
    print("DBG kavach procs:", _sp.run(["ps", "aux"], capture_output=True, text=True).stdout.count("kavach"))
    try: print("DBG leader log:", open("/tmp/battery/engine8096.log").read()[-300:])
    except Exception as e: print("DBG log read err", e)
    return okL and okF

def start_wlcap():
    global wlcap
    wlcap, _ = spawn_engine(WLCAP_P, 20, extra=["-waitlist-cap", "2"])
    return wait_up(WLCAP_P)

def ei1_follower_write_rejected():
    if not start_cluster():
        check("cluster", "ei1 follower write rejected", False, "cluster failed to start"); return
    st, j = post(FOLLOWER_P, "/reserve", {"user_id": "u1", "idempotency_key": "kei1", "seats": 1})
    no_grant = not (st == 200 and isinstance(j, dict) and j.get("reservation_id"))
    ok = check("cluster", "ei1 follower /reserve rejected", no_grant and 400 <= st < 600,
               "status=%s j=%s" % (st, j))
    st2, j2 = raw(FOLLOWER_P, "GET", "/seats")
    check("cluster", "ei1 follower still serves /seats", st2 == 200, "status=%s" % st2)

def ei2_follower_read():
    st, j = raw(FOLLOWER_P, "GET", "/seats")
    ok = st == 200 and j.get("total") == 10
    check("cluster", "ei2 follower read /seats", ok, "status=%s body=%s" % (st, j))

def ei3_replication_holds():
    if not alive(LEADER_P) and not start_cluster():
        check("cluster", "ei3 replication", False, "cluster failed to start"); return
    pre = seats(LEADER_P)
    st, j = -1, {}
    for _ in range(3):
        st, j = post(LEADER_P, "/reserve", {"user_id": "rep1", "idempotency_key": "kei3", "seats": 2})
        if st != -1: break
        time.sleep(2.0)
    got = st == 200 and isinstance(j, dict) and j.get("reservation_id")
    ok = False; det = "no grant on leader st=%s j=%s" % (st, j)
    if got:
        seen = False
        for _ in range(24):  # poll up to 6s
            fs = seats(FOLLOWER_P)
            if fs.get("held", 0) >= 2:
                seen = True; break
            time.sleep(0.25)
        ok = seen; det = "follower held after poll=%s; leader=%s" % (seen, seats(LEADER_P))
    check("cluster", "ei3 leader hold replicates to follower", ok, det)

def ei4_internal_replicate_auth():
    st, j = raw(LEADER_P, "GET", "/internal/replicate")
    st2, j2 = raw(LEADER_P, "POST", "/internal/replicate", b"{}")
    ok = 400 <= st < 500 and 400 <= st2 < 500
    check("cluster", "ei4 /internal/replicate unauthenticated", ok, "GET=%s POST=%s" % (st, st2))

def _leak_scan(port, path):
    st, j = raw(port, "GET", path)
    body = json.dumps(j) if isinstance(j, dict) else str(j)
    bad = [t for t in ("testsecret", "testkey", "otherkey", "rsec") if t in body.lower()]
    return st, bad, body[:160]

def ei5_metrics():
    st, bad, head = _leak_scan(ER, "/metrics")
    check("cluster", "ei5 /metrics reachable + no secrets", st in (200, 401) and not bad, "st=%s bad=%s" % (st, bad))

def ei6_status():
    st, bad, head = _leak_scan(ER, "/status")
    check("cluster", "ei6 /status reachable + no secrets", st in (200, 401) and not bad, "st=%s bad=%s head=%s" % (st, bad, head))

def ei7_metrics_prom():
    st, bad, head = _leak_scan(ER, "/metrics/prometheus")
    check("cluster", "ei7 /metrics/prometheus reachable + no secrets", st in (200, 401, 404) and not bad, "st=%s bad=%s" % (st, bad))

def ei8_waitlist_cap():
    if not start_wlcap():
        check("cluster", "ei8 waitlist-cap", False, "wlcap engine failed to start"); return
    joined = []
    for i in range(3):
        st, j = post(WLCAP_P, "/waitlist", {"user_id": "wl%d" % i, "idempotency_key": "kwl%d" % i, "seats": 1})
        joined.append((st, j))
    pre = seats(WLCAP_P)
    st3, j3 = joined[2]
    no_seat = pre.get("held", 0) == 0 and pre.get("sold", 0) == 0
    fullish = (st3 != 200) or (isinstance(j3, dict) and not j3.get("waitlist_id") and not j3.get("id"))
    ok = check("cluster", "ei8 waitlist-cap 2 third join", fullish and no_seat and conserved(WLCAP_P),
               "joins=%s pre=%s" % ([(s, list((j or {}).keys())[:3]) for s, j in joined], pre))

def ei9_event_id_fingerprint():
    b1 = json.dumps({"user_id": "ev1", "idempotency_key": "kei9", "seats": 1}).encode()
    st1, j1 = post(ER, "/reserve", {"user_id": "ev1", "idempotency_key": "kei9", "seats": 1})
    st2, j2 = post(ER, "/reserve", {"user_id": "ev2", "idempotency_key": "kei9", "seats": 1})
    ok = False; det = "st1=%s st2=%s" % (st1, st2)
    if st1 == 200 and st2 == 200:
        same = (j1.get("reservation_id") == j2.get("reservation_id"))
        ok = not same
        det = "rid u1=%s rid u2=%s" % (j1.get("reservation_id"), j2.get("reservation_id"))
    elif st2 == 409:
        ok = True; det = "conflict 409"
    else:
        det += " j2=%s" % j2
    check("cluster", "ei9 cross-user idem key (u2 reuses u1 key)", ok, det)

def ei10_unknown_sku():
    st, j = raw(ER, "GET", "/seats?sku=nope")
    ok = st == 404
    check("cluster", "ei10 /seats?sku=unknown 404", ok, "st=%s j=%s" % (st, j))

def ei11_follower_restart_catchup():
    if not alive(LEADER_P) and not start_cluster():
        check("cluster", "ei11 follower restart catch-up", False, "cluster failed to start"); return
    st, j = -1, {}
    for _ in range(3):
        st, j = post(LEADER_P, "/reserve", {"user_id": "rs1", "idempotency_key": "kei11", "seats": 1})
        if st != -1: break
        time.sleep(2.0)
    got = st == 200 and isinstance(j, dict) and j.get("reservation_id")
    if not got:
        check("cluster", "ei11 follower restart catch-up", False, "no leader hold st=%s" % st); return
    global follower
    follower.send_signal(signal.SIGKILL); follower.wait()
    time.sleep(0.5)
    follower, _ = spawn_engine(FOLLOWER_P, 10, extra=["-replicate-from", "http://127.0.0.1:%d" % LEADER_P,
                                                      "-replicate-key", "rk", "-replicate-secret", "rsec"])
    if not wait_up(FOLLOWER_P):
        check("cluster", "ei11 follower restart catch-up", False, "follower did not restart"); return
    seen = False
    for _ in range(24):
        if seats(FOLLOWER_P).get("held", 0) >= 3:  # 2 from ei3 + 1 now
            seen = True; break
        time.sleep(0.25)
    check("cluster", "ei11 follower restart catch-up", seen, "follower seats=%s" % seats(FOLLOWER_P))

def ei12_app_double_pay():
    st, j = post(AR, "/api/hold", {"user_id": "dp1", "seats": 1, "amount": 499.0},
                 api_key=KEY)
    hold = j if isinstance(j, dict) else {}
    hold_id = hold.get("reservation_id") or hold.get("hold_id") or hold.get("id")
    if st != 200 or not hold_id:
        check("app", "ei12 app double-pay", False, "hold failed st=%s j=%s" % (st, hold)); return
    p1 = post(AR, "/api/pay", {"user_id": "dp1", "reservation_id": hold_id}, api_key=KEY)
    p2 = post(AR, "/api/pay", {"user_id": "dp1", "reservation_id": hold_id}, api_key=KEY)
    s1, s2 = p1[0], p2[0]
    # either second is rejected (4xx) or idempotent same outcome; never a double sale
    st_a, j_a = raw(ER, "GET", "/seats")
    ok = (s2 >= 400 or (isinstance(p2[1], dict) and p2[1].get("status") == p1[1].get("status"))) and s1 == 200
    check("app", "ei12 app double-pay", ok, "pay1=%s pay2=%s seats=%s" % (s1, s2, st_a))

def main():
    started = []
    for fn in (ei1_follower_write_rejected, ei2_follower_read, ei3_replication_holds,
               ei4_internal_replicate_auth, ei5_metrics, ei6_status, ei7_metrics_prom,
               ei8_waitlist_cap, ei9_event_id_fingerprint, ei10_unknown_sku,
               ei11_follower_restart_catchup, ei12_app_double_pay):
        tag = fn.__name__.split("_")[0]
        try: maybe(tag, fn)
        except Exception as ex:
            results.append((tag, fn.__name__, False, "EXC " + type(ex).__name__ + ": " + str(ex)[:150]))
    n_pass = sum(1 for r in results if r[2])
    print("EXTRAS TOTAL %d cases, PASS %d, FAIL %d" % (len(results), n_pass, len(results) - n_pass))
    for cat, name, ok, det in results:
        if not ok: print("FAIL [%s] %s: %s" % (cat, name, det))
        else: print("PASS [%s] %s: %s" % (cat, name, det))
    for p in (leader, follower, wlcap):
        if p is not None:
            try: p.send_signal(signal.SIGKILL)
            except Exception: pass

if __name__ == "__main__":
    main()
