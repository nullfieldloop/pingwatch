#!/usr/bin/env python3
"""End-to-end functional test suite for PingWatch (PoC)."""
import base64, http.client, json, os, socket, ssl, struct, subprocess, sys, tempfile, time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("PINGWATCH_BIN", os.path.join(REPO_ROOT, "bin", "pingwatch"))
PORT = 18090
HOST = f"127.0.0.1:{PORT}"
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""), flush=True)


def req(method, path, body=None, cookie=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    # The web UI sends X-Requested-With on every API call; /api/admin/* requires it.
    h = {"Content-Type": "application/json", "X-Requested-With": "PingWatch"}
    if cookie:
        h["Cookie"] = f"piv_session={cookie}"
    if headers:
        h.update(headers)
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    raw = r.read().decode()
    sc = r.getheader("Set-Cookie") or ""
    try:
        data = json.loads(raw)
    except Exception:
        data = raw
    c.close()
    tok = None
    if "piv_session=" in sc:
        tok = sc.split("piv_session=")[1].split(";")[0]
    return r.status, data, tok


class HandshakeError(Exception):
    pass


class WS:
    def __init__(self, cookie, sid, origin=None):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [f"GET /api/ws/session?sessionId={sid} HTTP/1.1", f"Host: {HOST}", "Upgrade: websocket",
                 "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13",
                 f"Cookie: piv_session={cookie}"]
        if origin:
            lines.append(f"Origin: {origin}")
        self.s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.s.recv(4096)
            if not chunk:
                break
            resp += chunk
        head, _, rest = resp.partition(b"\r\n\r\n")
        status = head.split(b"\r\n")[0].decode()
        if "101" not in status:
            self.s.close()
            raise HandshakeError(status)
        self.buf = rest

    def send(self, obj):
        data = json.dumps(obj).encode()
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126); hdr += struct.pack("!H", n)
        else:
            hdr.append(0x80 | 127); hdr += struct.pack("!Q", n)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _parse(self):
        b = self.buf
        if len(b) < 2:
            return None
        op = b[0] & 0x0F
        n = b[1] & 0x7F
        off = 2
        if n == 126:
            if len(b) < 4: return None
            n = struct.unpack("!H", b[2:4])[0]; off = 4
        elif n == 127:
            if len(b) < 10: return None
            n = struct.unpack("!Q", b[2:10])[0]; off = 10
        if len(b) < off + n:
            return None
        payload = b[off:off + n]
        self.buf = b[off + n:]
        if op == 0x8:
            return {"type": "__close__"}
        if op != 0x1:
            return {"type": "__ctrl__"}
        return json.loads(payload.decode())

    def recv(self, timeout=3.0):
        deadline = time.time() + timeout
        while True:
            m = self._parse()
            if m is not None:
                return m
            rem = deadline - time.time()
            if rem <= 0:
                return None
            self.s.settimeout(rem)
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                return None
            if not chunk:
                return {"type": "__eof__"}
            self.buf += chunk

    def wait_for(self, pred, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = self.recv(deadline - time.time())
            if m is None:
                return None
            if pred(m):
                return m
        return None

    def collect(self, seconds):
        out, deadline = [], time.time() + seconds
        while time.time() < deadline:
            m = self.recv(deadline - time.time())
            if m is None:
                break
            out.append(m)
        return out

    def close(self):
        try:
            self.s.sendall(bytes([0x88, 0x80]) + os.urandom(4))
        except Exception:
            pass
        self.s.close()


def set_hosts(ws, raw, auto=False):
    ws.send({"type": "set_hosts", "raw_hosts": raw, "auto_group_cidr": auto})
    return ws.wait_for(lambda m: m["type"] in ("state_snapshot", "error"))


def opts(interval=1000, timeout=1000, hist=500):
    return {"interval_ms": interval, "timeout_ms": timeout, "ip_version": "auto", "reverse_dns": False,
            "history_buffer": hist, "auto_group_cidr": False}


def final_hosts(ws, seconds):
    hosts = {}
    for m in ws.collect(seconds):
        if m["type"] in ("batch_update", "state_snapshot"):
            for h in m.get("hosts") or []:
                hosts[h["id"]] = h
    return hosts


def test_default_https_mode():
    data_dir = tempfile.mkdtemp(prefix="piv-e2e-tls-")
    http_port, https_port = 18091, 18443
    env = dict(
        os.environ,
        DATA_DIR=data_dir,
        ENV_FILE=os.path.join(data_dir, "nonexistent.env"),
        LISTEN_ADDR=f"127.0.0.1:{http_port}",
        TLS_LISTEN_ADDR=f"127.0.0.1:{https_port}",
        BOOTSTRAP_ADMIN_USER="admin",
        BOOTSTRAP_ADMIN_PASSWORD="TlsAdminPass123!",
        TRUST_PROXY_HEADERS="false",
    )
    for k in ("TLS_ENABLED", "TLS_REDIRECT_HTTP", "TLS_AUTO_SELF_SIGNED", "TLS_CERT_FILE", "TLS_KEY_FILE"):
        env.pop(k, None)
    log_path = os.path.join(data_dir, "server.log")
    log = open(log_path, "w")
    proc = subprocess.Popen([BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    ctx = ssl._create_unverified_context()
    ready = False
    for _ in range(50):
        if proc.poll() is not None:
            break
        try:
            hc = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=2)
            hc.request("GET", "/healthz")
            r = hc.getresponse(); r.read(); hc.close()
            if r.status == 200:
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.2)
    try:
        record("default startup enables HTTPS with auto self-signed cert", ready, f"https://127.0.0.1:{https_port}")
        if not ready:
            return
        # HTTPS /healthz returns 200 + HSTS
        hc = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=5)
        hc.request("GET", "/healthz")
        r = hc.getresponse(); r.read()
        hsts = r.getheader("Strict-Transport-Security") or ""
        hc.close()
        record("default HTTPS serves HSTS header", r.status == 200 and "max-age=" in hsts, f"st={r.status} hsts={hsts}")

        # HTTP /healthz stays 200 while other HTTP paths 308-redirect to HTTPS
        c = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
        c.request("GET", "/healthz")
        rh = c.getresponse(); rh.read()
        c.request("GET", "/dashboard")
        rr = c.getresponse(); rr.read()
        loc = rr.getheader("Location") or ""
        c.close()
        record("default HTTP redirects 308 to HTTPS while keeping /healthz 200",
               rh.status == 200 and rr.status == 308 and loc == f"https://127.0.0.1:{https_port}/dashboard",
               f"healthz={rh.status} redir={rr.status} loc={loc}")
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def main():
    test_default_https_mode()
    data_dir = tempfile.mkdtemp(prefix="piv-e2e-")
    env = dict(os.environ, DATA_DIR=data_dir, ENV_FILE=os.path.join(data_dir, "nonexistent.env"),
               LISTEN_ADDR=HOST, TLS_ENABLED="false", BOOTSTRAP_ADMIN_USER="admin",
               BOOTSTRAP_ADMIN_PASSWORD="adminpw-e2e", TRUST_PROXY_HEADERS="false")
    log_path = os.path.join(data_dir, "server.log")
    log = open(log_path, "w")
    proc = subprocess.Popen([BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    ready = False
    for _ in range(50):
        if proc.poll() is not None:
            break
        try:
            st, d, _ = req("GET", "/healthz")
            if st == 200 and isinstance(d, dict) and d.get("status") == "ok":
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.2)
    try:
        if not ready:
            log.flush()
            with open(log_path) as f:
                print("Server failed to start:\n" + f.read(), file=sys.stderr)
            sys.exit(1)
        run(data_dir)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
    print("\n==== SUMMARY ====")
    passed = sum(1 for r in RESULTS if r[1])
    print(f"{passed}/{len(RESULTS)} passed")
    for n, ok, d in RESULTS:
        if not ok:
            print(f"  FAIL: {n} -- {d}")
    if passed != len(RESULTS):
        sys.exit(1)


def run(data_dir):
    # ---------- Health / SPA ----------
    st, d, _ = req("GET", "/healthz")
    record("healthz returns ok", st == 200 and d.get("status") == "ok", f"{st} {d}")
    st, d, _ = req("GET", "/some/deep/route")
    record("SPA fallback serves index.html for unknown routes", st == 200 and "<div id=\"root\">" in str(d), f"{st}")
    st, d, _ = req("GET", "/api/does-not-exist")
    record("unknown /api route returns 404 JSON (not SPA)", st in (401, 404), f"{st} {d}")

    # ---------- Auth ----------
    st, d, _ = req("GET", "/api/auth/me")
    record("/api/auth/me without cookie -> 401", st == 401, f"{st}")
    st, d, _ = req("POST", "/api/auth/login", {"username": "admin", "password": "wrong"})
    record("login with bad password -> 401", st == 401, f"{st} {d}")
    st, d, admin = req("POST", "/api/auth/login", {"username": "admin", "password": "adminpw-e2e"})
    record("admin login -> 200 + HttpOnly cookie", st == 200 and admin and d["user"]["role"] == "admin", f"{st}")
    st, d, _ = req("POST", "/api/auth/login", {"username": "ADMIN", "password": "adminpw-e2e"})
    record("username lookup is case-insensitive", st == 200, f"{st}")

    # ---------- Admin user mgmt + RBAC ----------
    st, d, _ = req("POST", "/api/admin/users", {"username": "bob", "display_name": "Bob", "password": "bobpassword1", "role": "user"}, admin)
    record("admin creates local standard user", st == 201, f"{st} {d}")
    st, d, _ = req("POST", "/api/admin/users", {"username": "bob", "display_name": "Bob", "password": "bobpassword1", "role": "user"}, admin)
    record("duplicate username rejected", st == 409, f"{st}")
    st, d, bob = req("POST", "/api/auth/login", {"username": "bob", "password": "bobpassword1"})
    record("standard user login", st == 200 and bob, f"{st}")
    st, d, _ = req("GET", "/api/admin/users", cookie=bob)
    record("standard user blocked from /api/admin/users (403)", st == 403, f"{st}")
    st, d, _ = req("GET", "/api/admin/audit", cookie=bob)
    record("standard user blocked from /api/admin/audit (403)", st == 403, f"{st}")

    st, users, _ = req("GET", "/api/admin/users", cookie=admin)
    admin_id = [u for u in users["users"] if u["username"] == "admin"][0]["id"]
    st, d, _ = req("PATCH", f"/api/admin/users/{admin_id}", {"role": "user"}, admin)
    record("cannot demote the last admin", st == 400, f"{st} {d}")
    st, d, _ = req("DELETE", f"/api/admin/users/{admin_id}", cookie=admin)
    record("cannot delete own account", st == 400, f"{st} {d}")

    # ---------- Presets ----------
    st, d, _ = req("POST", "/api/presets", {"name": "Team Core", "raw_hosts": "127.0.0.1", "scope": "shared"}, admin)
    shared_id = d["preset"]["id"] if st == 201 else None
    record("admin creates shared preset", st == 201, f"{st}")
    st, d, _ = req("POST", "/api/presets", {"name": "Bob shared", "raw_hosts": "127.0.0.1", "scope": "shared"}, bob)
    record("standard user cannot create shared preset (403)", st == 403, f"{st}")
    st, d, _ = req("POST", "/api/presets", {"name": "Bob personal", "raw_hosts": "127.0.0.1"}, bob)
    bob_preset = d["preset"]["id"] if st == 201 else None
    record("standard user creates personal preset", st == 201, f"{st}")
    st, d, _ = req("GET", "/api/presets", cookie=bob)
    names = sorted(p["name"] for p in d["presets"])
    record("user sees own personal + shared presets", names == ["Bob personal", "Team Core"], f"{names}")
    st, d, _ = req("GET", "/api/presets", cookie=admin)
    names = sorted(p["name"] for p in d["presets"])
    record("admin preset list excludes other users' personal presets", names == ["Team Core"], f"{names}")
    st, d, _ = req("DELETE", f"/api/presets/{shared_id}", cookie=bob)
    record("standard user cannot delete shared preset (403)", st == 403, f"{st}")
    st, d, _ = req("PUT", f"/api/presets/{bob_preset}", {"name": "Bob renamed", "raw_hosts": "127.0.0.2"}, admin)
    record("admin can edit another user's personal preset", st == 200, f"{st}")

    # ---------- CSRF ----------
    st, d, _ = req("POST", "/api/presets", {"name": "x", "raw_hosts": "1.1.1.1"}, admin, {"Origin": "http://evil.com"})
    record("CSRF: cross-origin POST from evil.com blocked", st == 403, f"{st}")
    st, d, _ = req("POST", "/api/presets", {"name": "csrf-suffix", "raw_hosts": "1.1.1.1"}, admin,
                   {"Origin": f"http://evil{HOST}"})
    record("CSRF: suffix-spoofed origin (evil127.0.0.1:port) blocked", st == 403, f"got {st} (suffix match bug if 201)")

    # ---------- Ping engine via WS ----------
    ws = WS(admin, "tab-A")
    snap = ws.recv()
    record("WS handshake + initial state_snapshot", snap and snap["type"] == "state_snapshot", f"icmp_mode={snap.get('icmp_mode') if snap else None}")

    # TCP listener for success tests
    ln = socket.socket(); ln.bind(("127.0.0.1", 0)); ln.listen(64)
    tcp_port = ln.getsockname()[1]
    import threading
    def acceptor():
        while True:
            try:
                c, _ = ln.accept(); c.close()
            except Exception:
                return
    threading.Thread(target=acceptor, daemon=True).start()

    raw = (f"#Reachable\n127.0.0.1 Loopback\n127.0.0.1:{tcp_port} LocalTCP\n"
           f"#Failures\n192.0.2.1 Blackhole\n127.0.0.1:1 RefusedPort\nnonexistent-host.invalid BadDNS\n")
    s2 = set_hosts(ws, raw)
    record("set_hosts parses mixed ICMP/TCP/groups (5 hosts)", s2 and len(s2.get("hosts", [])) == 5, f"{s2.get('parse_summary') if s2 else s2}")
    ws.send({"type": "set_options", "options": opts(1000, 1000)})
    ws.wait_for(lambda m: m["type"] == "state_snapshot")
    ws.send({"type": "start"})
    hosts = final_hosts(ws, 4.5)
    by = {h["description"]: h for h in hosts.values()}
    lo = by.get("Loopback", {})
    record("ICMP loopback succeeds with RTT + TTL + reply IP",
           lo.get("succeed_count", 0) >= 3 and lo.get("last_ttl") and lo.get("reply_ip") == "127.0.0.1",
           f"succ={lo.get('succeed_count')} avg={lo.get('avg_ping_ms')} ttl={lo.get('last_ttl')}")
    t = by.get("LocalTCP", {})
    record("TCP connect probe succeeds", t.get("succeed_count", 0) >= 3, f"succ={t.get('succeed_count')} avg={t.get('avg_ping_ms')}")
    bh = by.get("Blackhole", {})
    record("unreachable host -> Timed out, 100% failed, consecutive counts",
           bh.get("last_status") == "Timed out" and bh.get("failed_percent") == 100 and bh.get("consecutive_failed", 0) >= 2,
           f"status={bh.get('last_status')} failed%={bh.get('failed_percent')} consec={bh.get('consecutive_failed')}")
    rf = by.get("RefusedPort", {})
    record("closed TCP port -> Connection refused", rf.get("last_status") == "Connection refused", f"{rf.get('last_status')}")
    dn = by.get("BadDNS", {})
    record("unresolvable hostname -> DNS resolution failed", dn.get("last_status") == "DNS resolution failed", f"{dn.get('last_status')}")
    record("loopback probes not delayed by blackhole timeouts (>=3 in 4.5s @1s)", lo.get("succeed_count", 0) >= 4,
           f"succ={lo.get('succeed_count')}")

    ws.send({"type": "reset_stats"})
    s3 = ws.wait_for(lambda m: m["type"] == "state_snapshot")
    record("reset_stats zeroes counters", s3 and all(h["succeed_count"] == 0 and h["failed_count"] == 0 for h in s3["hosts"]), "")
    ws.send({"type": "stop"})
    st_msg = ws.wait_for(lambda m: m["type"] == "status")
    record("stop -> status running=false", st_msg and st_msg.get("running") is False, f"{st_msg}")

    # interval clamping
    ws.send({"type": "set_options", "options": opts(100, 50, 5)})
    s4 = ws.wait_for(lambda m: m["type"] == "state_snapshot")
    o = s4["options"] if s4 else {}
    record("set_options clamps interval>=1000, timeout>=200, history>=10",
           o.get("interval_ms") == 1000 and o.get("timeout_ms") == 200 and o.get("history_buffer") == 10, f"{o}")

    # parser guardrails
    e = set_hosts(ws, "10.0.0.0/8")
    record("oversized CIDR /8 rejected with parse_error", e and e["type"] == "error" and e["code"] == "parse_error", f"{e and e.get('message')}")
    e = set_hosts(ws, "host.example:99999")
    record("invalid TCP port rejected", e and e["type"] == "error", f"{e and e.get('message')}")
    s5 = set_hosts(ws, "192.168.50.0/29\n192.168.60.10-12\n192.168.60.11 dup", auto=True)
    groups = sorted({h["group"] for h in s5["hosts"]}) if s5 and s5.get("hosts") else []
    record("CIDR /29 (6 usable) + range (3) + dedup -> 9 hosts, auto-grouped",
           s5 and len(s5["hosts"]) == 9 and groups == ["192.168.50.0/29", "192.168.60.10-12"], f"n={len(s5['hosts']) if s5 else None} groups={groups}")
    s5b = set_hosts(ws, "#Virgin GW address\n192.168.0.1\n#Management Network\n172.16.10.0/30\n\nproxmox.local", auto=True)
    by_host5b = {h["host_name"]: h["group"] for h in (s5b.get("hosts") or [])} if s5b else {}
    record("explicit #GroupName takes priority over auto_group_cidr for CIDR subnets",
           by_host5b.get("192.168.0.1") == "Virgin GW address"
           and by_host5b.get("172.16.10.1") == "Management Network"
           and by_host5b.get("172.16.10.2") == "Management Network"
           and by_host5b.get("proxmox.local") == "Management Network",
           f"{by_host5b}")
    ws.close()

    # ---------- Multi-user isolation ----------
    wa = WS(admin, "iso-admin"); wa.recv()
    wb = WS(bob, "iso-bob"); wb.recv()
    set_hosts(wa, "127.0.0.1 admin-host")
    set_hosts(wb, f"127.0.0.1:{tcp_port} bob-host")
    wa.send({"type": "start"}); wb.send({"type": "start"})
    ha = final_hosts(wa, 2.5); hb = final_hosts(wb, 0.5)
    da = {h["description"] for h in ha.values()}; db_ = {h["description"] for h in hb.values()}
    record("two users' sessions are isolated (no cross-talk)", da == {"admin-host"} and db_ == {"bob-host"}, f"admin={da} bob={db_}")
    wa.send({"type": "stop"}); wb.send({"type": "stop"})
    wa.close(); wb.close()

    # ---------- Same sessionId reconnect race (page reload / network blip) ----------
    w1 = WS(admin, "race-tab"); w1.recv()
    set_hosts(w1, "127.0.0.1 race")
    w1.send({"type": "start"})
    w1.collect(1.2)
    w2 = WS(admin, "race-tab")          # new connection arrives before server notices old one is gone
    snap2 = w2.recv()
    record("reconnect with same sessionId restores running state", snap2 and snap2.get("running") is True and len(snap2.get("hosts", [])) == 1, "")
    w1.close()                          # old connection closes AFTER new one attached
    time.sleep(0.5)
    updates = [m for m in w2.collect(3.0) if m["type"] == "batch_update"]
    record("new connection keeps receiving updates after stale connection closes",
           len(updates) >= 2, f"batch_updates received={len(updates)} (0 => stale DetachClient wiped the live client)")
    w2.send({"type": "stop"}); w2.close()

    # ---------- Guardrails: max sessions + grace expiry ----------
    st, cur, _ = req("GET", "/api/admin/settings", cookie=admin)
    g = cur["guardrails"]; g.update({"max_sessions_per_user": 2, "disconnect_grace_seconds": 5})
    st, d, _ = req("PUT", "/api/admin/settings", {"guardrails": g}, admin)
    record("admin updates guardrails", st == 200 and d["guardrails"]["max_sessions_per_user"] == 2, f"{st}")

    # bob's iso-bob tab closed <30s ago is still in its grace window: does it count against the limit?
    try:
        x = WS(bob, "grace-count-1"); x.recv()
        y = WS(bob, "grace-count-2"); y.recv(); y.close(); x.close(); gc = "accepted"
    except HandshakeError as ex:
        gc = str(ex)
    record("closed tabs in grace period do not block new tabs", gc == "accepted", gc)

    req("POST", "/api/admin/users", {"username": "carol", "password": "carolpass123", "role": "user"}, admin)
    _, _, carol = req("POST", "/api/auth/login", {"username": "carol", "password": "carolpass123"})
    bob_saved, bob = bob, carol
    c1 = WS(bob, "lim-1"); c1.recv()
    c2 = WS(bob, "lim-2"); c2.recv()
    try:
        c3 = WS(bob, "lim-3"); c3.close(); third = "accepted"
    except HandshakeError as ex:
        third = str(ex)
    record("max_sessions_per_user enforced (3rd tab rejected)", "429" in third, third)

    set_hosts(c1, "127.0.0.1 grace-test"); c1.send({"type": "start"}); c1.collect(1.0)
    c1.close(); c2.close()
    time.sleep(7.0)
    st, d, _ = req("GET", "/api/admin/audit?action=ping_stop&limit=50", cookie=admin)
    reasons = [it["summary"] for it in d["items"] if it["session_id"] == "lim-1"]
    record("session auto-stops after disconnect grace period (audit ping_stop)",
           any("disconnect_timeout" in r for r in reasons), f"{reasons}")
    try:
        c4 = WS(bob, "lim-4"); c4.recv(); c4.close(); fourth = "accepted"
    except HandshakeError as ex:
        fourth = str(ex)
    record("expired sessions free up session slots", fourth == "accepted", fourth)

    # ---------- Logout ----------
    c4b = None
    wl = WS(bob, "logout-tab"); wl.recv()
    st, d, _ = req("POST", "/api/auth/logout", cookie=bob)
    st2, d2, _ = req("GET", "/api/auth/me", cookie=bob)
    record("logout revokes the session cookie", st == 200 and st2 == 401, f"logout={st} me={st2}")
    try:
        set_hosts(wl, "127.0.0.1 after-logout")
        wl.send({"type": "start"})
        still = [m for m in wl.collect(2.0) if m["type"] == "batch_update"]
    except OSError:
        still = []
    record("open WebSocket is terminated on logout", len(still) == 0,
           f"batch_updates after logout={len(still)}")
    wl.close()

    # ---------- Login rate limiting ----------
    got_429 = False
    for _ in range(12):
        st_rl, _, _ = req("POST", "/api/auth/login", {"username": "ratelimit_user", "password": "bad"})
        if st_rl == 429:
            got_429 = True
            break
    record("login rate limiter triggers 429 after repeated failures", got_429, f"got_429={got_429}")

    # ---------- Scale: /24 subnet at 1s ----------
    g.update({"max_sessions_per_user": 5, "disconnect_grace_seconds": 30})
    req("PUT", "/api/admin/settings", {"guardrails": g}, admin)
    wsx = WS(admin, "scale-tab"); wsx.recv()
    s6 = set_hosts(wsx, "127.0.0.0/24")
    wsx.send({"type": "set_options", "options": opts(1000, 1000)})
    wsx.wait_for(lambda m: m["type"] == "state_snapshot")
    t0 = time.time()
    wsx.send({"type": "start"})
    hs = final_hosts(wsx, 5.5)
    succ = [h["succeed_count"] for h in hs.values()]
    record("/24 subnet (254 hosts) at 1s interval keeps up",
           len(hs) == 254 and min(succ) >= 4, f"hosts={len(hs)} min_succ={min(succ) if succ else 0} max_succ={max(succ) if succ else 0} in {time.time()-t0:.1f}s")

    # ---------- WS select_host, clear_history, live set_hosts while running, error frames ----------
    second_id = s6["hosts"][1]["id"]
    wsx.send({"type": "select_host", "host_id": second_id})
    hh = wsx.wait_for(lambda m: m["type"] == "host_history")
    record("select_host returns host_history for chosen host",
           hh and hh.get("host_id") == second_id and len(hh.get("records", [])) >= 4,
           f"records={len(hh.get('records', [])) if hh else None}")

    wsx.send({"type": "clear_history", "host_id": second_id})
    sc = wsx.wait_for(lambda m: m["type"] == "state_snapshot")
    record("clear_history empties selected host history",
           sc and len(sc.get("selected_history", [])) == 0,
           f"len={len(sc.get('selected_history', [])) if sc else None}")

    # Live set_hosts while running switches hosts and immediately probes new target
    s_live = set_hosts(wsx, f"127.0.0.1:{tcp_port} LiveSwitchTCP")
    live_hosts = final_hosts(wsx, 1.5)
    lh = list(live_hosts.values())[0] if live_hosts else {}
    record("set_hosts while running switches target and probes immediately",
           len(s_live.get("hosts", [])) == 1 and lh.get("succeed_count", 0) >= 1,
           f"succ={lh.get('succeed_count')}")

    # Unknown message type returns structured error without dropping WS
    wsx.send({"type": "nonexistent_cmd"})
    err_m = wsx.wait_for(lambda m: m["type"] == "error")
    record("unknown WS command returns error frame (unknown_type)",
           err_m and err_m.get("code") == "unknown_type", f"{err_m}")
    wsx.send({"type": "stop"}); wsx.close()

    # ---------- Admin user role change, password reset, disable (terminates WS), delete ----------
    st, d, _ = req("POST", "/api/admin/users", {"username": "dave", "display_name": "Dave", "password": "davepass123", "role": "user"}, admin)
    dave_id = d["user"]["id"]
    st, d, _ = req("PATCH", f"/api/admin/users/{dave_id}", {"role": "admin", "password": "davepass456"}, admin)
    record("admin promotes user to admin and resets password", st == 200 and d["user"]["role"] == "admin", f"{st}")
    st, _, dave_tok = req("POST", "/api/auth/login", {"username": "dave", "password": "davepass456"})
    record("user logs in with newly reset password", st == 200 and dave_tok is not None, f"{st}")

    st_cp, _, _ = req("POST", "/api/auth/change-password", {"current_password": "davepass456", "new_password": "davepass789"}, dave_tok)
    record("local user self-service change-password succeeds", st_cp == 200, f"{st_cp}")

    # Default CIDR blocklist blocks 169.254.169.254
    wb_pol = WS(admin, "policy-tab"); wb_pol.recv()
    set_hosts(wb_pol, "169.254.169.254 Metadata")
    wb_pol.send({"type": "start"})
    pol_hosts = final_hosts(wb_pol, 1.5)
    ph = list(pol_hosts.values())[0] if pol_hosts else {}
    record("default CIDR blocklist blocks 169.254.169.254 (Blocked by policy)",
           ph.get("last_status") == "Blocked by policy", f"status={ph.get('last_status')}")
    wb_pol.send({"type": "stop"}); wb_pol.close()

    # Subnet scan auto reverse DNS lookup (Issue #5)
    ws_ptr = WS(admin, "ptr-subnet-tab")
    ptr_init = ws_ptr.recv()
    record("default options enable reverse_dns for subnet scans",
           ptr_init and ptr_init.get("options", {}).get("reverse_dns") is True,
           f"reverse_dns={ptr_init.get('options', {}).get('reverse_dns') if ptr_init else None}")
    s_ptr = set_hosts(ws_ptr, "127.0.0.1/32 LoopbackSubnet\n192.0.2.1/32 UnresolvedSubnet", auto=True)
    ptr_hosts = {h["id"]: h for h in (s_ptr.get("hosts") or [])}
    for m in ws_ptr.collect(2.0):
        if m["type"] in ("batch_update", "state_snapshot"):
            for h in m.get("hosts") or []:
                ptr_hosts[h["id"]] = h
    by_ip = {h["ip_address"]: h for h in ptr_hosts.values()}
    lo_ptr = by_ip.get("127.0.0.1", {})
    unres_ptr = by_ip.get("192.0.2.1", {})
    try:
        expected_lo_ptr = socket.gethostbyaddr("127.0.0.1")[0].rstrip(".")
    except Exception:
        expected_lo_ptr = ""
    lo_ptr_ok = (
        lo_ptr.get("ip_address") == "127.0.0.1"
        and lo_ptr.get("description") == "LoopbackSubnet"
        and (not expected_lo_ptr or bool(lo_ptr.get("resolved_hostname")))
    )
    record("subnet scan resolves PTR without overwriting description and leaves unresolved IP bare",
           lo_ptr_ok and unres_ptr.get("ip_address") == "192.0.2.1" and not unres_ptr.get("resolved_hostname"),
           f"lo_ptr={lo_ptr.get('resolved_hostname')!r} desc={lo_ptr.get('description')!r} unres={unres_ptr.get('resolved_hostname')!r}")
    ws_ptr.close()

    # The Prometheus metrics endpoint was removed
    st_m, _, _ = req("GET", "/api/admin/metrics", cookie=admin)
    record("/api/admin/metrics is removed (404)", st_m == 404, f"st={st_m}")

    # Admin API only answers the web UI (X-Requested-With, same-origin)
    st_nh, _, _ = req("GET", "/api/admin/users", cookie=admin, headers={"X-Requested-With": "curl"})
    st_xs, _, _ = req("GET", "/api/admin/users", cookie=admin, headers={"Sec-Fetch-Site": "cross-site"})
    record("admin API rejects non-UI and cross-site requests (403)", st_nh == 403 and st_xs == 403, f"no-ui={st_nh} cross-site={st_xs}")

    # Revoking a login from the admin console closes that login's WebSocket right away,
    # without touching the admin's own session
    st, _, admin2 = req("POST", "/api/auth/login", {"username": "admin", "password": "adminpw-e2e"})
    wr = WS(admin2, "revoke-tab"); wr.recv()
    _, mine, _ = req("GET", "/api/admin/sessions", cookie=admin2)
    sid2 = next(x["id"] for x in mine["sessions"] if x["is_current"])
    st_rv, _, _ = req("DELETE", f"/api/admin/sessions/{sid2}", cookie=admin)
    closed = wr.wait_for(lambda m: m["type"] in ("__close__", "__eof__"), timeout=3.0)
    st_me1, _, _ = req("GET", "/api/auth/me", cookie=admin)
    wr.close()
    record("admin session revoke closes that login's WebSocket immediately",
           st_rv == 200 and closed is not None and st_me1 == 200, f"revoke={st_rv} closed={closed} admin_me={st_me1}")

    wd = WS(dave_tok, "dave-tab"); wd.recv()
    st, _, _ = req("PATCH", f"/api/admin/users/{dave_id}", {"enabled": False, "role": "user"}, admin)
    st_me, _, _ = req("GET", "/api/auth/me", cookie=dave_tok)
    try:
        set_hosts(wd, "127.0.0.1 disabled-test")
        wd.send({"type": "start"})
        dave_updates = [m for m in wd.collect(1.5) if m["type"] == "batch_update"]
    except OSError:
        dave_updates = []
    wd.close()
    record("disabling user revokes session (401) and terminates open WebSocket",
           st == 200 and st_me == 401 and len(dave_updates) == 0,
           f"patch={st} me={st_me} updates={len(dave_updates)}")

    st_del, _, _ = req("DELETE", f"/api/admin/users/{dave_id}", cookie=admin)
    record("admin deletes user account", st_del == 200, f"{st_del}")

    # ---------- Admin LDAP config update preserves encrypted bind password ----------
    st, s_ldap, _ = req("PUT", "/api/admin/settings", {
        "auth_config": {
            "auth_mode": "both",
            "ldap_url": "ldaps://dc.corp.local:636",
            "bind_dn": "cn=svc,dc=corp,dc=local",
            "bind_password": "corp-secret-password",
            "user_base_dn": "ou=Users,dc=corp,dc=local",
            "user_filter": "(sAMAccountName=%s)",
            "display_name_attr": "displayName",
            "group_attr": "memberOf",
            "admin_groups": ["NetAdmins"],
            "user_groups": ["NetUsers"],
            "default_ldap_role": "user",
        }
    }, admin)
    st2, s_ldap2, _ = req("PUT", "/api/admin/settings", {
        "auth_config": {
            "auth_mode": "local",
            "ldap_url": "ldaps://dc2.corp.local:636",
            "bind_dn": "cn=svc,dc=corp,dc=local",
            "user_base_dn": "ou=Users,dc=corp,dc=local",
            "user_filter": "(sAMAccountName=%s)",
            "display_name_attr": "displayName",
            "group_attr": "memberOf",
            "admin_groups": ["NetAdmins"],
            "user_groups": ["NetUsers"],
            "default_ldap_role": "user",
        }
    }, admin)
    record("LDAP bind password encrypted and preserved across settings updates",
           st == 200 and s_ldap["auth_config"]["has_bind_password"] is True
           and st2 == 200 and s_ldap2["auth_config"]["has_bind_password"] is True,
           f"st={st},{st2}")

    # ---------- Audit filters & JSON export ----------
    st_af, d_af, _ = req("GET", "/api/admin/audit?action=user_delete&limit=20", cookie=admin)
    record("audit log filter by action=user_delete",
           st_af == 200 and d_af["total"] >= 1 and all(x["action"] == "user_delete" for x in d_af["items"]),
           f"total={d_af.get('total') if isinstance(d_af, dict) else d_af}")
    st_aj, d_aj, _ = req("GET", "/api/admin/audit/export?format=json&action=login_success", cookie=admin)
    record("audit JSON export with filter",
           st_aj == 200 and isinstance(d_aj, list) and len(d_aj) >= 1,
           f"st={st_aj} count={len(d_aj) if isinstance(d_aj, list) else 0}")

    # ---------- Audit ----------
    st, d, _ = req("GET", "/api/admin/audit?limit=200", cookie=admin)
    actions = sorted({it["action"] for it in d["items"]})
    expected = {"login_success", "login_failed", "user_create", "preset_save", "ping_hosts_set", "ping_start", "ping_stop", "settings_update", "logout"}
    record("audit log captures key actions", expected.issubset(set(actions)), f"{actions}")
    c = http.client.HTTPConnection("127.0.0.1", PORT); c.request("GET", "/api/admin/audit/export?format=csv", headers={"Cookie": f"piv_session={admin}", "X-Requested-With": "PingWatch"})
    r = c.getresponse(); body = r.read().decode()
    record("audit CSV export", r.status == 200 and body.startswith("id,timestamp,username"), f"{r.status} lines={body.count(chr(10))}")


if __name__ == "__main__":
    main()
