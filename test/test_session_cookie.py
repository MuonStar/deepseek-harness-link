"""账号会话 Cookie 端到端：登录下发 Cookie、刷新后凭 Cookie 继续、调退出即失效。

跑法（任意平台都一样，本文件自包含）：

    python test/test_session_cookie.py

为什么要有这条链路：远控页刷新后 JS 里的令牌就没了。把令牌放进 sessionStorage
会被同源的被控端 iframe 读走，所以改成 relay 下发 HttpOnly Cookie——页面脚本
读不到，浏览器自己带上。代价是 Cookie 的 Path 只能是 /（反代剥掉了挂载前缀），
于是它会跟着 /ui/<host>/ 请求进来，必须由隧道层在转发前摘掉。

覆盖：
  1. policy：默认 Cookie 名、非法名、同名冲突
  2. 登录/注册都下发 Cookie，属性齐全（HttpOnly / SameSite=Lax / Path=/ / Max-Age）
  3. Secure 由 X-Forwarded-Proto 决定（本机直连不带，https 反代带）
  4. 只带 Cookie（无 Authorization）能过 /account/me、/hosts、/ui/ticket
  5. 伪造 Cookie 401；Authorization 头优先于 Cookie
  6. 退出：Cookie 被清空且服务端会话已吊销
  7. 隧道转发给被控端的 Cookie 头里没有中继自己的两条凭证，业务 Cookie 保留
"""

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402

from relay import policy as policy_mod
from relay import tunnel
from relay import uiticket
from relay.accounts import Accounts
from relay.api import serve
from relay.store import Store
from relay.tunnel import start_tunnel_server

PASS = 0
FAIL = 0

SECRET = "session-cookie-secret-xyz"
GOOD_PW = "Abcdef123456"
COOKIE = "dsh-link-session"


def check(name, fn):
    global PASS, FAIL
    try:
        fn()
        PASS += 1
        print("  OK  " + name)
    except Exception as e:
        FAIL += 1
        print("  FAIL " + name + ": " + str(e))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def call(base, method, path, body=None, auth=None, headers=None):
    """返回 (状态码, JSON, 响应头)。响应头用来读 Set-Cookie。"""
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    if auth:
        hdrs["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode()), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            j = json.loads(raw)
        except ValueError:
            j = {"_raw": raw}
        return e.code, j, e.headers


def set_cookies(headers):
    return headers.get_all("Set-Cookie") or []


def session_cookie(headers):
    """取会话 Cookie 的那一条 Set-Cookie（没有就返回空串）。"""
    for ck in set_cookies(headers):
        if ck.split("=", 1)[0].strip() == COOKIE:
            return ck
    return ""


def cookie_value(headers):
    ck = session_cookie(headers)
    return ck.split(";", 1)[0].partition("=")[2] if ck else ""


def raw_http(port, path, headers=None):
    lines = ["GET %s HTTP/1.1" % path, "Host: 127.0.0.1:%d" % port]
    for k, v in (headers or {}).items():
        lines.append("%s: %s" % (k, v))
    lines.append("Connection: close")
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    try:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))
        chunks = []
        while True:
            got = s.recv(65536)
            if not got:
                break
            chunks.append(got)
        return b"".join(chunks)
    finally:
        try:
            s.close()
        except OSError:
            pass


def ws_frame(opcode, payload=b""):
    n = len(payload)
    if n < 126:
        return bytes([0x80 | opcode, n]) + payload
    return bytes([0x80 | opcode, 126]) + struct.pack(">H", n) + payload


class RecordingTunnel:
    """最小被控端：握手 + 记下收到的请求头 + 回 200。"""

    def __init__(self, port, host, secret, body=b"COOKIE-STRIP-OK"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.body = body
        self.closed = False
        self.lock = threading.Lock()
        self.seen_headers = None
        req = ("GET /dsh-tunnel HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
               "Sec-WebSocket-Version: 13\r\n"
               "Authorization: Bearer %s.%s\r\nX-Host: %s\r\n\r\n"
               % (port, host, secret, host))
        self.sock.sendall(req.encode("latin1"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            got = self.sock.recv(4096)
            if not got:
                raise RuntimeError("隧道握手失败")
            buf += got
        assert b" 101 " in buf.split(b"\r\n")[0], buf[:120]
        threading.Thread(target=self._loop, daemon=True).start()

    def _send(self, data):
        with self.lock:
            if self.closed:
                return
            try:
                self.sock.sendall(data)
            except OSError:
                self.closed = True

    def _read_exact(self, n, buf):
        while len(buf[0]) < n:
            got = self.sock.recv(65536)
            if not got:
                raise ConnectionError("eof")
            buf[0] += got
        out, buf[0] = buf[0][:n], buf[0][n:]
        return out

    def _loop(self):
        buf = [b""]
        try:
            while not self.closed:
                hdr = self._read_exact(2, buf)
                op = hdr[0] & 0x0F
                masked = (hdr[1] & 0x80) != 0
                n = hdr[1] & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read_exact(2, buf))[0]
                mask = self._read_exact(4, buf) if masked else b""
                payload = self._read_exact(n, buf)
                if masked:
                    payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
                if op == 8:
                    break
                if op == 9:
                    self._send(ws_frame(10, payload))
                    continue
                if op == 1:
                    msg = json.loads(payload.decode())
                    if msg.get("t") == "req":
                        rid = msg["id"]
                        self.seen_headers = msg.get("headers")
                        self._send(ws_frame(1, json.dumps({
                            "t": "res-start", "id": rid, "status": 200,
                            "headers": [["Content-Type", "text/plain"],
                                        ["Content-Length", str(len(self.body))]]}).encode()))
                        self._send(ws_frame(2, struct.pack(">I", rid) + self.body))
                        self._send(ws_frame(1, json.dumps(
                            {"t": "res-end", "id": rid}).encode()))
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            self.closed = True

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


def header_pairs(seen):
    """隧道下发的 headers 可能是 dict 或 [[k, v], ...]，统一成小写键的 dict。"""
    out = {}
    if isinstance(seen, dict):
        items = seen.items()
    else:
        items = [(p[0], p[1]) for p in (seen or [])]
    for k, v in items:
        out[str(k).lower()] = v
    return out


def main():
    # ---------------- 1. policy ----------------
    def t_policy_default_name():
        pol = policy_mod.normalize(None)
        assert pol["session_cookie_name"] == COOKIE, pol["session_cookie_name"]

    def t_policy_rejects_bad_name():
        for bad in ("", "1bad", "has space", "x" * 42):
            try:
                policy_mod.normalize({"session_cookie_name": bad})
            except ValueError:
                continue
            raise AssertionError("非法 Cookie 名应被拒绝：%r" % bad)

    def t_policy_rejects_name_clash():
        try:
            policy_mod.normalize({"session_cookie_name": "dsh-link-ui"})
        except ValueError:
            return
        raise AssertionError("会话 Cookie 与门禁票据 Cookie 同名应被拒绝")

    def t_policy_cookie_path():
        assert policy_mod.normalize(None)["session_cookie_path"] == "/", "默认 Path 应是 /"
        assert policy_mod.normalize(
            {"session_cookie_path": "/dsh-relay/"})["session_cookie_path"] == "/dsh-relay", \
            "结尾斜杠应被去掉（浏览器语义等价，但根路径必须保留 /）"

    def t_policy_rejects_bad_cookie_path():
        for bad in ("dsh-relay", "", "/x;y", "/x y", "/x,y", '/x"y', "/x\ny"):
            try:
                policy_mod.normalize({"session_cookie_path": bad})
            except ValueError:
                continue
            raise AssertionError("非法 Cookie Path 应被拒绝：%r" % bad)

    check("policy：默认会话 Cookie 名", t_policy_default_name)
    check("policy：非法 Cookie 名被拒绝", t_policy_rejects_bad_name)
    check("policy：与门禁票据同名被拒绝", t_policy_rejects_name_clash)
    check("policy：Cookie Path 默认 / 且去掉结尾斜杠", t_policy_cookie_path)
    check("policy：非法 Cookie Path 被拒绝", t_policy_rejects_bad_cookie_path)

    # ---------------- 服务 ----------------
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "session-cookie.db")
    store = Store(db)
    pol = policy_mod.normalize({"ui_ticket_ttl_seconds": 300, "session_ttl_days": 7})
    accs = Accounts(store._conn, policy=pol)

    alice = accs.create_account("alice", GOOD_PW, "", 3)
    reg_alice = store.register("alice-pc", "A", "win", 3080, account_id=alice["id"])
    store.register("bob-pc", "B", "win", 3080, account_id=accs.create_account(
        "bob", GOOD_PW, "", 3)["id"])

    tunnel.set_ticket_secret(SECRET)
    api_port = free_port()
    srv = serve(store, "127.0.0.1", api_port, logger=lambda m: None,
                register_limit_per_hour=1000, accounts=accs,
                cfg={"registration": "open", "default_max_hosts": 3},
                policy=pol, ui_ticket_secret=SECRET)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    api = "http://127.0.0.1:%d" % api_port
    st = {}

    # ---------------- 2. 登录下发 Cookie ----------------
    def t_login_sets_cookie():
        code, body, hdrs = call(api, "POST", "/api/v1/account/login",
                                {"username": "alice", "password": GOOD_PW})
        assert code == 200 and body["ok"] is True, (code, body)
        ck = session_cookie(hdrs)
        assert ck, "登录必须下发会话 Cookie：%r" % (set_cookies(hdrs),)
        assert cookie_value(hdrs) == body["token"], "Cookie 里应是同一个令牌"
        for attr in ("HttpOnly", "SameSite=Lax", "Path=/"):
            assert attr in ck, "Cookie 缺少 %s：%r" % (attr, ck)
        assert "Max-Age=%d" % (7 * 86400) in ck, ck
        st["token"] = body["token"]

    def t_register_sets_cookie():
        code, body, hdrs = call(api, "POST", "/api/v1/account/register",
                                {"username": "carol", "password": GOOD_PW})
        assert code == 200 and body["ok"] is True, (code, body)
        ck = session_cookie(hdrs)
        assert ck and "HttpOnly" in ck, (set_cookies(hdrs),)

    # ---------------- 3. Secure 标记 ----------------
    def t_secure_follows_forwarded_proto():
        _, _, h1 = call(api, "POST", "/api/v1/account/login",
                        {"username": "alice", "password": GOOD_PW},
                        headers={"X-Forwarded-Proto": "https"})
        assert "Secure" in session_cookie(h1), "https 反代后面必须带 Secure"
        _, _, h2 = call(api, "POST", "/api/v1/account/login",
                        {"username": "alice", "password": GOOD_PW},
                        headers={"X-Forwarded-Proto": "http"})
        assert "Secure" not in session_cookie(h2), "明文反代后面不该带 Secure"

    def t_no_secure_on_loopback():
        _, _, hdrs = call(api, "POST", "/api/v1/account/login",
                          {"username": "alice", "password": GOOD_PW})
        assert "Secure" not in session_cookie(hdrs), \
            "本机直连（http 调试）不带 Secure，否则 Cookie 落不了"

    check("登录下发 HttpOnly 会话 Cookie", t_login_sets_cookie)
    check("注册同样下发会话 Cookie", t_register_sets_cookie)
    check("Secure 跟随 X-Forwarded-Proto", t_secure_follows_forwarded_proto)
    check("本机直连不带 Secure", t_no_secure_on_loopback)

    # ---------------- 4. 只带 Cookie 就能用 ----------------
    def t_me_with_cookie_only():
        code, body, _ = call(api, "GET", "/api/v1/account/me",
                             headers={"Cookie": COOKIE + "=" + st["token"]})
        assert code == 200 and body["username"] == "alice", (code, body)

    def t_hosts_with_cookie_only():
        code, body, _ = call(api, "GET", "/api/v1/hosts",
                             headers={"Cookie": COOKIE + "=" + st["token"]})
        assert code == 200, (code, body)
        names = sorted(h["username"] for h in body["hosts"])
        assert names == ["alice-pc"], "只能看到自己账号下的设备：%r" % (names,)

    def t_ui_ticket_with_cookie_only():
        code, body, _ = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc",
                             headers={"Cookie": COOKIE + "=" + st["token"]})
        assert code == 200 and body["ticket"].startswith("v1."), (code, body)
        st["ticket"] = body["ticket"]

    def t_device_code_with_cookie_only():
        code, body, _ = call(api, "POST", "/api/v1/device/code", {},
                             headers={"Cookie": COOKIE + "=" + st["token"]})
        assert code == 200 and body["ok"] is True, (code, body)

    check("只带 Cookie 过 /account/me", t_me_with_cookie_only)
    check("只带 Cookie 过 /hosts（只回自己的设备）", t_hosts_with_cookie_only)
    check("只带 Cookie 过 /ui/ticket", t_ui_ticket_with_cookie_only)
    check("只带 Cookie 过 /device/code", t_device_code_with_cookie_only)

    # ---------------- 5. 伪造与优先级 ----------------
    def t_forged_cookie_rejected():
        code, body, _ = call(api, "GET", "/api/v1/account/me",
                             headers={"Cookie": COOKIE + "=ses_not-a-real-token"})
        assert code == 401 and body["error"] == "not_logged_in", (code, body)

    def t_other_cookie_name_ignored():
        code, _, _ = call(api, "GET", "/api/v1/account/me",
                          headers={"Cookie": "dsh-link-ui=" + st["token"]})
        assert code == 401, "门禁票据 Cookie 不能当账号会话用"

    def t_header_wins_over_cookie():
        code, _, _ = call(api, "GET", "/api/v1/account/me",
                          auth="ses_bogus",
                          headers={"Cookie": COOKIE + "=" + st["token"]})
        assert code == 401, "Authorization 头优先：头里的令牌无效就该 401"

    def t_header_still_works():
        code, body, _ = call(api, "GET", "/api/v1/account/me", auth=st["token"])
        assert code == 200 and body["username"] == "alice", (code, body)

    check("伪造 Cookie 被拒", t_forged_cookie_rejected)
    check("门禁票据 Cookie 不能当会话用", t_other_cookie_name_ignored)
    check("Authorization 头优先于 Cookie", t_header_wins_over_cookie)
    check("Authorization 头仍然可用", t_header_still_works)

    # ---------------- 6. 退出 ----------------
    def t_logout_clears_and_revokes():
        tok = st["token"]
        code, body, hdrs = call(api, "POST", "/api/v1/account/logout", {},
                                headers={"Cookie": COOKIE + "=" + tok})
        assert code == 200 and body["ok"] is True, (code, body)
        ck = session_cookie(hdrs)
        assert ck, "退出必须下发清空 Cookie 的 Set-Cookie"
        assert "Max-Age=0" in ck, ck
        assert cookie_value(hdrs) == "", "清空后的 Cookie 值应为空：%r" % ck
        code, _, _ = call(api, "GET", "/api/v1/account/me",
                          headers={"Cookie": COOKIE + "=" + tok})
        assert code == 401, "退出后旧 Cookie 必须失效"

    check("退出清 Cookie 并吊销会话", t_logout_clears_and_revokes)

    # ---------------- 7. 隧道摘掉中继自己的 Cookie ----------------
    tun_port = free_port()
    start_tunnel_server("127.0.0.1", tun_port, store,
                        limits={"ui_require_session": True,
                                "deny_log_throttle_seconds": 0},
                        policy=pol, ticket_secret=SECRET)
    time.sleep(0.2)

    def t_tunnel_strips_relay_cookies():
        # 重新登录拿一条有效会话（上一条已被退出吊销）
        _, body, hdrs = call(api, "POST", "/api/v1/account/login",
                             {"username": "alice", "password": GOOD_PW})
        tok = cookie_value(hdrs) or body["token"]
        _, tb, _ = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc",
                        headers={"Cookie": COOKIE + "=" + tok})
        ticket = tb["ticket"]
        tun = RecordingTunnel(tun_port, "alice-pc", reg_alice["secret"])
        try:
            time.sleep(0.4)
            r = raw_http(tun_port, "/ui/alice-pc/", {"Cookie": "%s=%s; dsh-link-ui=%s; "
                                                     "dsh-auth=keep-me"
                                                     % (COOKIE, tok, ticket)})
            assert b" 200 " in r.split(b"\r\n")[0], r[:160]
            assert b"COOKIE-STRIP-OK" in r, r[-80:]
            seen = header_pairs(tun.seen_headers)
            cookie_hdr = seen.get("cookie", "")
            assert COOKIE not in cookie_hdr, \
                "账号会话 Cookie 绝不能转发给被控端：%r" % cookie_hdr
            assert "dsh-link-ui" not in cookie_hdr, \
                "门禁票据 Cookie 不能转发给被控端：%r" % cookie_hdr
            assert "dsh-auth=keep-me" in cookie_hdr, \
                "业务 Cookie 必须原样保留：%r" % cookie_hdr
        finally:
            tun.close()
            time.sleep(0.3)

    def t_tunnel_drops_header_when_only_relay_cookies():
        _, body, hdrs = call(api, "POST", "/api/v1/account/login",
                             {"username": "alice", "password": GOOD_PW})
        tok = cookie_value(hdrs) or body["token"]
        _, tb, _ = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc",
                        headers={"Cookie": COOKIE + "=" + tok})
        tun = RecordingTunnel(tun_port, "alice-pc", reg_alice["secret"])
        try:
            time.sleep(0.4)
            r = raw_http(tun_port, "/ui/alice-pc/",
                         {"Cookie": "%s=%s; dsh-link-ui=%s" % (COOKIE, tok, tb["ticket"])})
            assert b" 200 " in r.split(b"\r\n")[0], r[:160]
            seen = header_pairs(tun.seen_headers)
            assert "cookie" not in seen, \
                "只剩中继凭证时整条 Cookie 头都不该发给被控端：%r" % (seen.get("cookie"),)
        finally:
            tun.close()
            time.sleep(0.3)

    check("隧道不把会话/票据 Cookie 转发给被控端", t_tunnel_strips_relay_cookies)
    check("只剩中继凭证时整条 Cookie 头被丢弃", t_tunnel_drops_header_when_only_relay_cookies)

    # ---------------- 8. 收窄 Path（独立实例：serve() 的策略挂在类属性上） ----------------
    pol2 = policy_mod.normalize({"session_cookie_path": "/dsh-relay",
                                 "ui_ticket_ttl_seconds": 300})
    port2 = free_port()
    srv2 = serve(store, "127.0.0.1", port2, logger=lambda m: None,
                 register_limit_per_hour=1000, accounts=accs,
                 cfg={"registration": "open", "default_max_hosts": 3},
                 policy=pol2, ui_ticket_secret=SECRET)
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    time.sleep(0.3)
    api2 = "http://127.0.0.1:%d" % port2

    def t_narrow_path_login():
        code, body, hdrs = call(api2, "POST", "/api/v1/account/login",
                                {"username": "alice", "password": GOOD_PW})
        assert code == 200, (code, body)
        ck = session_cookie(hdrs)
        assert "Path=/dsh-relay" in ck, "收窄后 Cookie 的 Path 应是挂载前缀：%r" % ck
        st["token2"] = cookie_value(hdrs)

    def t_narrow_path_still_authenticates():
        # relay 自己按 Cookie 名取值，不看 Path；Path 只影响浏览器发不发
        code, body, _ = call(api2, "GET", "/api/v1/account/me",
                             headers={"Cookie": COOKIE + "=" + st["token2"]})
        assert code == 200 and body["username"] == "alice", (code, body)

    def t_narrow_path_logout_clears_same_path():
        # 清 Cookie 必须用同一个 Path，否则浏览器会留着旧的那条
        code, _, hdrs = call(api2, "POST", "/api/v1/account/logout", {},
                             headers={"Cookie": COOKIE + "=" + st["token2"]})
        assert code == 200, code
        ck = session_cookie(hdrs)
        assert "Path=/dsh-relay" in ck and "Max-Age=0" in ck, ck

    check("收窄 Path：登录下发 Path=/dsh-relay", t_narrow_path_login)
    check("收窄 Path：凭 Cookie 仍能过 /account/me", t_narrow_path_still_authenticates)
    check("收窄 Path：登出用同一个 Path 清 Cookie", t_narrow_path_logout_clears_same_path)
    srv2.shutdown()
    srv2.server_close()

    print("")
    print("通过 %d 项，失败 %d 项" % (PASS, FAIL))
    srv.shutdown()
    srv.server_close()
    if FAIL:
        sys.exit(1)


if __name__ == "__main__":
    main()
