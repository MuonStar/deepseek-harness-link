"""隧道 /ui 门禁测试：核心是「枚举 oracle 必须消失」。

跑法（任意平台都一样，本文件自包含）：

    python test/test_ui_gate.py

临时库由 test/_tmp.py 统一放到工作区的 _tmptest/ 下（见该文件里的说明：
本机系统 TEMP 不可写，tempfile.mkdtemp 产出的目录连 sqlite 都打不开）。

断言方式：所有"应当拒绝"的场景都用**原始 socket** 取完整响应字节，
再逐字节比较——状态行、响应头顺序、响应体长度与内容都要完全一致。
只比状态码是不够的：头里的差异（Content-Type、Set-Cookie、长度）同样能当 oracle。

覆盖：
  1. 枚举 oracle：已注册主机 vs 不存在主机，无票 / 坏票 / 主机名不符 → 字节级一致 404
  2. 非法主机名（HOST_RE 不匹配）→ 与上面完全同样的 404
  3. 票 host 与路径不符 → 404
  4. 别的主机的票（账号不符 → ticket_not_owner）→ 404
  5. 缺 ticket_secret 时一律 404（且已注册/不存在两主机仍字节一致）
  6. 有效票能过门禁：挂一条假隧道，拿到上游真实响应
  7. 429 限流：POST /ui/<host>/__dsh-link/session 超限 → 429 + Retry-After；
     同时验证其它路径不受这条限流影响
  8. ui_require_session=False 退回旧行为：离线（已注册）与不存在主机仍字节一致 404，
     不再用 502 泄露在线状态
"""

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay import tunnel
from relay import uiticket
from relay.store import Store
from relay.tunnel import start_tunnel_server

PASS = 0
FAIL = 0

SECRET = "ui-gate-test-secret"
HOST_ALPHA = "alpha-host"      # 已注册，归属于账号 1
HOST_BETA = "beta-host"        # 已注册，归属于账号 2
HOST_GHOST = "ghost-host"      # 从未注册
HOST_BAD = "-bad-name-"        # 不符合 HOST_RE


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


# ---------------- 原始 HTTP / WebSocket 小工具 ----------------

def raw_http(port, path, method="GET", headers=None, body=b"", timeout=8):
    """发一个请求并返回**完整原始响应字节**（服务端 Connection: close）。"""
    lines = ["%s %s HTTP/1.1" % (method, path),
             "Host: 127.0.0.1:%d" % port]
    hdrs = dict(headers or {})
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    for k, v in hdrs.items():
        lines.append("%s: %s" % (k, v))
    lines.append("Connection: close")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body

    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(req)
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


def split_response(raw):
    """拆成 (状态码, 头字典, 响应体)。"""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ")[1])
    headers = {}
    for ln in lines[1:]:
        if not ln:
            continue
        k, _, v = ln.decode("latin1").partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, headers, body


def ws_frame(opcode, payload=b""):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x80 | opcode, n])
    elif n < 65536:
        hdr = bytes([0x80 | opcode, 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([0x80 | opcode, 127]) + struct.pack(">Q", n)
    return hdr + payload


class FakeTunnel:
    """最小可用的「被控端」：握手 /dsh-tunnel，然后把 req 全部回 200 + 固定正文。

    客户端帧不加掩码（FrameReader 两种都认），省掉掩码开销。
    """

    def __init__(self, port, host, secret, body=b"FAKE-DSH-HOME"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.host = host
        self.body = body
        self.closed = False
        self.lock = threading.Lock()
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        req = (
            "GET /dsh-tunnel HTTP/1.1\r\n"
            "Host: 127.0.0.1:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Authorization: Bearer %s.%s\r\n"
            "X-Host: %s\r\n\r\n" % (port, key, host, secret, host))
        self.sock.sendall(req.encode("latin1"))
        # 读到握手响应结束
        buf = b""
        while b"\r\n\r\n" not in buf:
            got = self.sock.recv(4096)
            if not got:
                raise RuntimeError("握手失败：连接被关闭")
            buf += got
        if b" 101 " not in buf.split(b"\r\n")[0]:
            raise RuntimeError("握手未升级：%r" % buf[:120])
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _send(self, data):
        with self.lock:
            if self.closed:
                return
            try:
                self.sock.sendall(data)
            except OSError:
                self.closed = True

    def _send_json(self, obj):
        self._send(ws_frame(1, json.dumps(obj).encode()))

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
                masked = (hdr[1] >> 7) & 1
                n = hdr[1] & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read_exact(2, buf))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read_exact(8, buf))[0]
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
                        self._send_json({"t": "res-start", "id": rid, "status": 200,
                                         "headers": [["Content-Type", "text/html"],
                                                     ["Content-Length", str(len(self.body))],
                                                     ["Set-Cookie", "dsh-auth-x=1; Path=/"],
                                                     ["Location", "/home"]]})
                        self._send(ws_frame(2, struct.pack(">I", rid) + self.body))
                        self._send_json({"t": "res-end", "id": rid})
                    elif msg.get("t") == "ws-open":
                        self._send_json({"t": "ws-open-ok", "sid": msg["sid"]})
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            self.closed = True

    def close(self):
        self.closed = True
        try:
            self._send(ws_frame(8, b""))
        except Exception:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def ticket_for(host, account_id, ttl=300):
    return uiticket.issue(SECRET, host, account_id, ttl)


def main():
    tmp = __import__("tempfile").mkdtemp()
    db = os.path.join(tmp, "ui-gate.db")
    store = Store(db)
    reg_a = store.register(HOST_ALPHA, "A", "win", 3080, account_id=1)
    reg_b = store.register(HOST_BETA, "B", "win", 3080, account_id=2)
    assert store.owner_of(HOST_ALPHA) == 1
    assert store.owner_of(HOST_BETA) == 2

    # ---------------- 1) 缺密钥：全部 404 ----------------
    tunnel.set_ticket_secret("")
    port_nosecret = free_port()
    srv_nosecret = start_tunnel_server(
        "127.0.0.1", port_nosecret, store,
        limits={"ui_require_session": True, "ticket_secret": ""},
        policy={"ui_require_session": True},
        ticket_secret="")
    time.sleep(0.2)

    def t_no_secret_identical():
        a = raw_http(port_nosecret, "/ui/%s/" % HOST_ALPHA)
        g = raw_http(port_nosecret, "/ui/%s/" % HOST_GHOST)
        assert b" 404 " in a.split(b"\r\n")[0], a[:80]
        assert a == g, "缺密钥时两主机响应不一致：\n%r\n%r" % (a, g)

    try:
        check("缺 ticket_secret：已注册/不存在主机字节一致 404",
              t_no_secret_identical)
    finally:
        srv_nosecret.shutdown()
        srv_nosecret.server_close()

    # ---------------- 2) 正常门禁 ----------------
    tunnel.set_ticket_secret(SECRET)
    port = free_port()
    srv = start_tunnel_server(
        "127.0.0.1", port, store,
        limits={"ui_require_session": True,
                "ui_session_per_ip_per_minute": 3,
                "ui_session_global_per_minute": 100000,
                "deny_log_throttle_seconds": 0},
        policy={"ui_require_session": True, "ui_ticket_ttl_seconds": 300},
        ticket_secret=SECRET)
    time.sleep(0.2)

    TICKET_A = ticket_for(HOST_ALPHA, 1)
    TICKET_B = ticket_for(HOST_BETA, 2)
    TICKET_WRONG_ACCOUNT = ticket_for(HOST_ALPHA, 2)   # 名字对、账号不对

    def t_no_ticket_identical():
        a = raw_http(port, "/ui/%s/" % HOST_ALPHA)
        g = raw_http(port, "/ui/%s/" % HOST_GHOST)
        b = raw_http(port, "/ui/%s/" % HOST_BETA)
        assert a == g, "已注册主机与不存在主机响应不一致：\n%r\n%r" % (a, g)
        assert b == g, "另一台已注册主机也不应不同：\n%r\n%r" % (b, g)
        st, hd, body = split_response(a)
        assert st == 404, st
        assert body == tunnel.NOT_FOUND_BODY, body

    def t_bad_ticket_identical():
        bad = "v1.eyJ1IjoiYWxwaGEtaG9zdCIsImEiOjEsImUiOjk5OTk5OTk5OTl9.deadbeef"
        ha = {"Cookie": "dsh-link-ui=" + bad}
        a = raw_http(port, "/ui/%s/" % HOST_ALPHA, headers=ha)
        g = raw_http(port, "/ui/%s/" % HOST_GHOST, headers=ha)
        b = raw_http(port, "/ui/%s/" % HOST_BETA, headers=ha)
        assert a == g, "坏票下两主机响应不一致：\n%r\n%r" % (a, g)
        assert b == g, "坏票下 beta 也不应不同"
        assert split_response(a)[0] == 404, a[:80]

    def t_invalid_hostname_identical():
        inv = raw_http(port, "/ui/%s/" % HOST_BAD)
        nos = raw_http(port, "/ui/%s/" % HOST_GHOST)
        assert inv == nos, "非法主机名的 404 必须与不存在主机完全一致：\n%r\n%r" % (inv, nos)

    def t_ticket_host_mismatch():
        # 拿 alpha 的有效票，去访问 beta（另一账号已注册）与 ghost（不存在）
        ha = {"Cookie": "dsh-link-ui=" + TICKET_A}
        r_beta = raw_http(port, "/ui/%s/" % HOST_BETA, headers=ha)
        r_ghost = raw_http(port, "/ui/%s/" % HOST_GHOST, headers=ha)
        r_none = raw_http(port, "/ui/%s/" % HOST_BETA)
        assert split_response(r_beta)[0] == 404, r_beta[:80]
        assert r_beta == r_none, "票 host 与路径不符时的 404 必须与无票一致：\n%r\n%r" % (r_beta, r_none)
        assert r_ghost == r_none, "票 host 与路径不符（不存在主机）也必须一致"

    def t_other_account_ticket():
        # 名字是 alpha、但 account_id 是 2：归属校验必须拒
        ha = {"Cookie": "dsh-link-ui=" + TICKET_WRONG_ACCOUNT}
        r = raw_http(port, "/ui/%s/" % HOST_ALPHA, headers=ha)
        n = raw_http(port, "/ui/%s/" % HOST_ALPHA)
        assert split_response(r)[0] == 404, r[:80]
        assert r == n, "别的主机的票（账号不符）必须与无票 404 完全一致：\n%r\n%r" % (r, n)

    def t_query_ticket_same_as_cookie():
        # ?t= 与 Cookie 两条路径的拒绝响应也要一致
        q = raw_http(port, "/ui/%s/?t=garbage" % HOST_ALPHA)
        c = raw_http(port, "/ui/%s/" % HOST_ALPHA,
                     headers={"Cookie": "dsh-link-ui=garbage"})
        assert q == c, "?t= 与 Cookie 的拒绝响应不一致：\n%r\n%r" % (q, c)
        n = raw_http(port, "/ui/%s/" % HOST_ALPHA)
        assert q == n, "带垃圾 ?t= 也不能与无票不同"

    def t_valid_ticket_offline():
        # 有效票能过门禁：alpha 没有隧道 → 502 host offline（门禁已放行才可能到这）
        ha = {"Cookie": "dsh-link-ui=" + TICKET_A}
        r = raw_http(port, "/ui/%s/api/ping" % HOST_ALPHA, headers=ha)
        st, hd, body = split_response(r)
        assert st == 502, "有效票应过门禁并给出 502 host offline，实际 %r" % (r[:120],)
        assert body == b"host offline", body
        # 而不存在主机即便拿着自己的（不存在的）票也不可能到这
        g = raw_http(port, "/ui/%s/api/ping" % HOST_GHOST, headers=ha)
        assert split_response(g)[0] == 404, g[:80]
        assert g != r, "两者必须不同：已注册离线=502，不存在=404（仅持票者可见）"

    def t_ticket_query_form():
        # ?t= 形式也应放行（并下发限定 Cookie）
        r = raw_http(port, "/ui/%s/api/ping?t=%s" % (HOST_ALPHA, TICKET_A))
        st, hd, body = split_response(r)
        assert st == 502, "?t= 有效票也应过门禁，实际 %r" % (r[:120],)

    # ---------------- 3) 有效票 + 真隧道：完整转发 ----------------
    def t_valid_ticket_proxied():
        tun = FakeTunnel(port, HOST_ALPHA, reg_a["secret"])
        try:
            time.sleep(0.4)
            ha = {"Cookie": "dsh-link-ui=" + TICKET_A}
            r = raw_http(port, "/ui/%s/" % HOST_ALPHA, headers=ha)
            st, hd, body = split_response(r)
            assert st == 200, "有效票 + 在线隧道应 200，实际 %r" % (r[:120],)
            assert body == b"FAKE-DSH-HOME", body
            # 上游 Set-Cookie / Location 必须被按主机重写
            assert hd.get("set-cookie", "").startswith("dsh-auth-x=1; Path=/ui/%s/" % HOST_ALPHA), \
                hd.get("set-cookie")
            assert hd.get("location") == "/ui/%s/home" % HOST_ALPHA, hd.get("location")
        finally:
            tun.close()
            time.sleep(0.3)

    def t_enumeration_with_tunnel_up():
        # 隧道在线时，别人（无票）打 alpha 与 ghost 仍然字节一致
        tun = FakeTunnel(port, HOST_ALPHA, reg_a["secret"])
        try:
            time.sleep(0.4)
            a = raw_http(port, "/ui/%s/" % HOST_ALPHA)
            g = raw_http(port, "/ui/%s/" % HOST_GHOST)
            assert a == g, "在线与否不得让无票响应产生差异：\n%r\n%r" % (a, g)
        finally:
            tun.close()
            time.sleep(0.3)

    # ---------------- 4) 429 限流 ----------------
    def t_session_rate_limit():
        # 每条都必须带有效票（门禁在前），限流在后
        ha = {"Cookie": "dsh-link-ui=" + TICKET_A,
              "Content-Type": "application/json"}
        path = "/ui/%s/__dsh-link/session" % HOST_ALPHA
        first_three = [raw_http(port, path, method="POST", headers=ha, body=b"{}")
                       for _ in range(3)]
        for r in first_three:
            assert split_response(r)[0] != 429, "前 3 次不该被限流：%r" % (r[:80],)
        fourth = raw_http(port, path, method="POST", headers=ha, body=b"{}")
        st, hd, body = split_response(fourth)
        assert st == 429, "第 4 次应 429，实际 %r" % (fourth[:120],)
        assert hd.get("retry-after"), "429 必须带 Retry-After：%r" % (hd,)
        assert int(hd["retry-after"]) > 0, hd

        # 其它路径不受"登录端点"限流影响（把桶耗光也不该误伤）
        other = raw_http(port, "/ui/%s/api/ping" % HOST_ALPHA, headers=ha)
        assert split_response(other)[0] != 429, "普通路径不该被登录限流误伤：%r" % (other[:80],)

    def t_session_rate_limit_needs_ticket():
        # 无票打登录端点：门禁先拒（404），不是 429 —— 不泄露"限流器存在"
        r = raw_http(port, "/ui/%s/__dsh-link/session" % HOST_GHOST,
                     method="POST", body=b"{}")
        assert split_response(r)[0] == 404, r[:80]
        n = raw_http(port, "/ui/%s/" % HOST_GHOST)
        assert r == n, "无票打登录端点的 404 必须与普通路径完全一致：\n%r\n%r" % (r, n)

    def t_rate_limit_resets_by_path_normalization():
        # //__dsh-link/session 之类等价写法也必须被限流（不能靠路径变体绕过）
        ha = {"Cookie": "dsh-link-ui=" + TICKET_A,
              "Content-Type": "application/json"}
        r = raw_http(port, "/ui/%s//__dsh-link//session" % HOST_ALPHA,
                     method="POST", headers=ha, body=b"{}")
        assert split_response(r)[0] == 429, \
            "路径变体必须同样受限流，实际 %r" % (r[:120],)

    try:
        print("隧道 /ui 门禁测试")
        check("无票：已注册 vs 不存在 → 字节一致 404", t_no_ticket_identical)
        check("坏票：已注册 vs 不存在 → 字节一致 404", t_bad_ticket_identical)
        check("非法主机名 → 与不存在主机同样的 404", t_invalid_hostname_identical)
        check("票 host 与路径不符 → 404（与无票一致）", t_ticket_host_mismatch)
        check("别的主机的票（账号不符）→ 404", t_other_account_ticket)
        check("?t= 与 Cookie 两条路径拒绝响应一致", t_query_ticket_same_as_cookie)
        check("有效票过门禁：离线主机 502 host offline", t_valid_ticket_offline)
        check("有效票 ?t= 也能过门禁", t_ticket_query_form)
        check("有效票 + 在线隧道 → 完整转发", t_valid_ticket_proxied)
        check("隧道在线时无票响应仍字节一致", t_enumeration_with_tunnel_up)
        check("登录端点限流 429 + Retry-After", t_session_rate_limit)
        check("登录端点无票先 404（不暴露限流）", t_session_rate_limit_needs_ticket)
        check("路径变体同样受限流", t_rate_limit_resets_by_path_normalization)
    finally:
        srv.shutdown()
        srv.server_close()

    # ---------------- 5) ui_require_session=False：不再用 502 区分在线 ----------------
    port2 = free_port()
    srv2 = start_tunnel_server(
        "127.0.0.1", port2, store,
        limits={"ui_require_session": False},
        policy={"ui_require_session": False},
        ticket_secret=SECRET)
    time.sleep(0.2)

    def t_legacy_mode_offline_identical():
        # 已注册但离线 vs 不存在：都必须 404 且字节一致（不再 502）
        a = raw_http(port2, "/ui/%s/" % HOST_ALPHA)
        g = raw_http(port2, "/ui/%s/" % HOST_GHOST)
        assert split_response(a)[0] == 404, "旧行为下离线主机不得再 502：%r" % (a[:80],)
        assert a == g, "旧行为下两者仍必须字节一致：\n%r\n%r" % (a, g)

    def t_legacy_mode_online_forwarded():
        tun = FakeTunnel(port2, HOST_ALPHA, reg_a["secret"])
        try:
            time.sleep(0.4)
            r = raw_http(port2, "/ui/%s/" % HOST_ALPHA)
            st, hd, body = split_response(r)
            assert st == 200, "旧行为在线主机应正常转发，实际 %r" % (r[:120],)
            assert body == b"FAKE-DSH-HOME", body
            # 在线主机当然可见；这里只确认旧的"知道主机名即可访问"仍可用
            g = raw_http(port2, "/ui/%s/" % HOST_GHOST)
            assert split_response(g)[0] == 404, g[:80]
        finally:
            tun.close()
            time.sleep(0.3)

    try:
        check("旧行为：离线 vs 不存在 → 字节一致 404（无 502）",
              t_legacy_mode_offline_identical)
        check("旧行为：在线主机照常转发", t_legacy_mode_online_forwarded)
    finally:
        srv2.shutdown()
        srv2.server_close()

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
