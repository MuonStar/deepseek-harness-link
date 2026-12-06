"""UI 票据 API 端到端：/api/v1/ui/ticket 签出的票能不能过隧道门禁。

跑法（任意平台都一样，本文件自包含）：

    python test/test_ui_ticket_api.py

临时库由 test/_tmp.py 统一放到工作区的 _tmptest/ 下（见该文件里的说明：
本机系统 TEMP 不可写，tempfile.mkdtemp 产出的目录连 sqlite 都打不开）。

这条链路是 iframe 场景的关键：浏览器带不了 Authorization 头，
所以先由 api 层把 ses_ 会话换成短时票，再由隧道层用票放行。
链路上任何一环用错密钥/写错账号，都会导致"票签出来了但门禁过不去"——
那种 bug 在 dev 环境里很难被发现（页面永远 404）。

覆盖：
  1. 未登录 401 / 缺 host 400 / 非本账号 404（已注册 vs 不存在 → 字节一致）
  2. 成功签票：三字段 + exp 合理 + 票据能被 uiticket.verify 用同一密钥验过
  3. 签出的票真的能过隧道门禁（挂真隧道，走完整转发）
  4. 未配置 ticket_secret → 500 ticket_unavailable（不 fail-open）
  5. 每 IP 限流 429
  6. POST /api/v1/account/sessions/revoke-all：未登录 401、只吊销别人的、
     返回吊销条数、当前会话保留
  7. GET /api/v1/policy 返回 public_view，且不含任何敏感项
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
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay import policy as policy_mod
from relay import tunnel
from relay import uiticket
from relay.accounts import Accounts
from relay.api import serve
from relay.store import Store
from relay.tunnel import start_tunnel_server

PASS = 0
FAIL = 0

SECRET = "api-ticket-secret-xyz"
GOOD_PW = "Abcdef123456"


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
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    if auth:
        hdrs["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"_raw": raw}


def raw_http(port, path, headers=None):
    """取完整原始响应字节，用于逐字节比较。"""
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


class FakeTunnel:
    """最小被控端：握手 + 把 req 回 200。"""

    def __init__(self, port, host, secret, body=b"TICKET-CHAIN-OK"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.body = body
        self.closed = False
        self.lock = threading.Lock()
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


def main():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "ticket-api.db")
    store = Store(db)
    pol = policy_mod.normalize({"ui_ticket_ttl_seconds": 300})
    accs = Accounts(store._conn, policy=pol)

    alice = accs.create_account("alice", GOOD_PW, "", 3)
    bob = accs.create_account("bob", GOOD_PW, "", 3)
    reg_alice = store.register("alice-pc", "A", "win", 3080, account_id=alice["id"])
    store.register("bob-pc", "B", "win", 3080, account_id=bob["id"])
    store.register("orphan-pc", "O", "win", 3080)          # account_id=0，无主

    alice_tok = accs.create_session(alice["id"], user_agent="UA-api", policy=pol)
    bob_tok = accs.create_session(bob["id"], user_agent="UA-api", policy=pol)

    # ---------------- api 服务（带 ticket secret） ----------------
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

    def t_ticket_requires_login():
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc")
        assert code == 401, (code, body)
        assert body["error"] == "login_required", body

    def t_ticket_missing_host():
        code, body = call(api, "GET", "/api/v1/ui/ticket",
                          auth=alice_tok)
        assert code == 400, (code, body)
        assert body["error"] == "missing_host", body

    def t_ticket_foreign_host_no_oracle():
        # 别人的主机 与 不存在的主机：状态码 + 响应体必须一模一样
        c1, b1 = call(api, "GET", "/api/v1/ui/ticket?host=bob-pc", auth=alice_tok)
        c2, b2 = call(api, "GET", "/api/v1/ui/ticket?host=no-such-pc", auth=alice_tok)
        assert c1 == 404 and c2 == 404, (c1, c2)
        assert b1 == b2, "别的主机与不存在主机不能可区分：%r vs %r" % (b1, b2)
        assert b1["error"] == "host_not_found", b1
        # 原始字节也要一致（头顺序/长度同样不能泄露）
        r1 = raw_http(api_port, "/api/v1/ui/ticket?host=bob-pc",
                      {"Authorization": "Bearer " + alice_tok})
        r2 = raw_http(api_port, "/api/v1/ui/ticket?host=no-such-pc",
                      {"Authorization": "Bearer " + alice_tok})
        assert r1 == r2, "404 响应字节不一致：\n%r\n%r" % (r1, r2)

    def t_ticket_unowned_host():
        # 无主主机（account_id=0）不属于任何人
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=orphan-pc", auth=alice_tok)
        assert code == 404, (code, body)
        assert body["error"] == "host_not_found", body

    def t_ticket_success():
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc", auth=alice_tok)
        assert code == 200, (code, body)
        assert body["ok"] is True
        assert body["host"] == "alice-pc", body
        tok = body["ticket"]
        assert isinstance(tok, str) and tok.startswith("v1."), tok
        assert tok.count(".") == 2, tok
        assert int(body["expiresAt"]) > int(time.time()), body

        # 用同一密钥验票：payload 必须是 alice 的账号
        payload = uiticket.verify(SECRET, tok)
        assert payload is not None, "api 签出的票用同一密钥应能验过"
        assert payload["username"] == "alice-pc", payload
        assert payload["account_id"] == alice["id"], payload
        assert payload["exp"] == int(body["expiresAt"]), (payload, body)
        st["alice_ticket"] = tok

        # 用别的密钥必须验不过（确认用的是配置里那把）
        assert uiticket.verify("not-the-secret", tok) is None

    def t_ticket_cross_account_rejected():
        # bob 的票不能访问 alice 的主机（api 层就不给签）
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc", auth=bob_tok)
        assert code == 404 and body["error"] == "host_not_found", (code, body)

    def t_ticket_ttl_from_policy():
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc", auth=alice_tok)
        assert code == 200, (code, body)
        ttl = int(body["expiresAt"]) - int(time.time())
        assert 290 <= ttl <= 305, "expiresAt 应约等于 policy 的 300s，实际 %ds" % ttl

    # 限流用例要用一个低配额的**独立**实例。serve() 的限额挂在 RelayHandler
    # 类属性上，同一进程里换实例会覆盖已有实例，所以这个实例只能在最后一个
    # 取票类用例里创建（用完全部其它取票断言之后）。
    def t_ticket_rate_limited():
        port2 = free_port()
        srv2 = serve(store, "127.0.0.1", port2, logger=lambda m: None,
                     register_limit_per_hour=1000, accounts=accs,
                     cfg={"registration": "open", "ui_ticket_per_ip_per_minute": 3},
                     policy=pol, ui_ticket_secret=SECRET)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        time.sleep(0.3)
        api2 = "http://127.0.0.1:%d" % port2
        try:
            codes = [call(api2, "GET", "/api/v1/ui/ticket?host=alice-pc",
                          auth=alice_tok)[0] for _ in range(3)]
            assert codes[:3] == [200, 200, 200], "前 3 次应放行：%r" % (codes,)
            code, body = call(api2, "GET", "/api/v1/ui/ticket?host=alice-pc",
                              auth=alice_tok)
            assert code == 429, "第 4 次应 429，实际 %r" % (code,)
            assert body["error"] == "rate_limited", body
        finally:
            srv2.shutdown()
            srv2.server_close()

    # ---------------- 票真的能过隧道门禁 ----------------
    tun_port = free_port()
    tsrv = start_tunnel_server(
        "127.0.0.1", tun_port, store,
        limits={"ui_require_session": True, "deny_log_throttle_seconds": 0},
        policy={"ui_require_session": True}, ticket_secret=SECRET)
    time.sleep(0.2)

    def t_ticket_from_api_passes_gate():
        tun = FakeTunnel(tun_port, "alice-pc", reg_alice["secret"])
        try:
            time.sleep(0.4)
            r = raw_http(tun_port, "/ui/alice-pc/",
                         {"Cookie": "dsh-link-ui=" + st["alice_ticket"]})
            head, _, body = r.partition(b"\r\n\r\n")
            status = int(head.split(b"\r\n")[0].split(b" ")[1])
            assert status == 200, "api 签出的票必须能过隧道门禁，实际 %r" % (r[:160],)
            assert body == b"TICKET-CHAIN-OK", body
        finally:
            tun.close()
            time.sleep(0.3)

    def t_ticket_from_api_other_host_blocked():
        # 同一张票换到 bob 的主机上：门禁必须拒（与无票响应字节一致）
        hdr = {"Cookie": "dsh-link-ui=" + st["alice_ticket"]}
        r = raw_http(tun_port, "/ui/bob-pc/", hdr)
        n = raw_http(tun_port, "/ui/bob-pc/")
        assert r == n, "别的主机的票必须与无票一致：\n%r\n%r" % (r, n)
        assert b" 404 " in r.split(b"\r\n")[0], r[:80]

    def t_ticket_expired_at_gate():
        # 过期票在门禁处必须与无票完全一致（不给"票过期了"这种额外信号）
        expired = uiticket.issue(SECRET, "alice-pc", alice["id"], 1)
        real = time.time
        try:
            time.time = lambda: real() + 5
            r = raw_http(tun_port, "/ui/alice-pc/", {"Cookie": "dsh-link-ui=" + expired})
        finally:
            time.time = real
        n = raw_http(tun_port, "/ui/alice-pc/")
        assert r == n, "过期票的响应必须与无票一致：\n%r\n%r" % (r, n)

    def t_ticket_invalid_after_ownership_change():
        # 归属在票据签发后变了：门禁每次都重查 owner_of，旧票必须立刻失效
        import sqlite3
        tok = uiticket.issue(SECRET, "alice-pc", alice["id"], 300)
        ok = raw_http(tun_port, "/ui/alice-pc/", {"Cookie": "dsh-link-ui=" + tok})
        assert b" 502 " in ok.split(b"\r\n")[0] or b" 200 " in ok.split(b"\r\n")[0], \
            "转移前该票应能过门禁：%r" % (ok[:80],)

        conn = sqlite3.connect(store.path, timeout=10)
        try:
            conn.execute("UPDATE hosts SET account_id=? WHERE username='alice-pc'",
                         (bob["id"],))
            conn.commit()
            r = raw_http(tun_port, "/ui/alice-pc/", {"Cookie": "dsh-link-ui=" + tok})
            n = raw_http(tun_port, "/ui/alice-pc/")
            assert r == n, "归属变更后旧票必须与无票一致：\n%r\n%r" % (r, n)
            assert b" 404 " in r.split(b"\r\n")[0], r[:80]
        finally:
            conn.execute("UPDATE hosts SET account_id=? WHERE username='alice-pc'",
                         (alice["id"],))
            conn.commit()
            conn.close()

    def t_host_credential_cannot_get_ticket():
        # 主机凭据（user.secret）不是账号会话，不能拿来换 UI 票
        code, body = call(api, "GET", "/api/v1/ui/ticket?host=alice-pc",
                          auth="alice-pc." + reg_alice["secret"])
        assert code == 401, (code, body)
        assert body["error"] == "login_required", body

    # ---------------- revoke-all ----------------
    def t_revoke_all_requires_login():
        code, body = call(api, "POST", "/api/v1/account/sessions/revoke-all", {})
        assert code == 401, (code, body)
        assert body["error"] == "login_required", body

    def t_revoke_all_keeps_current():
        # alice 再开两条会话（共 3 条含当前）
        extra = [accs.create_session(alice["id"], user_agent="UA-x", policy=pol)
                 for _ in range(2)]
        for t in extra:
            assert accs.check_session(t, policy=pol) is not None

        code, body = call(api, "POST", "/api/v1/account/sessions/revoke-all", {},
                          auth=alice_tok)
        assert code == 200, (code, body)
        assert body["ok"] is True
        assert body["revoked"] == 2, "应吊销 2 条，实际 %r" % (body.get("revoked"),)
        for t in extra:
            assert accs.check_session(t, policy=pol) is None, "多余会话必须失效"
        assert accs.check_session(alice_tok, policy=pol) is not None, \
            "当前会话必须保留（否则操作者把自己踢下线）"
        # bob 的会话不受影响
        assert accs.check_session(bob_tok, policy=pol) is not None

    def t_revoke_all_idempotent():
        code, body = call(api, "POST", "/api/v1/account/sessions/revoke-all", {},
                          auth=alice_tok)
        assert code == 200, (code, body)
        assert body["revoked"] == 0, "没有多余会话时应吊销 0 条，实际 %r" % (body,)

    # ---------------- policy 端点 ----------------
    def t_policy_endpoint():
        code, body = call(api, "GET", "/api/v1/policy")
        assert code == 200, (code, body)
        assert body["ok"] is True
        expected = policy_mod.public_view(pol)
        for k, v in expected.items():
            assert body.get(k) == v, "policy.%s 应为 %r，实际 %r" % (k, v, body.get(k))
        for leak in ("ui_ticket_secret", "ticket_secret", "trusted_proxies",
                     "cooldown_steps_seconds", "password_min_length",
                     "login_max_attempts"):
            assert leak not in body, "policy 端点泄露了 %s" % leak

    # 没配 secret 的实例：必须 500，绝不 fail-open。
    # 注意：serve() 把 policy/cfg/secret 挂在 RelayHandler 的**类属性**上，
    # 同一进程里新建实例会覆盖已有实例（产品既有设计，既有测试也这么依赖），
    # 所以这个"无密钥"实例只能在最后一个检查里创建，否则会把前面所有实例的
    # ui_ticket_secret 一起清空。
    srv3_holder = {}

    def t_ticket_without_secret():
        port3 = free_port()
        srv3 = serve(store, "127.0.0.1", port3, logger=lambda m: None,
                     register_limit_per_hour=1000, accounts=accs,
                     cfg={"registration": "open"}, policy=pol,
                     ui_ticket_secret="")
        srv3_holder["srv"] = srv3
        threading.Thread(target=srv3.serve_forever, daemon=True).start()
        time.sleep(0.3)
        api3 = "http://127.0.0.1:%d" % port3
        try:
            code, body = call(api3, "GET", "/api/v1/ui/ticket?host=alice-pc",
                              auth=alice_tok)
            assert code == 500, (code, body)
            assert body["error"] == "ticket_unavailable", body
        finally:
            srv3.shutdown()
            srv3.server_close()

    try:
        print("UI 票据 API 端到端测试")
        check("未登录不能取票", t_ticket_requires_login)
        check("缺 host 参数 400", t_ticket_missing_host)
        check("别的主机/不存在主机：404 字节一致", t_ticket_foreign_host_no_oracle)
        check("无主主机不可取票", t_ticket_unowned_host)
        check("成功签票且能被同一密钥验过", t_ticket_success)
        check("跨账号取票被拒", t_ticket_cross_account_rejected)
        check("票有效期来自 policy", t_ticket_ttl_from_policy)
        check("api 签出的票能过隧道门禁", t_ticket_from_api_passes_gate)
        check("该票换到别的主机被拒", t_ticket_from_api_other_host_blocked)
        check("过期票在门禁处与无票一致", t_ticket_expired_at_gate)
        check("归属变更后旧票立即失效", t_ticket_invalid_after_ownership_change)
        check("主机凭据不能换 UI 票", t_host_credential_cannot_get_ticket)
        check("revoke-all 需登录", t_revoke_all_requires_login)
        check("revoke-all 保留当前会话", t_revoke_all_keeps_current)
        check("revoke-all 幂等（0 条）", t_revoke_all_idempotent)
        check("/api/v1/policy 返回 public_view", t_policy_endpoint)
        check("取票限流 429（独立低配额实例）", t_ticket_rate_limited)
        check("未配置 secret → 500 ticket_unavailable（最后跑）",
              t_ticket_without_secret)
    finally:
        for s in (srv, tsrv):
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
