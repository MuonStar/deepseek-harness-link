"""传输与滥用防护测试：XFF 采信、强制登录、单主机限频、注册参数校验。"""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁（系统 TEMP 不可写时改到工作区）

from relay.api import RelayHandler, serve
from relay.store import Store

PASS = 0
FAIL = 0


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


def call(base, method, path, body=None, extra=None):
    headers = {"Content-Type": "application/json"}
    headers.update(extra or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def start(cfg):
    tmp = tempfile.mkdtemp()
    store = Store(os.path.join(tmp, "limits.db"))
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None,
                register_limit_per_hour=1000, cfg=cfg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    return store, srv, "http://127.0.0.1:%d" % port


def main():
    class FromProxy:
        client_address = ("127.0.0.1", 12345)
        trusted_proxies = {"127.0.0.1"}
        headers = {"X-Forwarded-For": "1.1.1.1, 2.2.2.2"}
        _ip = RelayHandler._ip

    check("XFF 取最后一个",
          lambda: _expect(FromProxy()._ip(), "2.2.2.2"))

    class FromDirect:
        client_address = ("9.9.9.9", 1)
        trusted_proxies = {"127.0.0.1"}
        headers = {"X-Forwarded-For": "1.1.1.1"}
        _ip = RelayHandler._ip

    check("非可信来源忽略 XFF",
          lambda: _expect(FromDirect()._ip(), "9.9.9.9"))

    _, srv, base = start({"require_account": True, "ui": {}})
    try:
        _, r = call(base, "POST", "/api/v1/register", {"username": "acct-host", "label": "A"})
        auth = "acct-host." + r["secret"]
        call(base, "GET", "/api/v1/poll?username=acct-host&hold=1",
             extra={"Authorization": "Bearer " + auth})
        code, body = call(base, "POST", "/api/v1/request", {"username": "acct-host"})
        check("未登录请求被拒",
              lambda: _expect((code, body.get("error")), (401, "login_required")))
    finally:
        srv.shutdown()

    _, srv, base = start({"require_account": False,
                          "request_per_host_per_minute": 2, "ui": {}})
    try:
        call(base, "POST", "/api/v1/register", {"username": "rate-host", "label": "R"})
        codes = [call(base, "POST", "/api/v1/request",
                      {"username": "rate-host"})[0] for _ in range(3)]
        check("单主机第 3 次触发 429", lambda: _expect(codes, [503, 503, 429]))
    finally:
        srv.shutdown()

    _, srv, base = start({"ui": {}})
    try:
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "port-host", "label": "P", "dshPort": 70000})
        check("非法端口拒绝",
              lambda: _expect((code, body.get("error")), (400, "invalid_dsh_port")))
    finally:
        srv.shutdown()

    print("\n结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)


def _expect(actual, wanted):
    if actual != wanted:
        raise AssertionError("期望 %r，实际 %r" % (wanted, actual))


if __name__ == "__main__":
    main()
