"""账号-设备绑定测试：接入码一次性、过期、归属隔离、密文归属。"""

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

from relay.accounts import Accounts
from relay.api import serve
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


def call(base, method, path, body=None, auth=None):
    headers = {"Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    if auth:
        headers["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def main():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "bind.db")
    store = Store(db)
    accs = Accounts(store._conn)
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None,
                register_limit_per_hour=1000, accounts=accs,
                cfg={"registration": "open", "default_max_hosts": 2,
                     "require_account": True, "bootstrap_unbound": False,
                     "bind_code_ttl_minutes": 15})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    base = "http://127.0.0.1:%d" % port
    st = {}

    def t_accounts():
        for name in ("alice", "bob"):
            code, body = call(base, "POST", "/api/v1/account/register",
                              {"username": name, "password": name.title() + "-Pass-2026"})
            assert code == 200, body
            st[name] = body["token"]

    def t_register_anon():
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "device-a", "label": "A", "dshPort": 3080})
        assert code == 200, body
        st["secret"] = body["secret"]

    def t_anon_denied():
        code, body = call(base, "GET", "/api/v1/hosts")
        assert code == 401, (code, body)
        code, body = call(base, "POST", "/api/v1/request", {"username": "device-a"})
        assert code == 401, (code, body)

    def t_code_requires_login():
        code, body = call(base, "POST", "/api/v1/device/code", {})
        assert code == 401, (code, body)

    def t_bind_wrong_secret():
        code, body = call(base, "POST", "/api/v1/device/code", {}, auth=st["alice"])
        assert code == 200, body
        st["code"] = body["code"]
        code, body = call(base, "POST", "/api/v1/device/bind",
                          {"code": st["code"]}, auth="device-a.wrong-secret")
        assert code == 401, (code, body)

    def t_bind_ok():
        code, body = call(base, "POST", "/api/v1/device/bind",
                          {"code": st["code"]}, auth="device-a." + st["secret"])
        assert code == 200, body
        assert body["bound"] is True and body["already"] is False, body

    def t_bind_idempotent():
        code, body = call(base, "POST", "/api/v1/device/bind",
                          {"code": st["code"]}, auth="device-a." + st["secret"])
        assert code == 200, body
        assert body["already"] is True, body

    def t_list_isolated():
        code, body = call(base, "GET", "/api/v1/hosts", auth=st["alice"])
        assert code == 200, body
        assert [h["username"] for h in body["hosts"]] == ["device-a"], body
        code, body = call(base, "GET", "/api/v1/hosts", auth=st["bob"])
        assert code == 200, body
        assert body["hosts"] == [], body

    def t_other_owner_denied():
        code, body = call(base, "POST", "/api/v1/request",
                          {"username": "device-a"}, auth=st["bob"])
        assert code == 403 and body["error"] == "not_your_host", (code, body)

    def t_other_bind_denied():
        code, body = call(base, "POST", "/api/v1/device/code", {}, auth=st["bob"])
        assert code == 200, body
        code, body = call(base, "POST", "/api/v1/device/bind",
                          {"code": body["code"]}, auth="device-a." + st["secret"])
        assert code == 409 and body["error"] == "host_already_bound", (code, body)

    def t_expired_code():
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "device-b", "label": "B", "dshPort": 3080})
        assert code == 200, body
        secret_b = body["secret"]
        expired = store.create_bind_code(0, ttl_seconds=-1)
        code, body = call(base, "POST", "/api/v1/device/bind",
                          {"code": expired["code"]}, auth="device-b." + secret_b)
        assert code == 400 and body["error"] == "code_expired", (code, body)
        # 账号 0 不存在，不能绑定；顺便确保没有误改设备
        assert store.owner_of("device-b") == 0

    def t_request_and_result_owner():
        # alice 发起请求；设备在线并回密文
        call(base, "GET", "/api/v1/poll?username=device-a&hold=1",
             auth="device-a." + st["secret"])
        code, body = call(base, "POST", "/api/v1/request",
                          {"username": "device-a"}, auth=st["alice"])
        assert code == 200, body
        rid = body["requestId"]
        code, body = call(base, "POST", "/api/v1/respond",
                          {"requestId": rid, "encrypted": "DLS1.test"},
                          auth="device-a." + st["secret"])
        assert code == 200, body
        code, body = call(base, "GET", "/api/v1/result?requestId=" + rid, auth=st["bob"])
        assert code == 404, (code, body)
        code, body = call(base, "GET", "/api/v1/result?requestId=" + rid, auth=st["alice"])
        assert code == 200 and body["status"] == "done", (code, body)

    check("注册两个账号", t_accounts)
    check("匿名注册设备", t_register_anon)
    check("匿名浏览/请求被拒", t_anon_denied)
    check("接入码需要登录", t_code_requires_login)
    check("错误设备密钥不能绑定", t_bind_wrong_secret)
    check("接入码绑定成功", t_bind_ok)
    check("重复绑定幂等", t_bind_idempotent)
    check("设备列表按账号隔离", t_list_isolated)
    check("他账号不能请求", t_other_owner_denied)
    check("已绑定设备不能被抢", t_other_bind_denied)
    check("接入码过期", t_expired_code)
    check("密文只给归属账号", t_request_and_result_owner)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    srv.shutdown()
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
