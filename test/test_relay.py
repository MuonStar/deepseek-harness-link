"""relay v0.2 集成测试：注册、轮询、请求、应答、取密文。"""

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


def clear_requests(store):
    """测试辅助：清空所有请求，模拟槽位释放。"""
    import sqlite3
    c = sqlite3.connect(store.path)
    c.execute("DELETE FROM requests")
    c.commit()
    c.close()


def main():
    tmp = tempfile.mkdtemp()
    store = Store(os.path.join(tmp, "t.db"))
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None, register_limit_per_hour=1000)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    base = "http://127.0.0.1:%d" % port
    st = {}

    def t_policy():
        code, body = call(base, "GET", "/api/v1/policy")
        assert code == 200
        assert body["minPasswordLength"] == 12
        assert body["requireMixedChars"] is True

    def t_register():
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "demo-laptop", "label": "笔记本",
                           "platform": "windows", "dshPort": 3080})
        assert code == 200, body
        assert body["ok"] is True
        assert body["secret"].startswith("reg_")
        st["secret"] = body["secret"]
        st["auth"] = "demo-laptop." + body["secret"]

    def t_register_duplicate():
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "demo-laptop"})
        assert code == 409, code
        assert body["error"] == "username_taken"

    def t_register_bad_name():
        for bad in ["ab", "has space", "a" * 40, "admin", "123abc", "-starts", "_starts"]:
            code, body = call(base, "POST", "/api/v1/register", {"username": bad})
            assert code == 400, f"{bad!r} 应被拒，实际 {code}"

    def t_register_case_insensitive():
        # 大小写混写必须被明确拒绝（而不是静默改名）
        code, body = call(base, "POST", "/api/v1/register", {"username": "Another-PC"})
        assert code == 400, f"混答应被拒，实际 {code}"
        assert body["error"] == "username_must_be_lowercase", body
        # 全小写正常通过
        code2, body2 = call(base, "POST", "/api/v1/register", {"username": "another-pc"})
        assert code2 == 200, body2

    def t_poll_requires_auth():
        code, body = call(base, "GET", "/api/v1/poll?username=demo-laptop")
        assert code == 401, code

    def t_poll_marks_online():
        code, body = call(base, "GET", "/api/v1/poll?username=demo-laptop&hold=1", auth=st["auth"])
        assert code == 200, body
        assert body["requests"] == []
        _, hosts = call(base, "GET", "/api/v1/hosts")
        names = [h["username"] for h in hosts["hosts"]]
        assert "demo-laptop" in names, "轮询后应在线"

    def t_request_offline_host():
        code, body = call(base, "POST", "/api/v1/request",
                          {"username": "another-pc", "note": "手机"})
        assert code == 503, code
        assert body["error"] == "host_offline"

    def t_request_unknown():
        code, body = call(base, "POST", "/api/v1/request", {"username": "nobody"})
        assert code == 404, code

    def t_full_cycle():
        clear_requests(store)
        # 远控端发起
        code, r1 = call(base, "POST", "/api/v1/request",
                        {"username": "demo-laptop", "note": "手机"})
        assert code == 200, r1
        rid = r1["requestId"]
        st["rid"] = rid

        # 被控端轮询收到
        code, r2 = call(base, "GET", "/api/v1/poll?username=demo-laptop&hold=2", auth=st["auth"])
        assert code == 200, r2
        assert len(r2["requests"]) == 1, f"应收到 1 个请求，实际 {r2}"
        assert r2["requests"][0]["requestId"] == rid
        assert r2["requests"][0]["from"] == "手机"

        # 被控端回传密文
        fake_enc = "DLS1.aGVsbG8td29ybGQ"
        code, r3 = call(base, "POST", "/api/v1/respond",
                        {"requestId": rid, "encrypted": fake_enc}, st["auth"])
        assert code == 200, r3

        # 远控端取到
        code, r4 = call(base, "GET", f"/api/v1/result?requestId={rid}")
        assert code == 200, r4
        assert r4["status"] == "done", r4
        assert r4["encrypted"] == fake_enc

    def t_result_once():
        code, r = call(base, "GET", f"/api/v1/result?requestId={st['rid']}")
        assert r["status"] == "already_fetched", r

    def t_respond_needs_auth():
        code, r = call(base, "POST", "/api/v1/respond",
                       {"requestId": "r_fake", "encrypted": "DLS1.xx"})
        assert code == 401, code

    def t_respond_rejects_bad_payload():
        _, r1 = call(base, "POST", "/api/v1/request", {"username": "demo-laptop"})
        rid = r1["requestId"]
        code, r = call(base, "POST", "/api/v1/respond",
                       {"requestId": rid, "encrypted": "NOT-ENCRYPTED"}, st["auth"])
        assert code == 400, code
        assert r["error"] == "invalid_payload"

    def t_respond_cannot_cross_accounts():
        clear_requests(store)
        # pc2 注册并在线
        _, reg = call(base, "POST", "/api/v1/register", {"username": "pc2"})
        auth2 = "pc2." + reg["secret"]
        call(base, "GET", "/api/v1/poll?username=pc2&hold=1", auth=auth2)
        # 先清掉 demo-laptop 上可能残留的请求（并发保护只允许一个）
        call(base, "GET", "/api/v1/poll?username=demo-laptop&hold=1", auth=st["auth"])
        # 发起请求到 demo-laptop
        _, r1 = call(base, "POST", "/api/v1/request", {"username": "demo-laptop"})
        assert r1.get("ok"), f"请求应成功：{r1}"
        rid = r1["requestId"]
        # pc2 试图替 demo-laptop 应答
        code, r = call(base, "POST", "/api/v1/respond",
                       {"requestId": rid, "encrypted": "DLS1.eA"}, auth2)
        assert code == 404, f"跨账号应答应被拒，实际 {code}"

    def t_rotate_secret():
        code, r = call(base, "POST", "/api/v1/rotate", {}, st["auth"])
        assert code == 200, r
        new_secret = r["secret"]
        assert new_secret != st["secret"]
        # 旧凭据失效
        code2, _ = call(base, "GET", "/api/v1/poll?username=demo-laptop&hold=1", auth=st["auth"])
        assert code2 == 401, "旧 secret 应失效"
        st["auth"] = "demo-laptop." + new_secret
        code3, _ = call(base, "GET", "/api/v1/poll?username=demo-laptop&hold=1", auth=st["auth"])
        assert code3 == 200, "新 secret 应可用"

    print("dsh-relay v0.2 测试")
    check("策略下发", t_policy)
    check("注册", t_register)
    check("注册：用户名重复被拒", t_register_duplicate)
    check("注册：非法用户名被拒", t_register_bad_name)
    check("注册：大小写归一", t_register_case_insensitive)
    check("轮询：需认证", t_poll_requires_auth)
    check("轮询：标记在线", t_poll_marks_online)
    check("请求：主机离线", t_request_offline_host)
    check("请求：主机不存在", t_request_unknown)
    check("完整链路：请求→轮询→应答→取密文", t_full_cycle)
    check("密文只能取一次", t_result_once)
    check("应答：需认证", t_respond_needs_auth)
    check("应答：拒绝非 DLS1 载荷", t_respond_rejects_bad_payload)
    check("应答：不能跨账号", t_respond_cannot_cross_accounts)
    check("凭据轮换", t_rotate_secret)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    srv.shutdown()
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
