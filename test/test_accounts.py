"""账号体系测试：注册、登录、会话、配额、邀请码、归属校验。"""
import json, os, socket, sys, tempfile, threading, time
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
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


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
    store = Store(os.path.join(tmp, "a.db"))
    accs = Accounts(store._conn)
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None,
                register_limit_per_hour=1000, accounts=accs,
                cfg={"registration": "open", "default_max_hosts": 2})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    base = "http://127.0.0.1:%d" % port
    st = {}

    def t_config():
        code, body = call(base, "GET", "/api/v1/config")
        assert code == 200, code
        assert body["registration"] == "open", body
        assert body["defaultMaxHosts"] == 2

    def t_register():
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "alice", "password": "Alice-Pass-2026"})
        assert code == 200, body
        assert body["token"].startswith("ses_"), body
        st["alice"] = body["token"]

    def t_register_duplicate():
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "alice", "password": "Another-Pass-2026"})
        assert code == 400, code
        assert body["error"] == "username_taken", body

    def t_register_weak():
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "bob", "password": "123"})
        assert code == 400, code
        assert body["error"] == "weak_password", body

    def t_login_ok():
        code, body = call(base, "POST", "/api/v1/account/login",
                          {"username": "alice", "password": "Alice-Pass-2026"})
        assert code == 200, body
        assert body["token"].startswith("ses_")

    def t_login_wrong():
        code, body = call(base, "POST", "/api/v1/account/login",
                          {"username": "alice", "password": "Wrong-Pass-2026"})
        assert code == 401, code
        assert body["error"] == "invalid_credentials"

    def t_me():
        code, body = call(base, "GET", "/api/v1/account/me", auth=st["alice"])
        assert code == 200, body
        assert body["username"] == "alice"
        assert body["maxHosts"] == 2

    def t_me_without_token():
        code, body = call(base, "GET", "/api/v1/account/me")
        assert code == 401, code

    def t_register_host():
        code, body = call(base, "POST", "/api/v1/hosts/register" if False else "/api/v1/register",
                          {"username": "alice-pc", "label": "PC", "dshPort": 3080},
                          st["alice"])
        assert code == 200, body
        assert 18100 <= body["tunnelPort"] <= 18999, body
        st["hostSecret"] = body["secret"]

    def t_quota():
        # 第二台 OK
        code, _ = call(base, "POST", "/api/v1/register",
                       {"username": "alice-pc2", "label": "PC2", "dshPort": 3080},
                       st["alice"])
        assert code == 200, code
        # 第三台超限（max_hosts=2）
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "alice-pc3", "label": "PC3", "dshPort": 3080},
                          st["alice"])
        assert code == 400, code
        assert body["error"] == "host_quota_exceeded", body

    def t_my_hosts():
        code, body = call(base, "GET", "/api/v1/hosts", auth=st["alice"])
        assert code == 200, body
        names = [h["username"] for h in body["hosts"]]
        assert "alice-pc" in names, names

    def t_other_account_cannot_request():
        # bob 注册并试图请求 alice 的主机
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "bob", "password": "Bob-Pass-2026!"})
        assert code == 200, body
        st["bob"] = body["token"]
        # 先让 alice-pc 在线
        call(base, "GET", "/api/v1/poll?username=alice-pc&hold=1",
             auth="alice-pc." + st["hostSecret"])
        code, body = call(base, "POST", "/api/v1/request",
                          {"username": "alice-pc"}, st["bob"])
        assert code == 403, f"跨账号应 403，实际 {code}: {body}"
        assert body["error"] == "not_your_host"

    def t_owner_can_request():
        code, body = call(base, "POST", "/api/v1/request",
                          {"username": "alice-pc"}, st["alice"])
        assert code == 200, body

    def t_logout():
        code, body = call(base, "POST", "/api/v1/account/logout", {}, st["bob"])
        assert code == 200
        code2, _ = call(base, "GET", "/api/v1/account/me", auth=st["bob"])
        assert code2 == 401, "登出后应失效"

    def t_invite_mode():
        # 切换到邀请码模式
        srv.RequestHandlerClass.cfg = {"registration": "invite", "default_max_hosts": 2}
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "carol", "password": "Carol-Pass-2026"})
        assert code == 403, code
        assert body["error"] == "invalid_invite", body
        # 生成邀请码后可注册
        inv = accs.create_invite(max_uses=1)
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "carol", "password": "Carol-Pass-2026", "invite": inv})
        assert code == 200, body

    def t_closed_mode():
        srv.RequestHandlerClass.cfg = {"registration": "closed", "default_max_hosts": 2}
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "dave", "password": "Dave-Pass-2026!!"})
        assert code == 403, code
        assert body["error"] == "registration_closed"

    print("账号体系测试")
    check("公开配置", t_config)
    check("注册", t_register)
    check("注册：重复用户名", t_register_duplicate)
    check("注册：弱密码", t_register_weak)
    check("登录成功", t_login_ok)
    check("登录：错误密码", t_login_wrong)
    check("会话校验", t_me)
    check("会话：无 token", t_me_without_token)
    check("注册主机（分配端口）", t_register_host)
    check("主机配额", t_quota)
    check("只列自己的主机", t_my_hosts)
    check("跨账号请求被拒", t_other_account_cannot_request)
    check("本人可请求", t_owner_can_request)
    check("登出失效", t_logout)
    check("邀请码模式", t_invite_mode)
    check("关闭注册", t_closed_mode)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    srv.shutdown()
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
