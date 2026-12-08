"""设备注册与首次引导的加固测试：匿名灌库闸门、无主设备回收、bootstrap 令牌。

跑法（任意平台都一样，本文件自包含）：

    python test/test_registration_hardening.py

背景（都是实测过的风险，不是假设）：
  1. 设备注册端点 `POST /api/v1/register` **不需要会话**（设备此时还没有账号），
     `registration: "closed"` 只挡账号注册，挡不住它。匿名者可以往 hosts 里灌
     `account_id=0` 的行。这些行拿不到任何权限（/hosts 401、/request 403、
     /ui/ticket 404），但会**永久占位**：端口池只有 18100..18999 共 900 个位置，
     灌满之后所有新设备都注册不了，且没有任何机制会把它们清掉。
  2. 首次部署引导 `bootstrap_unbound=true` 原来只看「账号表为空」，
     于是从机器装好到运营者点「注册」之间的任意时刻，谁先注册谁就通过
     `assign_unbound_hosts` 接管所有无主设备（实测 adopted=1）。

覆盖：
  1. 未绑定主机达到 policy.max_unbound_hosts 后返回 503，且不落库
  2. 已登录账号注册设备不受未绑定配额影响（走账号配额）
  3. purge_stale_unbound_hosts 只删长期离线的未绑定设备，绝不删已绑定设备
  4. 未绑定设备保留天数为 0 时关闭清理
  5. bootstrap：没令牌 / 令牌错 -> 403，且不建账号
  6. bootstrap：令牌对 -> 建号并接管无主设备
  7. 未配置 bootstrap_token 时一律拒绝（不会退化成「谁先到谁赢」）
"""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay import policy as policy_mod
from relay.accounts import Accounts
from relay.api import serve
from relay.store import Store

PASS = 0
FAIL = 0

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


def call(base, method, path, body=None, auth=None):
    headers = {"Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    if auth:
        headers["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def fresh(cfg, policy=None):
    tmp = tempfile.mkdtemp()
    store = Store(os.path.join(tmp, "h.db"))
    accs = Accounts(store._conn, policy=policy)
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None, accounts=accs,
                register_limit_per_hour=100000, cfg=cfg, policy=policy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.25)
    return store, srv, "http://127.0.0.1:%d" % port


def main():
    print("设备注册与首次引导加固")

    # ---------- 1. 未绑定主机配额 ----------
    def t_unbound_quota():
        pol = policy_mod.normalize({"max_unbound_hosts": 3})
        store, srv, base = fresh(
            {"registration": "closed", "require_account": True,
             "bootstrap_unbound": False}, policy=pol)
        for i in range(3):
            code, body = call(base, "POST", "/api/v1/register",
                              {"username": "dev-%02d" % i, "dshPort": 3080})
            assert code == 200, (i, code, body)
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "dev-03", "dshPort": 3080})
        assert code == 503, (code, body)
        assert body["error"] == "unbound_host_quota_exceeded", body
        assert store.get_host("dev-03") is None, "超额时不应落库"
        unbound = [h for h in store.list_hosts(online_only=False)]
        assert len(unbound) == 3, len(unbound)
        srv.shutdown()
    check("未绑定主机达到上限后返回 503 且不落库", t_unbound_quota)

    # ---------- 2. 已登录账号不受未绑定配额影响 ----------
    def t_account_not_limited():
        pol = policy_mod.normalize({"max_unbound_hosts": 1})
        store, srv, base = fresh(
            {"registration": "open", "require_account": True,
             "bootstrap_unbound": False, "default_max_hosts": 5}, policy=pol)
        # 先塞满未绑定配额
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "anon-01", "dshPort": 3080})
        assert code == 200, (code, body)
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "anon-02", "dshPort": 3080})
        assert code == 503, (code, body)

        # 建账号后，带会话注册设备仍应成功（走的是账号配额）
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "alice", "password": GOOD_PW})
        assert code == 200, (code, body)
        tok = body["token"]
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "alice-pc", "dshPort": 3080}, auth=tok)
        assert code == 200, (code, body)
        assert store.owner_of("alice-pc") == 1, store.owner_of("alice-pc")
        srv.shutdown()
    check("已登录账号注册设备不受未绑定配额影响", t_account_not_limited)

    # ---------- 3. 无主设备回收 ----------
    def t_purge_unbound():
        tmp = tempfile.mkdtemp()
        store = Store(os.path.join(tmp, "p.db"))
        # 一台已绑定（模拟真实用户资产）
        store.register("bound-pc", "L", "win", 3080, account_id=7, max_hosts=99)
        # 两台未绑定
        store.register("stale-1", "L", "win", 3080)
        store.register("stale-2", "L", "win", 3080)

        old = (datetime.now(timezone.utc) - timedelta(days=30)) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        with store.tx() as c:
            c.execute("UPDATE hosts SET created_at=?, last_poll=? WHERE account_id=0",
                      (old, old))
            c.execute("UPDATE hosts SET created_at=?, last_poll=? WHERE username=?",
                      (old, old, "bound-pc"))

        removed = store.purge_stale_unbound_hosts({"unbound_host_retention_days": 7})
        assert removed == 2, removed
        assert store.get_host("bound-pc") is not None, "已绑定设备绝不能被自动删"
        assert store.get_host("stale-1") is None
        assert store.get_host("stale-2") is None
    check("回收只删长期离线的未绑定设备，已绑定设备保留", t_purge_unbound)

    def t_purge_disabled():
        tmp = tempfile.mkdtemp()
        store = Store(os.path.join(tmp, "p0.db"))
        store.register("stale-x", "L", "win", 3080)
        old = (datetime.now(timezone.utc) - timedelta(days=365)) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        with store.tx() as c:
            c.execute("UPDATE hosts SET created_at=?, last_poll=? WHERE account_id=0",
                      (old, old))
        assert store.purge_stale_unbound_hosts({"unbound_host_retention_days": 0}) == 0
        assert store.get_host("stale-x") is not None
    check("保留天数为 0 时关闭回收", t_purge_disabled)

    # ---------- 4. bootstrap 令牌 ----------
    def t_bootstrap_needs_token():
        store, srv, base = fresh(
            {"registration": "closed", "require_account": False,
             "bootstrap_unbound": True, "bootstrap_token": "T0KEN-abc",
             "default_max_hosts": 3})
        # 先放一台无主设备（模拟运营者刚装好的机器）
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "owner-pc", "dshPort": 3080})
        assert code == 200, (code, body)

        # 没令牌
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "attacker", "password": GOOD_PW})
        assert code == 403, (code, body)
        assert body["error"] == "bootstrap_token_required", body
        assert store.owner_of("owner-pc") == 0, "无主设备不应被接管"

        # 错令牌
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "attacker", "password": GOOD_PW,
                           "bootstrapToken": "wrong"})
        assert code == 403, (code, body)
        assert store.owner_of("owner-pc") == 0

        # 对令牌
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "owner", "password": GOOD_PW,
                           "bootstrapToken": "T0KEN-abc"})
        assert code == 200, (code, body)
        assert body["adoptedHosts"] == 1, body
        assert store.owner_of("owner-pc") == 1
        srv.shutdown()
    check("bootstrap 需要一次性令牌，抢注无法接管无主设备", t_bootstrap_needs_token)

    def t_bootstrap_no_token_configured():
        store, srv, base = fresh(
            {"registration": "closed", "require_account": False,
             "bootstrap_unbound": True, "default_max_hosts": 3})
        code, body = call(base, "POST", "/api/v1/register",
                          {"username": "owner-pc", "dshPort": 3080})
        assert code == 200, (code, body)
        # 没配 bootstrap_token：即使客户端送了令牌也必须拒绝（fail-closed）
        code, body = call(base, "POST", "/api/v1/account/register",
                          {"username": "anyone", "password": GOOD_PW,
                           "bootstrapToken": "anything"})
        assert code == 403, (code, body)
        assert store.owner_of("owner-pc") == 0
        srv.shutdown()
    check("未配置 bootstrap_token 时一律拒绝", t_bootstrap_no_token_configured)

    def t_policy_defaults():
        pol = policy_mod.normalize(None)
        assert pol["max_unbound_hosts"] == 200, pol["max_unbound_hosts"]
        assert pol["unbound_host_retention_days"] == 7, pol["unbound_host_retention_days"]
    check("policy 默认值符合预期", t_policy_defaults)

    print("")
    if FAIL:
        print("失败 %d 项" % FAIL)
        return 1
    print("通过 %d 项" % PASS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
