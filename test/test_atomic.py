"""并发原子性测试：真实多线程 + Barrier 同时起跑，验证"只有一方能赢"。

跑法（任意平台都一样，本文件自包含）：

    python test/test_atomic.py

临时库由 test/_tmp.py 统一放到工作区的 _tmptest/ 下（见该文件里的说明：
本机系统 TEMP 不可写，tempfile.mkdtemp 产出的目录连 sqlite 都打不开）。

覆盖的竞态（全部用 threading.Barrier 让线程真正同时冲进去）：
  1. 邀请码双花：同一 max_uses=1 的码被两条线程同时 consume → 只能成功一次
  2. 建账号 + 消费邀请码：两条线程同时用同一个码注册 → 只有一个账号落地，
     输的一方不留残号（P2-5 整体回滚）
  3. 接入码双花：同一 code 被两台主机同时 bind → 只有一台绑定成功
  4. host_busy：同一主机两条线程同时 create_request → 只能有一个活跃请求
  5. _alloc_port：多线程同时 register → 端口必须互不重复
  6. 同一用户名并发注册 → 只能成功一次

每条都用 sqlite 直查复核最终落库状态，不只依赖返回值。
"""

import os
import sqlite3
import sys
import tempfile
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay.accounts import Accounts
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


#: 每个用例一个独立库；目录由 test/_tmp.py 建在工作区里（系统 TEMP 不可写）。
TMPDIR = tempfile.mkdtemp()


def fresh(name):
    """每个用例一个独立库，互不干扰。"""
    path = os.path.join(TMPDIR, name + ".db")
    if os.path.exists(path):
        os.remove(path)
    store = Store(path)
    accs = Accounts(store._conn)
    return store, accs, path


def raw(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def race(n, fn):
    """n 条线程在 Barrier 上对齐后同时执行 fn(i)，收集结果（异常也收）。"""
    barrier = threading.Barrier(n)
    results = [None] * n

    def wrap(i):
        try:
            barrier.wait(timeout=10)
        except threading.BrokenBarrierError:
            results[i] = ("no-start", None)
            return
        try:
            results[i] = ("ok", fn(i))
        except Exception as e:
            results[i] = ("err", e)

    threads = [threading.Thread(target=wrap, args=(i,), daemon=True)
               for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
        assert not t.is_alive(), "线程 %r 超时未结束（疑似死锁）" % t.name
    return results


def outcomes(results, wanted_type):
    return [r[1] for r in results
            if r[0] == "ok" and isinstance(r[1], wanted_type)]


def errors(results, exc_type):
    return [r[1] for r in results if r[0] == "err" and isinstance(r[1], exc_type)]


def main():
    # ---------------- 1. 邀请码双花 ----------------
    def t_invite_double_spend():
        store, accs, path = fresh("invite")
        acc = accs.create_account("holder", "HolderPass-2026!", "h@example.com", 5)
        code = accs.create_invite(max_uses=1)

        res = race(2, lambda i: accs.consume_invite(code, acc["id"]))
        got = outcomes(res, bool)
        assert len(got) == 2, "两条线程都应正常返回，实际 %r" % (res,)
        assert got.count(True) == 1, "只能成功一次，实际 %r" % (got,)
        assert got.count(False) == 1, "另一方必须失败，实际 %r" % (got,)

        conn = raw(path)
        try:
            row = conn.execute(
                "SELECT uses, max_uses, used_by FROM invites").fetchone()
        finally:
            conn.close()
        assert row["uses"] == 1, "uses 应停在 1，实际 %r" % (row["uses"],)
        assert row["max_uses"] == 1, row["max_uses"]

    def t_invite_max_uses_2():
        store, accs, path = fresh("invite2")
        acc = accs.create_account("holder2", "HolderPass-2026!", "", 5)
        code = accs.create_invite(max_uses=2)

        res = race(4, lambda i: accs.consume_invite(code, acc["id"]))
        got = outcomes(res, bool)
        assert len(got) == 4, res
        assert got.count(True) == 2, "max_uses=2 应恰好成功两次，实际 %r" % (got,)

        conn = raw(path)
        try:
            row = conn.execute("SELECT uses FROM invites").fetchone()
        finally:
            conn.close()
        assert row["uses"] == 2, row["uses"]

    # ---------------- 2. 建账号 + 消费码（整体回滚） ----------------
    def t_register_with_invite_race():
        store, accs, path = fresh("regrace")
        code = accs.create_invite(max_uses=1)
        names = ["racer-one", "racer-two"]

        res = race(2, lambda i: accs.create_account_with_invite(
            names[i], "RacerPass-2026!", "", 3, code, "invite"))

        ok = outcomes(res, dict)
        perm = errors(res, PermissionError)
        assert len(ok) == 1, "只能建出一个账号，实际 ok=%r err=%r" % (ok, res)
        assert len(perm) == 1, "输的一方应抛 PermissionError，实际 %r" % (res,)
        assert "invalid_invite" in str(perm[0]), perm[0]

        conn = raw(path)
        try:
            rows = conn.execute(
                "SELECT username FROM accounts").fetchall()
            names_in_db = sorted(r["username"] for r in rows)
            uses = conn.execute("SELECT uses FROM invites").fetchone()["uses"]
        finally:
            conn.close()
        assert len(names_in_db) == 1, "输的一方不能留下残号，实际 %r" % (names_in_db,)
        assert names_in_db[0] == ok[0]["username"], names_in_db
        assert uses == 1, uses

    # ---------------- 3. 接入码双花 ----------------
    def t_bind_code_double_spend():
        store, accs, path = fresh("bindrace")
        acc = accs.create_account("binder", "BinderPass-2026!", "", 5)
        reg_a = store.register("dev-a", "A", "win", 3080)
        reg_b = store.register("dev-b", "B", "win", 3080)
        code = store.create_bind_code(acc["id"])

        creds = {"dev-a": reg_a["secret"], "dev-b": reg_b["secret"]}

        def do(i):
            host = "dev-a" if i == 0 else "dev-b"
            return store.bind_host(host, creds[host], code["code"])

        res = race(2, do)
        ok = outcomes(res, dict)
        errs = errors(res, ValueError)
        assert len(ok) == 1, "只能有一台绑定成功，实际 ok=%r all=%r" % (ok, res)
        assert len(errs) == 1, "另一台必须被拒，实际 %r" % (errs,)
        assert "code_used" in str(errs[0]), errs[0]

        conn = raw(path)
        try:
            rows = conn.execute(
                "SELECT username, account_id FROM hosts ORDER BY username").fetchall()
            bind_row = conn.execute(
                "SELECT used_host, used_at FROM bind_codes").fetchone()
        finally:
            conn.close()
        bound = [r["username"] for r in rows if r["account_id"] != 0]
        assert len(bound) == 1, "只有一台设备归属账号，实际 %r" % (bound,)
        assert bind_row["used_host"] == bound[0], (bind_row["used_host"], bound)
        assert bind_row["used_at"], "接入码应记为已用"

    def t_bind_code_double_spend_many():
        # 4 台主机抢同一个码：依然只能有一台赢
        store, accs, path = fresh("bindrace4")
        acc = accs.create_account("binder4", "BinderPass-2026!", "", 5)
        creds = {}
        for i in range(4):
            host = "dev-%d" % i
            creds[host] = store.register(host, "D%d" % i, "win", 3080)["secret"]
        code = store.create_bind_code(acc["id"])

        hosts = list(creds)

        def do(i):
            h = hosts[i]
            return store.bind_host(h, creds[h], code["code"])

        res = race(4, do)
        ok = outcomes(res, dict)
        assert len(ok) == 1, "4 台里只能 1 台成功，实际 %r" % (ok,)

        conn = raw(path)
        try:
            n = conn.execute(
                "SELECT COUNT(*) n FROM hosts WHERE account_id=?",
                (acc["id"],)).fetchone()["n"]
        finally:
            conn.close()
        assert n == 1, n

    # ---------------- 4. host_busy 并发 ----------------
    def t_host_busy_race():
        store, accs, path = fresh("busy")
        store.register("busy-host", "B", "win", 3080)
        store.touch("busy-host", 3080)

        res = race(4, lambda i: store.create_request("busy-host", "from-%d" % i, 300))
        ok = outcomes(res, dict)
        errs = errors(res, ValueError)
        assert len(ok) == 1, "只能建出一个活跃请求，实际 ok=%r all=%r" % (ok, res)
        assert len(errs) == 3, "其余必须 host_busy，实际 %r" % (errs,)
        for e in errs:
            assert "host_busy" in str(e), e

        conn = raw(path)
        try:
            n = conn.execute(
                "SELECT COUNT(*) n FROM requests WHERE username='busy-host' "
                "AND fetched_at IS NULL AND answered_at IS NULL").fetchone()["n"]
        finally:
            conn.close()
        assert n == 1, "库里只能有一条活跃请求，实际 %d" % n

    def t_host_busy_released_then_race():
        # 取走后再并发一次：仍然只能有一个
        store, accs, path = fresh("busy2")
        store.register("busy2-host", "B", "win", 3080)
        store.touch("busy2-host", 3080)
        r = store.create_request("busy2-host", "first", 300)
        # 先应答再取走：poll_result 只在"取到密文/错误/超时"时才置 fetched_at，
        # 单取一次 pending 请求并不会释放 uq_req_active 的槽位。
        assert store.answer_request(r["requestId"], "busy2-host", "DLS1.sealed")
        got = store.poll_result(r["requestId"])
        assert got["status"] == "done", "应先拿到密文再释放槽位：%r" % (got,)

        res = race(3, lambda i: store.create_request("busy2-host", "n-%d" % i, 300))
        ok = outcomes(res, dict)
        assert len(ok) == 1, "槽位释放后仍只能一个，实际 %r" % (ok,)

    # ---------------- 5. _alloc_port 并发 ----------------
    def t_alloc_port_concurrent():
        store, accs, path = fresh("ports")
        n = 8
        names = ["host-%d" % i for i in range(n)]

        res = race(n, lambda i: store.register(names[i], "H%d" % i, "win", 3080))
        ok = outcomes(res, dict)
        errs = [r for r in res if r[0] == "err"]
        assert not errs, "并发注册不应报错：%r" % (errs,)
        assert len(ok) == n, "应注册出 %d 台，实际 %d" % (n, len(ok))

        conn = raw(path)
        try:
            rows = conn.execute(
                "SELECT username, tunnel_port FROM hosts").fetchall()
        finally:
            conn.close()
        ports = [r["tunnel_port"] for r in rows]
        assert len(rows) == n, len(rows)
        assert None not in ports, "不应有主机没分到端口：%r" % (ports,)
        assert len(set(ports)) == n, "端口必须互不重复：%r" % (sorted(ports),)
        for p in ports:
            assert 18100 <= p <= 18999, "端口越界：%r" % (p,)

    def t_alloc_port_concurrent_big():
        # 24 台并发：进一步压缩"读-算-写"窗口
        store, accs, path = fresh("ports24")
        n = 24
        names = ["big-%02d" % i for i in range(n)]
        res = race(n, lambda i: store.register(names[i], "B", "win", 3080))
        errs = [r for r in res if r[0] == "err"]
        assert not errs, "并发注册不应报错：%r" % (errs,)

        conn = raw(path)
        try:
            ports = [r["tunnel_port"] for r in conn.execute(
                "SELECT tunnel_port FROM hosts").fetchall()]
        finally:
            conn.close()
        assert len(ports) == n, len(ports)
        assert len(set(ports)) == n, "端口重复：%r" % (sorted(ports),)

    def t_unique_index_exists():
        store, accs, path = fresh("indexes")
        conn = raw(path)
        try:
            idx = {r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        finally:
            conn.close()
        assert "uq_req_active" in idx, "缺 uq_req_active：%r" % (idx,)
        assert "uq_host_port" in idx, "缺 uq_host_port：%r" % (idx,)

    # ---------------- 6. 同一用户名并发注册 ----------------
    def t_same_username_race():
        store, accs, path = fresh("samename")
        res = race(3, lambda i: accs.create_account(
            "same-one", "SamePass-2026!", "", 3))
        ok = outcomes(res, dict)
        errs = errors(res, ValueError)
        assert len(ok) == 1, "只能建出一个同名账号，实际 ok=%r all=%r" % (ok, res)
        assert len(errs) == 2, "其余必须报错，实际 %r" % (errs,)

        conn = raw(path)
        try:
            n = conn.execute(
                "SELECT COUNT(*) n FROM accounts WHERE username='same-one'"
            ).fetchone()["n"]
        finally:
            conn.close()
        assert n == 1, n

    print("并发原子性测试")
    check("邀请码双花（max_uses=1，2 线程）", t_invite_double_spend)
    check("邀请码 max_uses=2（4 线程各成功 2 次）", t_invite_max_uses_2)
    check("建账号+消费码并发：整体回滚无残号", t_register_with_invite_race)
    check("接入码双花（2 台抢 1 码）", t_bind_code_double_spend)
    check("接入码双花（4 台抢 1 码）", t_bind_code_double_spend_many)
    check("host_busy：4 线程同主机只 1 个请求", t_host_busy_race)
    check("host_busy：槽位释放后再并发仍只 1 个", t_host_busy_released_then_race)
    check("_alloc_port 并发 8 台无重复端口", t_alloc_port_concurrent)
    check("_alloc_port 并发 24 台无重复端口", t_alloc_port_concurrent_big)
    check("部分唯一索引存在（uq_req_active/uq_host_port）", t_unique_index_exists)
    check("同名账号并发注册只成功一次", t_same_username_race)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
