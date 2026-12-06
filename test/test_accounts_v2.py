"""账号体系 v2 测试：邀请码只存哈希、旧库迁移、会话过期、全量吊销、注册回滚、口令策略。

跑法（任意平台都一样，本文件自包含）：

    python test/test_accounts_v2.py

临时库由 test/_tmp.py 统一放到工作区的 _tmptest/ 下（见该文件里的说明：
本机系统 TEMP 不可写，tempfile.mkdtemp 产出的目录连 sqlite 都打不开）。

覆盖：
  1. 直接查 sqlite：invites 表没有明文 code 列，只有 code_hash；明文不出现在库文件里
  2. 造一个旧明文库（invites.code）→ 构造 Accounts 自动迁移，旧码仍可用
  3. 迁移幂等 + 清掉中断残留的 invites_v2
  4. 会话：闲置过期、绝对过期、未过期可用、touch 会续命
  5. revoke_all_sessions（含 keep_token）
  6. 注册失败（码无效/码用过/重名）后库中无残留账号
  7. 口令策略：8 位纯数字被拒、12 位混合通过；policy.check_password / public_view
"""

import os
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay import policy as policy_mod
from relay.accounts import Accounts, INVITE_PREFIX
from relay.store import Store, sha256_hex, utcnow

PASS = 0
FAIL = 0

GOOD_PW = "Abcdef123456"          # 12 位，含小写+大写+数字 = 3 类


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


def new_store(name):
    path = os.path.join(TMPDIR, name + ".db")
    if os.path.exists(path):
        os.remove(path)
    return Store(path), path


def raw(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def cols(path, table):
    conn = raw(path)
    try:
        return {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
    finally:
        conn.close()


def table_exists(path, table):
    conn = raw(path)
    try:
        return conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,)).fetchone() is not None
    finally:
        conn.close()


def count_accounts(path):
    conn = raw(path)
    try:
        return conn.execute("SELECT COUNT(*) n FROM accounts").fetchone()["n"]
    finally:
        conn.close()


def ts_in(seconds):
    return datetime.fromtimestamp(time.time() + seconds, timezone.utc) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")


def pol_with(**kw):
    p = dict(policy_mod.DEFAULT_POLICY)
    p.update(kw)
    return policy_mod.normalize(p)


def make_legacy_db(path, codes):
    """造一个"旧版本"库：invites 表用明文 code 列。"""
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    try:
        conn.executescript("""
        CREATE TABLE invites (
            code        TEXT PRIMARY KEY,
            created_by  INTEGER,
            created_at  TEXT NOT NULL,
            expires_at  TEXT,
            used_by     INTEGER,
            used_at     TEXT,
            max_uses    INTEGER NOT NULL DEFAULT 1,
            uses        INTEGER NOT NULL DEFAULT 0
        );
        """)
        for code, expires_at, max_uses, uses in codes:
            conn.execute(
                """INSERT INTO invites(code, created_by, created_at, expires_at,
                   used_by, used_at, max_uses, uses) VALUES (?,?,?,?,?,?,?,?)""",
                (code, 0, utcnow(), expires_at, None, None, max_uses, uses))
        conn.commit()
    finally:
        conn.close()


def main():
    # ---------------- 1. invites 只存哈希 ----------------
    def t_invites_has_no_plaintext_column():
        store, path = new_store("invcols")
        accs = Accounts(store._conn)
        c = cols(path, "invites")
        assert "code_hash" in c, "invites 应有 code_hash 列，实际 %r" % (sorted(c),)
        assert "code" not in c, "invites 不该有明文 code 列，实际 %r" % (sorted(c),)

    def t_invite_plaintext_not_in_db():
        store, path = new_store("invbytes")
        accs = Accounts(store._conn)
        code = accs.create_invite(max_uses=1)
        assert code.startswith(INVITE_PREFIX), code

        # 库文件（含 -wal/-shm）里都不应出现明文
        blobs = []
        for suffix in ("", "-wal", "-shm"):
            p = path + suffix
            if os.path.exists(p):
                with open(p, "rb") as f:
                    blobs.append(f.read())
        joined = b"".join(blobs)
        assert code.encode() not in joined, "明文邀请码出现在库文件里"

        # 但哈希必须真的在
        conn = raw(path)
        try:
            rows = [dict(r) for r in conn.execute(
                "SELECT code_hash FROM invites").fetchall()]
        finally:
            conn.close()
        assert rows == [{"code_hash": sha256_hex(code)}], rows

    def t_invite_consumable_after_creation():
        store, path = new_store("invuse")
        accs = Accounts(store._conn)
        acc = accs.create_account("inv-user", GOOD_PW, "", 3)
        code = accs.create_invite(max_uses=1)
        assert accs.consume_invite(code, acc["id"]) is True
        assert accs.consume_invite(code, acc["id"]) is False, "第二次必须失败"

    # ---------------- 2. 旧库迁移 ----------------
    def t_migrate_legacy_plaintext():
        path = os.path.join(TMPDIR, "legacy.db")
        old_code = "LEGACY-CODE-001"
        used_code = "LEGACY-USED-002"
        make_legacy_db(path, [
            (old_code, ts_in(3600), 1, 0),        # 未用、未过期
            (used_code, ts_in(3600), 1, 1),       # 已用
        ])
        assert "code" in cols(path, "invites"), "旧库应先有明文 code 列"
        assert "code_hash" not in cols(path, "invites"), "旧库不该已有 code_hash 列"
        assert not table_exists(path, "invites_v2"), "起点不该有 invites_v2 残留"

        store = Store(path)                       # 先建 store（同一库）
        accs = Accounts(store._conn)              # __init__ 里跑 _migrate_legacy

        c = cols(path, "invites")
        assert "code_hash" in c, "迁移后应换成 code_hash 列：%r" % (sorted(c),)
        assert "code" not in c, "迁移后不该再有明文 code 列：%r" % (sorted(c),)
        assert not table_exists(path, "invites_v2"), "迁移残留的 invites_v2 必须清掉"

        conn = raw(path)
        try:
            rows = {r["code_hash"]: dict(r) for r in conn.execute(
                "SELECT * FROM invites").fetchall()}
        finally:
            conn.close()
        assert sha256_hex(old_code) in rows, "旧码应按 sha256 迁移过来：%r" % (list(rows),)
        assert sha256_hex(used_code) in rows, "已用的旧码也要保留"
        assert rows[sha256_hex(old_code)]["uses"] == 0
        assert rows[sha256_hex(used_code)]["uses"] == 1, "uses 计数必须保住"
        for h in rows:
            assert old_code not in h and used_code not in h, "哈希列里不该有明文"

        # 旧码仍可用（这是迁移的关键目标：线上现有邀请码不作废）
        acc = accs.create_account("legacy-user", GOOD_PW, "", 3)
        assert accs.consume_invite(old_code, acc["id"]) is True, "迁移后旧码必须仍可消费"
        assert accs.consume_invite(old_code, acc["id"]) is False, "旧码仍是一次性的"
        assert accs.consume_invite(used_code, acc["id"]) is False, "已用的旧码不能复活"

    def t_migrate_with_invite_registration():
        # 旧码不仅能 consume，还能走完整的"注册 + 消费码"原子路径
        path = os.path.join(TMPDIR, "legacy2.db")
        code = "LEGACY-REGISTER-7788"
        make_legacy_db(path, [(code, ts_in(3600), 1, 0)])
        store = Store(path)
        accs = Accounts(store._conn)

        acc = accs.create_account_with_invite(
            "legacy-newbie", GOOD_PW, "", 3, code, "invite")
        assert acc["username"] == "legacy-newbie", acc

        conn = raw(path)
        try:
            row = conn.execute(
                "SELECT uses, used_by FROM invites WHERE code_hash=?",
                (sha256_hex(code),)).fetchone()
        finally:
            conn.close()
        assert row is not None and row["uses"] == 1, row
        assert row["used_by"] == acc["id"], row

    def t_migrate_idempotent():
        path = os.path.join(TMPDIR, "legacy3.db")
        make_legacy_db(path, [("LEGACY-IDEM-1", ts_in(3600), 1, 0)])
        store = Store(path)
        Accounts(store._conn)
        # 二次构造不应报错、也不应把数据搬丢
        Accounts(store._conn)
        conn = raw(path)
        try:
            n = conn.execute("SELECT COUNT(*) n FROM invites").fetchone()["n"]
        finally:
            conn.close()
        assert n == 1, n
        assert "code_hash" in cols(path, "invites")

    # ---------------- 3. 会话过期 ----------------
    def t_session_absolute_expiry():
        store, path = new_store("session-abs")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("abs-user", GOOD_PW, "", 3)
        token = accs.create_session(acc["id"], user_agent="UA-1", policy=pol)
        assert accs.check_session(token, policy=pol, user_agent="UA-1") is not None

        # 把 expires_at 改到过去 -> 绝对过期
        conn = raw(path)
        try:
            conn.execute("UPDATE sessions SET expires_at=? WHERE token_hash=?",
                         (ts_in(-10), sha256_hex(token)))
            conn.commit()
        finally:
            conn.close()
        assert accs.check_session(token, policy=pol, user_agent="UA-1") is None, \
            "绝对过期后必须无效"
        conn = raw(path)
        try:
            n = conn.execute("SELECT COUNT(*) n FROM sessions").fetchone()["n"]
        finally:
            conn.close()
        assert n == 0, "过期会话应被顺手删掉，实际剩 %d" % n

    def t_session_idle_expiry():
        store, path = new_store("session-idle")
        pol = pol_with(session_ttl_days=7, session_idle_hours=1)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("idle-user", GOOD_PW, "", 3)
        token = accs.create_session(acc["id"], user_agent="UA-2", policy=pol)
        assert accs.check_session(token, policy=pol, user_agent="UA-2") is not None

        # last_seen 挪到 3 小时前（> idle 1 小时）但 expires_at 仍远：闲置过期
        conn = raw(path)
        try:
            conn.execute(
                "UPDATE sessions SET last_seen=?, expires_at=? WHERE token_hash=?",
                (ts_in(-3 * 3600), ts_in(7 * 86400), sha256_hex(token)))
            conn.commit()
        finally:
            conn.close()
        assert accs.check_session(token, policy=pol, user_agent="UA-2") is None, \
            "闲置超时后必须无效"

    def t_session_idle_touched():
        store, path = new_store("session-touch")
        pol = pol_with(session_ttl_days=7, session_idle_hours=1)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("touch-user", GOOD_PW, "", 3)
        token = accs.create_session(acc["id"], user_agent="UA-3", policy=pol)

        # last_seen 是 50 分钟前（未超 1 小时）：应有效，并且 touch 会刷新
        conn = raw(path)
        try:
            conn.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                         (ts_in(-50 * 60), sha256_hex(token)))
            conn.commit()
        finally:
            conn.close()
        got = accs.check_session(token, policy=pol, user_agent="UA-3")
        assert got is not None, "50 分钟内应仍有效"

        conn = raw(path)
        try:
            row = conn.execute("SELECT last_seen FROM sessions WHERE token_hash=?",
                               (sha256_hex(token),)).fetchone()
        finally:
            conn.close()
        refreshed = (datetime.strptime(row["last_seen"], "%Y-%m-%dT%H:%M:%SZ")
                     .replace(tzinfo=timezone.utc))
        age = (datetime.now(timezone.utc) - refreshed).total_seconds()
        assert age < 60, "touch=True 应把 last_seen 刷新到当前，实际距今 %.0fs" % age

    def t_session_touch_false():
        store, path = new_store("session-notouch")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("notouch-user", GOOD_PW, "", 3)
        token = accs.create_session(acc["id"], policy=pol)
        conn = raw(path)
        try:
            conn.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                         (ts_in(-600), sha256_hex(token)))
            conn.commit()
        finally:
            conn.close()
        got = accs.check_session(token, touch=False, policy=pol)
        assert got is not None
        conn = raw(path)
        try:
            row = conn.execute("SELECT last_seen FROM sessions WHERE token_hash=?",
                               (sha256_hex(token),)).fetchone()
        finally:
            conn.close()
        assert row["last_seen"] == ts_in(-600), \
            "touch=False 不该改写 last_seen，实际 %r" % (row["last_seen"],)

    def t_session_ua_binding():
        store, path = new_store("session-ua")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0,
                       session_bind_user_agent=True)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("ua-user", GOOD_PW, "", 3)
        token = accs.create_session(acc["id"], user_agent="UA-A", policy=pol)
        assert accs.check_session(token, policy=pol, user_agent="UA-A") is not None
        # UA 变了 -> 失效并删行
        assert accs.check_session(token, policy=pol, user_agent="UA-B") is None, \
            "开启 UA 绑定时 UA 变化必须失效"

    # ---------------- 4. revoke_all_sessions ----------------
    def t_revoke_all():
        store, path = new_store("revoke-all")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("revoke-user", GOOD_PW, "", 3)
        tokens = [accs.create_session(acc["id"], user_agent="UA-%d" % i, policy=pol)
                  for i in range(3)]
        for t in tokens:
            assert accs.check_session(t, policy=pol) is not None

        keep = tokens[0]
        removed = accs.revoke_all_sessions(acc["id"], keep_token=keep)
        assert removed == 2, "应删掉 2 条，实际 %r" % (removed,)
        assert accs.check_session(keep, policy=pol) is not None, "keep_token 应保留"
        for t in tokens[1:]:
            assert accs.check_session(t, policy=pol) is None, "其余必须吊销"

    def t_revoke_all_no_keep():
        store, path = new_store("revoke-all-2")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0)
        accs = Accounts(store._conn, policy=pol)
        acc = accs.create_account("revoke-user2", GOOD_PW, "", 3)
        tokens = [accs.create_session(acc["id"], policy=pol) for _ in range(2)]
        removed = accs.revoke_all_sessions(acc["id"])
        assert removed == 2, removed
        for t in tokens:
            assert accs.check_session(t, policy=pol) is None

    def t_revoke_all_isolated():
        # 只吊销自己的账号，别人的会话不受影响
        store, path = new_store("revoke-scope")
        pol = pol_with(session_ttl_days=7, session_idle_hours=0)
        accs = Accounts(store._conn, policy=pol)
        a = accs.create_account("scope-a", GOOD_PW, "", 3)
        b = accs.create_account("scope-b", GOOD_PW, "", 3)
        tok_a = accs.create_session(a["id"], policy=pol)
        tok_b = accs.create_session(b["id"], policy=pol)
        accs.revoke_all_sessions(a["id"])
        assert accs.check_session(tok_a, policy=pol) is None
        assert accs.check_session(tok_b, policy=pol) is not None, "别账号会话不能被牵连"

    # ---------------- 5. 注册失败无残留 ----------------
    def t_register_fail_no_residue():
        store, path = new_store("regfail")
        accs = Accounts(store._conn)
        before = count_accounts(path)
        try:
            accs.create_account_with_invite(
                "ghost-wannabe", GOOD_PW, "", 3, "no-such-invite", "invite")
        except PermissionError as e:
            assert "invalid_invite" in str(e), e
        else:
            raise AssertionError("无效邀请码必须抛 PermissionError")
        assert count_accounts(path) == before, "失败后不能残留账号"

        conn = raw(path)
        try:
            n = conn.execute(
                "SELECT COUNT(*) n FROM accounts WHERE username='ghost-wannabe'"
            ).fetchone()["n"]
        finally:
            conn.close()
        assert n == 0, n

    def t_register_fail_after_used_invite():
        store, path = new_store("regfail2")
        accs = Accounts(store._conn)
        code = accs.create_invite(max_uses=1)
        accs.create_account_with_invite(
            "first-user", GOOD_PW, "", 3, code, "invite")
        before = count_accounts(path)
        try:
            accs.create_account_with_invite(
                "second-user", GOOD_PW, "", 3, code, "invite")
        except PermissionError:
            pass
        else:
            raise AssertionError("用过的码必须拒绝")
        assert count_accounts(path) == before, "失败后不能残留第二个账号"

    def t_register_fail_duplicate_name():
        store, path = new_store("regdup")
        accs = Accounts(store._conn)
        code = accs.create_invite(max_uses=1)
        accs.create_account_with_invite("dup-user", GOOD_PW, "", 3, code, "invite")
        # 重名再注册：抛错，且不能顺手把码消费掉
        code2 = accs.create_invite(max_uses=1)
        try:
            accs.create_account_with_invite(
                "dup-user", GOOD_PW, "", 3, code2, "invite")
        except ValueError as e:
            assert "username_taken" in str(e), e
        else:
            raise AssertionError("重名必须报 username_taken")
        # 码未被消费（回滚）
        assert accs.consume_invite(code2, 999) is True, "重名失败时不能消费掉新码"

    def t_register_open_mode_no_invite():
        store, path = new_store("regopen")
        accs = Accounts(store._conn)
        acc = accs.create_account_with_invite(
            "open-user", GOOD_PW, "", 3, "", "open")
        assert acc["username"] == "open-user", acc

    # ---------------- 6. 口令策略 ----------------
    def t_password_rules():
        pol = pol_with()
        ok, why = policy_mod.check_password("12345678", pol)
        assert ok is False, "8 位纯数字必须被拒"
        assert "至少 12 位" in why or "12" in why, why

        ok, why = policy_mod.check_password("Abcdef123456", pol)
        assert ok is True, "12 位混合口令必须通过，实际 %r" % (why,)

        # 长度够但只有一类：也要拒（require_mixed_kinds=3）
        ok, why = policy_mod.check_password("abcdefghijkl", pol)
        assert ok is False, "12 位全小写必须被拒"
        ok, why = policy_mod.check_password("123456789012", pol)
        assert ok is False, "12 位全数字必须被拒"

        ok, why = policy_mod.check_password("a" * 129, pol)
        assert ok is False, "超长必须被拒"

        ok, why = policy_mod.check_password(None, pol)
        assert ok is False, "非字符串必须被拒"

    def t_password_rules_via_accounts():
        store, path = new_store("pw-rules")
        accs = Accounts(store._conn)
        before = count_accounts(path)
        for bad in ("12345678", "123456789012", "abcdefghijkl"):
            try:
                accs.create_account("weak-" + str(abs(hash(bad)) % 1000), bad, "", 3)
            except ValueError as e:
                assert "weak_password" in str(e), e
            else:
                raise AssertionError("弱口令 %r 必须被拒" % (bad,))
        assert count_accounts(path) == before, "弱口令不该留下任何账号"
        acc = accs.create_account("strong-user", GOOD_PW, "", 3)
        assert acc["username"] == "strong-user"

    def t_public_policy_view():
        pol = pol_with()
        view = policy_mod.public_view(pol)
        for key in ("minPasswordLength", "maxPasswordLength", "requireMixedChars",
                    "requireMixedKinds", "sessionTtlDays", "sessionIdleHours",
                    "uiRequireSession", "uiTicketTtlSeconds"):
            assert key in view, "public_view 缺 %s：%r" % (key, sorted(view))
        # 不得泄露任何敏感项
        for leak in ("ui_ticket_secret", "ticket_secret", "trusted_proxies",
                     "cooldown_steps_seconds", "password_min_length"):
            assert leak not in view, "public_view 泄露了 %s" % leak
        assert view["minPasswordLength"] == 12, view
        assert view["requireMixedKinds"] == 3, view

    def t_authenticate_constant_time_semantics():
        # 不存在用户与存在用户都返回 None/成功，且都不会抛异常
        store, path = new_store("auth")
        accs = Accounts(store._conn)
        accs.create_account("auth-user", GOOD_PW, "", 3)
        assert accs.authenticate("auth-user", "WrongPass-2026!") is None
        assert accs.authenticate("no-such-user", GOOD_PW) is None
        assert accs.authenticate("auth-user", None) is None
        got = accs.authenticate("auth-user", GOOD_PW)
        assert got is not None and got["username"] == "auth-user", got
        assert "password_hash" not in got, "authenticate 不能返回口令哈希"

    print("账号体系 v2 测试")
    check("invites 只有 code_hash 列", t_invites_has_no_plaintext_column)
    check("邀请码明文不进库文件", t_invite_plaintext_not_in_db)
    check("邀请码可消费且一次性", t_invite_consumable_after_creation)
    check("旧库迁移：明文 -> 哈希，旧码仍可用", t_migrate_legacy_plaintext)
    check("旧库迁移：旧码可走完整注册流程", t_migrate_with_invite_registration)
    check("旧库迁移：幂等", t_migrate_idempotent)
    check("会话：绝对过期（并清理行）", t_session_absolute_expiry)
    check("会话：闲置过期", t_session_idle_expiry)
    check("会话：touch 刷新 last_seen", t_session_idle_touched)
    check("会话：touch=False 不改 last_seen", t_session_touch_false)
    check("会话：UA 绑定", t_session_ua_binding)
    check("revoke_all_sessions（保留当前）", t_revoke_all)
    check("revoke_all_sessions（全部）", t_revoke_all_no_keep)
    check("revoke_all_sessions 不牵连别账号", t_revoke_all_isolated)
    check("注册失败：无效码无残留账号", t_register_fail_no_residue)
    check("注册失败：用过的码无残留账号", t_register_fail_after_used_invite)
    check("注册失败：重名不消费新码", t_register_fail_duplicate_name)
    check("开放模式不需要邀请码", t_register_open_mode_no_invite)
    check("口令策略：8 位纯数字被拒 / 12 位混合通过", t_password_rules)
    check("口令策略：经 Accounts 建号同样生效", t_password_rules_via_accounts)
    check("public_view 字段且不泄露敏感项", t_public_policy_view)
    check("authenticate 语义（含不存在用户）", t_authenticate_constant_time_semantics)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
