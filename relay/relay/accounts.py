"""账号体系：注册、登录、配额、邀请码、会话。

本模块承担审计里的这几条（对应审计报告的编号）：

  * P0-3  邀请码只存 sha256，明文只返回一次；旧明文库启动时自动迁移
  * P0-4  登录恒定时间：用户名不存在也照样跑一次 scrypt（消除时延侧信道）
  * P0-2  口令强度统一走 policy.check_password（不再只校验 8 位）
  * P1-2  会话：绝对过期 + 闲置过期 + 可选 UA 绑定 + 单账号条数上限 + 全量吊销
  * P2-1  tx() 改 BEGIN IMMEDIATE；邀请码改成条件更新判 rowcount（消除双花）
  * P2-5  建账号 + 消费邀请码在同一事务内，失败整体回滚

所有阈值都来自 policy（policy.py 的 DEFAULT_POLICY），本模块不写死任何安全参数。
"""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from .store import (
    RESERVED,
    USERNAME_RE,
    _begin_immediate,
    _columns,
    sha256_hex,
    ts_after,
    utcnow,
)

log = logging.getLogger(__name__)

USERNAME_PATTERN = re.compile(USERNAME_RE)

# 单账号同时保留的会话条数上限：超出时淘汰最旧的一条（常量而非策略项，
# 它是"防会话表无限增长"的实现细节，不影响任何安全判定）。
SESSIONS_PER_ACCOUNT_MAX = 10

# scrypt 参数的可接受范围。超出即拒绝——库里的哈希是可以被拖库者篡改的输入，
# 拿它直接喂给 hashlib 会变成内存炸弹（P0 之外的加固项）。
SCRYPT_N_MIN, SCRYPT_N_MAX = 1024, 1 << 20
SCRYPT_R_MIN, SCRYPT_R_MAX = 1, 32
SCRYPT_P_MIN, SCRYPT_P_MAX = 1, 16
SCRYPT_MAX_MEMORY = 64 * 1024 * 1024

INVITE_PREFIX = "inv_"

_UA_BIND_WARNED = [False]


def hash_password(password: str) -> str:
    """scrypt 哈希，格式：scrypt$N$r$p$salt_b64$hash_b64"""
    N, r, p = 16384, 8, 1
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=N, r=r, p=p,
                        dklen=32, maxmem=SCRYPT_MAX_MEMORY)
    return "scrypt$%d$%d$%d$%s$%s" % (
        N, r, p,
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode())


def _scrypt_params_ok(n: int, r: int, p: int) -> bool:
    """参数范围校验：n 1k..2^20、r 1..32、p 1..16、n*r*128 <= 64MB。"""
    if not (SCRYPT_N_MIN <= n <= SCRYPT_N_MAX):
        return False
    if not (SCRYPT_R_MIN <= r <= SCRYPT_R_MAX):
        return False
    if not (SCRYPT_P_MIN <= p <= SCRYPT_P_MAX):
        return False
    if n & (n - 1):                      # scrypt 要求 N 是 2 的幂
        return False
    if n * r * 128 > SCRYPT_MAX_MEMORY:
        return False
    return True


def verify_password(password: str, stored: str) -> bool:
    """校验口令。库里的串先做范围校验，异常一律记日志（不再静默吞掉）。"""
    if not isinstance(password, str) or not isinstance(stored, str):
        log.warning("verify_password: 参数类型非法")
        return False
    parts = stored.split("$")
    if len(parts) != 6:
        log.warning("verify_password: 哈希格式非法（分段数 %d）", len(parts))
        return False
    algo, s_n, s_r, s_p, salt_b64, hash_b64 = parts
    if algo != "scrypt":
        log.warning("verify_password: 未知算法 %r", algo[:16])
        return False
    try:
        n, r, p = int(s_n), int(s_r), int(s_p)
    except (TypeError, ValueError):
        log.warning("verify_password: scrypt 参数不是整数")
        return False
    if not _scrypt_params_ok(n, r, p):
        log.warning("verify_password: scrypt 参数越界 n=%s r=%s p=%s", n, r, p)
        return False
    try:
        salt = base64.b64decode(salt_b64, validate=True)
        expect = base64.b64decode(hash_b64, validate=True)
    except (TypeError, ValueError):
        log.warning("verify_password: base64 解码失败")
        return False
    if not 8 <= len(salt) <= 64 or not 16 <= len(expect) <= 64:
        log.warning("verify_password: salt/dk 长度越界")
        return False
    try:
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                            dklen=len(expect), maxmem=SCRYPT_MAX_MEMORY)
    except (ValueError, MemoryError, OSError) as e:
        log.warning("verify_password: scrypt 计算失败 %s", e)
        return False
    return hmac.compare_digest(dk, expect)


# 恒定时间登录用：模块加载时算一次，用户名不存在时拿它陪跑一次 scrypt。
# 口令本身是随机的，永远不会与任何真实口令相同。
DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


ACCOUNTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email         TEXT,
    created_at    TEXT NOT NULL,
    last_login    TEXT,
    active        INTEGER NOT NULL DEFAULT 1,
    plan          TEXT NOT NULL DEFAULT 'free',
    max_hosts     INTEGER NOT NULL DEFAULT 3
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,          -- sha256(token)
    account_id  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    last_seen   TEXT,
    user_agent  TEXT
);

-- 邀请码只存哈希：拖库也不会让邀请制失效（审计 P0-3）。
CREATE TABLE IF NOT EXISTS invites (
    code_hash   TEXT PRIMARY KEY,          -- sha256(明文邀请码)
    created_by  INTEGER,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    used_by     INTEGER,
    used_at     TEXT,
    max_uses    INTEGER NOT NULL DEFAULT 1,
    uses        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_invites_exp ON invites(expires_at);
"""

INVITES_V2_SCHEMA = """
CREATE TABLE IF NOT EXISTS invites_v2 (
    code_hash   TEXT PRIMARY KEY,
    created_by  INTEGER,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    used_by     INTEGER,
    used_at     TEXT,
    max_uses    INTEGER NOT NULL DEFAULT 1,
    uses        INTEGER NOT NULL DEFAULT 0
);
"""


# _begin_immediate / _columns 的实现只有一份，在 store.py 里；
# 这两个是早期两份模块各写一份的遗留，现已统一引用，避免改动只落一边。
# （已从 store 导入，见文件顶部 import）


def _table_exists(conn, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,)).fetchone()
    return row is not None


class Accounts:
    def __init__(self, conn_factory, policy: dict | None = None):
        self._conn = conn_factory
        self.policy = policy
        self._init()

    # ---------------- 基础设施 ----------------

    def _pol(self, policy: dict | None = None) -> dict:
        """取生效策略。导入放这里，避免与 policy 模块形成启动期循环依赖。"""
        if policy:
            return policy
        if self.policy:
            return self.policy
        from .policy import DEFAULT_POLICY
        return DEFAULT_POLICY

    def _init(self):
        conn = self._conn()
        try:
            conn.executescript(ACCOUNTS_SCHEMA)
            conn.commit()
            self._migrate_legacy(conn)
            conn.commit()
        finally:
            conn.close()

    def _migrate_legacy(self, conn) -> None:
        """旧库平滑升级：invites.code 明文列 -> code_hash 哈希列。

        迁移在**同一个事务**里完成：先建 invites_v2 并复制哈希后的行，再
        DROP 旧表、RENAME 新表。这样线上现有邀请码不作废（明文转哈希即可继续用），
        拖库后也不再能直接白拿邀请资格。
        """
        if not _table_exists(conn, "invites"):
            return
        cols = _columns(conn, "invites")
        if "code_hash" in cols:
            # 已经是新表；顺手清掉迁移中断残留的临时表
            if _table_exists(conn, "invites_v2"):
                conn.execute("DROP TABLE invites_v2")
            return
        if "code" not in cols:
            log.warning("invites 表既无 code 也无 code_hash 列，跳过迁移")
            return

        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DROP TABLE IF EXISTS invites_v2")
            # 注意：这里必须用 execute 而不是 executescript —— executescript 会先
            # 隐式 COMMIT 掉当前事务，迁移就不再是原子的了。
            conn.execute(INVITES_V2_SCHEMA)
            rows = conn.execute("SELECT * FROM invites").fetchall()
            moved = 0
            for row in rows:
                try:
                    raw = (row["code"] or "").strip()
                except (IndexError, KeyError):
                    raw = ""
                if not raw:
                    continue
                def _pick(name, default=None):
                    try:
                        value = row[name]
                    except (IndexError, KeyError):
                        return default
                    return default if value is None else value
                conn.execute(
                    """INSERT OR IGNORE INTO invites_v2
                       (code_hash, created_by, created_at, expires_at,
                        used_by, used_at, max_uses, uses)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (sha256_hex(raw),
                     _pick("created_by", 0),
                     _pick("created_at", utcnow()),
                     _pick("expires_at"),
                     _pick("used_by"),
                     _pick("used_at"),
                     int(_pick("max_uses", 1) or 1),
                     int(_pick("uses", 0) or 0)))
                moved += 1
            conn.execute("DROP TABLE invites")
            conn.execute("ALTER TABLE invites_v2 RENAME TO invites")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_invites_exp ON invites(expires_at)")
            conn.commit()
            log.info("invites 明文列已迁移为 code_hash（%d 条）", moved)
        except Exception:
            conn.rollback()
            log.exception("invites 迁移失败，保持旧表不动")
            raise

    @contextmanager
    def tx(self):
        """写事务：BEGIN IMMEDIATE，读-改-写之间不再有并发窗口（审计 P2-1）。"""
        conn = self._conn()
        try:
            _begin_immediate(conn)
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ---------------- 注册 ----------------

    def _validate_new_account(self, username: str, password: str,
                              policy: dict | None = None) -> str:
        username = str(username or "").strip().lower()
        if not USERNAME_PATTERN.match(username):
            raise ValueError("invalid_username")
        if username in RESERVED:
            raise ValueError("reserved_username")
        pol = self._pol(policy)
        from .policy import check_password
        ok, why = check_password(password, pol)
        if not ok:
            raise ValueError("weak_password")
        return username

    def _insert_account(self, c, username: str, password: str,
                        email: str, max_hosts: int) -> dict:
        c.execute(
            """INSERT INTO accounts(username, password_hash, email,
               created_at, max_hosts) VALUES (?,?,?,?,?)""",
            (username, hash_password(password), str(email or "")[:128],
             utcnow(), int(max_hosts)))
        row = c.execute("SELECT id FROM accounts WHERE username=?",
                        (username,)).fetchone()
        return {"id": row["id"], "username": username}

    def create_account(self, username: str, password: str,
                       email: str = "", max_hosts: int = 3,
                       policy: dict | None = None) -> dict:
        username = self._validate_new_account(username, password, policy)
        with self.tx() as c:
            if c.execute("SELECT 1 FROM accounts WHERE username=?",
                         (username,)).fetchone():
                raise ValueError("username_taken")
            return self._insert_account(c, username, password, email, max_hosts)

    def create_account_with_invite(self, username: str, password: str,
                                   email: str, max_hosts: int,
                                   invite: str, mode: str,
                                   policy: dict | None = None) -> dict:
        """建账号 + 消费邀请码在**同一个事务**内（审计 P2-5）。

        mode 为 invite 时邀请码无效则抛 PermissionError("invalid_invite")，
        事务整体回滚，不会留下"账号建好了但码没消费"的洞口。
        open/closed 模式不校验邀请码（closed 由 api 层先行拦截）。
        """
        username = self._validate_new_account(username, password, policy)
        mode = str(mode or "open")
        need_invite = (mode == "invite")
        with self.tx() as c:
            if c.execute("SELECT 1 FROM accounts WHERE username=?",
                         (username,)).fetchone():
                raise ValueError("username_taken")
            acc = self._insert_account(c, username, password, email, max_hosts)
            if need_invite:
                if not self._consume_invite_c(c, invite, acc["id"]):
                    # 抛异常 -> tx() rollback -> 账号与码都不会留下
                    raise PermissionError("invalid_invite")
            return acc

    def count_accounts(self) -> int:
        with self.tx() as c:
            return c.execute("SELECT COUNT(*) n FROM accounts").fetchone()["n"]

    # ---------------- 登录 ----------------

    def authenticate(self, username: str, password: str,
                     policy: dict | None = None) -> dict | None:
        """恒定时间登录：用户名不存在时也跑一次 scrypt 再返回 None（审计 P0-4）。

        线上实测过 0.056s vs 0.120s 的两倍差异；现在两条路径都要做一次
        scrypt 校验，返回 None 的时机不再泄露账号是否存在。
        """
        username = str(username or "").strip().lower()
        if not isinstance(password, str):
            password = ""
        # 关键：scrypt 很慢（~50-100ms），绝不能放在写事务里，否则一次登录就把
        # 整个库的写锁占住，反而成了新的 DoS 面。这里先只读，再单独写一次。
        conn = self._conn()
        try:
            row = conn.execute(
                "SELECT * FROM accounts WHERE username=? AND active=1",
                (username,)).fetchone()
        finally:
            conn.close()

        if row is None:
            # 陪跑：与真实校验完全同构的一次 scrypt（审计 P0-4）
            verify_password(password, DUMMY_HASH)
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        with self.tx() as c:
            c.execute("UPDATE accounts SET last_login=? WHERE id=?",
                      (utcnow(), row["id"]))
        out = dict(row)
        out.pop("password_hash", None)
        return out

    # ---------------- 会话令牌 ----------------

    def create_session(self, account_id: int, ttl_days: int | None = None,
                       user_agent: str = "", policy: dict | None = None) -> str:
        """签发会话。有效期/闲置上限来自 policy；插入前清理并限制单账号条数。"""
        pol = self._pol(policy)
        days = int(pol.get("session_ttl_days", 7)) if ttl_days is None \
            else max(1, int(ttl_days))
        now = datetime.now(timezone.utc)
        exp = now + timedelta(days=days)
        now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        exp_s = exp.strftime("%Y-%m-%dT%H:%M:%SZ")
        token = "ses_" + secrets.token_urlsafe(32)
        h = sha256_hex(token)
        with self.tx() as c:
            # 1) 先清掉已过期的会话（绝对过期 + 闲置过期），再腾位置。
            #    顺序很重要：必须在下面的"淘汰最旧"之前做，否则已过期但
            #    计数仍占位的行会把有效会话挤掉。
            c.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_s,))
            idle_hours = int(pol.get("session_idle_hours", 0) or 0)
            if idle_hours > 0:
                idle_cutoff = (now - timedelta(hours=idle_hours)) \
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
                c.execute(
                    "DELETE FROM sessions WHERE COALESCE(last_seen, created_at) < ?",
                    (idle_cutoff,))
            # 2) 单账号上限：给新会话腾位置，淘汰最旧（按 last_seen/created_at）
            keep = max(0, SESSIONS_PER_ACCOUNT_MAX - 1)
            c.execute(
                """DELETE FROM sessions WHERE token_hash IN (
                     SELECT token_hash FROM sessions WHERE account_id=?
                     ORDER BY COALESCE(last_seen, created_at) DESC,
                              created_at DESC
                     LIMIT -1 OFFSET ?)""",
                (int(account_id), keep))
            c.execute(
                """INSERT INTO sessions(token_hash, account_id, created_at,
                   expires_at, last_seen, user_agent) VALUES (?,?,?,?,?,?)""",
                (h, int(account_id), now_s, exp_s, now_s,
                 str(user_agent or "")[:200]))
        return token

    def check_session(self, token: str, touch: bool = True,
                      policy: dict | None = None,
                      user_agent: str | None = None) -> dict | None:
        """校验会话：绝对过期 + 闲置过期 + 可选 UA 绑定（审计 P1-2）。

        user_agent 传 None 表示调用方无法提供（此时若开启 UA 绑定会记一次告警，
        不静默放行也不误伤；api 层传入即可完整生效）。
        """
        if not token:
            return None
        pol = self._pol(policy)
        idle_hours = int(pol.get("session_idle_hours", 0) or 0)
        bind_ua = bool(pol.get("session_bind_user_agent", False))
        h = sha256_hex(token)
        now = datetime.now(timezone.utc)
        now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            row = c.execute(
                """SELECT s.*, a.username, a.max_hosts, a.active AS account_active
                   FROM sessions s JOIN accounts a ON a.id = s.account_id
                   WHERE s.token_hash=?""", (h,)).fetchone()
            if row is None:
                return None
            # 绝对过期
            if str(row["expires_at"] or "") <= now_s:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
                return None
            if not row["account_active"]:
                return None
            # 闲置过期（policy.session_idle_hours，0 = 关闭）
            if idle_hours > 0:
                last = str(row["last_seen"] or row["created_at"] or "")
                if last:
                    try:
                        last_dt = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ")
                        last_dt = last_dt.replace(tzinfo=timezone.utc)
                    except ValueError:
                        log.warning("sessions.last_seen 格式异常：%r", last[:32])
                        c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
                        return None
                    if (now - last_dt) > timedelta(hours=idle_hours):
                        c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
                        return None
            # 可选 UA 绑定
            if bind_ua:
                if user_agent is None:
                    if not _UA_BIND_WARNED[0]:
                        _UA_BIND_WARNED[0] = True
                        log.warning(
                            "policy.session_bind_user_agent=true，但调用方未传 "
                            "user_agent，本次跳过 UA 绑定校验")
                else:
                    stored = str(row["user_agent"] or "")
                    presented = str(user_agent)[:200]
                    if stored and not hmac.compare_digest(
                            sha256_hex(presented), sha256_hex(stored)):
                        c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
                        return None
            if touch:
                c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                          (now_s, h))
            out = dict(row)
            out["last_seen"] = now_s if touch else out.get("last_seen")
            return out

    def revoke_session(self, token: str) -> None:
        if not token:
            return
        with self.tx() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?",
                      (sha256_hex(str(token)),))

    def revoke_all_sessions(self, account_id: int, keep_token: str | None = None) -> int:
        """吊销该账号的全部会话（可保留当前这一条），返回实际删掉的行数。"""
        with self.tx() as c:
            if keep_token:
                cur = c.execute(
                    "DELETE FROM sessions WHERE account_id=? AND token_hash<>?",
                    (int(account_id), sha256_hex(str(keep_token))))
            else:
                cur = c.execute("DELETE FROM sessions WHERE account_id=?",
                                (int(account_id),))
            return int(cur.rowcount or 0)

    def purge_expired_sessions(self, policy: dict | None = None) -> int:
        """清理过期或闲置超时的会话（sweep_loop 调用）。"""
        pol = self._pol(policy)
        idle_hours = int(pol.get("session_idle_hours", 0) or 0)
        now = datetime.now(timezone.utc)
        now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        removed = 0
        with self.tx() as c:
            cur = c.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_s,))
            removed += int(cur.rowcount or 0)
            if idle_hours > 0:
                cutoff = (now - timedelta(hours=idle_hours)) \
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
                cur = c.execute(
                    "DELETE FROM sessions WHERE COALESCE(last_seen, created_at) < ?",
                    (cutoff,))
                removed += int(cur.rowcount or 0)
        return removed

    # ---------------- 邀请码 ----------------

    def create_invite(self, created_by: int = 0, max_uses: int = 1,
                      ttl_hours: int = 168, policy: dict | None = None) -> str:
        """生成邀请码；**明文只在这里返回一次**，库里只有 sha256（审计 P0-3）。"""
        code = INVITE_PREFIX + secrets.token_urlsafe(24)
        now = datetime.now(timezone.utc)
        exp = now + timedelta(hours=max(1, int(ttl_hours)))
        with self.tx() as c:
            c.execute(
                """INSERT INTO invites(code_hash, created_by, created_at,
                   expires_at, max_uses) VALUES (?,?,?,?,?)""",
                (sha256_hex(code), int(created_by),
                 now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 max(1, int(max_uses))))
        return code

    def _consume_invite_c(self, c, code: str, account_id: int) -> bool:
        """原子消费邀请码：条件 UPDATE + rowcount（消除双花，审计 P2-1）。"""
        raw = str(code or "").strip()
        if not raw:
            return False
        now = utcnow()
        cur = c.execute(
            """UPDATE invites SET uses = uses + 1, used_by = ?, used_at = ?
               WHERE code_hash = ? AND uses < max_uses
                 AND (expires_at IS NULL OR expires_at > ?)""",
            (int(account_id), now, sha256_hex(raw), now))
        return int(cur.rowcount or 0) == 1

    def consume_invite(self, code: str, account_id: int) -> bool:
        raw = str(code or "").strip()
        if not raw:
            return False
        with self.tx() as c:
            return self._consume_invite_c(c, raw, account_id)

    def purge_expired_invites(self) -> int:
        """清理过期邀请码（sweep_loop 调用）。"""
        with self.tx() as c:
            cur = c.execute(
                "DELETE FROM invites WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (utcnow(),))
            return int(cur.rowcount or 0)
