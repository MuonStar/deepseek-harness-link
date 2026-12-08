"""数据层 v0.3：主机、请求/应答、审计、接入码、冷却。SQLite WAL。

审计（2026-12-06）里落到本文件的几项：

  * P2-1  竞态族：tx() 一律 BEGIN IMMEDIATE；接入码改条件更新判 rowcount；
          host_busy / 端口分配加唯一索引兜底
  * P2-2  冷却阶梯是死代码（failures 触发时恒为 5）：改用独立列 esc_level
  * P2-3  note_failure 读-加-写丢计数：改原子 UPSERT 自增
  * 杂项  get_host 显式列名（不再把 secret_hash 一路传给 api 层）、
          密文超长直接拒绝（不再静默截断）、is_cooling 不再手工 strptime 吞异常、
          sweep 增加 sessions/invites/audit 清理

阈值与阶梯全部走 policy（policy.py 的 DEFAULT_POLICY），本文件不写死安全参数。
"""

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    username     TEXT PRIMARY KEY,          -- 主机名（账号内唯一）
    account_id   INTEGER NOT NULL DEFAULT 0, -- 归属账号
    secret_hash  TEXT NOT NULL,             -- sha256(注册凭据)
    tunnel_port  INTEGER,                   -- 分配的隧道端口
    label        TEXT,
    platform     TEXT,
    dsh_port     INTEGER,
    created_at   TEXT NOT NULL,
    last_poll    TEXT,                      -- 最后轮询时间
    online       INTEGER NOT NULL DEFAULT 0,
    degraded     INTEGER NOT NULL DEFAULT 0 -- 在线但自身不可用（DSH 未启动等）
);

CREATE TABLE IF NOT EXISTS requests (
    request_id   TEXT PRIMARY KEY,
    username     TEXT NOT NULL,             -- 目标被控端
    from_note    TEXT,                      -- 远控端自报标识
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    encrypted    TEXT,                      -- 密文（服务器不懂）
    answered_at  TEXT,
    fetched_at   TEXT,                      -- 被远控端取走后清空
    error        TEXT                       -- 被控端上报的失败原因（如 token_unavailable）
);

CREATE TABLE IF NOT EXISTS cooldowns (
    ip           TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    until_at     TEXT,                      -- 冷却到期时间；NULL 表示未冷却
    last_fail    TEXT,
    esc_level    INTEGER NOT NULL DEFAULT 0 -- 冷却阶梯档位（审计 P2-2）
);

CREATE TABLE IF NOT EXISTS audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    at        TEXT NOT NULL,
    action    TEXT NOT NULL,
    username  TEXT,
    ip        TEXT,
    detail    TEXT
);

CREATE TABLE IF NOT EXISTS bind_codes (
    code_hash   TEXT PRIMARY KEY,          -- sha256(规范化后的接入码)
    account_id  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT,
    used_host   TEXT
);

CREATE INDEX IF NOT EXISTS idx_req_user ON requests(username, created_at);
CREATE INDEX IF NOT EXISTS idx_req_exp  ON requests(expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);
CREATE INDEX IF NOT EXISTS idx_bind_account ON bind_codes(account_id, expires_at);
"""

# 部分唯一索引：同一主机同时只能有一个「未取走且未应答」的请求（审计 P2-1）。
# 用索引而不是 SELECT-then-INSERT，是为了让并发插入直接撞约束。
UNIQUE_INDEXES = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_req_active
    ON requests(username) WHERE fetched_at IS NULL AND answered_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_host_port
    ON hosts(tunnel_port) WHERE tunnel_port IS NOT NULL;
"""

ONLINE_WINDOW = 90          # 秒：超过视为离线（轮询会不断刷新）
TUNNEL_PORT_MIN = 18100     # 多用户端口段（避开单人期的 18022/18023）
TUNNEL_PORT_MAX = 18999
STALE_CHECK = 15            # 秒：定期扫描超时的间隔

# 以下两项只是 policy 取不到时的最终兜底（policy.DEFAULT_POLICY 才是唯一来源）。
_FALLBACK_COOLDOWN_THRESHOLD = 5
_FALLBACK_COOLDOWN_STEPS = (60, 300, 900, 3600)

# 兼容旧导入（test_hardening 直接 from relay.store import COOLDOWN_THRESHOLD）。
COOLDOWN_THRESHOLD = _FALLBACK_COOLDOWN_THRESHOLD
COOLDOWN_STEPS = list(_FALLBACK_COOLDOWN_STEPS)

# 密文长度上限：DLS1 信封远小于此值，超长说明对手/插件行为异常。
ENCRYPTED_MAX_CHARS = 16384

# 审计表保留天数（policy.audit_retention_days 的兜底值）
_FALLBACK_AUDIT_RETENTION_DAYS = 90

# 未绑定账号的设备保留天数（policy.unbound_host_retention_days 的兜底值）
_FALLBACK_UNBOUND_RETENTION_DAYS = 7

USERNAME_RE = r"^[a-z][a-z0-9_-]{2,31}$"
# 保留名只有这一处定义：accounts.py 从这里导入，避免两边各写一份而漏项。
RESERVED = {"admin", "root", "system", "test", "administrator", "support", "dsh"}


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts_after(seconds: int) -> str:
    return datetime.fromtimestamp(time.time() + seconds, timezone.utc) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str) -> datetime | None:
    """解析库里的 UTC 时间戳；格式异常返回 None（由调用方决定怎么处理）。"""
    try:
        return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ") \
            .replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def seconds_until(value: str, now: datetime | None = None) -> int:
    """距 value 还有多少秒（已过期返回 0）。格式异常抛 ValueError，不静默归零。"""
    until = parse_ts(value)
    if until is None:
        raise ValueError("bad_timestamp")
    cur = now or datetime.now(timezone.utc)
    return max(0, int((until - cur).total_seconds()))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def new_secret() -> str:
    return "reg_" + secrets.token_urlsafe(32)


def valid_username(name: str) -> bool:
    return bool(name) and name == name.lower() and name not in RESERVED \
        and re.match(USERNAME_RE, name) is not None


def normalize_bind_code(code: str) -> str:
    """接入码忽略大小写、空格与连字符。"""
    return "".join(ch for ch in str(code or "").upper() if ch.isalnum())


def format_bind_code(raw: str) -> str:
    groups = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    return "BC-" + "-".join(groups)


def _begin_immediate(conn) -> None:
    """显式开写事务；连接已是显式事务模式（isolation_level=None）时才生效。"""
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as e:
        if "within a transaction" not in str(e).lower():
            raise


def _columns(conn, table: str) -> set:
    try:
        return {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
    except sqlite3.Error:
        return set()


class Store:
    def __init__(self, path: str, policy: dict | None = None):
        self.path = path
        self.policy = policy
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._init()

    # ---------------- 基础设施 ----------------

    def _pol(self, policy: dict | None = None) -> dict:
        if policy:
            return policy
        if self.policy:
            return self.policy
        from .policy import DEFAULT_POLICY
        return DEFAULT_POLICY

    def _init(self):
        conn = self._conn()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
            self._migrate(conn)
            self._ensure_unique_indexes(conn)
            conn.commit()
        finally:
            conn.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _migrate(self, conn) -> None:
        """旧库平滑升级：补列（ALTER TABLE 只加列，不动数据）。"""
        cols = _columns(conn, "cooldowns")
        if cols and "esc_level" not in cols:
            conn.execute(
                "ALTER TABLE cooldowns ADD COLUMN esc_level INTEGER NOT NULL DEFAULT 0")
            conn.commit()

    def _ensure_unique_indexes(self, conn) -> None:
        """建唯一索引；老库里已有脏数据时先修复再加索引，绝不让启动失败。"""
        try:
            conn.executescript(UNIQUE_INDEXES)
            conn.commit()
            return
        except sqlite3.IntegrityError:
            conn.rollback()

        # uq_host_port：重复端口只保留最早的那台，其余置空等待重新分配
        rows = conn.execute(
            """SELECT username, tunnel_port FROM hosts
               WHERE tunnel_port IS NOT NULL ORDER BY created_at, username""").fetchall()
        seen = set()
        for row in rows:
            port = row["tunnel_port"]
            if port in seen:
                conn.execute("UPDATE hosts SET tunnel_port=NULL WHERE username=?",
                             (row["username"],))
            else:
                seen.add(port)

        # uq_req_active：同一主机只保留最新的一条活跃请求，其余标记为已取走
        conn.execute(
            """UPDATE requests SET fetched_at=?
               WHERE request_id IN (
                 SELECT r.request_id FROM requests r
                 JOIN (SELECT username, MAX(created_at) AS m FROM requests
                       WHERE fetched_at IS NULL AND answered_at IS NULL
                       GROUP BY username HAVING COUNT(*) > 1) d
                   ON d.username = r.username
                 WHERE r.fetched_at IS NULL AND r.answered_at IS NULL
                   AND r.created_at < d.m)""", (utcnow(),))
        conn.commit()
        conn.executescript(UNIQUE_INDEXES)
        conn.commit()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def tx(self):
        """写事务：BEGIN IMMEDIATE。读-改-写之间不再留并发窗口（审计 P2-1）。"""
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

    @contextmanager
    def read(self):
        """只读连接：不占写锁。"""
        conn = self._conn()
        try:
            yield conn
        finally:
            conn.close()

    def audit(self, action: str, username: str = "", ip: str = "", detail: str = ""):
        with self.tx() as c:
            c.execute(
                "INSERT INTO audit(at,action,username,ip,detail) VALUES (?,?,?,?,?)",
                (utcnow(), action, username, ip, detail[:2000]))

    # ---------------- 注册 ----------------

    def register(self, username: str, label: str, platform: str,
                 dsh_port: int, ip: str = "", account_id: int = 0,
                 max_hosts: int = 3, max_unbound: int = 0) -> dict:
        """首次注册返回 secret；用户名已存在则抛 ValueError。

        `max_unbound` > 0 时限制「未绑定账号的主机」总数。设备注册端点不需要会话
        （设备还没有账号），所以这个数字是匿名灌库的唯一闸门：端口池只有
        TUNNEL_PORT_MAX - TUNNEL_PORT_MIN + 1 个位置，灌满之后**所有**新设备都注册
        不了，且旧记录不会自己消失（没有账号可以触发配额淘汰）。
        """
        username = username.lower().strip()
        if not valid_username(username):
            raise ValueError("invalid_username")

        secret = new_secret()
        now = utcnow()
        tried = set()
        with self.tx() as c:
            row = c.execute("SELECT username FROM hosts WHERE username=?",
                            (username,)).fetchone()
            if row is not None:
                raise ValueError("username_taken")

            # 配额：同一账号的主机数限制
            if account_id:
                used = c.execute(
                    "SELECT COUNT(*) n FROM hosts WHERE account_id=?",
                    (account_id,)).fetchone()["n"]
                if used >= max_hosts:
                    raise ValueError("host_quota_exceeded")

            # 未绑定主机的全局上限：防止匿名注册把端口池占满（审计发现）
            if not account_id and max_unbound > 0:
                pending = c.execute(
                    "SELECT COUNT(*) n FROM hosts WHERE account_id=0").fetchone()["n"]
                if pending >= max_unbound:
                    raise ValueError("unbound_host_quota_exceeded")

            # 端口分配：uq_host_port 兜底，撞了换下一个端口重试（审计 P2-1）
            while True:
                port = self._alloc_port(c, exclude=tried)
                try:
                    c.execute(
                        """INSERT INTO hosts(username, account_id, secret_hash, label,
                           platform, dsh_port, tunnel_port, created_at, last_poll, online)
                           VALUES (?,?,?,?,?,?,?,?,?,0)""",
                        (username, account_id, sha256_hex(secret), label, platform,
                         dsh_port, port, now, now))
                    break
                except sqlite3.IntegrityError as e:
                    if "username" in str(e):
                        raise ValueError("username_taken") from e
                    if "tunnel_port" not in str(e) and "uq_host_port" not in str(e):
                        raise
                    tried.add(port)
                    if len(tried) > 256:
                        raise ValueError("no_free_port") from e
        return {"username": username, "secret": secret,
                "tunnelPort": port, "registeredAt": now}

    def _alloc_port(self, c, exclude=None) -> int:
        """从多用户端口段分配一个空闲端口（可排除本次已试过的端口）。"""
        skip = set(exclude or ())
        used = {r["tunnel_port"] for r in c.execute(
            "SELECT tunnel_port FROM hosts WHERE tunnel_port IS NOT NULL").fetchall()}
        for port in range(TUNNEL_PORT_MIN, TUNNEL_PORT_MAX + 1):
            if port not in used and port not in skip:
                return port
        raise ValueError("no_free_port")

    def hosts_of_account(self, account_id: int) -> list:
        with self.read() as c:
            return [dict(r) for r in c.execute(
                "SELECT username,label,platform,online,degraded,created_at,last_poll "
                "FROM hosts WHERE account_id=? ORDER BY username",
                (account_id,)).fetchall()]

    def owner_of(self, username: str) -> int | None:
        with self.read() as c:
            row = c.execute("SELECT account_id FROM hosts WHERE username=?",
                            (username,)).fetchone()
            return row["account_id"] if row else None

    # ---------------- 账号-设备绑定 ----------------

    def create_bind_code(self, account_id: int, ttl_seconds: int = 900) -> dict:
        """生成一次性接入码；数据库只存哈希，明文只返回这一次。"""
        raw = secrets.token_hex(10).upper()          # 80 bit，20 个十六进制字符
        display = format_bind_code(raw)
        now = utcnow()
        exp = ts_after(ttl_seconds)
        with self.tx() as c:
            # 顺手清理过期很长时间的码
            c.execute("DELETE FROM bind_codes WHERE expires_at < ?",
                      (ts_after(-86400),))
            c.execute(
                """INSERT INTO bind_codes(code_hash, account_id, created_at, expires_at)
                   VALUES (?,?,?,?)""",
                (sha256_hex(normalize_bind_code(display)), account_id, now, exp))
        return {"code": display, "expiresAt": exp}

    def bind_host(self, username: str, secret: str, code: str) -> dict:
        """被控端用主机凭据 + 一次性接入码，把自己绑到账号名下。

        接入码消费与主机归属更新在同一个 BEGIN IMMEDIATE 事务里，并且都用
        条件 UPDATE 判 rowcount：并发下只有一方能成功，不会双花/超配额。
        """
        username = username.lower().strip()
        if not self.auth(username, secret):
            raise PermissionError("invalid_secret")
        norm = normalize_bind_code(code)
        if not norm:
            raise ValueError("missing_code")
        digest = sha256_hex(norm)
        now = utcnow()

        with self.tx() as c:
            host = c.execute(
                "SELECT account_id FROM hosts WHERE username=?",
                (username,)).fetchone()
            if host is None:
                raise ValueError("host_not_found")

            rec = c.execute(
                "SELECT account_id, used_at, used_host, expires_at "
                "FROM bind_codes WHERE code_hash=?", (digest,)).fetchone()
            if rec is None:
                raise ValueError("invalid_code")
            if rec["used_at"]:
                # 重复绑定同一台设备可视为成功；被别的设备用掉则拒绝
                if rec["used_host"] == username and host["account_id"] == rec["account_id"]:
                    return {"bound": True, "username": username,
                            "accountId": rec["account_id"], "already": True}
                raise ValueError("code_used")

            # 原子的「取走接入码」：条件更新 + rowcount，输的一方判失效
            cur = c.execute(
                """UPDATE bind_codes SET used_at=?, used_host=?
                   WHERE code_hash=? AND used_at IS NULL AND expires_at > ?""",
                (now, username, digest, now))
            if int(cur.rowcount or 0) != 1:
                fresh = c.execute(
                    "SELECT used_at, used_host, expires_at FROM bind_codes "
                    "WHERE code_hash=?", (digest,)).fetchone()
                if fresh is None:
                    raise ValueError("invalid_code")
                if fresh["used_host"] == username:
                    return {"bound": True, "username": username,
                            "accountId": rec["account_id"], "already": True}
                if fresh["used_at"]:
                    raise ValueError("code_used")
                raise ValueError("code_expired")

            if host["account_id"] == rec["account_id"]:
                return {"bound": True, "username": username,
                        "accountId": rec["account_id"], "already": True}
            if host["account_id"] != 0:
                raise ValueError("host_already_bound")

            acc = c.execute("SELECT max_hosts FROM accounts WHERE id=?",
                            (rec["account_id"],)).fetchone()
            if acc is None:
                raise ValueError("account_not_found")
            used = c.execute(
                "SELECT COUNT(*) n FROM hosts WHERE account_id=?",
                (rec["account_id"],)).fetchone()["n"]
            if used >= acc["max_hosts"]:
                raise ValueError("host_quota_exceeded")

            cur = c.execute(
                "UPDATE hosts SET account_id=? WHERE username=? AND account_id=0",
                (rec["account_id"], username))
            if int(cur.rowcount or 0) != 1:
                raise ValueError("host_already_bound")
        return {"bound": True, "username": username,
                "accountId": rec["account_id"], "already": False}

    def assign_unbound_hosts(self, account_id: int, limit: int = 1) -> int:
        """首次引导：把无主设备划给第一个账号（配额内）。"""
        with self.tx() as c:
            rows = c.execute(
                "SELECT username FROM hosts WHERE account_id=0 ORDER BY created_at LIMIT ?",
                (max(0, int(limit)),)).fetchall()
            moved = 0
            for row in rows:
                cur = c.execute(
                    "UPDATE hosts SET account_id=? WHERE username=? AND account_id=0",
                    (account_id, row["username"]))
                moved += int(cur.rowcount or 0)
            return moved

    def request_owner(self, request_id: str) -> int | None:
        """请求对应的设备当前归属账号；不存在返回 None。"""
        with self.read() as c:
            row = c.execute(
                """SELECT h.account_id FROM requests r
                   LEFT JOIN hosts h ON h.username = r.username
                   WHERE r.request_id=?""",
                (request_id,)).fetchone()
            return row["account_id"] if row else None

    def rotate_secret(self, username: str, old_secret: str) -> dict:
        """用旧凭据换新凭据（用户名与密码都不变）。"""
        if not self.auth(username, old_secret):
            raise PermissionError("invalid_secret")
        secret = new_secret()
        with self.tx() as c:
            c.execute("UPDATE hosts SET secret_hash=? WHERE username=?",
                      (sha256_hex(secret), username))
        return {"username": username, "secret": secret}

    def auth(self, username: str, secret: str) -> bool:
        with self.read() as c:
            row = c.execute("SELECT secret_hash FROM hosts WHERE username=?",
                            (username,)).fetchone()
            if row is None:
                return False
            return hmac.compare_digest(row["secret_hash"], sha256_hex(secret))

    def touch(self, username: str, dsh_port: int = 0, degraded: int = 0):
        """轮询即视为在线；degraded=1 表示自报「在线但拿不到 token」。"""
        now = utcnow()
        with self.tx() as c:
            if dsh_port:
                c.execute(
                    """UPDATE hosts SET last_poll=?, online=1, degraded=?,
                       dsh_port=? WHERE username=?""",
                    (now, degraded, dsh_port, username))
            else:
                c.execute(
                    "UPDATE hosts SET last_poll=?, online=1, degraded=? WHERE username=?",
                    (now, degraded, username))

    def sweep_offline(self):
        cutoff = datetime.fromtimestamp(time.time() - ONLINE_WINDOW, timezone.utc) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            c.execute("UPDATE hosts SET online=0 WHERE last_poll < ? AND online=1",
                      (cutoff,))

    def get_host(self, username: str) -> dict | None:
        """显式列名：绝不把 secret_hash 交给调用方（审计要求）。"""
        with self.read() as c:
            row = c.execute(
                """SELECT username, account_id, tunnel_port, label, platform,
                          dsh_port, created_at, last_poll, online, degraded
                   FROM hosts WHERE username=?""", (username,)).fetchone()
            return dict(row) if row else None

    def list_hosts(self, online_only: bool = True) -> list:
        q = "SELECT username,label,platform,online,degraded,created_at,last_poll FROM hosts"
        if online_only:
            q += " WHERE online=1"
        q += " ORDER BY username"
        with self.read() as c:
            return [dict(r) for r in c.execute(q).fetchall()]

    # ---------------- 请求/应答 ----------------

    def create_request(self, username: str, from_note: str, ttl: int) -> dict:
        """创建请求。若该主机已有未完成的请求，抛 ValueError('host_busy')。

        并发保护由部分唯一索引 uq_req_active 兜底：两台设备同时插入时，
        后到的那条会撞约束并转成 host_busy，而不是两个都成功。
        """
        rid = "r_" + secrets.token_urlsafe(12)
        now = utcnow()
        exp = ts_after(ttl)
        with self.tx() as c:
            busy = c.execute(
                """SELECT request_id FROM requests
                   WHERE username=? AND fetched_at IS NULL AND answered_at IS NULL""",
                (username,)).fetchone()
            if busy is not None:
                raise ValueError("host_busy")
            try:
                c.execute(
                    """INSERT INTO requests(request_id, username, from_note,
                       created_at, expires_at) VALUES (?,?,?,?,?)""",
                    (rid, username, from_note, now, exp))
            except sqlite3.IntegrityError as e:
                if "UNIQUE" in str(e).upper() or "uq_req_active" in str(e):
                    raise ValueError("host_busy") from e
                raise
        return {"requestId": rid, "expiresAt": exp}

    def report_failure(self, request_id: str, username: str, reason: str) -> bool:
        """被控端上报「无法提供 token」，让远控端立刻得到明确失败而不是等到超时。"""
        with self.tx() as c:
            cur = c.execute(
                """UPDATE requests SET error=?, answered_at=?
                   WHERE request_id=? AND username=? AND fetched_at IS NULL""",
                (reason[:200], utcnow(), request_id, username))
            return int(cur.rowcount or 0) == 1

    def pending_requests(self, username: str, since: str = "") -> list:
        now = utcnow()
        with self.read() as c:
            q = ("SELECT request_id, from_note, created_at FROM requests "
                 "WHERE username=? AND answered_at IS NULL AND expires_at > ?")
            args = [username, now]
            if since:
                q += " AND created_at > ?"
                args.append(since)
            q += " ORDER BY created_at LIMIT 20"
            return [{"requestId": r["request_id"], "from": r["from_note"],
                     "at": r["created_at"]} for r in c.execute(q, args).fetchall()]

    def answer_request(self, request_id: str, username: str,
                       encrypted: str) -> bool:
        """被控端回传密文。只允许答自己的请求；超长直接拒绝（不再静默截断）。"""
        payload = encrypted if isinstance(encrypted, str) else str(encrypted or "")
        if not payload:
            return False
        if len(payload) > ENCRYPTED_MAX_CHARS:
            # 不能静默截断：截断后的密文在客户端解密会失败得莫名其妙
            return False
        now = utcnow()
        with self.tx() as c:
            cur = c.execute(
                """UPDATE requests SET encrypted=?, answered_at=?
                   WHERE request_id=? AND username=? AND expires_at > ?
                     AND fetched_at IS NULL""",
                (payload, now, request_id, username, now))
            return int(cur.rowcount or 0) == 1

    def poll_result(self, request_id: str) -> dict:
        """远控端取密文：取到即删。"""
        with self.tx() as c:
            row = c.execute(
                """SELECT request_id, expires_at, encrypted, answered_at,
                          fetched_at, error
                   FROM requests WHERE request_id=?""", (request_id,)).fetchone()
            if row is None:
                return {"status": "not_found"}
            if row["fetched_at"]:
                return {"status": "already_fetched"}
            if row["error"]:
                err = row["error"]
                c.execute(
                    "UPDATE requests SET error=NULL, fetched_at=? WHERE request_id=?",
                    (utcnow(), request_id))
                return {"status": "failed", "error": err}
            if row["encrypted"]:
                enc = row["encrypted"]
                c.execute(
                    "UPDATE requests SET encrypted=NULL, fetched_at=? WHERE request_id=?",
                    (utcnow(), request_id))
                return {"status": "done", "encrypted": enc}
            if row["expires_at"] <= utcnow():
                return {"status": "timeout"}
            return {"status": "pending"}

    def purge_expired(self):
        cutoff = datetime.fromtimestamp(time.time() - 3600, timezone.utc) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            c.execute("DELETE FROM requests WHERE expires_at < ?", (cutoff,))

    def purge_stale_unbound_hosts(self, policy: dict | None = None) -> int:
        """清理长期离线、且从未绑定账号的设备记录（sweep_loop 调用）。

        为什么需要：设备注册不需要会话，匿名者可以一直灌 `account_id=0` 的行；
        端口池只有 900 个位置，灌满之后所有新设备都注册不了，而且没有任何机制
        会把它们清掉 —— 这是一条「低成本换永久不可用」的路径（审计发现）。

        **只删未绑定的**：已绑定设备是用户的真实资产，即使用户很久不开机也不能替他删。
        判定条件是「离线超过 N 天」而不是「创建超过 N 天」，避免误删刚部署还没连上的机器。
        """
        pol = self._pol(policy)
        try:
            days = int(pol.get("unbound_host_retention_days",
                               _FALLBACK_UNBOUND_RETENTION_DAYS))
        except (TypeError, ValueError):
            days = _FALLBACK_UNBOUND_RETENTION_DAYS
        days = max(0, days)
        if days == 0:
            return 0
        cutoff = datetime.fromtimestamp(
            time.time() - days * 86400, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            cur = c.execute(
                """DELETE FROM hosts WHERE account_id=0
                   AND COALESCE(last_poll, created_at) < ?""", (cutoff,))
            return int(cur.rowcount or 0)

    def purge_old_audit(self, policy: dict | None = None) -> int:
        """审计表按保留期清理（policy.audit_retention_days，默认 90 天）。"""
        pol = self._pol(policy)
        try:
            days = int(pol.get("audit_retention_days",
                               _FALLBACK_AUDIT_RETENTION_DAYS))
        except (TypeError, ValueError):
            days = _FALLBACK_AUDIT_RETENTION_DAYS
        days = max(1, days)
        cutoff = datetime.fromtimestamp(
            time.time() - days * 86400, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            cur = c.execute("DELETE FROM audit WHERE at < ?", (cutoff,))
            return int(cur.rowcount or 0)

    # ---------------- 远控端冷却 ----------------

    def is_cooling(self, ip: str) -> tuple[bool, int]:
        """返回 (是否冷却中, 剩余秒数)。

        不再手工 strptime 后 except 归零：时间戳坏了会把「冷却中」静默变成
        「已结束」，等于给攻击者一个放行开关。这里明确判定并清理该行。
        """
        now_dt = datetime.now(timezone.utc)
        now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.tx() as c:
            row = c.execute("SELECT until_at FROM cooldowns WHERE ip=?",
                            (ip,)).fetchone()
            if row is None or not row["until_at"]:
                return False, 0
            if row["until_at"] <= now:
                # 冷却结束：只清零失败计数，**保留 esc_level**。
                # 阶梯要靠重复触发才能往上升，如果这里也把 esc_level 归零，
                # 就永远停在第一档 60 秒 —— 正是审计 P2-2 说的死代码。
                # 只有 note_success（真的一次成功）才会把阶梯复位。
                c.execute(
                    "UPDATE cooldowns SET failures=0, until_at=NULL WHERE ip=?",
                    (ip,))
                return False, 0
            try:
                remain = seconds_until(row["until_at"], now_dt)
            except ValueError:
                # 时间戳损坏。既不能静默当成"已结束"（那等于给攻击者一个放行
                # 开关），也不能把这一行丢掉。这里是 fail-closed：保留该行并
                # 按 policy 里最长的一档冷却计剩余时间，同时记日志。
                pol = self._pol()
                steps = pol.get("cooldown_steps_seconds")                     or list(_FALLBACK_COOLDOWN_STEPS)
                try:
                    longest = max(int(s) for s in steps)
                except (TypeError, ValueError):
                    longest = max(_FALLBACK_COOLDOWN_STEPS)
                log.warning("cooldowns.until_at 格式异常 ip=%s value=%r，按 %ds 冷却处理",
                            ip, str(row["until_at"])[:40], longest)
                return True, longest
            return True, remain

    def note_failure(self, ip: str, policy: dict | None = None) -> dict:
        """记录一次失败；达到阈值即进入冷却，并返回冷却信息。

        原子 UPSERT 自增（审计 P2-3：旧的读-加-写在并发下永远到不了阈值），
        冷却时长按独立的 esc_level 走阶梯（审计 P2-2：旧实现 failures 触发时
        恒为 5、step 恒为 0，后三档是死代码）。
        """
        pol = self._pol(policy)
        try:
            threshold = max(1, int(pol.get("cooldown_threshold",
                                           _FALLBACK_COOLDOWN_THRESHOLD)))
        except (TypeError, ValueError):
            threshold = _FALLBACK_COOLDOWN_THRESHOLD
        steps = pol.get("cooldown_steps_seconds") or list(_FALLBACK_COOLDOWN_STEPS)
        try:
            steps = [max(1, int(s)) for s in steps]
        except (TypeError, ValueError):
            steps = list(_FALLBACK_COOLDOWN_STEPS)
        if not steps:
            steps = list(_FALLBACK_COOLDOWN_STEPS)

        now = utcnow()
        with self.tx() as c:
            # 1) 原子自增（首次失败建行）
            c.execute(
                """INSERT INTO cooldowns(ip, failures, until_at, last_fail, esc_level)
                   VALUES (?,1,NULL,?,0)
                   ON CONFLICT(ip) DO UPDATE SET
                     failures = cooldowns.failures + 1,
                     last_fail = excluded.last_fail""",
                (ip, now))
            row = c.execute(
                "SELECT failures, esc_level FROM cooldowns WHERE ip=?",
                (ip,)).fetchone()
            failures = int(row["failures"] or 0)
            esc_level = int(row["esc_level"] or 0)
            until = None
            if failures >= threshold:
                step = min(esc_level, len(steps) - 1)
                until = ts_after(steps[step])
                # 进入冷却：计数归零，阶梯升一级（封顶在最后一档）
                esc_level = min(esc_level + 1, len(steps) - 1)
                failures = 0
                c.execute(
                    "UPDATE cooldowns SET failures=0, until_at=?, esc_level=? "
                    "WHERE ip=?", (until, esc_level, ip))
            return {"cooling": until is not None, "until": until,
                    "failures": failures, "level": esc_level}

    def note_success(self, ip: str):
        """成功一次即清零该 IP 的失败计数与冷却阶梯。"""
        with self.tx() as c:
            c.execute(
                "UPDATE cooldowns SET failures=0, until_at=NULL, esc_level=0 "
                "WHERE ip=?", (ip,))

POLICY = {
    "minPasswordLength": 12,
    "maxPasswordLength": 128,
    "requireMixedChars": True,
    "requestTtlSeconds": 300,
    "pollHoldSeconds": 20,
}
