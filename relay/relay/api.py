"""HTTP API v0.3：注册、轮询、请求、应答、UI 票据。"""

import hmac
import inspect
import json
import math
import sqlite3
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import policy as policy_mod
from . import uiticket
from .accounts import Accounts
from .store import Store, ts_after, utcnow, POLICY, valid_username

VERSION = "0.4.0"

# 注册策略只认这三个精确值。写成 "Invite"/""/None 之类一律视为配置错误——
# 旧实现会让它们静默落到"开放注册且不消费邀请码"的分支（审计 P2-4）。
REGISTRATION_MODES = ("open", "invite", "closed")

# 请求体上限：超过即 413（旧实现静默返回 {}，keep-alive 下会解析错位）
MAX_CONTENT_LENGTH = 32 * 1024

# 全局 api 并发上限的默认值（可由 config.max_concurrent_api 覆盖）
MAX_CONCURRENT_API_DEFAULT = 200

# accounts 里接受 policy= 关键字的方法（新旧实现兼容探测用）
_ACCOUNT_POLICY_METHODS = ("authenticate", "create_session", "check_session",
                           "create_account_with_invite", "revoke_all_sessions")

_LOGIN_LOCK = threading.Lock()


def _truthy(value, default: bool = False) -> bool:
    """严格读布尔配置：只有 JSON true / "true" / "1" / 1 才算开启。

    旧的 bool(cfg.get(...)) 会把字符串 "false" 当成开启（fail-open）。
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return default


# 时间戳格式只有 store.utcnow / store.ts_after 一处实现；
# 这里保留别名只是为了不改动本文件内既有调用点。
_ts_after = ts_after


def _sig_params(fn) -> set:
    try:
        return set(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return set()


def _accounts_policy_params(accounts) -> frozenset:
    """探测 accounts 的哪些方法接受 policy= 关键字（老版本实现没有）。"""
    if accounts is None:
        return frozenset()
    out = set()
    for name in _ACCOUNT_POLICY_METHODS:
        fn = getattr(accounts, name, None)
        if fn is not None and "policy" in _sig_params(fn):
            out.add(name)
    return frozenset(out)


# ---------------- 登录锁定（用户名维度，复用 cooldowns 表） ----------------

def _login_key(username: str) -> str:
    return "login:" + (username or "").strip().lower()


def _login_lock_remaining(store, username: str) -> int:
    """该用户名剩余锁定秒数（0 = 未锁定）。"""
    try:
        cooling, remain = store.is_cooling(_login_key(username))
    except Exception:
        return 0
    return int(remain) if cooling else 0


def _login_note_failure(store, username: str, max_attempts: int,
                        lock_seconds: int) -> bool:
    """记一次失败；达到 policy.login_max_attempts 立即锁定，返回是否刚锁定。

    IP 维度的限流可被多 IP 绕过，所以按用户名兜住（审计 P0-4 的配套措施）。
    """
    key = _login_key(username)
    now = utcnow()
    with _LOGIN_LOCK:
        with store.tx() as c:
            row = c.execute("SELECT failures FROM cooldowns WHERE ip=?",
                            (key,)).fetchone()
            failures = (row["failures"] if row else 0) + 1
            until = None
            if failures >= max(1, int(max_attempts)):
                failures = 0
                if int(lock_seconds) > 0:
                    until = _ts_after(int(lock_seconds))
            c.execute(
                """INSERT INTO cooldowns(ip, failures, until_at, last_fail)
                   VALUES (?,?,?,?)
                   ON CONFLICT(ip) DO UPDATE SET
                     failures=excluded.failures,
                     until_at=excluded.until_at,
                     last_fail=excluded.last_fail""",
                (key, failures, until, now))
            return until is not None


def _login_clear(store, username: str) -> None:
    """登录成功即清空该用户名的失败计数。"""
    key = _login_key(username)
    with _LOGIN_LOCK:
        with store.tx() as c:
            c.execute("UPDATE cooldowns SET failures=0, until_at=NULL WHERE ip=?",
                      (key,))


class RateLimiter:
    """滑动窗口限流；带键数上界，避免被大量随机 key 打爆内存。"""

    MAX_KEYS = 20000

    def __init__(self, limit: int, window: int, max_keys: int | None = None):
        self.limit = max(1, int(limit))
        self.window = max(1, int(window))
        self.hits: dict = {}
        self.lock = threading.Lock()
        self.max_keys = max(16, int(max_keys or self.MAX_KEYS))

    def allow(self, key: str) -> bool:
        now = time.time()
        with self.lock:
            arr = [t for t in self.hits.get(key, ()) if now - t < self.window]
            if len(arr) >= self.limit:
                self.hits[key] = arr
                return False
            arr.append(now)
            self.hits[key] = arr
            if len(self.hits) > self.max_keys:
                self._evict(now)
            return True

    def _evict(self, now: float) -> None:
        """先删已过期的键；仍超限则按最后命中时间淘汰一半。"""
        for k in [k for k, v in self.hits.items()
                  if not v or now - v[-1] >= self.window]:
            self.hits.pop(k, None)
        if len(self.hits) <= self.max_keys:
            return
        items = sorted(self.hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
        for k, _ in items[:max(1, len(items) // 2)]:
            self.hits.pop(k, None)


class RelayHandler(BaseHTTPRequestHandler):
    server_version = "dsh-relay/" + VERSION
    store: Store = None
    accounts: Accounts = None
    cfg: dict = {}
    log_fn = print
    # 生效策略：serve() 里归一化后挂上来，请求期只读
    policy: dict = dict(policy_mod.DEFAULT_POLICY)
    # CORS：默认只允许站点自身（同源）与 site_origin；空集合 != 放开所有
    allow_origins: set = frozenset()
    site_origin: str = ""
    ui_ticket_secret: str = ""
    poll_limit = None
    request_limit = None
    host_request_limit = None
    register_limit = None
    login_limit = None
    ticket_limit = None
    api_semaphore = None                        # 全局并发闸门（BoundedSemaphore）
    accounts_policy_params: frozenset = frozenset()
    trusted_proxies = {"127.0.0.1", "::1", "172.20.0.1"}

    # ---------- 通用小工具 ----------

    def _p(self, key: str, default=None):
        """读策略项（永远带上安全的默认值）。"""
        try:
            if key in self.policy:
                return self.policy[key]
        except AttributeError:
            pass
        return policy_mod.DEFAULT_POLICY.get(key, default)

    def _flag(self, key: str, default: bool = False) -> bool:
        return _truthy(self.cfg.get(key, default), default)

    def _log(self, msg: str) -> None:
        """调用注入的 logger。

        注意：log_fn 是挂在类属性上的普通函数，self.log_fn(...) 会把它绑定成
        方法而多传一个 self（老实现用单参 lambda 时直接 TypeError）。
        这里显式从类型上取原始函数，避免这个坑。
        """
        fn = type(self).log_fn
        try:
            fn(msg)
        except TypeError:
            try:
                fn(self, msg)
            except Exception:
                pass
        except Exception:
            pass

    def log_message(self, fmt, *args):
        path = (self.path or "").split("?", 1)[0]
        self._log("%s %s" % (self.command, path))

    def _ip(self) -> str:
        """取真实来源 IP：从右往左第一个不在 trusted_proxies 里的地址。

        只有 peer 在 trusted_proxies 里才采信 XFF；旧实现只取最右一个，
        多级反代时等于把代理地址当成客户端（限流可被绕过）。
        """
        peer = self.client_address[0]
        if peer in self.trusted_proxies:
            xff = (self.headers.get("X-Forwarded-For") or "").strip()
            if xff:
                chain = [p.strip() for p in xff.split(",") if p.strip()]
                for addr in reversed(chain):
                    if addr not in self.trusted_proxies:
                        return addr
                if chain:      # 整条链都可信：退回最左（代理自己填的第一个）
                    return chain[0]
        return peer

    def _self_origins(self) -> set:
        """请求自身的同源集合（scheme 可能是反代终止出来的 https）。"""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return set()
        return {"http://" + host, "https://" + host}

    def _origin_allowed(self, origin: str) -> bool:
        """来源是否在白名单内。

        白名单 = allow_origins（显式配置，含可选的 "*" 通配）+ site_origin + 请求自身同源。
        空 allow_origins 不再等于"放开所有"（审计 P2-6）；想恢复旧的宽松行为，
        必须在配置里显式写 "allow_origins": ["*"]。
        """
        if not origin:
            return False
        lowered = origin.lower()
        if "*" in self.allow_origins:
            return True
        if origin in self.allow_origins:
            return True
        if self.site_origin and lowered == self.site_origin.lower():
            return True
        return lowered in self._self_origins()

    def _cors_only_wildcard(self, origin: str) -> bool:
        """该来源是不是**只**靠 "*" 才被放行的（显式列出的来源不算）。

        只有这时才必须省掉 Access-Control-Allow-Credentials：规范禁止把
        ACAO="*" 与凭据一起用，浏览器会直接拒掉整个响应。而 site_origin /
        请求自身同源 / 显式白名单里的来源都是具体值，照常带凭据头。
        """
        if not origin or "*" not in self.allow_origins:
            return False
        lowered = origin.lower()
        if origin in self.allow_origins:
            return False
        if self.site_origin and lowered == self.site_origin.lower():
            return False
        return lowered not in self._self_origins()

    def _cors_origin(self) -> str:
        """回显请求方 Origin；不在白名单一律返回空（不带 ACAO）。"""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return ""
        return origin if self._origin_allowed(origin) else ""

    def _send(self, code: int, obj, close: bool = False,
              cookies: tuple | list | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        origin = self._cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            # 账号会话现在可以只靠 Cookie 携带（页面刷新后没有 Bearer 头），
            # 远控端的请求一律 credentials: 'include'。跨域时浏览器只认
            # "ACAO 回显具体来源 + Access-Control-Allow-Credentials: true"
            # 这一对，缺一个就把整个响应判成 CORS 失败。
            # 通配 "*" 下**不能**带这一条（CORS 规范禁止，浏览器直接拒绝），
            # 所以只在显式白名单来源上发。
            if not self._cors_only_wildcard(origin):
                self.send_header("Access-Control-Allow-Credentials", "true")
        for ck in (cookies or ()):
            self.send_header("Set-Cookie", ck)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json(self) -> dict | None:
        """读 JSON 请求体；超限返回 None（由调用方回 413），非法 JSON 回 {}。"""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            n = 0
        if n <= 0:
            return {}
        if n > MAX_CONTENT_LENGTH:
            return None
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8", "replace"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def _payload(self) -> dict | None:
        """读请求体；超限时显式回 413 并断开连接，返回 None。"""
        body = self._read_json()
        if body is None:
            self._send(413, {"ok": False, "error": "payload_too_large"}, close=True)
        return body

    def _bearer(self) -> tuple[str, str]:
        """从 Authorization 取 (username, secret)：格式 Bearer username.secret"""
        raw = (self.headers.get("Authorization") or "").strip()
        if not raw.lower().startswith("bearer "):
            return "", ""
        token = raw[7:].strip()
        if "." not in token:
            return "", ""
        user, secret = token.split(".", 1)
        return user.lower(), secret

    def _session_token(self) -> str:
        """账号会话令牌：Authorization 头优先，其次会话 Cookie。

        Cookie 是给"浏览器刷新后还要保持登录"用的：令牌 HttpOnly，页面脚本
        读不到，也就不用再把它塞进 sessionStorage（同源 iframe 能读走）。
        两条来源都认，登录刚返回的令牌（走头）与刷新后的 Cookie 都能用。
        """
        raw = (self.headers.get("Authorization") or "").strip()
        if raw.lower().startswith("bearer "):
            token = raw[7:].strip()
            if token.startswith("ses_"):
                # 形如 ses_ 的头独占优先：无效就是未登录，不退回 Cookie
                # （防"头里是别人的坏令牌、Cookie 里是自己"这种混淆）
                return token
        # 头缺失 / 不是 Bearer / Bearer 后面不是 ses_（例如误塞了主机凭据
        # username.secret）：一律按"没有头"处理，继续看 Cookie。
        # 远控端刷新后内存里没有令牌，只剩 Cookie；这条路径不能因为
        # 某个调用点顺手带了个不合法的 Authorization 头就把人踢下线。
        token = self._cookie_value(self._session_cookie_name())
        return token if token.startswith("ses_") else ""

    # ---------- 会话 Cookie ----------

    def _session_cookie_name(self) -> str:
        return str(self._p("session_cookie_name", "dsh-link-session")
                   or "dsh-link-session")

    def _cookie_value(self, name: str) -> str:
        raw = self.headers.get("Cookie") or ""
        for seg in raw.split(";"):
            seg = seg.strip()
            if not seg:
                continue
            key, _, value = seg.partition("=")
            if key.strip() == name:
                return value.strip()
        return ""

    def _cookie_secure(self) -> bool:
        """Secure 该不该带：relay 自己看到的连接永远是明文 http（反代终止 TLS），
        所以只能看可信反代给的 X-Forwarded-Proto。直连时只有本机回环
        （本地调试走 http）才不带 Secure，其余一律带上。
        """
        peer = self.client_address[0]
        if peer in self.trusted_proxies:
            proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
            if proto:
                return proto == "https"
        return peer not in ("127.0.0.1", "::1")

    def _session_cookie(self, token: str, max_age: int) -> str:
        """组装会话 Cookie。

        Path 默认是 /：反代把挂载前缀（如 /dsh-relay）剥掉了，relay 看不到它，
        只能靠部署者在 policy.session_cookie_path 里写。写成挂载前缀后浏览器
        就不会把 Cookie 发给 /ui/<host>/ 和同站其它服务；保持 / 时它会随
        /ui 请求进来，由隧道层在转发给被控端之前摘掉
        （见 tunnel.py 的 _strip_relay_cookies）——所以隧道那一层无论配什么都留着。
        """
        parts = ["%s=%s" % (self._session_cookie_name(), token),
                 "Path=%s" % self._session_cookie_path(),
                 "HttpOnly", "SameSite=Lax",
                 "Max-Age=%d" % max(0, int(max_age))]
        if self._cookie_secure():
            parts.append("Secure")
        return "; ".join(parts)

    def _session_cookie_path(self) -> str:
        path = str(self._p("session_cookie_path", "/") or "/").strip()
        # 去掉结尾斜杠（"/x/" 与 "/x" 对浏览器等价，但根路径必须保留 "/"）
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        return path

    def _session_cookie_max_age(self) -> int:
        return max(0, int(self._p("session_ttl_days", 7) or 7)) * 86400

    # ---------- 并发闸门与兜底 ----------

    def _enter_api(self) -> bool:
        """全局并发闸门：超过 max_concurrent_api 立刻 503，不把线程池打穿。"""
        sem = self.api_semaphore
        if sem is None:
            return True
        if not sem.acquire(timeout=0.05):
            self._send(503, {"ok": False, "error": "server_busy",
                             "hint": "服务繁忙，请稍后重试"}, close=True)
            return False
        return True

    def _exit_api(self) -> None:
        sem = self.api_semaphore
        if sem is None:
            return
        try:
            sem.release()
        except ValueError:
            pass

    def _internal_error(self, exc: Exception) -> None:
        """统一 500：日志只记一行摘要，绝不把 traceback 发给客户端。"""
        self._log("error %s %s: %s" % (
            self.command, (self.path or "").split("?")[0], type(exc).__name__))
        try:
            self._send(500, {"ok": False, "error": "internal_error"}, close=True)
        except Exception:
            pass

    # ---------- GET ----------

    def do_GET(self):
        if not self._enter_api():
            return
        try:
            self._do_get()
        except Exception as e:
            self._internal_error(e)
        finally:
            self._exit_api()

    def _do_get(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        if path == "/health":
            # 不再下发 onlineHosts：主机数与在线状态都是枚举线索
            self._send(200, {"ok": True, "service": "dsh-relay", "version": VERSION,
                             "at": utcnow()})
            return
        if path == "/api/v1/ui/ticket":
            self._ui_ticket(q)
            return
        # 多用户 DSH UI 分发已迁到 18091 隧道；18090 上不再做无鉴权转发
        if path.startswith("/ui/"):
            self._ui_proxy()
            return
        if path == "/api/v1/config":
            # 公开配置：注册开关、配额等（不含敏感信息）
            self._send(200, {"ok": True, **public_config(self.cfg)})
            return
        if path == "/api/v1/policy":
            self._send(200, {"ok": True, **policy_mod.public_view(self.policy)})
            return
        if path == "/api/v1/hosts":
            # 强隔离模式下必须登录，只返回自己账号下的设备
            sess = self._session()
            if self.cfg.get("require_account") and not sess:
                self._send(401, {"ok": False, "error": "login_required"})
                return
            if sess:
                self._send(200, {"ok": True,
                                 "hosts": self.store.hosts_of_account(sess["account_id"])})
            else:
                self._send(200, {"ok": True, "hosts": self.store.list_hosts()})
            return
        if path == "/api/v1/account/me":
            sess = self._session()
            if not sess:
                self._send(401, {"ok": False, "error": "not_logged_in"})
                return
            self._send(200, {"ok": True, "username": sess["username"],
                             "accountId": sess["account_id"],
                             "maxHosts": sess["max_hosts"]})
            return
        if path == "/api/v1/poll":
            self._poll(q)
            return
        if path == "/api/v1/result":
            self._result(q)
            return
        self._send(404, {"ok": False, "error": "not_found"})

    # ---------- POST ----------

    def do_OPTIONS(self):
        """CORS 预检。不在白名单就 403，且不带任何 ACAO 头。"""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            allowed = True          # 根本不是跨域请求，没什么可放行的
        else:
            allowed = self._origin_allowed(origin)
        self.send_response(204 if allowed else 403)
        if allowed and origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            if not self._cors_only_wildcard(origin):
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if not self._enter_api():
            return
        try:
            self._do_post()
        except Exception as e:
            self._internal_error(e)
        finally:
            self._exit_api()

    def _do_post(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        ip = self._ip()
        if path == "/api/v1/account/register":
            self._account_register(ip)
            return
        if path == "/api/v1/account/login":
            self._account_login(ip)
            return
        if path == "/api/v1/account/logout":
            self._account_logout(ip)
            return
        if path == "/api/v1/account/sessions/revoke-all":
            self._account_revoke_all(ip)
            return
        if path == "/api/v1/device/code":
            self._device_code(ip)
            return
        if path == "/api/v1/device/bind":
            self._bind_device(ip)
            return
        if path == "/api/v1/register":
            self._register(ip)
            return
        if path == "/api/v1/rotate":
            self._rotate(ip)
            return
        if path == "/api/v1/respond":
            self._respond(ip)
            return
        if path == "/api/v1/fail":
            self._fail(ip)
            return
        if path == "/api/v1/request":
            self._request(ip)
            return
        self._send(404, {"ok": False, "error": "not_found"})

    # ---------- 实现 ----------

    # ---------- 账号 ----------

    def _ui_proxy(self) -> None:
        """/ui 的转发已全部迁到 18091 隧道服务。

        旧实现是"任意主机名 → 内网任意端口"的无鉴权转发原语，已移除；
        这里统一 404，不给攻击者任何主机存在性信号。
        """
        self._send(404, {"ok": False, "error": "not_found"})

    def _session(self) -> dict | None:
        """解析会话：Authorization: Bearer ses_xxx 优先，其次会话 Cookie。

        把 UA 一起传下去：policy.session_bind_user_agent 打开时，
        会话只对签发时的 UA 有效（防 token 被拷到别处复用）。
        """
        token = self._session_token()
        if not token:
            return None
        fn = self.accounts.check_session
        ua = (self.headers.get("User-Agent") or "")[:200]
        if "check_session" in self.accounts_policy_params:
            return fn(token, policy=self.policy, user_agent=ua)
        return fn(token)

    def _authenticate(self, username: str, password: str):
        fn = self.accounts.authenticate
        if "authenticate" in self.accounts_policy_params:
            return fn(username, password, policy=self.policy)
        return fn(username, password)

    def _create_session(self, account_id: int, ua: str) -> str:
        fn = self.accounts.create_session
        if "create_session" in self.accounts_policy_params:
            return fn(account_id, user_agent=ua, policy=self.policy)
        return fn(account_id, user_agent=ua)

    def _ui_ticket(self, q: dict) -> None:
        """把账号会话换成只对某台主机有效的短时票据。

        iframe 导航带不了 Authorization 头，所以需要这张票；
        host 不属于本账号一律 404（不用 403，避免泄露主机存在性）。
        """
        ip = self._ip()
        if not self.ticket_limit.allow(ip):
            self._send(429, {"ok": False, "error": "rate_limited"})
            return
        sess = self._session()
        if not sess:
            self._send(401, {"ok": False, "error": "login_required"})
            return
        host = str(q.get("host") or "").strip().lower()
        if not host:
            self._send(400, {"ok": False, "error": "missing_host"})
            return
        owner = self.store.owner_of(host)
        if owner is None or int(owner) != int(sess["account_id"]):
            self._send(404, {"ok": False, "error": "host_not_found"})
            return
        secret = self.ui_ticket_secret or ""
        if not secret:
            self._log("ui ticket: 未配置 ui_ticket_secret，拒绝签票")
            self._send(500, {"ok": False, "error": "ticket_unavailable"})
            return
        ttl = int(self._p("ui_ticket_ttl_seconds",
                          uiticket.DEFAULT_TTL_SECONDS) or uiticket.DEFAULT_TTL_SECONDS)
        ttl = max(1, ttl)
        ticket = uiticket.issue(secret, host, sess["account_id"], ttl)
        payload = uiticket.verify(secret, ticket) or {}
        expires = int(payload.get("exp") or (int(time.time()) + ttl))
        self.store.audit("ui_ticket", sess["username"], ip, host)
        self._send(200, {"ok": True, "ticket": ticket,
                         "expiresAt": expires, "host": host})

    def _device_code(self, ip: str) -> None:
        """登录用户生成一次性设备接入码，交给被控端插件使用。"""
        sess = self._session()
        if not sess:
            self._send(401, {"ok": False, "error": "login_required"})
            return
        body = self._payload()
        if body is None:
            return
        default_min = int(self.cfg.get("bind_code_ttl_minutes", 15))
        try:
            minutes = int(body.get("ttlMinutes") or default_min)
        except (TypeError, ValueError):
            minutes = default_min
        minutes = max(1, min(60, minutes))
        r = self.store.create_bind_code(sess["account_id"], minutes * 60)
        self.store.audit("bind_code_create", sess["username"], ip)
        self._send(200, {"ok": True, **r, "ttlSeconds": minutes * 60})

    def _bind_device(self, ip: str) -> None:
        """被控端凭主机密钥 + 接入码，把自己绑到账号名下。"""
        user, secret = self._bearer()
        if not user or not secret or not self.store.auth(user, secret):
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        body = self._payload()
        if body is None:
            return
        code = str(body.get("code") or "").strip()
        try:
            r = self.store.bind_host(user, secret, code)
        except PermissionError:
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        except ValueError as e:
            err = str(e)
            status = 409 if err in ("code_used", "host_already_bound",
                                    "host_quota_exceeded") else 400
            self.store.audit("bind_fail", user, ip, err)
            self._send(status, {"ok": False, "error": err})
            return
        self.store.audit("bind", user, ip, str(r.get("accountId")))
        self._send(200, {"ok": True, **r})

    def _create_account(self, username: str, password: str, email: str,
                        max_hosts: int, invite: str, mode: str) -> dict:
        """建账号 +（invite 模式）消费邀请码，必须是一个原子操作。"""
        atomic = getattr(self.accounts, "create_account_with_invite", None)
        if atomic is not None:
            kwargs = {}
            if "create_account_with_invite" in self.accounts_policy_params:
                kwargs["policy"] = self.policy
            return atomic(username, password, email, max_hosts, invite, mode, **kwargs)

        # 老版本 accounts 没有原子方法：退化为"失败即删账号"的补偿路径
        acc = self.accounts.create_account(username, password, email, max_hosts)
        if mode != "invite":
            return acc
        try:
            consumed = bool(self.accounts.consume_invite(invite, acc["id"]))
        except Exception:
            consumed = False
        if not consumed:
            try:
                with self.accounts.tx() as c:
                    c.execute("DELETE FROM accounts WHERE id=?", (acc["id"],))
            except Exception:
                pass
            raise PermissionError("invalid_invite")
        return acc

    def _bootstrap_token_ok(self, presented) -> bool:
        """校验首次建号的一次性令牌（config.bootstrap_token）。

        用 compare_digest 比较，避免按字节提前返回带来的时序差；
        未配置令牌时一律拒绝（fail-closed），不会退化成「谁先到谁赢」。
        """
        expected = str(self.cfg.get("bootstrap_token") or "").strip()
        if not expected:
            return False
        given = str(presented or "").strip()
        if not given:
            return False
        try:
            return hmac.compare_digest(expected, given)
        except (TypeError, ValueError):
            return False

    def _account_register(self, ip: str) -> None:
        """注册账号；注册模式必须是白名单里的精确值。"""
        if not self.register_limit.allow(ip):
            self._send(429, {"ok": False, "error": "rate_limited"})
            return

        # 精确白名单：只折叠首尾空白，不折叠大小写。写成 "Invite"/""/None 一律拒服务，
        # 旧实现会让它们静默落到"开放注册"分支（审计 P2-4）。
        mode = self.cfg.get("registration", "open")
        mode_trimmed = mode.strip() if isinstance(mode, str) else mode
        if not isinstance(mode, str) or mode_trimmed not in REGISTRATION_MODES:
            self._log("bad_config: registration=%r" % (mode,))
            self._send(500, {"ok": False, "error": "bad_config"})
            return
        mode = mode_trimmed

        body = self._payload()
        if body is None:
            return
        username = str(body.get("username") or "").strip().lower()
        password = str(body.get("password") or "")
        invite = str(body.get("invite") or "").strip()
        email = str(body.get("email") or "")

        ok, why = policy_mod.check_password(password, self.policy)
        if not ok:
            self._send(400, {"ok": False, "error": "weak_password", "hint": why})
            return

        # 首次部署引导：必须显式写 bootstrap_unbound=true、账号表为空，**并且**
        # 带上运维在服务器上现生成的 bootstrap_token。
        #
        # 为什么还要令牌：旧实现只看「账号表为空」，于是从那台机器装好到运营者点下
        # 「注册」之间的任意时刻，任何先注册的人都会通过 assign_unbound_hosts 接管
        # 所有 account_id=0 的设备（实测：攻击者抢注 → adopted=1）。有了令牌，这个
        # 窗口只对拿着服务器终端的人开放。
        bootstrap = self._flag("bootstrap_unbound", False) and \
            self.accounts.count_accounts() == 0
        if bootstrap:
            if not self._bootstrap_token_ok(body.get("bootstrapToken")):
                self.store.audit("bootstrap_denied", username, ip, "bad_token")
                self._send(403, {"ok": False, "error": "bootstrap_token_required",
                                 "hint": "首次建号需要在服务器上生成一次性令牌"})
                return
        if mode == "closed" and not bootstrap:
            self._send(403, {"ok": False, "error": "registration_closed"})
            return

        max_hosts = int(self.cfg.get("default_max_hosts", 3) or 3)
        try:
            acc = self._create_account(username, password, email, max_hosts,
                                       invite, mode)
        except sqlite3.IntegrityError:
            self.store.audit("account_register_fail", username, ip, "username_taken")
            self._send(400, {"ok": False, "error": "username_taken"})
            return
        except PermissionError as e:
            err = str(e) or "invalid_invite"
            self.store.audit("account_register_fail", username, ip, err)
            self._send(403, {"ok": False, "error": err})
            return
        except ValueError as e:
            self.store.audit("account_register_fail", username, ip, str(e))
            self._send(400, {"ok": False, "error": str(e)})
            return

        adopted = 0
        if bootstrap:
            adopted = self.store.assign_unbound_hosts(acc["id"], max_hosts)
            self.store.audit("bootstrap_adopt", username, ip, str(adopted))

        ua = (self.headers.get("User-Agent") or "")[:200]
        token = self._create_session(acc["id"], ua)
        self.store.audit("account_register", username, ip)
        self._send(200, {"ok": True, "username": acc["username"], "token": token,
                         "maxHosts": max_hosts, "adoptedHosts": adopted},
                   cookies=[self._session_cookie(token, self._session_cookie_max_age())])

    def _account_login(self, ip: str) -> None:
        if not self.login_limit.allow(ip):
            self._send(429, {"ok": False, "error": "rate_limited"})
            return

        body = self._payload()
        if body is None:
            return
        username = str(body.get("username") or "").strip().lower()
        password = str(body.get("password") or "")
        if not username:
            self.store.audit("account_login_fail", "", ip)
            self._send(401, {"ok": False, "error": "invalid_credentials"})
            return

        # 用户名维度锁定：IP 限流可被多 IP 绕过，这里按账号兜住
        remain = _login_lock_remaining(self.store, username)
        if remain > 0:
            self.store.audit("account_login_lock", username, ip, str(remain))
            self._send(429, {"ok": False, "error": "login_locked",
                             "retryAfterSeconds": remain})
            return

        acc = self._authenticate(username, password)
        if acc is None:
            lock_seconds = int(self._p("login_lock_seconds", 0) or 0)
            locked = _login_note_failure(
                self.store, username,
                int(self._p("login_max_attempts", 5) or 5), lock_seconds)
            self.store.audit("account_login_fail", username, ip)
            if locked:
                self.store.audit("account_login_lock", username, ip)
                self._send(429, {"ok": False, "error": "login_locked",
                                 "retryAfterSeconds": lock_seconds})
                return
            self._send(401, {"ok": False, "error": "invalid_credentials"})
            return

        _login_clear(self.store, username)
        ua = (self.headers.get("User-Agent") or "")[:200]
        token = self._create_session(acc["id"], ua)
        self.store.audit("account_login", username, ip)
        self._send(200, {"ok": True, "username": acc["username"], "token": token,
                         "maxHosts": acc["max_hosts"]},
                   cookies=[self._session_cookie(token, self._session_cookie_max_age())])

    def _account_logout(self, ip: str) -> None:
        token = self._session_token()
        if token:
            self.accounts.revoke_session(token)
        # 无论令牌从哪来都清 Cookie：否则浏览器会一直带着一个已吊销的令牌
        self._send(200, {"ok": True},
                   cookies=[self._session_cookie("", 0)])

    def _account_revoke_all(self, ip: str) -> None:
        """吊销该账号除当前会话外的所有会话（审计 P1-2）。"""
        sess = self._session()
        if not sess:
            self._send(401, {"ok": False, "error": "login_required"})
            return
        fn = getattr(self.accounts, "revoke_all_sessions", None)
        if fn is None:
            self._send(503, {"ok": False, "error": "not_supported"})
            return
        token = self._session_token()
        try:
            revoked = int(fn(sess["account_id"], keep_token=token) or 0)
        except TypeError:
            revoked = int(fn(sess["account_id"], token) or 0)
        self.store.audit("account_revoke_all", sess["username"], ip, str(revoked))
        self._send(200, {"ok": True, "revoked": revoked})

    def _register(self, ip: str):
        if not self.register_limit.allow(ip):
            self._send(429, {"ok": False, "error": "rate_limited"})
            return
        body = self._payload()
        if body is None:
            return
        raw_name = str(body.get("username") or "").strip()
        username = raw_name.lower()

        # 只接受「用户输入已经是合法小写名」这一种，避免 UPPER 被静默改名
        if not raw_name or not valid_username(username):
            self._send(400, {"ok": False, "error": "invalid_username",
                             "hint": "3-32 位小写字母开头，可含数字/下划线/连字符"})
            return
        if raw_name != username:
            self._send(400, {"ok": False, "error": "username_must_be_lowercase",
                             "hint": "请使用全小写用户名"})
            return
        sess = self._session()
        account_id = sess["account_id"] if sess else 0
        max_hosts = sess["max_hosts"] if sess else int(self.cfg.get("default_max_hosts", 3))

        try:
            dsh_port = int(body.get("dshPort") or 0)
        except (TypeError, ValueError):
            dsh_port = -1
        if dsh_port < 0 or dsh_port > 65535:
            self._send(400, {"ok": False, "error": "invalid_dsh_port"})
            return
        label = "".join(ch for ch in str(body.get("label") or "") if ch >= " ")[:64]
        platform = "".join(
            ch for ch in str(body.get("platform") or "") if ch >= " ")[:32]

        try:
            result = self.store.register(
                username=username,
                label=label,
                platform=platform,
                dsh_port=dsh_port,
                ip=ip,
                account_id=account_id,
                max_hosts=max_hosts,
                max_unbound=int(self._p("max_unbound_hosts", 200) or 0))
        except sqlite3.IntegrityError:
            self.store.audit("register_fail", username, ip, "username_taken")
            self._send(409, {"ok": False, "error": "username_taken"})
            return
        except ValueError as e:
            err = str(e)
            self.store.audit("register_fail", username, ip, err)
            status = 409 if err == "username_taken" else 400
            # 未绑定主机配额满：这是服务端容量问题，不是请求格式问题
            if err == "unbound_host_quota_exceeded":
                status = 503
                self._send(status, {"ok": False, "error": err,
                                   "hint": "中继上等待绑定的设备过多，请稍后再试或联系管理员"})
                return
            self._send(status, {"ok": False, "error": err})
            return
        self.store.audit("register", username, ip)
        self._send(200, {"ok": True, **result})

    def _rotate(self, ip: str):
        user, secret = self._bearer()
        if not user or not secret or not self.store.auth(user, secret):
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        try:
            result = self.store.rotate_secret(user, secret)
        except PermissionError:
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        self.store.audit("rotate_secret", user, ip)
        self._send(200, {"ok": True, **result})

    def _poll(self, q: dict):
        """被控端长轮询：挂起到有请求或超时。"""
        if not self.poll_limit.allow(self._ip()):
            self._send(429, {"ok": False, "error": "rate_limited"})
            return

        user, secret = self._bearer()
        if not user or not secret or not self.store.auth(user, secret):
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        username = user
        # username 只认凭据里的那个；query 里写了别的值说明调用方搞错了身份
        q_user = str(q.get("username") or "").strip().lower()
        if q_user and q_user != username:
            self._send(400, {"ok": False, "error": "username_mismatch"})
            return

        degraded = 1 if str(q.get("degraded") or "") in ("1", "true") else 0
        default_hold = float(POLICY["pollHoldSeconds"])
        try:
            hold = float(q.get("hold") or default_hold)
        except (TypeError, ValueError):
            hold = default_hold
        if not math.isfinite(hold):
            hold = default_hold
        hold = max(1.0, min(hold, 20.0))   # 必须小于反代超时，否则连接堆积
        since = str(q.get("since") or "")
        deadline = time.time() + hold

        while True:
            self.store.touch(username, degraded=degraded)
            items = self.store.pending_requests(username, since)
            if items:
                self._send(200, {"ok": True, "requests": items})
                return
            if time.time() >= deadline:
                self._send(200, {"ok": True, "requests": []})
                return
            time.sleep(0.5)

    def _respond(self, ip: str):
        """被控端回传密文。"""
        user, secret = self._bearer()
        if not user or not secret or not self.store.auth(user, secret):
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        body = self._payload()
        if body is None:
            return
        rid = str(body.get("requestId") or "").strip()
        enc = str(body.get("encrypted") or "").strip()
        if not rid or not enc:
            self._send(400, {"ok": False, "error": "missing_params"})
            return
        if not enc.startswith("DLS1."):
            self._send(400, {"ok": False, "error": "invalid_payload"});
            return
        if not self.store.answer_request(rid, user, enc):
            self._send(404, {"ok": False, "error": "request_not_found_or_expired"})
            return
        self.store.audit("respond", user, ip, rid)
        self._send(200, {"ok": True})

    def _request(self, ip: str):
        """远控端发起请求。带冷却、离线判定、并发保护。"""
        sess = self._session()
        require = bool(self.cfg.get("require_account"))
        if require and not sess:
            self._send(401, {"ok": False, "error": "login_required"})
            return

        # 1) 冷却检查（优先，省资源）
        cooling, remain = self.store.is_cooling(ip)
        if cooling:
            self._send(429, {"ok": False, "error": "cooldown",
                             "retryAfterSeconds": remain})
            return

        # 2) 频率限制
        if not self.request_limit.allow(ip):
            info = self.store.note_failure(ip)
            self._send(429, {"ok": False, "error": "rate_limited",
                             "cooling": info["cooling"]})
            return

        body = self._payload()
        if body is None:
            return
        username = str(body.get("username") or "").strip().lower()
        if not username:
            self.store.note_failure(ip)
            self._send(400, {"ok": False, "error": "missing_username"})
            return

        # 3) 主机存在性
        host = self.store.get_host(username)
        if host is None:
            info = self.store.note_failure(ip)
            self._send(404, {"ok": False, "error": "host_not_registered",
                             "cooling": info["cooling"]})
            return

        # 3.4) 单主机频率限制：防止匿名者反复触发插件取 token
        if not self.host_request_limit.allow(username):
            self._send(429, {"ok": False, "error": "host_rate_limited"})
            return

        # 3.5) 归属校验：登录用户只能请求自己账号下的主机
        owner = self.store.owner_of(username)
        if sess:
            if owner == 0 and require:
                self._send(403, {"ok": False, "error": "host_not_bound",
                                 "hint": "该设备还没有绑定账号"})
                return
            if owner is None or owner != sess["account_id"]:
                self._send(403, {"ok": False, "error": "not_your_host"})
                return
        elif owner:
            # 未登录不能操作任何已绑定设备
            self._send(401, {"ok": False, "error": "login_required"})
            return
        elif require:
            self._send(403, {"ok": False, "error": "host_not_bound",
                             "hint": "该设备还没有绑定账号"})
            return

        # 4) 在线判定：保活超时即离线，远控端立刻收到明确答复
        if not host["online"]:
            info = self.store.note_failure(ip)
            self._send(503, {"ok": False, "error": "host_offline",
                             "hint": "被控端保活超时，可能已关机或断网",
                             "lastPoll": host.get("last_poll"),
                             "cooling": info["cooling"]})
            return

        # 5) 在线但异常：被控端自报 DSH 不可用，直接告知远控端
        if host.get("degraded"):
            info = self.store.note_failure(ip)
            self._send(503, {"ok": False, "error": "host_degraded",
                             "hint": "被控端在线，但其 DSH 当前不可用",
                             "cooling": info["cooling"]})
            return

        # 6) 并发保护：一台主机同时只允许一个进行中的请求
        try:
            result = self.store.create_request(
                username, str(body.get("note") or "")[:64], POLICY["requestTtlSeconds"])
        except ValueError as e:
            if str(e) == "host_busy":
                self._send(409, {"ok": False, "error": "host_busy",
                                 "hint": "该主机正在为另一台设备提供连接，请稍后再试"})
                return
            raise

        self.store.note_success(ip)
        self.store.audit("request", username, ip)
        self._send(200, {"ok": True, **result,
                         "ttlSeconds": POLICY["requestTtlSeconds"]})

    def _fail(self, ip: str):
        """被控端上报「拿不到 token」等失败，让远控端立即得到明确结果。"""
        user, secret = self._bearer()
        if not user or not secret or not self.store.auth(user, secret):
            self._send(401, {"ok": False, "error": "invalid_secret"})
            return
        body = self._payload()
        if body is None:
            return
        rid = str(body.get("requestId") or "").strip()
        reason = str(body.get("reason") or "unknown")[:200]
        if not rid:
            self._send(400, {"ok": False, "error": "missing_request_id"})
            return
        if not self.store.report_failure(rid, user, reason):
            self._send(404, {"ok": False, "error": "request_not_found"})
            return
        self.store.audit("report_fail", user, ip, reason)
        self._send(200, {"ok": True})

    def _result(self, q: dict):
        """远控端取密文，取到即删。"""
        sess = self._session()
        if self.cfg.get("require_account") and not sess:
            self._send(401, {"ok": False, "error": "login_required"})
            return
        rid = str(q.get("requestId") or "").strip()
        if not rid:
            self._send(400, {"ok": False, "error": "missing_request_id"})
            return
        if sess:
            owner = self.store.request_owner(rid)
            if owner is not None and owner != sess["account_id"]:
                self._send(404, {"ok": False, "error": "request_not_found"})
                return
        r = self.store.poll_result(rid)
        self._send(200, {"ok": True, **r})


def public_config(cfg: dict) -> dict:
    """对外公开的配置（不含敏感项）。"""
    mode = cfg.get("registration", "open")
    mode_trimmed = mode.strip() if isinstance(mode, str) else mode
    if not isinstance(mode, str) or mode_trimmed not in REGISTRATION_MODES:
        mode = "closed"        # 配置写错时对外按最严处理
    else:
        mode = mode_trimmed
    return {
        "registration": mode,
        "defaultMaxHosts": int(cfg.get("default_max_hosts", 3)),
        "requireAccount": bool(cfg.get("require_account", True)),
        "bootstrapOpen": _truthy(cfg.get("bootstrap_unbound")),
        "bindCodeTtlMinutes": int(cfg.get("bind_code_ttl_minutes", 15)),
    }


def serve(store: Store, host: str, port: int, logger=print,
          register_limit_per_hour: int | None = None,
          allow_origins: set | None = None,
          accounts: Accounts = None,
          cfg: dict | None = None,
          policy: dict | None = None,
          site_origin: str = "",
          ui_ticket_secret: str = "") -> ThreadingHTTPServer:
    cfg = cfg or {}
    pol = policy_mod.normalize(policy if policy is not None else cfg.get("policy"))

    RelayHandler.store = store
    RelayHandler.log_fn = logger
    RelayHandler.cfg = cfg
    RelayHandler.accounts = accounts
    RelayHandler.policy = pol
    RelayHandler.site_origin = str(site_origin or cfg.get("site_origin") or "")
    RelayHandler.allow_origins = set(allow_origins or cfg.get("allow_origins") or ())
    RelayHandler.ui_ticket_secret = str(ui_ticket_secret or cfg.get("ui_ticket_secret") or "")
    RelayHandler.poll_limit = RateLimiter(pol["poll_per_ip_per_minute"], 60)
    RelayHandler.request_limit = RateLimiter(pol["request_per_ip_per_minute"], 60)
    # 单主机限频：policy 是唯一真源；旧的 config 顶层键仍兼容（部署脚本还在写）
    host_per_minute = pol["request_per_host_per_minute"]
    raw_host_limit = cfg.get("request_per_host_per_minute")
    if raw_host_limit not in (None, ""):
        try:
            legacy = int(raw_host_limit)
        except (TypeError, ValueError):
            legacy = 0
        if legacy > 0:
            host_per_minute = legacy
    RelayHandler.host_request_limit = RateLimiter(host_per_minute, 60)
    reg_per_hour = pol["register_rate_per_ip"] if register_limit_per_hour is None \
        else register_limit_per_hour
    RelayHandler.register_limit = RateLimiter(reg_per_hour, 3600)
    RelayHandler.login_limit = RateLimiter(pol["login_rate_per_ip"], 600)
    try:
        ticket_per_minute = int(cfg.get("ui_ticket_per_ip_per_minute", 60) or 60)
    except (TypeError, ValueError):
        ticket_per_minute = 60
    RelayHandler.ticket_limit = RateLimiter(ticket_per_minute, 60)
    RelayHandler.trusted_proxies = set(
        cfg.get("trusted_proxies") or pol.get("trusted_proxies")
        or ["127.0.0.1", "::1", "172.20.0.1"])
    try:
        max_concurrent = int(cfg.get("max_concurrent_api",
                                     MAX_CONCURRENT_API_DEFAULT)
                             or MAX_CONCURRENT_API_DEFAULT)
    except (TypeError, ValueError):
        max_concurrent = MAX_CONCURRENT_API_DEFAULT
    RelayHandler.api_semaphore = threading.BoundedSemaphore(max(1, max_concurrent))
    RelayHandler.accounts_policy_params = _accounts_policy_params(accounts)
    # store 侧也挂一份策略（老版本 Store 不认 policy，这里只是带上，不强制）
    try:
        if getattr(store, "policy", None) is None:
            store.policy = pol
    except Exception:
        pass

    srv = _ReusableHTTPServer((host, port), RelayHandler)
    srv.daemon_threads = True
    return srv


class _ReusableHTTPServer(ThreadingHTTPServer):
    """允许快速重绑同一端口。

    ThreadingHTTPServer 默认不开 SO_REUSEADDR，导致"停服后立刻重启"
    会因 TIME_WAIT 报 EADDRINUSE；测试里表现为随机失败，生产里表现为
    systemctl restart 偶发失败。隧道服务（TunnelServer）早已开了这个，
    两边行为应当一致。
    """

    allow_reuse_address = True


def sweep_loop(store: Store, interval: int = 15, accounts=None, policy: dict | None = None):
    """定期清理：离线扫描、过期请求、过期会话/邀请码、超期审计。

    每类清理单独 try，某一类失败不影响其它类（旧实现是所有清理共用一个
    try，一个抛错就把后面的全跳过）。
    """
    pol = policy or {}
    while True:
        try:
            store.sweep_offline()
        except Exception:
            pass
        try:
            store.purge_expired()
        except Exception:
            pass
        try:
            store.purge_stale_unbound_hosts(pol)
        except Exception:
            pass
        if accounts is not None:
            try:
                accounts.purge_expired_sessions(pol)
            except Exception:
                pass
            try:
                accounts.purge_expired_invites()
            except Exception:
                pass
        try:
            store.purge_old_audit(pol)
        except Exception:
            pass
        time.sleep(interval)
