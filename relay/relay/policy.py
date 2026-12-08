"""安全策略：全仓唯一的参数来源，全部可由部署者配置。

设计原则：**默认安全，但每一项都能关掉或调参**。
配置文件里的 `policy` 段会整体覆盖这里的默认值；
未知键忽略，非法值在启动时 fail-fast（由 main.py 调用 `normalize()` 校验）。
"""

import re

# 这些是"安全默认值"。部署者可以在 /etc/dsh-relay/config.json 的 policy 段覆盖。
DEFAULT_POLICY = {
    # ---- 账号口令 ----
    # 账号口令只用于换会话，不参与 DLS1；但泄露即可枚举设备，所以门槛不能太低。
    "password_min_length": 12,
    "password_max_length": 128,
    "require_mixed_chars": True,
    "require_mixed_kinds": 3,        # 小写/大写/数字/符号 至少命中几类

    # ---- 会话 ----
    "session_ttl_days": 7,           # 绝对上限（从创建算起）
    "session_idle_hours": 24,        # 闲置上限（从 last_seen 算起），0 = 关闭
    "session_bind_user_agent": False, # True 时 UA 变化即失效（多端/更新浏览器会误伤）
    "session_cookie_name": "dsh-link-session",  # 账号会话 Cookie（HttpOnly，浏览器自动带上）
    # 会话 Cookie 的 Path。默认 "/"（relay 看不到反代剥掉的挂载前缀）；
    # 线上填挂载前缀（如 "/dsh-relay"）后，浏览器就不会把它发给 /ui 与同站其它服务。
    "session_cookie_path": "/",

    # ---- 登录防爆破 ----
    "login_max_attempts": 5,         # 连续失败多少次锁号
    "login_lock_seconds": 900,       # 锁多久
    "login_rate_per_ip": 20,         # 每 IP 每 10 分钟尝试上限
    "register_rate_per_ip": 10,      # 每 IP 每小时注册上限

    # ---- /ui 门禁 ----
    "ui_require_session": True,      # 关闭后 /ui/<host>/ 退回"知道主机名即可访问"
    "ui_ticket_ttl_seconds": 300,    # 票据有效期
    "ui_ticket_cookie_name": "dsh-link-ui",

    # ---- 回源行为 ----
    "forward_authorization": False,  # 是否把 Authorization 透传给被控端（默认不透传）
    "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.1"],

    # ---- 滥用防护 ----
    "request_per_host_per_minute": 12,
    "request_per_ip_per_minute": 30,
    "poll_per_ip_per_minute": 600,
    "cooldown_steps_seconds": [60, 300, 900, 3600],
    "cooldown_threshold": 5,

    # ---- 设备注册 ----
    # 未绑定账号的设备总数上限。设备注册端点不需要会话（设备还没有账号），
    # 所以这是匿名灌库的唯一闸门；端口池只有 900 个位置（18100..18999），
    # 灌满之后所有新设备都注册不了。0 = 不限制（不建议）。
    "max_unbound_hosts": 200,
    # 未绑定设备保留天数：超过这么久没上线就清掉（只清未绑定的，已绑定设备永不自动删）。
    # 0 = 不清理。
    "unbound_host_retention_days": 7,

    # ---- 数据保留 ----
    "audit_retention_days": 90,      # 审计表保留天数；超期由 sweep 清理
}


def normalize(policy: dict | None) -> dict:
    """合并默认值并做类型/范围校验；非法值抛 ValueError（由调用方 fail-fast）。"""
    out = dict(DEFAULT_POLICY)
    for k, v in (policy or {}).items():
        if k not in DEFAULT_POLICY:
            continue
        out[k] = v

    def _int(key, lo, hi):
        try:
            n = int(out[key])
        except (TypeError, ValueError):
            raise ValueError("policy.%s 必须是整数" % key)
        if n < lo or n > hi:
            raise ValueError("policy.%s 需在 %d..%d 之间" % (key, lo, hi))
        out[key] = n

    _int("password_min_length", 6, 128)
    _int("password_max_length", 8, 1024)
    _int("require_mixed_kinds", 1, 4)
    _int("session_ttl_days", 1, 365)
    _int("session_idle_hours", 0, 24 * 30)
    _int("login_max_attempts", 1, 1000)
    _int("login_lock_seconds", 0, 7 * 24 * 3600)
    _int("login_rate_per_ip", 1, 100000)
    _int("register_rate_per_ip", 1, 100000)
    _int("ui_ticket_ttl_seconds", 30, 86400)
    _int("request_per_host_per_minute", 1, 100000)
    _int("request_per_ip_per_minute", 1, 100000)
    _int("poll_per_ip_per_minute", 1, 1000000)
    _int("cooldown_threshold", 1, 1000)
    _int("audit_retention_days", 1, 3650)
    _int("max_unbound_hosts", 0, 100000)
    _int("unbound_host_retention_days", 0, 3650)

    for key in ("require_mixed_chars", "session_bind_user_agent",
                "ui_require_session", "forward_authorization"):
        out[key] = bool(out[key])

    steps = out.get("cooldown_steps_seconds")
    if not isinstance(steps, (list, tuple)) or not steps:
        raise ValueError("policy.cooldown_steps_seconds 必须是非空数组")
    cleaned = []
    for s in steps:
        n = int(s)
        if n < 1 or n > 7 * 24 * 3600:
            raise ValueError("policy.cooldown_steps_seconds 取值越界")
        cleaned.append(n)
    out["cooldown_steps_seconds"] = cleaned

    tp = out.get("trusted_proxies")
    if not isinstance(tp, (list, tuple)):
        raise ValueError("policy.trusted_proxies 必须是数组")
    out["trusted_proxies"] = [str(x) for x in tp]

    name = str(out.get("ui_ticket_cookie_name") or "").strip()
    if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$", name):
        raise ValueError("policy.ui_ticket_cookie_name 非法")
    out["ui_ticket_cookie_name"] = name

    sname = str(out.get("session_cookie_name") or "").strip()
    if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$", sname):
        raise ValueError("policy.session_cookie_name 非法")
    if sname == name:
        raise ValueError("policy.session_cookie_name 不能与 ui_ticket_cookie_name 相同")
    out["session_cookie_name"] = sname

    raw_path = out.get("session_cookie_path")
    spath = "/" if raw_path is None else str(raw_path).strip()
    if not spath.startswith("/") or len(spath) > 256 or \
            re.search(r"[\s;,\"\x00-\x1f]", spath):
        raise ValueError(
            "policy.session_cookie_path 必须以 / 开头，且不含空白、分号、逗号、引号或控制字符")
    out["session_cookie_path"] = spath.rstrip("/") or "/"

    if out["password_max_length"] < out["password_min_length"]:
        raise ValueError("password_max_length 不能小于 password_min_length")
    return out


def check_password(password: str, policy: dict | None = None) -> tuple[bool, str]:
    """返回 (是否合格, 失败原因)。账号口令用；连接口令在插件侧用同一套规则。"""
    p = normalize(policy) if policy and "password_min_length" not in policy else (policy or DEFAULT_POLICY)
    if not isinstance(password, str):
        return False, "invalid_password"
    if len(password) < p["password_min_length"]:
        return False, "密码至少 %d 位" % p["password_min_length"]
    if len(password) > p["password_max_length"]:
        return False, "密码最多 %d 位" % p["password_max_length"]
    if p["require_mixed_chars"]:
        kinds = sum([
            bool(re.search(r"[a-z]", password)),
            bool(re.search(r"[A-Z]", password)),
            bool(re.search(r"[0-9]", password)),
            bool(re.search(r"[^a-zA-Z0-9]", password)),
        ])
        if kinds < p["require_mixed_kinds"]:
            return False, "密码需含大小写/数字/符号中的至少 %d 类" % p["require_mixed_kinds"]
    return True, ""


def public_view(policy: dict) -> dict:
    """下发给客户端的子集（不含任何敏感项）。"""
    return {
        "minPasswordLength": policy["password_min_length"],
        "maxPasswordLength": policy["password_max_length"],
        "requireMixedChars": policy["require_mixed_chars"],
        "requireMixedKinds": policy["require_mixed_kinds"],
        "sessionTtlDays": policy["session_ttl_days"],
        "sessionIdleHours": policy["session_idle_hours"],
        "uiRequireSession": policy["ui_require_session"],
        "uiTicketTtlSeconds": policy["ui_ticket_ttl_seconds"],
    }
