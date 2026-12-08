"""dsh-relay 入口。"""

import argparse
import contextlib
import inspect
import json
import os
import secrets
import threading

from . import policy as policy_mod
from .accounts import Accounts
from .api import serve, sweep_loop, VERSION, REGISTRATION_MODES
from .store import Store
from .tunnel import start_tunnel_server, DEFAULT_UI_LIMITS

DEFAULTS = {
    "host": "172.20.0.1",
    "port": 18090,
    "tunnel_port": 18091,
    "db": "/var/lib/dsh-relay/relay.db",
    # CORS：远控端是独立前端。空列表 = 只允许站点自身（同源 + site_origin），
    # 不再等于"允许所有来源"（旧行为，审计 P2-6）。
    "allow_origins": [],
    # 站点自身来源，例如 "https://<relay_host>"；缺省由 relay_host 推出
    "site_origin": "",
    # 对外域名（只用于推导 site_origin，例如 example.com -> https://example.com）
    "relay_host": "",
    # 注册策略：open（开放）| invite（需邀请码）| closed（关闭）；其它值启动即退出
    #
    # 默认 **closed**（fail-closed）：裸 config.json（缺项）不能变成「任何人都能注册」。
    # 想开放注册必须显式写 "open"，与 bootstrap_unbound 那套「显式 true 才生效」一致。
    # 安装脚本写的就是 invite，升级时不会受影响；只有手写配置漏了这一项才会走到这里。
    "registration": "closed",
    # 每个账号默认主机数
    "default_max_hosts": 3,
    # 是否必须有账号才能请求主机
    #
    # 默认 **True**（fail-closed）：False 时匿名 GET /api/v1/hosts 会返回全部在线主机、
    # 未绑定设备也允许匿名撮合，等于把设备列表与撮合面开放给公网。
    "require_account": True,
    # 首次部署引导：**必须显式写 true** 才生效（账号表为空时允许注册并接管无主设备）
    # 还需要 config.bootstrap_token 与请求里的 bootstrapToken 一致，否则 403。
    # 收紧原因：只看「账号表为空」时，谁先注册谁就接管全部无主设备（实测 adopted=1）。
    "bootstrap_unbound": False,
    # 首次建号的一次性令牌；留空 = 禁止走 bootstrap 路径。
    # 生成：python3 -c 'import secrets;print(secrets.token_urlsafe(32))'
    "bootstrap_token": "",
    # 设备接入码有效期（分钟）
    "bind_code_ttl_minutes": 15,
    # 可信反代（只有这些来源的 X-Forwarded-For 才被采信）
    "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.1"],
    # 单台主机发起请求的频率上限（次/分钟）；0 = 跟随 policy
    "request_per_host_per_minute": 12,
    # 全局 API 并发上限，超限直接 503
    "max_concurrent_api": 200,
    # /api/v1/ui/ticket 每 IP 每分钟上限
    "ui_ticket_per_ip_per_minute": 60,
    # UI 票据签名密钥：留空则启动时自动生成并写回本配置文件（权限 600）
    "ui_ticket_secret": "",
    # /ui 传输策略：体积、上传类型、连接数、超时
    "ui": DEFAULT_UI_LIMITS,
    # 安全策略段：不在文件里写就用 policy.DEFAULT_POLICY 的安全默认值
    "policy": {},
    "log": "/var/log/dsh-relay.log",
}

# UI 票据签名密钥在配置里的键名（自动生成后会写回这里）
_TICKET_SECRET_KEY = "ui_ticket_secret"


class ConfigError(SystemExit):
    """配置非法：直接退出，绝不带着可疑配置开始服务。"""

    def __init__(self, message: str):
        super().__init__("dsh-relay 配置错误：%s" % message)


def load_config(path: str) -> dict:
    cfg = dict(DEFAULTS)
    _raw_keys = set()
    raw = {}
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raise ConfigError("配置文件根节点必须是 JSON 对象")
        _raw_keys = set(raw)
        cfg.update(raw)

    # policy 段里是否**显式**给了 trusted_proxies（决定下面的顶层兼容要不要生效）
    _raw_policy = raw.get("policy") if isinstance(raw, dict) else None
    _policy_gave_tp = isinstance(_raw_policy, dict) and "trusted_proxies" in _raw_policy

    # ---- policy 段：整体归一化，非法值 fail-fast ----
    try:
        cfg["policy"] = policy_mod.normalize(cfg.get("policy"))
    except ValueError as e:
        raise ConfigError(str(e))

    # ---- 注册策略：精确白名单（旧代码任何其它值都会静默放开注册）----
    # 注意：只折叠「首尾空白」，不折叠大小写 —— 部署者写 "Invite"/"OPEN" 必须报错，
    # 否则一次大小写笔误就会在部署者以为关闭注册时把注册开放出去。
    mode = cfg.get("registration", "open")
    mode_trimmed = mode.strip() if isinstance(mode, str) else mode
    if not isinstance(mode, str) or mode_trimmed not in REGISTRATION_MODES:
        raise ConfigError(
            "registration 只能是 %s 之一，当前是 %r"
            % ("/".join(REGISTRATION_MODES), mode))
    cfg["registration"] = mode_trimmed

    # ---- CORS：显式来源 + 站点自身 ----
    origins = cfg.get("allow_origins") or []
    if isinstance(origins, str):
        origins = [origins]
    cfg["allow_origins"] = [str(o).strip() for o in origins if str(o).strip()]
    cfg["site_origin"] = resolve_site_origin(cfg)

    # ---- 数值项要给不出错的后备值（注意别用 x or fallback 吞掉显式的 0）----
    for key, fallback in (("max_concurrent_api", 200),
                          ("ui_ticket_per_ip_per_minute", 60),
                          ("request_per_host_per_minute", 12)):
        # 注意：变量名不能叫 raw —— 上面 raw 是整个配置字典，这里覆盖它会让
        # 后面的 policy 桥接读到数字再 .get() 抛异常（曾被 try/except 吞掉，
        # 表现为"policy 段显式值被顶层覆盖"）。
        _num = cfg.get(key, fallback)
        try:
            cfg[key] = fallback if _num is None or _num == "" else int(_num)
        except (TypeError, ValueError):
            cfg[key] = fallback
    # ---- 顶层键 → policy 段的通用桥接 ----
    #
    # 历史：早期版本把这些安全参数写在**配置顶层**（部署脚本、文档示例都这么写），
    # 后来统一收进 policy 段。但升级已有机器时，配置文件里仍是顶层写法——
    # 若不桥接，新版会静默用 policy 默认值，表现为：
    #   * trusted_proxies 拿不到 → 隧道来源校验把 Caddy 判成不可信，一直 403；
    #   * 限频/票据 TTL 等改动被忽略，部署者以为生效其实没生效。
    #
    # 规则：**policy 段显式写了就以 policy 为准**，否则退回顶层同名键。
    # 这样新老配置都能读，且迁移方向唯一（往 policy 段搬）。
    _BRIDGED_KEYS = (
        "trusted_proxies",
        "request_per_host_per_minute",
        "ui_ticket_ttl_seconds",
        "ui_ticket_cookie_name",
        "forward_authorization",
    )
    _explicit_policy = raw.get("policy") if isinstance(raw, dict) else None
    _explicit_policy = _explicit_policy if isinstance(_explicit_policy, dict) else {}
    for _k in _BRIDGED_KEYS:
        if _k in _explicit_policy or _k not in _raw_keys:
            continue
        _v = cfg.get(_k)
        if _v is not None:
            cfg["policy"][_k] = _v

    # 单主机限频：policy 是唯一真源，顶层值（若给了）已经通过上面的桥接进入 policy。
    # 这里再把 policy 的值回写到顶层，供仍读 cfg[...] 的旧调用点使用。
    cfg["request_per_host_per_minute"] = cfg["policy"]["request_per_host_per_minute"]
    return cfg


def resolve_site_origin(cfg: dict) -> str:
    """站点自身来源：显式 site_origin > https://<relay_host> > 空（只允许同源）。"""
    explicit = str(cfg.get("site_origin") or "").strip()
    if explicit:
        return explicit.rstrip("/")
    relay_host = str(cfg.get("relay_host") or "").strip()
    if relay_host:
        if "://" in relay_host:
            return relay_host.rstrip("/")
        return "https://" + relay_host.strip("/")
    return ""


def ensure_ticket_secret(cfg: dict, path: str, log=None) -> str:
    """取 UI 票据密钥；缺省时生成并写回配置文件（权限 600）。"""
    secret = str(cfg.get(_TICKET_SECRET_KEY) or "").strip()
    if secret:
        return secret
    secret = secrets.token_urlsafe(48)
    cfg[_TICKET_SECRET_KEY] = secret
    if not path:
        if log:
            log("未指定配置文件，ui_ticket_secret 仅本次进程有效（重启后票据失效）")
        return secret
    try:
        _write_back_secret(path, secret)
        if log:
            log("已生成 ui_ticket_secret 并写回 %s（权限 600）" % path)
    except OSError as e:
        if log:
            log("ui_ticket_secret 写回失败（%s），仅本次进程有效" % e)
    return secret


def _write_back_secret(path: str, secret: str) -> None:
    """只合并写回 ui_ticket_secret，不动配置里的其它键；原子替换 + 600。"""
    raw = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        try:
            raw = json.loads(text) if text.strip() else {}
        except ValueError:
            # 配置能被 load_config 读通，这里失败只能是并发写坏；不覆盖原文件
            raise OSError("无法解析现有配置，跳过写回")
        if not isinstance(raw, dict):
            raise OSError("配置根节点不是对象，跳过写回")
    raw[_TICKET_SECRET_KEY] = secret
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(raw, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def make_accounts(store: Store, policy: dict) -> Accounts:
    """Accounts 新版接受 policy=；老版没有就普通构造（不强行改别人的签名）。"""
    try:
        params = set(inspect.signature(Accounts).parameters)
    except (TypeError, ValueError):
        params = set()
    if "policy" in params:
        return Accounts(store._conn, policy=policy)
    accounts = Accounts(store._conn)
    with contextlib.suppress(Exception):
        if getattr(accounts, "policy", None) is None:
            accounts.policy = policy
    return accounts


def start_tunnel(host: str, port: int, store: Store, ui_limits: dict,
                 policy: dict, ui_ticket_secret: str, log=None):
    """启动 /ui 隧道服务。

    隧道层做 /ui 门禁时需要 policy 与票据密钥；但它是别的模块的签名，
    这里按实际参数逐个探测再传，旧版 4 参数签名也能继续用。
    """
    try:
        params = set(inspect.signature(start_tunnel_server).parameters)
    except (TypeError, ValueError):
        params = set()
    kwargs = {}
    if "policy" in params:
        kwargs["policy"] = policy
    # 隧道层把这个密钥叫 ticket_secret；早期约定叫 ui_ticket_secret。两个都认，
    # 否则票据密钥传不进去，/ui 门禁会永远验不过（全部 404）。
    for name in ("ticket_secret", "ui_ticket_secret"):
        if name in params:
            kwargs[name] = ui_ticket_secret
    for name in ("logger", "log"):
        if name in params and log is not None:
            kwargs[name] = log
    try:
        return start_tunnel_server(host, port, store, ui_limits, **kwargs)
    except TypeError as e:
        if not kwargs:
            raise
        # 探测失败（比如用了 **kwargs 之外的写法）就退回最保守的 4 参数调用
        if log:
            log("隧道服务不认额外参数（%s），退回基础签名" % e)
        return start_tunnel_server(host, port, store, ui_limits)


def make_logger(cfg):
    def log(msg: str) -> None:
        line = "[dsh-relay] " + str(msg)
        print(line, flush=True)
        try:
            with open(cfg["log"], "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass
    return log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="/etc/dsh-relay/config.json")
    ap.add_argument("--init-db", action="store_true")
    args = ap.parse_args()

    cfg = load_config(args.config)
    pol = cfg["policy"]

    store = Store(cfg["db"])
    with contextlib.suppress(Exception):
        if getattr(store, "policy", None) is None:
            store.policy = pol
    accounts = make_accounts(store, pol)
    if args.init_db:
        print("db ready:", cfg["db"])
        return

    log = make_logger(cfg)
    ticket_secret = ensure_ticket_secret(cfg, args.config, log)
    threading.Thread(target=sweep_loop, args=(store,), daemon=True,
                     kwargs={"accounts": accounts, "policy": pol}).start()
    tunnel_port = cfg.get("tunnel_port")
    if tunnel_port:
        ui_limits = dict(DEFAULT_UI_LIMITS)
        ui_limits.update(cfg.get("ui") or {})
        try:
            start_tunnel(cfg["host"], tunnel_port, store, ui_limits,
                         pol, ticket_secret, log)
        except OSError as e:
            log("隧道端口 %s 启动失败（轮询继续）: %s" % (tunnel_port, e))
    srv = serve(store, cfg["host"], int(cfg["port"]), logger=log,
                allow_origins=set(cfg["allow_origins"]),
                accounts=accounts, cfg=cfg, policy=pol,
                site_origin=cfg["site_origin"],
                ui_ticket_secret=ticket_secret)
    log("v%s listening on %s:%s (db=%s, registration=%s, cors=%s)"
        % (VERSION, cfg["host"], cfg["port"], cfg["db"], cfg["registration"],
           ",".join(sorted(cfg["allow_origins"])) or "<same-origin only>"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
