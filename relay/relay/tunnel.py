"""WSS 隧道服务：把 /ui/<host>/ 的 HTTP/SSE/WS 通过一条隧道转发到被控端插件。

与早期的按端口 TCP 转发不同，这里不依赖 SSH 或每主机端口：
被控端插件主动连 /dsh-tunnel（Bearer <user>.<secret>），中继按用户名寻路。

安全约束（都有安全默认值，全部可在 config.json 的 ui 段或 policy 段覆盖）：
  1. /ui/<host>/ 入口先验票据（Cookie 或 ?t=）并核对主机归属，任何不通过统一 404；
  2. /ui/<host>/__dsh-link/session 按来源 IP + 全局令牌桶限流（默认 10/min/IP、120/min 全局）；
  3. 响应头 / Set-Cookie / Location 全部结构化重写，防 CRLF 注入与跨主机越界；
  4. 上传路径先 unquote + 合并斜杠 + 拒绝 . / .. 段，再判白名单，绕不过去；
  5. /dsh-tunnel 只接受 policy.trusted_proxies 里的来源，X-Host 必填且必须与凭据一致；
  6. 每隧道并发上限、UI 与隧道连接槽位分开，超限 503。
"""
import base64
import hashlib
import ipaddress
import json
import os
import queue
import re
import socketserver
import struct
import threading
import time
import traceback
import urllib.parse
import weakref

try:  # 策略默认值只留一份，避免和 policy.py 漂移
    from .policy import DEFAULT_POLICY as _POLICY_DEFAULTS
except Exception:  # pragma: no cover - policy.py 缺失时的等价兜底
    _POLICY_DEFAULTS = {
        "ui_require_session": True,
        "ui_ticket_cookie_name": "dsh-link-ui",
        "forward_authorization": False,
        "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.1"],
    }

try:
    from .uiticket import verify as _verify_ticket
except Exception:  # pragma: no cover - 票据模块不可用时门禁一律拒绝
    _verify_ticket = None

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_BASE = 0x80000000
# 请求号基址必须 < WS_BASE：插件用 tag >= WS_BASE 区分 WS 帧与 HTTP body 帧。
# 低 30 位做计数器，因此 rid ∈ [0x40000000, 0x7FFFFFFF]、sid ∈ [0x80000000, 0xBFFFFFFF]，
# 两个区间由高位天然不相交，不会出现 rid/sid 冲突。
RID_BASE = 1 << 30
ID_MASK = 0x3FFFFFFF
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade", "host",
    "content-length",
}
# 不该跨信任域带给被控端的头；authorization 由 policy.forward_authorization 单独放行
FORWARD_DENY = {
    "authorization", "proxy-authorization", "x-forwarded-for",
    "x-forwarded-host", "forwarded", "x-real-ip",
}
REASONS = {
    101: "Switching Protocols", 200: "OK", 201: "Created", 204: "No Content",
    301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
    307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request",
    401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 408: "Request Timeout", 413: "Payload Too Large",
    415: "Unsupported Media Type", 429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
    504: "Gateway Timeout",
}

# /ui 传输策略。配置里写 ui 段落即可覆盖；上传只放行白名单扩展名。
# 每一项都是"安全默认值"，部署者可以在 /etc/dsh-relay/config.json 的 ui 段改。
DEFAULT_UI_LIMITS = {
    "max_body_bytes": 16 * 1024 * 1024,
    "upload_max_bytes": 10 * 1024 * 1024,
    "upload_path": "/api/session/uploadFileBinary",
    "upload_extensions": [
        "jpg", "jpeg", "png", "gif", "webp", "bmp", "avif", "heic", "heif",
    ],
    # 连接槽位：旧的 max_connections 仍被兼容（同时作为这两项的默认值）
    "max_ui_connections": 200,
    "max_tunnel_connections": 20,
    "max_inflight_per_tunnel": 32,
    "max_ws_per_tunnel": 16,
    "header_timeout_seconds": 20,
    "body_timeout_seconds": 60,
    # ---- /ui 门禁 ----
    "ui_require_session": True,          # 关掉退回"知道主机名即可访问"（仍统一 404）
    "ui_ticket_cookie_name": "dsh-link-ui",
    "ui_ticket_cookie_secure": True,
    "ui_ticket_cookie_samesite": "None",
    "ticket_secret": "",                 # 与 api 层共用的票据签名密钥；空 = 门禁一律拒绝
    # ---- 登录端点限流（0 = 关闭该项） ----
    "ui_session_per_ip_per_minute": 10,
    "ui_session_global_per_minute": 120,
    # ---- 日志 ----
    "ui_log_cookies": False,             # 默认不打印任何 Cookie 细节
    "deny_log_throttle_seconds": 60,
}

# 单帧上限：中继与插件之间只有 JSON 控制帧和小块 body 分片，16MB 足够宽裕。
# 没有这条时，对端声明一个超长帧就能让 _fill() 一直往内存里堆（审计发现）。
# 与 ui.max_body_bytes 解耦：后者是"转发的请求体"，这里是"单帧"，前者可以更大。
MAX_FRAME_BYTES = 16 * 1024 * 1024

DETACHED = weakref.WeakSet()      # 已交接给后台线程、不能被 shutdown_request 关闭的 socket
DETACH_LOCK = threading.Lock()
TUNNELS = {}
TUN_LOCK = threading.Lock()
IDS_LOCK = threading.Lock()
NEXT_ID = [0]

TICKET_SECRET = [""]
SECRET_LOCK = threading.Lock()
TICKET_ENV = "DSH_RELAY_TICKET_SECRET"

# 主机名白名单：主机名会进 Set-Cookie 的 Path 与 Location，必须先卡死字符集
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# 头里的控制字符一律剔除。原来只挡 CR/LF/NUL，但被控端插件的 http.request()
# 对 \x01..\x1f 同样抛 ERR_INVALID_CHAR —— 只挡三个字符仍会把异常漏给下游。
_CTL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
# RFC 7230 token（头名）。比 _TOKEN_RE 宽（含 !#$%&'*+^|~ 等），但不含冒号/空格/控制符。
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
NOT_FOUND_BODY = b"not found"


def set_ticket_secret(secret):
    """由入口（main.py）注入票据密钥；api 层签发、隧道层校验必须用同一个值。"""
    with SECRET_LOCK:
        TICKET_SECRET[0] = str(secret or "")


def ui_ticket_secret():
    """给 api.py 签发票据时复用同一份密钥。"""
    with SECRET_LOCK:
        return TICKET_SECRET[0]


def _resolve_ticket_secret(explicit, policy, limits):
    """优先级：显式参数 > policy > ui 段 > 环境变量 > 已注入值。"""
    for cand in (explicit,
                 (policy or {}).get("ticket_secret"),
                 (policy or {}).get("ui_ticket_secret"),
                 (limits or {}).get("ticket_secret"),
                 os.environ.get(TICKET_ENV)):
        if cand:
            return str(cand)
    return ui_ticket_secret()


def _next_id(is_ws):
    """rid/sid 共用低 30 位计数器，高位区分用途，天然无冲突。"""
    with IDS_LOCK:
        n = NEXT_ID[0] & ID_MASK
        NEXT_ID[0] = (NEXT_ID[0] + 1) & ID_MASK
    return (WS_BASE | n) if is_ws else (RID_BASE | n)


def detach(sock):
    with DETACH_LOCK:
        DETACHED.add(sock)


def normalize_ui_path(path):
    """unquote → 合并重复斜杠 → 拒绝 . / .. 段。不合规返回 None。"""
    try:
        raw = str(path)
    except Exception:
        return None
    if not raw.startswith("/"):
        return None
    try:
        decoded = urllib.parse.unquote(raw, errors="strict")
    except Exception:
        return None
    if "\\" in decoded or "\x00" in decoded:
        return None
    segs = []
    for seg in decoded.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            return None
        segs.append(seg)
    return "/" + "/".join(segs)


def _as_int(value, default, lo, hi):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


class FrameReader:
    """最小 WebSocket 帧读取器。

    **帧长度必须设上限**：长度字段来自对端，_fill() 会一直读到够为止，
    所以一个声明 2^40 的帧头就等于把中继内存交给对方（审计发现）。
    """

    def __init__(self, sock, max_frame_bytes=None):
        self.sock = sock
        self.buf = b""
        try:
            self.max_frame = int(max_frame_bytes or MAX_FRAME_BYTES)
        except (TypeError, ValueError):
            self.max_frame = MAX_FRAME_BYTES
        if self.max_frame < 1024:
            self.max_frame = MAX_FRAME_BYTES

    def _fill(self, n):
        if n > self.max_frame + 64:
            # 连"要读多少"都超限，直接断，不进循环
            raise ConnectionError("frame too large")
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("eof")
            self.buf += chunk
            if len(self.buf) > self.max_frame + 64:
                raise ConnectionError("frame too large")

    def read(self):
        self._fill(2)
        b0, b1 = self.buf[0], self.buf[1]
        opcode = b0 & 0x0F
        masked = (b1 >> 7) & 1
        ln = b1 & 0x7F
        off = 2
        if ln == 126:
            self._fill(4)
            ln = struct.unpack(">H", self.buf[2:4])[0]
            off = 4
        elif ln == 127:
            self._fill(10)
            ln = struct.unpack(">Q", self.buf[2:10])[0]
            off = 10
        if ln > self.max_frame:
            raise ConnectionError("frame too large (%d > %d)" % (ln, self.max_frame))
        if masked:
            self._fill(off + 4)
            mask = self.buf[off:off + 4]
            off += 4
        self._fill(off + ln)
        payload = self.buf[off:off + ln]
        if masked:
            payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.buf = self.buf[off + ln:]
        return opcode, payload


class WSConn:
    def __init__(self, sock, max_frame_bytes=None):
        self.sock = sock
        self.rd = FrameReader(sock, max_frame_bytes)
        self.lock = threading.Lock()
        self.closed = False

    def send_frame(self, opcode, payload=b""):
        if self.closed:
            return False
        hdr = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(127)
            hdr += struct.pack(">Q", n)
        with self.lock:
            try:
                self.sock.sendall(bytes(hdr) + payload)
                return True
            except OSError:
                self.closed = True
                return False

    def send_text(self, text):
        return self.send_frame(1, text.encode("utf-8"))

    def send_bin(self, data):
        return self.send_frame(2, data)

    def recv(self):
        while True:
            op, payload = self.rd.read()
            if op == 9:
                self.send_frame(10, payload)
                continue
            if op == 10:
                continue
            if op == 8:
                self.closed = True
            return op, payload

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


class Tunnel:
    """一条已建链的隧道。

    读线程**不在 __init__ 里启动**：必须由调用方在把 Tunnel 登记进 TUNNELS 之后
    调用 start()，否则读线程可能先看到 EOF 并把还没登记的隧道判死。
    """

    def __init__(self, sock, host, limits=None, policy=None):
        lim = limits or {}
        # 帧上限跟随 ui.max_body_bytes（+1MB 余量给分片与帧头），不低于默认值。
        frame_cap = _as_int(lim.get("max_body_bytes"), MAX_FRAME_BYTES,
                            1024, 512 * 1024 * 1024)
        self.ws = WSConn(sock, max_frame_bytes=max(MAX_FRAME_BYTES, frame_cap + 1024 * 1024))
        self.host = host
        self.reqs = {}
        self.wss = {}
        self.lock = threading.Lock()        # 保护 reqs / wss
        self.state_lock = threading.Lock()  # 保护 alive / started（_die 的 CAS）
        self.alive = True
        self.started = False
        self.max_inflight = _as_int(lim.get("max_inflight_per_tunnel"), 32, 1, 4096)
        self.max_ws = _as_int(lim.get("max_ws_per_tunnel"), 16, 1, 4096)

    def start(self):
        with self.state_lock:
            if self.started or not self.alive:
                return False
            self.started = True
        threading.Thread(target=self._reader, daemon=True).start()
        return True

    def send(self, obj):
        self.ws.send_text(json.dumps(obj, separators=(",", ":")))

    def _send_bin(self, tag, data):
        self.ws.send_bin(struct.pack(">I", tag) + data)

    def ws_count(self):
        with self.lock:
            return len(self.wss)

    def http(self, method, path, headers, body):
        """登记一个 HTTP 请求；超过并发上限返回 (None, None)。"""
        rid = _next_id(False)
        q = queue.Queue()
        with self.lock:
            if not self.alive or len(self.reqs) >= self.max_inflight:
                return None, None
            self.reqs[rid] = q
        self.send({"t": "req", "id": rid, "method": method,
                   "path": path, "headers": headers, "bodyLen": len(body)})
        for i in range(0, len(body), 65536):
            self._send_bin(rid, body[i:i + 65536])
        return rid, q

    def ws_open(self, path, headers):
        sid = _next_id(True)
        q = queue.Queue()
        with self.lock:
            if not self.alive or len(self.wss) >= self.max_ws:
                return sid, None, ("err", 503)
            self.wss[sid] = q
        self.send({"t": "ws-open", "sid": sid, "path": path, "headers": headers})
        try:
            ev = q.get(timeout=15)
        except queue.Empty:
            return sid, q, ("err", 504)
        return sid, q, ev

    def ws_frame(self, sid, opcode, payload):
        self.ws.send_bin(struct.pack(">I", sid) + bytes([opcode]) + payload)

    def finish_req(self, rid):
        with self.lock:
            self.reqs.pop(rid, None)

    def finish_ws(self, sid):
        with self.lock:
            self.wss.pop(sid, None)

    def _req_q(self, rid):
        with self.lock:
            return self.reqs.get(rid)

    def _ws_q(self, sid):
        with self.lock:
            return self.wss.get(sid)

    def _reader(self):
        try:
            while True:
                op, payload = self.ws.recv()
                if op == 8:
                    break
                if op == 1:
                    try:
                        msg = json.loads(payload.decode("utf-8"))
                    except ValueError:
                        continue
                    if not isinstance(msg, dict):
                        continue
                    t = msg.get("t")
                    if t in ("res-start", "res-end"):
                        q = self._req_q(msg.get("id"))
                        if q:
                            q.put((t, msg))
                    elif t in ("ws-open-ok", "ws-open-err"):
                        q = self._ws_q(msg.get("sid"))
                        if q:
                            q.put(("ok", None) if t == "ws-open-ok"
                                  else ("err", msg.get("status", 502)))
                    elif t == "ws-close":
                        q = self._ws_q(msg.get("sid"))
                        if q:
                            q.put(("close", None))
                elif op == 2 and len(payload) >= 4:
                    tag = struct.unpack(">I", payload[:4])[0]
                    data = payload[4:]
                    if tag >= WS_BASE:
                        q = self._ws_q(tag)
                        if q and data:
                            q.put(("frame", (data[0], data[1:])))
                    else:
                        q = self._req_q(tag)
                        if q:
                            q.put(("body", data))
        except (OSError, ConnectionError):
            pass
        except Exception:
            pass
        finally:
            self._die()

    def _die(self, expected=None):
        """关闭隧道。expected 做 CAS：只有"我以为还活着的那条"才会被关。"""
        if expected is not None and expected is not self:
            return False
        with self.state_lock:
            if not self.alive:
                return False
            self.alive = False
        with TUN_LOCK:
            if TUNNELS.get(self.host) is self:
                TUNNELS.pop(self.host, None)
        with self.lock:
            reqs, wss = self.reqs, self.wss
            self.reqs, self.wss = {}, {}
        for q in reqs.values():
            q.put(("error", "tunnel down"))
        for q in wss.values():
            q.put(("close", None))
        self.ws.close()
        print("[tunnel] %s down" % self.host, flush=True)
        return True


def rewrite_cookie(value, host):
    """结构化重写 Set-Cookie。

    丢掉 Domain（防止把 Cookie 种到中继主域上），
    强制 Path=/ui/<host>/、SameSite=None、Secure（iframe 跨站必需）。
    不做正则替换原文：属性顺序、引号、大小写都可能被利用绕过。
    """
    if not isinstance(value, str):
        return value
    parts = value.split(";")
    head = parts[0].strip()
    if not head or "=" not in head:
        return value
    name, _, val = head.partition("=")
    name = name.strip()
    val = val.strip()
    if not _TOKEN_RE.match(name):
        return value
    out = [name + "=" + val, "Path=/ui/%s/" % host, "SameSite=None", "Secure"]
    for seg in parts[1:]:
        seg = seg.strip()
        if not seg:
            continue
        k, _, v = seg.partition("=")
        lk = k.strip().lower()
        if lk in ("domain", "path", "samesite", "secure"):
            continue                       # 全部由上面统一重写
        if lk == "max-age" or lk == "expires":
            out.append("%s=%s" % ("Max-Age" if lk == "max-age" else "Expires",
                                  v.strip()))
        elif lk == "httponly":
            out.append("HttpOnly")
        else:
            out.append(seg)                # 未知属性保序透传，CRLF 由 head_bytes 兜底
    return "; ".join(out)


def rewrite_location(value, host):
    """把 Location 收回 /ui/<host>/ 之下；javascript: / data: 一律换成首页。"""
    if not isinstance(value, str):
        return value
    prefix = "/ui/%s" % host
    v = value.strip()
    low = v.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return prefix + "/"
    if v.startswith("//"):
        rest = v[2:]
        slash = rest.find("/")
        path = rest[slash:] if slash >= 0 else "/"
        return prefix + path
    if "://" in v:
        try:
            u = urllib.parse.urlsplit(v)
        except ValueError:
            return prefix + "/"
        path = u.path or "/"
        out = prefix + path
        if u.query:
            out += "?" + u.query
        if u.fragment:
            out += "#" + u.fragment
        return out
    if v.startswith("/"):
        return prefix + v
    return v


def head_bytes(status, pairs, close=True):
    lines = ["HTTP/1.1 %d %s\r\n" % (status, REASONS.get(status, "Unknown"))]
    for k, v in pairs:
        name = _CTL_RE.sub("", str(k)).strip()
        val = _CTL_RE.sub("", str(v)).strip()
        if not _TOKEN_RE.match(name):
            continue                        # 非法头名直接丢弃，绝不写进响应
        lines.append("%s: %s\r\n" % (name, val))
    if close:
        lines.append("Connection: close\r\n")
    lines.append("\r\n")
    return "".join(lines).encode("latin1", "replace")


def send_simple(sock, status, body, extra=None):
    pairs = [("Content-Type", "text/plain; charset=utf-8"),
             ("Content-Length", str(len(body)))]
    for k, v in (extra or ()):
        pairs.append((k, v))
    try:
        sock.sendall(head_bytes(status, pairs) + body)
    except OSError:
        pass


def not_found(sock):
    """所有门禁失败共用的 404：状态码、响应头、响应体完全一致。"""
    send_simple(sock, 404, NOT_FOUND_BODY)


class TokenBucket:
    """按 key 分的令牌桶。rate_per_minute <= 0 表示不限流（部署者可关）。"""

    def __init__(self, rate_per_minute, burst=None):
        try:
            rate = max(0.0, float(rate_per_minute)) / 60.0
        except (TypeError, ValueError):
            rate = 0.0
        self.rate = rate
        self.capacity = float(burst if burst is not None
                              else max(1.0, float(rate_per_minute or 1)))
        self.state = {}
        self.lock = threading.Lock()
        self.last_prune = time.monotonic()

    @property
    def enabled(self):
        return self.rate > 0.0

    def allow(self, key):
        if not self.enabled:
            return True
        now = time.monotonic()
        with self.lock:
            tokens, last = self.state.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            ok = tokens >= 1.0
            if ok:
                tokens -= 1.0
            self.state[key] = (tokens, now)
            if len(self.state) > 4096 and now - self.last_prune > 60:
                self.last_prune = now
                stale = [k for k, v in self.state.items() if now - v[1] > 600]
                for k in stale:
                    self.state.pop(k, None)
            return ok


class TunnelHandler(socketserver.BaseRequestHandler):
    store = None
    limits = DEFAULT_UI_LIMITS
    policy = dict(_POLICY_DEFAULTS)
    ui_session_ip_bucket = None
    ui_session_global_bucket = None

    # ---------------- 入口 ----------------

    def handle(self):
        sock = self.request
        self._pending_ticket_cookie = ""
        try:
            self._handle(sock)
        except (OSError, ValueError, ConnectionError):
            pass
        except Exception:
            # 兜底：线程异常不能让 socket 与槽位悬空（槽位在 finish_request 释放）
            try:
                traceback.print_exc()
            except Exception:
                pass
        finally:
            self._pending_ticket_cookie = ""

    def _handle(self, sock):
        lim = self.limits
        try:
            sock.settimeout(float(lim["header_timeout_seconds"]))
            f = sock.makefile("rb")
            line = f.readline(8192)
            if not line:
                return
            parts = line.decode("latin1").strip().split(" ", 2)
            if len(parts) != 3:
                return send_simple(sock, 400, b"bad request line")
            method, target, _ = parts
            headers, err = self._read_headers(f)
            if err:
                return send_simple(sock, err, b"header too large")
        except (OSError, ValueError, ConnectionError):
            return

        path, _, query = target.partition("?")
        if path == "/dsh-tunnel":
            sock.settimeout(None)
            return self.handle_tunnel(sock, headers)

        parts = path.split("/", 3)
        if len(parts) < 3 or parts[1] != "ui" or not parts[2]:
            return send_simple(sock, 404, b"use /ui/<host>/...")
        host = parts[2].lower()
        if not HOST_RE.match(host):
            # 非法主机名同样走统一 404，避免"格式错误 vs 不存在"的额外信号
            return not_found(sock)
        rest = "/" + (parts[3] if len(parts) > 3 else "")
        if query:
            rest += "?" + query

        # 1) 门禁：任何失败都是同一个 404
        ok, source = self._ui_gate(sock, host, headers, query)
        if not ok:
            return
        if source == "query":
            self._pending_ticket_cookie = self._ticket_cookie(host, query, headers)
        # 用规范化后的路径判登录端点：//x 与 %5f 之类的等价写法不能绕过限流
        norm = normalize_ui_path(rest.split("?", 1)[0]) or ""
        if method == "POST" and norm == "/__dsh-link/session":
            if not self._session_rate_ok(self._client_ip(headers)):
                return send_simple(sock, 429, b"too many login attempts",
                                   extra=[("Retry-After", "60")])

        # 2) 传输策略（先规范化路径再判，// 与 %2e%2e 之类都绕不过去）
        limit, err = self._body_policy(rest, query, headers)
        if err:
            return send_simple(sock, err, b"rejected by transfer policy")

        try:
            if headers.get("expect", "").lower() == "100-continue":
                sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            sock.settimeout(float(lim["body_timeout_seconds"]))
            body, err = self._read_body(f, headers, limit)
            sock.settimeout(None)
        except (OSError, ValueError, ConnectionError):
            return send_simple(sock, 408, b"request timeout")
        if err:
            return send_simple(sock, err, b"request body rejected")

        if headers.get("upgrade", "").lower() == "websocket":
            return self.handle_ws(sock, host, rest, headers)
        return self.handle_http(sock, method, host, rest, headers, body)

    # ---------------- 门禁 ----------------

    def _ui_gate(self, sock, host, headers, query):
        """返回 (是否放行, 票据来源)。不通过时已经回过统一的 404。"""
        if not self.policy.get("ui_require_session", True):
            return True, ""            # 旧行为：只查隧道是否存在（调用方统一 404）
        secret = ui_ticket_secret()
        if not secret or _verify_ticket is None:
            self._log_deny("no-secret",
                           "[tunnel] /ui 门禁已启用但缺少 ticket_secret，"
                           "所有 /ui 请求一律 404；请配置 ui.ticket_secret "
                           "或 policy.ticket_secret（或环境变量 " + TICKET_ENV + "）")
            not_found(sock)
            return False, ""

        name = str(self.policy.get("ui_ticket_cookie_name")
                   or self.limits.get("ui_ticket_cookie_name")
                   or "dsh-link-ui")
        token, source = "", ""
        ck = self._cookie_value(headers, name)
        if ck:
            token, source = ck, "cookie"
        else:
            qs = urllib.parse.parse_qs(query or "", keep_blank_values=True)
            cand = str((qs.get("t") or [""])[0]).strip()
            if cand:
                token, source = cand, "query"

        payload = _verify_ticket(secret, token) if token else None
        if not payload:
            return self._deny(sock, host, "bad_ticket")
        if str(payload.get("username") or "").lower() != host:
            return self._deny(sock, host, "ticket_host_mismatch")
        try:
            acc = int(payload.get("account_id") or 0)
        except (TypeError, ValueError):
            acc = 0
        owner = None
        try:
            if self.store is not None:
                owner = self.store.owner_of(host)
        except Exception:
            owner = None
        if owner is None or acc <= 0:
            return self._deny(sock, host, "ticket_not_owner")
        try:
            if int(owner) != acc:
                return self._deny(sock, host, "ticket_not_owner")
        except (TypeError, ValueError):
            return self._deny(sock, host, "ticket_not_owner")
        return True, source

    def _deny(self, sock, host, reason):
        self._log_deny("deny:" + host, "[tunnel] /ui 拒绝 %s (%s)" % (host, reason))
        not_found(sock)
        return False, ""

    def _log_deny(self, key, msg):
        window = _as_int(self.limits.get("deny_log_throttle_seconds"), 60, 0, 86400)
        if window <= 0:
            print(msg, flush=True)
            return
        now = time.monotonic()
        with _DENY_LOG_LOCK:
            last = _DENY_LOG.get(key)
            if last is not None and now - last < window:
                return
            _DENY_LOG[key] = now
            if len(_DENY_LOG) > 4096:
                _DENY_LOG.clear()
                _DENY_LOG[key] = now
        print(msg, flush=True)

    @staticmethod
    def _cookie_value(headers, name):
        raw = headers.get("cookie") or ""
        for seg in raw.split(";"):
            k, _, v = seg.strip().partition("=")
            if k == name:
                return v.strip()
        return ""

    def _ticket_cookie(self, host, query, headers):
        """从 ?t= 换成 Path=/ui/<host>/ 的限定 Cookie，后续子资源才带得上票。"""
        qs = urllib.parse.parse_qs(query or "", keep_blank_values=True)
        token = str((qs.get("t") or [""])[0]).strip()
        if not token:
            return ""
        name = str(self.policy.get("ui_ticket_cookie_name")
                   or self.limits.get("ui_ticket_cookie_name")
                   or "dsh-link-ui")
        if not _TOKEN_RE.match(name):
            return ""
        secure = bool(self.limits.get("ui_ticket_cookie_secure", True))
        samesite = str(self.limits.get("ui_ticket_cookie_samesite") or "None")
        if samesite.lower() not in ("none", "lax", "strict"):
            samesite = "None"
        max_age = _as_int(self.policy.get("ui_ticket_ttl_seconds"), 300, 30, 86400)
        out = "%s=%s; Path=/ui/%s/; HttpOnly; Max-Age=%d; SameSite=%s" % (
            name, token, host, max_age, samesite)
        if secure:
            out += "; Secure"
        return out

    # ---------------- 来源与限流 ----------------

    def _trusted_source(self, ip):
        entries = self.policy.get("trusted_proxies") or []
        if isinstance(entries, (str, bytes)):
            entries = [entries]
        ip = str(ip or "")
        if not ip:
            return False
        for ent in entries:
            ent = str(ent).strip()
            if not ent:
                continue
            if ent == "*" or ent == ip:
                return True
            if "/" in ent:
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(
                            ent, strict=False):
                        return True
                except ValueError:
                    continue
        return False

    def _client_ip(self, headers):
        """只在直连对端可信时采信 XFF；取法必须与 api._ip() 完全一致。

        从右往左找第一个**不在可信代理集合里**的地址：那才是真实客户端。
        早先这里直接取 split(",")[-1]，而 Caddy 追加的是它自己的地址，
        于是当链是 "1.2.3.4, 127.0.0.1" 时：
          - 隧道层归因到 127.0.0.1（代理自己）
          - api 层归因到 1.2.3.4（真实客户端）
        两层不一致的直接后果是登录限流桶被 keyed 到代理 IP，
        所有客户端共用同一个桶，一个人就能把别人的登录配额打满。
        """
        try:
            peer = str(self.client_address[0])
        except Exception:
            peer = ""
        if peer and self._trusted_source(peer):
            xff = (headers.get("x-forwarded-for") or "").strip()
            if xff:
                chain = [p.strip() for p in xff.split(",") if p.strip()]
                for addr in reversed(chain):
                    if not self._trusted_source(addr):
                        return addr
                if chain:      # 整条链都可信：退回最左（代理自己填的第一个）
                    return chain[0]
        return peer

    def _session_rate_ok(self, ip):
        g = self.ui_session_global_bucket
        b = self.ui_session_ip_bucket
        if g is not None and not g.allow("__global__"):
            return False
        if b is not None and not b.allow(ip or "unknown"):
            return False
        return True

    # ---------------- 请求解析 ----------------

    @staticmethod
    def _read_headers(f, limit_bytes=32768):
        """读请求头。

        头名按 RFC 7230 token 校验、头值剔除控制字符后才收下。原来这里是
        「原样收下再转发」，而被控端插件里的 http.request() 对非法头是**同步抛错**，
        会变成未处理的 Promise rejection 把 DSH 进程打死（审计发现）。入口挡掉比
        出口兜底可靠，也不会把脏头传进被控端。
        """
        headers = {}
        total = 0
        while True:
            h = f.readline(8192)
            total += len(h)
            if total > limit_bytes:
                return headers, 431
            if not h or h in (b"\r\n", b"\n"):
                return headers, 0
            k, _, v = h.decode("latin1").partition(":")
            name = k.strip().lower()
            if not name or not _HEADER_NAME_RE.match(name):
                # 非法头名：只丢掉这一条，不因为一个脏头就拒掉整个请求
                # （各种非标准客户端头不该让整次导航失败）
                continue
            headers[name] = _CTL_RE.sub("", v.strip())

    def _body_policy(self, rest, query, headers):
        """返回 (允许的字节数, 错误码)。只对 DSH 的上传接口做类型白名单。"""
        lim = self.limits
        path = normalize_ui_path(rest.split("?", 1)[0])
        if path is None:
            return 0, 400
        upload_path = normalize_ui_path(str(lim.get("upload_path") or ""))
        if not upload_path or path != upload_path:
            return int(lim["max_body_bytes"]), 0

        ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/octet-stream" and not ctype.startswith("image/"):
            return 0, 415

        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        name = str((qs.get("name") or [""])[0])
        if "/" in name or "\\" in name or "\x00" in name:
            return 0, 415
        ext = os.path.splitext(name)[1].lower().lstrip(".")
        allowed = {str(e).lower().lstrip(".") for e in
                   (lim.get("upload_extensions") or ())}
        if not ext or ext not in allowed:
            return 0, 415
        return int(lim["upload_max_bytes"]), 0

    def _read_body(self, f, headers, limit):
        te = (headers.get("transfer-encoding") or "").lower()
        if "chunked" in te:
            return self._read_chunked(f, limit)

        raw = headers.get("content-length")
        if raw is None:
            return b"", 0
        try:
            n = int(raw)
        except ValueError:
            return b"", 400
        if n < 0:
            return b"", 400
        if n > limit:
            # 丢弃一小段再拒绝，避免客户端还在发送时吃 RST 而读不到 413
            self._discard(f, min(n, 2 * 1024 * 1024))
            return b"", 413
        body = f.read(n)
        if len(body) != n:
            return b"", 400
        return body, 0

    @staticmethod
    def _discard(f, n):
        while n > 0:
            chunk = f.read(min(65536, n))
            if not chunk:
                return
            n -= len(chunk)

    @staticmethod
    def _read_chunked(f, limit):
        out = bytearray()
        while True:
            line = f.readline(1024)
            if not line:
                return b"", 400
            try:
                n = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                return b"", 400
            if n < 0:
                return b"", 400
            if n == 0:
                while True:
                    trailer = f.readline(8192)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                return bytes(out), 0
            if len(out) + n > limit:
                return b"", 413
            data = f.read(n)
            if len(data) != n:
                return b"", 400
            out += data
            if f.read(2) != b"\r\n":     # chunk 必须严格以 CRLF 结束
                return b"", 400

    def _auth(self, headers):
        raw = headers.get("authorization", "")
        if not raw.startswith("Bearer "):
            return ""
        token = raw[len("Bearer "):]
        if "." not in token:
            return ""
        user, secret = token.split(".", 1)
        user = user.lower()
        if not user or not self.store or not self.store.auth(user, secret):
            return ""
        return user

    # ---------------- 隧道建链 ----------------

    def handle_tunnel(self, sock, headers):
        peer = ""
        try:
            peer = str(self.client_address[0])
        except Exception:
            pass
        if not self._trusted_source(peer):
            return send_simple(sock, 403, b"forbidden source")
        host = self._auth(headers)
        if not host:
            return send_simple(sock, 401, b"unauthorized")
        claimed = (headers.get("x-host") or "").strip().lower()
        if not claimed:
            return send_simple(sock, 400, b"missing x-host")
        if claimed != host:
            return send_simple(sock, 403, b"host mismatch")
        key = headers.get("sec-websocket-key")
        if not key:
            return send_simple(sock, 400, b"missing key")

        max_tunnels = _as_int(self.limits.get("max_tunnel_connections"), 20, 1, 4096)
        if host not in TUNNELS and len(TUNNELS) >= max_tunnels:
            return send_simple(sock, 503, b"too many tunnels")

        accept = base64.b64encode(
            hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
        sock.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
        detach(sock)

        # 竞态修复：构造（不启线程）→ 同一把锁内换表 → 启动读线程 → 锁外关旧的
        tun = Tunnel(sock, host, self.limits, self.policy)
        with TUN_LOCK:
            old = TUNNELS.get(host)
            TUNNELS[host] = tun
        tun.start()
        if old is not None and old is not tun:
            old._die(expected=old)
        print("[tunnel] %s up" % host, flush=True)

    # ---------------- 转发 ----------------

    def _ticket_cookie_name(self):
        """UI 门禁票据的 Cookie 名（policy 段优先，其次 ui 段）。"""
        return str(self.policy.get("ui_ticket_cookie_name")
                   or self.limits.get("ui_ticket_cookie_name")
                   or "dsh-link-ui")

    def _session_cookie_name(self):
        """账号会话 Cookie 名（api 层下发的那一个，Path=/ 会随 /ui 请求一起发过来）。"""
        return str(self.policy.get("session_cookie_name") or "dsh-link-session")

    def _strip_relay_cookies(self, raw):
        """从 Cookie 头里摘掉中继自己的凭证，只把业务 Cookie 交给被控端。

        要摘两条：
          * 门禁票据：浏览器与中继之间的凭证，被控端 DSH 用不到也不该看到；
          * 账号会话：api 层下发的 Cookie 是 Path=/（反代剥掉了挂载前缀，
            relay 写不出更窄的 Path），所以它会跟着 /ui/<host>/ 请求进来。
            不摘就等于把中继账号令牌送进被控端机器的应用日志/崩溃转储。
        """
        names = {self._ticket_cookie_name(), self._session_cookie_name()}
        kept = []
        for seg in (raw or "").split(";"):
            seg = seg.strip()
            if not seg:
                continue
            if seg.partition("=")[0].strip() in names:
                continue
            kept.append(seg)
        return "; ".join(kept)

    def _fwd(self, headers, drop_ws=False):
        keep_auth = bool(self.policy.get("forward_authorization", False))
        out = {}
        for k, v in headers.items():
            lk = k.lower()
            if lk in HOP or lk == "expect":
                continue
            if lk in FORWARD_DENY and not (lk == "authorization" and keep_auth):
                continue
            if drop_ws and lk.startswith("sec-websocket-"):
                continue
            if lk == "cookie":
                v = self._strip_relay_cookies(v)
                if not v:
                    # 全是中继自己的凭证 -> 整条头都不发，别给上游一个空 Cookie
                    continue
            out[lk] = v
        return out

    def _lookup(self, sock, host):
        tun = TUNNELS.get(host)
        if tun is not None and tun.alive:
            return tun
        if self.policy.get("ui_require_session", True):
            # 走到这里说明门禁已放行（票据有效且主机归属本人），
            # 告知"离线"不会泄露别人的主机是否存在，可保留诊断价值。
            # 同时把 ?t= 换来的作用域 Cookie 一起下发：否则用户在被控端关机时
            # 打开页面拿到 502，票没落盘；等机器恢复在线后子资源请求全都 404，
            # 必须重新取票才能恢复。
            extra = []
            if self._pending_ticket_cookie:
                extra.append(("Set-Cookie", self._pending_ticket_cookie))
                self._pending_ticket_cookie = ""
            send_simple(sock, 502, b"host offline", extra=extra)
        else:
            # 旧行为：能查到的隧道照常转发；查不到（不存在 / 离线）统一 404，
            # 不再用 502 把"在线与否"这个信号暴露出去
            not_found(sock)
        return None

    def _flag(self, name, default=False):
        """布尔开关：policy 段优先，其次 ui 段，最后用默认值。"""
        for src in (self.policy, self.limits):
            if isinstance(src, dict) and name in src:
                return bool(src[name])
        return bool(default)

    def handle_http(self, sock, method, host, rest, headers, body):
        tun = self._lookup(sock, host)
        if tun is None:
            return
        fwd = self._fwd(headers)
        rid, q = tun.http(method, rest, fwd, body)
        if rid is None:
            return send_simple(sock, 503, b"too many requests")
        try:
            ev = q.get(timeout=60)
        except queue.Empty:
            tun.finish_req(rid)
            return send_simple(sock, 504, b"gateway timeout")
        if ev[0] != "res-start":
            tun.finish_req(rid)
            return send_simple(sock, 502, b"bad gateway")
        msg = ev[1]
        status = msg.get("status", 502)
        pairs = []
        log_cookies = self._flag("ui_log_cookies", False)
        if self._pending_ticket_cookie:
            pairs.append(("Set-Cookie", self._pending_ticket_cookie))
        clen = None
        for k, v in msg.get("headers", []):
            lk = k.lower()
            if lk in ("connection", "keep-alive", "transfer-encoding",
                      "content-length"):
                if lk == "content-length":
                    try:
                        clen = int(v)
                    except ValueError:
                        clen = None
                continue
            if lk == "set-cookie":
                v = rewrite_cookie(v, host)
                if log_cookies:
                    nm = v.split(";", 1)[0].partition("=")[0]
                    print("[cookie] %s set %s path=%s"
                          % (host, nm.strip(),
                             "yes" if "Path=/ui/%s/" % host in v else "no"),
                          flush=True)
            elif lk == "location":
                v = rewrite_location(v, host)
            pairs.append((k, v))
        bodyless = status in (204, 304) or method == "HEAD"
        try:
            if bodyless:
                pairs.append(("Content-Length", "0"))
                sock.sendall(head_bytes(status, pairs))
            elif clen is not None:
                sock.sendall(head_bytes(status, pairs))
                while True:
                    ev = q.get(timeout=600)
                    if ev[0] == "body":
                        sock.sendall(ev[1])
                    else:
                        break
            else:
                pairs.append(("Transfer-Encoding", "chunked"))
                sock.sendall(head_bytes(status, pairs))
                while True:
                    ev = q.get(timeout=600)
                    if ev[0] == "body":
                        data = ev[1]
                        if data:
                            sock.sendall(("%x\r\n" % len(data)).encode()
                                         + data + b"\r\n")
                    else:
                        break
                sock.sendall(b"0\r\n\r\n")
        except (queue.Empty, OSError):
            pass
        finally:
            tun.finish_req(rid)
        if log_cookies:
            ck = headers.get("cookie") or ""
            n_ck = sum(1 for seg in ck.split(";")
                       if seg.strip().startswith("dsh-auth-"))
            print("[http] %s %s -> %d (%d bytes req) dsh-auth-cookies=%d sfs=%s"
                  % (host, rest.split("?", 1)[0], status, len(body), n_ck,
                     headers.get("sec-fetch-site", "-")), flush=True)
        else:
            print("[http] %s %s -> %d (%d bytes req) sfs=%s"
                  % (host, rest.split("?", 1)[0], status, len(body),
                     headers.get("sec-fetch-site", "-")), flush=True)

    def handle_ws(self, sock, host, rest, headers):
        tun = self._lookup(sock, host)
        if tun is None:
            return
        key = headers.get("sec-websocket-key")
        if not key:
            return send_simple(sock, 400, b"missing key")
        if tun.ws_count() >= tun.max_ws:
            return send_simple(sock, 503, b"too many websockets")
        accept = base64.b64encode(
            hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
        # 回显客户端给的 subprotocol：必须清洗，否则是 CRLF 注入面
        # （其余响应头都走 head_bytes 的 _CTL_RE 过滤，唯独这里原来是裸拼）。
        proto = _CTL_RE.sub("", str(headers.get("sec-websocket-protocol") or ""))
        extra = "Sec-WebSocket-Protocol: %s\r\n" % proto if proto else ""
        if self._pending_ticket_cookie:
            extra += "Set-Cookie: %s\r\n" % self._pending_ticket_cookie
        sock.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + accept + "\r\n" + extra + "\r\n").encode())
        detach(sock)
        fwd = self._fwd(headers, drop_ws=True)
        sid, q, st = tun.ws_open(rest, fwd)
        browser = WSConn(sock)
        if q is None:
            browser.send_frame(8, b"")
            browser.close()
            print("[ws] %s %s rejected (inflight limit)" % (host, rest.split("?", 1)[0]),
                  flush=True)
            return
        if st[0] != "ok":
            browser.send_frame(8, b"")
            browser.close()
            tun.finish_ws(sid)
            print("[ws] %s %s rejected (%s)" % (host, rest.split("?", 1)[0], st[1]),
                  flush=True)
            return
        print("[ws] %s %s open sid=%d" % (host, rest.split("?", 1)[0], sid), flush=True)

        def up():
            try:
                while True:
                    op, payload = browser.recv()
                    tun.ws_frame(sid, op, payload)
                    if op == 8:
                        break
            except (OSError, ConnectionError):
                pass
            finally:
                tun.send({"t": "ws-close", "sid": sid})
                tun.finish_ws(sid)
                browser.close()

        def down():
            try:
                while True:
                    ev = q.get()
                    if ev[0] == "frame":
                        op, payload = ev[1]
                        browser.send_frame(op, payload)
                        if op == 8:
                            break
                    else:
                        break
            except OSError:
                pass
            finally:
                browser.close()

        threading.Thread(target=up, daemon=True).start()
        threading.Thread(target=down, daemon=True).start()


_DENY_LOG = {}
_DENY_LOG_LOCK = threading.Lock()


class TunnelServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler, store, limits=None, policy=None,
                 ticket_secret=None):
        explicit = dict(limits or {})
        merged = dict(DEFAULT_UI_LIMITS)
        merged.update(explicit)

        # 旧键兼容：部署者还写着 max_connections 时，同时作为两类槽位的默认值
        legacy = explicit.get("max_connections")
        if legacy is not None:
            legacy = _as_int(legacy, 200, 1, 65535)
            if "max_ui_connections" not in explicit:
                merged["max_ui_connections"] = legacy
            if "max_tunnel_connections" not in explicit:
                merged["max_tunnel_connections"] = legacy

        pol = dict(_POLICY_DEFAULTS)
        if isinstance(policy, dict):
            for k, v in policy.items():
                if v is not None:
                    pol[k] = v
        # ui 段也能覆盖这几项，部署者不用改代码就有一个统一入口
        for key in ("ui_require_session", "ui_ticket_cookie_name",
                    "ticket_secret", "forward_authorization", "trusted_proxies"):
            if explicit.get(key) is not None:
                pol[key] = explicit[key]

        resolved = _resolve_ticket_secret(ticket_secret, pol, merged)
        if resolved:
            set_ticket_secret(resolved)

        handler.store = store
        handler.limits = merged
        handler.policy = pol
        handler.ui_session_ip_bucket = TokenBucket(
            merged.get("ui_session_per_ip_per_minute", 10))
        handler.ui_session_global_bucket = TokenBucket(
            merged.get("ui_session_global_per_minute", 120))

        self.limiter = threading.BoundedSemaphore(
            _as_int(merged.get("max_ui_connections"), 200, 1, 65535))
        # 已占用槽位的 socket 用弱集合登记：既能幂等释放，也不会阻止回收。
        # 必须是实例级——模块级会在多实例（测试/多端口）之间互相清空。
        self._held = weakref.WeakSet()
        self._held_lock = threading.Lock()
        super().__init__(addr, handler)

    def process_request(self, request, client_address):
        if not self.limiter.acquire(blocking=False):
            try:
                send_simple(request, 503, b"too many connections")
            finally:
                self.shutdown_request(request)
            return
        with self._held_lock:
            self._held.add(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release(request)
            raise

    def _release(self, request):
        """幂等释放槽位：无论走多少条异常路径，都不会漏槽位也不会重复释放。"""
        with self._held_lock:
            held = request in self._held
            if held:
                self._held.discard(request)
        if held:
            try:
                self.limiter.release()
            except ValueError:
                pass

    def finish_request(self, request, client_address):
        try:
            super().finish_request(request, client_address)
        finally:
            # 注意：DETACHED 的 discard 必须留在 shutdown_request 里。
            # socketserver 的顺序是 finish_request → shutdown_request，
            # 在这里 discard 会让"已交接的 socket"重新被判为需要关闭，
            # 直接把隧道/WS 打断。弱集合本身在对象回收时自动清理。
            self._release(request)

    def shutdown_request(self, request):
        with DETACH_LOCK:
            skip = request in DETACHED
            if skip:
                DETACHED.discard(request)
        if skip:
            return
        super().shutdown_request(request)


def start_tunnel_server(host, port, store, limits=None, policy=None,
                        ticket_secret=None):
    srv = TunnelServer((host, int(port)), TunnelHandler, store, limits,
                       policy=policy, ticket_secret=ticket_secret)
    thread = threading.Thread(
        target=srv.serve_forever, name="dsh-tunnel", daemon=True)
    thread.start()
    print("[tunnel] listening %s:%d" % (host, int(port)), flush=True)
    return srv
