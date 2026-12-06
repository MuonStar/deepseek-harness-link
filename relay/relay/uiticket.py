"""UI 访问票据：把"账号会话"换成一段短时、只对某个主机有效的签名票据。

背景：`/ui/<host>/` 是 iframe 导航，带不了 `Authorization` 头，
所以不能直接用 `ses_` 会话令牌做门禁。本模块提供：
  - `issue()`：登录用户为自己名下主机签一张短时票（api 层调用）
  - `verify()`：隧道层校验票，并换成 `Path=/ui/<host>/` 的作用域 Cookie

票据格式：`v1.<b64url(payload_json)>.<b64url(hmac_sha256(secret, "v1." + b64payload))>`
payload: `{"u": <username>, "a": <account_id>, "e": <expire_epoch_seconds>}`

票据不携带任何密钥材料，只证明"该账号此刻有权访问该主机"。
"""

import base64
import hashlib
import hmac
import json
import time

VERSION = "v1"
COOKIE_NAME = "dsh-link-ui"
DEFAULT_TTL_SECONDS = 300


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign(secret: str, body: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256)
    return _b64e(mac.digest())


def issue(secret: str, username: str, account_id: int,
          ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    """签发一张只对 <username> 有效的短时票据。"""
    if not secret:
        raise ValueError("missing_secret")
    payload = {"u": str(username).lower(), "a": int(account_id),
               "e": int(time.time()) + max(1, int(ttl_seconds))}
    body = VERSION + "." + _b64e(json.dumps(payload, separators=(",", ":")).encode())
    return body + "." + _sign(secret, body)


def verify(secret: str, token: str) -> dict | None:
    """校验票据；通过返回 payload，否则返回 None（过期/签名错/格式错一律 None）。"""
    if not secret or not token:
        return None
    parts = str(token).split(".")
    if len(parts) != 3 or parts[0] != VERSION:
        return None
    body = parts[0] + "." + parts[1]
    try:
        expected = _sign(secret, body)
    except Exception:
        return None
    if not hmac.compare_digest(expected, parts[2]):
        return None
    try:
        payload = json.loads(_b64d(parts[1]).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    try:
        exp = int(payload.get("e") or 0)
        account_id = int(payload.get("a") or 0)
    except (TypeError, ValueError):
        return None
    if exp <= int(time.time()):
        return None
    username = str(payload.get("u") or "").lower()
    if not username or account_id <= 0:
        return None
    return {"username": username, "account_id": account_id, "exp": exp}
