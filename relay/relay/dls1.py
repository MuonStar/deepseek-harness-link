"""DLS1 加解密（Python 端，必须与 Node 完全一致）。"""

import base64
import hashlib
import os

VERSION = "DLS1"
SALT_LEN = 16
IV_LEN = 12
TAG_LEN = 16
KEY_LEN = 32

# 必须与 Node 侧一致
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def derive_key(password: str, salt: bytes) -> bytes:
    """scrypt 派生 32 字节密钥。"""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        dklen=KEY_LEN,
        maxmem=SCRYPT_MAXMEM,
    )


class Dls1Error(Exception):
    """DLS1 加解密错误。"""


def encrypt(plaintext: str, password: str) -> str:
    """加密为 DLS1.xxx 单行字符串。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as e:
        raise Dls1Error("需要 cryptography 库：pip install cryptography") from e

    salt = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)
    key = derive_key(password, salt)
    aes = AESGCM(key)
    ct_with_tag = aes.encrypt(iv, plaintext.encode("utf-8"), None)
    # AESGCM 输出 ciphertext || tag
    ct = ct_with_tag[:-TAG_LEN]
    tag = ct_with_tag[-TAG_LEN:]
    blob = salt + iv + tag + ct
    return VERSION + "." + _b64url_encode(blob)


def decrypt(payload: str, password: str) -> str:
    """解密 DLS1.xxx；密码错误或密文被改会抛 Dls1Error。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as e:
        raise Dls1Error("需要 cryptography 库：pip install cryptography") from e

    if not isinstance(payload, str):
        raise Dls1Error("密文格式错误：不是字符串")
    dot = payload.find(".")
    if dot < 0:
        raise Dls1Error("密文格式错误：缺少版本前缀")
    version = payload[:dot]
    if version != VERSION:
        raise Dls1Error("不支持的密文版本：" + version)

    try:
        blob = _b64url_decode(payload[dot + 1:])
    except Exception as e:
        raise Dls1Error("密文 base64 解码失败") from e

    if len(blob) < SALT_LEN + IV_LEN + TAG_LEN:
        raise Dls1Error("密文长度不足")

    salt = blob[:SALT_LEN]
    iv = blob[SALT_LEN:SALT_LEN + IV_LEN]
    tag = blob[SALT_LEN + IV_LEN:SALT_LEN + IV_LEN + TAG_LEN]
    ct = blob[SALT_LEN + IV_LEN + TAG_LEN:]

    key = derive_key(password, salt)
    aes = AESGCM(key)
    try:
        pt = aes.decrypt(iv, ct + tag, None)
        return pt.decode("utf-8")
    except Exception as e:
        raise Dls1Error("解密失败：密码错误或密文被篡改") from e


# 说明：这里**不再**放密码强度策略。
#
# 早先 dls1.py 里有一套 Policy dataclass + check_password_strength()，
# 与 relay/policy.py 的 DEFAULT_POLICY / check_password() 是同一件事的两份实现，
# 默认值一开始就不一致（这里 12 位、accounts.create_account 只查 8 位），
# 曾导致"文档说 12 位、实际 8 位"的安全漂移。
#
# 现在策略只有 relay/policy.py 一处真源；本模块只保留 DLS1 的**字节格式**实现
# （derive_key / encrypt / decrypt），它存在的意义是让 Python 侧也能独立
# 验证 Node 端加密的黄金向量，保证跨语言兼容。
#
# 需要校验口令请直接用：
#     from .policy import check_password, DEFAULT_POLICY
#     ok, msg = check_password(pw, DEFAULT_POLICY)
