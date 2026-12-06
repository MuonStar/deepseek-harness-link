"""UI 票据单元测试：uiticket.issue/verify 的往返与全部拒绝路径。

跑法（任意平台都一样，本文件自包含、不依赖任何跑器）：

    python test/test_ticket.py

Windows 沙箱下同样直接跑即可（本文件不建临时目录，不需要 TEMP）。

覆盖：
  * 正常往返（payload 三字段、大小写归一、exp 落在预期区间）
  * 篡改 payload（改 u / 改 a / 改 e）——签名不再匹配
  * 篡改签名（改一个字符、清空、换 secret 重签、把 A 的签名挪到 B）
  * 过期（时间前进越界；exp 恰好等于 now 也算过期）
  * 错 secret / 空 secret（签发与校验两侧）
  * 跨主机改 u 字段
  * 格式类：空票、非 v1 版本、段数不对、payload 不是 JSON、payload 不是对象
"""

import base64
import json
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

from relay import uiticket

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


SECRET = "s3cr3t-for-test-only"
OTHER_SECRET = "another-secret-entirely"


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def split_token(token: str):
    """拆成 (version, payload_b64, sig_b64)。"""
    parts = token.split(".")
    assert len(parts) == 3, "票据段数不对：%r" % (token,)
    return parts[0], parts[1], parts[2]


def rebuild(payload_b64: str, sig_b64: str) -> str:
    return uiticket.VERSION + "." + payload_b64 + "." + sig_b64


def resign(payload_obj: dict, secret: str) -> str:
    """用给定 secret 重签一个 payload（只有知道 secret 的一方才能做这件事）。"""
    body = uiticket.VERSION + "." + b64e(
        json.dumps(payload_obj, separators=(",", ":")).encode())
    return body + "." + uiticket._sign(secret, body)


def main():
    # ---------------- 正常往返 ----------------
    def t_roundtrip():
        token = uiticket.issue(SECRET, "host-alpha", 7, ttl_seconds=300)
        assert token.count(".") == 2, token
        assert token.startswith("v1."), token
        got = uiticket.verify(SECRET, token)
        assert got is not None, "有效票据应通过"
        assert got["username"] == "host-alpha", got
        assert got["account_id"] == 7, got
        assert isinstance(got["exp"], int), got
        now = int(time.time())
        assert now < got["exp"] <= now + 300 + 2, got

    def t_case_normalized():
        token = uiticket.issue(SECRET, "Host-Alpha", 7)
        got = uiticket.verify(SECRET, token)
        assert got is not None, "大小写应归一后通过"
        assert got["username"] == "host-alpha", got

    def t_ttl_honored():
        t0 = int(time.time())
        token = uiticket.issue(SECRET, "host-alpha", 7, ttl_seconds=42)
        got = uiticket.verify(SECRET, token)
        assert got["exp"] >= t0 + 42, "exp 应等于 now+ttl：%r" % (got,)
        assert got["exp"] <= int(time.time()) + 42 + 1, got

    def t_default_ttl():
        t0 = int(time.time())
        token = uiticket.issue(SECRET, "host-alpha", 7)
        got = uiticket.verify(SECRET, token)
        assert got["exp"] >= t0 + uiticket.DEFAULT_TTL_SECONDS, got

    # ---------------- 篡改 payload ----------------
    def t_tamper_username():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, sig = split_token(token)
        payload = json.loads(b64d(payload_b64))
        payload["u"] = "host-beta"
        forged = rebuild(
            b64e(json.dumps(payload, separators=(",", ":")).encode()), sig)
        assert uiticket.verify(SECRET, forged) is None, "改 u 字段必须被拒"

    def t_tamper_account():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, sig = split_token(token)
        payload = json.loads(b64d(payload_b64))
        payload["a"] = 8
        forged = rebuild(
            b64e(json.dumps(payload, separators=(",", ":")).encode()), sig)
        assert uiticket.verify(SECRET, forged) is None, "改 a 字段必须被拒"

    def t_tamper_expiry():
        token = uiticket.issue(SECRET, "host-alpha", 7, ttl_seconds=1)
        _ver, payload_b64, sig = split_token(token)
        payload = json.loads(b64d(payload_b64))
        payload["e"] = payload["e"] + 100000
        forged = rebuild(
            b64e(json.dumps(payload, separators=(",", ":")).encode()), sig)
        assert uiticket.verify(SECRET, forged) is None, "延长 exp 必须被拒"

    def t_tamper_payload_garbage():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, _payload_b64, sig = split_token(token)
        forged = rebuild(b64e(b"not-json-at-all"), sig)
        assert uiticket.verify(SECRET, forged) is None, "payload 不是 JSON 必须被拒"

    def t_tamper_payload_not_object():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, _payload_b64, sig = split_token(token)
        forged = rebuild(b64e(b"[1,2,3]"), sig)
        assert uiticket.verify(SECRET, forged) is None, "payload 不是对象必须被拒"

    # ---------------- 篡改签名 ----------------
    def t_tamper_signature_byte():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, sig = split_token(token)
        flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
        assert uiticket.verify(SECRET, rebuild(payload_b64, flipped)) is None, \
            "签名改一个字符必须被拒"

    def t_tamper_signature_empty():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, _sig = split_token(token)
        assert uiticket.verify(SECRET, rebuild(payload_b64, "")) is None, \
            "空签名必须被拒"

    def t_tamper_signature_other_secret():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, _sig = split_token(token)
        payload = json.loads(b64d(payload_b64))
        forged = resign(payload, OTHER_SECRET)
        assert uiticket.verify(SECRET, forged) is None, "错 secret 签的票必须被拒"

    def t_signature_reuse_across_payloads():
        ta = uiticket.issue(SECRET, "host-alpha", 7)
        tb = uiticket.issue(SECRET, "host-beta", 7)
        _v1, _pa, sig_a = split_token(ta)
        _v2, payload_b, _sb = split_token(tb)
        assert uiticket.verify(SECRET, rebuild(payload_b, sig_a)) is None, \
            "签名换绑 payload 必须被拒"

    # ---------------- 过期 ----------------
    def t_expired_by_time():
        token = uiticket.issue(SECRET, "host-alpha", 7, ttl_seconds=1)
        real_time = time.time
        try:
            time.time = lambda: real_time() + 2      # 越过 1 秒有效期
            assert uiticket.verify(SECRET, token) is None, "过期票必须被拒"
        finally:
            time.time = real_time

    def t_exp_expiry_boundary():
        now = int(time.time())
        forged = resign({"u": "host-alpha", "a": 7, "e": now}, SECRET)
        assert uiticket.verify(SECRET, forged) is None, "exp == now 应算过期"

    def t_expiry_one_second_left():
        now = int(time.time())
        forged = resign({"u": "host-alpha", "a": 7, "e": now + 30}, SECRET)
        got = uiticket.verify(SECRET, forged)
        assert got is not None and got["exp"] == now + 30, got

    # ---------------- 错 secret ----------------
    def t_wrong_secret():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        assert uiticket.verify(OTHER_SECRET, token) is None, "错 secret 必须被拒"
        assert uiticket.verify(SECRET, token) is not None, "原 secret 仍应通过"

    def t_empty_secret():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        assert uiticket.verify("", token) is None, "空 secret 必须被拒"
        assert uiticket.verify(None, token) is None, "None secret 必须被拒"

    def t_issue_without_secret():
        try:
            uiticket.issue("", "host-alpha", 7)
        except ValueError as e:
            assert "missing_secret" in str(e), e
        else:
            raise AssertionError("空 secret 签发应抛 ValueError")

    # ---------------- 跨主机改 u ----------------
    def t_cross_host_u_field():
        token = uiticket.issue(SECRET, "host-alpha", 7)
        _ver, payload_b64, sig = split_token(token)
        payload = json.loads(b64d(payload_b64))
        payload["u"] = "host-beta"
        forged = rebuild(
            b64e(json.dumps(payload, separators=(",", ":")).encode()), sig)
        assert uiticket.verify(SECRET, forged) is None, \
            "跨主机改 u 字段必须被拒（签名覆盖 payload）"

    def t_cross_host_valid_but_wrong_host():
        token_beta = uiticket.issue(SECRET, "host-beta", 7)
        got = uiticket.verify(SECRET, token_beta)
        assert got is not None and got["username"] == "host-beta", got
        assert got["username"] != "host-alpha", got

    # ---------------- 格式类 ----------------
    def t_bad_formats():
        cases = [
            "", " ", "v1", "v1.", "v1.x", "v1.x.y.z",
            "v2." + base64.urlsafe_b64encode(b"{}").decode().rstrip("=") + ".sig",
            "abc.def.ghi",
        ]
        for c in cases:
            assert uiticket.verify(SECRET, c) is None, "非法格式 %r 必须被拒" % (c,)

    def t_none_token():
        assert uiticket.verify(SECRET, None) is None
        assert uiticket.verify(SECRET, "") is None

    def t_missing_fields():
        for payload in ({"u": "host-alpha"},
                        {"u": "", "a": 7, "e": 9999999999},
                        {"u": "host-alpha", "a": 0, "e": 9999999999},
                        {"u": "host-alpha", "a": -3, "e": 9999999999}):
            forged = resign(payload, SECRET)
            assert uiticket.verify(SECRET, forged) is None, \
                "缺字段/非法字段必须被拒：%r" % (payload,)

    def t_non_int_fields():
        for payload in ({"u": "host-alpha", "a": "abc", "e": 9999999999},
                        {"u": "host-alpha", "a": 7, "e": "abc"},
                        {"u": "host-alpha", "a": None, "e": 9999999999}):
            forged = resign(payload, SECRET)
            assert uiticket.verify(SECRET, forged) is None, \
                "非整数字段必须被拒：%r" % (payload,)

    def t_constants():
        assert uiticket.COOKIE_NAME == "dsh-link-ui"
        assert uiticket.VERSION == "v1"

    print("UI 票据（uiticket）单元测试")
    check("往返：payload 三字段齐全", t_roundtrip)
    check("往返：用户名大小写归一", t_case_normalized)
    check("往返：ttl 生效", t_ttl_honored)
    check("往返：默认 ttl 300s", t_default_ttl)
    check("篡改 payload.u", t_tamper_username)
    check("篡改 payload.a", t_tamper_account)
    check("篡改 payload.e（延长有效期）", t_tamper_expiry)
    check("篡改 payload 为非 JSON", t_tamper_payload_garbage)
    check("篡改 payload 为非对象", t_tamper_payload_not_object)
    check("篡改签名：改一个字符", t_tamper_signature_byte)
    check("篡改签名：清空", t_tamper_signature_empty)
    check("篡改签名：换 secret 重签", t_tamper_signature_other_secret)
    check("篡改签名：把 A 的签名挪到 B", t_signature_reuse_across_payloads)
    check("过期：时间前进越界", t_expired_by_time)
    check("过期：exp == now 边界", t_exp_expiry_boundary)
    check("未过期：还剩 30s 应通过", t_expiry_one_second_left)
    check("错 secret", t_wrong_secret)
    check("空 secret 校验", t_empty_secret)
    check("空 secret 签发抛错", t_issue_without_secret)
    check("跨主机：改 u 不重签", t_cross_host_u_field)
    check("跨主机：别的主机的合法票", t_cross_host_valid_but_wrong_host)
    check("非法格式一律拒", t_bad_formats)
    check("None / 空 token", t_none_token)
    check("缺字段 / 非法字段", t_missing_fields)
    check("字段类型不对（非整数）", t_non_int_fields)
    check("常量：COOKIE_NAME / VERSION", t_constants)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
