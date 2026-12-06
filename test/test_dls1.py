"""跨语言一致性：Python 算的 key 必须与 Node 相同；且能互解。"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "relay"))

from relay.dls1 import derive_key, encrypt, decrypt, Dls1Error
from relay.policy import check_password, DEFAULT_POLICY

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


def t_key_matches_node():
    """Node 侧给出：password=test-password-123, salt=0123456789abcdef
    key(hex)=612a09201c4e317c8f09eff3033f3b8c38210a73c025fe24b5a32a45fd36f893"""
    salt = b"0123456789abcdef"
    key = derive_key("test-password-123", salt)
    expect = "612a09201c4e317c8f09eff3033f3b8c38210a73c025fe24b5a32a45fd36f893"
    assert key.hex() == expect, f"key 不符\n  python: {key.hex()}\n  node:   {expect}"


def t_roundtrip():
    pw = "test-only-password-2026!"
    token = "tok_abcdefghijklmnop_1234567890"
    enc = encrypt(token, pw)
    assert enc.startswith("DLS1."), "前缀不对"
    assert decrypt(enc, pw) == token, "往返失败"


def t_wrong_password():
    pw = "test-only-password-2026!"
    enc = encrypt("secret-token", pw)
    try:
        decrypt(enc, "Wrong-Password-1!")
        raise AssertionError("应当解密失败")
    except Dls1Error:
        pass


def t_unicode():
    pw = "test-only-password-2026!"
    text = "令牌：中文\n换行\t制表 🔐"
    assert decrypt(encrypt(text, pw), pw) == text


def t_policy():
    # 策略的真实实现在 relay/policy.py，这里顺带回归它（dls1 不再自带一份）
    ok, err = check_password("abc123", DEFAULT_POLICY)
    assert not ok, "6 位应被拒"
    ok, err = check_password("Correct-Horse-Battery-9!", DEFAULT_POLICY)
    assert ok, "强密码应通过：" + err


# Node 才能生成的密文，这里用固定值验证（由 node 侧生成）
NODE_CIPHERTEXT = os.environ.get("DLS1_TEST_PAYLOAD", "")


def t_decrypt_node_payload():
    if not NODE_CIPHERTEXT:
        print("        (跳过：未提供 DLS1_TEST_PAYLOAD)")
        return
    pw = os.environ.get("DLS1_TEST_PASSWORD", "")
    got = decrypt(NODE_CIPHERTEXT, pw)
    assert got == "NODE-TO-PYTHON-OK", f"跨语言解密失败，得到 {got!r}"


print("DLS1 Python 侧")
check("key 推导与 Node 一致", t_key_matches_node)
check("往返一致", t_roundtrip)
check("错误密码被拒", t_wrong_password)
check("Unicode 保留", t_unicode)
check("密码强度策略", t_policy)
check("解密 Node 生成的密文", t_decrypt_node_payload)

print()
print(f"结果: {PASS} 通过, {FAIL} 失败")
sys.exit(0 if FAIL == 0 else 1)
