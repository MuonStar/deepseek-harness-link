"""隧道传输边界加固测试：帧长度上限、请求头清洗、WS 协议回显。

跑法（任意平台都一样，本文件自包含）：

    python test/test_transport_hardening.py

背景（都是审计里实测过的风险）：
  1. FrameReader._fill() 会一直读到够为止。对端声明一个 2^40 的帧长度，
     就等于把中继内存交给对方 —— 必须在上限处直接断，而不是先收下来再说。
  2. 请求头原来是「原样收下再转发」，而被控端插件里的 http.request() 对非法头
     是**同步抛错**，会变成未处理的 Promise rejection 把 DSH 进程打死。
     入口必须按 RFC 7230 token 校验头名、剔除头值里的控制字符。
  3. WS 握手回显 Sec-WebSocket-Protocol 时是裸拼字符串（其余响应头都过
     head_ctrl 过滤），属于 CRLF 注入面。

覆盖：
  1. 正常帧仍能读出来（小帧 / 126 / 127 三种长度形态）
  2. 声明长度超过上限 -> ConnectionError（不进入读取循环）
  3. 分片数据在累计缓冲超限时同样断开
  4. 请求头：非法头名被丢弃、合法头保留
  5. 请求头：值里的控制字符被剔除（不是抛错）
  6. head_bytes 仍丢弃非法头名（回归）
"""

import io
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁

from relay import tunnel
from relay.tunnel import FrameReader, TunnelHandler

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


class FakeSock:
    """假 socket：把预置的字节一次性吐出来，让 FrameReader 以为收到了帧。"""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def recv(self, n):
        if self.pos >= len(self.data):
            return b""
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk


def frame_bytes(opcode, payload, fin=True):
    n = len(payload)
    b0 = (0x80 if fin else 0x00) | opcode
    if n < 126:
        return bytes([b0, n]) + payload
    if n < 65536:
        return bytes([b0, 126]) + n.to_bytes(2, "big") + payload
    return bytes([b0, 127]) + n.to_bytes(8, "big") + payload


def main():
    print("隧道传输加固测试")

    # ---------- 1. 正常帧 ----------
    def t_small_frame():
        rd = FrameReader(FakeSock(frame_bytes(1, b"hello")), max_frame_bytes=1024)
        op, payload = rd.read()
        assert (op, payload) == (1, b"hello"), (op, payload)
    check("小帧正常读出", t_small_frame)

    def t_126_frame():
        body = b"x" * 300
        rd = FrameReader(FakeSock(frame_bytes(2, body)), max_frame_bytes=4096)
        op, payload = rd.read()
        assert op == 2 and payload == body, (op, len(payload))
    check("126 长度形态正常读出", t_126_frame)

    def t_127_frame():
        body = b"y" * 70000
        rd = FrameReader(FakeSock(frame_bytes(2, body)), max_frame_bytes=200000)
        op, payload = rd.read()
        assert op == 2 and payload == body, (op, len(payload))
    check("127 长度形态正常读出", t_127_frame)

    # ---------- 2. 超限帧 ----------
    def t_huge_declared():
        # 只发帧头，声明 2^40 字节：必须在判断长度的地方就断开
        head = bytes([0x82, 127]) + (1 << 40).to_bytes(8, "big")
        rd = FrameReader(FakeSock(head), max_frame_bytes=4096)
        try:
            rd.read()
        except ConnectionError as e:
            assert "frame too large" in str(e), str(e)
            return
        raise AssertionError("声明 2^40 的帧应当被拒绝")
    check("超长声明帧被拒（不进读取循环）", t_huge_declared)

    def t_just_over():
        body = b"z" * 5000
        rd = FrameReader(FakeSock(frame_bytes(2, body)), max_frame_bytes=4096)
        try:
            rd.read()
        except ConnectionError as e:
            assert "frame too large" in str(e), str(e)
            return
        raise AssertionError("超过上限 1 字节的帧应当被拒绝")
    check("刚好越过上限的帧被拒", t_just_over)

    def t_buffer_grows():
        # 一个合法帧头 + 大量数据：缓冲超过 max_frame 后 _fill 也要断
        head = bytes([0x82, 127]) + (4096).to_bytes(8, "big")
        junk = b"q" * (200000)
        rd = FrameReader(FakeSock(head + junk), max_frame_bytes=4096)
        try:
            rd.read()
        except ConnectionError as e:
            assert "frame too large" in str(e), str(e)
            return
        raise AssertionError("缓冲持续增长时应当断开")
    check("缓冲增长超过上限时断开", t_buffer_grows)

    # ---------- 3. 请求头清洗 ----------
    def t_header_name_validation():
        raw = (b"GET / HTTP/1.1\r\n"
               b"Host: x\r\n"
               b"X-Good: 1\r\n"
               b"X(Bad: 2\r\n"
               b"X Bad: 3\r\n"
               b"\r\n")
        headers, err = TunnelHandler._read_headers(io.BytesIO(raw))
        assert err == 0, err
        assert headers.get("x-good") == "1", headers
        assert "x(bad" not in headers, headers
        assert "x bad" not in headers, headers
        assert headers.get("host") == "x", headers
    check("非法请求头名被丢弃、合法头保留", t_header_name_validation)

    def t_header_value_ctrl():
        raw = (b"GET / HTTP/1.1\r\n"
               b"X-Tab: a\tb\r\n"
               b"X-Del: c\x7fd\r\n"
               b"\r\n")
        headers, err = TunnelHandler._read_headers(io.BytesIO(raw))
        assert err == 0, err
        assert "\t" not in headers.get("x-tab", ""), repr(headers.get("x-tab"))
        assert "\x7f" not in headers.get("x-del", ""), repr(headers.get("x-del"))
    check("请求头值里的控制字符被剔除", t_header_value_ctrl)

    def t_headers_too_large():
        raw = b"GET / HTTP/1.1\r\n" + (b"X-Pad: " + b"p" * 100 + b"\r\n") * 400
        headers, err = TunnelHandler._read_headers(io.BytesIO(raw))
        assert err == 431, err
    check("超大请求头返回 431", t_headers_too_large)

    # ---------- 4. head_bytes 回归 ----------
    def t_head_bytes():
        out = tunnel.head_bytes(200, [("X-Ok", "1"), ("X(Bad", "2"), ("X-Ctl", "a\r\nb")])
        assert b"X-Ok: 1" in out, out
        assert b"X(Bad" not in out, out
        # 控制字符被剔除（不会产生新的头行）
        assert out.count(b"\r\n") >= 3, out
        assert b"a\r\nb" not in out.replace(b"\r\n\r\n", b""), out
    check("响应头组装仍过滤非法名与控制字符", t_head_bytes)

    print("")
    if FAIL:
        print("失败 %d 项" % FAIL)
        return 1
    print("通过 %d 项" % PASS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
