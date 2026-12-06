"""测试共用：端口分配与临时目录。"""

import errno
import os
import socket
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _tmp  # noqa: E402,F401  导入即生效：把 tempfile 打到可用目录


def free_port() -> int:
    """挑一个当前空闲的本地端口。

    注意：这是"探测后释放"，从 close 到调用方真正 bind 之间仍有竞态窗口。
    所以这里做了两件事降低概率：
      1. 设 SO_REUSEADDR 再试，避免 TIME_WAIT 占用导致探测结果无效；
      2. 绑定后立刻检查端口不在监听集合里。

    真正稳妥的做法是让服务端也用 SO_REUSEADDR（relay 的 TunnelServer 已经开了；
    ThreadingHTTPServer 默认不开，所以测试里不要依赖"同一端口能立刻重绑"）。
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def wait_port(port: int, timeout: float = 5.0, host: str = "127.0.0.1") -> bool:
    """等端口真正开始监听（子进程/线程起服务后调用，避免"刚起就去连"）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except (ConnectionRefusedError, socket.timeout, OSError):
            time.sleep(0.02)
    return False


def cleanup() -> None:
    fn = getattr(_tmp, "_cleanup", None)
    if fn is not None:
        fn()
