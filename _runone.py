"""整套测试的统一跑器（Windows 上用这个跑**全部**套件）。

用法（在本目录 dsh-link/ 下执行）：

    python _runone.py test_relay
    python _runone.py test_ticket
    python _runone.py all            # 依次跑下面 RUN_ALL 里的全部套件

设计要点
--------
**每个套件跑在独立子进程里**，不是用 runpy 在同一个进程内连续执行。

原因：这些测试每个都会起真实的 HTTP/TCP 服务（RelayHandler、隧道服务器），
同一个进程里连着跑会互相污染：
  · RelayHandler 的状态是**类属性**（policy / cfg / ui_ticket_secret），
    后一个套件的 serve() 会覆盖前一个，导致偶发行为漂移；
  · 上一个套件没完全关掉的监听端口/连接会让下一个套件收到 WinError 10053
    （"现有连接被远程主机强迫关闭"），表现为随机失败。
子进程隔离后每个套件都从干净状态开始，失败也可复现。

临时目录策略仍在 test/_tmp.py 里，本文件不重复实现。
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEST_DIR = os.path.join(HERE, "test")

#: 跑 all 时的顺序：先原有套件，再新增套件
RUN_ALL = [
    "test_relay",
    "test_accounts",
    "test_hardening",
    "test_limits",
    "test_cors",
    "test_dls1",
    "test_bind",
    "test_ticket",
    "test_atomic",
    "test_ui_gate",
    "test_accounts_v2",
    "test_ui_ticket_api",
    "test_session_cookie",
    "test_transport_hardening",
    "test_registration_hardening",
]


def run_one(name: str, quiet: bool = False) -> int:
    target = os.path.join(TEST_DIR, name + ".py")
    if not os.path.exists(target):
        print("no such test file: " + target)
        return 2
    # 用当前解释器起子进程；cwd 固定在 dsh-link/，让 test 里的相对路径一致
    cmd = [sys.executable, target]
    if quiet:
        return subprocess.call(cmd, cwd=HERE,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    return subprocess.call(cmd, cwd=HERE)


def run_all() -> int:
    failed = []
    for name in RUN_ALL:
        print("\n" + "=" * 60)
        print("RUN " + name)
        print("=" * 60)
        code = run_one(name)
        if code != 0:
            failed.append((name, code))
    print("\n" + "=" * 60)
    if failed:
        print("FAILED: " + ", ".join("%s(exit=%d)" % (n, c) for n, c in failed))
        return 1
    print("ALL PASSED (%d suites)" % len(RUN_ALL))
    return 0


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    name = args[0]
    if name == "all":
        return run_all()
    return run_one(name)


if __name__ == "__main__":
    sys.exit(main())
