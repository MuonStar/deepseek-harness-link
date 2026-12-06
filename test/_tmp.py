r"""测试共用临时目录 helper：优先用系统 TEMP，不可写时自动回退到工作区。

**用法**（放在测试文件最顶部，必须在任何 tempfile 使用之前）：

    import os, sys
    _HERE = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, _HERE)                        # 让 import _tmp 生效
    sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))
    import _tmp                                       # noqa: E402  导入即生效
    import tempfile
    d = tempfile.mkdtemp()

导入后 tempfile.mkdtemp / tempfile.gettempdir 都被替换，其它代码无需改动。

**两条路径**（导入时探测一次，之后固定）：

1. 系统 TEMP 可写 —— 直接用 tempfile 原本的行为，什么都不改。
   普通开发机、CI、生产容器都是这条路径。
2. 系统 TEMP 不可写 —— 某些受限沙箱（本仓库当前这套测试跑的就是）里，
   tempfile.mkdtemp() 返回的目录**连普通文件都写不进去**：

       PermissionError: [Errno 13] Permission denied: ...\tmpyyyy\y.txt
       sqlite3.OperationalError: unable to open database file

   已定位到的真正原因：**tempfile.mkdtemp 用 mode 0o700 建目录**，沙箱 ACL
   不会跟着这个 0700 走；同一个父目录下换 os.makedirs()（默认 0o777 & ~umask）
   建出来的目录就完全正常。实测对比（同一父目录）：

       tempfile.mkdtemp()          -> 写文件：PermissionError
       os.makedirs(固定子目录名)     -> 写文件：成功

   所以问题不是"系统 TEMP 特别不可写"，而是 mkdtemp 的权限位与 ACL 叠加的结果；
   这也能解释为什么换到工作区里只要还用 mkdtemp 就一样失败。
   这种情况下把临时目录改到 <工作区>/_tmptest/dN（用 os.makedirs 建），
   用完随进程退出清理。

探测方式是真的去建文件 + 开一次 sqlite，而不是看权限位：
沙箱的 ACL 拒绝在 os.access() 上反映不出来。
"""

import atexit
import os
import shutil
import sqlite3
import tempfile

#: 工作区根：本文件在 <root>/test/ 下，所以上跳一层。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: 回退用的父目录（只在系统 TEMP 不可写时才创建）。
FALLBACK_BASE = os.path.abspath(os.path.join(ROOT, "_tmptest"))

_counter = [0]
_created = []
_mode = ["unknown"]


def _probe(dir_path):
    """该目录能否真的建文件 + 建 sqlite 库（探测完清理掉）。"""
    probe_file = os.path.join(dir_path, ".dsh-tmp-probe")
    probe_db = os.path.join(dir_path, ".dsh-tmp-probe.db")
    try:
        with open(probe_file, "w") as f:
            f.write("ok")
        os.remove(probe_file)
    except OSError:
        return False
    try:
        conn = sqlite3.connect(probe_db)
        conn.execute("CREATE TABLE IF NOT EXISTS t(a)")
        conn.commit()
        conn.close()
    except sqlite3.Error:
        return False
    finally:
        for p in (probe_db, probe_db + "-wal", probe_db + "-shm"):
            try:
                os.remove(p)
            except OSError:
                pass
    return True


def _orig_mkdtemp(*a, **k):
    return _orig["fn"](*a, **k)


_orig = {"fn": tempfile.mkdtemp}


def _fallback_mkdtemp(suffix=None, prefix=None, dir=None):
    _counter[0] += 1
    path = os.path.join(FALLBACK_BASE, "d%d%s" % (_counter[0], suffix or ""))
    os.makedirs(path, exist_ok=True)
    _created.append(path)
    return path


def _fallback_gettempdir():
    os.makedirs(FALLBACK_BASE, exist_ok=True)
    return FALLBACK_BASE


def _cleanup():
    """尽力清理回退目录：删不掉就算了（sqlite 的 -wal 可能还没释放）。"""
    for p in list(_created):
        shutil.rmtree(p, ignore_errors=True)
    del _created[:]
    try:
        if os.path.isdir(FALLBACK_BASE) and not os.listdir(FALLBACK_BASE):
            os.rmdir(FALLBACK_BASE)
    except OSError:
        pass


def mode():
    """返回 'system'（用系统 TEMP）或 'workspace'（已回退）。"""
    return _mode[0]


def install():
    """探测并决定用哪条路径；导入本模块时自动执行。"""
    try:
        probe_dir = _orig["fn"]()
    except OSError:
        probe_dir = None
    if probe_dir is not None and _probe(probe_dir):
        _mode[0] = "system"
        # 系统 TEMP 正常：保持 tempfile 原样，调用方拿到的就是系统临时目录
        try:
            os.rmdir(probe_dir)
        except OSError:
            shutil.rmtree(probe_dir, ignore_errors=True)
        return "system"

    _mode[0] = "workspace"
    os.makedirs(FALLBACK_BASE, exist_ok=True)
    tempfile.mkdtemp = _fallback_mkdtemp
    tempfile.gettempdir = _fallback_gettempdir
    atexit.register(_cleanup)
    return "workspace"


install()
