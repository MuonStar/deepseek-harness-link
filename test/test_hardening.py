"""加固细节测试：离线判定、异常上报、并发拒绝、远控冷却。"""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁（系统 TEMP 不可写时改到工作区）

from relay import api as api_mod
from relay.api import serve
from relay.store import Store, COOLDOWN_THRESHOLD, ONLINE_WINDOW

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def call(base, method, path, body=None, auth=None):
    headers = {"Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    if auth:
        headers["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def main():
    tmp = tempfile.mkdtemp()
    store = Store(os.path.join(tmp, "h.db"))
    port = free_port()
    srv = serve(store, "127.0.0.1", port, logger=lambda m: None,
                register_limit_per_hour=1000)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    base = "http://127.0.0.1:%d" % port
    st = {}

    # --- 准备两台主机 ---
    _, r1 = call(base, "POST", "/api/v1/register", {"username": "host-a", "label": "A"})
    st["authA"] = "host-a." + r1["secret"]
    _, r2 = call(base, "POST", "/api/v1/register", {"username": "host-b", "label": "B"})
    st["authB"] = "host-b." + r2["secret"]

    def t_offline_before_poll():
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 503, f"未轮询的主机应 503，实际 {code}"
        assert body["error"] == "host_offline"
        assert "lastPoll" in body, "应告知最后保活时间"

    def t_online_after_poll():
        call(base, "GET", "/api/v1/poll?username=host-a&hold=1", auth=st["authA"])
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 200, f"轮询后应 200，实际 {code}：{body}"
        st["rid1"] = body["requestId"]

    def t_busy_rejects_second():
        # 第一个请求还没被取走，第二台设备再请求应被拒
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 409, f"应有进行中请求导致 409，实际 {code}：{body}"
        assert body["error"] == "host_busy"

    def t_fail_report():
        # 被控端上报拿不到 token
        code, body = call(base, "POST", "/api/v1/fail",
                          {"requestId": st["rid1"], "reason": "token_unavailable"},
                          st["authA"])
        assert code == 200, body
        # 远控端立刻拿到 failed 而不是等到超时
        code, body = call(base, "GET", f"/api/v1/result?requestId={st['rid1']}")
        assert body["status"] == "failed", body
        assert body["error"] == "token_unavailable"

    def t_busy_released_after_fail():
        # 上一次以失败结束，槽位应释放
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 200, f"失败后应可再请求，实际 {code}：{body}"
        st["rid2"] = body["requestId"]

    def t_degraded_host():
        # host-b 自报 degraded
        call(base, "GET", "/api/v1/poll?username=host-b&hold=1&degraded=1", auth=st["authB"])
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-b"})
        assert code == 503, f"degraded 应 503，实际 {code}：{body}"
        assert body["error"] == "host_degraded"

    def t_offline_by_timeout():
        # 直接把 last_poll 改到很久以前，模拟保活超时
        import sqlite3
        c = sqlite3.connect(store.path)
        c.execute("UPDATE hosts SET last_poll='2020-01-01T00:00:00Z' WHERE username='host-a'")
        c.commit()
        c.close()
        store.sweep_offline()
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 503, f"超时应 503，实际 {code}"
        assert body["error"] == "host_offline"

    def t_cooldown_after_failures():
        # 用全新 IP 模拟（本地调用 IP 都是 127.0.0.1，先清掉计数）
        import sqlite3
        c = sqlite3.connect(store.path)
        c.execute("DELETE FROM cooldowns")
        c.commit()
        c.close()
        # 连续失败 COOLDOWN_THRESHOLD 次（请求不存在的用户）
        last = None
        for i in range(COOLDOWN_THRESHOLD):
            code, body = call(base, "POST", "/api/v1/request", {"username": "no-such-host"})
            last = body
        assert last.get("cooling") is True, f"第 {COOLDOWN_THRESHOLD} 次失败后应触发冷却：{last}"
        # 此后任意请求都应被冷却拦下
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-b"})
        assert code == 429, f"冷却中应 429，实际 {code}：{body}"
        assert body["error"] == "cooldown"
        assert body["retryAfterSeconds"] > 0, body

    def t_cooldown_blocks_fast():
        # 冷却期间即使请求合法主机也立刻被拒
        code, body = call(base, "POST", "/api/v1/request", {"username": "host-a"})
        assert code == 429 and body["error"] == "cooldown"

    print("加固细节测试")
    check("未轮询的主机 = 离线", t_offline_before_poll)
    check("轮询后 = 在线", t_online_after_poll)
    check("并发：第二台设备被拒 (409)", t_busy_rejects_second)
    check("被控端上报失败 → 远控端立即得知", t_fail_report)
    check("失败后槽位释放", t_busy_released_after_fail)
    check("在线但异常 (degraded)", t_degraded_host)
    check("保活超时 → 离线", t_offline_by_timeout)
    check("连续失败触发冷却", t_cooldown_after_failures)
    check("冷却期间一律拦截", t_cooldown_blocks_fast)

    print()
    print("结果: %d 通过, %d 失败" % (PASS, FAIL))
    srv.shutdown()
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
