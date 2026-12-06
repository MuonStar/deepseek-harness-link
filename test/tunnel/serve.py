"""测试用中继隧道服务：临时库 + 注册一台主机，打印 secret / ticket 后常驻。

门禁变化后 /ui/<host>/ 需要票据，所以这里除了 SECRET 还会打印一张
TICKET=（用同一个签名密钥签发，归属账号 1），供 run.mjs 直接使用。

环境变量：
  DSH_RELAY_TICKET_SECRET      指定签名密钥（不指定则随机生成）
  DSH_TEST_UI_REQUIRE_SESSION  设为 0 可退回"知道主机名即可访问"的旧行为
"""
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "relay"))

from relay.store import Store  # noqa: E402
from relay import uiticket  # noqa: E402
from relay.tunnel import start_tunnel_server  # noqa: E402

db = sys.argv[1]
port = int(sys.argv[2])
limits = {}
if len(sys.argv) > 3:
    limits["max_body_bytes"] = int(sys.argv[3])
if len(sys.argv) > 4:
    limits["upload_max_bytes"] = int(sys.argv[4])

secret = os.environ.get("DSH_RELAY_TICKET_SECRET") or secrets.token_urlsafe(32)
ui_require = os.environ.get("DSH_TEST_UI_REQUIRE_SESSION", "1") != "0"

store = Store(db)
try:
    # account_id=1：门禁会核对票据里的账号与主机归属是否一致（0 视为无主）
    reg = store.register("testhost", "test", "win", 0, account_id=1)
except ValueError:
    reg = {"secret": "already"}

ticket = uiticket.issue(secret, "testhost", 1, 900)
print("SECRET=" + reg["secret"], flush=True)
print("TICKET=" + ticket, flush=True)

start_tunnel_server("127.0.0.1", port, store, limits,
                    policy={"ui_require_session": ui_require},
                    ticket_secret=secret)
while True:
    time.sleep(1)
