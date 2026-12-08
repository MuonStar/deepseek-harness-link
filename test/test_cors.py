"""CORS 测试：默认收紧到站点自身；空 allow_origins 不再等于放开所有（审计 P2-6）。

跑法（本机 Windows）：python test/test_cors.py

覆盖：
  1. 站点自身来源 / 同源 的预检与实际请求都放行
  2. 陌生来源：预检 403、不带 ACAO 也不带凭据头
  3. 显式白名单来源带 Access-Control-Allow-Credentials: true
     （远控端请求一律 credentials: 'include'，刷新后只剩会话 Cookie；
      跨域时缺这一条浏览器会把整个响应判成 CORS 失败）
  4. allow_origins=["*"] 的逃生门：只放开来源，且**靠通配放行的陌生来源**
     不带凭据头（规范禁止 ACAO="*" + 凭据），但同源请求仍是具体来源、照常带
"""
import json, os, socket, sys, tempfile, threading, time
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # 让 import _tmp 生效
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "relay"))

import _tmp                                                     # noqa: E402 导入即打补丁（系统 TEMP 不可写时改到工作区）
from relay.api import serve
from relay.store import Store
import urllib.request, urllib.error

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def call(base, method, path, origin=None, body=None):
    headers = {"Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)

def hget(h, name):
    for k, v in h.items():
        if k.lower() == name.lower():
            return v
    return None

tmp = tempfile.mkdtemp()
store = Store(os.path.join(tmp, "c.db"))
port = free_port()
# 空 allow_origins + 显式 site_origin：只有站点自身与同源被放行
srv = serve(store, "127.0.0.1", port, logger=lambda m: None, register_limit_per_hour=1000,
            cfg={"allow_origins": [], "site_origin": "https://ui.example"})
threading.Thread(target=srv.serve_forever, daemon=True).start()
time.sleep(0.3)
base = "http://127.0.0.1:%d" % port

ok = 0; fail = 0
def check(name, cond):
    global ok, fail
    if cond: ok += 1; print("  OK  " + name)
    else: fail += 1; print("  FAIL " + name)

# 1) 站点自身来源：放行
code, h = call(base, "OPTIONS", "/api/v1/request", origin="https://ui.example")
check("站点自身预检 204", code == 204)
check("允许来源回显", hget(h, "Access-Control-Allow-Origin") == "https://ui.example")
check("允许 POST", "POST" in (hget(h, "Access-Control-Allow-Methods") or ""))
check("允许 Authorization 头", "Authorization" in (hget(h, "Access-Control-Allow-Headers") or ""))
# 远控端的请求一律 credentials: 'include'（刷新后只靠会话 Cookie），
# 跨域时没有这一条浏览器就把整个响应判成 CORS 失败。
check("预检允许携带凭据", (hget(h, "Access-Control-Allow-Credentials") or "").lower() == "true")

# 2) 同源（请求自身 Host）：放行
code, h = call(base, "OPTIONS", "/api/v1/request", origin=base)
check("同源预检 204", code == 204)
check("同源 ACAO 回显", hget(h, "Access-Control-Allow-Origin") == base)

# 3) 任意其它来源：403 且不带 ACAO
code, h = call(base, "OPTIONS", "/api/v1/request", origin="http://127.0.0.1:8091")
check("未知来源预检 403", code == 403)
check("未知来源不带 ACAO", hget(h, "Access-Control-Allow-Origin") is None)

# 4) 实际请求：同来源带 CORS，别的不回显
code, h = call(base, "GET", "/api/v1/hosts", origin="https://ui.example")
check("GET 返回 200", code == 200)
check("GET 带 Allow-Origin", hget(h, "Access-Control-Allow-Origin") == "https://ui.example")
check("GET 允许携带凭据", (hget(h, "Access-Control-Allow-Credentials") or "").lower() == "true")
code, h = call(base, "GET", "/api/v1/hosts", origin="https://evil.example")
check("GET 不回显陌生来源", hget(h, "Access-Control-Allow-Origin") is None)
check("GET 陌生来源不带凭据头", hget(h, "Access-Control-Allow-Credentials") is None)

# 5) 安全响应头
check("Referrer-Policy", hget(h, "Referrer-Policy") == "no-referrer")
check("X-Frame-Options", hget(h, "X-Frame-Options") == "DENY")

# 6) 跨域实际请求（无账号的公开接口）：凭据头与 ACAO 必须成对出现
# 必须放在下面建通配实例之前 —— serve() 把 allow_origins 挂在 RelayHandler 的
# **类属性**上，srv2 的 ["*"] 会覆盖它，之后连 base 都会变成通配行为。
code, h = call(base, "GET", "/api/v1/config", origin="https://ui.example")
check("跨域公开接口 200", code == 200)
check("跨域公开接口带凭据头", (hget(h, "Access-Control-Allow-Credentials") or "").lower() == "true")
code, h = call(base, "GET", "/api/v1/account/me", origin="https://ui.example")
check("跨域未登录 /account/me -> 401", code == 401)
check("跨域 401 也带回 ACAO（前端要能读到）", hget(h, "Access-Control-Allow-Origin") == "https://ui.example")

# 7) 显式通配符才恢复旧的宽松行为（逃生门，必须部署者主动写 "*"）
port2 = free_port()
srv2 = serve(store, "127.0.0.1", port2, logger=lambda m: None,
             cfg={"allow_origins": ["*"]})
threading.Thread(target=srv2.serve_forever, daemon=True).start()
time.sleep(0.3)
base2 = "http://127.0.0.1:%d" % port2
code, h = call(base2, "OPTIONS", "/api/v1/request", origin="http://127.0.0.1:8091")
check("显式 [\"*\"] 才放开所有", code == 204 and hget(h, "Access-Control-Allow-Origin") == "http://127.0.0.1:8091")
# 通配下**不能**带 Allow-Credentials：规范禁止 ACAO="*" + 凭据，
# 浏览器会直接拒掉整个响应。所以 ["*"] 只能配匿名访问。
check("通配放行的陌生来源不带凭据头（规范禁止）", hget(h, "Access-Control-Allow-Credentials") is None)
# 但同源请求（Origin == 自身 Host）即使配了 "*" 仍是具体来源，凭据头照发
code, h = call(base2, "GET", "/api/v1/config", origin=base2)
check("通配配置下同源仍带凭据头", (hget(h, "Access-Control-Allow-Credentials") or "").lower() == "true")

srv2.shutdown(); srv2.server_close()

print()
print("结果: %d 通过, %d 失败" % (ok, fail))
srv.shutdown(); srv.server_close()
sys.exit(0 if fail == 0 else 1)
