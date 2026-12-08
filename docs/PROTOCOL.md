# dsh-link 协议 v0.2 —— 零知识中继

> 核心原则：**服务器永远不知道密码，也看不到明文 token**。
> 服务器只做三件事：存用户名、转发请求、转发密文。

---

## 一、角色与知识边界

| 角色 | 知道什么 | 不知道什么 |
|---|---|---|
| **被控端**（电脑） | 用户名、密码、本机 DSH token | — |
| **服务器**（中继） | 用户名、密文、请求记录 | **密码**、token 明文 |
| **远控端**（手机） | 用户名、密码 | 服务器存了什么 |

---

## 二、密钥派生与加密

### 参数

```
KDF    = scrypt(password, salt, N=16384, r=8, p=1, dkLen=32)
CIPHER = AES-256-GCM
密文格式 = "DLS1." + base64url(salt[16] || iv[12] || tag[16] || ciphertext)
```

**双向一致**：被控端加密、远控端解密，用同一套参数。任一参数不符即解密失败。

### 为什么用 scrypt

| 特性 | 说明 |
|---|---|
| 内存硬 | 每次推导需 16MB，暴力破解成本高 |
| 慢 | 单次约 50-100ms，不影响交互但拖慢破解 |
| 内置 | Node `crypto.scryptSync`、Python `hashlib.scrypt` 都有 |

### 密文结构

```
DLS1. <base64url(salt 16字节 + iv 12字节 + tag 16字节 + ciphertext)>
      ↑ 版本号，未来换算法时递增
```

---

## 三、注册

### 3.1 用户名规则

| 项 | 规则 |
|---|---|
| 格式 | `^[a-zA-Z0-9_-]{3,32}$` |
| 唯一性 | **全局唯一**，先到先得 |
| 大小写 | 统一转小写存储 |
| 保留字 | `admin` `root` `system` `test` 等禁用 |

### 3.2 注册请求

```http
POST /api/v1/register
Content-Type: application/json

{
  "username": "<host>",
  "label": "笔记本",
  "platform": "windows",
  "dshPort": 3080
}
```

**请求里没有密码**——服务器永远收不到密码。

### 3.3 注册响应

```json
{
  "ok": true,
  "username": "<host>",
  "secret": "reg_<32字节>",   // 首次注册返回，之后修改配置要用
  "registeredAt": "..."
}
```

`secret` **只返回这一次**，被控端存本地。后续重新注册/改配置需带 `Authorization: Bearer <secret>`。

### 3.4 用户名被占用

```json
{ "ok": false, "error": "username_taken" }
```

---

## 四、连接（被控端长轮询）

### 4.1 轮询

```http
GET /api/v1/poll?username=<host>&since=<lastRequestId>
Authorization: Bearer <secret>

（挂起最多 30 秒，有请求立刻返回）

→ 200
{
  "ok": true,
  "requests": [
    { "requestId": "r_abc123", "from": "远控端标识", "at": "..." }
  ]
}

→ 超时无请求
{ "ok": true, "requests": [] }
```

### 4.2 应答

被控端拿到 token 后加密，回传密文：

```http
POST /api/v1/respond
Authorization: Bearer <secret>
{ "requestId": "r_abc123", "encrypted": "DLS1.xxxxx" }
```

**服务器只看到 `DLS1.xxxxx`，无法解密。**

---

## 五、远控端

### 5.1 发起请求

```http
POST /api/v1/request

{ "username": "<host>", "note": "手机" }

→ { "ok": true, "requestId": "r_abc123", "expiresAt": "..." }
```

### 5.2 取密文

```http
GET /api/v1/result?requestId=r_abc123

→ 等待中
{ "ok": true, "status": "pending" }

→ 已完成
{ "ok": true, "status": "done", "encrypted": "DLS1.xxxxx" }

→ 失败
{ "ok": true, "status": "timeout" }
```

### 5.3 解密（远控端本地）

```
token = AES-GCM-decrypt(scrypt(password, salt), ciphertext)
```

密码错了 → 认证标签校验失败 → 明确报错，不会拿到错误 token。

---

## 六、超时与清理

| 项 | 值 | 说明 |
|---|---|---|
| 请求有效期 | 5 分钟 | 超时标记 `timeout`，密文丢弃 |
| 密文保留 | 取走后立即删除 | 只允许取一次 |
| 被控端离线 | 3 分钟无轮询 | 新请求直接返回 `host_offline` |
| 轮询挂起 | 30 秒 | 超时返回空数组，客户端立即重连 |

---

## 七、服务端可配置项

```json
{
  "min_password_length": 12,
  "require_mixed_chars": true,
  "max_password_length": 128,
  "request_ttl_seconds": 300,
  "poll_hold_seconds": 30
}
```

> 注意：**服务器不知道密码长度**（它从没见过密码）。这些配置只是**建议值**，
> 由被控端在设置密码时读取，用于本地校验强度。

> 实际上更合理：被控端启动时向服务器 `GET /api/v1/policy` 拉一次强度要求，
> 在本地校验密码，通过后才允许注册。

---

## 八、安全分析

| 攻击场景 | 结果 |
|---|---|
| 服务器被拖库 | 只有用户名、密文、时间戳。**无密码、无 token 明文** |
| 服务器实时被控制 | 可以伪造请求，但伪造的密文远控端解不开（密码不对） |
| 传输被监听 | TLS 保护；即便解密，拿到的还是密文 |
| 密码弱 | 密文可暴力破解 → **所以服务器要求最低强度并由被控端校验** |
| 重放攻击 | 密文一次性，取走即删 |
| 中间人替换公钥 | 不适用（无公钥体系，纯对称） |

---

## 九、与 v0.1 的差异

| 项 | v0.1（企业微信） | v0.2（本版） |
|---|---|---|
| 触发方式 | 企业微信发指令 | 远控端直接请求 |
| 口令 | 8 位一次性口令 | 不适用 |
| 服务器可知 | 口令、主机、token | **只有用户名和密文** |
| 加密 | 无（token 明文经服务器） | **端到端加密** |
| 企业微信 | 必需 | **不需要** |

---

## 十、状态机与压力控制（v0.2 加固）

### 10.1 被控端三态

```
        轮询成功
  ○ ──────────────► 在线 (online=1, degraded=0)
  │                      │
  │  90 秒无轮询          │ 自报拿不到 token
  ▼                      ▼
离线 (online=0)      异常在线 (online=1, degraded=1)
```

| 状态 | 判定 | 远控端看到 |
|---|---|---|
| 离线 | `last_poll` 超过 90 秒 | `503 host_offline`（含最后保活时间） |
| 异常在线 | 被控端轮询时带 `degraded=1` | `503 host_degraded` |
| 正常在线 | 其余 | 允许发起请求 |

**服务器压力**：离线扫描每 15 秒一次；判定离线的请求不再入队，直接返回。

### 10.2 并发保护

同一主机**同时只允许一个未完成的请求**。第二台设备请求时返回：

```json
{ "ok": false, "error": "host_busy", "hint": "该主机正在为另一台设备提供连接，请稍后再试" }
```

槽位在以下任一情况释放：

| 情况 | 释放时机 |
|---|---|
| 正常应答 | 密文被取走 |
| 被控端上报失败 | 远控端读到 `failed` 后 |
| 请求超时 | 5 分钟后 |

### 10.3 远控端冷却

连续失败计数达到阈值后进入冷却，逐级递增：

| 累计失败 | 冷却时长 |
|---|---|
| 5 次（首次触发） | 60 秒 |
| 再 5 次 | 5 分钟 |
| 再 5 次 | 15 分钟 |
| 再 5 次 | 1 小时 |

冷却期内任何请求直接返回：

```json
{ "ok": false, "error": "cooldown", "retryAfterSeconds": 60 }
```

**成功一次即清零。** 冷却按来源 IP 计。

### 10.4 被控端失败上报

被控端拿到 token 之前就能判断出问题（DSH 未启动、端口不对），此时**不要沉默**：

```http
POST /api/v1/fail
Authorization: Bearer <username>.<secret>

{ "requestId": "r_xxx", "reason": "token_unavailable" }
```

远控端立即得到 `{"status":"failed","error":"token_unavailable"}`，而不是干等 5 分钟超时。

### 10.5 压力控制汇总

| 措施 | 效果 |
|---|---|
| 离线检查前置 | 离线主机的请求不入队 |
| 并发独占 | 一次只有一台设备能拿 token |
| 失败快速返回 | 不占请求槽位 5 分钟 |
| 冷却阶梯 | 恶意/异常来源被限制 |
| 轮询 30 秒挂起 | 空轮询不耗 CPU（客户端重连即可） |
| 定期清理 | 过期请求每小时清一次 |

### 10.6 新增错误码

| code | 含义 |
|---|---|
| `host_offline` | 被控端保活超时 |
| `host_degraded` | 在线但 DSH 不可用 |
| `host_busy` | 正在为另一台设备服务 |
| `cooldown` | 请求方处于冷却期（含 `retryAfterSeconds`） |
| `token_unavailable` | 被控端拿不到本机 token |
---

## 十一、UI 隧道（v0.4）

远控端不再直连被控端端口，而是复用中继的一条 WebSocket 隧道。

### 11.1 拓扑

```
浏览器 ──/ui/<host>/...──> Caddy ──> relay:18091 ──WSS──> plugin ──> 127.0.0.1:<webServer.port>
                                     /dsh-tunnel  └─ 按 Bearer 里的用户名寻路
```

### 11.2 隧道握手

```
GET /dsh-tunnel HTTP/1.1
Upgrade: websocket
Authorization: Bearer <username>.<secret>    # secret = 注册时下发的主机凭据
X-Host: <username>                           # 可选，必须与凭据一致
```

校验通过返回 101；之后双向使用文本控制帧 + 二进制数据帧。

### 11.3 帧格式

| 帧 | 内容 |
|---|---|
| 文本 | JSON 控制消息 |
| 二进制 | `u32 tag` + payload；WS 帧另加 1 字节 opcode |

| 消息 | 方向 | 字段 |
|---|---|---|
| `req` | relay→plugin | `id, method, path, headers, bodyLen` |
| 请求体 | relay→plugin | tag=id 的二进制分片（64KB） |
| `res-start` | plugin→relay | `id, status, headers` |
| 响应体 | plugin→relay | tag=id 的二进制分片 |
| `res-end` | plugin→relay | `id` |
| `ws-open` | relay→plugin | `sid, path, headers` |
| `ws-open-ok/err` | plugin→relay | `sid[, status]` |
| WS 帧 | 双向 | tag=sid（`>=0x80000000`）+ opcode + payload |
| `ws-close` | 双向 | `sid` |

### 11.4 代理改写

- 请求 `Host`/`Origin` 改写为 `http://127.0.0.1:<port>`，丢弃 `Referer`
- 响应 `Set-Cookie` 的 `Path` 改写为 `/ui/<host>/`
- 响应 `Location` 以 `/` 开头时加 `/ui/<host>` 前缀
- 无 `Content-Length` 的响应按 chunked 流式回写（SSE 不缓冲）
- 204/304/HEAD 不写响应体

#### 登录票据

```
POST /ui/<host>/__dsh-link/session
Content-Type: application/json

{"ticket":"DLS1.<base64url>"}
```

- `ticket` 是远控端用连接口令加密的 DSH token；中继只转发密文
- 插件本地解密后调用 `http://127.0.0.1:<port>/?token=...` 换**浏览器 cookie**
  （version 1）。不能用 `/connect`：它签出的是 API cookie（version 2），
  DSH 的网页首页不认
- token 是 DSH 进程级随机值，重启即变。插件严格只认票据里的当前 token，
  失效直接返回 401；远控端保留连接口令（仅内存）重新取 token 并自动重试一次
- 插件只接受同源请求（`Origin` 等于隧道站点，或 `Sec-Fetch-Site: same-origin`），否则 403
- 成功返回 `{"ok":true,"loginPath":"__dsh-link/connect?n=<nonce>"}`，不在 fetch 响应里写 cookie
- 远控端把 iframe 导航到 `loginPath`；插件回 302 + `Set-Cookie` + `Location: /`，
  浏览器按导航写入 cookie（兼容禁止 fetch 写 cookie 的 WebView），中继把 Location 改写为 `/ui/<host>/`
- nonce 为 24 字节随机值，120 秒过期、一次性使用，最多同时存在 16 个；重放返回 401

### 11.5 传输策略

`/ui` 的请求体在 relay 侧受限，配置见 `ui` 段：

| 项 | 默认 | 行为 |
|---|---|---|
| `max_body_bytes` | 16MB | 超限返回 413 |
| `upload_max_bytes` | 10MB | 上传接口超限返回 413 |
| `upload_path` | `/api/session/uploadFileBinary` | 只对该路径做类型检查 |
| `upload_extensions` | 常见图片扩展名 | 非白名单返回 415 |
| `max_ui_connections` | 200 | `/ui` 并发连接上限，超限 503（旧键 `max_connections` 仍兼容） |
| `max_tunnel_connections` | 20 | `/dsh-tunnel` 并发 WSS 上限 |
| `max_inflight_per_tunnel` | 32 | 单条隧道同时进行中的 HTTP 请求上限 |
| `max_ws_per_tunnel` | 16 | 单条隧道同时打开的 WebSocket 上限 |
| `header_timeout_seconds` | 20 | 请求头读超时 |
| `body_timeout_seconds` | 60 | 请求体读超时 |
| `ui_session_per_ip_per_minute` | 10 | `POST /ui/<host>/__dsh-link/session` 每 IP 每分钟上限，0 = 关闭 |
| `ui_session_global_per_minute` | 120 | 同上，全局上限 |
| `ui_log_cookies` | false | 打开后 journal 才会打印 Cookie 名称/路径（默认全部不打印） |
| `ui_ticket_cookie_secure` | true | 是否给票据 Cookie 加 `Secure` |
| `ui_ticket_cookie_samesite` | `None` | 票据 Cookie 的 SameSite（iframe 跨站需要 None） |

上传接口只接受 `application/octet-stream` 或 `image/*`。DSH 前端上传时会带 `?name=<文件名>`，relay 以该扩展名判断。

### 11.6 `/ui` 门禁与 UI 票据（v0.4.1 新增）

`/ui/<host>/...` 是 iframe 导航，带不了 `Authorization` 头，无法直接用 `ses_` 会话
做门禁。旧版因此退化成"知道主机名就能访问"，并且用
`401`（主机存在、DSH 要认证）与 `502`（主机不存在/离线）区分状态——
这本身就是主机名枚举 oracle。现在改为票据换 Cookie。

#### 11.6.1 换票接口

```http
GET /api/v1/ui/ticket?host=<host>
Authorization: Bearer ses_<...>        # 或带会话 Cookie：Cookie: dsh-link-session=ses_<...>

→ 200
{
  "ok": true,
  "ticket": "v1.<b64url(payload)>.<b64url(sig)>",
  "expiresAt": 1760000000,
  "host": "<host>"
}
```

| 情况 | 返回 |
|---|---|
| 未登录 / 会话过期 | `401 {"ok":false,"error":"not_logged_in"}` |
| 主机不存在**或不属于该账号** | `404 {"ok":false,"error":"host_not_found"}` |
| 限流 | `429 {"ok":false,"error":"rate_limited"}` |

> 主机不归你时返回 **404 而不是 403**：403 等于告诉攻击者"这台主机存在"。

#### 11.6.2 票据格式

```
ticket = "v1." + b64url(payload_json) + "." + b64url(HMAC-SHA256(secret, "v1." + b64url(payload_json)))

payload_json = {"u": <username>, "a": <account_id>, "e": <expire_epoch_seconds>}
```

| 属性 | 说明 |
|---|---|
| 版本 | 固定前缀 `v1`；未来换算法时递增，服务端只认当前版本 |
| 签名 | HMAC-SHA256，密钥解析顺序：`policy.ticket_secret` > `policy.ui_ticket_secret` > `ui.ticket_secret` > 环境变量 `DSH_RELAY_TICKET_SECRET` > 顶层 `ui_ticket_secret`。**解析不到密钥时 `/ui` 一律 404**，不会退化成放行 |
| base64 | URL-safe、无 padding（`=` 去掉） |
| 内容 | 只有用户名、账号 ID、过期时间。**不含任何密钥材料**，泄露也不等于拿到 token |
| 绑定 | `u` 必须与请求路径里的 `<host>` 完全一致；`a` 必须与该主机的 `account_id` 一致 |
| 有效期 | `policy.ui_ticket_ttl_seconds`，默认 300 秒，范围 30–86400 |
| 一次性 | **不是**。同一张票在有效期内可重复使用（iframe 会连续发起几十个资源请求） |
| 校验失败 | 过期 / 签名错 / 格式错 / host 不符 / 账号不符 → 一律当"无票"处理 |

#### 11.6.3 用法与 Cookie

```
https://<your-host>/ui/<host>/?t=<ticket>
```

relay 校验通过后，下发作用域 Cookie 并继续转发请求：

```
Set-Cookie: dsh-link-ui=<ticket>; Path=/ui/<host>/; HttpOnly; Max-Age=<ttl>; SameSite=None; Secure
```

- Cookie 名由 `policy.ui_ticket_cookie_name`（或 `ui.ui_ticket_cookie_name`）决定，默认 `dsh-link-ui`
- `Secure` 由 `ui.ui_ticket_cookie_secure` 控制（默认开；纯 HTTP 调试时才关）
- `SameSite` 由 `ui.ui_ticket_cookie_samesite` 控制，默认 `None`（iframe 跨站必需）
- `Max-Age` 取 `policy.ui_ticket_ttl_seconds`
- `Domain` 一律丢弃，Cookie 只对 `/ui/<host>/` 生效，不同主机的票据互不可见

之后该主机路径下的所有子请求（JS / CSS / SSE / WS）都靠这张 Cookie 过门禁，
不需要每次请求都带 `?t=`。

#### 11.6.4 门禁失败的行为

无论"没票 / 票过期 / 票是别的主机的 / 主机压根不存在"，返回**完全一致**的

```http
HTTP/1.1 404 Not Found
Content-Type: text/plain; charset=utf-8
Content-Length: <固定长度>
```

不区分 401/403/502，响应体也完全相同。这是修掉枚举 oracle 的核心要求：
攻击者无法通过状态码或响应长度判断某个主机名是否已注册。

`policy.ui_require_session=false` 时退回旧行为（只查隧道是否存在），
但"不存在"与"未授权"仍然统一 404，不再用 502 区分在线状态。

#### 11.6.5 `__dsh-link/session` 限流

`POST /ui/<host>/__dsh-link/session` 会触发插件端一次 `scrypt` 派生，
匿名可达且未限流时可被用来打满被控端 CPU。现在按来源 IP 与全局各一个令牌桶
限流，超限返回 `429`。参数来自 `policy`（默认 10 次/分钟/IP、全局 120 次/分钟）。

---

## 十二、账号与设备绑定（v0.4）

### 12.1 两套密码

| 密码 | 保存位置 | 用途 |
|---|---|---|
| 账号密码 | 服务器保存 `scrypt$N$r$p$salt$hash` | 换 `ses_` 会话，证明账号身份 |
| 设备密钥 | 被控端本地 `state.json` | 插件认证主机（`Bearer <host>.<secret>`） |
| 连接密码 | 两端本地 | DLS1 加解密 token，永不上传 |

### 12.2 接入码

1. 登录用户 `POST /api/v1/device/code`，服务器生成 80 bit 随机码，
   只返回一次明文，库里存 `sha256(规范化码)`，默认 15 分钟有效。
2. 被控端把码写进插件 `bindCode`，启动时
   `POST /api/v1/device/bind`，带 `Authorization: Bearer <host>.<secret>`。
3. 服务器校验主机密钥、码未使用未过期、主机未被其他账号占用、账号配额，
   然后把 `hosts.account_id` 改成该账号，并标记码已用。
4. 重复用同一个码绑定同一台设备是幂等的；同一码给另一台设备返回 `code_used`。

### 12.3 归属校验

- `/api/v1/hosts`：带会话只返回自己账号的设备；`require_account=true` 时匿名 401。
- `/api/v1/request`：有会话时设备必须属于该账号，否则 403 `not_your_host`；
  未登录不能操作已绑定设备；`require_account=true` 时未绑定设备返回 403。
- `/api/v1/result`：按请求对应的设备归属校验，其他账号取不到密文。
- 设备列表不返回 `secret_hash`，接入码明文不落库。

### 12.4 会话语义（`ses_`，v0.4.1 细化）

会话令牌形如 `ses_<32 字节 urlsafe>`，服务端只存 `sha256(token)`。

| 语义 | 默认 | 配置项 | 说明 |
|---|---|---|---|
| 绝对过期 | 7 天 | `policy.session_ttl_days` | 从创建时刻算起，到点必失效，与活跃度无关 |
| 闲置过期 | 24 小时 | `policy.session_idle_hours` | 从 `last_seen` 算起；每次成功校验都会刷新 `last_seen`；设 `0` 关闭 |
| UA 绑定 | 关闭 | `policy.session_bind_user_agent` | 开启后 UA 变化即失效。多端/浏览器自动更新会误伤，默认关 |
| 单账号会话上限 | 10 | — | 新建会话时淘汰最旧的，防止会话表无限增长 |
| 登出 | — | — | `POST /api/v1/account/logout` 只吊销当前令牌 |
| 全端登出 | — | — | `POST /api/v1/account/sessions/revoke-all` 吊销该账号除当前外的所有会话 |

#### 12.4.1 令牌的两种携带方式（relay 0.4.0 / 远控端 0.5.0 新增）

令牌可以走 `Authorization: Bearer ses_xxx`，也可以走会话 Cookie
（名字由 `policy.session_cookie_name` 决定，默认 `dsh-link-session`）：

- 登录/注册成功时，relay 在响应里同时返回 `token` 字段**并**下发
  `Set-Cookie: <name>=ses_xxx; Path=<session_cookie_path>; HttpOnly; SameSite=Lax; Max-Age=<session_ttl_days*86400>[; Secure]`。
  `Secure` 由可信反代给的 `X-Forwarded-Proto` 决定，直连本机（本地调试走 http）时不带。
- `Path` 取 `policy.session_cookie_path`，默认 `/`；线上建议填挂载前缀（如 `/dsh-relay`）。
  默认值是 `/` 是因为反代剥掉了挂载前缀，relay 看不到它，只有部署者能写准。
- 校验时**先看 Authorization 头，再看 Cookie**，但「优先」只对**形如 ses_xxx 的头**成立：
  头以 `Bearer ses_` 开头就以头为准（令牌无效即 `401`，**不会**退回 Cookie）；
  头缺失、不是 Bearer、或 Bearer 后面不是 `ses_` 前缀（例如误把主机凭据
  `username.secret` 塞进来）时，按「没有头」处理，继续看 Cookie。
  这一条是给远控端的真实状态让路：刷新后内存里没有令牌，请求只剩 Cookie，
  而某些调用点仍可能带上一个不合法的 Authorization 头，不能因此把人踢下线。
- 登出时无论令牌从哪来都吊销，并用**同一个 Path** 下发 `Max-Age=0` 的空 Cookie。
- `Path` 为 `/` 时 Cookie 会随 `/ui/<host>/` 请求发到中继，隧道层在转发给被控端之前把它
  连同门禁票据一起摘掉（被控端拿不到令牌本身）；收窄成挂载前缀后浏览器根本不会发。

这样远控页刷新后不用重新登录：页面脚本读不到 HttpOnly Cookie，也就不必把令牌写进
sessionStorage / localStorage（同源的被控端 iframe 能读走那些）。

过期判定顺序：先看绝对过期，再看闲置过期，最后才看 UA 绑定。
任一不满足即视为未登录（`401 not_logged_in`），客户端应清本地令牌重新登录。

> 会话过期**不影响**已经签发的 UI 票据——票据是独立签名的短时凭证，
> 但它最多活 `policy.ui_ticket_ttl_seconds`（默认 5 分钟），过期后必须重新换票。

---

## 十三、可配置策略（`policy` 段）

所有安全参数集中在 `/etc/dsh-relay/config.json` 的 `policy` 段，
未出现的键取内置默认值；**非法值会让服务启动即失败**（fail-fast），
不会带着半套配置运行。完整键表、默认值、范围与"调大/调小有什么后果"
见 [README 的 8.1 节](../README.md)。

与协议直接相关的三个开关：

| 键 | 默认 | 协议影响 |
|---|---|---|
| `ui_require_session` | `true` | `false` 时 `/ui` 退回"知道主机名即可访问"，见 11.6.4 |
| `ui_ticket_ttl_seconds` | `300` | 决定 11.6.2 票据的 `e` 字段 |
| `forward_authorization` | `false` | `true` 时把 `Authorization` 透传给被控端 DSH；默认关闭 |

`GET /api/v1/policy` 返回公开子集（口令强度、会话天数、票据 TTL、`uiRequireSession`），
用于客户端在输入口令时做本地预校验；**不含任何密钥或限流内部参数**。
