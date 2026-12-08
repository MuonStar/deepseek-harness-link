# 变更记录

## v0.5.3-dev · 2026-12-08（文档更正：session_cookie_path 不是同源隔离）

### 更正

上一版文档（我自己写的，也写进了 v0.5.0 的 CHANGELOG）有一句**错误的建议**：

> 如果只是自用、又不想改 Caddy，子路径 + `"session_cookie_path": "/dsh-relay"`
> 是更省事的那条路（`Path` 收窄后浏览器根本不把会话 Cookie 发给 `/ui`）。

`Path` 只决定浏览器把 Cookie **发给哪些路径**，而横向接管的请求打的是
`/dsh-relay/api/v1/ui/ticket?host=...` —— **正好落在收窄后的前缀里**，Cookie 照发。
按 RFC 6265 §5.1.4 的匹配规则实测：

```
配置 session_cookie_path = "/dsh-relay"
  blocked  /ui/my-laptop/                          ← 挡住的是这个
  blocked  /ui/my-laptop/api/session/uploadFileBinary
  SENT     /dsh-relay/api/v1/ui/ticket?host=other  ← ★ 横向接管走的就是这条
  SENT     /dsh-relay/api/v1/device/code           ← ★ 给自己签接入码
```

而且「不把 Cookie 泄给被控端」这件事，隧道层的 `_strip_relay_cookies` 早在转发前就做了，
**不依赖这项配置**。所以收窄 `Path` 的实际收益只有一条：减少 Cookie 出现在中继日志与
同站其它服务请求里的机会。

### 影响

- README 中文/英文两份的「部署形态」一节与 `policy` 表都已更正，并补了实测对照。
- 没有代码改动：错的只是文档描述，`session_cookie_path` 本身的行为与实现一致。

### 顺带记录：自用部署的风险模型

单账号自用时，「同源 iframe 可横向接管」这条的触发条件不成立（没有第二个账号/设备可横向），
不做 origin 隔离是可接受的取舍。真正需要盯的是：

1. **中继服务器被拿下 = 被控机器被拿下**。中继是 TLS 终点，手里有 `dsh-auth` Cookie 的
   明文值（`rewrite_cookie` 只改 Path、值原样保留），重放即可登录，**不需要连接密码**。
   连接密码保护的是 DLS1 密文，保护不了这个。只能靠运维（补丁、密钥登录、
   `harden-relay.sh`、定期 `revoke-all`、必要时重启 DSH 让 token 轮换）。
2. **`unbound_host_retention_days`（默认 7）会删掉长期没上线的未绑定设备记录**。
   建了记录但没绑账号的机器，出差一周回来记录就没了（插件会自愈重新注册，但绑定关系丢失）。
   装好之后第一件事就是把设备绑到账号上。

---

## v0.5.2-dev · 2026-12-08（设备注册闸门与首次引导令牌）

### 背景

上一版把「账号注册」默认收成了 `closed`，但**设备注册是另一条独立的路**：
`POST /api/v1/register` 不需要会话（设备此时还没有账号）。实测按
`closed + require_account=true` 部署时，匿名者依然能注册设备：

```
匿名设备注册 -> 200
第二台       -> 200
匿名列主机   -> 401 login_required   ← 读不到，但写进去了
```

这些 `account_id=0` 的行拿不到任何权限（`/hosts` 401、`/request` 403
`host_not_bound`、`/ui/ticket` 404），所以**不是越权**。问题是它们**永久占位**：

- 端口池 `18100..18999` 只有 **900** 个位置，灌到第 901 台抛 `no_free_port`；
- `hosts` 表**没有回收机制**（`sweep_loop` 只清 requests/sessions/invites/audit/cooldowns）；
- 限流是 `register_rate_per_ip=10/小时`，单 IP 一天 240 台、**4 天就能灌满**；
- 灌满之后**所有**新设备都注册不了，且没有自愈路径。

同时实测到首次引导的接管窗口：`bootstrap_unbound=true` 且账号表为空时，
`assign_unbound_hosts` 按 `created_at` 把**所有**无主设备划给第一个注册的账号。
攻击者抢在运营者建号之前注册 → `adoptedHosts=1`，运营者的机器归属直接易主。

### 改动

**1. 未绑定主机配额（`policy.max_unbound_hosts`，默认 200）**

`Store.register()` 新增 `max_unbound` 参数，在同一个 `BEGIN IMMEDIATE` 事务里数
`account_id=0` 的行数，超限抛 `unbound_host_quota_exceeded`；API 把它映射成 **503**
（容量问题，不是请求格式问题）并回 `hint`。已登录账号注册设备走的是账号配额，不受影响。

**2. 无主设备回收（`policy.unbound_host_retention_days`，默认 7）**

新增 `Store.purge_stale_unbound_hosts()`，挂在 `sweep_loop` 上。判定条件是
「离线超过 N 天」而不是「创建超过 N 天」，避免误删刚部署还没连上的机器。
**只删 `account_id=0`**：已绑定设备是用户的真实资产，即使用户很久不开机也不能替他删。
设 0 关闭清理。

**3. 首次引导需要一次性令牌（`config.bootstrap_token`）**

`bootstrap_unbound=true` 现在必须同时满足：账号表为空 **且** 请求体里的
`bootstrapToken` 与配置里的 `bootstrap_token` 一致（`hmac.compare_digest` 比较）。
未配置 `bootstrap_token` 时一律拒绝（fail-closed），不会退化成「谁先到谁赢」。

**4. 新增 `ops/server/create-account.sh`**

最干净的首次建号方式：在服务器上本地建（不经网络，没有窗口）。
校验口令强度 → `Accounts.create_account` → `assign_unbound_hosts`，全部复用与 API
同一份实现。口令从终端读，不走 argv（argv 对同机其他用户可见）。

### 验证

- 新增 `test/test_registration_hardening.py`（7 项）：配额 503 且不落库、
  已登录账号不受限、回收只删未绑定、关闭开关、bootstrap 无令牌/错令牌/对令牌、
  未配置令牌时拒绝、policy 默认值。
- `python _runone.py all` → **15 个套件全通过**。
- `create-account.sh` 内嵌 Python 段已用真实库跑过：弱口令被拒、好口令建号成功、重复建号失败。

---

## v0.5.1-dev · 2026-12-08（安全审计修复：边界输入 / 帧上限 / fail-closed 默认值）

### 现象

一次完整的安全性复审（relay + plugin + remote-web 三端全读 + 本机实测）发现四类问题，
其中最严重的一条**一个请求就能让被控端 DSH 进程消失**。

### 根因与修复

**1. [High] 畸形转发输入让被控端进程直接退出（已实测）**

`plugin/index.js` 里 `this.doHttp(...)` 是 async 调用且不 await / 不 catch，而
`http.request()` 对非法 method / path / header 名是**同步 throw**。同步异常在 async 函数里
变成未处理的 Promise rejection，Node 默认 `--unhandled-rejections=throw` 直接 `exit(1)`。
插件跑在 DSH 主进程内 ⇒ **整机 DSH 掉线，需人工重启**。

本机实测（Node v24.15.0）：
```
path:'/a b'             -> ERR_UNESCAPED_CHARACTERS
method:'GE\tT'          -> ERR_INVALID_HTTP_TOKEN
headers:{'x(y':'v'}     -> ERR_INVALID_HTTP_TOKEN
headers:{'x-a':'v\x01'} -> ERR_INVALID_CHAR
```

投递通道是 `/ui/<host>/`：中继的 `_read_headers` 只做 `lower()`、`_fwd` 只走黑名单，
脏头会被原样送进插件。

修复（两道防线，都在 `plugin/index.js`）：
- 新增 `isValidMethod` / `isValidForwardPath` / `isValidHeaderName` / `isValidHeaderValue`，
  在 `doHttp` 入口按 RFC 7230 白名单校验，非法一律 400（`bad_method` / `bad_path`）；
- 新增 `startHttp()` 包装：所有转发都通过它启动，`.catch()` 统一回 `res-end`，
  任何漏网的同步异常都不会再炸进程；
- 请求头改为**小写归一化**下发，非法名/值直接丢弃，重复 `Cookie`/cookie 合并成一条。

**2. [High] 帧长度无上限 → 对端可让中继/插件 OOM**

`relay/relay/tunnel.py` 的 `FrameReader._fill()` 会一直读到够为止，而长度来自对端：
一个声明 `2^40` 的帧头就等于把内存交给对方。插件侧 `MiniWebSocket.onData` 同款。

修复：两端都加 `maxFrameBytes`（默认 16MB，跟 `ui.max_body_bytes` 走），
超限在**进入读取循环之前**就 `ConnectionError`；分片累计字节同样封顶
（否则可以发无数个小帧绕过单帧上限）。

**3. [Medium] 中继的请求头与 WS 回显缺少语法校验**

- `_read_headers`：头名按 `_HEADER_NAME_RE`（RFC 7230 token）校验，非法名丢这一条；
  头值剔除控制字符。`_CTL_RE` 从 `[\r\n\x00]` 扩到 `[\x00-\x1f\x7f]` ——
  只挡三个字符时，`\x01` 仍然会把异常漏给下游（实测）。
- WS 握手回显 `Sec-WebSocket-Protocol` 原来是裸拼字符串（其余响应头都过 `head_bytes`），
  属 CRLF 注入面，现在统一过滤。

**4. [Medium] 出厂默认值 fail-open**

`relay/relay/main.py` 的 `DEFAULTS` 里 `registration: "open"` + `require_account: False`：
裸 `config.json`（缺项）会变成"任何人可注册 + 匿名可枚举全部在线主机"。
改成 `"closed"` + `True`，与 `bootstrap_unbound` 那套"显式 true 才生效"一致。
安装脚本写的就是 `invite` + `True`，升级不受影响。

**5. [Medium] 远控端 `relayBase()` 读取路径未规范化**

`remote-web/src/services/link/connect.ts` 写入走 `normalizeRelay()`，读取却直接
`replace(/\/+$/, '')`。localStorage 同源可写，任何同源脚本（含同源 iframe）塞一个
`http://…` 进来，后续所有 Bearer 令牌与 DLS1 票据就改投明文地址。现在读取也过
`normalizeRelay()`，非法值清掉并回退默认。

**6. 顺带加固**

- `openLocalWs` 的 path 同样过白名单：字符串拼 URL 时 `@evil.com/x` 会被解析成
  userinfo+authority，本机 WS 连到别的 host 并带上中继给的 Cookie（实测）。
- WS 路径的 Cookie 现在只摘中继自己的两条凭证，业务 Cookie 原样保留
  （原来整串不校验直接透传，绕过 HTTP 侧的收口）。
- 空 body 请求现在也计入 `maxInflight`（原来只数 `reqs`，`bodyLen=0` 完全绕过）。
- "只声明 bodyLen 不发 body"的槽位有了回收：`reapStaleRequests()` 挂在心跳节拍上
  （原来 32 个这样的帧就能把隧道焊死）。
- 在飞的本地请求登记进 `locals`，`closeAll()` 逐个 `destroy()`（原来完全不跟踪）。

### 验证

- 新增 `plugin/test-hardening.mjs`（8 组）：12 种畸形 method/path、脏头丢弃、
  Cookie 合并、超长帧、分片超限、槽位回收、空 body 并发上限、ws-open 非法 path。
- 新增 `test/test_transport_hardening.py`（10 项）：三种帧长度形态、`2^40` 声明帧、
  刚好越界帧、缓冲增长、非法头名、头值控制字符、431、`head_bytes` 回归。
- `python _runone.py all` → **14 个套件全通过**（新增套件已挂进 `RUN_ALL`）。
- `node test/tunnel/run.mjs` → 全部通过（26 项，含枚举 oracle、票据、上传、SSE、WS）。
- `node plugin/test-*.mjs` 五个老套件全通过；`remote-web` 的 `tsc` 通过。

### 未修（需要架构改动，已记录在审计结论里）

`/remote/` 与 `/ui/<host>/` 同源、iframe 默认不开 sandbox，理论上被控端页面脚本可横向
操作同账号的其他设备。根治要把 `/ui` 挪到独立 origin；sandbox 属性做不到（会让 DSH
前端白屏，取舍已写在 `DshFrame.tsx` 头部注释里）。

---

## v0.5.0-dev · 2026-12-08（远控端登录页与用户专属页拆分，刷新不再重输密码）+ relay 0.4.0

### 现象
远控页每刷新一次就要重新输一遍账号密码；登录页和连接页挤在同一个地址里，
后退键分不清自己在哪一屏。

### 根因
账号令牌只放在模块内存里（`services/link/account.ts`），页面一卸载就没了；
而连接票据在 sessionStorage，刷新能活。两者生命周期不一致，于是刷新必然掉登录。

令牌不放 sessionStorage / localStorage 是**故意**的：`/remote/` 与被控端 `/ui/<host>/`
同源，被控端页面里的脚本能读 `window.parent.sessionStorage` 把令牌偷走，
再调 `/api/v1/device/code` 把自己的设备绑进受害者账号。

### 改动

**relay（必须升级，前端依赖它）**

1. `policy` 新增 `session_cookie_name`（默认 `dsh-link-session`，不能与
   `ui_ticket_cookie_name` 相同）与 `session_cookie_path`（默认 `/`，线上建议填挂载前缀
   如 `/dsh-relay`；填了之后浏览器不会把 Cookie 发给 `/ui` 与同站其它服务）。
2. 登录/注册成功时下发
   `Set-Cookie: <name>=ses_xxx; Path=<session_cookie_path>; HttpOnly; SameSite=Lax; Max-Age=<session_ttl_days*86400>[; Secure]`。
3. `_session_token()` 先看 `Authorization` 头、再看 Cookie（「优先」只对 `ses_` 令牌成立：
   头里是 `ses_xxx` 且无效即未登录，**不**退回 Cookie；头缺失 / 非 Bearer /
   不是 `ses_` 前缀时按「没有头」处理，继续看 Cookie）；登出时吊销令牌并用同一个 Path
   下发 `Max-Age=0` 的空 Cookie。
4. CORS 补 `Access-Control-Allow-Credentials: true`（只对 `allow_origins` 里的显式白名单
   来源；配 `["*"]` 时不发）。远控端所有请求都带 `credentials: 'include'`，跨域时缺这一条
   浏览器会把整个响应判成 CORS 失败——独立域名部署远控端在本次改动前（relay 0.3.x）
   是能工作的，改成 Cookie 会话后不补这一条就直接坏掉。
5. `Secure` 由可信反代给的 `X-Forwarded-Proto` 决定：relay 自己看到的连接永远是明文 http
   （反代终止 TLS），直连本机（本地调试）时不带。
6. 隧道层 `_strip_ticket_cookie` → `_strip_relay_cookies`：转发给被控端之前把会话 Cookie
   连同门禁票据一起摘掉。`Path` 默认是 `/`（relay 看不到反代剥掉的挂载前缀），
   此时 Cookie 会随 `/ui/<host>/` 请求进来——不摘就等于把中继账号令牌送进被控端机器；
   收窄 `session_cookie_path` 后这一层仍然保留，作为配错时的兜底。

**远控端（remote-web）**

1. `account.ts`：删掉旧的 sessionStorage 迁移逻辑；新增 `restoreAccountSession()`，
   页面加载时用 Cookie 问 `/api/v1/account/me` 把会话问回来；所有账号相关请求带
   `credentials: 'include'`。
2. `App.tsx`：改成 hash 路由——未登录 `#/login`，登录后 `#/u/<账号名>`；
   地址用 `replaceState` 纠正（手动改 hash 也会被纠正回自己的专属页）；
   断开连接不再 `window.location.reload()`。
3. 刷新后已连接的设备自动恢复（连接票据仍在 sessionStorage）。
4. 退出账号时连 sessionStorage 里的连接票据一起清掉：否则同一账号再登录，
   12 小时内会跳过连接口令直接进上一个连接。

### 验证
- 新增 `test/test_session_cookie.py`（23 项）：Cookie 属性、Secure 判定、只带 Cookie 过
  `/account/me` / `/hosts` / `/ui/ticket` / `/device/code`、伪造 Cookie、头优先于 Cookie、
  登出清 Cookie 并吊销、收窄 Path（含登出用同一 Path 清 Cookie）、
  隧道不把中继凭证转发给被控端。
- 现有 12 个老套件全部通过，无回归；`_runone.py all` 已把新套件排进去（此前漏挂，
  一键跑全部时根本跑不到这 23 项）。
- 本机实跑（同源静态代理 + 本机 relay + 内置浏览器）：
  登录 → 跳到 `#/u/verifyuser` → 刷新仍停在专属页、`/api/v1/account/me` 200、
  `document.cookie` 为空（脚本读不到令牌）→ 退出后刷新停在 `#/login`。
- 收窄 Path 实跑（relay 配 `session_cookie_path=/dsh-relay`，代理把 relay 挂在该前缀下）：
  登录 → 刷新仍登录；同站其它路径的请求**不带**会话 Cookie，`/dsh-relay/api/v1/account/me` 正常 200。

### 部署注意
- **relay 必须先升级**；旧 relay 不下发 Cookie，刷新后仍会掉登录（其余功能不受影响）。
- 不改 `config.json` 也能跑（`session_cookie_name` / `session_cookie_path` 都有默认值）；
  可以在 `policy` 段加 `"session_cookie_path": "/dsh-relay"`（换成你自己的挂载前缀），
  把会话 Cookie 限制在 relay 自己的路径下。
  > ⚠️ **v0.5.3 更正**：本条最初被写成「这样浏览器根本不把会话 Cookie 发给 `/ui`」，
  > 并暗示它可替代同源隔离——**这是错的**。`Path` 只决定 Cookie 发给哪些路径，
  > 而越界请求打的是 `/dsh-relay/api/v1/*`，正好落在收窄后的前缀里。详见 v0.5.3 条目。
- 页面与 relay 必须同站点（`SameSite=Lax` + 页面 CSP 的 `connect-src 'self'` 本来就要求同源），
  跨站部署时刷新会掉登录。
- **独立域名部署远控端要补 CORS**：远控端现在所有请求都带 `credentials: 'include'`，
  浏览器要求响应同时有 `Access-Control-Allow-Origin: <具体来源>` 与
  `Access-Control-Allow-Credentials: true`。relay 已按 `allow_origins` 的**显式白名单**
  下发后者（`allow_origins: ["*"]` 时不发——规范禁止 `ACAO="*"` 带凭据，那种配置下
  跨域带 Cookie 必然失败，只能用于匿名访问）。
- **残余风险（未消除，属架构级）**：`Path=/` 时同源的 `/ui/<host>/` 里的被控端脚本
  虽然读不到 HttpOnly Cookie 的内容，但可以借浏览器自动带上它去调
  `/api/v1/device/code` 等接口，且这个窗口从"本页生命周期"拉长到了
  `session_ttl_days`（默认 7 天）。隧道层摘 Cookie 只挡住"转发给被控端机器"，
  挡不住这条同源调用路径。要彻底消除，必须把 `/ui` 挪到另一个来源（独立域名），
  或把 `session_cookie_path` 收窄到挂载前缀（浏览器就不再把 Cookie 发给 `/ui`）。
  **线上请务必收窄 Path。** 把 relay 拆到子域**不能**解决这一条：`/ui` 与 API 仍在
  同一个子域里，对 iframe 而言还是同源，只是去掉了「远控页 ↔ iframe」那层同源。
  两种形态的完整对比见 README「部署形态：子路径 vs 子域」。

---

## v0.4.10-dev · 2026-12-07（修：隧道无心跳导致周期性断连）+ 插件 0.3.10

### 现象
远控用一会儿就「断联」，过一会儿又「重连」。断开窗口内所有 `/ui/*` 请求返回 404，
包括 `session/prompt`——远控页表现为弹窗
`transport failure for /api/session/prompt: HTTP 404` + `{gateway/internal}`，
侧边栏、插件面板也成片 404。

中继侧实测（24 小时）：`[tunnel] demo-laptop down` **25 次**、`up` 35 次，
每次断开 30~100 秒。

### 根因
**整条隧道没有任何心跳。** 两端的 ping/pong 处理都是齐的：

- 中继 `WSConn.recv()`：收到 ping（op 9）会立刻回 pong（op 10）；
- 插件 `MiniWebSocket.onFrame()`：收到 ping 回 pong、收到 pong 忽略；

但**两端都没有主动发 ping 的代码**。链路空闲时，中间的 NAT / 云安全组 /
家用路由器会静默回收连接状态；两端都没有读超时，插件要等到下一次写失败
（`read ECONNRESET`）才知道断了。断连窗口内中继查不到隧道，
`/ui` 门禁按统一 404 处理——就是那屏 404。

已排除的两个怀疑：

- **不是 Caddy**：18091 的两条 `reverse_proxy` 都是
  `read_timeout 0 / write_timeout 0 / flush_interval -1`，不会主动掐空闲连接。
- **不是票据密钥轮换**：`ui_ticket_secret` 已由 root 预置（64 字符），
  重启不会换密钥。日志里的 `bad_ticket` 是断连窗口的副产物，且被
  `deny_log_throttle_seconds` 节流成每分钟一条。

### 修复（只改插件，无需动服务端）
1. 隧道连上后每 **25 秒**发一个 WebSocket ping 保活。
2. 收到 pong 刷新判活时间；**75 秒**没有 pong 就主动断开，让外层立刻重连，
   不再干等 TCP 超时（那可能要好几分钟）。
3. 判活**只在收到过 pong 之后**才启用：万一对面是旧版中继、不回 pong，
   ping 照常发（保住 NAT 映射），但不会误判断线把连接杀掉。
4. 重连退避上限 **30s → 10s**，缩短"断联→重连"的体感。
5. 两个间隔都可配置：`tunnelHeartbeatMs` / `tunnelHeartbeatTimeoutMs`。

### 新增测试
`plugin/test-heartbeat.mjs`（6 项）：ping 周期、超时断开、旧中继不误杀、
stop 后不再发、两个默认值。

---

## v0.4.9-dev · 2026-12-07（修：被控端拿不到 DSH token）+ 插件 0.3.9

### 现象
远控端点开设备后报「**被控端拿不到 DSH token（DSH 可能未启动）**」，
而 DSH 明明在运行（插件隧道、轮询都正常）。插件日志只有一行：

```
取 token 失败（DSH 可能未启动），上报中继
```

### 根因
`tokenCandidates()` 里这一行 **在任何 try/catch 之外**：

```js
const port = ctx.get?.('webServer')?.port ?? ctx.webServer?.port ?? config.dshPort
```

Cordis 里访问尚未就绪的服务可能**抛异常而不是返回 undefined**。
一旦这行抛错，整个 `tokenCandidates()` 中断，异常被 `getLocalDshToken` 的
外层 `catch {}` 静默吞掉，函数返回空字符串 —— 于是三条候选路径
（`connection.authenticatedUrl` / `webServer.launchToken` / 环境变量）
**一条都没机会执行**，最终只剩那句毫无信息量的"DSH 可能未启动"。

### 修复
1. **所有服务访问包进 `safe()`**：抛错只记录到诊断列表，不中断后续候选。
   这是真正的修复——port 只用于拼 URL，根本不该有权让整个取 token 流程失败。
2. **候选从 1 条扩到 6 条**，覆盖 DSH 各版本用过的形态：
   `ctx.connection.authenticatedUrl` / `ctx.get('connection').authenticatedUrl` /
   `webServer.authenticatedUrl` / `webServer.launchToken` /
   `webServer.browserAuth.launchToken` / `DSH_WEB_URL`
3. **启动探测**（每次加载打 2 行）：列出关键服务是否存在、哪些候选可用、失败的
   具体原因。以后遇到版本差异，看日志即可定位，不必再改代码重启。
4. **失败诊断**（节流 30 秒）：逐条列出每种候选的失败原因，而不是一句话打发。

### 实机验证（DSH 0.2.2-rc.5）
```
启动探测: webServer=有(object) ; connection=有(object) ; httpServer=无 ; server=无
启动探测: token 候选=connection:ctx.connection,connection:ctx.get(connection)
          ; port=52557 ; 失败原因=webServer.launchToken=undefined
登录: token 长度 43，本机端口 52557
登录: /?token -> 303，dsh-auth cookie 1 条
登录自检: 用刚签发的 cookie 访问首页 -> 200
```

结论：
- 有效路径是 `connection.authenticatedUrl()`（官方方法，拼 `?token=`）
- **`webServer.launchToken` 在本版本是 `undefined`**，该候选实际不可用
- **`DSH_WEB_URL` 在插件进程里未设置**（子进程才继承），环境变量兜底也不可用
- 远控登录全链路打通：请求 → 密文 → 解密 → 303 换 cookie → 首页 200

- 插件版本 **0.3.9**

### 顺带发现
`DSH_WEB_URL` 只对 DSH 的**子进程**可见，主进程（插件所在）里没有。
所以"读环境变量拿 token"这条路在正式形态下永远不成立，保留它仅作兜底。

---

## v0.4.8-dev · 2026-12-07（部署脚本修正 + 服务器重新部署）

### 修：`deploy-relay.sh` 在未指定 `--migrate` 时打印误导性警告
- 原先 `MIGRATE=""`（默认不指定外部迁移脚本）会走到
  `log "警告: 找不到 ，跳过迁移"` —— 路径是空的，读起来像出错了。
- 实际"不指定外部迁移"是**正常情况**：结构迁移由 relay 启动时完成
  （`CREATE TABLE IF NOT EXISTS` + 列补齐）。
- 改为四分支，文案明确：
  `--skip-migrate` / 未指定（自动）/ 指定且存在 / 指定但不存在。
- `bash -n` 通过。

### 重新部署服务器中继（2026-12-07 00:14）
按标准 `deploy-relay.sh` 流程（sha256 → 私有临时目录解包 → 结构/语法/导入检查
→ 备份 → 停服 → 落盘 → 启动 → 健康检查），不再像之前那样手工 `scp` 覆盖。

| 项 | 结果 |
|---|---|
| 发布包 | 10 文件 / 55.7 KB，sha256 `b15f37a4…7966` |
| sha256 校验 | 通过 |
| 停服前检查 | 语法编译 + 模块导入 + 结构断言全部通过 |
| 备份 | `/root/relay-backup-20261207-001458`（500 KB，目录 700/文件 600） |
| 健康检查 | 通过 |
| 配置保留 | `registration=invite`、`require_account=true`、`trusted_proxies`（含 172.20.0.3）、`ui_ticket_secret` 均未变 |
| 数据库 | 未丢：1 账号 / 1 主机 / 1 邀请码 / 3 会话；主机已绑定账号 `demo` |
| 隧道 | 重启后 ~4 秒重连成功（`[tunnel] demo-laptop up`） |
| 代码一致性 | 9 个 `.py` 的 md5 与仓库**逐字节一致** |

另外确认：`/opt/dsh-relay/relay/` 下已无 `ui_proxy.py`（仓库中已删除），
部署包与仓库同步。

### 测试偶发性说明
`test_ui_ticket_api` 在全量连跑中**偶发**失败（约 1/4~1/5），单独跑 18/18 通过。
已排除：与本次改动无关（文档/CLI 删除不涉及 relay），且 `_runone.py` 早已改为
子进程隔离 + `SO_REUSEADDR`。怀疑是该套件内**多个 server 端口**（3 个）
与自身出站连接的临时端口冲突，属测试脚手架问题，不影响生产行为。
待后续把 `test_ui_ticket_api` 的端口分配改为"先占住再交付"模式。

---

## v0.4.7-dev · 2026-12-07（删除失效 CLI）

### 删除：`remote-cli/`（`dshrc.mjs`）
- 早期调试用的命令行远控端，只有 1 个文件（4.5 KB）。
- **已失效**：安全加固加了 `require_account=true` 后，`/api/v1/hosts` 与
  `/api/v1/request` 都需要账号会话，而 CLI 里是
  `new RelayClient({ username: 'remote', secret: 'x' })` —— 占位符，从未接账号登录。
  实测两条命令都返回：
  ```
  查询失败: { ok: false, error: 'login_required' }
  请求失败: login_required
  ```
- 功能已被 `remote-web`（浏览器）完整覆盖，且 Flutter App 也已移除，
  CLI 是最后一个非网页入口，属于死代码。

### 删除：`plugin/test-live.mjs`
- 手工联调脚本（需 `DSH_LINK_TEST_PASSWORD` + 真实中继），不在自动化测试里。
- 三处失效：`/api/v1/hosts` 未带会话、依赖刚删除的 `remote-cli`、
  第 4 步 spawn CLI 必然失败。
- 覆盖范围被 `test/tunnel/live-login.mjs` 完全超越（后者多验证了换 cookie、
  静态资源、WS 升级）。

### 修：`test/tunnel/live-login.mjs` 已经跑不起来
- **配置路径失效**：原来读 `%TEMP%\dsh-wstunnel\plugin-desktop\cordis.patch.yml`，
  那是早期实验的临时目录，早已删除 → 启动即 `ENOENT`。
  改为按优先级查找，并同时支持 JSON 与 YAML：
  `$DSH_LINK_CONFIG` > `~/.dsh/dsh-link/settings.json` > 旧 yml。
- **地址写死**：`uiBase` / `wsUrl` 硬编码 `relay.example.com`，即使传了
  `DSH_LINK_RELAY` 也仍打旧地址。改为从实际中继地址推导 origin。
- **退出码被污染**：Node 24 下 fetch（undici）keep-alive 连接还挂着时调
  `process.exit()` 会触发
  `Assertion failed: !(handle->flags & UV_HANDLE_CLOSING)`，
  退出码变成崩溃值 `-1073740791`。改为 `process.exitCode` 让进程自然结束（现在是 2）。
- **缺少前置条件提示**：开启账号体系后该脚本无法直接运行（`login_required`），
  现在给出可读的三条可选处理方式，而不是让使用者对着 401 猜。

### 结果
- 顶层目录：`plugin/ relay/ remote-web/ docs/ test/ ops/` + README/CHANGELOG/LICENSE
- 非网页远控入口已全部移除，`/remote/` 是唯一远控端。

---

## v0.4.6-dev · 2026-12-07（文档清理）

### 删除：`remote-web/docs/README.zh-CN.md`
- 1.6 KB，无人引用，且有**三处事实性错误**：
  - 说"连上之后进入的是 chat-demo 原有界面" —— 实际已改为 `DshFrame` iframe 嵌入被控端 DSH
  - 说"还没有接到 DSH 的会话 API" —— 实际 DshFrame 已完整实现票据换 cookie + iframe
  - 说"token 只存 sessionStorage" —— 实际存的是 ticket（加密后的），不是明文 token
- 目录也只列了 3 个 link 文件，实际有 8 个。
- 它会让读者以为项目**还没做完**，而实际上线上已在跑。
- 与 `remote-web/NOTICE.md` 职责重复且不如其准确；同一件事两份说法、其中一份是错的，比只有一份错文档更糟。
- **已删**。来源与许可统一以 `NOTICE.md` 为准；构建命令在根 README。

### 删除：`docs/OFFICIAL-REMOTE-API.md`
- 4.9 KB 内部调研笔记（分析官方 `dsh-api-remote-access` / `dsh-api-gateway`
  能否替代本项目的隧道），全仓 **0 处引用**。
- 结论（"官方 remote-access 是授权层，不是传输层"）已写进本 CHANGELOG。
- 调研对象是 0.2.3-alpha3 时期的内部包结构，alpha4 已变动，内容过时。

### 修正：`docs/SAME-INSTANCE.md`
- 删掉过时描述：「当前安装的是探针配置 `probeOnly: true`（不连中继）」、
  「junction 指向临时目录的副本」——实际已是正式模式、junction 指向开发仓库。
- 改为「装好之后应该看到什么」：给出正式模式的正常日志样式，以及
  `probeOnly` / 缺配置 / `username_taken` 三种异常日志的对照表。
- 「六、下一步」原文写"隧道正式接入时…"（将来时），实际**已完成**，改为「已接入：隧道走同实例」。
- 新增「七、常见故障」：`username_taken` 残留记录清理（含备份+SQL）、
  隧道 403（指向 `ops/server/README.md` 的 `trusted_proxies` 一节）、
  指数退避重连如何判因、改代码不生效时怎么查 junction。
- 验证记录里的真实会话 ID 改为占位符。

### 结果
- `docs/` 只剩两个文件，职责清晰：
  - `PROTOCOL.md`（414 行）协议规范，接口与代码交叉验证一致
  - `SAME-INSTANCE.md`（103 行）桌面端接入与排障
- 全部 Markdown 内部链接已验证有效（0 处失效）。
- 所有文档内部锚点引用（「见下文…」）已验证无悬空。

---

## v0.4.5-dev · 2026-12-07（许可证与归属）

### 新增根 LICENSE（MIT）
- 项目此前**没有任何许可声明**——默认是"保留所有权利"，别人无法合法使用、修改、分发。
- 现根目录加 `LICENSE`（MIT），并在 "第三方组件说明" 段落指出 `remote-web/` 的特殊性。

### `remote-web/NOTICE.md` 重写为逐文件归属
- 与上游 `cdf9617` 逐文件比对后如实分成三类：
  - **完全原创 13 个文件 / 约 1,819 行**：`components/link/`、`services/link/`、`utils/error.ts`
  - **改写自上游 4 个**：`App.tsx`、`main.tsx`、`index.html`、`services/settings.ts`
  - **上游原样保留 7 个 / 约 524 行**：`theme.css`、`theme.ts`、`Button.tsx` 等仍在使用的通用组件
- 明确结论：因为仍有 7 个上游文件在用（MIT 意义上的 "substantial portions"），
  `remote-web/LICENSE` **必须保留**；要换成自己的许可，需先把这 7 个文件全部重写。
- 补「与上游的关系」：不再跟随上游、不合并更新、不向上游回贡，并说明原因。

### 清理上游残留文档
- 删除 `remote-web/README.md` 与 `README.zh-CN.md`——内容仍是 chat-demo 的
  "基于 DeepSeek API 的静态聊天示例"，与当前产品不符，留着会误导。
- 此前误以为已删除，实际只删了副本、源仓库仍在；现两边都已清除。

---

## v0.4.4-dev · 2026-12-06（配置迁移修复 + 文档与脱敏）

### 修：顶层配置键不再静默失效（relay/main.py）
- 背景：早期配置把这些键写在**顶层**（部署脚本和文档示例都这么写），后来统一收进
  `policy` 段。升级已有机器时，顶层写法会被静默忽略，部署者以为改了其实没生效。
- 现在 `load_config()` 做通用桥接，覆盖 5 个键：
  `trusted_proxies` / `request_per_host_per_minute` / `ui_ticket_ttl_seconds` /
  `ui_ticket_cookie_name` / `forward_authorization`。
  规则：**policy 段显式写了以 policy 为准**，否则退回顶层同名键。
- 顺带修掉一个真 bug：数值兜底循环里 `raw = cfg.get(key, fallback)` 覆盖了同名变量
  `raw`（整个配置字典），导致后续读 `raw.get("policy")` 抛异常。这个异常之前被
  吞掉，表现为"policy 显式值被顶层值覆盖"。

### 修：`trusted_proxies` 默认值填错（导致隧道 403）
- `install-relay-first-time.sh` 与 `apply-limits-config.sh` 原先把 `trusted_proxies`
  写成监听地址（`172.20.0.1`，docker 网关）。但这里要的是**反向代理的真实源 IP**
  （本仓库 docker 形态下 Caddy 是 `172.20.0.3`）。
- 症状：插件日志重复 `隧道错误: 升级被拒绝 status=403`，而中继日志里**看不到任何
  拒绝记录**（拦在 `tunnel._trusted_source()`，不写日志）。
- 已改默认值为 `172.20.0.3`，并在脚本与 README 里写明"怎么查真实值、怎么判断
  是 403 还是 401"。

### 修：设置页「在线设备」永远显示 0
- `/health` 在安全加固时移除了 `onlineHosts`（免费的主机数探测面），但插件还在读它，
  于是设置页永远显示"在线设备 0"。
- 改为显示「可达（v<版本>）」，不再假装有这个计数。

### 文档
- `ops/server/README.md` 新增「核对 `trusted_proxies`」一节：症状、根因、三条
  `docker inspect` / `wget` 验证命令、幂等修复脚本。
- 打包示例改为**按目录全收**并自带模块自检——原先白名单式打包会漏掉新增的
  `policy.py` / `uiticket.py`，导致服务器 `import` 失败。
- 主 README 的 `config.json` 示例同步修正 `trusted_proxies`，并标注填错的后果。

### 脱敏
- 源码/测试/文档中所有真实服务器信息替换为占位符：
  `https://relay.example.com/dsh-relay`、`<server-ip>`、`~/.ssh/dsh_relay_key`。
- 覆盖 `plugin/`、`remote-web/src`、`remote-web/scripts`、`test/tunnel/`。
- 全仓搜索真实服务器 IP、生产域名、SSH 私钥路径，均已 **0 命中**
  （`plugin/cordis.patch.yml` 是 gitignore 的本机配置，保留真实值不上库）。

---

## v0.4.3-dev · 2026-12-06（凭据自检 + 移除 Flutter App）

### 被控端插件：凭据自检与注册失败可见（plugin/）
- 启动时先用 `POST /api/v1/fail`（假 requestId）探测本机 secret 是否仍被中继认可：
  - `invalid_secret` → 判定为换过中继 / 中继库重建，清掉盘上死 secret 并按原主机名重新注册；
  - 网络不可达 → 保留旧凭据，交给轮询守护重试（**不会因断网误删**）；
  - 重新注册成功 → 写入新 secret；若尚无接入码，日志提示到远控端生成并填写 `bindCode`
- 注册失败（如 `username_taken`）不再只写日志：错误与处理建议落盘到
  `$DSH_HOME/dsh-link/state.json` 的 `lastRegError`，DSH 设置 → dsh-link「状态」卡片
  直接显示红色告警（含原因、建议、时间），注册成功后自动清除
- 报错文案：`username_taken` = 主机名已被这台中继上的其他主机占用（换名或让管理员删旧记录）；
  `unreachable` = 连不上中继（检查地址/网络，恢复后重启 DSH 会重新注册）
- 新增 `plugin/test-credentials.mjs`：失效凭据重注册、有效凭据不重注册、断网保留凭据、
  主机名被占、死 secret 清理、lastRegError 结构、secret 不进 URL，共 7 项
- 插件版本 **0.3.8**

### 移除：Flutter 远控端（app/）
- 代码完成后一直未做真机编译验证；网页版 `/remote/` 已覆盖同等功能，
  手机浏览器直接访问即可（响应式布局 + CSP 已就绪），不需要装 App。
- 移除 `app/` 整个目录（13 文件）、`.gitignore` 的 Flutter 段、README 的构建说明；
  「跨语言」表述同步从「Node / Python / Dart / 浏览器」改为「Node / Python / 浏览器」
  （DLS1 的浏览器实现仍在 `remote-web/src/services/link/dls1.ts`）。
- 如需恢复，从本文件 `v0.4.0-dev` 之前的历史版本取回即可。

---

## v0.4.2-dev · 2026-12-06（死代码清理）

### 远控端 Web（remote-web）裁剪为纯远控外壳
- 该项目 fork 自 `deepseek-ai/chat-demo`，原型的聊天界面对远控端已无用途：
  `App.tsx` 的三屏流程（账号 → 选设备 → iframe 嵌入）把它挡在最后，运行时走不到，
  但被静态 import 打进主包。现已整体删除。
- **体积**：JS 3,171 KB / 89 chunk → **177 KB / 1 chunk**；源码 153 文件 → 24；
  主包 504 KB → 177 KB。`tsc` / `oxlint` / 构建全部无错。
- 删除范围：聊天栈（session/messages/chatInput/sider/search）、`services/chat/*`
  （含历史归档 zip 读写）、语音、Markdown/KaTeX/Mermaid、附件上传、设置面板、
  `i18n`、未使用的 base 组件（Modal/Select/Tooltip/IconButton/Menu/icons）。
- `main.tsx` 不再无条件 `ensureKatex()`（首屏少一次无用加载）。
- `services/settings.ts` 移除 API Key 的 localStorage 持久化，只保留 locale 与主题。
- CSP 相应收紧：去掉 `media-src`/`worker-src`，`img-src` 不再放开 `https:`。

### 部署脚本：三份复制品合并为一份
- `deploy-relay-accounts.sh` / `deploy-relay-limits.sh` / `upgrade-hardening.sh`
  与 `deploy-relay.sh` 逐行同构（314~318 行 × 3），只差"部署后合并一段配置"。
  现统一为 **`deploy-relay.sh` + 两个 `apply-*-config.sh` 收尾脚本**，省 930 行。
- 等价写法：`deploy-relay.sh --post apply-accounts-config.sh`

### 其它删除
- `relay/relay/ui_proxy.py`：已废弃的转发实现（函数体即 `NotImplementedError`），
  连同 `api.py` 的兼容 import 一起删除
- `Store.port_for` / `Store.set_online` / `Store.recent_audit`：零调用方法
- `relay/dls1.py` 的 `Policy` + `check_password_strength`：与 `relay/policy.py`
  重复的策略实现——**这正是早期"文档说 12 位、代码只查 8 位"漂移的来源**。
  现策略只有 `policy.py` 一处真源，`dls1.py` 只保留 DLS1 字节格式实现
- `archive/`（一次性 WS 原型）、`local-demo/`（与 test/ 重复）
- `relay6.zip` / `relay7.zip` 部署包快照，以及 5 个调试残留目录

### 修：测试跑器不隔离导致随机失败
- `_runone.py` 原先用 `runpy` 在**同一进程**里连续跑 12 个套件。
  `RelayHandler` 的状态是类属性，后一个套件的 `serve()` 会覆盖前一个；
  加上监听端口未完全释放，约 1/4 概率出现 `WinError 10053` 之类的随机失败。
- 改为**每个套件独立子进程**，连续多轮运行稳定全绿。

---

## v0.4.1-dev · 2026-12-06（安全加固第二轮）

### 部署脚本：先校验、后停服，失败可自愈（ops/server/）
- 旧流程「`systemctl stop` → 解包 → 覆盖」有单点致命问题：包损坏或校验缺失时
  服务已经停了，线上直接躺。五份脚本（`deploy-relay` / `deploy-relay-accounts` /
  `deploy-relay-limits` / `upgrade-hardening` / `install-relay-first-time`）统一改成
  **sha256 校验 → 700 私有临时目录解包 → 结构检查 → `py_compile` 全量 →
  `import relay.main` 导入检查 → 全部通过才 `systemctl stop`**
- 发布包必须带同名 `.sha256`；缺失时默认拒绝部署，只有 `--force` 才放行（并打警告）
- 解包后断言包内无符号链接、无设备/管道等非常规文件，避免把软链带进 `/opt`
- 停服后用 `trap ... ERR` 兜底：异常退出先尝试拉起服务，拉不起来就用最近一次备份回滚
- 备份目录 `install -d -m 700`、备份文件 `chmod 600`（原来默认 755/644，
  同机任何用户都能读 `relay.db`），并只保留最近 3 份
- `die()` 也会走 `on_err`：迁移报错、健康检查不过等"停服之后的失败"同样能自愈
- sha256 解析兼容 `hash  file` / `hash *file` / `SHA256 (file) = hash` 三种格式
- `deploy-relay-accounts.sh` 的账号配置合并移到健康检查**之后**，
  不再出现"服务没起来但配置已改"的半吊子状态；新增 `--post` 收尾钩子
- `deploy-relay-limits.sh` 原先没有 `test -f`/`py_compile`，现与本套流程对齐
- `install-relay-first-time.sh` 预置 `ui_ticket_secret`：relay 以 `dsh-relay` 用户运行、
  写不回 `root:dsh-relay 640` 的 config.json，不预置就会每次重启换票据密钥
- `install-relay-first-time.sh` 不再无条件覆盖 `config.json`（默认保留，`--force-config` 才重写）
- 全部脚本加 `set -Eeuo pipefail`、参数化（`--pkg/--sha/--keep-backups/--health-url`）

### systemd 加固补全（install-relay-first-time.sh）
- 在原有 `User`/`NoNewPrivileges`/`PrivateTmp`/`ProtectSystem=strict`/`ProtectHome`/空 Capability 之上补：
  `UMask=0077`、`PrivateDevices`、`ProtectKernelTunables`、`ProtectKernelModules`、
  `ProtectControlGroups`、`ProtectClock`、`ProtectHostname`、`RestrictSUIDSGID`、
  `RestrictNamespaces`、`LockPersonality`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`、
  `SystemCallFilter=@system-service`、`SystemCallArchitectures=native`、
  `RestrictRealtime`、`ProtectProc=invisible`/`ProcSubset=pid`
- 每条都在 unit 里写了注释；「起不来先删哪条」的排查顺序写进
  `ops/server/README.md`「systemd 加固说明」，安装脚本失败时也会直接打印这份清单
- 故意不开 `MemoryDenyWriteExecute`：CPython 扩展/ctypes 会申请可写可执行内存，开了会随机崩

### 新增 ops/server/harden-relay.sh
- 幂等的服务器加固巡检/收口脚本，默认 **dry-run 只打印**，`--yes` 才执行不可逆操作
- ufw 目标状态：只保留 22 / 80 / 443 / 3478，以及 `172.20.0.0/16` 到 18090/18091
- 删除 18022 的 Anywhere 放行（早期 SSH 反向隧道遗留，配合 `GatewayPorts clientspecified`
  等于把工作站 SSH 挂公网）
- 清理 `/root/relay-backup-*`（保留 3 份）、检查 `relay.db` / `/var/lib/dsh-relay` /
  `config.json` / 日志权限（含 WAL/SHM）、打印 `systemd-analyze security` 评分与暴露面体检

### Caddy 响应头（ops/server/README.md）
- `/remote/*` 增加 CSP（`script-src 'self'`，KaTeX/Mermaid 需要 `style-src 'self' 'unsafe-inline'`）、
  HSTS、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、
  `frame-ancestors 'none'`、COOP/CORP、`Permissions-Policy`
- `/ui/*` 用 `frame-ancestors 'self'` + `X-Frame-Options: SAMEORIGIN`，允许被本站 `/remote/` 嵌入；
  **不加严 CSP**（那里转发的是被控端 DSH 自己的页面，加严会把 DSH 前端打挂）

### ops/dsh-tunnel.ps1：不再把工作站 SSH 挂公网
- 关键修复：`-R 0.0.0.0:18022:127.0.0.1:22` 改成 `-R 127.0.0.1:18022:...`，
  远端绑定只对本机生效，需要访问时用 `ssh -L` 而不是暴露端口
- `StrictHostKeyChecking=accept-new` → `yes` + 显式 `UserKnownHostsFile`，
  不再有任何 TOFU 空间；删除 `while($true)` 的无限重连，改成一次性调试工具
- 加 `IdentitiesOnly=yes` 与参数化（`-ServerHost/-KeyPath/-SshPort/-WebPort`），
  私钥路径改成 `~/.ssh/dsh_relay_key` 占位符
- 文件头写明"**仅用于临时调试，默认不要开机自启**"

### 文档
- `README.md`：安全模型新增「`/ui` 门禁：票据换 Cookie」小节；
  「服务器配置」重写，给出含 `policy` 段全部字段的完整 `config.json` 示例，
  并按"调大/调小分别有什么后果"逐条说明；接口表补充 `/api/v1/ui/ticket`、
  `/api/v1/policy`、`/api/v1/account/sessions/revoke-all`、`/dsh-tunnel`
- `docs/PROTOCOL.md`：新增 11.6「`/ui` 门禁与 UI 票据」（换票接口、票据格式
  `v1.<payload>.<sig>`、Cookie 作用域、门禁失败统一 404 的枚举防护、session 端点限流）、
  12.4「会话语义」（绝对过期/闲置过期/UA 绑定/会话上限/全端登出）、
  第十三节「可配置策略」
- `ops/server/README.md`：新增「从旧版本升级」节（数据库自动迁移、`ui_ticket_secret`
  的预置方式、`/ui` 直连行为变化与远控端必须同步更新）、「预置 UI 票据密钥」
  实操片段、systemd 加固项逐条说明与起不来时的删减顺序、Caddy 响应头片段、占位符化
- 仓库内真实主机名、真实 IP、真实私钥路径统一替换为
  `<your-host>` / `<server-ip>` / `~/.ssh/dsh_relay_key`

### 文档与代码对齐（本次核对结论）
- 文档里的 `policy` 段（21 键）与 `ui` 段（19 键）逐项比对过 `relay/policy.py`
  的 `DEFAULT_POLICY` 与 `relay/tunnel.py` 的 `DEFAULT_UI_LIMITS`，键名与默认值一致
- `ui_ticket_secret` 的写入能力与最初假设不同：`main.ensure_ticket_secret` 确实会
  尝试原子写回 config.json，但服务以 `dsh-relay` 用户运行、文件是 `root:dsh-relay 640`，
  实际写不回去。因此改为「必须由 root 预置」，安装脚本与 `harden-relay.sh` 都已覆盖
- 任务描述给出的行号与真实文件有偏差（例如解包段落还包含 `__main__.py` 的拷贝、
  `deploy-relay-limits.sh` 也不带 sha 校验），实现一律以真实代码为准

---

## v0.4.0-dev · 2026-12-06

### 修复：桌面 DSH 重启后远控登录 401（2026-12-06 晚）
- 现象：远控页嵌入桌面 DSH 时一直提示 `dsh web authentication required`，
  重试无效，客户端显示「被控端拒绝了登录」
- 根因一：DSH 的网页首页只认**浏览器 cookie**（version 1），
  由 `GET /?token=...` 签发；插件之前用的 `/connect` 签发的是
  **API cookie**（version 2），首页一律 401
- 根因二：launch token 是 DSH 进程级随机值，DSH 重启就变。浏览器票据里
  封的是旧 token，「重试」反复提交同一张旧票据，永远登录不上
- 修复：
  - 登录改用 `/?token=` 换浏览器 cookie
  - 插件严格校验票据里的当前 token，旧票据直接 401，不再代换本机 token
  - 远控端把连接口令留在**内存**里（不落盘），遇到 `login_failed` 自动
    重新请求一次 token、生成新票据并重试；刷新页面后口令清空，需重连
- 实机日志：旧票据 401 → 远控端自动取新 token → 303 换到 cookie → 首页 200，
  之后 UI 接口全部 200
- `plugin/test-session.mjs` 5/5（含旧票据严格返回 401）
- 插件版本 0.3.7

### 一次性跳转登录，兼容禁用 fetch cookie 的浏览器（2026-12-06）
- 问题：部分 WebView/隐私浏览器不保存 fetch 响应里的 `Set-Cookie`，iframe 打开
  `/ui/<host>/` 时被 DSH 拒绝（`dsh web authentication required`）
- 改为：session 接口只返回一次性 `loginPath`，iframe 导航到
  `/ui/<host>/__dsh-link/connect?n=<nonce>`，被控端回 302 + `Set-Cookie`，
  浏览器按导航写入 cookie 后进入首页
- nonce 为 24 字节随机值，120 秒过期、一次性使用、最多同时存在 16 个
- WebKit 实测（模拟严格 cookie 策略）：session 200、跳转归一、首页 200、
  cookie 已存、复用进入 200、nonce 重放 401，全部通过
- 插件版本 0.3.5

### 登录票据替代 URL token（2026-12-06）
- 远控端连上后先用连接口令把 DSH token 加密成 DLS1 票据，POST 到
  `/ui/<host>/__dsh-link/session`，由被控端插件本地解密并调用 DSH `/connect` 换 cookie
- iframe 地址改为 `/ui/<host>/`，地址栏、Referer、浏览器历史、中继日志都不再出现 token
- 插件校验请求来源（`Origin` 或 `Sec-Fetch-Site`），票据只在内存解密；中继只看到密文
- 连接会话改存加密票据（sessionStorage），旧版含明文 token 的会话自动失效并要求重连
- 已在真实 DSH 实例验证：票据登录返回 `dsh-auth-*` cookie，带 cookie 访问首页 200；
  线上假 token 返回 401，跨源请求返回 403
- 新增 `plugin/test-session.mjs` 4/4：正确票据、跨源 403、错密码 400、缺 cookie 401
- 插件版本 0.3.4

### DSH 原生设置分区（2026-12-06）
- 设置页改为 DSH 设置面板内的 `dsh-link` 分区，不再另起 HTTP 端口或独立网页
- 可改中继地址、主机名、连接密码、显示名、DSH 端口、隧道开关、一次性接入码
- 保存到 `$DSH_HOME/dsh-link/settings.json`，优先级高于 YAML；重启 DSH 生效
- 页面不回显密码/接入码，只显示是否已保存；接口走 DSH 的已认证通道
  `/api/dsh-link/settings`（`ctx.connection.fetch.register`，仅 owner 可用），
  非登录状态返回 401
- 绑定成功后自动从设置文件删除已用接入码；YAML 里的 `bindCode` 需手动删
- 已在桌面 DSH 0.2.2-rc.5 真机验证：设置分区显示状态、读取配置正常；
  未登录访问设置接口返回 401
- 插件版本 0.3.3

### 账号 + 设备绑定（2026-12-06）
- 账号密码只在服务器保存 scrypt 哈希；远控端登录后拿 `ses_` 会话
- 新增一次性设备接入码：`POST /api/v1/device/code` 生成，`POST /api/v1/device/bind`
  由被控端用主机密钥兑换；数据库只存接入码哈希，默认 15 分钟、只能用一次
- 设备归属按账号隔离：登录后 `/hosts` 只返回自己的设备，`/request` 与 `/result`
  都校验归属；匿名不能浏览或操作已绑定设备
- `require_account=true` 时所有远控操作都必须登录；线上配置将切到强隔离
- 首次部署引导：`bootstrap_unbound=true` 且账号表为空时，第一个账号会接管
  无主设备（用于从单用户旧库迁移），默认关闭
- 远控 Web 新增账号登录/注册页、生成接入码、退出账号；请求自动带 Bearer
- 插件新增可选 `bindCode`，启动时自动把本设备绑到账号
- 新增 `test/test_bind.py` 12/12：接入码一次性/过期、设备列表隔离、
  跨账号 403、密文只给归属账号

### 安全加固（2026-12-06 已上线）
- `/ui` 增加传输策略：普通请求体 16MB、上传 10MB，上传只放行图片扩展名
  （`application/octet-stream`/`image/*` + 白名单），超限 413/415
- 隧道服务增加最大连接数（默认 200）、请求头/请求体超时，超限 503/408
- Caddy 的 `/ui` 请求体上限从 512MB 收到 20MB（已 reload 并线上验证）
- `X-Forwarded-For` 只采信可信反代追加的最后一个值，修掉伪造来源绕过限流
- `require_account` 真正生效（默认 `false`，待远控 Web 账号登录界面完成后再开）
- 单主机请求频率上限 12 次/分钟；注册校验 `dshPort` 范围并清洗 label/platform
- 新增 `test/test_limits.py` 5/5；隧道闭环扩到 18/18
- 文档与远控页文案修正：`/ui` 转发时中继可见 Cookie；DSH token 改为加密票据后不再明文可见
- 已部署 relay 并 reload Caddy；公网验证：非图片上传 415、允许图片无隧道 502、
  11MB 上传 413。远控页已重新构建并上传

### 隧道并入产品（本地真机验证，待部署）
- 中继新增 `relay/relay/tunnel.py`，独立监听 18091：`/dsh-tunnel` 收插件 WSS，
  `/ui/<host>/` 按主机名转发；复用 `store.auth`（Bearer `user.secret`）
- 支持 HTTP/SSE/WS、POST 请求体、204 无体；改写 `Set-Cookie` Path 与 `Location`
  到 `/ui/<host>/`；主机离线返回 502
- 插件内置 `MiniWebSocket` + `TunnelClient`，启动后自持隧道、指数退避重连；
  HTTP 转发时把 Host/Origin 改写为本机 `127.0.0.1:<webServer.port>`
- 远控端 Web 的 iframe 改为 `/ui/<username>/?token=...`
- Caddy 快照新增 `/ui/*`、`/dsh-tunnel`（长超时、flush、512MB 上传）
- 测试：模拟上游 13/13，真实 `dsh web` 6/6（登录 303、Cookie Path、首页、JS 资源）

### 服务端已部署（2026-12-06）
- relay 升级到含 `tunnel.py` 的版本，`172.20.0.1:18091` 在监听
- Caddy 增加 `/ui/*` 与 `/dsh-tunnel`（长超时、flush、512MB），校验后 reload
- ufw 放行 `172.20.0.0/16 → 18091`（原先只有 18090，导致 Caddy 502）
- 公网验证 3/3：`/ui/<host>/probe` 经隧道取回上游内容、WebSocket 回显、
  `/dsh-tunnel` 未授权返回 401
- 部署脚本不再覆盖 `registration` 策略（此前会被强制改成 open）

### 客户端上线（2026-12-06）
- 桌面插件升级到 v0.3.0 并写入 desktop profile，关闭 `probeOnly`/`selftest`，
  重启后隧道在线（`onlineHosts: 1`）
- 远控端 Web 构建上传；因 Caddy 容器没有宿主 `/srv/remote` 挂载，
  静态站点改放 `/opt/headscale/caddy_config/remote`，Caddy `root` 指向 `/config/remote`
- 线上完整链路 10/10：连接请求 → 插件加密应答 → 本机解密（43 字符 token）→
  303 登录 + Cookie Path → 首页 46KB HTML → 静态 JS 200 → 真实 DSH WebSocket 升级
- 入口：`https://<your-host>/remote/`
- 安全修正：隧道日志不再打印查询串（避免 `?token=` 落入 journal）

### 数据面定案：插件自持 WS 隧道（原型）
- 手写 Python 中继 + Node 隧道客户端，免 SSH
- 真机验证：HTTP GET/POST、登录 303 + cookie Path 重写、SSE、5.58MB 资源、`/api/remote.mux` WS 双向往返
- 原型已被正式实现取代，相关代码未随仓库发布（已知 WS 关闭泄漏等缺陷）

### 桌面端同实例接入（真机验证）
- 插件可装进 Electron 管理的 desktop profile（手动注入 + junction）
- 插件内通过 `connection.authenticatedUrl` + `webServer.port` 获取运行时 token
- 同一实例写入成功：此前被 `writer-held` 拒绝的会话返回 `{"ok":true,"value":{"accepted":true}}`
- 坑：启动时序 `gateway/service-unavailable`，需重试
- 详见 `docs/SAME-INSTANCE.md`

### 插件实验开关
- 新增 `probeOnly`（只自检不连中继）、`selftest`（token 获取与本地登录）、`selfPrompt`（同实例写测试）

### 调研
- 官方 `remote-access` 是授权层，`gateway` 才是传输层；owner 调用绕过策略
- 0.2.3-alpha 起 Web 模式内置「远程连接」：二维码/登录链接/设备配对，并开放
  `connection.authentication.register(provider)` 供插件注册鉴权；桌面端隐藏该面板
- 该调研结论已并入本文，原始笔记未随仓库发布

## v0.3.0 · 2026-12-05

### 新增：多用户体系
- **账号系统**：注册、登录、登出，密码 scrypt 哈希存服务端
- **三种注册策略**：`open`（开放）/ `invite`（邀请码）/ `closed`（关闭），由服务器配置决定
- **主机配额**：每账号主机数上限可配（默认 3）
- **端口自动分配**：18100-18999 段，按注册顺序分配
- **归属校验**：跨账号请求返回 403 `not_your_host`
- **邀请码**：支持限制使用次数与有效期
- **`/ui/<hostname>/` 分发器**：按主机名查表转发到对应隧道端口

### 新增：Flutter App（代码完成，待编译）
- 登录 / 注册界面（含邀请码输入）
- 主机列表（在线 / 离线 / 异常三态）
- 连接界面（本地密码 + 权限提示）
- DSH WebView 界面
- DLS1 本地解密（pointycastle scrypt + AES-GCM）

### 加固（v0.2.1）
- 离线判定 90 秒，每 15 秒扫描
- 异常在线状态（`degraded`）
- 并发独占：一台主机同时只服务一台设备
- 失败快速返回（`/api/v1/fail`）
- 远控端冷却阶梯：连败 5 次 → 60s / 5min / 15min / 1h
- CORS 支持（含 OPTIONS 预检）

## v0.2.0 · 2026-12-05

### 重构：零知识中继
- 抛弃企业微信口令模式，改为「账号点对点」
- **服务器看不到密码与 token 明文**
- DLS1 加密：scrypt(N=16384,r=8,p=1) + AES-256-GCM
- Node / Python / 浏览器三端密钥推导一致（已实测）

### 新增
- 主机注册与长轮询
- 请求 / 应答 / 取密文三段式
- 凭证轮换（`/api/v1/rotate`）

## v0.1.0 · 2026-12-05

### 初始版本
- 企业微信智能机器人长连接
- 一次性口令签发（8 位 / 10 分钟 / 单次）
- 单机单用户
