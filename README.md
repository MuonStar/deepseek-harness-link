# dsh-link

[**中文**](README.md) | [English](README.en.md)

> 把只监听 `127.0.0.1` 的 DSH 接到公网浏览器 / 手机上的一条通道。
> 数据经**你自己的服务器**中转，**连接密码从不上传**。
>
> 但请注意：除了连接密码，**其余数据在中继服务器上是明文**；连上之后，
> **你和中继运营者都能完全操控那台电脑**。这不是零知识方案，**请务必读「⚠️ 先读这个」一节**。

[协议规范](docs/PROTOCOL.md) · [同实例接入](docs/SAME-INSTANCE.md) · [变更记录](CHANGELOG.md) · [部署脚本](ops/)

> 文中 `<your-host>` / `<server-ip>` / `<host>` / `<your-key>` 均为占位符，请换成自己的真实值。

---

## 一、它解决什么

电脑上的 DSH 只监听 `127.0.0.1`，手机在外面连不到。
这套东西建立一条**经过你自己的服务器**的通道，让手机浏览器能操作它：

```
被控端（电脑）              中继（服务器）              远控端（手机）
     │                          │                        │
     │  ① 注册账号+主机          │                        │
     │─────────────────────────►│                        │
     │                          │                        │
     │                          │  ② 请求某主机            │
     │                          │◄───────────────────────│
     │  ③ 推送请求               │                        │
     │◄─────────────────────────│                        │
     │                          │                        │
     │  ④ 用【本地密码】加密 token  │                        │
     │  ─ ─ 密文 ─ ─ ─ ─ ─ ─ ─ ─►│                        │
     │                          │  ⑤ 转发密文              │
     │                          │───────────────────────►│
     │                          │                        │
     │                          │        ⑥ 本地解密 → token│
     │                          │                        │
     │  ◄══════ ⑦ 之后走 /ui 明文转发（见下方警告章节）══════► │
```

- **①–⑥ 撮合阶段**：中继只见用户名、密文、时间戳，解不开 token。
- **⑦ 使用阶段**：远控端拿到 token 后，经 `/ui/<host>/` 走 iframe 访问被控端 DSH。
  这一段的流量中继能看见明文——这是本项目的核心信任假设，详见「⚠️ 先读这个」。

### 连上之后能做什么

远控端加载的是被控电脑上 **DSH 的原样 Web 界面**，不是阉割版。
也就是说，**在电脑前能看到的，手机上基本也能看到**：

| 能做 | 说明 |
|---|---|
| **看见本地文件** | DSH 能访问的目录与文件内容、会话里引用的文件和附件，都能在远控端直接打开看 |
| **预览图片 / 附件** | 页面里的图片直接渲染；`/ui` 的上传白名单也是常见图片格式 |
| **执行命令 / 跑工具** | 和在电脑前操作一样，实时看到输出 |
| **读写、修改文件** | 等价于本机操作 |
| **继续之前的会话** | 桌面上没聊完的，手机上接着来 |
| **和本机装的插件交互** | 插件装进桌面端 profile 后，远控端连的是**同一个 DSH 实例**——你在这台电脑上装的插件、技能、工具、模型配置，手机上一样能看见、一样能调用 |
| **实时流式输出** | 走 WebSocket 转发，不是轮询刷新 |

上面这些就是实际效果——远控端（手机浏览器）看到的画面，和被控电脑桌面上的一致：

![远控端预览：用手机浏览器操作被控电脑上的 DSH，左侧会话、右侧文件面板与两张 Python 生成的图片](docs/images/remote-preview.webp)

> 截图：左边是会话，右边是文件面板，`草稿箱/` 里的 `draw_two.py` 是这次让 DSH 现场写的绘图脚本。

> 关于「同一个 DSH 实例」：把插件装进桌面端 profile（做法见 [docs/SAME-INSTANCE.md](docs/SAME-INSTANCE.md)），
> 远控端访问的就是你平时用的那个 DSH 进程，而不是另起一个 `dsh web`。
> 所以本机装的插件与工具全部在位，写入也不会因为跨实例被 `writer-held` 拒绝。
> 不装进桌面端、只跑独立 `dsh web` 实例也能用，但那时看到的是**那个实例**的配置，不是你桌面端的。

> ⚠️ 「能看见本地文件」换一个说法就是：**文件内容会经过中继**。
> 这正是「⚠️ 先读这个」里建议"别把它装在存有敏感数据的机器上"的原因——
> 文件能看多少，取决于 DSH 的权限；能看到多少，中继就能看到多少。

---

## 关于这个项目

- **全部代码由 AI 编写**。作者是**物理专业的学生**，不是安全、后端或运维工程师。
- 做它的唯一目的：**方便作者自己在外面连自己家里的 DSH**。
  它不是产品，不面向他人设计，也没有按生产环境的标准打磨过。
- 作者接下来要忙自己的学业，**项目不再积极维护**，不保证及时处理 issue。

> 请把它当作一份**可读、可改、风险自担的参考实现**，而不是可以直接托付生产环境的工具。
> 这里关于安全的所有结论都是尽力而为的工程判断，**不能替代专业审计**。

---

## ⚠️ 先读这个：中继能看到你的数据，也能完全操控那台电脑

### 一句话结论

**这不是端到端加密。** 中继服务器能看到你的明文数据；一旦连上，
**远控端和持有中继的人都能对那台电脑做任何事**。

传输段有 TLS 保护，但中继就是 TLS 的终点——它拿到的是**解密之后**的内容。
「连接密码不上传」保护的是 token，保护不了之后的一切。

### 两段式架构：只有第一段是密文

| 阶段 | 干什么 | 中继看到的内容 | 明文？ |
|---|---|---|---|
| ① 撮合 | 远控端把"我要连这台机器"告诉被控端 | 用户名、主机名、DLS1 密文、时间戳 | 密文 ✅ |
| ② 使用 | 真正收发页面、对话、文件、命令 | **全部请求与响应、WebSocket 帧、认证 Cookie** | **明文 ❌** |

第二阶段才是真正干活的阶段。**为什么是明文？** 因为中继是 TLS 端点：

```
浏览器 ──HTTPS──► 中继 ──WSS──► 插件 ──► 127.0.0.1 上的 DSH
                  ↑
            在这里解密并重新加密转发
```

两端的 TLS 都终结在中继上，它转发的是**已经解密的内容**。

### 中继具体能看到什么

| 数据 | 中继能否读到 | 说明 |
|---|---|---|
| 连接密码（解 DSH token 用） | ❌ **看不到** | 从不上传，只在两端本地参与 scrypt 派生 |
| DSH token 明文 | ❌ **看不到** | 以 DLS1 密文中转，中继没有密钥 |
| 账号密码 | ⚠️ 仅哈希 | 登录时发给中继；库里只存 scrypt 哈希，不存明文 |
| 账号会话 Cookie | ✅ **明文可见** | relay 自己下发并校验；`Path=/` 让它也随 `/ui/*` 请求进来，隧道层转发给被控端前会摘掉 |
| `/ui` 请求行、路径、查询串 | ✅ **明文可见** | |
| 页面内容（HTML / JS / CSS） | ✅ **明文可见** | 你的界面长什么样、有哪些会话 |
| **对话内容、附件、上传的图片** | ✅ **明文可见** | 随请求/响应体一起过中继 |
| **文件读写结果、命令与工具输出** | ✅ **明文可见** | 远控端看到的输出 = 中继看到的输出 |
| **DSH 认证 Cookie** | ✅ **明文可见** | 中继需要结构化重写 `Set-Cookie`，必然读到值；持有即等于已登录 |
| WebSocket 帧 | ✅ **明文可见** | 流式回复、实时事件推送 |
| 落盘日志 | ⚠️ 默认克制 | 只记 主机 / 方法 / 路径 / 状态码 / 字节数，**不记正文** |

> ⚠️ **"日志不记正文"不等于"看不到"**：转发明文必然先进中继进程内存。
> 能控制那台机器的人（运维、云厂商、入侵者）随时可以改成记录正文。
> 日志克制只降低"事后翻旧账"的风险，挡不住"实时监听"。

### 被控电脑会被完全操控

连上之后，可以对该设备做：

- 读写 **DSH 能访问的所有文件**
- **执行命令、跑脚本**
- 修改 DSH 设置与凭据，写入开机自启 / 持久化配置
- 读取**全部历史对话与附件**
- **调用你装的所有插件与工具**——插件越多，远控端能触达的能力面越大；
  凡是插件本身能做的事（发消息、调外部 API、操作别的程序），远控端都能做

> 这不是漏洞，而是"远程控制"的定义。你接上的不是聊天窗口，
> 是**一个没有二次确认的终端**。

控制权可能落到谁手里：

| 谁 | 怎么拿到 |
|---|---|
| **中继运营者**（你自己，或把中继借给你的人） | 直接读转发内容；或拿走 `dsh-auth` Cookie 冒充远控端 |
| **云厂商 / 入侵者** | 拿下中继宿主权限 = 拿下进程内存与数据库 |
| **远控端设备丢失 / 未锁屏** | 会话有效期内可直接操作，不需要再输密码 |
| **弱连接密码** | DLS1 密文可离线爆破；scrypt 只抬高成本，**不等于安全** |
| **链路劫持** | 未启用 TLS、或客户端忽略证书错误时 |

### 不要用在这些场景

- ❌ **公网共享 / 多人共用的中继**——运营者能看到所有人的数据
- ❌ 当作"安全的远程办公"或"绕过公司网络管控"的工具
- ❌ 被控端存有**客户数据、个人信息（PII）、生产凭据、私钥**
- ❌ 有合规要求的环境（医疗、金融、等保、需要审计留痕）
- ❌ 操作**不属于你**、未获授权的设备

### 想要真正的端到端加密？得自己写客户端

要做到"连中继都看不到内容"，**直接用现在的 Web 版是做不到的**，不是配置问题，是架构问题：

远控端是浏览器里 iframe 直出 DSH 自己的页面，页面必须拿到明文才能渲染——
而这份明文现在正是中继转过去的。想堵掉它，只能换掉远控端的形态：

- 远控端不再 iframe 套 DSH 页面，改成一个**自己实现的客户端**；
- 所有请求 / 响应在"浏览器 ↔ 插件"之间加解密，插件再对本地 DSH 说明文；
- 这样中继在中间只经手密文，才谈得上端到端。

代价是**等于把 DSH 的前端请求层重做一遍**，再加上一个能跑加解密的客户端。
工程量太大，**本项目目前没做**。

### 那什么时候用 Web 版就行？

一句话判断标准：**你能接受"这台服务器的主人"看到你的对话和文件吗？**

| 中继是谁的 | 能不能用 Web 版 |
|---|---|
| **你自己的服务器** | ✅ 可以。风险收敛成"我信我自己" |
| **完全信任的朋友的服务器**，而且你们本来就互相知道在干嘛 | ✅ 可以。信任关系已经到位了 |
| 别人搭的、你只是借用 | ⚠️ 先想清楚：他能看到你的全部对话、文件、命令输出 |
| 公网共享 / 来路不明 | ❌ 不要用 |

只要中继的归属和信任关系是清楚的，Web 版在功能上完全够用，
**不必为了"零知识"这三个字去折腾自建客户端**。

### 如果一定要用，请这样做

1. **中继自建、单用户、只给自己用**；不要用别人搭的，也不要开放注册。
2. 被控端尽量用**独立机器 / 独立账号**，不要和存有生产密钥的主力工作机共用。
3. DSH 的工具调用**打开权限确认**，不要让远控端全自动执行命令。
4. 用完就断开：`tunnelEnabled: false`，或直接停掉插件。
5. 定期轮换**连接密码**与 `ui_ticket_secret`，并保持 TLS 证书有效。
6. 中继主机做**最小权限 + 日志留存**，出事后能查。

> 本项目以 MIT 发布，**对使用后果不作任何担保**。
> 选择它，意味着你把"中点"的信任交给了一台你自己运维的服务器——请确认这个取舍是你想要的。

---

## 二、目录

```
dsh-link/
├── plugin/                 被控端 DSH 插件（Node，单文件 index.js）
├── relay/                  中继服务（Python）
├── remote-web/             远控端 Web（Fork 自 deepseek-ai/chat-demo，MIT，见其 NOTICE.md）
├── docs/PROTOCOL.md        协议规范
├── docs/SAME-INSTANCE.md   桌面端同实例接入（已真机验证）
├── docs/images/            文档用截图
├── test/                   测试套件（test/tunnel/ 为隧道闭环）
├── ops/                    部署脚本、加固脚本与提交前泄露检查
├── _runone.py              统一测试跑器：python _runone.py all
├── LICENSE                 MIT（remote-web/ 另有上游许可，见「许可证」节）
└── CHANGELOG.md            变更记录
```

---

## 三、加密方案（DLS1）

只在**撮合阶段**使用：远控端从服务器取到密文后，用本地连接密码解出 DSH token。

| 项 | 值 |
|---|---|
| 密钥派生 | `scrypt(password, salt, N=16384, r=8, p=1)` → 32 字节 |
| 加密 | AES-256-GCM（带认证，篡改即失败） |
| 格式 | `DLS1.` + base64url(salt16 + iv12 + tag16 + 密文) |
| 单次耗时 | 约 50ms |
| 跨语言 | Node / Python / 浏览器均实现，**密钥推导结果一致**（有黄金向量回归） |

> DLS1 保护的是"**token 不被中继看到**"，**不保护**撮合之后的数据。
> 撮合之后的流量由 TLS 保护，而中继在 TLS 之内。

---

## 四、安全设计（机制层）

### `/ui` 门禁：票据换 Cookie

`/ui/<host>/` 是 iframe 导航，带不了 `Authorization` 头，所以不能用 `ses_` 会话直接门禁。
流程改成两段：

```
远控端 Web ──GET /api/v1/ui/ticket?host=<host>（带 Bearer ses_xxx）──> 中继
                                                                  ↓ 200 {ticket:"v1...."}
远控端 Web ──导航 /ui/<host>/?t=<ticket>──> 中继 ──verify(HMAC)──> 下发 Path=/ui/<host>/ 的 Cookie
```

- 票据是 `v1.<b64url(payload)>.<b64url(HMAC-SHA256)>`，payload 只含
  `{u: 用户名, a: 账号 ID, e: 过期 epoch}`，**不含任何密钥材料**；
- 票据只对签名时那个主机名有效，换个 host 立刻失效；
- 门禁失败（无票 / 票过期 / 票属于别的主机 / 主机不存在）**一律 404**，
  不再用 401/502 区分，避免主机名枚举；
- `policy.ui_require_session=false` 可退回"知道主机名即可访问"的旧行为，
  但"不存在"和"未授权"仍然统一 404。

详见 [协议规范](docs/PROTOCOL.md) 的 11.6 节（门禁与票据）与 12.4 节（会话语义）。

### 两套密码分离

| 密码 | 去哪 | 作用 |
|---|---|---|
| **账号密码** | 发给服务器验证 | 证明你是谁 |
| **连接密码** | **不发任何请求** | 本地解密 DSH token |

分离的意义：**中继被拖库也不至于直接丢掉被控端**（拿不到连接密码就解不开 token）。
但它挡不住实时监听——这是两件事。

### 威胁模型

| 场景 | 结果 |
|---|---|
| 中继被拖库 | 只有账号哈希、DLS1 密文、时间戳。**无连接密码、无 DSH token** |
| 中继实时被控（撮合阶段） | 可伪造密文，但解不开（没有连接密码） |
| **中继实时被控（`/ui` 转发阶段）** | ⚠️ **可读到全部明文数据，并用 Cookie 冒充远控端接管被控电脑** |
| 传输被监听 | TLS + 撮合阶段密文双层 |
| 密文重放 | 取走即删，只能用一次 |
| 连接密码弱 | 服务器下发强度策略，本地校验后才允许注册；但离线爆破仍需自己设强密码 |

> ⚠️ 拿到 token（或中继上那个认证 Cookie）就等于拿到被控端的 shell：
> 可读写文件、执行命令、改设置、读取全部历史对话与附件。
> **"中继看不到 token"不构成安全边界**——它拿着等价的东西。

### 部署形态：子路径 vs 子域

两种都有人用，差别**不在 relay 代码里**，而在浏览器的同源/同站模型上。
默认形态是子路径（`https://<host>/remote/` + `/dsh-relay/` + `/ui/` + `/dsh-tunnel`），
下面只讲换成子域（`https://remote.example.com/` + `https://relay.example.com/`）会变什么。

| 维度 | 子路径（默认） | 子域 |
|---|---|---|
| 同源（origin = scheme+host+port） | ✅ 全部同源 | ❌ 两个源，所有 API 都跨域 |
| 会话 Cookie 的可见范围 | `Path=/` 时会发给本站所有路径（`/remote`、`/ui`、别的服务）。填了 `session_cookie_path` 才收窄 | 只能填 `/`（子域上没有前缀可收窄），发给该子域上全部路径；但远的那个域一个字节都收不到 |
| 前端与 iframe（`/ui`）之间 | ❌ **同源**：iframe 里的被控端脚本能拿到 `window.parent`，也读得到父页的一切 | ✅ **跨源**：两侧互不可见，`window.parent` 访问被浏览器拦下 |
| iframe 借浏览器自带 Cookie 调中继 API | ⚠️ 同源，直接调得动（`Path=/` + `SameSite=Lax` 都成立） | ⚠️ **仍然调得动**——`/ui` 和 API 在同一个子域，对 iframe 来说还是同源。要彻底断掉得把 `/ui` 再拆到第三个 origin |
| 跨域 CORS | 不需要（全同源） | ❌ 必须给 `allow_origins` 写显式来源；命中才回 `Access-Control-Allow-Credentials`，缺了浏览器因 `credentials: 'include'` 直接拒 |
| CSP | `connect-src 'self'`、`frame-src 'self'` 就够 | ❌ `connect-src` 与 `frame-src` 都要补 `https://relay.example.com`；`index.html` 的 `<meta>` 与 Caddy 响应头**两处都要改**（取交集） |
| `SameSite` | `Lax` 无所谓 | `Lax` 靠**同站**成立 → 两个域名必须是同一个可注册域的子域（`remote.example.com` + `relay.example.com`）。换成 `foo.com` + `bar.net` 就得 `SameSite=None; Secure`，而 relay 现在不下发这个值 |
| 部署成本 | 一份 Caddy 站点块 | 多一个站点块 + DNS + 证书；`allow_origins` 与 CSP 两处都要对齐 |

> 一句话：**子域换来的是「远控页 ↔ 被控端页面」的跨源隔离，以及不用精调 `Path`；
> 代价是多一处 CORS、多两处 CSP、以及两个域名必须同站。** 它**不解决**
> 「被控端页面借浏览器自带 Cookie 调中继 API」——`/ui` 和 API 仍在同一个子域里，
> 对 iframe 来说依旧同源。想彻底断掉，只有把 `/ui` 也拆到第三个 origin。
>
> **⚠️ `session_cookie_path` 不是同源问题的替代方案。** 它只决定浏览器把会话 Cookie
> **发给哪些路径**（`Path` 收窄后浏览器确实不再把 Cookie 发给 `/ui/<host>/...`），
> 挡不住「被控端页面借浏览器自带 Cookie 调中继 API」—— 那条请求打的是
> `/dsh-relay/api/v1/ui/ticket?host=...`，**正好落在收窄后的前缀里**，Cookie 照发。
> 实测按 RFC 6265 §5.1.4 的匹配规则：
>
> ```
> 配置 session_cookie_path = "/dsh-relay" 后
>   blocked  /ui/my-laptop/                          ← 挡住的是这个
>   blocked  /ui/my-laptop/api/session/uploadFileBinary
>   SENT     /dsh-relay/api/v1/ui/ticket?host=other  ← ★ 横向接管走的就是这条
>   SENT     /dsh-relay/api/v1/device/code           ← ★ 给自己签接入码
> ```
>
> 另外「Cookie 泄给被控端」这件事，隧道层的 `_strip_relay_cookies` 早就在转发前
> 摘掉了，不依赖这项配置。所以收窄 `Path` 的**实际收益只有一条**：减少 Cookie 出现在
> 中继日志与浏览器发给同站其它服务的请求里的机会。想真正断掉同源越界，只有把 `/ui`
> 拆到第三个 origin（上面表格最后一行）。

---

## 自用部署：该盯什么、可以不管什么

如果你只是**自己（或家人）用**——一个账号、几台设备——上面那些多租户风险大部分不成立。
下面这张表是给「就给自己用」这条路径的结论，别按开放注册的标准自我折磨。

| 事项 | 自用要不要做 | 理由 |
|---|---|---|
| `/ui` 独立 origin（同源隔离） | 可不做 | 触发条件是「被控端页面里跑脚本，再横向去拿**同账号其它设备**」。单账号单设备时没有可横向的目标；能在 `/ui` 里跑脚本的东西（你自己装的插件）本来就有等价权限 |
| `session_cookie_path` 收窄 | 可选 | 收益只有「减少 Cookie 出现在日志与同站其它请求里」。**不是**同源隔离，别当成防护 |
| `registration: "closed"` | 要做 | 不给外人开注册，省掉一大类问题 |
| `require_account: true` | 要做 | 否则匿名能枚举在线主机 |
| `bootstrap_unbound` + `bootstrap_token` | 首次建号用 `ops/server/create-account.sh`，别开 bootstrap | 那条路有「谁先注册谁接管无主设备」的窗口 |
| 把设备**绑到账号** | 装好第一件事就做 | 未绑定设备会被 `unbound_host_retention_days`（默认 7 天）回收 |

### 真正需要你花力气盯的一条

**中继服务器被拿下 = 被控机器被拿下。**

中继是 TLS 的终点，它必须解密才能转发，因此手里握有 `dsh-auth` Cookie 的**明文值**
（隧道层的 `rewrite_cookie` 只改 `Path`，值原样保留）。持有者拿它当 `Cookie` 头重放就能
直接进那台机器的 DSH，**不需要连接密码**。

「连接密码从不上传」保护的是 DLS1 密文（token 传递那一段），保护不了这个。这是架构决定的，
改代码解决不了，只能靠运维：

- 那台服务器别放别的东西；及时打补丁；SSH 只留密钥登录、禁密码；
- 跑一遍 `bash ops/server/harden-relay.sh`（ufw 收口 + 权限体检 + systemd 加固评分）；
- 怀疑泄露时：`POST /api/v1/account/sessions/revoke-all` 吊销会话，重启 DSH 让 `dsh-auth` 轮换；
- `policy.session_ttl_days` / `session_idle_hours` 调小，缩短令牌在库里能被读到的价值窗口。

### 还有一个只有自用才会踩的坑

`policy.unbound_host_retention_days`（默认 **7 天**）会删掉「长期没上线且 `account_id=0`」
的设备记录。你出差一周回来，如果那台机器建了记录但**没绑账号**，记录就没了。

好在是自愈的：记录没了 → 插件 `probeCredential` 拿到 401 → 清掉本地 `state.json` 的 secret
→ 按原主机名重新注册。但**绑定关系丢了**，要重新生成一次接入码填进 `bindCode`。
所以：装好之后第一件事就是把设备绑到账号上，别停在未绑定状态。

---

## 五、当前状态

| 组件 | 状态 | 验证 |
|---|---|---|
| 中继服务 | ✅ 线上 | `https://<your-host>/dsh-relay/health` |
| 多用户体系 | ✅ 线上 | 账号注册 / 登录 / 配额 / 归属校验 |
| 被控端插件 | ✅ 线上验证 | v0.3.7；桌面端原生设置分区已验证；票据登录改用 `/?token=` 换浏览器 cookie |
| 远控端 Web | ✅ 线上 | `https://<your-host>/remote/`，多主机 `/ui/<host>/` |
| WS 隧道（数据面） | ✅ 线上 | 公网登录 10/10，含真实 DSH WebSocket |
| 桌面端同实例接入 | 🧪 实验验证 | 插件装进桌面 profile，同实例写入不再 `writer-held` |

### 测试

| 套件 | 结果 |
|---|---|
| 中继基础 | 15/15 |
| 账号体系 | 16/16 |
| 加固细节 | 9/9 |
| 传输与滥用防护 | 5/5 |
| CORS（站点自身 / 预检 / 跨域凭据） | 23/23 |
| 加密（Node） | 13/13 |
| 加密（Python） | 6/6 |
| 端到端 | 9/9 |
| 隧道闭环（模拟 DSH） | 18/18 |
| 隧道真机（dsh web） | 6/6 |
| 隧道公网链路 | 3/3 |
| 远控登录链路（线上） | 10/10 |
| 账号会话 Cookie（新） | 23/23 |

```bash
# 一键跑全部中继测试（Windows 用 python，Linux/macOS 用 python3）
python _runone.py all

# 或单独跑某个套件
python test/test_relay.py
python test/test_ticket.py       # UI 票据签名/篡改/过期
python test/test_atomic.py       # 并发双花（邀请码/接入码/host_busy/端口）
python test/test_ui_gate.py      # /ui 门禁：枚举 oracle 必须消失

# 插件侧
cd plugin && node test-crypto.mjs && node test-identity.mjs && node test-session.mjs

# 隧道闭环（模拟上游 HTTP/SSE/WS，不依赖公网）
cd test/tunnel && node run.mjs

# 真机联调（需要真实 DSH 与本机 token）
#   node test/tunnel/real-dsh.mjs
# 线上全链路（需要已部署的中继）
#   node test/tunnel/live-login.mjs
```

测试全部使用临时目录与随机端口，**不依赖线上服务器**；`_runone.py` 用子进程
隔离每个套件，避免服务端口与类属性状态互相污染。

### 提交前自检

```powershell
pwsh -NoProfile -File ops/pre-commit-check.ps1 -All   # 体检全部已跟踪文件
pwsh -NoProfile -File ops/install-git-hooks.ps1       # 装成 pre-commit 钩子
```

会拦下：真实域名、非私有 IP、API 密钥特征、本机用户路径、凭据文件与临时脚本。

起这个脚本是因为仓库曾经误提交过一个带真实域名的临时探测脚本——`--force` 改写历史能让
分支变干净，但**已经推送出去的对象不代表消失了**。事后补检查比事后补救便宜。

误报处理：在该行加注释 `leak-check-allow` 后重新 `git add`。

---

## 六、快速开始

### 远控端（新用户）

线上注册是**邀请制**，邀请码由服务器管理员生成（一次性）：

1. 打开 `https://<your-host>/remote/`，用邀请码注册账号。
2. 登录后生成一次性设备接入码（15 分钟有效）。
3. 在要被控的电脑上安装插件，把接入码填进 `bindCode`（或 DSH 设置 → dsh-link）。
4. 插件启动后自动绑定设备；远控页出现设备后，输入连接密码进入。

登录页与连接页是两个地址：未登录停在 `#/login`，登录后跳到自己的专属页
`#/u/<账号名>`。**刷新页面不会掉登录**——relay 在登录时下发一条 HttpOnly 会话
Cookie，页面脚本读不到它，浏览器自己带上；已连接的设备也会在刷新后自动恢复。
想换账号就点「退出账号」（会同时吊销服务端会话并清掉 Cookie）。

账号只能看到自己绑定的设备；默认每个账号 3 台。邀请码生成与部署见
[ops/server/README.md](ops/server/README.md)。

### 服务器（中继）

```bash
# 首次部署：发布包必须带 sha256（脚本会先校验、后停服）
Get-FileHash -Algorithm SHA256 relay.zip | ForEach-Object { $_.Hash.ToLower() } |
  Set-Content -NoNewline relay.zip.sha256
scp -i ~/.ssh/<your-key> relay.zip relay.zip.sha256 \
  ops/server/install-relay-first-time.sh root@<server-ip>:/root/
ssh -i ~/.ssh/<your-key> root@<server-ip> \
  'bash /root/install-relay-first-time.sh --relay-host <your-host>'
```

详见 [ops/server/README.md](ops/server/README.md)。

### 被控端（电脑）

```bash
cd plugin
dsh plugin --profile web add $(pwd)
```

从模板复制一份本机配置（`cordis.patch.yml` 含凭据，已在 `.gitignore` 中，只留本机）：

```bash
cp plugin/cordis.patch.example.yml plugin/cordis.patch.yml
```

然后编辑它，填入自己的真实值：

```yaml
config:
  relayUrl: "https://<your-host>/dsh-relay"
  username: "<主机名>"          # 全局唯一，建议用账号名-设备名
  password: "<连接密码>"        # 只留本机，绝不外传
  bindCode: "<一次性接入码>"     # 远控端生成，15 分钟过期
  dshPort: <本机 DSH 端口>
```

也可以不手改 YAML：打开 DSH 设置，在左侧找到 `dsh-link` 分区，填写中继地址、
主机名、连接密码、接入码等，保存到 `$DSH_HOME/dsh-link/settings.json`，重启 DSH 生效。
密码不会回显到页面；留空表示保持原值。

> **为什么 `files` 里放的是模板 `cordis.patch.example.yml`**：
> `npm publish` 只打包 `files` 显式列出的文件，而 `.npmignore` 管不住它们——
> 一旦把真实的 `cordis.patch.yml` 列进去，本机口令就会被一起发布。
> 所以白名单里只留模板。
>
> 副作用：从 npm 装的包里没有 `cordis.patch.yml`，而 DSH 的 bundle patch 是**必需**的，
> 缺了会让该插件层被整个跳过。因此本项目**只按源码目录安装**（`dsh plugin add <path>`），
> 不作为 npm 包分发。

### 远控端（手机）

直接用浏览器打开 `https://<your-host>/remote/` 即可，无需安装 App。
手机浏览器加到主屏幕后体验接近原生（响应式布局 + CSP 已就绪）。

> 曾有一个 Flutter 远控端（`app/`），代码完成后未做真机编译验证，
> 现有网页版已覆盖同等功能，故移除，避免维护两份远控实现。

---

## 七、接口

| 方法 | 路径 | 谁调 | 用途 |
|---|---|---|---|
| GET | `/health` | 任何人 | 健康检查 |
| GET | `/api/v1/config` | 远控端 | 注册策略、配额 |
| POST | `/api/v1/account/register` | 远控端 | 注册账号（成功即下发会话 Cookie） |
| POST | `/api/v1/account/login` | 远控端 | 登录（成功即下发会话 Cookie） |
| POST | `/api/v1/account/logout` | 远控端 | 登出（吊销会话并清 Cookie） |
| POST | `/api/v1/device/code` | 远控端 | 生成一次性设备接入码 |
| POST | `/api/v1/device/bind` | 被控端 | 用接入码绑定设备 |
| GET | `/api/v1/account/me` | 远控端 | 我的信息（刷新后凭 Cookie 恢复登录） |
| GET | `/api/v1/hosts` | 两端 | 主机列表（带会话时只返回自己的） |
| POST | `/api/v1/register` | 被控端 | 注册主机 |
| GET | `/api/v1/poll` | 被控端 | 长轮询取请求 |
| POST | `/api/v1/respond` | 被控端 | 回传密文 |
| POST | `/api/v1/fail` | 被控端 | 上报失败 |
| POST | `/api/v1/request` | 远控端 | 发起请求 |
| GET | `/api/v1/result` | 远控端 | 取密文（只一次） |
| GET | `/api/v1/policy` | 两端 | 口令/会话/票据策略（公开子集） |
| GET | `/api/v1/ui/ticket?host=<host>` | 远控端 | 换 `/ui` 短时票据（需账号会话：`Bearer ses_xxx` 头或会话 Cookie） |
| POST | `/api/v1/account/sessions/revoke-all` | 远控端 | 吊销本账号除当前外的所有会话 |
| * | `/ui/<hostname>/*` | 远控端 | DSH UI 分发（受 `policy.ui_require_session` 门禁） |
| * | `/dsh-tunnel` | 被控端 | 插件主动连的 WSS 隧道 |

---

## 八、服务器配置

全部配置集中在 `/etc/dsh-relay/config.json`（权限 `640 root:dsh-relay`）。
**复杂的安全参数都做成可配置，由部署者自己决定**：内置的一套只是"安全默认值"，
在 `policy` 段里逐项覆盖即可。非法值会让服务**启动即失败**并打印出错的那个键，
不会带着半套配置跑起来。

```json
{
  // ---- 基础 ----
  "host": "172.20.0.1",           // 监听地址。只给 Caddy 容器用，别写 0.0.0.0
  "port": 18090,                  // API 端口
  "tunnel_port": 18091,           // 隧道端口（/ui 与 /dsh-tunnel）
  "db": "/var/lib/dsh-relay/relay.db",
  "log": "/var/log/dsh-relay.log",
  "relay_host": "<your-host>",    // 对外域名，用于拼站点 origin 与默认 CORS
  "site_origin": "",              // 显式站点来源（如 https://<your-host>）；留空则由 relay_host 推出
  "ui_ticket_secret": "",         // UI 票据 HMAC 密钥；建议由 root 预置（见 8.2），程序写不回来
  "max_concurrent_api": 200,      // 全局 API 并发上限，超限直接 503
  "ui_ticket_per_ip_per_minute": 60,  // /api/v1/ui/ticket 每 IP 每分钟上限

  // ---- 账号与注册 ----
  "registration": "invite",       // open | invite | closed
  "default_max_hosts": 3,         // 每账号主机上限
  "require_account": true,        // true：浏览/请求设备都必须登录
  "bootstrap_unbound": false,     // 首次引导：账号表为空时允许注册并接管无主设备
  // 首次引导还必须带一次性令牌（否则 403）。留空 = 禁止走 bootstrap 路径。
  // 生成：python3 -c 'import secrets;print(secrets.token_urlsafe(32))'
  "bootstrap_token": "",
  "bind_code_ttl_minutes": 15,    // 设备接入码有效期（分钟）

  // ---- 反代与限流 ----
  // ⚠️ trusted_proxies 必须填**反向代理的真实源 IP**，不是宿主机 docker 网关。
  //    填错的症状：插件一直 "隧道错误: 升级被拒绝 status=403"，
  //    而中继日志里看不到任何拒绝记录（拦在隧道层来源校验）。
  //    查法见 ops/server/README.md「核对 trusted_proxies」一节。
  //    本仓库默认形态（Caddy 在 headscale_hs-net 容器里）= 172.20.0.3。
  "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.3"],
  "allow_origins": [],            // CORS 白名单；空数组 = 只允许 relay_host 自身来源
  "request_per_host_per_minute": 12,

  // ---- /ui 传输策略 ----
  "ui": {
    "max_body_bytes": 16777216,              // 普通请求体上限 16MB
    "upload_max_bytes": 10485760,            // 图片上传上限 10MB
    "upload_path": "/api/session/uploadFileBinary",
    "upload_extensions": ["jpg", "jpeg", "png", "gif", "webp", "bmp", "avif", "heic", "heif"],
    "max_ui_connections": 200,          // /ui 并发连接上限（旧键 max_connections 仍兼容）
    "max_tunnel_connections": 20,       // /dsh-tunnel 并发 WSS 上限
    "max_inflight_per_tunnel": 32,      // 单条隧道同时进行中的 HTTP 请求
    "max_ws_per_tunnel": 16,            // 单条隧道同时打开的 WebSocket
    "header_timeout_seconds": 20,
    "body_timeout_seconds": 60,
    "ui_session_per_ip_per_minute": 10, // __dsh-link/session 每 IP 每分钟上限（0=关闭）
    "ui_session_global_per_minute": 120,// 同上，全局
    "ui_ticket_cookie_secure": true,    // 票据 Cookie 加 Secure（纯 HTTP 调试时才关）
    "ui_ticket_cookie_samesite": "None",// iframe 跨站需要 None
    "ticket_secret": "",                // 票据密钥的 ui 段位置（建议留空，用顶层 ui_ticket_secret）
    "ui_log_cookies": false,            // 打开才会把 Cookie 名称写进 journal
    "deny_log_throttle_seconds": 60     // 门禁拒绝日志的节流窗口（防日志洪水）
  },

  // ---- 安全策略 ----
  "policy": {
    "password_min_length": 12,
    "password_max_length": 128,
    "require_mixed_chars": true,
    "require_mixed_kinds": 3,
    "session_ttl_days": 7,
    "session_idle_hours": 24,
    "session_bind_user_agent": false,
    "login_max_attempts": 5,
    "login_lock_seconds": 900,
    "login_rate_per_ip": 20,
    "register_rate_per_ip": 10,
    "ui_require_session": true,
    "ui_ticket_ttl_seconds": 300,
    "ui_ticket_cookie_name": "dsh-link-ui",
    "forward_authorization": false,
    "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.3"],
    "request_per_host_per_minute": 12,
    "request_per_ip_per_minute": 30,
    "poll_per_ip_per_minute": 600,
    "cooldown_steps_seconds": [60, 300, 900, 3600],
    "cooldown_threshold": 5
  }
}
```

> JSON 不支持注释：上例的 `//` 只用于文档说明，实际写入 `config.json` 时请删掉。
> 未知键会被忽略；`policy` 缺失时全部取内置默认值（就是上面这份）。

`ui` 只作用于 `/ui/<host>/`：非上传请求超过 `max_body_bytes`、上传超过 `upload_max_bytes`
一律 413；上传接口只接受 `application/octet-stream` 或 `image/*`，且文件名扩展名
必须在白名单内，否则 415。

`require_account=true` 时，远控端必须先登录账号：`/hosts` 只返回自己名下的设备，
`/request` 和 `/result` 都会校验归属；匿名无法浏览或操作已绑定设备。

设备绑定流程：远控端生成一次性接入码 → 填进插件 `bindCode` → 插件用主机密钥
兑换，设备归到该账号。接入码默认 15 分钟、只用一次，数据库只存哈希。

改完 `systemctl restart dsh-relay`。

### 8.1 `policy` 段逐项说明（调大 / 调小分别有什么后果）

#### 账号口令

| 键 | 默认 | 范围 | 调大的后果 | 调小的后果 |
|---|---|---|---|---|
| `password_min_length` | 12 | 6–128 | 更抗暴力破解，但用户会抱怨；太长还会被手机输入法截断 | 低于 10 时 scrypt 也救不了弱口令，拖库后被离线爆破的成本骤降 |
| `password_max_length` | 128 | 8–1024 | 允许更长的口令短语（passphrase） | 低于 64 会挡住密码管理器生成的长随机串 |
| `require_mixed_chars` | true | bool | — | 关掉后只校验长度：适合内部小团队快速上手，不适合公网 |
| `require_mixed_kinds` | 3 | 1–4 | 4 类全要（大小写+数字+符号），最严 | 1 = 只要求长度。2–3 是常用折中 |

#### 会话

| 键 | 默认 | 范围 | 调大的后果 | 调小的后果 |
|---|---|---|---|---|
| `session_ttl_days` | 7 | 1–365 | 手机少登录，但令牌被盗后的可用窗口更长 | 1 天最安全，代价是每天都要重新登录 |
| `session_idle_hours` | 24 | 0–720（0=关闭闲置过期） | 闲置容忍更久 | 太小会误杀正常使用者；0 = 只按绝对过期 |
| `session_bind_user_agent` | false | bool | 开启后 UA 一变即失效，防盗用更狠 | 保持 false：浏览器更新/多端切换会频繁误伤 |
| `session_cookie_name` | `dsh-link-session` | `^[A-Za-z][A-Za-z0-9_-]{0,40}$`，且不能与 `ui_ticket_cookie_name` 相同 | — | 同一域名下跑多套 relay 时改成不同名字，否则互相覆盖对方的会话 Cookie |
| `session_cookie_path` | `/` | 必须以 `/` 开头，不含空白/分号/逗号/引号/控制字符 | — | 保持 `/` 时 Cookie 会发给同站所有路径（含 `/ui` 与同站其它服务）；填挂载前缀（如 `/dsh-relay`）后只发给 relay 前缀下的路径。**注意：这挡不住同源脚本调 relay API**（`/dsh-relay/api/v1/*` 正好落在该前缀里），详见「部署形态」一节的实测对照 |

> 会话 Cookie 由 relay 在登录/注册成功时下发：`HttpOnly; SameSite=Lax; Path=<session_cookie_path>`，
> `Secure` 按可信反代给的 `X-Forwarded-Proto` 决定（直连本机调试时不带）。
> `Path` 默认是 `/`，因为反代把挂载前缀（如 `/dsh-relay`）剥掉了，relay 看不到它，
> 只能由部署者写进 `policy`。填成挂载前缀能让浏览器不再把 Cookie 发给 `/ui/<host>/`
> 和同站其它服务（注意：这**不能**替代同源隔离，理由见上一节）。
> 保持 `/` 时它会随 `/ui` 请求发到中继，隧道层在转发给被控端之前会把它连同门禁票据
> 一起摘掉（被控端拿不到令牌本身）—— 也就是说「不泄给被控端」这件事本来就有兜底，
> 不依赖这项配置。

#### 登录防爆破

| 键 | 默认 | 范围 | 调大的后果 | 调小的后果 |
|---|---|---|---|---|
| `login_max_attempts` | 5 | 1–1000 | 允许更多次失败才锁号，用户体验好 | 1–2 容易被恶意方故意锁死别人的账号（DoS） |
| `login_lock_seconds` | 900 | 0–604800（0=不锁） | 锁得更久，暴力破解更慢 | 太短等于没锁；0 等于关闭该功能 |
| `login_rate_per_ip` | 20 | 1–100000 | 每 IP 每 10 分钟允许更多尝试 | 太小会把 NAT 后的一整栋楼误伤 |
| `register_rate_per_ip` | 10 | 1–100000 | 每 IP 每小时能注册更多账号 | 太小会挡住正常用户；太大等于给刷号开门 |

#### `/ui` 门禁

| 键 | 默认 | 范围 | 调大的后果 | 调小的后果 |
|---|---|---|---|---|
| `ui_require_session` | **true** | bool | — | 设为 false = 退回"知道主机名就能访问"的旧行为。**只在完全内网或过渡期开**，公网上等于没有门禁 |
| `ui_ticket_ttl_seconds` | 300 | 30–86400 | 票据有效期更长，iframe 重载不需要重新换票，但泄露窗口也变长 | 低于 60 会导致长时间挂着的远控页频繁跳回登录 |
| `ui_ticket_cookie_name` | `dsh-link-ui` | `^[A-Za-z][A-Za-z0-9_-]{0,40}$` | — | 同一域名下跑多套 relay 时改成不同名字，避免 Cookie 互相覆盖 |

#### `ui` 段（传输策略，不在 `policy` 里）

| 键 | 默认 | 调大的后果 | 调小的后果 |
|---|---|---|---|
| `max_ui_connections` | 200 | 能扛更多并发页面；每个连接都占内存与线程 | 太小会让正常浏览出现 503 |
| `max_tunnel_connections` | 20 | 允许更多被控端同时在线 | 太小会让第 21 台设备连不上隧道 |
| `max_inflight_per_tunnel` | 32 | 单台设备能并发更多请求 | 太小会让 DSH 前端加载资源时排队 |
| `max_ws_per_tunnel` | 16 | 允许更多 WebSocket（多标签页） | 太小会导致 Safari/多开时反复断连 |
| `ui_session_per_ip_per_minute` | 10 | 放宽登录端点限流 | 小于 5 会让正常登录被 429；0 = 关闭限流（**不建议**） |
| `ui_log_cookies` | false | 打开后 journal 里有 Cookie 名称/路径，便于排障，但日志会多出可关联信息 | 保持 false |
| `ui_ticket_cookie_secure` | true | — | 关掉后票据会经明文 HTTP 传输（只在纯 HTTP 调试时关） |
| `ui_ticket_cookie_samesite` | `"None"` | — | 改成 `Lax`/`Strict` 会导致跨站 iframe 拿不到 Cookie |
| `deny_log_throttle_seconds` | 60 | 同一主机的拒绝日志打得更稀 | 太小会用日志洪水打满磁盘 |

> `ui_require_session` 与 `ui_ticket_cookie_name` 写在 `policy` 段里（同时也接受写在 `ui` 段，`policy` 优先）。

#### 回源行为

| 键 | 默认 | 调大的后果 | 调小的后果 |
|---|---|---|---|
| `forward_authorization` | false | 开启后把远控端带来的 `Authorization` 透传给被控端 DSH。**默认关闭**：relay 的 Bearer 与 DSH 的令牌是两回事，透传会把 relay 凭据塞进被控端日志 | 保持 false 最安全 |
| `trusted_proxies` | `127.0.0.1, ::1, 172.20.0.3` | 加多了，多个反代层级都能改 `X-Forwarded-For`，限流按 IP 会失真；**填错（填成网关 172.20.0.1）会让隧道一直 403** | 加少了，限流会把所有请求都算到反代那一个 IP 上，等于全员共享配额 |

#### 滥用防护

| 键 | 默认 | 范围 | 调大的后果 | 调小的后果 |
|---|---|---|---|---|
| `request_per_host_per_minute` | 12 | 1–100000 | 单台被控端能被更频繁触发取 token（每次触发都是一次 scrypt） | 太小会让正常重连被挡；这是挡"匿名者反复触发插件"的主要闸门 |
| `request_per_ip_per_minute` | 30 | 1–100000 | 单个来源可以刷更多请求 | 太小会误伤同一出口 IP 的多台设备 |
| `poll_per_ip_per_minute` | 600 | 1–1000000 | 允许更多长轮询连接 | 太小会让被控端保活失败、显示离线 |
| `cooldown_threshold` | 5 | 1–1000 | 要连续失败更多次才进入冷却（更宽松） | 1–2 会让偶发网络抖动就触发冷却，正常用户被锁在外面 |
| `cooldown_steps_seconds` | `[60,300,900,3600]` | 每项 1–604800，非空数组 | 数组越长，冷却阶梯分得越细；每项越大，惩罚越重 | 只留 `[60]` 等于固定冷却 60 秒；数组为空会启动失败 |

### 8.2 安全相关的其它配置

| 键 | 作用 |
|---|---|
| `ui_ticket_secret` | 签 `/ui` 票据的 HMAC 密钥。缺失时程序会生成 `secrets.token_urlsafe(48)` 并尝试写回 config.json（原子替换 + 0600）；**但 relay 以 `dsh-relay` 用户运行、config.json 是 `root:dsh-relay 640`，它写不回去**，于是密钥只在本次进程有效、重启就换，已签发票据全部失效。所以请由 root 预置一次（安装脚本与 `harden-relay.sh` 都会提示）。不要在多台 relay 间复制；泄露等于任何人可自签任意主机的票据 |
| `allow_origins` | CORS 白名单。空数组 = 只允许 `relay_host` 自身来源（不再等于"放开所有"）。填具体域名可支持独立部署的远控端：命中白名单时响应会带 `Access-Control-Allow-Credentials: true`（远控端所有请求都带 `credentials: 'include'`，缺这一条浏览器会判成 CORS 失败）。**不要写 `["*"]`**——规范禁止通配来源带凭据，那种配置下跨域会话必然失效，只能用于匿名访问 |
| `registration` | `invite`（需邀请码，**安装脚本的默认值**）/ `open`（任何人可注册）/ `closed`（关闭）。写错值会让服务拒绝启动，不再静默落到 open。**代码内置默认是 `closed`**：配置文件漏写这一项时按最严处理，不会变成开放注册 |
| `require_account` | 是否必须有账号才能浏览/请求设备。**代码内置默认是 `true`**；写成 `false` 会让匿名请求也能拿到 `/api/v1/hosts` 的全部在线主机并撮合未绑定设备，仅在完全可信的内网里才应考虑 |
| `bootstrap_token` | 首次建号的一次性令牌。`bootstrap_unbound=true` **且** 账号表为空时还必须带上它，否则 403。留空 = 禁止走 bootstrap 路径。生成：`python3 -c 'import secrets;print(secrets.token_urlsafe(32))'` |
| `policy.max_unbound_hosts` | 未绑定账号的设备总数上限，默认 200。设备注册端点**不需要会话**（设备此时还没有账号），所以这是匿名灌库的唯一闸门；端口池只有 900 个位置（18100–18999），灌满后所有新设备都注册不了。0 = 不限制 |
| `policy.unbound_host_retention_days` | 未绑定设备保留天数，默认 7。超过这么久没上线就清掉，防止匿名灌库永久占用端口池。**只清 `account_id=0` 的**，已绑定设备永不自动删。0 = 不清理 |

**首次建号不要用开放注册。** 在服务器上直接建（不经网络，不受 bootstrap 窗口影响）：

```bash
scp ops/server/create-account.sh root@<server-ip>:/root/
ssh root@<server-ip> 'bash /root/create-account.sh owner 3'
```

脚本会校验口令强度、建账号、并把已有的无主设备接管给它。建完确认
`registration` 是 `closed`、`bootstrap_unbound` 是 `false`。

预置票据密钥：

```bash
python3 -c "import json,secrets;p='/etc/dsh-relay/config.json';c=json.load(open(p));c.setdefault('ui_ticket_secret',secrets.token_urlsafe(48));json.dump(c,open(p,'w'),indent=2)"
```

改完统一 `systemctl restart dsh-relay`；配置非法时服务不会起来，
用 `journalctl -u dsh-relay -n 30` 看具体是哪个键。

### 切换注册模式

```bash
# 邀请码模式
python3 -c "import json;c=json.load(open('/etc/dsh-relay/config.json'));c['registration']='invite';json.dump(c,open('/etc/dsh-relay/config.json','w'),indent=2)"
systemctl restart dsh-relay

# 生成邀请码
python3 -c "import sys;sys.path.insert(0,'/opt/dsh-relay');from relay.accounts import Accounts;import sqlite3;c=sqlite3.connect('/var/lib/dsh-relay/relay.db');c.row_factory=sqlite3.Row;print(Accounts(lambda: c).create_invite())"
```

---

## 九、踩过的坑

| 坑 | 现象 | 解法 |
|---|---|---|
| Node 内置 WebSocket | 连企微一律 1006 | 手写 RFC 6455 |
| DSH VFS 不解析子目录 | 找不到 `./src/x.js` | 合并单文件 `index.js` |
| `Config` 必须是 Schema | `validate` 崩溃 | 不导出，`apply` 里自校验 |
| 多实例抢同一 bot | 连接每 2-3 分钟断 | 单 bot 只能一条长连接 |
| 用户名大小写 | `UPPER` 被静默改名 | 校验原始输入 |
| CORS 缺失 | 浏览器 `Failed to fetch` | 实现 OPTIONS 预检 |
| 长轮询打满反代 | Caddy 整体 502 | hold 小于反代超时 |
| Caddy 容器访问宿主机 | `127.0.0.1` 连不到 | 用 `172.20.0.1` |
| iframe cookie | `authentication required` | cookie 改 `SameSite=None; Secure` |
| PowerShell 5.1 进程 API | `PropertyNotFound` | 换 PowerShell 7 |
| 跨实例写入 | `session/writer-held` | 插件装进桌面端，走同实例（见 `docs/SAME-INSTANCE.md`） |
| 桌面端启动时序 | `gateway/service-unavailable` | 登录成功后重试，约 3 秒可用 |
| `/ui/<host>/` cookie 失效 | 登录后仍未认证 | 反向代理重写 Set-Cookie 的 `Path` |
| zstd 会话文件 | `Unknown frame descriptor` | 多帧格式，别用一次性解压；改走 RPC |
| 部署先停服后解包 | 包坏/校验失败时线上直接躺 | 解包+py_compile+导入检查全过才 `systemctl stop` |
| `ssh -R 0.0.0.0:18022:...` | 工作站 22 端口被挂公网 | 远端绑 `127.0.0.1`，并用 `harden-relay.sh` 删 ufw 的 18022 放行 |
| `/ui` 只查主机名 | 知道名字就能进 | `policy.ui_require_session=true` + 票据换 Cookie，失败统一 404 |
| `/ui` 用 502 区分状态 | 主机名枚举 oracle | 不存在/未授权一律同一个 404 和同一个响应体 |
| 隧道周期性断连 | 用一会儿就断、过一会儿重连，期间 `/ui` 全 404 | 链路空闲时被 NAT/云安全组静默回收。加 WebSocket 心跳（25s ping、75s 无 pong 判死），重连退避上限降到 10s |

---

## 十、路线图

> 作者已把精力转到自己的学业上，项目暂停开发。下面未勾选的项短期内不会推进。

- [x] 协议与加密（三端一致）
- [x] 中继 v0.2（零知识撮合）
- [x] 中继 v0.3（多用户）
- [x] 被控端插件
- [x] 远控端 Web
- [x] 加固（离线/并发/冷却）
- [x] WS 隧道原型（真机验证 HTTP/SSE/WS）
- [x] 桌面端同实例接入验证（写入不再 `writer-held`）
- [x] 隧道并入插件与中继（本地真机闭环，13+6 项）
- [x] 服务端部署：18091 + Caddy `/ui/*`、`/dsh-tunnel` + ufw
- [x] 更新桌面插件并重启（被控端隧道在线）
- [x] 远控端 Web 构建上传 `/remote/`，iframe 走 `/ui/<host>/`
- [x] 公网完整登录验证（请求→解密→cookie→首页→WS，10/10）
- [ ] 端到端加密覆盖 `/ui` 段（当前 iframe 直出 DSH 页面，浏览器必须拿到明文；
      要改造成自定义客户端 + 插件侧加解密才行）
- [ ] 推送通知
- [ ] 多账号切换

---

## 许可证

本项目整体采用 **MIT**，见根目录 [LICENSE](LICENSE)。

唯一例外是 [`remote-web/`](remote-web/)：它 fork 自
[deepseek-ai/chat-demo](https://github.com/deepseek-ai/chat-demo)（MIT，
`Copyright (c) 2026 DeepSeek`），原始许可与版权声明完整保留在
[`remote-web/LICENSE`](remote-web/LICENSE)。

远控功能（`components/link/`、`services/link/`）为原创；
仍有部分通用基础组件沿用上游未改动，因此该子目录必须保留上游 LICENSE。
逐文件归属见 [`remote-web/NOTICE.md`](remote-web/NOTICE.md)。

根目录 [`LICENSE`](LICENSE) 只包含 MIT 正文（不带附录），以便 GitHub 能正确识别为 MIT；
第三方组件的归属说明统一放在本节与 [`remote-web/NOTICE.md`](remote-web/NOTICE.md)。