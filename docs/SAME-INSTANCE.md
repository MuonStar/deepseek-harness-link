# 同实例接入（桌面端内嵌 Web）

> 问题：桌面端打开某个对话后，另一个 `dsh web` 实例写入该会话会被 `session/writer-held` 拒绝。
> 结论：**把插件装进桌面端 profile，写入回到同一个 `sessionController`，不再有写锁冲突。**
> 2026-12-06 已在真机验证。

---

## 一、为什么会有 writer-held

DSH 对每个会话只有一个跨实例的写句柄。之前的隧道连的是**另起的 `dsh web` 实例**，
桌面端仍持有该会话的写句柄，因此远控写入被拒。这与权限、隧道都无关。

## 二、桌面端其实自带 Web 服务

| 项 | 说明 |
|---|---|
| 监听 | `127.0.0.1:<随机端口>`（重启会变，实测 54842 / 57537） |
| 认证 | 运行时 token，登录后下发 `dsh-auth-<hash>` cookie |
| token 来源 | 不落盘；插件内通过 `connection.authenticatedUrl()` + `webServer.port` 获取 |
| 登录 | `GET /connect?token=…&interactions=none` → 302 + Set-Cookie |

插件取 token 的策略顺序（`plugin/index.js` 的 `getLocalDshToken`）：

1. `ctx.connection.authenticatedUrl('http://127.0.0.1:<port>/')`
2. 环境变量 `DSH_WEB_URL`
3. `webServer.launchToken`（部分版本）

## 三、把插件装进桌面端 profile

桌面 profile 由 Electron 独占管理，`dsh plugin --profile desktop add` 会被拒绝。
当前采用手动注入（实验性）：

1. 备份 `~/.dsh/profiles/desktop/package.json` 到 `backup-<时间戳>/`；
2. 在 `package.json` 的 `dependencies` 加入 `"dsh-link": "link:<插件目录>"`；
3. 在 `dsh.profile.bundles` 追加 `"dsh-link"`；
4. 在 `~/.dsh/profiles/desktop/node_modules/` 建 junction 指向插件目录
   （Windows：`New-Item -ItemType Junction`，Git Bash 的 `mklink /J` 不可靠）；
5. 重启 DeepSeek Harness。

> **当前装的是正式模式，不是探针。** junction 直接指向仓库里的 `plugin/`，
> 改代码后重启 DSH 即生效；回滚时恢复 `package.json` 备份并删除 junction 即可。

### 装好之后应该看到什么

正常（正式模式）的日志长这样：

```
[2026-12-06T15:46:35Z] [dsh-link] 注册成功，凭据已保存
[2026-12-06T15:46:35Z] [dsh-link] 守护启动：轮询 https://<relay>/dsh-relay
[2026-12-06T15:46:35Z] [dsh-link] 隧道启动：wss://<relay>/dsh-tunnel
[2026-12-06T15:46:35Z] [dsh-link] 隧道已连接 wss://<relay>/dsh-tunnel
```

如果看到下面这两类信息，说明还没装成：

| 日志 | 含义 |
|---|---|
| `probeOnly：跳过轮询守护` | 配置里 `probeOnly: true`，只做自检、不连中继。正式使用要删掉这一项 |
| `缺少 username 或 password，不启动` | 设置里没填主机名或连接口令 |
| `注册失败: username_taken` | 中继上已有同名主机残留，见下文「常见故障」 |

## 四、验证记录

同实例写入的实测（探针阶段，用于证明"装进桌面 profile 能解决问题"）：

```
18:27:06  自检: 拿到 token（长度 43），webServer.port=<port>
18:27:06  自检: 本地登录 status=303，端口 <port>
18:30:05  selfPrompt: 登录 status=302（已取 cookie）
18:30:05  第 1 次 POST → gateway/service-unavailable（组合未就绪）
18:30:08  第 2 次 POST → {"ok":true,"value":{"accepted":true}}
```

目标会话正是此前被 `writer-held` 拒绝的那个；成功后会话文件同秒更新。
**结论：同实例写入成功，问题定位正确。**

## 五、两个坑

| 坑 | 现象 | 解法 |
|---|---|---|
| 启动时序 | 插件加载早于桌面组合，POST 返回 `gateway/service-unavailable: sessionController unavailable` | 重试；实测 3 秒后即成功 |
| 登录跳转码 | 桌面端返回 302（非 303），`fetch` 需 `redirect: 'manual'` | 手动取 `set-cookie` |

## 六、已接入：隧道走同实例

**已完成。** `/ui/<host>/` 的透传目标就是本插件所在的桌面实例端口，
写入走同实例路径（解决了 `writer-held`）；远端仍是浏览器/客户端，
端到端加密模型不变。

验证方式：远控端点开设备后，被控端 DSH 里发一条消息，会话文件应立即更新，
且日志不出现 `writer-held`。

## 七、常见故障

装完插件后按顺序看日志：`C:\ProgramData\dsh\dsh-link.log`
（Linux/macOS 在 `$DSH_HOME/dsh-link/dsh-link.log`）。

### `注册失败: username_taken`

中继上已存在同名的 host 记录，而本机凭据已失效（换过中继、中继库重建、
或手工重装过插件）。

处理：让中继管理员删掉那条残留记录，然后重启 DSH 让插件重新注册。

```bash
# 服务器上（先备份）
cp /var/lib/dsh-relay/relay.db /root/relay-before-rebind-$(date +%F-%H%M).db
python3 - <<'PY'
import sqlite3
c = sqlite3.connect('/var/lib/dsh-relay/relay.db')
c.execute("delete from hosts where username='<你的主机名>'")
c.execute("delete from requests where username='<你的主机名>'")
c.commit()
PY
```

或者换个主机名（设置里的「主机名」），就不用动服务器。

### `隧道错误: 升级被拒绝 status=403`

中继的 `trusted_proxies` 没包含反向代理的真实源 IP。
**中继日志里看不到任何拒绝记录**就是它的特征（拦在隧道层来源校验）。

详见 [ops/server/README.md](../ops/server/README.md) 的「核对 trusted_proxies」一节。

### 隧道一直重连（`隧道断开，N 秒后重连`）

先看 N：插件是**指数退避**（3.8 → 7.8 → 13 → 26 → 30 秒封顶）。
- 若一直在 403 → 见上一条
- 若 401 → 凭据失效，插件会自动清盘重注册（0.3.8+）
- 若超时 → 检查 Caddy 是否转发 `/dsh-tunnel`、服务器 18091 是否监听

### 设置页「凭据：已保存」但其实没通

0.3.8 起启动时会先自检凭据；如果凭据失效会自动重注册。
若仍显示异常，看 `state.json` 的 `lastRegError` 字段（设置页也会红字显示）。

### 改了插件代码但没生效

junction 必须指向**你实际在改的那个目录**：

```powershell
Get-Item "$env:USERPROFILE\.dsh\profiles\desktop\node_modules\dsh-link" | Select-Object Target
```

改完要重启 DSH（插件在启动时加载）。
