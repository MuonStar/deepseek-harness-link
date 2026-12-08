# 服务器部署脚本

这些脚本在服务器（`root@<server-ip>`）上以 root 运行。

> 本目录里的示例统一使用占位符：`<server-ip>`、`<your-host>`、`~/.ssh/dsh_relay_key`。
> 请换成你自己的真实值；**不要把真实 IP / 域名 / 私钥路径提交回仓库**。

## 首次部署

发布包必须带 sha256 校验文件——部署脚本默认拒绝没有校验的包。

```bash
# 1. 打包代码（本地）
Compress-Archive -Path 'dsh-link\relay\relay','dsh-link\relay\__main__.py' -DestinationPath 'relay.zip'

# 2. 生成校验文件（本地，用 PowerShell 或下面的 WSL/Git Bash 命令）
#    WSL / Git Bash:  sha256sum relay.zip | cut -d' ' -f1 > relay.zip.sha256
Get-FileHash -Algorithm SHA256 relay.zip |
  ForEach-Object { $_.Hash.ToLower() } |
  Set-Content -NoNewline relay.zip.sha256

# 3. 上传（包 + 校验 + 安装脚本）
scp -i ~/.ssh/dsh_relay_key relay.zip relay.zip.sha256 install-relay-first-time.sh \
  root@<server-ip>:/root/

# 4. 首次安装（建用户、目录、配置、systemd 加固单元）
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> \
  'bash /root/install-relay-first-time.sh --relay-host <your-host>'
```

安装脚本会依次打印 7 步进度，全部通过后才启动服务，并在最后跑一次
`systemd-analyze security dsh-relay` 给你看加固评分。

## 升级

```bash
scp -i ~/.ssh/dsh_relay_key relay.zip relay.zip.sha256 \
  deploy-relay.sh root@<server-ip>:/root/
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash /root/deploy-relay.sh'
```

`deploy-relay.sh` 的顺序是**先校验、后停服**：

1. 校验 sha256（没有 `.sha256` 默认直接退出；只有 `--force` 才放行）
2. 解包到 `mktemp -d`（权限 700）的私有目录，断言包内没有符号链接 / 设备文件
3. `find -name '*.py' | xargs python3 -m py_compile` 全量编译
4. `PYTHONPATH=... python3 -c 'import relay.main'` 导入检查
5. 以上全过，才备份（目录 700 / 文件 600，只留最近 3 份）
6. 停服务、落盘、跑迁移、启动、健康检查
7. 服务起不来时 `trap ... ERR` 会先尝试拉起；拉不起来就用最近一次备份回滚

需要改配置的部署（例如账号版）用 `--post` 挂一个收尾脚本，配置改动只会在
健康检查通过之后才执行：

```bash
# 收尾脚本由你自己提供，例如：
bash /root/deploy-relay.sh --pkg /root/relay.zip --post /root/my-post-deploy.sh
```

## 从旧版本升级

从旧 relay（无 policy 段、无 UI 票据、邀请码明文入库）升级到当前版本时：

```bash
# 0. 先备份数据库（脚本自己也会备份，但手工留一份最稳）
install -d -m 700 /root/manual-backup && cp -a /var/lib/dsh-relay/relay.db /root/manual-backup/

# 1. 升级代码（自动校验 + 自动迁移）
scp -i ~/.ssh/dsh_relay_key relay.zip relay.zip.sha256 deploy-relay.sh \
  root@<server-ip>:/root/
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash /root/deploy-relay.sh'

# 2. 加固收口（先 dry-run 看一眼，再 --yes）
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash /root/harden-relay.sh'
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash /root/harden-relay.sh --yes'
```

升级会自动发生三件事：

| 变化 | 说明 | 需要你做什么 |
|---|---|---|
| **数据库自动迁移** | 邀请码从明文 `code` 列改为 `code_hash`（sha256）；旧表会被读取、转换、保留原邀请码可用。`hosts.account_id` / `tunnel_port` 缺失时自动补 | 无。但迁移前请确保备份成功 |
| **`ui_ticket_secret`** | 签 `/ui` 票据的 HMAC 密钥。程序会在缺失时生成 `secrets.token_urlsafe(48)` 并尝试原子写回 config.json（0600）；**但 relay 以 `dsh-relay` 用户运行、config.json 是 `root:dsh-relay 640`，写不回去** —— 于是密钥只在本进程有效，重启就换，已签票据全部失效 | **用 root 预置一次**（下面是幂等命令）。别在多台 relay 间复制这个键 |
| **`policy` 段** | 缺失时全部走内置安全默认值 | 需要改行为时再往 config.json 里加 `policy` 段，见 [README 的服务器配置节](../../README.md) |

**最关键的行为变化：`/ui` 直连会被拒绝。**
当 `policy.ui_require_session` 为 `true`（默认）时，`/ui/<host>/...` 不再"知道主机名就能访问"，
必须带 `GET /api/v1/ui/ticket?host=<host>` 换来的短时票据（Cookie 或 `?t=`）。
未授权与"主机不存在"统一返回 **404**（不再用 502 区分，以消除主机名枚举 oracle）。

因此：

- **远控端 Web 必须同步更新**。旧版远控页直接把 iframe 指到 `/ui/<host>/?token=...`，
  升级后会立刻 404。请先发新版 `/remote/`，再改 relay，或者把
  `policy.ui_require_session` 临时设为 `false` 过渡。
- 被控端插件无需改动（隧道鉴权仍是 `Bearer <host>.<secret>`）。
- 回滚方式：把 `policy.ui_require_session` 设回 `false` 并 `systemctl restart dsh-relay`，
  即可退回旧行为（但"不存在"和"未授权"仍统一 404）。

### 预置 UI 票据密钥（重要）

```bash
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash -s' <<'REMOTE'
python3 - <<'PY'
import json, os, secrets
p = '/etc/dsh-relay/config.json'
cfg = json.load(open(p, encoding='utf-8'))
if str(cfg.get('ui_ticket_secret') or '').strip():
    print('已有 ui_ticket_secret，保持不动')
else:
    cfg['ui_ticket_secret'] = secrets.token_urlsafe(48)
    json.dump(cfg, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    print('已生成 ui_ticket_secret')
os.chmod(p, 0o640)
PY
systemctl restart dsh-relay
REMOTE
```

> 这里用 `ssh ... 'bash -s' <<'REMOTE'` 的写法：远端脚本从 stdin 喂进去，
> 不用处理多层引号转义，也保证写配置和 `systemctl restart` 在同一次登录里完成。

> `install-relay-first-time.sh` 已经会在写配置时预置这个键；
> 从旧版本升级的机器需要手工做一次（或者直接跑 `harden-relay.sh`，它会把
> "缺 `ui_ticket_secret`" 作为 `[警告]` 报出来）。
> 症状：远控页每隔几分钟就跳回登录 —— 那就是密钥在重启时换了。

### 核对 `trusted_proxies`（隧道 403 的唯一原因）

**症状**：被控端插件日志一直重复

```
隧道错误: 升级被拒绝 status=403
隧道断开，30.0s 后重连
```

同时中继日志里**看不到任何拒绝记录**（因为拦在隧道层的来源校验，没有写日志）。

**根因**：新版 `tunnel._trusted_source()` 只认 `policy.trusted_proxies`，
而这里必须填写**反向代理的真实源 IP**——不是宿主机的 docker 网关地址。

常见的几条都在这：

| 部署形态 | Caddy 源 IP 是什么 |
|---|---|
| Caddy 跑在 `headscale_hs-net` 容器里（本仓库默认） | 容器在网桥里的地址，通常是 `172.20.0.3` |
| Caddy 直接跑在宿主机 | `127.0.0.1` |
| 前面还有一层（CDN / 负载均衡） | 那一层的出口地址 |

**怎么查真实值**（不要猜）：

```bash
# 1. 反代容器 IP
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' hs-caddy

# 2. 从反代侧直接打隧道端点，观察返回码
docker exec hs-caddy sh -c 'wget -q -O- --timeout=5 "http://172.20.0.1:18091/dsh-tunnel" 2>&1 | head -2'
#   403 forbidden source → 该来源不在 trusted_proxies 里（就是这个问题）
#   401 unauthorized     → 来源已放行，只是没带凭据（正常，插件会带）
```

**修复**（同时写 policy 段和顶层，新旧版本都能读）：

```bash
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> 'bash -s' <<'REMOTE'
python3 - <<'PY'
import json
p = '/etc/dsh-relay/config.json'
cfg = json.load(open(p, encoding='utf-8'))
tp = ['127.0.0.1', '::1', '172.20.0.1', '172.20.0.3']   # 按上一步查出的事实填
cfg['trusted_proxies'] = tp
cfg.setdefault('policy', {})['trusted_proxies'] = tp
json.dump(cfg, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('trusted_proxies =', tp)
PY
systemctl restart dsh-relay
REMOTE
```

> **兼容性说明**：早期版本的配置把 `trusted_proxies`、`request_per_host_per_minute`、
> `ui_ticket_ttl_seconds`、`ui_ticket_cookie_name`、`forward_authorization` 写在**配置顶层**，
> 后来统一收进 `policy` 段。`main.py` 现在会把顶层同名键桥接进 `policy`
> （policy 段显式写了则以 policy 为准），所以两种写法都能用；
> 新部署建议只写 `policy` 段。

首次升级后建议再核对一遍：

```bash
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> '
  systemctl is-active dsh-relay
  curl -s -m 5 http://172.20.0.1:18090/health
  echo
  journalctl -u dsh-relay -n 30 --no-pager
'
```

## 文件

| 脚本 | 用途 |
|---|---|
| `install-relay-first-time.sh` | 全新服务器首次安装（含 systemd 加固单元） |
| `deploy-relay.sh` | 日常升级：sha256 → 私有目录校验 → 备份 → 停服 → 落盘 → 迁移 → 健康检查；支持 `--post` 挂收尾脚本 |
| `apply-accounts-config.sh` | 账号 + 设备绑定配置（配合 `--post`，部署成功后合并） |
| `apply-limits-config.sh` | 滥用防护参数（配合 `--post`，只补缺失项） |
| `harden-relay.sh` | 服务器加固巡检/收口：ufw 规则、旧备份清理、权限体检、systemd 评分 |

> 早先的 `deploy-relay-accounts.sh` / `deploy-relay-limits.sh` / `upgrade-hardening.sh`
> 与 `deploy-relay.sh` 逐行同构（三份 314~318 行复制品，只差一段配置合并），已合并为
> 「一份部署脚本 + 两个配置收尾脚本」。旧命令等价写法：
>
> ```bash
> # 以前：bash deploy-relay-accounts.sh
> bash deploy-relay.sh --post apply-accounts-config.sh
> # 以前：bash deploy-relay-limits.sh
> bash deploy-relay.sh --post apply-limits-config.sh
> ```

```bash
# 巡检（dry-run，只打印不改）
bash harden-relay.sh
# 执行（会删 ufw 规则 / 删旧备份 / 修权限）
bash harden-relay.sh --yes
# 只清旧备份
bash harden-relay.sh --yes --purge-backups-only --keep-backups 3
```

`harden-relay.sh` 的 ufw 目标状态（只保留这些入站放行）：

| 端口 | 来源 | 用途 |
|---|---|---|
| 22/tcp | Anywhere | 管理（改过 SSH 端口请自行调整） |
| 80, 443/tcp | Anywhere | Caddy 对外 |
| 3478 | Anywhere | STUN（本机若还跑 headscale 时需要） |
| 18090/tcp | 仅 `172.20.0.0/16` | relay API，只给 Caddy 容器 |
| 18091/tcp | 仅 `172.20.0.0/16` | relay 隧道，只给 Caddy 容器 |

并在 `--yes` 时删掉 **18022 的 Anywhere 放行**——那是早期用 SSH 反向隧道
把工作站 22 端口挂到公网时留下的，配合 `GatewayPorts clientspecified` 等于
把工作站 SSH 暴露在公网。

## systemd 加固说明

`install-relay-first-time.sh` 写出的 unit 包含以下加固项，每条的作用：

| 指令 | 作用 |
|---|---|
| `User` / `Group=dsh-relay` | 专用系统用户，无家目录、nologin shell |
| `UMask=0077` | 新建文件默认 0600、目录 0700（relay.db / 日志不会被同组读到） |
| `NoNewPrivileges=yes` | 禁止 setuid/setgid 提权 |
| `CapabilityBoundingSet=` / `AmbientCapabilities=` | 清空 capability 集（只监听 >1024 端口，一个都不需要） |
| `RestrictSUIDSGID=yes` | 连 exec 出来的子进程也不能靠 suid 位拿回权限 |
| `ProtectSystem=strict` | 除 /dev /proc /sys 外整个文件系统只读 |
| `ProtectHome=yes` | /home /root /run/user 不可见 |
| `PrivateTmp=yes` | 私有 /tmp、/var/tmp |
| `PrivateDevices=yes` | 私有 /dev，只剩 null/zero/full/random/urandom/tty |
| `ProtectKernelTunables=yes` | /proc/sys、/sys 只读 |
| `ProtectKernelModules=yes` | 禁止加载/卸载内核模块 |
| `ProtectControlGroups=yes` | cgroup 树只读 |
| `ProtectClock=yes` | 禁止改系统时钟 |
| `ProtectHostname=yes` | 禁止改主机名 |
| `ProtectProc=invisible` / `ProcSubset=pid` | 收紧 /proc 内的进程可见性 |
| `RestrictNamespaces=yes` | 禁止创建任何新命名空间 |
| `LockPersonality=yes` | 锁定 personality(2)，禁止切 32 位 ABI |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | 只允许 IPv4/IPv6/Unix socket |
| `SystemCallFilter=@system-service` | 只放行 system-service 白名单系统调用 |
| `SystemCallArchitectures=native` | 只跑原生架构 |
| `RestrictRealtime=yes` | 禁止实时调度 |
| `ReadWritePaths=/var/lib/dsh-relay /var/log/dsh-relay.log` | 唯一可写位置 |

**故意没开的**：`MemoryDenyWriteExecute`。CPython 的某些扩展与 `ctypes`
会申请可写可执行内存，开了会随机崩。

### 起不来怎么办

按下面的顺序**每次只删一条**，然后 `systemctl daemon-reload && systemctl restart dsh-relay`，
把最可能的一条排在前面：

1. `PrivateDevices=yes` —— 需要直读 /dev 下设备
2. `ProtectHome=yes` —— 代码/密钥/模型放在 /home 或 /root 下
3. `SystemCallFilter=@system-service` —— 换了 Python 版本、加了 C 扩展后被 `EPERM`
4. `ProtectClock=yes` —— 老内核或容器化宿主不支持 clock namespace
5. `ProtectHostname=yes` —— 同上，报 `namespace not supported`
6. `RestrictNamespaces=yes` —— 进程内部要创建命名空间
7. `LockPersonality=yes` —— 依赖 32 位兼容库/旧版 glibc
8. `SystemCallArchitectures=native` —— 需要跑 32 位程序
9. `ProtectProc=invisible` / `ProcSubset=pid` —— 需要读 /proc 里别的进程
10. `RestrictAddressFamilies=...` —— 需要 `AF_NETLINK`（主动读路由表）

真实原因永远看 `journalctl -u dsh-relay -n 50 --no-pager`；
`bash harden-relay.sh` 也会把这份清单和 `systemd-analyze security` 结果一起打印出来。

## Caddy 路由与响应头

服务器上的 `/opt/headscale/Caddyfile` 需要包含：

```caddy
# 公共安全头：只在站点/路由层面加，别塞进全局 header 块
(security_headers) {
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        -Server
    }
}

handle_path /dsh-relay/* {
    import security_headers
    reverse_proxy 172.20.0.1:18090
}

# 多主机 UI 隧道（不剥前缀，Cookie/Location 由 relay 改写）
handle /ui/* {
    import security_headers
    # 只允许被本站的 /remote/ 页面嵌入；不要设 X-Frame-Options: DENY
    header {
        Content-Security-Policy "frame-ancestors 'self'"
        X-Frame-Options "SAMEORIGIN"
    }
    request_body {
        max_size 20MB
    }
    reverse_proxy 172.20.0.1:18091 {
        transport http {
            read_timeout 0
            write_timeout 0
        }
        flush_interval -1
    }
}

# 被控端插件主动连的 WSS 隧道
handle /dsh-tunnel {
    import security_headers
    reverse_proxy 172.20.0.1:18091 {
        transport http {
            read_timeout 0
            write_timeout 0
        }
        flush_interval -1
    }
}

# 旧单主机入口（过渡期保留，建议收口后删掉）
handle /dsh-ui/* {
    import security_headers
    uri strip_prefix /dsh-ui
    reverse_proxy 172.20.0.1:18023
}
```

远控端 Web（`/remote/*`）需要单独一套更严的头：

```caddy
handle /remote/* {
    import security_headers
    header {
        # KaTeX / Mermaid 会产内联 style，所以 style-src 必须放 'unsafe-inline'；
        # script-src 保持 'self'，不要为了图省事加 'unsafe-inline'/'unsafe-eval'。
        # img-src 必须带 https:——搜索结果的站点图标来自外站。
        # media-src / worker-src 要放 blob:（录音回放、图片预览走 createObjectURL）。
        Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'; media-src 'self' blob: data:; worker-src 'self' blob:; frame-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
        X-Frame-Options "DENY"
        Cross-Origin-Opener-Policy "same-origin"
        Cross-Origin-Resource-Policy "same-origin"
        # 远控页有语音输入，只给自己开麦克风
        Permissions-Policy "geolocation=(), camera=(), microphone=(self)"
    }
    uri strip_prefix /remote
    root * /config/remote
    file_server
    try_files {path} /index.html
}
```

几点说明：

- `frame-ancestors 'none'` 让 `/remote/` 不能被任何页面嵌套；
  `/ui/*` 用 `frame-ancestors 'self'` 允许被本站 `/remote/` 嵌入。两者配合才算完整，
  `X-Frame-Options` 只是老浏览器兜底。
- `connect-src 'self'` 能覆盖 `/dsh-relay`、`/ui`、`/dsh-tunnel` 全部同源请求。
  如果远控端要连别的域名的中继，把它加进 `connect-src`。
- **把 relay 拆到子域（`relay.example.com`）就不再是同源了**，除了上一条，还要：
  ① 给 `/remote/` 的 `frame-src` 加 `https://relay.example.com`（否则 iframe 被 CSP 拦下；
     远控页 `src/index.html` 里的 `<meta>` 与这里必须同时改，浏览器取交集）；
  ② relay 的 `allow_origins` 显式写上远控端的来源——命中白名单才回
     `Access-Control-Allow-Credentials`，否则带 Cookie 的跨域请求全被浏览器拒掉；
  ③ 两个域名必须在**同一个站点**下（同一个可注册域的子域）。会话 Cookie 是
     `SameSite=Lax`，跨站点时浏览器根本不发；换成完全不同的域名就得
     `SameSite=None; Secure`，而 relay 目前不下发这个值。
  详见 README 的「部署形态：子路径 vs 子域」一节。
- 如果升级后 Mermaid 渲染失败并报 `EvalError`，再考虑给 `script-src` 加
  `'unsafe-eval'`——这是明确的降级，加之前先确认版本里的 Mermaid 没有别的绕法。
- **不要**给 `/ui/*` 加 CSP `default-src 'self'`：那里转发的是被控端 DSH 自己的页面，
  加严 CSP 会直接把 DSH 前端打挂。
- 远控页的 `src/index.html` 里**同样**内嵌了一份 `<meta http-equiv="Content-Security-Policy">`，
  两处策略必须保持一致（浏览器会取两者交集）。`<meta>` 形式**不支持**
  `frame-ancestors`，所以「`/remote/` 不能被嵌套」这一条只能靠上面的响应头。
  改动其中一处时记得同步另一处。
- `Content-Security-Policy-Report-Only` 可以先拿来试跑：把上面的
  `Content-Security-Policy` 换成 Report-Only、再加 `report-uri`，观察一周
  `/remote/` 有没有被自己的策略打到，再切成强制执行。
- 部署侧两条排错线索：页面白屏且控制台报 `Content Security Policy` 时，
  先看是不是新功能要的源不在白名单（`img-src https:`、`media-src blob:` 最容易漏）；
  iframe 里被控端页面报错则**不要**通过放松 `/remote/` 的策略去救，
  那是 `/ui/*` 的事。

改完必须验证再 reload：

```bash
docker exec hs-caddy caddy validate --config /etc/caddy/Caddyfile
docker exec hs-caddy caddy reload --config /etc/caddy/Caddyfile
```

防火墙只需放行 Caddy 网段到 18090/18091，用 `harden-relay.sh` 统一处理：

```bash
ufw allow from 172.20.0.0/16 to any port 18090 proto tcp
ufw allow from 172.20.0.0/16 to any port 18091 proto tcp
```

`tunnel_port` 默认 18091，与 `/dsh-relay` 的 18090 并存；不需要额外配置。

## 远控端 Web 静态站

Caddy 容器只挂载了 `/config`，所以站点放在宿主的
`/opt/headscale/caddy_config/remote`（容器内 `/config/remote`），
不要再用 `/srv/remote`（容器里不存在）。

```bash
# 本地构建
cd remote-web && npm run build && tar czf /tmp/remote-dist.tgz -C dist .

scp -i ~/.ssh/dsh_relay_key /tmp/remote-dist.tgz root@<server-ip>:/root/
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> '
  rm -rf /opt/headscale/caddy_config/remote/*
  tar xzf /root/remote-dist.tgz -C /opt/headscale/caddy_config/remote
  chmod -R a+rX /opt/headscale/caddy_config/remote
'
```

> 升级 relay 之前先发新版 `/remote/`：旧版远控页在 `policy.ui_require_session=true`
> 下会因拿不到票据而 404，见上文「从旧版本升级」。

## 账号 + 设备绑定

```bash
# 打包（本地，在 dsh-link/ 下执行）
# 注意：不要硬编码模块名。relay/ 里新增文件（policy.py、uiticket.py 等）时，
# 白名单式的打包会漏掉它们，导致服务器上 import 失败。这里按目录全收。
python - <<'PY'
import os, zipfile

pkg = os.path.join('relay', 'relay')
with zipfile.ZipFile('relay.zip', 'w', zipfile.ZIP_DEFLATED) as z:
    z.write('relay/__main__.py', '__main__.py')
    for name in sorted(os.listdir(pkg)):
        if name.endswith('.py'):
            z.write(os.path.join(pkg, name), 'relay/' + name)
PY

# 打包后自检：必须包含这些模块，否则服务器会起不来
python - <<'PY'
import zipfile, sys
need = {'__main__.py', 'relay/api.py', 'relay/store.py', 'relay/accounts.py',
        'relay/tunnel.py', 'relay/policy.py', 'relay/uiticket.py', 'relay/dls1.py',
        'relay/main.py'}
have = set(zipfile.ZipFile('relay.zip').namelist())
missing = need - have
if missing:
    sys.exit('发布包缺少模块: ' + ', '.join(sorted(missing)))
print('自检通过，共', len(have), '个文件')
PY

# 生成校验文件并上传（部署脚本 + 账号配置收尾脚本）
sha256sum relay.zip > relay.zip.sha256
scp -i ~/.ssh/dsh_relay_key relay.zip relay.zip.sha256 \
  deploy-relay.sh apply-accounts-config.sh root@<server-ip>:/root/
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> \
  'bash /root/deploy-relay.sh --pkg /root/relay.zip --post /root/apply-accounts-config.sh'
```

脚本会备份 relay / 数据库 / 配置；代码部署并**通过健康检查之后**才把
`require_account` 设为 `true`，并在原本是 `closed` 时临时改成 `invite`
以便生成邀请码。部署失败时不会出现"服务没起来但配置已改"的状态。

生成邀请码（只输出一次，请保存）：

```bash
ssh -i ~/.ssh/dsh_relay_key root@<server-ip> "python3 - <<'PY'
import sys, sqlite3
sys.path.insert(0, '/opt/dsh-relay')
from relay.accounts import Accounts
def conn():
    c = sqlite3.connect('/var/lib/dsh-relay/relay.db')
    c.row_factory = sqlite3.Row
    return c
print(Accounts(conn).create_invite())
PY"
```

> 新版本邀请码只存 `sha256(明文)`，明文只在上面这条命令的输出里出现一次。
> 旧库里的明文邀请码会在首次启动时自动转成哈希，仍然可用。

用户注册后，远控端生成一次性设备接入码，填进插件 `bindCode`，插件启动时
自动把设备绑到账号。绑定完成后可把 `bindCode` 清空，接入码 15 分钟过期。
