#!/bin/bash
# dsh-link relay 首次安装（服务器侧，以 root 运行）
#
# 安全要求（与 deploy-relay.sh 同构，两份脚本的校验段请保持同步）：
#   1. 发布包必须带同名 .sha256；缺失时默认拒绝，只有 --force 才放行。
#   2. 解包在 700 的私有临时目录内完成，结构检查 / 符号链接断言 / py_compile /
#      模块导入全部通过之后，才去碰 /opt。
#   3. 已存在的 config.json 不会被覆盖（避免把线上密钥冲掉）；要重写加 --force-config。
#   4. 失败时 trap 兜底：目录与临时文件清掉，若服务已存在则尝试拉起。
#
# 用法: bash install-relay-first-time.sh [--pkg 路径] [--sha 路径] [--force] [--force-config]

set -Eeuo pipefail

UNIT="dsh-relay"
OPT_ROOT="/opt/dsh-relay"
ETC_ROOT="/etc/dsh-relay"
CFG="$ETC_ROOT/config.json"
DATA_DIR="/var/lib/dsh-relay"
LOG_FILE="/var/log/dsh-relay.log"

PKG="/root/relay.zip"
SHA=""
FORCE=0
FORCE_CONFIG=0
RELAY_HOST=""
BIND_HOST="172.20.0.1"
LISTEN_PORT=18090
TUNNEL_PORT=18091

WORK=""
STOPPED=0

log() { echo "[install] $*"; }

# die 也要走 on_err：安装中途失败（如服务起不来）必须走统一兜底。
die() {
  echo "错误: $*" >&2
  if [ "$STOPPED" = "1" ]; then
    on_err 1
  fi
  exit 1
}

usage() {
  cat <<'USAGE'
用法: bash install-relay-first-time.sh [选项]

  --pkg <路径>       发布包（默认 /root/relay.zip）
  --sha <路径>       sha256 校验文件（默认 <pkg>.sha256）
  --force            没有 sha256 文件时仍然安装（不推荐）
  --force-config     覆盖已存在的 /etc/dsh-relay/config.json（会丢密钥，慎用）
  --relay-host <域>  对外域名，写入配置 relay_host（不给则留占位值）
  --bind <地址>      监听地址（默认 172.20.0.1，Caddy 容器网关）
  --port <端口>      API 端口（默认 18090）
  --tunnel-port <端口> 隧道端口（默认 18091）
  -h, --help         显示本帮助
USAGE
}

cleanup() {
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    rm -rf -- "$WORK"
  fi
}

on_err() {
  rc="${1:-$?}"
  echo "" >&2
  echo "!! 安装失败（退出码 $rc）" >&2
  if systemctl list-unit-files "$UNIT.service" >/dev/null 2>&1; then
    log "尝试启动已安装的服务: systemctl start $UNIT"
    systemctl start "$UNIT" >/dev/null 2>&1 || true
  fi
  log "排查: journalctl -u $UNIT -n 50 / systemctl status $UNIT"
  exit "$rc"
}
trap on_err ERR
trap cleanup EXIT

# ---------------- 步骤 1：用户与目录 ----------------
prepare_user_dirs() {
  echo "[1/7] 用户与目录"
  id dsh-relay >/dev/null 2>&1 || \
    useradd --system --no-create-home --shell /usr/sbin/nologin dsh-relay
  install -d -m 755 "$OPT_ROOT"
  install -d -m 750 -g dsh-relay "$ETC_ROOT"
  install -d -m 700 -o dsh-relay -g dsh-relay "$DATA_DIR"
  log "已就绪: $OPT_ROOT / $ETC_ROOT / $DATA_DIR"
}

# ---------------- 步骤 2：校验 + 解包 ----------------
verify_sha() {
  [ -f "$PKG" ] || die "找不到发布包: $PKG"
  [ -n "$SHA" ] || SHA="$PKG.sha256"
  if [ -f "$SHA" ]; then
    # 兼容 "hash  file"、"hash *file"、"SHA256 (file) = hash" 等格式：
    # 从整份文件里取第一个 64 位十六进制串。
    # 末尾的 || true 是必要的：grep|head 会因 SIGPIPE 返回 141，pipefail 下会把
    # 赋值判成失败、被 set -e 直接中断。
    expect=$(tr 'A-F' 'a-f' < "$SHA" 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n 1 || true)
    [ "${#expect}" -eq 64 ] || die "sha256 文件格式不正确: $SHA"
    actual=$(sha256sum "$PKG" | cut -d' ' -f1)
    [ "$expect" = "$actual" ] || die "sha256 校验失败（期望 $expect，实际 $actual）"
    log "sha256 校验通过: $actual"
  elif [ "$FORCE" = "1" ]; then
    log "警告: 缺少 $SHA，--force 跳过 sha256 校验（不推荐用于生产）"
  else
    die "缺少校验文件 $SHA。请先 sha256sum relay.zip > relay.zip.sha256 并一并上传，或显式加 --force"
  fi
}

unpack_and_verify() {
  echo "[2/7] 解包与校验"
  WORK=$(mktemp -d /tmp/dsh-relay-install.XXXXXXXX) || die "mktemp 失败"
  chmod 700 "$WORK"
  log "临时目录: $WORK（权限 700）"

  python3 - "$PKG" "$WORK" <<'PY'
import sys, zipfile
pkg, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(pkg) as z:
    for name in z.namelist():
        if name.startswith('/') or '..' in name.split('/'):
            raise SystemExit('包内路径非法（绝对路径或含 ..）: %r' % name)
    z.extractall(out)
PY

  [ -d "$WORK/relay" ] || die "包内缺少 relay/ 目录"
  [ -f "$WORK/relay/main.py" ] || die "包内缺少 relay/main.py"

  links=$(find "$WORK" -type l -print)
  if [ -n "$links" ]; then
    echo "$links" >&2
    die "包内含符号链接，拒绝安装"
  fi

  weird=$(find "$WORK" ! -type f ! -type d -print)
  if [ -n "$weird" ]; then
    echo "$weird" >&2
    die "包内含非常规文件（设备/管道/socket），拒绝安装"
  fi

  log "语法编译检查"
  find "$WORK" -type f -name '*.py' -print0 | xargs -0 --no-run-if-empty python3 -m py_compile \
    || die "py_compile 失败"
  log "模块导入检查"
  ( cd "$WORK" && PYTHONPATH="$WORK" python3 -c 'import relay.main' ) \
    || die "relay.main 无法导入"

  # （-exec rm 在某些 find 版本上会因"目录已被删除"返回非零，这里忽略）
  find "$WORK" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
}

apply_code() {
  log "落盘到 $OPT_ROOT"
  rm -rf -- "$OPT_ROOT/relay" "$OPT_ROOT/__pycache__"
  cp -a "$WORK/relay" "$OPT_ROOT/relay"
  if [ -f "$WORK/__main__.py" ]; then
    cp -a "$WORK/__main__.py" "$OPT_ROOT/__main__.py"
  fi
  chown -R root:root "$OPT_ROOT"
  find "$OPT_ROOT" -type d -exec chmod 755 {} +
  find "$OPT_ROOT" -type f -name '*.py' -exec chmod 644 {} +
}

# ---------------- 步骤 3：配置 ----------------
write_config() {
  echo "[3/7] 配置"
  if [ -f "$CFG" ] && [ "$FORCE_CONFIG" != "1" ]; then
    log "已存在 $CFG，保持不动（要重写请加 --force-config）"
    # 只补齐缺失的键，绝不覆盖已有值
    python3 - "$CFG" "$BIND_HOST" "$LISTEN_PORT" "$TUNNEL_PORT" <<'PY'
import json, sys
p, host, port, tport = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
cfg = json.load(open(p, encoding='utf-8'))
added = []
for k, v in (('host', host), ('port', port), ('tunnel_port', tport)):
    if k not in cfg:
        cfg[k] = v
        added.append(k)
if added:
    json.dump(cfg, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    print('  config: 补齐缺失键', added)
else:
    print('  config: 无需补齐')
PY
  else
    python3 - "$CFG" "$BIND_HOST" "$LISTEN_PORT" "$TUNNEL_PORT" "$RELAY_HOST" <<'PY'
import json, sys
p, host, port, tport, relay_host = sys.argv[1:6]
cfg = {
    "host": host,
    "port": int(port),
    "tunnel_port": int(tport),
    "db": "/var/lib/dsh-relay/relay.db",
    # 对外域名；没传 --relay-host 时留占位符，请部署者自行改成真实域名
    "relay_host": relay_host or "<your-host>",
    "log": "/var/log/dsh-relay.log",
    # 注册策略：open | invite | closed（首次上线建议 invite）
    "registration": "invite",
    "default_max_hosts": 3,
    "require_account": True,
    "bootstrap_unbound": False,
    "bind_code_ttl_minutes": 15,
    # ⚠️ trusted_proxies 是**反向代理的源 IP**，不是本服务的监听地址。
    # 早期版本这里错写成 host（= 监听地址 172.20.0.1，docker 网关），
    # 结果隧道来源校验把 Caddy 判成不可信，插件一直 "升级被拒绝 status=403"。
    #
    # 默认值按本仓库 docker 形态（Caddy 在 headscale_hs-net 容器里）给 172.20.0.3；
    # 如果你的反代不在容器里，请改成它的真实出口 IP —— 用下面这条命令查：
    #   docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' hs-caddy
    # Caddy 直接跑在宿主机时，127.0.0.1 就够了。
    "trusted_proxies": ["127.0.0.1", "::1", "172.20.0.3"],
    "request_per_host_per_minute": 12,
    # CORS：空数组 = 只允许 relay_host 自身来源（在 main.py 里按 site_origin 解析）
    "allow_origins": []
    # policy 段留空表示全部使用 relay/policy.py 里的安全默认值。
    # 每一项的调参见 docs/PROTOCOL.md 与 README.md「服务器配置」。
}
json.dump(cfg, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('  config 已写入', p)
PY
  fi
  # 预置 ui_ticket_secret：relay 以 dsh-relay 用户运行，而 config.json 是
  # root:dsh-relay 640 —— 进程自己写不回去。不预置的话每次重启都会临时生成一个
  # 新密钥，已签发的 /ui 票据全部失效。这里由 root 一次性写入（幂等）。
  python3 - "$CFG" <<'PY'
import json, secrets, sys
p = sys.argv[1]
cfg = json.load(open(p, encoding='utf-8'))
if str(cfg.get('ui_ticket_secret') or '').strip():
    print('  ui_ticket_secret: 已存在，保持不动')
else:
    cfg['ui_ticket_secret'] = secrets.token_urlsafe(48)
    json.dump(cfg, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    print('  ui_ticket_secret: 已生成（48 字节 urlsafe），请勿外传')
PY

  chown root:dsh-relay "$CFG"
  chmod 640 "$CFG"
  chmod 750 "$ETC_ROOT"
}

# ---------------- 步骤 4：数据与日志权限 ----------------
prepare_data() {
  echo "[4/7] 数据目录权限"
  chown -R dsh-relay:dsh-relay "$DATA_DIR"
  chmod 700 "$DATA_DIR"
  # relay.db 由进程自己按 0600 建；这里只保证目录可写
  if [ -f "$LOG_FILE" ]; then
    chown dsh-relay:dsh-relay "$LOG_FILE"
    chmod 640 "$LOG_FILE"
    log "已就绪: $DATA_DIR (700) / $LOG_FILE (640，保留原有内容)"
  else
    install -m 640 -o dsh-relay -g dsh-relay /dev/null "$LOG_FILE"
    log "已就绪: $DATA_DIR (700) / $LOG_FILE (640，新建)"
  fi
}

# ---------------- 步骤 5：systemd ----------------
write_unit() {
  echo "[5/7] systemd"
  cat > "/etc/systemd/system/$UNIT.service" <<'UNIT'
[Unit]
Description=dsh-relay - DSH target host relay
After=network-online.target
Wants=network-online.target
# 起不来时别无限快速重试，把失败留在日志里好排查
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
WorkingDirectory=/opt/dsh-relay
ExecStartPre=/usr/bin/python3 -m relay.main --config /etc/dsh-relay/config.json --init-db
ExecStart=/usr/bin/python3 -m relay.main --config /etc/dsh-relay/config.json
Restart=always
RestartSec=3

# ---- 运行身份 ----
# 专用系统用户，无家目录、无登录 shell：即使被打穿也拿不到交互式 shell。
User=dsh-relay
Group=dsh-relay
# 新建文件默认 0600、目录 0700。relay.db / 日志 / 临时文件不会被同组或其他用户读到。
UMask=0077

# ---- 提权面 ----
# 禁止通过 setuid/setgid 程序提权。
NoNewPrivileges=yes
# 清空 capability 集：relay 只监听 >1024 端口、只读写自己的数据目录，一个能力都不需要。
CapabilityBoundingSet=
AmbientCapabilities=
# 二次确认：即使被 exec 的子进程也不能通过 suid 位拿回权限。
RestrictSUIDSGID=yes

# ---- 文件系统 ----
# 整个文件系统只读（除 /dev /proc /sys），下面用 ReadWritePaths 显式开口子。
ProtectSystem=strict
# /home /root /run/user 一律不可见。
ProtectHome=yes
# 私有 /tmp 与 /var/tmp：不与其他服务共享临时目录。
PrivateTmp=yes
# 私有 /dev，只保留 null/zero/full/random/urandom/tty——禁止直接访问磁盘与原始设备。
PrivateDevices=yes
# 唯一允许写的位置。
ReadWritePaths=/var/lib/dsh-relay /var/log/dsh-relay.log

# ---- 内核面 ----
# /proc/sys、/sys 只读：防止改内核参数。
ProtectKernelTunables=yes
# 禁止加载/卸载内核模块。
ProtectKernelModules=yes
# cgroup 树只读：防止改写其他服务的资源限制。
ProtectControlGroups=yes
# 禁止改系统时钟（防时间戳伪造、防绕过证书有效期）。
ProtectClock=yes
# 禁止改主机名（防日志溯源混淆）。
ProtectHostname=yes
# 收紧 /proc 内的其他进程信息，减少横向信息收集。
ProtectProc=invisible
ProcSubset=pid

# ---- 命名空间与执行 ----
# 禁止创建任何新命名空间（容器逃逸与提权常见跳板）。
RestrictNamespaces=yes
# 锁定 personality(2)：禁止切到 32 位兼容模式绕过系统调用过滤。
LockPersonality=yes
# 只允许 IPv4/IPv6/Unix 域套接字：不需要 raw/af_packet/netlink。
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# 系统调用只放行 @system-service 白名单（含 socket/epoll/文件操作，排除 mount/ptrace 等）。
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# 只跑原生架构，禁止 x32/ia32 ABI 绕过过滤。
SystemCallArchitectures=native
# 禁止实时调度（防拿满 CPU 影响宿主）。
RestrictRealtime=yes
# 注意：故意不开 MemoryDenyWriteExecute——Python/CPython 的某些扩展与 ctypes
# 会申请可写可执行内存，开了会随机崩。

StandardOutput=journal
StandardError=journal
SyslogIdentifier=dsh-relay

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
}

# ---------------- 步骤 6：启动 ----------------
start_service() {
  echo "[6/7] 启动"
  systemctl enable "$UNIT" >/dev/null 2>&1 || true
  STOPPED=1
  systemctl restart "$UNIT"
  sleep 3
  if ! systemctl is-active --quiet "$UNIT"; then
    log "服务未启动。常见原因与处理（按顺序试，每条只删一条再重启）："
    log "  1) PrivateDevices=yes        —— 需要直读 /dev 下设备时删掉"
    log "  2) ProtectHome=yes           —— 密钥/文件放在 /home 或 /root 下时删掉"
    log "  3) SystemCallFilter=@system-service —— 换了 Python 版本或加了 C 扩展后被拒时删掉"
    log "  4) RestrictNamespaces=yes / LockPersonality=yes —— 老内核上偶发启动失败"
    log "  5) ProtectClock=yes / ProtectHostname=yes    —— 容器化环境下可能不被支持"
    log "  详细原因: journalctl -u $UNIT -n 50 --no-pager"
    die "服务启动失败"
  fi
  STOPPED=0

  if curl -fsS -m 5 "http://$BIND_HOST:$LISTEN_PORT/health" >/dev/null 2>&1; then
    log "健康检查通过: http://$BIND_HOST:$LISTEN_PORT/health"
  else
    log "警告: 健康检查未通过（http://$BIND_HOST:$LISTEN_PORT/health），请查 journalctl -u $UNIT -n 50"
  fi
}

# ---------------- 步骤 7：加固体检与后续 ----------------
report() {
  echo "[7/7] 加固体检"
  if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze security "$UNIT" --no-pager 2>/dev/null || \
      log "systemd-analyze security 不可用（systemd 版本过低），跳过"
  else
    log "未安装 systemd-analyze，跳过"
  fi
  cat <<'TODO'

后续还需要（本脚本不碰 Caddy / 防火墙，避免误伤同机其他服务）：
  1. Caddy 路由与响应头：见 ops/server/README.md「Caddy 路由」
  2. 防火墙收口：bash ops/server/harden-relay.sh --yes
  3. 首次账号与邀请码：见 ops/server/README.md「从旧版本升级」
TODO
}

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --pkg) PKG="$2"; shift 2 ;;
      --sha) SHA="$2"; shift 2 ;;
      --force) FORCE=1; shift ;;
      --force-config) FORCE_CONFIG=1; shift ;;
      --relay-host) RELAY_HOST="$2"; shift 2 ;;
      --bind) BIND_HOST="$2"; shift 2 ;;
      --port) LISTEN_PORT="$2"; shift 2 ;;
      --tunnel-port) TUNNEL_PORT="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "未知参数: $1" ;;
    esac
  done

  [ "$(id -u)" = "0" ] || die "必须以 root 运行"

  prepare_user_dirs
  verify_sha
  unpack_and_verify
  apply_code
  write_config
  prepare_data
  write_unit
  start_service
  report
  log "安装完成"
}

main "$@"
