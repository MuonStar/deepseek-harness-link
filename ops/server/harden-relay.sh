#!/bin/bash
# dsh-link 中继服务器加固巡检 / 收口脚本（服务器侧，以 root 运行）
#
# 设计原则：
#   * 幂等：重复执行结果一致，不会因为有规则就跑第二次报错。
#   * 先说明再动手：每一步都先打印「将要做什么」，需要确认的会单独打印 pending 列表。
#   * 不可逆操作（ufw delete）默认只做 dry-run，必须显式 --yes 才真删。
#   * 只碰 dsh-link 自己的东西（18090/18091、relay.db、备份目录、systemd 单元），
#     不动 Caddy / SSH / headscale / docker 的配置。
#
# 用法:
#   bash harden-relay.sh              # 巡检模式：只打印现状与建议，不改任何东西
#   bash harden-relay.sh --yes        # 执行模式：真的删 ufw 规则、清旧备份、修权限
#   bash harden-relay.sh --yes --purge-backups-only
#
# 退出码: 0 正常 / 1 检查发现需要人工处理的问题 / 2 参数或环境错误

set -uo pipefail

APPLY=0
PURGE_ONLY=0
KEEP_BACKUPS=3
C2C_NET="172.20.0.0/16"
API_PORT=18090
TUNNEL_PORT=18091
DATA_DIR="/var/lib/dsh-relay"
DB_FILE="$DATA_DIR/relay.db"
ETC_DIR="/etc/dsh-relay"
CFG_FILE="$ETC_DIR/config.json"
LEGACY_SSH_PORT=18022

PROBLEMS=0
PENDING_UFW_DELETE=()

c_head() { echo ""; echo "=============================================================="; echo "$*"; echo "=============================================================="; }
c_step() { echo ""; echo "-- $* --"; }
c_info() { echo "   [信息] $*"; }
c_warn() { echo "   [警告] $*"; PROBLEMS=$((PROBLEMS + 1)); }
c_ok()   { echo "   [正常] $*"; }
c_pend() { echo "   [待执行] $*"; }
c_skip() { echo "   [跳过] $*"; }
die() { echo "错误: $*" >&2; exit 2; }

usage() {
  cat <<'USAGE'
用法: bash harden-relay.sh [选项]

  --yes                 真的执行不可逆操作（ufw delete / 删除旧备份）。
                        不加时全部为 dry-run，只打印"将要做什么"。
  --purge-backups-only  只清理 /root/relay-backup-*，不动防火墙与权限。
  --keep-backups <n>    备份保留份数（默认 3）。
  --c2c-net <cidr>      Caddy 容器网段（默认 172.20.0.0/16）。
  -h, --help            显示本帮助。

建议顺序:
  1. bash harden-relay.sh                # 先看一遍现状
  2. bash harden-relay.sh --yes          # 确认无误后执行
USAGE
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || c_warn "缺少命令 $1，相关检查会被跳过"
}

# ---------------------------------------------------------------- 0. 环境检查
preflight() {
  c_head "0. 环境检查"
  [ "$(id -u)" = "0" ] || die "必须以 root 运行（需要读写 /etc /var/lib 与 ufw）"
  c_ok "以 root 运行"

  if [ "$APPLY" = "1" ]; then
    c_info "模式: 执行（--yes）—— 下面标注 [待执行] 的操作会真的生效"
  else
    c_info "模式: 巡检（dry-run）—— 下面标注 [待执行] 的操作只是打印，不会执行"
    c_info "确认无误后加 --yes 重新运行"
  fi

  need_cmd ufw
  need_cmd systemctl
  need_cmd systemd-analyze
  need_cmd stat
}

# ---------------------------------------------------------------- 1. ufw 规则
# 目标状态（只保留这些入站放行）：
#   22/tcp        管理（如果改过 SSH 端口，请自行调整）
#   80,443/tcp    对外 Web（Caddy）
#   3478          可选：headscale/STUN 之类的外部服务（本清单保留）
#   $C2C_NET -> $API_PORT / $TUNNEL_PORT   只允许 Caddy 容器网段访问中继
# 要删的：任何来源对 18022（旧 SSH 反向隧道）以及 Anywhere 对 18090/18091 的放行。
ufw_step() {
  c_head "1. ufw 防火墙收口"
  if ! command -v ufw >/dev/null 2>&1; then
    c_warn "未安装 ufw，跳过。若用 nftables/firewalld，请按同样目标自行收口"
    return
  fi
  local ufw_state
  ufw_state=$(ufw status 2>/dev/null | grep -m1 '^Status:')
  case "$ufw_state" in
    *active*) c_ok "ufw 已启用（$ufw_state）" ;;
    *) c_warn "ufw 未启用（$ufw_state）。启用前请确认 22/tcp 已放行，否则会把自己关在门外" ;;
  esac

  c_step "当前入站规则"
  ufw status numbered | sed 's/^/   /'

  c_step "将要删除的规则（危险：会使 18022/18090/18091 失去公网放行）"
  local found=0 line num
  while IFS= read -r line; do
    case "$line" in
      *"$LEGACY_SSH_PORT"*|*"$API_PORT"*|*"$TUNNEL_PORT"*)
        # 只处理 v4/v6 都算；目标端口的放行里，来自 Caddy 网段的要保留
        case "$line" in
          *"$C2C_NET"*) c_skip "保留（来自 Caddy 网段）: $line" ;;
          *)
            num=$(echo "$line" | sed -n 's/^\[ *\([0-9]\{1,\}\)\].*/\1/p')
            if [ -n "$num" ]; then
              PENDING_UFW_DELETE+=("$num")
              c_pend "ufw delete $num    <= $line"
              found=$((found + 1))
            fi
            ;;
        esac
        ;;
    esac
  done <<EOF
$(ufw status numbered 2>/dev/null | grep '^\[' || true)
EOF

  if [ "$found" = "0" ]; then
    c_ok "没有发现需要删除的 18022/$API_PORT/$TUNNEL_PORT 公网放行"
  elif [ "$APPLY" = "1" ]; then
    # 从大号往小号删，避免删一条后编号整体前移
    c_step "执行删除"
    local i n
    if [ "${#PENDING_UFW_DELETE[@]}" -gt 0 ]; then
      for ((i = ${#PENDING_UFW_DELETE[@]} - 1; i >= 0; i--)); do
        n="${PENDING_UFW_DELETE[$i]}"
        echo "   ufw --force delete $n"
        ufw --force delete "$n" >/dev/null 2>&1 || c_warn "删除规则 $n 失败（编号可能已变化）"
      done
    fi
    # 删完重新读一遍再删一轮，防止编号漂移导致漏删
    c_info "删除后重新核对（编号漂移的兜底）"
    while IFS= read -r line; do
      case "$line" in
        *"$LEGACY_SSH_PORT"*|*"$API_PORT"*|*"$TUNNEL_PORT"*)
          case "$line" in
            *"$C2C_NET"*) ;;
            *)
              num=$(echo "$line" | sed -n 's/^\[ *\([0-9]\{1,\}\)\].*/\1/p')
              if [ -n "$num" ]; then
                echo "   ufw --force delete $num    <= $line"
                ufw --force delete "$num" >/dev/null 2>&1 || true
              fi
              ;;
          esac
          ;;
      esac
    done <<EOF2
$(ufw status numbered 2>/dev/null | grep '^\[' || true)
EOF2
  else
    c_info "以上 $found 条规则会在 --yes 时被删除"
  fi

  c_step "将要确保存在的规则（幂等：已存在时 ufw 会提示 Skipping，不影响结果）"
  c_info "故意不碰 22/tcp：本脚本删规则时如果误删 SSH 放行，会把自己关在门外。请先自行确认 22 已放行"
  if ! ufw status 2>/dev/null | grep -qE '(^|[[:space:]])(22|OpenSSH)(/tcp)?[[:space:]]+(ALLOW|LIMIT)'; then
    c_warn "没有检测到 22/tcp 或 OpenSSH 的放行规则，执行 --yes 前务必先手工 ufw allow 22/tcp"
  else
    c_ok "SSH 放行规则存在"
  fi
  local rule
  for rule in \
    "allow 80/tcp" \
    "allow 443/tcp" \
    "allow 3478" ; do
    echo "   ufw $rule"
    [ "$APPLY" = "1" ] && ufw $rule >/dev/null 2>&1 || true
  done
  echo "   ufw allow from $C2C_NET to any port $API_PORT proto tcp"
  [ "$APPLY" = "1" ] && ufw allow from "$C2C_NET" to any port "$API_PORT" proto tcp >/dev/null 2>&1 || true
  echo "   ufw allow from $C2C_NET to any port $TUNNEL_PORT proto tcp"
  [ "$APPLY" = "1" ] && ufw allow from "$C2C_NET" to any port "$TUNNEL_PORT" proto tcp >/dev/null 2>&1 || true

  [ "$APPLY" = "1" ] && { c_step "规则变更后状态"; ufw status numbered | sed 's/^/   /'; }
}

# ---------------------------------------------------------------- 2. 旧备份清理
backup_step() {
  c_head "2. 清理 /root/relay-backup-* 旧备份"
  c_info "保留最近 $KEEP_BACKUPS 份；备份含数据库与 config.json，多留一份就是多一份凭据副本"
  local all count=0 f
  all=$(ls -1dt /root/relay-backup-* 2>/dev/null || true)
  if [ -z "$all" ]; then
    c_ok "没有备份目录"
    return
  fi
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    count=$((count + 1))
    if [ "$count" -le "$KEEP_BACKUPS" ]; then
      c_skip "保留: $f ($(du -sh "$f" 2>/dev/null | cut -f1))"
    else
      case "$f" in
        /root/relay-backup-*)
          if [ "$APPLY" = "1" ]; then
            echo "   rm -rf -- $f"
            rm -rf -- "$f"
          else
            c_pend "rm -rf -- $f"
          fi
          ;;
        *) c_warn "路径异常，跳过: $f" ;;
      esac
    fi
  done <<EOF
$all
EOF
  [ "$APPLY" = "1" ] && c_info "剩余: $(ls -1d /root/relay-backup-* 2>/dev/null | wc -l) 份"
}

# ---------------------------------------------------------------- 3. 权限体检
perm_step() {
  c_head "3. 数据库与配置权限"
  if [ -d "$DATA_DIR" ]; then
    local mode
    mode=$(stat -c '%a %U:%G' "$DATA_DIR")
    c_info "$DATA_DIR 当前 $mode，期望 700 dsh-relay:dsh-relay"
    if [ "$mode" != "700 dsh-relay:dsh-relay" ]; then
      if [ "$APPLY" = "1" ]; then
        echo "   chown dsh-relay:dsh-relay $DATA_DIR && chmod 700 $DATA_DIR"
        chown dsh-relay:dsh-relay "$DATA_DIR"
        chmod 700 "$DATA_DIR"
      else
        c_pend "chown dsh-relay:dsh-relay $DATA_DIR && chmod 700 $DATA_DIR"
      fi
    else
      c_ok "目录权限正确"
    fi
  else
    c_warn "$DATA_DIR 不存在（relay 尚未安装？）"
  fi

  if [ -f "$DB_FILE" ]; then
    local mdb
    mdb=$(stat -c '%a %U:%G' "$DB_FILE")
    c_info "$DB_FILE 当前 $mdb，期望 600 dsh-relay:dsh-relay"
    case "$mdb" in
      "600 dsh-relay:dsh-relay") c_ok "数据库权限正确" ;;
      *)
        if [ "$APPLY" = "1" ]; then
          echo "   chown dsh-relay:dsh-relay $DB_FILE && chmod 600 $DB_FILE"
          chown dsh-relay:dsh-relay "$DB_FILE"
          chmod 600 "$DB_FILE"
        else
          c_pend "chown dsh-relay:dsh-relay $DB_FILE && chmod 600 $DB_FILE"
        fi
        ;;
    esac
    # WAL/SHM 同样含明文数据
    local f
    for f in "$DB_FILE-wal" "$DB_FILE-shm"; do
      [ -f "$f" ] || continue
      if [ "$APPLY" = "1" ]; then
        chown dsh-relay:dsh-relay "$f" 2>/dev/null || true
        chmod 600 "$f" 2>/dev/null || true
      else
        c_pend "chown dsh-relay:dsh-relay $f && chmod 600 $f"
      fi
    done
  else
    c_warn "$DB_FILE 不存在"
  fi

  if [ -f "$CFG_FILE" ]; then
    local mcfg
    mcfg=$(stat -c '%a %U:%G' "$CFG_FILE")
    c_info "$CFG_FILE 当前 $mcfg，期望 640 root:dsh-relay"
    case "$mcfg" in
      "640 root:dsh-relay") c_ok "配置权限正确" ;;
      *)
        if [ "$APPLY" = "1" ]; then
          chown root:dsh-relay "$CFG_FILE" 2>/dev/null || true
          chmod 640 "$CFG_FILE"
        else
          c_pend "chown root:dsh-relay $CFG_FILE && chmod 640 $CFG_FILE"
        fi
        ;;
    esac
    # 票据密钥：进程以 dsh-relay 用户运行，而本文件是 root:dsh-relay 640，
    # 它写不回去，所以必须由 root 预置；否则每次重启都会临时生成新密钥，
    # 已签发的 /ui 票据全部失效（表现为远控页反复跳登录）。
    if grep -q '"ui_ticket_secret"' "$CFG_FILE" 2>/dev/null; then
      if grep -qE '"ui_ticket_secret"\s*:\s*""' "$CFG_FILE" 2>/dev/null; then
        c_warn "$CFG_FILE 里 ui_ticket_secret 是空串：重启会临时换密钥，建议预置（见 ops/server/README.md）"
      else
        c_ok "ui_ticket_secret 已预置（值不打印）"
      fi
    else
      c_warn "$CFG_FILE 里没有 ui_ticket_secret：relay 以 dsh-relay 用户运行、无法写回，重启后票据密钥会变"
    fi
  else
    c_warn "$CFG_FILE 不存在"
  fi

  c_step "日志"
  local logf="/var/log/dsh-relay.log"
  if [ -f "$logf" ]; then
    c_info "$logf 当前 $(stat -c '%a %U:%G' "$logf")，期望 640 dsh-relay:dsh-relay"
    if [ "$APPLY" = "1" ]; then
      chown dsh-relay:dsh-relay "$logf" 2>/dev/null || true
      chmod 640 "$logf"
    else
      c_pend "chown dsh-relay:dsh-relay $logf && chmod 640 $logf"
    fi
  fi
}

# ---------------------------------------------------------------- 4. systemd 体检
systemd_step() {
  c_head "4. systemd 单元加固体检"
  if ! systemctl list-unit-files dsh-relay.service >/dev/null 2>&1; then
    c_warn "dsh-relay.service 未安装，跳过"
    return
  fi
  c_info "状态: $(systemctl is-active dsh-relay 2>/dev/null || echo unknown) / 开机自启: $(systemctl is-enabled dsh-relay 2>/dev/null || echo unknown)"

  c_step "生效的加固项"
  systemctl show dsh-relay -p User,Group,NoNewPrivileges,PrivateTmp,PrivateDevices,ProtectSystem,ProtectHome,ProtectKernelTunables,ProtectKernelModules,ProtectControlGroups,ProtectClock,ProtectHostname,RestrictSUIDSGID,RestrictNamespaces,LockPersonality,RestrictAddressFamilies,SystemCallFilter,UMask,ReadWritePaths \
    | sed 's/^/   /'

  c_step "systemd-analyze security 评分（越低越好；建议 ≤ 4.0）"
  if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze security dsh-relay --no-pager 2>&1 | sed 's/^/   /' || c_warn "systemd-analyze 执行失败"
  else
    c_skip "未安装 systemd-analyze"
  fi

  c_step "起不来时按这个顺序删（每次只删一条，daemon-reload + restart 后再看）"
  cat <<'GUIDE' | sed 's/^/   /'
1. PrivateDevices=yes            —— 需要直接读 /dev 下设备（很少见）
2. ProtectHome=yes               —— 代码/密钥/模型文件放在 /home 或 /root 下
3. SystemCallFilter=@system-service —— 换了 Python 版本 / 加了 C 扩展 / 被 EPERM 拒绝
4. ProtectClock=yes              —— 老内核或容器化宿主不支持 clock namespace
5. ProtectHostname=yes           —— 同上，可能报 "namespace not supported"
6. RestrictNamespaces=yes        —— 进程内部要创建命名空间（如某些沙箱）
7. LockPersonality=yes           —— 32 位兼容库/旧版 glibc
8. SystemCallArchitectures=native —— 需要跑 32 位程序时必删
9. ProtectProc=invisible / ProcSubset=pid —— 需要读 /proc 里别的进程信息
10. RestrictAddressFamilies=...  —— 需要 AF_NETLINK（如主动读路由表）
GUIDE
}

# ---------------------------------------------------------------- 5. 对外面体检
exposure_step() {
  c_head "5. 对外暴露面体检（只读，不改）"
  c_step "监听端口"
  if command -v ss >/dev/null 2>&1; then
    ss -lntp 2>/dev/null | grep -E ":($API_PORT|$TUNNEL_PORT|$LEGACY_SSH_PORT)\b" | sed 's/^/   /' || c_ok "未监听 $API_PORT / $TUNNEL_PORT / $LEGACY_SSH_PORT"
  fi

  c_step "中继是否只绑在 Caddy 网关地址上"
  local bind_host
  bind_host=$(grep -oE '"host"[[:space:]]*:[[:space:]]*"[^"]+"' "$CFG_FILE" 2>/dev/null \
    | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/' || true)
  if [ -n "$bind_host" ]; then
    c_info "config.json 中 host = $bind_host"
    case "$bind_host" in
      0.0.0.0|"") c_warn "监听在 0.0.0.0：中继会直接暴露在公网，建议改成 172.20.0.1" ;;
      *) c_ok "绑定在具体地址（推荐）" ;;
    esac
  else
    c_skip "config.json 里没读到 host"
  fi

  c_step "config.json 是否含敏感状态"
  if [ -f "$CFG_FILE" ]; then
    # 只提示存在性，不打印值
    for k in ui_ticket_secret relay_host allow_origins; do
      grep -q "\"$k\"" "$CFG_FILE" 2>/dev/null && c_info "存在 $k（值不打印）" || c_info "缺少 $k（程序会用默认值）"
    done
  fi

  c_step "SSH 反向隧道遗留（18022）"
  if grep -rqE "^\s*AllowTcpForwarding" /etc/ssh/sshd_config 2>/dev/null; then
    c_info "sshd_config: $(grep -E '^\s*(AllowTcpForwarding|GatewayPorts)' /etc/ssh/sshd_config | tr '\n' ' ')"
  fi
  if grep -q "GatewayPorts clientspecified" /etc/ssh/sshd_config 2>/dev/null; then
    c_warn "GatewayPorts clientspecified 仍开着：任何有 SSH 账号的人都能把端口绑到 0.0.0.0。若不再用 SSH 反向隧道，改成 GatewayPorts no 并 systemctl reload sshd"
  fi
}

# ---------------------------------------------------------------- 6. 汇总
summary() {
  c_head "6. 汇总"
  if [ "$APPLY" = "1" ]; then
    c_info "已执行模式下的改动已生效"
  else
    c_info "以上为 dry-run；加 --yes 执行标注 [待执行] 的操作"
  fi
  if [ "$PROBLEMS" -eq 0 ]; then
    c_ok "本次巡检没有发现需要人工处理的项"
    exit 0
  fi
  c_warn "有 $PROBLEMS 项需要人工关注（见上方 [警告]）"
  exit 1
}

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes) APPLY=1; shift ;;
      --purge-backups-only) PURGE_ONLY=1; shift ;;
      --keep-backups) KEEP_BACKUPS="$2"; shift 2 ;;
      --c2c-net) C2C_NET="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "未知参数: $1" ;;
    esac
  done
  case "$KEEP_BACKUPS" in
    ''|*[!0-9]*) die "--keep-backups 必须是正整数" ;;
  esac

  preflight
  if [ "$PURGE_ONLY" = "1" ]; then
    backup_step
    summary
  fi
  ufw_step
  backup_step
  perm_step
  systemd_step
  exposure_step
  summary
}

main "$@"
