#!/bin/bash
# dsh-link relay 日常升级部署（服务器侧，以 root 运行）
#
# 为什么这么写（对照旧版）：
#   1. 先校验、后停服：解包 / 结构检查 / 语法编译 / 导入检查全部在私有临时目录
#      完成，任何一步失败都不会碰到正在跑的服务（旧版是先 systemctl stop 再解包，
#      包坏了线上就直接躺着）。
#   2. 发布包必须带同名 .sha256；缺失时默认拒绝部署，只有显式 --force 才放行。
#   3. 临时目录 700；解包后断言包内没有符号链接、没有设备/管道等非常规文件，
#      避免把包里的软链带进 /opt 造成越权读。
#   4. 停服之后用 trap ... ERR 兜底：异常退出会把服务拉起来，起不来就用备份回滚。
#   5. 备份目录 700、备份文件 600，只保留最近 N 份（默认 3）。
#
# 用法见 usage()。

set -Eeuo pipefail

UNIT="dsh-relay"
OPT_ROOT="/opt/dsh-relay"
CFG="/etc/dsh-relay/config.json"
DB="/var/lib/dsh-relay/relay.db"
HEALTH_URL="http://172.20.0.1:18090/health"

PKG="/root/relay.zip"
SHA=""
FORCE=0
KEEP_BACKUPS=3
MIGRATE=""   # 留空：结构迁移由 relay 启动时自动完成
DO_MIGRATE=1
POST=""

WORK=""
BACKUP=""
STOPPED=0

log() { echo "[deploy] $*"; }

# die 也要走 on_err：停服之后再失败（迁移报错、服务起不来）必须有机会自愈。
die() {
  echo "错误: $*" >&2
  if [ "$STOPPED" = "1" ]; then
    on_err 1
  fi
  exit 1
}

usage() {
  cat <<'USAGE'
用法: bash deploy-relay.sh [选项]

  --pkg <路径>        发布包（默认 /root/relay.zip）
  --sha <路径>        sha256 校验文件（默认 <pkg>.sha256）
  --force             没有 sha256 文件时仍然部署（不推荐）
  --keep-backups <n>  备份保留份数（默认 3）
  --migrate <路径>    可选：外部迁移脚本（缺省不用，结构迁移由 relay 启动时自动完成）
  --skip-migrate      跳过数据库迁移
  --post <脚本>       部署成功、健康检查通过后执行的 shell 脚本（用于改配置等收尾）
  --health-url <url>  部署后健康检查地址
  -h, --help          显示本帮助

退出码: 0 成功 / 1 校验或部署失败 / 2 参数错误
USAGE
}

cleanup() {
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    rm -rf -- "$WORK"
  fi
}

# 停服之后任何失败都走这里：先把服务拉起来，起不来再用备份回滚。
on_err() {
  rc="${1:-$?}"
  echo "" >&2
  echo "!! 部署失败（退出码 $rc）" >&2
  if [ "$STOPPED" = "1" ]; then
    log "尝试把服务拉起来: systemctl start $UNIT"
    systemctl start "$UNIT" >/dev/null 2>&1 || true
    sleep 2
    if systemctl is-active --quiet "$UNIT"; then
      log "服务已恢复运行"
    elif [ -n "$BACKUP" ] && [ -d "$BACKUP/relay" ]; then
      log "服务仍不可用，用最近一次备份回滚"
      rm -rf -- "$OPT_ROOT/relay"
      cp -a "$BACKUP/relay" "$OPT_ROOT/relay"
      chown -R root:root "$OPT_ROOT" || true
      systemctl start "$UNIT" >/dev/null 2>&1 || true
      sleep 2
      if systemctl is-active --quiet "$UNIT"; then
        log "已回滚并启动（代码回到 $BACKUP）"
      else
        log "回滚后仍未启动，请手工排查: journalctl -u $UNIT -n 50"
      fi
    else
      log "没有可用备份，请手工排查: journalctl -u $UNIT -n 50"
    fi
  fi
  exit "$rc"
}
trap on_err ERR
trap cleanup EXIT

# ---------------- 步骤 1：校验发布包 sha256 ----------------
verify_sha() {
  [ -f "$PKG" ] || die "找不到发布包: $PKG"
  if [ -z "$SHA" ]; then
    SHA="$PKG.sha256"
  fi
  if [ -f "$SHA" ]; then
    # 兼容 "hash  file"、"hash *file"、"SHA256 (file) = hash" 等格式：
    # 从整份文件里取第一个 64 位十六进制串。
    # 末尾的 || true 是必要的：grep|head 会因 SIGPIPE 返回 141，pipefail 下会把
    # 赋值判成失败、被 set -e 直接中断。
    expect=$(tr 'A-F' 'a-f' < "$SHA" 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n 1 || true)
    [ "${#expect}" -eq 64 ] || die "sha256 文件格式不正确: $SHA"
    actual=$(sha256sum "$PKG" | cut -d' ' -f1)
    if [ "$expect" != "$actual" ]; then
      die "sha256 校验失败（期望 $expect，实际 $actual）；包可能被篡改或上传损坏"
    fi
    log "sha256 校验通过: $actual"
  elif [ "$FORCE" = "1" ]; then
    log "警告: 缺少 $SHA，--force 跳过 sha256 校验（不推荐用于生产）"
  else
    die "缺少校验文件 $SHA。请先在本地执行 sha256sum $(basename "$PKG") > $PKG.sha256 并一并上传，或显式加 --force"
  fi
}

# ---------------- 步骤 2：私有临时目录解包 + 结构/语法校验 ----------------
unpack_and_verify() {
  WORK=$(mktemp -d /tmp/dsh-relay-verify.XXXXXXXX) || die "mktemp 失败"
  chmod 700 "$WORK"
  log "解包到临时目录: $WORK（权限 700）"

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
    die "包内含符号链接，拒绝部署"
  fi

  weird=$(find "$WORK" ! -type f ! -type d -print)
  if [ -n "$weird" ]; then
    echo "$weird" >&2
    die "包内含非常规文件（设备/管道/socket），拒绝部署"
  fi

  log "语法编译检查（在停服之前完成）"
  find "$WORK" -type f -name '*.py' -print0 | xargs -0 --no-run-if-empty python3 -m py_compile \
    || die "py_compile 失败，发布包未通过校验"

  log "模块导入检查"
  ( cd "$WORK" && PYTHONPATH="$WORK" python3 -c 'import relay.main' ) \
    || die "relay.main 无法导入，发布包未通过校验"

  # py_compile 产生的缓存不要带进生产目录
  # （-exec rm 在某些 find 版本上会因"目录已被删除"返回非零，这里忽略）
  find "$WORK" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
}

# ---------------- 步骤 3：备份 ----------------
make_backup() {
  BACKUP="/root/relay-backup-$(date +%Y%m%d-%H%M%S)"
  install -d -m 700 "$BACKUP"
  if [ -d "$OPT_ROOT/relay" ]; then
    cp -a "$OPT_ROOT/relay" "$BACKUP/relay"
    chmod -R go-rwx "$BACKUP/relay"
  fi
  for f in "$OPT_ROOT/__main__.py" "$DB" "$DB-wal" "$DB-shm" "$CFG"; do
    if [ -f "$f" ]; then
      cp -a "$f" "$BACKUP/$(basename "$f")"
      chmod 600 "$BACKUP/$(basename "$f")"
    fi
  done
  log "备份完成: $BACKUP（目录 700 / 文件 600）"
}

prune_backups() {
  n=0
  for old in $(ls -1dt /root/relay-backup-* 2>/dev/null || true); do
    n=$((n + 1))
    if [ "$n" -gt "$KEEP_BACKUPS" ]; then
      case "$old" in
        /root/relay-backup-*) log "清理旧备份: $old"; rm -rf -- "$old" ;;
      esac
    fi
  done
}

# ---------------- 步骤 4：落盘 ----------------
apply_release() {
  log "替换 $OPT_ROOT/relay"
  rm -rf -- "$OPT_ROOT/relay" "$OPT_ROOT/__pycache__"
  cp -a "$WORK/relay" "$OPT_ROOT/relay"
  if [ -f "$WORK/__main__.py" ]; then
    cp -a "$WORK/__main__.py" "$OPT_ROOT/__main__.py"
  fi
  chown -R root:root "$OPT_ROOT"
  find "$OPT_ROOT" -type d -exec chmod 755 {} +
  find "$OPT_ROOT" -type f -name '*.py' -exec chmod 644 {} +
}

wait_health() {
  i=0
  while [ "$i" -lt 10 ]; do
    i=$((i + 1))
    if curl -fsS -m 3 "$HEALTH_URL" >/dev/null 2>&1; then
      log "健康检查通过: $HEALTH_URL"
      return 0
    fi
    sleep 1
  done
  return 1
}

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --pkg) PKG="$2"; shift 2 ;;
      --sha) SHA="$2"; shift 2 ;;
      --force) FORCE=1; shift ;;
      --keep-backups) KEEP_BACKUPS="$2"; shift 2 ;;
      --migrate) MIGRATE="$2"; shift 2 ;;
      --skip-migrate) DO_MIGRATE=0; shift ;;
      --post) POST="$2"; shift 2 ;;
      --health-url) HEALTH_URL="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "未知参数: $1" ;;
    esac
  done

  [ "$(id -u)" = "0" ] || die "必须以 root 运行"

  verify_sha
  unpack_and_verify

  make_backup

  log "停止服务: systemctl stop $UNIT"
  systemctl stop "$UNIT"
  STOPPED=1

  apply_release

  if [ "$DO_MIGRATE" != "1" ]; then
    log "已按 --skip-migrate 跳过迁移"
  elif [ -z "$MIGRATE" ]; then
    # 没指定外部迁移脚本是**正常情况**：结构迁移由 relay 启动时
    # （relay.store 的 CREATE TABLE IF NOT EXISTS + 列补齐）自动完成。
    log "结构迁移由 relay 启动时自动完成（未指定 --migrate）"
  elif [ -f "$MIGRATE" ]; then
    log "执行数据库迁移: $MIGRATE"
    python3 "$MIGRATE"
  else
    log "警告: 指定的迁移脚本不存在: $MIGRATE，跳过（结构迁移仍会在启动时自动完成）"
  fi

  log "启动服务: systemctl start $UNIT"
  systemctl start "$UNIT"
  sleep 3
  systemctl is-active --quiet "$UNIT" || die "服务未能在 3 秒内启动，见 journalctl -u $UNIT -n 50"
  STOPPED=0

  if ! wait_health; then
    die "服务已启动但健康检查未通过: $HEALTH_URL（服务保持运行，请查 journalctl -u $UNIT -n 50）"
  fi

  if [ -n "$POST" ]; then
    [ -f "$POST" ] || die "找不到 --post 脚本: $POST"
    log "执行收尾脚本: $POST"
    bash "$POST"
  fi

  prune_backups
  log "部署完成"
  systemctl status "$UNIT" --no-pager -n 5 || true
}

main "$@"
