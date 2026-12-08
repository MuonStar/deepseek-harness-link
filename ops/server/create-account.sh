#!/bin/bash
# 首次建号辅助：在服务器上直接创建账号并把无主设备接管给它。
#
# 用法（在服务器上以 root 运行）：
#   bash ops-server-bootstrap-account.sh <账号名> [主机上限]
#
# 为什么不再走「开放注册 + bootstrap_unbound」那条路：
#   bootstrap_unbound=true 时，只要账号表为空，**谁先注册谁就接管全部无主设备**
#   （assign_unbound_hosts 按 created_at 顺序分配）。从机器装好到运营者点下「注册」
#   之间的任意时刻，公网上任何人先到就先得。现在那条路还要求 config.bootstrap_token
#   一致，但最干净的做法是根本不开它：直接在服务器上建号。
#
# 这个脚本做三件事，都在服务端本地完成，不经过网络：
#   1. 校验口令强度（与 API 同一份规则：relay.policy.check_password）
#   2. 建账号（Accounts.create_account，与 API 同一份实现）
#   3. 把 account_id=0 的无主设备按创建顺序接管给它（受主机上限约束）
#
# 幂等：账号已存在时报错退出，不改任何东西。
set -euo pipefail

USERNAME="${1:-}"
MAX_HOSTS="${2:-3}"
DB="${DB:-/var/lib/dsh-relay/relay.db}"
OPT="${OPT:-/opt/dsh-relay}"

if [ -z "$USERNAME" ]; then
  echo "用法: bash $0 <账号名> [主机上限]" >&2
  echo "  账号名：3-32 位，小写字母开头，可含数字/下划线/连字符" >&2
  exit 2
fi

[ -f "$DB" ] || { echo "找不到数据库: $DB" >&2; exit 1; }
[ -d "$OPT/relay" ] || { echo "找不到 relay 代码: $OPT/relay" >&2; exit 1; }

# 口令从终端读，不走 argv（argv 对同机其他用户可见）
if [ -z "${DSH_NEW_PASSWORD:-}" ]; then
  read -r -s -p "设置账号口令（至少 12 位，含大小写/数字/符号中的三类）: " DSH_NEW_PASSWORD
  echo
  read -r -s -p "再输一次: " CONFIRM
  echo
  [ "$DSH_NEW_PASSWORD" = "$CONFIRM" ] || { echo "两次输入不一致" >&2; exit 1; }
fi

export DSH_NEW_USERNAME="$USERNAME"
export DSH_NEW_PASSWORD
export DSH_MAX_HOSTS="$MAX_HOSTS"
export DSH_DB="$DB"
export PYTHONPATH="$OPT"

python3 - <<'PY'
import os, sqlite3, sys

username = os.environ["DSH_NEW_USERNAME"].strip().lower()
password = os.environ["DSH_NEW_PASSWORD"]
max_hosts = int(os.environ["DSH_MAX_HOSTS"])
db = os.environ["DSH_DB"]

from relay.accounts import Accounts
from relay.store import Store
from relay import policy as policy_mod

pol = policy_mod.normalize(None)
ok, why = policy_mod.check_password(password, pol)
if not ok:
    sys.exit("口令不合格: " + why)

store = Store(db)
accounts = Accounts(store._conn, policy=pol)

try:
    acc = accounts.create_account(username, password, "", max_hosts, policy=pol)
except ValueError as e:
    sys.exit("建号失败: %s（账号名可能已被占用）" % e)

adopted = store.assign_unbound_hosts(acc["id"], max_hosts)
print("账号已创建: %s (id=%d, max_hosts=%d)" % (acc["username"], acc["id"], max_hosts))
print("接管无主设备: %d 台" % adopted)
if adopted:
    print("  （用 /api/v1/hosts 或远控端设备列表查看）")
else:
    print("  （当前没有 account_id=0 的设备；插件注册后会自己建记录，再绑一次即可）")
PY

unset DSH_NEW_PASSWORD
echo ""
echo "现在用这个账号登录远控端，生成一次性接入码，填进插件的 bindCode。"
echo "确认 config.json 里 registration 是 closed、bootstrap_unbound 是 false。"
