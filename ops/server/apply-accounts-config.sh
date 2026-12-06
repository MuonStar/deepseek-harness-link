#!/bin/bash
# 账号 + 设备绑定版本的配置收尾脚本（配合 deploy-relay.sh --post 使用）
#
# 用法：
#   bash /root/deploy-relay.sh --pkg /root/relay.zip --post /root/apply-accounts-config.sh
#
# 为什么单独成一个脚本：早期这里有两份完整的部署脚本（deploy-relay-accounts.sh /
# deploy-relay-limits.sh），它们与 deploy-relay.sh 逐行同构，只有"部署成功后合并
# 一段配置"不同。三份 314~318 行的复制品维护成本很高，改动容易漏同步。
# 现在统一为 deploy-relay.sh 一份 + 这里的小收尾脚本。
#
# 幂等：只 setdefault / 精确赋值，不动 allow_origins / ui / policy 等已有项。
set -euo pipefail

CFG="${CFG:-/etc/dsh-relay/config.json}"

[ -f "$CFG" ] || { echo "找不到配置文件: $CFG" >&2; exit 1; }

echo "合并账号配置到 $CFG"
python3 - "$CFG" <<'PY'
import json, sys

p = sys.argv[1]
with open(p, encoding='utf-8') as f:
    cfg = json.load(f)

# 必须登录才能浏览/请求设备
cfg['require_account'] = True
# 首次引导关闭：避免账号表为空时谁先注册谁接管无主设备
cfg['bootstrap_unbound'] = False
cfg.setdefault('bind_code_ttl_minutes', 15)

# 首次上线给用户一个可注册入口；发完邀请码后可改回 closed
if cfg.get('registration') == 'closed':
    cfg['registration'] = 'invite'

with open(p, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

print('  registration      =', cfg.get('registration'))
print('  require_account   =', cfg.get('require_account'))
print('  bootstrap_unbound =', cfg.get('bootstrap_unbound'))
print('  bind_code_ttl_min =', cfg.get('bind_code_ttl_minutes'))
PY

echo "配置已合并；如需生效请重启：systemctl restart dsh-relay"
