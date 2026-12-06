#!/bin/bash
# 传输/滥用防护参数的配置收尾脚本（配合 deploy-relay.sh --post 使用）
#
# 用法：
#   bash /root/deploy-relay.sh --pkg /root/relay.zip --post /root/apply-limits-config.sh
#
# 只补齐缺失的安全参数，不覆盖已有值——部署者可能已经按自己的量级调过。
set -euo pipefail

CFG="${CFG:-/etc/dsh-relay/config.json}"

[ -f "$CFG" ] || { echo "找不到配置文件: $CFG" >&2; exit 1; }

echo "补齐滥用防护参数到 $CFG"
python3 - "$CFG" <<'PY'
import json, sys

p = sys.argv[1]
with open(p, encoding='utf-8') as f:
    cfg = json.load(f)

# 只有反代网段才可信；避免 XFF 被伪造绕过限流。
# 注意：这里要填**反向代理的真实源 IP**。本仓库 docker 形态下 Caddy 是 172.20.0.3，
# 填成网关 172.20.0.1 会让隧道来源校验拒绝所有请求（status=403）。
cfg.setdefault('trusted_proxies', ['127.0.0.1', '::1', '172.20.0.3'])
cfg.setdefault('request_per_host_per_minute', 12)
# 注意：这里不用 setdefault(require_account) —— 那是账号功能的开关，
# 由 apply-accounts-config.sh 明确设置，避免两条部署路径给出矛盾结果。

with open(p, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

# policy 段是唯一真源；顶层键也会被 main.py 桥接进来，两处都写更直观
pol = cfg.setdefault('policy', {})
for k in ('trusted_proxies', 'request_per_host_per_minute'):
    pol.setdefault(k, cfg.get(k))

for k in ('trusted_proxies', 'request_per_host_per_minute'):
    print('  %-28s = %r' % (k, pol.get(k)))
PY

echo "参数已补齐；如需生效请重启：systemctl restart dsh-relay"
