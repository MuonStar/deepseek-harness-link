# dsh 反向隧道（临时调试用）
#
# ！！仅用于临时调试，默认不要开机自启 ！！
#
# 为什么改成这样：
#   旧版写的是 `-R 0.0.0.0:18022:127.0.0.1:22`，等于把本工作站的 SSH 直接挂到
#   服务器公网端口上；而服务器的 sshd 是 GatewayPorts clientspecified，ufw 里
#   还有一条 18022/tcp ALLOW Anywhere。结果是任何人都能对这台工作站 SSH 爆破。
#   现在的规则：
#     1. 远端绑定地址强制 127.0.0.1（-R 127.0.0.1:...），只有服务器本机能连，
#        需要访问时用 `ssh -L`（登录后再转发）而不是把端口暴露出去；
#     2. StrictHostKeyChecking=yes + 固定的 known_hosts，不做 accept-new；
#     3. IdentitiesOnly=yes + 显式 -i，禁止 agent 里其他密钥被拿去试；
#     4. 不写 BatchMode=yes 以外的自动重试逻辑到开机项，睡眠 10 秒的重连循环
#        只适合人在旁边看着的调试。
#
# 装成计划任务/服务前请确认：
#   * 服务器已加 `bash harden-relay.sh --yes` 收口 ufw（删掉 18022 的 Anywhere 放行）
#   * sshd 已把 `GatewayPorts` 改回 no
#   * 你清楚这条隧道只在服务器本机生效，不再等同于公网 SSH

param(
    [string]$ServerHost = $env:DSH_TUNNEL_HOST,          # 服务器地址，例如 203.0.113.10
    [string]$User       = 'root',
    [string]$KeyPath    = (Join-Path $HOME '.ssh\dsh_relay_key'),
    [int]   $SshPort    = 18022,                        # 服务器侧 127.0.0.1 上的端口
    [int]   $WebPort    = 18023,                        # 服务器侧 127.0.0.1 上的端口
    [int]   $LocalSsh   = 22,
    [int]   $LocalWeb   = 3080
)

$ErrorActionPreference = 'Stop'

$log = Join-Path $env:ProgramData 'dsh\tunnel.log'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $log) | Out-Null

function Write-TunnelLog([string]$Message) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss ') + $Message
    Add-Content -Path $log -Value $line
}

if (-not $ServerHost) {
    Write-TunnelLog '错误：没有指定服务器地址。用 -ServerHost 或设置 $env:DSH_TUNNEL_HOST'
    throw '未指定 -ServerHost'
}
if (-not (Test-Path -LiteralPath $KeyPath)) {
    Write-TunnelLog "错误：找不到私钥 $KeyPath"
    throw "找不到私钥: $KeyPath"
}

# 只信任已知主机：先手工 ssh 一次把指纹写进 known_hosts
$knownHosts = Join-Path $HOME '.ssh\known_hosts'
if (-not (Test-Path -LiteralPath $knownHosts)) {
    Write-TunnelLog "错误：$knownHosts 不存在。请先手工执行一次 ssh $User@$ServerHost 确认指纹后再运行本脚本"
    throw '缺少 known_hosts'
}

# 远端一律绑 127.0.0.1（注意 -R 的绑定地址是"服务器侧"地址）
$sshArgs = @(
    '-N'
    '-o', 'ExitOnForwardFailure=yes'
    '-o', 'BatchMode=yes'
    '-o', 'IdentitiesOnly=yes'
    '-o', 'StrictHostKeyChecking=yes'
    '-o', "UserKnownHostsFile=$knownHosts"
    '-o', 'ServerAliveInterval=30'
    '-o', 'ServerAliveCountMax=3'
    '-i', $KeyPath
    '-R', "127.0.0.1:${SshPort}:127.0.0.1:${LocalSsh}"
    '-R', "127.0.0.1:${WebPort}:127.0.0.1:${LocalWeb}"
    "$User@$ServerHost"
)

Write-TunnelLog ('connecting... server=' + $ServerHost + ' ssh=' + $SshPort + ' web=' + $WebPort)

try {
    & ssh @sshArgs
    Write-TunnelLog ('disconnected exit=' + $LASTEXITCODE)
} catch {
    Write-TunnelLog ('ssh failed: ' + $_.Exception.Message)
}

# 调试脚本不做无限重连：一次一条，方便 Ctrl+C 停下。
# 需要常驻请用 `ssh -o ServerAliveInterval=30 ...` 配合系统的计划任务，
# 并且先把上面的"仅 127.0.0.1 绑定"确认清楚。
Write-TunnelLog 'tunnel script finished (本脚本不自动重连)'
