# dsh-link 插件安装（在电脑的 PowerShell 里运行）
# 用法：
#   .\install-plugin.ps1                 # 安装到 web profile
#   .\install-plugin.ps1 -Profile desktop
param([string]$Profile = "web")

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pluginDir = Join-Path (Split-Path -Parent $here) "plugin"

if (-not (Test-Path (Join-Path $pluginDir "package.json"))) {
    throw "找不到插件包：$pluginDir"
}

Write-Host "插件目录: $pluginDir"
Write-Host "目标 profile: $Profile"

# pnpm 是 dsh plugin 的依赖
if (-not (Get-Command pnpm -ErrorAction SilentlyContinue)) {
    $pnpmDir = "$env:LOCALAPPDATA\pnpm-global"
    if (Test-Path (Join-Path $pnpmDir "pnpm.cmd")) {
        $env:PATH = $pnpmDir + ";" + $env:PATH
        Write-Host "已从 $pnpmDir 加载 pnpm"
    } else {
        Write-Host "未找到 pnpm，尝试通过 npm 安装..."
        npm install -g pnpm --prefix $pnpmDir
        $env:PATH = $pnpmDir + ";" + $env:PATH
    }
}

if (-not $env:DSH_HOME) { $env:DSH_HOME = "$env:USERPROFILE\.dsh" }

Push-Location $pluginDir
try {
    dsh plugin --profile $Profile add $pluginDir
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "安装完成。重启 DSH 让插件生效："
Write-Host "  dsh --profile $Profile"
