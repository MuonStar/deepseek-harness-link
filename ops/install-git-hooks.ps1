#!/usr/bin/env pwsh
<#
.SYNOPSIS
    安装 git pre-commit 钩子：每次提交前跑 ops/pre-commit-check.ps1。

.DESCRIPTION
    钩子本身不随仓库分发（.git/ 不在版本控制里），换机器后重新跑一次即可。
    PowerShell 7 优先，没有则回退到 Windows PowerShell 5.1。

.EXAMPLE
    pwsh -NoProfile -File ops/install-git-hooks.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$root = (git rev-parse --show-toplevel 2>$null)
if (-not $root) { Write-Host '不在 git 仓库内' -ForegroundColor Red; exit 2 }
$root = $root.Trim()

$hooksDir = Join-Path $root '.git/hooks'
New-Item -ItemType Directory -Force -Path $hooksDir | Out-Null
$hookPath = Join-Path $hooksDir 'pre-commit'

$hook = @'
#!/bin/sh
# 由 ops/install-git-hooks.ps1 生成，请勿手改
ROOT="$(git rev-parse --show-toplevel)"
if command -v pwsh >/dev/null 2>&1; then
  exec pwsh -NoProfile -File "$ROOT/ops/pre-commit-check.ps1"
fi
exec powershell -NoProfile -ExecutionPolicy Bypass -File "$ROOT/ops/pre-commit-check.ps1"
'@

Set-Content -Path $hookPath -Value $hook -Encoding UTF8 -NoNewline
Write-Host ('已安装 pre-commit 钩子: ' + $hookPath) -ForegroundColor Green
Write-Host '卸载：删除该文件即可。' -ForegroundColor DarkGray
