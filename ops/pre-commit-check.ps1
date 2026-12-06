#!/usr/bin/env pwsh
<#
.SYNOPSIS
    提交前泄露检查：拦住真实域名、非私有 IP、凭据、本机路径。

.DESCRIPTION
    默认只检查暂存区，适合挂在 pre-commit 钩子上（见 ops/install-git-hooks.ps1）。
    误报可以在该行加注释 leak-check-allow 跳过。

.PARAMETER All
    改为检查全部已跟踪文件（用于整体体检）。

.EXAMPLE
    pwsh -NoProfile -File ops/pre-commit-check.ps1
    pwsh -NoProfile -File ops/pre-commit-check.ps1 -All
#>
[CmdletBinding()]
param([switch]$All)

$ErrorActionPreference = 'Stop'

$root = (git rev-parse --show-toplevel 2>$null)
if (-not $root) { Write-Host '[泄露检查] 不在 git 仓库内' -ForegroundColor Red; exit 2 }
$root = $root.Trim()
Set-Location $root

# ---------------- 白名单 ----------------
# 允许出现的域名（占位符、公开服务、文档用）
$allowDomain = @(
    'example.com', 'example.test', 'example.org', 'example.net',
    'api.deepseek.com', 'platform.deepseek.com', 'api-docs.deepseek.com', 'deepseek.com',
    'github.com', 'w3.org', 'www.w3.org', 'html.spec.whatwg.org',
    'localhost', 'config.local', 'dls1.test', 'x.com'
)
# 允许的 *.example.* 后缀
$allowDomainSuffix = @('.example', '.example.com', '.example.test', '.example.org', '.example.net')

# 允许出现的具体 IP（文档保留段、公共 DNS、测试用）
$allowIp = @('0.0.0.0', '1.1.1.1', '2.2.2.2', '9.9.9.9', '1.2.3.4', '203.0.113.10')

# 本项目的真实标识：出现即拦
$forbidden = @('mumuowo', 'muon-laptop', 'Muon-Strong-Pass', 'Muon-Laptop-DSH')

# 密钥特征
$secretRules = @(
    @{ n = 'API 密钥'; r = 'sk-[A-Za-z0-9]{16,}' },
    @{ n = 'AWS Access Key'; r = 'AKIA[0-9A-Z]{16}' },
    @{ n = 'GitHub Token'; r = 'gh[pousr]_[A-Za-z0-9]{20,}' },
    @{ n = '私钥文件头'; r = 'BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY' }
)
$credAssign = '(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["'']([^"'']{8,})["'']'
# 只认「一行就是一个配置赋值」的形态，避免误伤 fetch(...)/console.log(...) 这类代码
$credAssignLine = '^\s*["'']?(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)["'']?\s*[:=]\s*["'']([^"'']{8,})["'']\s*[,;]?\s*$'
$credPlaceholder = '(?i)^(<|test|example|fake|dummy|placeholder|your|e2e|session|weak|change|xxx|todo)'

$ipRe = '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
$urlRe = '(?i)https?://([^\s"''<>)\]]+)'
$winPathRe = '(?i)[A-Z]:\\Users\\[^\\\s"''<>]+'

# 本脚本自身含这些规则字符串，跳过
$selfPath = 'ops/pre-commit-check.ps1'

$skipExt = @('.png','.jpg','.jpeg','.gif','.ico','.webp','.zip','.tgz','.gz','.pdf','.woff','.woff2','.ttf','.otf','.exe','.dll','.pyc','.asar')

# ---------------- 文件清单 ----------------
if ($All) {
    $files = @(git ls-files)
} else {
    $files = @(git diff --cached --name-only --diff-filter=ACMR)
}

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$kind, [string]$file, [int]$line, [string]$text) {
    $findings.Add([pscustomobject]@{ Kind = $kind; File = $file; Line = $line; Text = $text })
}

foreach ($f in $files) {
    if ([string]::IsNullOrWhiteSpace($f)) { continue }
    if ($f.Replace('\', '/') -eq $selfPath) { continue }

    $ext = [System.IO.Path]::GetExtension($f).ToLowerInvariant()
    if ($skipExt -contains $ext) { continue }

    # 文件名本身有问题
    if ($f -match '(^|/)cordis\.patch\.yml$' -or $f -match '(^|/)config\.local\.json$' -or
        $f -match '(^|/)\.env$' -or $f -match '\.env\.' -or
        $f -match '\.(key|pem|p12|pfx|jks|keystore)$' -or
        $f -match '\.bak-' -or $f -match '_probe') {
        Add-Finding '凭据或临时文件' $f 0 ''
        continue
    }

    # 取内容：暂存区版本优先
    $content = $null
    try {
        if ($All) { $content = Get-Content -LiteralPath $f -Raw -ErrorAction Stop }
        else { $content = ((git show -p --no-color (':' + $f) 2>$null) -join [string][char]10) }
    } catch { continue }
    if ($null -eq $content) { continue }
    if ($content.IndexOf([char]0) -ge 0) { continue }

    $lines = $content -split [string][char]10
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        if ($ln -match 'leak-check-allow') { continue }
        $no = $i + 1

        foreach ($kw in $forbidden) {
            if ($ln.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                Add-Finding '真实标识' $f $no $ln
                break
            }
        }

        foreach ($m in [regex]::Matches($ln, $urlRe)) {
            $hp = ($m.Groups[1].Value -split '/')[0]
            $h = ($hp -split ':')[0].ToLowerInvariant()
            # 去掉尾部标点（中文括号、句号、逗号等）
            $h = ($h -replace '[^a-z0-9.\-]+$', '')
            if (-not $h) { continue }
            # 必须含字母且是合法主机名字符
            if ($h -notmatch '[a-z]' -or $h -notmatch '^[a-z0-9.\-]+$') { continue }
            # 模板占位符（$VAR、<host>、%s、*）交给人工看，不当域名
            if ($h -match '[<>\$%*{}\s]') { continue }
            # 不含点的主机名（ftp、host、localhost 之类）跳过
            if ($h -notmatch '\.') { continue }
            # 纯 IP 交给下面的 IP 规则判断
            if ($h -match '^\d{1,3}(\.\d{1,3}){3}$') { continue }
            if ($allowDomain -contains $h) { continue }
            $okSuffix = $false
            foreach ($sfx in $allowDomainSuffix) { if ($h.EndsWith($sfx)) { $okSuffix = $true; break } }
            if (-not $okSuffix) { Add-Finding '非白名单域名' $f $no $ln }
        }

        foreach ($m in [regex]::Matches($ln, $ipRe)) {
            $ip = $m.Value
            if ($allowIp -contains $ip) { continue }
            $o = $ip -split '\.'
            $a = [int]$o[0]; $b = [int]$o[1]
            if ($a -eq 127 -or $a -eq 10 -or $a -eq 0) { continue }
            if ($a -eq 192 -and $b -eq 168) { continue }
            if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { continue }
            Add-Finding '非私有 IP' $f $no $ln
        }

        if ([regex]::IsMatch($ln, $winPathRe)) { Add-Finding '本机用户路径' $f $no $ln }

        foreach ($rule in $secretRules) {
            if ([regex]::IsMatch($ln, $rule.r)) { Add-Finding $rule.n $f $no $ln }
        }

        # 字面量凭据：只在「配置式单行赋值」里查，且跳过测试与脚本目录
        $isTestish = ($f -match '(^|/)test/') -or ($f -match 'test-[^/]*\.(mjs|js|py)$') -or ($f -match '(^|/)scripts/')
        if (-not $isTestish -and $ln -match $credAssignLine) {
            $cm = [regex]::Match($ln, $credAssignLine)
            if ($cm.Success) {
                $val = $cm.Groups[2].Value
                if (-not [regex]::IsMatch($val, $credPlaceholder)) {
                    Add-Finding '字面量凭据' $f $no $ln
                }
            }
        }
    }
}

$uniq = $findings | Sort-Object Kind, File, Line -Unique

if (-not $uniq) {
    if (-not $All) { Write-Host '[泄露检查] 通过：暂存区未发现可疑内容' -ForegroundColor Green }
    else { Write-Host '[泄露检查] 通过：已跟踪文件未发现可疑内容' -ForegroundColor Green }
    exit 0
}

Write-Host ''
Write-Host ('[泄露检查] 发现 {0} 处可疑内容，已阻止提交：' -f @($uniq).Count) -ForegroundColor Red
Write-Host ''
foreach ($x in $uniq) {
    $where = if ($x.Line -gt 0) { '{0}:{1}' -f $x.File, $x.Line } else { $x.File }
    Write-Host ('  [{0}] {1}' -f $x.Kind, $where) -ForegroundColor Yellow
    if ($x.Text) {
        $t = $x.Text.Trim()
        if ($t.Length -gt 140) { $t = $t.Substring(0, 140) + '...' }
        Write-Host ('      ' + $t) -ForegroundColor DarkGray
    }
}
Write-Host ''
Write-Host '确认是误报：在该行加注释 leak-check-allow 后重新 git add。' -ForegroundColor Cyan
Write-Host '检查全部已跟踪文件：pwsh -NoProfile -File ops/pre-commit-check.ps1 -All' -ForegroundColor Cyan
exit 1
