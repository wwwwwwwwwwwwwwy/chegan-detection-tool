param(
    [string]$Url = 'http://127.0.0.1:8787/',
    [string]$Icon = '',
    [string]$DllDir = ''
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$dataDir = Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel'
$logFile = Join-Path $dataDir 'native-host.log'
$markerFile = Join-Path $dataDir 'native-host.fallback'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { try { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path } catch { $scriptDir = '' } }

function Write-HostLog([string]$msg) {
    try {
        if (-not (Test-Path -LiteralPath $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
        try {
            if ((Test-Path -LiteralPath $logFile) -and ((Get-Item -LiteralPath $logFile).Length -gt 131072)) {
                [IO.File]::WriteAllText($logFile, '')
            }
        } catch {}
        $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $msg + "`r`n"
        [IO.File]::AppendAllText($logFile, $line, (New-Object System.Text.UTF8Encoding($false)))
    } catch {}
}

function Find-DllDir([string]$preferred) {
    $cands = @()
    if ($preferred) { $cands += $preferred }
    $cands += (Join-Path $dataDir 'webview2')
    if ($scriptDir) { $cands += (Join-Path $scriptDir 'webview2') }
    foreach ($d in $cands) {
        if (-not $d) { continue }
        $ok = $true
        foreach ($f in @('Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll', 'WebView2Loader.dll')) {
            if (-not (Test-Path -LiteralPath (Join-Path $d $f))) { $ok = $false; break }
        }
        if ($ok) { return $d }
    }
    return ''
}

function Find-IconPath([string]$preferred) {
    $cands = @()
    if ($preferred) { $cands += $preferred }
    $cands += (Join-Path $dataDir 'sentinel.ico')
    if ($scriptDir) {
        $cands += (Join-Path $scriptDir 'native_ui\sentinel.ico')
        $cands += (Join-Path $scriptDir 'app\web\favicon.ico')
    }
    foreach ($p in $cands) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return ''
}

$port = 8787
try { $u = [Uri]$Url; if ($u.Port -gt 0) { $port = $u.Port } } catch {}
$DllDir = Find-DllDir $DllDir
$Icon = Find-IconPath $Icon
Write-HostLog ('start url=' + $Url + ' dll=' + $DllDir + ' icon=' + $Icon + ' ps=' + $PSVersionTable.PSVersion.ToString())

function Start-BrowserFallback {
    param([string]$Why = '')
    Write-HostLog ('fallback browser: ' + $Why)
    try {
        if (-not (Test-Path -LiteralPath $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
        [IO.File]::WriteAllText($markerFile, ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Url + ' ' + $Why), (New-Object System.Text.UTF8Encoding($false)))
    } catch {}
    try {
        $profile = Join-Path $dataDir '.app-window'
        try { if (-not (Test-Path -LiteralPath $profile)) { New-Item -ItemType Directory -Path $profile -Force | Out-Null } } catch {}
        $cands = @()
        if (${env:ProgramFiles(x86)}) { $cands += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe') }
        if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe') }
        if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe') }
        if (${env:ProgramFiles(x86)}) { $cands += (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe') }
        $cands += (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
        $browser = $cands | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
        $argl = @("--app=$Url", "--window-size=1520,960", "--no-first-run", "--no-default-browser-check", "--user-data-dir=$profile")
        if ($browser) {
            Start-Process -FilePath $browser -ArgumentList $argl
            Write-HostLog ('fallback browser started: ' + $browser)
        } else {
            Start-Process $Url
            Write-HostLog 'fallback default browser started'
        }
    } catch {
        Write-HostLog ('fallback browser failed: ' + $_.Exception.Message)
    }
}

if (-not $DllDir) {
    Write-HostLog 'webview2 dll dir not found; exit for launcher browser fallback'
    exit 2
}
try {
    $env:PATH = $DllDir + ';' + $env:PATH
    [System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.Core.dll')) | Out-Null
    [System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.WinForms.dll')) | Out-Null
} catch {
    Write-HostLog ('load webview2 dll failed: ' + $_.Exception.Message)
    exit 2
}
try {
    Add-Type -Namespace Win32 -Name Shell -MemberDefinition '[DllImport("shell32.dll", SetLastError=true)] public static extern int SetCurrentProcessExplicitAppUserModelID(string AppID);'
    [Win32.Shell]::SetCurrentProcessExplicitAppUserModelID('SilverFox.Sentinel') | Out-Null
} catch {}

$startingHtml = @'
<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#f5f7fb;font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;color:#1f2937}
.box{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px}
.spin{width:26px;height:26px;border:3px solid #d9e0ee;border-top-color:#2563eb;border-radius:50%;animation:r .9s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}
h1{font-size:16px;font-weight:600;margin:6px 0 0}p{font-size:13px;color:#6b7280;margin:0}
</style></head><body><div class="box"><div class="spin"></div><h1>正在启动服务…</h1><p>车干的检测工具正在启动后台服务，通常几秒钟就好</p></div></body></html>
'@

function Test-ServicePort {
    $c = $null
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(150)) {
            try { $c.EndConnect($ar); return $true } catch { return $false }
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($c) { try { $c.Close() } catch {} }
    }
}

[System.Windows.Forms.Application]::EnableVisualStyles()
$script:form = New-Object System.Windows.Forms.Form
$script:form.Text = '车干的检测工具'
$script:form.Width = 1520
$script:form.Height = 960
$script:form.StartPosition = 'Manual'
try {
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $px = $wa.X + [Math]::Max(0, [int](($wa.Width - $script:form.Width) / 2))
    $py = $wa.Y + [Math]::Max(0, [int](($wa.Height - $script:form.Height) / 2))
    $script:form.Location = New-Object System.Drawing.Point($px, $py)
} catch {}
$script:form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$script:form.BackColor = [System.Drawing.Color]::White
$script:form.ShowIcon = $true
if ($Icon) {
    try { $script:form.Icon = New-Object System.Drawing.Icon($Icon) } catch { Write-HostLog ('icon load failed: ' + $_.Exception.Message) }
}

$script:wv = $null
try {
    $script:wv = New-Object Microsoft.Web.WebView2.WinForms.WebView2
    $script:wv.Dock = 'Fill'
    $script:wv.DefaultBackgroundColor = [System.Drawing.Color]::White
    $script:form.Controls.Add($script:wv)
} catch {
    Write-HostLog ('create WebView2 control failed: ' + $_.Exception.Message)
    Start-BrowserFallback 'create-control-failed'
    exit 0
}
try { $script:wv.AllowExternalDrop = $true } catch {}

$script:showingStarting = $false
$script:localNav = $false
$script:initDone = $false
$script:fallbackStarted = $false
$script:navCount = 0
$script:pollTimer = New-Object System.Windows.Forms.Timer
$script:pollTimer.Interval = 400
$script:initTimer = New-Object System.Windows.Forms.Timer
$script:initTimer.Interval = 15000

function Invoke-Fallback([string]$why) {
    if ($script:fallbackStarted) { return }
    $script:fallbackStarted = $true
    try { $script:pollTimer.Stop() } catch {}
    try { $script:initTimer.Stop() } catch {}
    try { $script:form.Close() } catch {}
    Start-BrowserFallback $why
}

function Show-Starting {
    if (-not $script:showingStarting) {
        $script:showingStarting = $true
        $script:localNav = $true
        try {
            if ($script:wv -and $script:wv.CoreWebView2) { $script:wv.CoreWebView2.NavigateToString($startingHtml) }
            else { $script:localNav = $false }
        } catch {
            $script:localNav = $false
            Write-HostLog ('NavigateToString failed: ' + $_.Exception.Message)
        }
    }
}

$script:initTimer.Add_Tick({
    $script:initTimer.Stop()
    if (-not $script:initDone) {
        Write-HostLog 'init timeout after 15000ms'
        Invoke-Fallback 'init-timeout'
    }
})

$script:wv.add_CoreWebView2InitializationCompleted({
    param($sender, $e)
    $script:initDone = $true
    try { $script:initTimer.Stop() } catch {}
    if (-not $e.IsSuccess) {
        $err = ''
        try { $err = [string]$e.WebErrorStatus } catch {}
        Write-HostLog ('init failed: ' + $err)
        Invoke-Fallback ('init-failed ' + $err)
        return
    }
    Write-HostLog 'init ok'
    try {
        if (Test-ServicePort) {
            $script:localNav = $false
            $sender.CoreWebView2.Navigate($Url)
            Write-HostLog ('nav ' + $Url)
        } else {
            Show-Starting
            $script:pollTimer.Start()
        }
    } catch {
        Write-HostLog ('post-init failed: ' + $_.Exception.Message)
        Invoke-Fallback 'post-init-exception'
    }
})

$script:wv.add_NavigationCompleted({
    param($sender, $e)
    if ($script:localNav) {
        $script:localNav = $false
        return
    }
    $code = 0
    try { $code = [int]$e.HttpStatusCode } catch {}
    $script:navCount = $script:navCount + 1
    if ($script:navCount -le 20) { Write-HostLog ('navdone ok=' + $e.IsSuccess + ' status=' + $code) }
    if ($e.IsSuccess) {
        try { $script:pollTimer.Stop() } catch {}
        $script:showingStarting = $false
        return
    }
    Show-Starting
    $script:pollTimer.Start()
})

$script:pollTimer.Add_Tick({
    if (Test-ServicePort) {
        $script:pollTimer.Stop()
        $script:showingStarting = $false
        $script:localNav = $false
        try {
            $script:wv.CoreWebView2.Navigate($Url)
            Write-HostLog ('nav ' + $Url)
        } catch {
            Write-HostLog ('poll nav failed: ' + $_.Exception.Message)
        }
    }
})

$script:form.Add_Shown({
    try {
        $script:initTimer.Start()
        $props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
        $props.UserDataFolder = (Join-Path $dataDir 'webview2-data')
        $script:wv.CreationProperties = $props
        $null = $script:wv.EnsureCoreWebView2Async($null)
    } catch {
        Write-HostLog ('EnsureCoreWebView2Async exception: ' + $_.Exception.Message)
        Invoke-Fallback 'ensure-exception'
    }
})
[System.Windows.Forms.Application]::Run($script:form)
