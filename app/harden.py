# -*- coding: utf-8 -*-
"""网络连接安全加固开关（2027-01-02 新增）。

· 每个开关读出当前系统真实状态，修改走管理员权限（服务以管理员运行），首次修改前保存原值，
  「恢复原始设置」可一键还原本工具改过的项；
· 只做本机设置（防火墙 / 协议 / 名称解析 / 加密 DNS / 虚拟化安全），不发起外部连接；
· 覆盖：防火墙总开关、公用网络阻止所有传入（严格入站）、阻断入站 135/139/445/3389、关闭入站文件共享/网络发现、
  禁用远程桌面、SMB 强制签名、禁止 SMB 来宾登录、禁用 LLMNR、禁用 WPAD、禁用 NetBIOS、Defender 网络保护、
  DNS over HTTPS（阿里公共 DNS）、禁用 TLS 1.0/1.1、内存完整性（HVCI，需重启）。
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import winreg

import paths

HKLM = winreg.HKEY_LOCAL_MACHINE
HKCU = winreg.HKEY_CURRENT_USER
SAVED_FILE = os.path.join(paths.SECURE_DIR, "harden_saved.json")
_LOCK = threading.RLock()
_CACHE = {"ts": 0.0, "data": None}
_CACHE_TTL = 12.0

NETBT_IF = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
POLICY_DNS = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
POLICY_WINHTTP = r"SOFTWARE\Policies\Microsoft\Windows\WinHttp"
POLICY_EDGE = r"SOFTWARE\Policies\Microsoft\Edge"
POLICY_CHROME = r"SOFTWARE\Policies\Google\Chrome"
# 强制 HTTPS 不降级（v2027.1.2.12）：Chromium 系浏览器的 HTTPS-Only 严格模式 + 自动 HTTPS 升级。
# Edge 官方策略文档：HttpsOnlyMode=force_enabled（Strict 模式，遇纯 HTTP 站点先拦截提示，不自动退回明文）、
# HttpsUpgradesEnabled=1（自动 HTTPS 升级）；Chrome：HttpsOnlyMode=force_enabled（REG_SZ）。
HTTPS_POLICY = [
    (POLICY_EDGE, "HttpsOnlyMode", "force_enabled"),
    (POLICY_EDGE, "HttpsUpgradesEnabled", 1),
    (POLICY_CHROME, "HttpsOnlyMode", "force_enabled"),
]
INET_SET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
TS_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
SCHANNEL = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
HVCI_KEY = r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
MRXSMB10 = r"SYSTEM\CurrentControlSet\Services\MrxSmb10"
LANMANSERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
BLOCK_RULE = "SilverFoxNetGuard-BlockScanPorts"
ALI_DNS = ["223.5.5.5", "223.6.6.6"]
ALI_DOH = "https://dns.alidns.com/dns-query"


# ---------------------------------------------------------------- 注册表小工具
def _r_val(root, path: str, name: str) -> dict:
    try:
        with winreg.OpenKey(root, path) as k:
            v, t = winreg.QueryValueEx(k, name)
            return {"exists": True, "value": int(v) if isinstance(v, int) else v, "type": int(t)}
    except Exception:
        return {"exists": False, "value": None, "type": 0}


def _w_dword(root, path: str, name: str, val: int) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(val))
        return True
    except Exception:
        return False


def _w_str(root, path: str, name: str, val: str) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(val))
        return True
    except Exception:
        return False


def _del_val(root, path: str, name: str) -> bool:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False


def _restore_val(root, path: str, name: str, snap: dict) -> bool:
    if isinstance(snap, dict) and snap.get("exists"):
        v = snap.get("value")
        if isinstance(v, str):
            return _w_str(root, path, name, v)
        return _w_dword(root, path, name, int(v or 0))
    return _del_val(root, path, name)


def _reg_snap(root, path: str, name: str) -> dict:
    return {"root": "HKLM" if root == HKLM else "HKCU", "path": path, "name": name, "snap": _r_val(root, path, name)}


def _reg_apply_snap(entry: dict) -> bool:
    root = HKLM if entry.get("root") == "HKLM" else HKCU
    return _restore_val(root, entry["path"], entry["name"], entry.get("snap") or {})


def _netbt_interfaces() -> list[dict]:
    out = []
    try:
        with winreg.OpenKey(HKLM, NETBT_IF) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                    i += 1
                except OSError:
                    break
                v = _r_val(HKLM, NETBT_IF + "\\" + sub, "NetbiosOptions")
                out.append({"sub": sub, "value": int(v.get("value") or 0) if v.get("exists") else 0,
                            "exists": bool(v.get("exists"))})
    except Exception:
        pass
    return out


def _tls_snaps() -> list[dict]:
    out = []
    for proto in ("TLS 1.0", "TLS 1.1"):
        for side in ("Client", "Server"):
            p = SCHANNEL + "\\" + proto + "\\" + side
            for name in ("Enabled", "DisabledByDefault"):
                out.append({"root": "HKLM", "path": p, "name": name, "snap": _r_val(HKLM, p, name)})
    return out


def _tls_off_ok() -> bool:
    for e in _tls_snaps():
        s = e["snap"]
        if not s.get("exists"):
            return False
        if e["name"] == "Enabled" and int(s.get("value") or 0) != 0:
            return False
        if e["name"] == "DisabledByDefault" and int(s.get("value") or 0) != 1:
            return False
    return True


def _https_snaps() -> list[dict]:
    out = []
    for path, name, _want in HTTPS_POLICY:
        out.append({"root": "HKLM", "path": path, "name": name, "snap": _r_val(HKLM, path, name)})
    return out


def _https_on_ok() -> bool:
    """三项策略是否全部就位：Edge/Chrome HttpsOnlyMode=force_enabled 且 Edge HttpsUpgradesEnabled=1。"""
    for path, name, want in HTTPS_POLICY:
        s = _r_val(HKLM, path, name)
        if not s.get("exists"):
            return False
        v = s.get("value")
        if isinstance(want, str):
            if str(v or "").strip().lower() != want.lower():
                return False
        else:
            try:
                if int(v) != int(want):
                    return False
            except Exception:
                return False
    return True


# ---------------------------------------------------------------- PowerShell 工具
def _ps_json(script: str, extra_env: dict | None = None, timeout: int = 60) -> dict:
    try:
        import winapi
        out = winapi.run_ps("$ProgressPreference = 'SilentlyContinue';\n$ErrorActionPreference = 'Continue';\n" + script,
                            timeout=timeout, extra_env=extra_env) or ""
    except Exception:
        return {}
    for line in reversed(out.splitlines()):
        s = line.strip()
        if s.startswith("##RES "):
            try:
                d = json.loads(s[6:])
                return d if isinstance(d, dict) else {}
            except Exception:
                pass
    return {}


_PS_RAW = r"""
$o = [ordered]@{ errors = @(); fw = @(); mp = @{}; smbC = @{}; smbS = @{}; blockRule = 0; sharing = 0; dns = @(); doh = @(); vbs = @{}; features = @{} }
try {
  $o.fw = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [ordered]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled; allowInbound = [int]$_.AllowInboundRules; inbound = [int]$_.DefaultInboundAction }
  })
} catch { $o.errors += ('fw: ' + [string]$_.Exception.Message) }
try {
  $p = Get-MpPreference -ErrorAction Stop
  $o.mp = [ordered]@{ net = [int]$p.EnableNetworkProtection }
} catch { $o.errors += ('mp: ' + [string]$_.Exception.Message) }
try {
  $c = Get-SmbClientConfiguration -ErrorAction Stop
  $o.smbC = [ordered]@{ insecureGuest = [bool]$c.EnableInsecureGuestLogons; reqSig = [bool]$c.RequireSecuritySignature; sig = [bool]$c.EnableSecuritySignature }
} catch { $o.errors += ('smbC: ' + [string]$_.Exception.Message) }
try {
  $s = Get-SmbServerConfiguration -ErrorAction Stop
  $o.smbS = [ordered]@{ smb1 = [bool]$s.EnableSMB1Protocol; reqSig = [bool]$s.RequireSecuritySignature; sig = [bool]$s.EnableSecuritySignature }
} catch { $o.errors += ('smbS: ' + [string]$_.Exception.Message) }
try {
  $o.blockRule = @(Get-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' }).Count
} catch {}
try {
  $o.sharing = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object {
    $_.Group -match ',-28502|,-28672|,-32752|,-36851|File and Printer Sharing|Network Discovery' -or
    $_.DisplayName -match '文件和打印机共享|网络发现|File and Printer Sharing|Network Discovery'
  }).Count
} catch {}
try {
  $idx = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric, InterfaceMetric | Select-Object -ExpandProperty ifIndex -Unique)
  $arr = @()
  foreach ($i in $idx) {
    $alias = ''
    try { $a = Get-NetAdapter -InterfaceIndex $i -ErrorAction SilentlyContinue; if ($a) { $alias = [string]$a.Name } } catch {}
    $srv = @(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
    $arr += [ordered]@{ ifIndex = [int]$i; alias = $alias; servers = @($srv) }
  }
  $o.dns = $arr
} catch { $o.errors += ('dns: ' + [string]$_.Exception.Message) }
try {
  $o.doh = @(Get-DnsClientDohServerAddress -ErrorAction Stop | ForEach-Object {
    [ordered]@{ server = [string]$_.ServerAddress; auto = [bool]$_.AutoUpgrade; fallback = [bool]$_.AllowFallbackToUdp }
  })
} catch { $o.errors += ('doh: ' + [string]$_.Exception.Message) }
try {
  $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
  $o.vbs = [ordered]@{ status = [int]$dg.VirtualizationBasedSecurityStatus; running = @($dg.SecurityServicesRunning); configured = @($dg.SecurityServicesConfigured); avail = @($dg.AvailableSecurityProperties) }
} catch { $o.errors += ('vbs: ' + [string]$_.Exception.Message) }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $o -Compress -Depth 8))
"""

_PS_FEATURES = r"""
try {
  $want = @('VirtualMachinePlatform', 'HypervisorPlatform', 'Microsoft-Hyper-V-All', 'Containers-DisposableClientVM', 'Microsoft-Windows-Subsystem-Linux')
  $feats = [ordered]@{}
  foreach ($f in $want) { $feats[$f] = -1 }
  $rows = @(Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction Stop | Where-Object { $_.Name -in $want })
  foreach ($r in $rows) {
    $st = [int]$r.InstallState
    if ($st -eq 3) { $st = 0 } elseif ($st -eq 4 -or $st -lt 1 -or $st -gt 3) { $st = -1 }
    $feats[[string]$r.Name] = $st
  }
  Write-Output ('##RES ' + (ConvertTo-Json -InputObject $feats -Compress -Depth 4))
} catch { Write-Output ('##RES ' + (ConvertTo-Json -InputObject @{ error = [string]$_.Exception.Message } -Compress)) }
"""
_FEATURES_CACHE = {"ts": 0.0, "data": {}}


def _collect_features() -> dict:
    """可选功能状态（很少变化，缓存 10 分钟；单独查询避免拖慢每次状态采集）。"""
    now = time.time()
    with _LOCK:
        if _FEATURES_CACHE["data"] and now - _FEATURES_CACHE["ts"] < 600:
            return dict(_FEATURES_CACHE["data"])
    d = _ps_json(_PS_FEATURES, timeout=30) or {}
    data = {str(k): int(v) for k, v in d.items() if str(k) != "error" and isinstance(v, (int, float))}
    if data:
        with _LOCK:
            _FEATURES_CACHE["ts"] = now
            _FEATURES_CACHE["data"] = data
    else:
        with _LOCK:
            data = dict(_FEATURES_CACHE["data"])
    return data


def collect_raw() -> dict:
    raw = _ps_json(_PS_RAW, timeout=45) or {}
    raw["features"] = _collect_features()
    raw.setdefault("errors", [])
    raw.setdefault("fw", [])
    raw.setdefault("mp", {})
    raw.setdefault("smbC", {})
    raw.setdefault("smbS", {})
    raw.setdefault("dns", [])
    raw.setdefault("doh", [])
    raw.setdefault("vbs", {})
    raw.setdefault("features", {})
    try:
        import winapi
        raw["admin"] = bool(winapi.is_admin())
    except Exception:
        raw["admin"] = False
    return raw


# ---------------------------------------------------------------- 保存的原值
def _load_saved() -> dict:
    try:
        with open(SAVED_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("items"), dict):
            return d
    except Exception:
        pass
    return {"items": {}}


def _save_saved(d: dict) -> bool:
    try:
        os.makedirs(os.path.dirname(SAVED_FILE), exist_ok=True)
        tmp = SAVED_FILE + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
        os.replace(tmp, SAVED_FILE)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- 状态拼装
def _fw(raw, name):
    for p in raw.get("fw") or []:
        if str(p.get("name") or "").lower() == name.lower():
            return p
    return {}


def _dns_is_ali(dns: list) -> bool:
    if not dns:
        return False
    for e in dns:
        sv = sorted(str(x) for x in (e.get("servers") or []) if str(x))
        if sv != sorted(ALI_DNS):
            return False
    return True


def _doh_entry(raw, server):
    for e in raw.get("doh") or []:
        if str(e.get("server") or "") == server:
            return e
    return {}


def build_status(raw: dict) -> dict:
    saved = _load_saved().get("items") or {}
    admin = bool(raw.get("admin"))
    errors = list(raw.get("errors") or [])
    items = []

    def add(id_, group, name, desc, on, state_zh, detail="", risk="low", reboot=False, supported=True, admin_required=True):
        items.append({"id": id_, "group": group, "name": name, "desc": desc, "on": bool(on) if on is not None else False,
                      "known": on is not None, "state_zh": state_zh, "detail": str(detail)[:260],
                      "risk": risk, "reboot": bool(reboot), "supported": bool(supported),
                      "admin_required": bool(admin_required), "managed": id_ in saved})

    # ---------------- 网络边界（防火墙）
    fw = raw.get("fw") or []
    if fw:
        enabled = {str(p.get("name")): bool(p.get("enabled")) for p in fw}
        all_on = all(enabled.values()) and len(enabled) >= 1
        add("firewall_all", "网络边界（防火墙）", "Windows 防火墙总开关",
            "域 / 专用 / 公用三套防火墙全部打开，默认拦截外部主动连入。关闭会显著降低安全性。",
            all_on, "全部开启" if all_on else "有配置文件关闭",
            " · ".join("%s:%s" % (k, "开" if v else "关") for k, v in enabled.items()), risk="high")
    else:
        add("firewall_all", "网络边界（防火墙）", "Windows 防火墙总开关", "域 / 专用 / 公用三套防火墙全部打开。",
            None, "未取到", "无法读取防火墙状态（需要权限）", risk="high", supported=False)
    pub = _fw(raw, "Public")
    if pub:
        allow = int(pub.get("allowInbound", 2))
        on = (allow == 0)
        add("strict_inbound_public", "网络边界（防火墙）", "公用网络：阻止所有传入连接",
            "公用网络（咖啡馆/酒店 WiFi 等）下，即使程序在「允许的应用」列表里也一律拒绝外部主动连入；投屏、局域网共享会被挡。",
            on, "阻止所有传入连接（严格入站）" if on else (
                "按允许列表放行" if allow == 1 else "Windows 默认（按规则放行）"),
            "AllowInboundRules=%s" % allow)
    else:
        add("strict_inbound_public", "网络边界（防火墙）", "公用网络：阻止所有传入连接", "公用网络下拒绝所有外部主动连入。",
            None, "未取到", supported=False)
    br = int(raw.get("blockRule") or 0)
    add("block_scan_ports", "网络边界（防火墙）", "阻断入站扫描 / 横向端口",
        "防火墙阻断入站 TCP 135 / 139 / 445 / 3389（RPC、NetBIOS、SMB 文件共享、远程桌面）；可能影响局域网共享和远程桌面。",
        br >= 1, "已阻断 135/139/445/3389" if br >= 1 else "未阻断",
        "规则 %s" % BLOCK_RULE)
    if raw.get("fw"):
        sh = int(raw.get("sharing") or 0)
        add("block_sharing_discovery", "网络边界（防火墙）", "关闭入站文件共享与网络发现",
            "禁用防火墙里「文件和打印机共享」「网络发现」的入站放行规则；不影响上网，只影响局域网互访 / 共享打印。",
            sh == 0, "已关闭（剩余启用 %d 条）" % sh if sh == 0 else "仍有 %d 条入站放行规则" % sh)
    else:
        add("block_sharing_discovery", "网络边界（防火墙）", "关闭入站文件共享与网络发现", "禁用入站共享 / 发现规则。",
            None, "未取到", supported=False)
    rdp = _r_val(HKLM, TS_KEY, "fDenyTSConnections")
    rdp_on = bool(rdp.get("exists") and int(rdp.get("value") or 0) == 1)
    add("rdp_off", "网络边界（防火墙）", "禁用远程桌面（RDP）",
        "关闭别人从网络远程登录这台电脑的入口（fDenyTSConnections=1）。", rdp_on,
        "已禁用" if rdp_on else "允许远程桌面（未禁用）")

    # ---------------- 老协议与名称解析
    add("smb1_status", "老协议与名称解析", "SMBv1 老协议",
        "30 年前的文件共享协议（永恒之蓝等蠕虫利用）；现代 Windows 11 默认已不安装，仅作状态显示。",
        True, "系统已禁用（未安装 / SMB1 关闭）", "服务端 SMB1=%s；MrxSmb10 服务键%s" % (
            raw.get("smbS", {}).get("smb1", False), "存在" if _r_val(HKLM, MRXSMB10, "Start").get("exists") else "不存在"),
        admin_required=False)
    # 上面这条是只读信息：从开关列表移除，改为 info
    smb1_info = items.pop()
    sc = raw.get("smbC") or {}
    ss = raw.get("smbS") or {}
    if sc and ss:
        sig_on = bool(sc.get("reqSig")) and bool(ss.get("reqSig"))
        add("smb_signing", "老协议与名称解析", "SMB 强制签名",
            "SMB 客户端与服务端都要求数据签名，防局域网中间人篡改 / 窃听（SMB 服务需重启或重连后生效）。",
            sig_on, "已强制签名" if sig_on else "未强制签名",
            "客户端 %s · 服务端 %s" % ("开" if sc.get("reqSig") else "关", "开" if ss.get("reqSig") else "关"))
        guest_off = (sc.get("insecureGuest") is False)
        add("smb_guest_off", "老协议与名称解析", "禁止 SMB 不安全来宾登录",
            "关闭 SMB 客户端允许 Guest 登录（防共享投毒 / 中间人窃取）；访问需要账号密码的共享不受影响。",
            guest_off, "已禁止来宾登录" if guest_off else "允许不安全的来宾登录")
    else:
        add("smb_signing", "老协议与名称解析", "SMB 强制签名", "SMB 客户端与服务端强制签名。", None, "未取到", supported=False)
        add("smb_guest_off", "老协议与名称解析", "禁止 SMB 不安全来宾登录", "禁止 SMB 客户端来宾登录。", None, "未取到", supported=False)
    ll = _r_val(HKLM, POLICY_DNS, "EnableMulticast")
    ll_on = bool(ll.get("exists") and int(ll.get("value") or 0) == 0)
    add("llmnr_off", "老协议与名称解析", "禁用 LLMNR 名称解析",
        "关闭局域网多播名称解析（Responder 一类工具靠它投毒）；不影响正常上网与 DNS。",
        ll_on, "已禁用（策略 EnableMulticast=0）" if ll_on else "未禁用（使用系统默认）")
    wp = _r_val(HKLM, POLICY_WINHTTP, "DisableWpad")
    wpad_on = bool(wp.get("exists") and int(wp.get("value") or 0) == 1)
    add("wpad_off", "老协议与名称解析", "禁用 WPAD 自动代理发现",
        "关掉「自动检测设置」，防止局域网有人用假 WPAD 代理你的流量。",
        wpad_on, "已禁用（DisableWpad=1）" if wpad_on else "未禁用")
    nbs = _netbt_interfaces()
    n_off = sum(1 for x in nbs if int(x["value"]) == 2)
    nb_on = bool(nbs) and n_off == len(nbs)
    add("netbios_off", "老协议与名称解析", "禁用 NetBIOS over TCP/IP",
        "所有现有网卡关闭 NetBIOS（防局域网主机名投毒 / 枚举；老式局域网共享或旧软件可能受影响）。",
        nb_on, "已禁用（%d/%d 张网卡）" % (n_off, len(nbs)) if nbs else "未取到网卡",
        "新插拔的网卡不会自动覆盖，可重新打开本开关" if nbs else "", supported=bool(nbs))

    # ---------------- 加密与实时防护
    mpn = (raw.get("mp") or {}).get("net")
    if mpn is not None and raw.get("mp"):
        mp_on = int(mpn) == 1
        add("net_protection", "加密与实时防护", "Defender 网络保护",
            "Microsoft Defender 网络保护：拦截程序连接已知恶意域名 / IP（需要 Defender 实时保护在运行）。",
            mp_on, "已开启（拦截模式）" if mp_on else ("审计模式" if int(mpn) == 2 else "未开启"),
            "EnableNetworkProtection=%s" % mpn)
    else:
        add("net_protection", "加密与实时防护", "Defender 网络保护", "Defender 拦截恶意外联。", None, "未取到", supported=False)
    dns = raw.get("dns") or []
    doh_ok = all(bool(_doh_entry(raw, s).get("auto")) for s in ALI_DNS)
    doh_on = _dns_is_ali(dns) and doh_ok
    add("doh_on", "加密与实时防护", "加密 DNS（DNS over HTTPS）",
        "把上网 DNS 改为阿里公共 DNS（223.5.5.5 / 223.6.6.6）并启用 DoH 加密，防 DNS 被窃听 / 篡改；切换时网络会短暂解析中断。",
        doh_on, "已启用（阿里 DoH）" if doh_on else "未启用",
        " · ".join("%s:%s" % (e.get("alias") or e.get("ifIndex"), ",".join(e.get("servers") or []) or "自动") for e in dns)[:240],
        supported=bool(dns) or not admin)
    tls_on = _tls_off_ok()
    add("tls_legacy_off", "加密与实时防护", "禁用 TLS 1.0 / 1.1 老加密",
        "只保留 TLS 1.2 及以上（老网银 / 老客户端可能连不上；重启后对所有程序生效）。",
        tls_on, "已禁用 TLS 1.0 / 1.1" if tls_on else "仍允许 TLS 1.0 / 1.1", "SCHANNEL Client/Server", reboot=True)
    https_on = _https_on_ok()
    _hp = {(_p, _n): _r_val(HKLM, _p, _n).get("value") for _p, _n, _w in HTTPS_POLICY}
    add("https_only", "加密与实时防护", "强制 HTTPS 不降级（HTTPS-Only 严格模式）",
        "给 Microsoft Edge 和 Google Chrome 下发企业策略：HttpsOnlyMode=force_enabled（严格模式：地址栏自动升级 https，"
        "遇到不支持 HTTPS 的网站先拦截提示，不会自动退回明文 http）并开启自动 HTTPS 升级。只作用于 Edge/Chrome 浏览器"
        "（Firefox 等其它浏览器与普通软件不覆盖）；纯 http 的内网管理页/老网站会被拦截（可手动选择继续访问）；"
        "重启浏览器后生效，可在 edge://policy / chrome://policy 核对。",
        https_on, "已强制 HTTPS 不降级（Edge + Chrome 策略）" if https_on else "未强制（浏览器可能退回明文 HTTP）",
        "Edge HttpsOnlyMode=%s · Edge HttpsUpgradesEnabled=%s · Chrome HttpsOnlyMode=%s" % (
            _hp.get((POLICY_EDGE, "HttpsOnlyMode")), _hp.get((POLICY_EDGE, "HttpsUpgradesEnabled")),
            _hp.get((POLICY_CHROME, "HttpsOnlyMode"))))

    # ---------------- 虚拟化安全
    vbs = raw.get("vbs") or {}
    running = [int(x) for x in (vbs.get("running") or []) if str(x).isdigit()]
    hv_reg = _r_val(HKLM, HVCI_KEY, "Enabled")
    hv_on = bool(hv_reg.get("exists") and int(hv_reg.get("value") or 0) == 1)
    hv_running = 2 in running
    if hv_running:
        hv_state = "已开启 · 运行中"
    elif hv_on:
        hv_state = "已配置 · 重启后生效"
    else:
        hv_state = "未开启"
    add("hvci_on", "虚拟化安全", "内存完整性（HVCI）",
        "基于虚拟化的内核代码完整性校验，阻止恶意驱动改内核；开启 / 关闭都要重启后才生效，关闭会降低内核防护。",
        hv_on or hv_running, hv_state, "注册表 Enabled=%s · 运行服务 %s" % (
            hv_reg.get("value") if hv_reg.get("exists") else "未设置", running), risk="high", reboot=True,
        supported=bool(vbs) or admin)

    virtualization = {
        "vbs_status": vbs.get("status"),
        "vbs_running": vbs.get("status") == 2,
        "hvci_running": hv_running,
        "credential_guard": 1 in running,
        "services_running": running,
        "services_configured": [int(x) for x in (vbs.get("configured") or []) if str(x).isdigit()],
        "features": raw.get("features") or {},
        "notes": [
            "VBS（基于虚拟化的安全）：" + ("运行中" if vbs.get("status") == 2 else ("已配置未运行" if vbs.get("status") == 1 else "未运行/不可用")),
            "内存完整性（HVCI）：" + hv_state,
            "凭据保护（Credential Guard）：" + ("运行中" if 1 in running else "未运行"),
            "虚拟机平台 / HypervisorPlatform / WSL 可选功能状态见上；嵌套虚拟机诱捕实验需要先启用虚拟化平台或安装第三方虚拟机软件",
        ],
    }
    return {"ok": True, "admin": admin, "items": items, "info_items": [smb1_info],
            "virtualization": virtualization, "saved_count": len(saved),
            "saved_ids": sorted(saved.keys()), "errors": errors[:6], "ts": time.time()}


def status(force: bool = False) -> dict:
    with _LOCK:
        if not force and _CACHE["data"] is not None and time.time() - _CACHE["ts"] < _CACHE_TTL:
            d = dict(_CACHE["data"])
            d["cached"] = True
            return d
        raw = collect_raw()
        st = build_status(raw)
        _CACHE["ts"] = time.time()
        _CACHE["data"] = st
        st = dict(st)
        st["cached"] = False
        return st


def _refresh() -> dict:
    _CACHE["ts"] = 0.0
    _CACHE["data"] = None
    return status(force=True)


def _is_admin() -> bool:
    try:
        import winapi
        return bool(winapi.is_admin())
    except Exception:
        return False


# ---------------------------------------------------------------- 采集原值（供「恢复原始设置」）
def _capture_orig(id_: str, raw: dict) -> dict:
    if id_ == "firewall_all":
        return {"profiles": {str(p.get("name")): bool(p.get("enabled")) for p in (raw.get("fw") or [])}}
    if id_ == "strict_inbound_public":
        return {"allowInbound": int(_fw(raw, "Public").get("allowInbound", 2))}
    if id_ == "block_scan_ports":
        return {}
    if id_ == "block_sharing_discovery":
        r = _ps_json(r"""
$o = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object {
  $_.Group -match ',-28502|,-28672|,-32752|,-36851|File and Printer Sharing|Network Discovery' -or
  $_.DisplayName -match '文件和打印机共享|网络发现|File and Printer Sharing|Network Discovery'
} | ForEach-Object { [string]$_.Name })
Write-Output ('##RES ' + (ConvertTo-Json -InputObject ([ordered]@{ names = @($o) }) -Compress))
""")
        return {"rules": list(r.get("names") or [])}
    if id_ == "rdp_off":
        return {"reg": [_reg_snap(HKLM, TS_KEY, "fDenyTSConnections")]}
    if id_ == "smb_signing":
        return {"client": bool((raw.get("smbC") or {}).get("reqSig")), "server": bool((raw.get("smbS") or {}).get("reqSig"))}
    if id_ == "smb_guest_off":
        return {"client": bool((raw.get("smbC") or {}).get("insecureGuest"))}
    if id_ == "llmnr_off":
        return {"reg": [_reg_snap(HKLM, POLICY_DNS, "EnableMulticast")]}
    if id_ == "wpad_off":
        return {"reg": [_reg_snap(HKLM, POLICY_WINHTTP, "DisableWpad"), _reg_snap(HKCU, INET_SET, "AutoDetect")]}
    if id_ == "netbios_off":
        return {"regs": [{"sub": x["sub"], "snap": _r_val(HKLM, NETBT_IF + "\\" + x["sub"], "NetbiosOptions")} for x in _netbt_interfaces()]}
    if id_ == "net_protection":
        return {"value": int((raw.get("mp") or {}).get("net") or 0)}
    if id_ == "doh_on":
        return {"dns": [{"ifIndex": int(e.get("ifIndex") or 0), "servers": list(e.get("servers") or [])} for e in (raw.get("dns") or [])],
                "doh_existed": {s: bool(_doh_entry(raw, s)) for s in ALI_DNS}}
    if id_ == "tls_legacy_off":
        return {"reg": _tls_snaps()}
    if id_ == "https_only":
        return {"reg": _https_snaps()}
    if id_ == "hvci_on":
        return {"reg": [_reg_snap(HKLM, HVCI_KEY, "Enabled")]}
    return {}


# ---------------------------------------------------------------- 应用开关
def _ps_fw(enabled: bool) -> dict:
    b = "$true" if enabled else "$false"
    return _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @(); profiles = @() }
try { Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled %s -ErrorAction Stop } catch { $res.errors += [string]$_.Exception.Message }
$p = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
$res.profiles = @($p | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled } })
if (%s) { $res.ok = (@($p | Where-Object { -not $_.Enabled }).Count -eq 0) }
else { $res.ok = (@($p | Where-Object { $_.Enabled }).Count -eq 0) }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 5))
""" % (b, b))


def _b64(obj) -> str:
    return base64.b64encode(json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("ascii")


def _ps_set_profile(profile: str, field: str, value: str, expect_int: int) -> dict:
    return _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @() }
try { Set-NetFirewallProfile -Profile %s -%s %s -ErrorAction Stop } catch { $res.errors += [string]$_.Exception.Message }
try { $p = Get-NetFirewallProfile -Profile %s -ErrorAction Stop; $res.ok = ([int]$p.%s -eq %d) } catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (profile, field, value, profile, field, int(expect_int)))


def _ps_rule(enabled: bool) -> dict:
    if enabled:
        return _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @() }
try {
  Remove-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -Direction Inbound -Protocol TCP -LocalPort 135,139,445,3389 -Action Block -Profile Any -ErrorAction Stop | Out-Null
  $res.ok = (@(Get-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' }).Count -ge 1)
} catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""")
    return _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @() }
try {
  Remove-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue
  $res.ok = (@(Get-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue).Count -eq 0)
} catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""")


def _ps_rules_by_name(enable: bool, names: list) -> dict:
    cmd = "Enable-NetFirewallRule" if enable else "Disable-NetFirewallRule"
    return _ps_json(r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_HARDEN_PLAN)) | ConvertFrom-Json
$res = [ordered]@{ ok = $true; done = 0; errors = @() }
foreach ($n in @($plan.names)) {
  try { %s -Name ([string]$n) -ErrorAction Stop; $res.done += 1 } catch { $res.errors += ([string]$n + ': ' + [string]$_.Exception.Message) }
}
$res.ok = ($res.errors.Count -eq 0)
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % cmd, extra_env={"SF_HARDEN_PLAN": _b64({"names": names})})


def _ps_rules_filter(enable: bool) -> dict:
    """没有记录的历史规则时：按「文件和打印机共享 / 网络发现」规则组整体开启或关闭。"""
    cmd = "Enable-NetFirewallRule" if enable else "Disable-NetFirewallRule"
    state = "False" if enable else "True"
    return _ps_json(r"""
$rs = @(Get-NetFirewallRule -Direction Inbound -Enabled %s -ErrorAction SilentlyContinue | Where-Object {
  $_.Group -match ',-28502|,-28672|,-32752|,-36851|File and Printer Sharing|Network Discovery' -or
  $_.DisplayName -match '文件和打印机共享|网络发现|File and Printer Sharing|Network Discovery'
})
$res = [ordered]@{ ok = $true; done = 0; total = $rs.Count; errors = @() }
foreach ($r in $rs) {
  try { %s -Name $r.Name -ErrorAction Stop; $res.done += 1 } catch { $res.errors += [string]$_.Exception.Message }
}
$res.ok = ($res.errors.Count -eq 0)
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (state, cmd))


def _ps_smb(kind: str, field: str, val: bool) -> dict:
    b = "$true" if val else "$false"
    if kind == "client":
        script = r"""
$res = [ordered]@{ ok = $false; errors = @(); value = $null }
try { Set-SmbClientConfiguration -%s %s -Force -ErrorAction Stop } catch { $res.errors += [string]$_.Exception.Message }
try { $res.value = [bool](Get-SmbClientConfiguration -ErrorAction Stop).%s; $res.ok = ($res.value -eq %s) } catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (field, b, field, b)
    else:
        script = r"""
$res = [ordered]@{ ok = $false; errors = @(); value = $null }
try { Set-SmbServerConfiguration -%s %s -Force -ErrorAction Stop } catch { $res.errors += [string]$_.Exception.Message }
try { $res.value = [bool](Get-SmbServerConfiguration -ErrorAction Stop).%s; $res.ok = ($res.value -eq %s) } catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (field, b, field, b)
    return _ps_json(script)


def _ps_mp(value: int) -> dict:
    state = {0: "Disabled", 1: "Enabled", 2: "AuditMode"}.get(int(value), "Disabled")
    return _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @(); value = $null }
try { Set-MpPreference -EnableNetworkProtection %s -ErrorAction Stop } catch { $res.errors += [string]$_.Exception.Message }
try { $res.value = [int](Get-MpPreference -ErrorAction Stop).EnableNetworkProtection; $res.ok = ($res.value -eq %d) } catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (state, int(value)))


def _ps_doh_on() -> dict:
    return _ps_json(r"""
$res = [ordered]@{ ok = $false; set = @(); test = ''; doh = @(); errors = @() }
foreach ($pair in @(@('223.5.5.5', 'https://dns.alidns.com/dns-query'), @('223.6.6.6', 'https://dns.alidns.com/dns-query'))) {
  $srv = $pair[0]; $tpl = $pair[1]
  try {
    $have = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddress -eq $srv })
    if ($have.Count -eq 0) { & netsh.exe dns add encryption server=$srv dohtemplate=$tpl autoupgrade=yes udpfallback=no 2>&1 | Out-Null }
    else { & netsh.exe dns set encryption server=$srv dohtemplate=$tpl autoupgrade=yes udpfallback=no 2>&1 | Out-Null }
  } catch { $res.errors += ('doh ' + $srv + ': ' + [string]$_.Exception.Message) }
}
try {
  $idx = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric, InterfaceMetric | Select-Object -ExpandProperty ifIndex -Unique)
} catch { $idx = @(); $res.errors += ('route: ' + [string]$_.Exception.Message) }
foreach ($i in $idx) {
  try { Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses @('223.5.5.5', '223.6.6.6') -ErrorAction Stop; $res.set += [int]$i }
  catch { $res.errors += ('dns ' + $i + ': ' + [string]$_.Exception.Message) }
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800
try {
  for ($k = 0; $k -lt 3 -and -not $res.test; $k++) {
    $a = @(Resolve-DnsName -Name www.baidu.com -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1 -ExpandProperty IPAddress)
    if ($a.Count -gt 0) { $res.test = [string]$a[0] } else { Start-Sleep -Milliseconds 500 }
  }
} catch { $res.errors += ('dns test: ' + [string]$_.Exception.Message) }
$res.doh = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddress -in @('223.5.5.5', '223.6.6.6') } | ForEach-Object { [ordered]@{ server = [string]$_.ServerAddress; auto = [bool]$_.AutoUpgrade } })
$res.ok = ($res.set.Count -gt 0) -and [bool]$res.test -and (@($res.doh | Where-Object { $_.auto }).Count -ge 2)
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 6))
""", timeout=75)


def _ps_doh_restore(plan: dict) -> dict:
    return _ps_json(r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_HARDEN_PLAN)) | ConvertFrom-Json
$res = [ordered]@{ ok = $false; restored = @(); test = ''; errors = @() }
foreach ($e in @($plan.dns)) {
  $i = [int]$e.ifIndex
  try {
    $sv = @($e.servers | Where-Object { $_ })
    if ($sv.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $sv -ErrorAction Stop }
    else { Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses -ErrorAction Stop }
    $res.restored += $i
  } catch { $res.errors += ('dns ' + $i + ': ' + [string]$_.Exception.Message) }
}
foreach ($p in @($plan.remove_doh)) {
  if ($p) { try { & netsh.exe dns delete encryption server=$p protocol=doh 2>&1 | Out-Null } catch {} }
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
for ($k = 0; $k -lt 4 -and -not $res.test; $k++) {
  try {
    $a = @(Resolve-DnsName -Name www.baidu.com -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1 -ExpandProperty IPAddress)
    if ($a.Count -gt 0) { $res.test = [string]$a[0] }
  } catch {}
  if (-not $res.test) { Start-Sleep -Milliseconds 600 }
}
$res.ok = ($res.restored.Count -gt 0)
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 6))
""", extra_env={"SF_HARDEN_PLAN": _b64(plan)}, timeout=60)


def _apply(id_: str, on: bool, orig: dict, raw: dict) -> tuple[bool, str]:
    """执行开关（on=True 加固 / on=False 取消加固）。orig 为本工具保存的原值（可能为空）。"""
    if id_ == "firewall_all":
        r = _ps_fw(on)
        return bool(r.get("ok")), ("防火墙三套配置已全部开启" if on else "防火墙三套配置已全部关闭") if r.get("ok") else ("修改失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "strict_inbound_public":
        r = _ps_set_profile("Public", "AllowInboundRules", "False" if on else "NotConfigured", 0 if on else 2)
        return bool(r.get("ok")), ("公用网络已设为「阻止所有传入连接（包括允许列表）」" if on else "公用网络已恢复为按规则放行") if r.get("ok") else ("修改失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "block_scan_ports":
        r = _ps_rule(on)
        return bool(r.get("ok")), ("已阻断入站 135/139/445/3389" if on else "已移除入站端口阻断规则") if r.get("ok") else ("修改失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "block_sharing_discovery":
        names = list((orig or {}).get("rules") or [])
        if on:
            if not names:
                r = _ps_rules_filter(False)
                return bool(r.get("ok")), ("已禁用 %d 条入站共享/发现规则" % int(r.get("done") or 0)) if r.get("ok") else ("部分失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
            r = _ps_rules_by_name(False, names)
            return bool(r.get("ok")), ("已禁用 %d 条入站共享/发现规则" % int(r.get("done") or 0)) if r.get("ok") else ("部分失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
        if not names:
            r = _ps_rules_filter(True)
            return bool(r.get("ok")), ("已重新启用 %d 条入站共享/发现规则（相当于开启局域网共享/发现）" % int(r.get("done") or 0)) if r.get("ok") else ("部分失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
        r = _ps_rules_by_name(True, names)
        return bool(r.get("ok")), ("已重新启用 %d 条入站共享/发现规则" % int(r.get("done") or 0)) if r.get("ok") else ("部分失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "rdp_off":
        ok = _w_dword(HKLM, TS_KEY, "fDenyTSConnections", 1 if on else 0)
        return ok, ("已禁用远程桌面（fDenyTSConnections=1）" if on else "已允许远程桌面（fDenyTSConnections=0）") if ok else "写入远程桌面设置失败（需要管理员权限）"
    if id_ == "smb_signing":
        r1 = _ps_smb("client", "RequireSecuritySignature", on)
        r2 = _ps_smb("server", "RequireSecuritySignature", on)
        ok = bool(r1.get("ok")) and bool(r2.get("ok"))
        return ok, ("已强制 SMB 客户端与服务端签名" if on else "已取消 SMB 强制签名") if ok else ("修改失败：" + "；".join(str(x) for x in (r1.get("errors") or []) + (r2.get("errors") or []))[:150])
    if id_ == "smb_guest_off":
        r = _ps_smb("client", "EnableInsecureGuestLogons", not on)
        return bool(r.get("ok")), ("已禁止 SMB 不安全来宾登录" if on else "已允许 SMB 来宾登录（不安全）") if r.get("ok") else ("修改失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "llmnr_off":
        if on:
            ok = _w_dword(HKLM, POLICY_DNS, "EnableMulticast", 0)
            return ok, "已禁用 LLMNR（EnableMulticast=0）" if ok else "写入 LLMNR 策略失败（需要管理员权限）"
        regs = (orig or {}).get("reg") or []
        ok = all(_reg_apply_snap(e) for e in regs) if regs else _del_val(HKLM, POLICY_DNS, "EnableMulticast")
        return bool(ok), "已恢复 LLMNR 策略为修改前状态" if ok else "恢复 LLMNR 策略失败"
    if id_ == "wpad_off":
        if on:
            ok1 = _w_dword(HKLM, POLICY_WINHTTP, "DisableWpad", 1)
            ok2 = _w_dword(HKCU, INET_SET, "AutoDetect", 0)
            ok = ok1 and ok2
            return ok, "已禁用 WPAD 自动代理发现" if ok else "写入 WPAD 设置失败（需要管理员权限）"
        regs = (orig or {}).get("reg") or []
        if regs:
            ok = all(_reg_apply_snap(e) for e in regs)
        else:
            ok = _del_val(HKLM, POLICY_WINHTTP, "DisableWpad") and _del_val(HKCU, INET_SET, "AutoDetect")
        return bool(ok), "已恢复 WPAD / 自动检测设置为修改前状态" if ok else "恢复 WPAD 设置失败"
    if id_ == "netbios_off":
        ifs = _netbt_interfaces()
        if on:
            if not ifs:
                return False, "没有找到 NetBT 网卡接口"
            ok = all(_w_dword(HKLM, NETBT_IF + "\\" + x["sub"], "NetbiosOptions", 2) for x in ifs)
            return ok, ("已禁用 %d 张网卡的 NetBIOS over TCP/IP" % len(ifs)) if ok else "写入 NetBIOS 设置失败（需要管理员权限）"
        regs = (orig or {}).get("regs") or []
        if regs:
            ok = all(_w_dword(HKLM, NETBT_IF + "\\" + e["sub"], "NetbiosOptions", int((e.get("snap") or {}).get("value") or 0)) for e in regs)
        else:
            ok = all(_w_dword(HKLM, NETBT_IF + "\\" + x["sub"], "NetbiosOptions", 0) for x in ifs)
        return bool(ok), "已恢复 NetBIOS 设置为修改前状态" if ok else "恢复 NetBIOS 设置失败"
    if id_ == "net_protection":
        if on:
            val = 1
        else:
            val = 2 if int((orig or {}).get("value") or 0) == 2 else 0
        r = _ps_mp(val)
        return bool(r.get("ok")), ("Defender 网络保护已开启（拦截模式）" if on else "Defender 网络保护已关闭") if r.get("ok") else ("修改失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:150])
    if id_ == "doh_on":
        if on:
            r = _ps_doh_on()
            if r.get("ok"):
                return True, "已启用阿里 DoH（223.5.5.5 / 223.6.6.6）；DNS 测试解析 %s 成功" % r.get("test")
            # 失败自动回滚 DNS
            cur = [{"ifIndex": int(e.get("ifIndex") or 0), "servers": list(e.get("servers") or [])} for e in (raw.get("dns") or [])]
            _ps_doh_restore({"dns": cur, "remove_doh": [s for s in ALI_DNS if not _doh_entry(raw, s)]})
            return False, "启用 DoH 失败，已自动恢复原 DNS：%s" % "；".join(str(x) for x in (r.get("errors") or []))[:160]
        # 关闭：恢复原 DNS（或恢复为自动获取）；删除本工具新增的 DoH 模板
        cur = [{"ifIndex": int(e.get("ifIndex") or 0), "servers": list(e.get("servers") or [])} for e in (raw.get("dns") or [])]
        plan = orig if (orig and orig.get("dns")) else {"dns": [{"ifIndex": e["ifIndex"], "servers": []} for e in cur], "doh_existed": {}}
        remove = [s for s in ALI_DNS if not (plan.get("doh_existed") or {}).get(s)]
        r = _ps_doh_restore({"dns": plan.get("dns") or [], "remove_doh": remove})
        return bool(r.get("ok")), ("已恢复原 DNS 设置（测试解析 %s）" % (r.get("test") or "?")) if r.get("ok") else ("恢复 DNS 失败：" + "；".join(str(x) for x in (r.get("errors") or []))[:160])
    if id_ == "tls_legacy_off":
        if on:
            ok = True
            for e in _tls_snaps():
                val = 0 if e["name"] == "Enabled" else 1
                if not _w_dword(HKLM, e["path"], e["name"], val):
                    ok = False
            return bool(ok and _tls_off_ok()), "已禁用 TLS 1.0 / 1.1（重启后生效）" if (ok and _tls_off_ok()) else "写入 TLS 设置失败（需要管理员权限）"
        regs = (orig or {}).get("reg") or []
        if regs:
            ok = all(_reg_apply_snap(e) for e in regs)
        else:
            ok = all(_del_val(HKLM, e["path"], e["name"]) for e in _tls_snaps())
        return bool(ok), "已恢复为修改前的 TLS 1.0/1.1 设置（重启后生效）" if ok else "恢复 TLS 设置失败"
    if id_ == "https_only":
        if on:
            ok = True
            for path, name, want in HTTPS_POLICY:
                if isinstance(want, str):
                    ok = _w_str(HKLM, path, name, want) and ok
                else:
                    ok = _w_dword(HKLM, path, name, int(want)) and ok
            ok = ok and _https_on_ok()
            return bool(ok), ("已下发强制 HTTPS 不降级策略（Edge + Chrome，HttpsOnlyMode=force_enabled）；重启浏览器后生效，"
                              "可在 edge://policy / chrome://policy 核对") if ok else "写入 HTTPS 策略失败（需要管理员权限）"
        regs = (orig or {}).get("reg") or []
        if regs:
            ok = all(_reg_apply_snap(e) for e in regs)
        else:
            ok = all(_del_val(HKLM, p, n) for p, n, _w in HTTPS_POLICY)
        return bool(ok), "已恢复为修改前的 HTTPS 策略（重启浏览器后生效）" if ok else "恢复 HTTPS 策略失败"
    if id_ == "hvci_on":
        ok = _w_dword(HKLM, HVCI_KEY, "Enabled", 1 if on else 0)
        return ok, ("内存完整性已设为开启（重启后生效）" if on else "内存完整性已设为关闭（重启后生效）") if ok else "写入内存完整性设置失败（需要管理员权限）"
    return False, "不支持的开关"


def _restore_item(id_: str, orig: dict, raw: dict) -> tuple[bool, str]:
    """把单个开关恢复到 orig 记录的原值（仅 restore_all 使用）。"""
    o = orig or {}
    if id_ == "firewall_all":
        profs = o.get("profiles") or {}
        if not profs:
            return True, "无原值记录"
        errs = []
        for name, en in profs.items():
            r = _ps_json(r"""
$res = [ordered]@{ ok = $false; errors = @() }
try { Set-NetFirewallProfile -Profile %s -Enabled %s -ErrorAction Stop; $res.ok = $true } catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 4))
""" % (name, "$true" if en else "$false"))
            if not r.get("ok"):
                errs += r.get("errors") or ["profile " + name]
        return not errs, "已恢复防火墙各配置原始开关" if not errs else "部分失败：" + "；".join(str(x) for x in errs)[:140]
    if id_ == "strict_inbound_public":
        v = int(o.get("allowInbound", 2))
        val = "False" if v == 0 else ("True" if v == 1 else "NotConfigured")
        r = _ps_set_profile("Public", "AllowInboundRules", val, v)
        return bool(r.get("ok")), "已恢复公用网络 AllowInboundRules=%d" % v
    if id_ == "block_scan_ports":
        r = _ps_rule(False)
        return bool(r.get("ok")), "已移除阻断规则"
    if id_ == "block_sharing_discovery":
        names = list(o.get("rules") or [])
        if not names:
            return True, "无原值记录"
        r = _ps_rules_by_name(True, names)
        return bool(r.get("ok")), "已恢复 %d 条入站共享/发现规则" % int(r.get("done") or 0)
    if id_ in ("rdp_off", "llmnr_off", "wpad_off", "tls_legacy_off", "https_only", "hvci_on"):
        regs = o.get("reg") or []
        if not regs:
            return True, "无原值记录"
        ok = all(_reg_apply_snap(e) for e in regs)
        return bool(ok), "已恢复原值" if ok else "恢复写入失败"
    if id_ == "smb_signing":
        r1 = _ps_smb("client", "RequireSecuritySignature", bool(o.get("client")))
        r2 = _ps_smb("server", "RequireSecuritySignature", bool(o.get("server")))
        ok = bool(r1.get("ok")) and bool(r2.get("ok"))
        return ok, "已恢复 SMB 签名设置" if ok else "恢复 SMB 签名设置失败"
    if id_ == "smb_guest_off":
        r = _ps_smb("client", "EnableInsecureGuestLogons", bool(o.get("client")))
        return bool(r.get("ok")), "已恢复 SMB 来宾登录设置" if r.get("ok") else "恢复失败"
    if id_ == "netbios_off":
        regs = o.get("regs") or []
        ok = all(_w_dword(HKLM, NETBT_IF + "\\" + e["sub"], "NetbiosOptions", int((e.get("snap") or {}).get("value") or 0)) for e in regs) if regs else True
        return bool(ok), "已恢复 NetBIOS 设置" if ok else "恢复 NetBIOS 设置失败"
    if id_ == "net_protection":
        r = _ps_mp(int(o.get("value") or 0))
        return bool(r.get("ok")), "已恢复 Defender 网络保护原值"
    if id_ == "doh_on":
        cur = [{"ifIndex": int(e.get("ifIndex") or 0), "servers": list(e.get("servers") or [])} for e in (raw.get("dns") or [])]
        plan = {"dns": o.get("dns") or [], "remove_doh": [s for s in ALI_DNS if not (o.get("doh_existed") or {}).get(s)]}
        if not plan["dns"]:
            plan["dns"] = [{"ifIndex": e["ifIndex"], "servers": []} for e in cur]
        r = _ps_doh_restore(plan)
        return bool(r.get("ok")), "已恢复原 DNS" if r.get("ok") else "恢复 DNS 失败"
    return True, ""


def toggle(id_: str, on: bool) -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能修改网络加固开关"}
    with _LOCK:
        raw = collect_raw()
        st = build_status(raw)
        item = next((x for x in st.get("items") or [] if x.get("id") == id_), None)
        if item is None:
            return {"ok": False, "msg": "未知的加固开关"}
        if not item.get("supported") or not item.get("known"):
            return {"ok": False, "msg": "当前系统不支持或读不到这个开关的状态"}
        if bool(item.get("on")) == bool(on):
            return {"ok": True, "msg": "已经是目标状态：" + str(item.get("state_zh") or ""), "noop": True,
                    "status": status(force=True)}
        saved = _load_saved()
        cur_entry = saved["items"].get(id_)
        is_new = cur_entry is None
        orig = (cur_entry or {}).get("orig") or _capture_orig(id_, raw)
        ok, msg = _apply(id_, bool(on), orig, raw)
        if ok:
            if is_new:
                saved["items"][id_] = {"orig": orig, "saved_at": time.time(),
                                       "saved_zh": time.strftime("%Y-%m-%d %H:%M:%S"), "on": bool(on)}
            else:
                cur_entry["on"] = bool(on)
                cur_entry["at"] = time.time()
            _save_saved(saved)
        try:
            import auditlog
            auditlog.write("harden", "medium", "网络加固开关%s：%s" % ("开启" if on else "关闭", item.get("name")),
                           str(msg)[:300])
        except Exception:
            pass
        return {"ok": bool(ok), "msg": str(msg), "id": id_, "on": bool(on), "status": _refresh()}


def enable_all() -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能批量开启网络加固开关"}
    with _LOCK:
        raw = collect_raw()
        st = build_status(raw)
        saved = _load_saved()
        results = []
        changed = False
        for it in st.get("items") or []:
            if not it.get("supported") or not it.get("known") or it.get("on"):
                continue
            id_ = it["id"]
            cur_entry = saved["items"].get(id_)
            orig = (cur_entry or {}).get("orig") or _capture_orig(id_, raw)
            ok, msg = _apply(id_, True, orig, raw)
            results.append({"id": id_, "name": it.get("name"), "ok": bool(ok), "msg": msg})
            if ok:
                if cur_entry is None:
                    saved["items"][id_] = {"orig": orig, "saved_at": time.time(),
                                           "saved_zh": time.strftime("%Y-%m-%d %H:%M:%S"), "on": True}
                else:
                    cur_entry["on"] = True
                    cur_entry["at"] = time.time()
                changed = True
            try:
                import auditlog
                auditlog.write("harden", "medium", "网络加固开关开启（批量）：%s" % it.get("name"), str(msg)[:300])
            except Exception:
                pass
        if changed:
            _save_saved(saved)
        failed = [x for x in results if not x["ok"]]
        return {"ok": not failed, "applied": len(results) - len(failed), "failed": len(failed),
                "results": results, "msg": ("已开启 %d 项" % (len(results) - len(failed))) + (
                    "；%d 项失败：%s" % (len(failed), "、".join(x["name"] or x["id"] for x in failed)) if failed else ""),
                "status": _refresh()}


def restore_all() -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能恢复原始设置"}
    with _LOCK:
        saved = _load_saved()
        if not saved.get("items"):
            return {"ok": True, "msg": "没有需要恢复的加固设置", "status": _refresh()}
        raw = collect_raw()
        results = []
        remaining = {}
        for id_, ent in list(saved["items"].items()):
            ok, msg = _restore_item(id_, ent.get("orig") or {}, raw)
            results.append({"id": id_, "ok": bool(ok), "msg": msg})
            if not ok:
                remaining[id_] = ent
        saved["items"] = remaining
        _save_saved(saved)
        failed = [x for x in results if not x["ok"]]
        try:
            import auditlog
            auditlog.write("harden", "medium", "恢复网络加固原始设置",
                           ("已恢复 %d 项" % (len(results) - len(failed))) + ("；失败 %d 项" % len(failed) if failed else ""))
        except Exception:
            pass
        return {"ok": not failed, "msg": ("已恢复 %d 项原始设置" % (len(results) - len(failed))) + (
            "；%d 项失败" % len(failed) if failed else ""), "results": results, "status": _refresh()}

