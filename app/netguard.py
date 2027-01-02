# -*- coding: utf-8 -*-
"""公共网络安全防护（2027-01-02 新增）——只做本机侧防御，不攻击、不瘫痪任何网络。

做什么：
  · 连接新网络（公共 WiFi / 换网线）时自动检查本机网络环境：
      - 网关 IP 是否对应多个 MAC / 网关 MAC 与上次该网络记录不一致（ARP 投毒 / 中间人典型特征）
      - 本机 DNS 缓存里知名公共 DNS 域名（dns.google / one.one.one.one 等）是否被解析成错误 IP
      - hosts 文件是否把知名域名指向外部地址或屏蔽
      - DNS 服务器是否指向不在常见列表里的公共地址、是否与上次该网络记录不一致
      - 系统代理 / PAC 自动配置脚本是否开启
      - WiFi 是否开放（无加密）、Windows 防火墙是否关闭
  · 发现异常 → 回调解告警（服务器弹置顶窗让用户选）：立即断网隔离 / 开防火墙并阻断常见扫描端口 /
    信任该网络 / 先不处理。30 秒不选自动断网隔离（只断本机网卡，不向网络发任何攻击流量）。
  · 边界：只读本机配置与缓存（PowerShell / 注册表 / ipconfig /displaydns / arp），不主动连接外网、
    不扫描他人主机、不做流量攻击。没有内核驱动，无法保证发现所有监听；不修改公共网络设备。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import time

import paths

CREATE_NO_WINDOW = 0x08000000

KNOWN_PUBLIC_DNS = {
    "223.5.5.5", "223.6.6.6", "114.114.114.114", "119.29.29.29", "180.76.76.76", "1.2.4.8",
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2",
}
EXPECTED_DNS_CACHE = {
    "dns.google": {"8.8.8.8", "8.8.4.4"},
    "one.one.one.one": {"1.1.1.1", "1.0.0.1"},
    "dns.quad9.net": {"9.9.9.9", "149.112.112.112"},
    "dns.alidns.com": {"223.5.5.5", "223.6.6.6"},
}
SENSITIVE_DOMAINS = (
    "microsoft.com", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com", "live.com",
    "baidu.com", "qq.com", "weixin.qq.com", "wechat.com", "google.com", "gstatic.com",
    "apple.com", "icloud.com", "aliyun.com", "alipay.com", "taobao.com", "wps.cn", "kdocs.cn",
    "deepseek.com", "github.com", "12306.cn",
)


def _norm_mac(m: str) -> str:
    return str(m or "").strip().lower().replace(":", "-")


def _is_valid_mac(m: str) -> bool:
    n = _norm_mac(m)
    return bool(re.fullmatch(r"[0-9a-f]{2}(?:-[0-9a-f]{2}){5}", n)) and n not in (
        "00-00-00-00-00-00", "ff-ff-ff-ff-ff-ff")


def _is_private_ip(s: str) -> bool:
    try:
        a = ipaddress.ip_address(str(s))
        return a.is_private or a.is_link_local or a.is_loopback
    except Exception:
        return False


def parse_hosts(text: str) -> list[tuple[str, list[str]]]:
    out = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append((parts[0], [p.lower() for p in parts[1:]]))
    return out


def check_hosts_text(text: str) -> list[dict]:
    out = []
    for ip, names in parse_hosts(text):
        for n in names:
            if not any(n == d or n.endswith("." + d) for d in SENSITIVE_DOMAINS):
                continue
            if ip in ("127.0.0.1", "0.0.0.0", "::1"):
                out.append({
                    "rule_id": "NG002", "level": "low",
                    "title": "hosts 屏蔽了知名域名",
                    "evidence": f"hosts：{n} → {ip}（可能被广告拦截/去广告工具设置，也可能被其他程序篡改）",
                    "advice": "若你没用过 hosts 去广告工具，请检查 hosts 文件是否被改。",
                })
            else:
                out.append({
                    "rule_id": "NG002", "level": "high",
                    "title": "hosts 把知名域名指向外部地址（疑似 DNS 劫持）",
                    "evidence": f"hosts：{n} → {ip}（不是本机地址；正常 hosts 不应把官网域名指向外部 IP）",
                    "advice": "不要登录网银/输入密码；恢复 hosts 文件，断网隔离并检查是哪个程序改的。",
                })
    # 同一域名多条不同映射也算异常线索（去重）
    seen, uniq = set(), []
    for f in out:
        k = (f["rule_id"], f["evidence"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq[:8]


def parse_dns_cache(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur = None
    for raw in (text or "").splitlines():
        line = raw.replace("：", ":").strip()
        if not line:
            continue
        low = line.lower()
        if ("记录名称" in line) or ("record name" in low) or low.startswith("name"):
            cur = line.split(":", 1)[1].strip().rstrip(".").lower() if ":" in line else None
            if cur and re.fullmatch(r"[a-z0-9._\-]{2,253}", cur):
                out.setdefault(cur, [])
            else:
                cur = None
            continue
        if not cur:
            continue
        if "记录类型" in line or "record type" in low or "ttl" in low:
            continue
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s*$", line)
        if m and ":" in line:
            ip = m.group(1)
            if ip not in out[cur]:
                out[cur].append(ip)
    return out


def check_dns_cache(cache: dict[str, list[str]]) -> list[dict]:
    out = []
    for dom, expected in EXPECTED_DNS_CACHE.items():
        got = cache.get(dom) or []
        if got and not (set(got) & expected):
            out.append({
                "rule_id": "NG002", "level": "high",
                "title": "本机 DNS 缓存里知名域名被解析到错误 IP（疑似 DNS 投毒）",
                "evidence": f"{dom} → {', '.join(got)}（常见官方地址：{', '.join(sorted(expected))}）",
                "advice": "不要登录账号或输入密码；立即断网隔离，换用可信网络后再清除 DNS 缓存并全盘查杀。",
            })
    return out


def evaluate(current: dict, baseline_net: dict | None, hosts_text: str = "",
             dns_cache: dict | None = None) -> dict:
    """纯函数：根据当前网络采集 + 该网络历史基线 + hosts + DNS 缓存，给出检查结论。"""
    findings: list[dict] = []
    checks: list[dict] = []

    def add(rid, lvl, title, evidence, advice=""):
        findings.append({"rule_id": rid, "level": lvl, "title": title,
                         "evidence": str(evidence)[:400], "advice": str(advice)[:300]})

    gw = str(current.get("gateway_ip") or "").strip()
    gmac = _norm_mac(current.get("gateway_mac") or "")
    gmacs = []
    for m in (current.get("gateway_macs") or [gmac]):
        nm = _norm_mac(m)
        if _is_valid_mac(nm) and nm not in gmacs:
            gmacs.append(nm)
    dns = [str(x).strip() for x in (current.get("dns") or []) if str(x).strip()]
    ipv4 = [str(x).strip() for x in (current.get("ipv4") or []) if str(x).strip()]

    # 1) ARP：同一网关 IP 多个 MAC
    if len(gmacs) > 1:
        add("NG001", "high", "同一网关 IP 对应多个 MAC（ARP 投毒 / 中间人典型特征）",
            f"网关 {gw or '?'} 的邻居表里出现 {len(gmacs)} 个 MAC：{', '.join(gmacs[:4])}",
            "立即断网隔离；同网段可能有人在冒充网关监听流量。")
    if not gmac:
        checks.append({"id": "arp", "label": "网关 MAC", "ok": False, "detail": "未取到网关 MAC（可能不是 IPv4 默认网关）"})
    else:
        checks.append({"id": "arp", "label": "网关 MAC", "ok": len(gmacs) <= 1,
                       "detail": f"{gw or '?'} → {gmac}" + ("" if len(gmacs) <= 1 else f"（发现 {len(gmacs)} 个 MAC）")})

    # 2) 与上次该网络的基线比对
    if isinstance(baseline_net, dict):
        old_mac = _norm_mac(baseline_net.get("gateway_mac") or "")
        if old_mac and gmac and _is_valid_mac(old_mac) and old_mac != gmac:
            add("NG001", "high", "网关 MAC 与上次连接该网络时不一致（疑似网关被冒充 / ARP 投毒）",
                f"网络 {current.get('ssid') or current.get('profile_name') or gw}：上次网关 MAC {old_mac}，本次 {gmac}",
                "立即断网隔离；不要在该网络输入密码或登录账号。")
        old_dns = sorted(set(str(x) for x in (baseline_net.get("dns") or []) if str(x)))
        if old_dns and sorted(set(dns)) and old_dns != sorted(set(dns)):
            add("NG002", "medium", "DNS 服务器与上次连接该网络时不一致",
                f"上次：{', '.join(old_dns)}；本次：{', '.join(sorted(set(dns)))}",
                "若只是你自己换了 DNS 可忽略；否则当心 DNS 被劫持，可断网隔离或开防火墙。")
        checks.append({"id": "baseline", "label": "历史基线比对", "ok": not (old_mac and gmac and old_mac != gmac),
                       "detail": "已与该网络上次记录比对"})
    else:
        checks.append({"id": "baseline", "label": "历史基线比对", "ok": True,
                       "detail": "该网络首次检查，已记录基线（下次连接会比对网关 MAC / DNS）"})

    # 3) DNS 服务器配置
    weird_dns = []
    for d in dns:
        if d in KNOWN_PUBLIC_DNS or d == gw:
            continue
        try:
            ipaddress.ip_address(d)
        except Exception:
            continue
        if not _is_private_ip(d):
            weird_dns.append(d)
    if weird_dns:
        add("NG002", "medium", "DNS 指向不常见的公共地址（可能被篡改）",
            "当前 DNS：" + ", ".join(dns) + "；陌生地址：" + ", ".join(weird_dns),
            "如果这不是你手动设置的 DNS，建议断网隔离或把 DNS 改回自动获取。")
    checks.append({"id": "dns", "label": "DNS 服务器", "ok": not weird_dns,
                   "detail": ", ".join(dns) if dns else "未取到"})

    # 4) hosts / DNS 缓存
    hf = check_hosts_text(hosts_text)
    findings.extend(hf)
    checks.append({"id": "hosts", "label": "hosts 文件", "ok": not any(x["level"] == "high" for x in hf),
                   "detail": "未发现知名域名被指向外部地址" if not hf else f"发现 {len(hf)} 条相关记录"})
    cf = check_dns_cache(dns_cache or {})
    findings.extend(cf)
    checks.append({"id": "dns_cache", "label": "DNS 缓存投毒检查", "ok": not cf,
                   "detail": "未发现知名公共 DNS 域名被解析到错误 IP" if not cf else f"发现 {len(cf)} 条异常"})

    # 5) 系统代理 / PAC
    proxy = current.get("proxy") or {}
    if proxy.get("enable") and proxy.get("server"):
        add("NG003", "medium", "系统代理已开启：所有 HTTP/HTTPS 流量经过代理",
            f"ProxyServer = {proxy.get('server')}",
            "如果这不是你自己开的 VPN/代理，可能有人在中间转发你的流量；建议断网隔离并关闭代理。")
    if proxy.get("pac"):
        add("NG003", "medium", "自动代理脚本（PAC）已配置",
            f"AutoConfigURL = {proxy.get('pac')}",
            "如果不是你自己设置的，可能被劫持流量；建议核对并清除。")
    checks.append({"id": "proxy", "label": "系统代理", "ok": not (proxy.get("enable") and proxy.get("server") or proxy.get("pac")),
                   "detail": ("代理 " + str(proxy.get("server") or "")) if proxy.get("enable") and proxy.get("server")
                   else ("PAC " + str(proxy.get("pac") or "")) if proxy.get("pac") else "未开启"})

    # 6) WiFi 是否开放 / 网络类别
    wifi = current.get("wifi") or {}
    auth = str(wifi.get("auth") or "")
    is_open = bool(wifi.get("ssid")) and (
        "开放" in auth or auth.strip().lower() in ("open", "none", "无") or
        ("open" in auth.lower() and "802.1x" not in auth.lower()))
    if is_open:
        add("NG004", "medium", "当前连接的是开放 WiFi（无加密）",
            f"WiFi：{wifi.get('ssid')} · 身份验证：{auth or '开放'}",
            "开放网络里同网段的人可能嗅探未加密流量；尽量别登录账号/网银，或立即断网隔离改用手机热点。")
    checks.append({"id": "wifi", "label": "WiFi 加密", "ok": not is_open,
                   "detail": (f"{wifi.get('ssid')} · {auth or '未知'}" if wifi.get("ssid") else "未连接 WiFi")})

    # 7) 防火墙
    fw = current.get("firewall") or []
    fw_off = [str(x.get("name") or "") for x in fw if isinstance(x, dict) and not x.get("enabled")]
    if fw_off:
        add("NG005", "medium", "Windows 防火墙处于关闭状态",
            "关闭的配置文件：" + ", ".join(fw_off),
            "点弹窗里的「开防火墙并继续」，或到一键体检里修复。")
    checks.append({"id": "firewall", "label": "防火墙", "ok": not fw_off,
                   "detail": "全部开启" if fw and not fw_off else ("未取到" if not fw else "关闭：" + ", ".join(fw_off))})

    lv = {f["level"] for f in findings}
    risk = "high" if ("high" in lv or "critical" in lv) else ("medium" if "medium" in lv else "ok")
    ssid = str(wifi.get("ssid") or "")
    key = (ssid + "|" + gw) if ssid else ("gw:" + gw)
    return {"risk": risk, "findings": findings, "checks": checks, "network_key": key}


_PS_COLLECT = r"""
$out = [ordered]@{
  ok = $true; errors = @(); adapters = @(); gateway_ip = ''; iface = ''; ipv4 = @(); dns = @();
  gateway_macs = @(); gateway_mac = ''; firewall = @();
  profile_name = ''; profile_category = ''
}
try {
  $r = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
         Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1)
  $ifIndex = 0
  if ($r -and $r.Count -gt 0) {
    $route = $r[0]
    $out.gateway_ip = [string]$route.NextHop
    $ifIndex = [int]$route.ifIndex
    if (-not $out.gateway_ip -or $out.gateway_ip -eq '0.0.0.0') {
      try {
        $gw = Get-NetIPConfiguration -InterfaceIndex $ifIndex -ErrorAction Stop
        if ($gw.IPv4DefaultGateway) { $out.gateway_ip = [string]$gw.IPv4DefaultGateway.NextHop }
      } catch {}
    }
  }
  if ($ifIndex -gt 0) {
    try {
      $ipc = Get-NetIPConfiguration -InterfaceIndex $ifIndex -ErrorAction Stop
      $out.iface = [string]$ipc.InterfaceAlias
      $out.ipv4 = @($ipc.IPv4Address | ForEach-Object { [string]$_.IPAddress })
    } catch { $out.errors += ('ipconfig: ' + [string]$_.Exception.Message) }
    try {
      $out.dns = @(Get-DnsClientServerAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction Stop |
                   ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
    } catch { $out.errors += ('dns: ' + [string]$_.Exception.Message) }
    try {
      $ns = @(Get-NetNeighbor -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
      $macs = @()
      foreach ($n in $ns) {
        $mac = [string]$n.LinkLayerAddress
        if ($out.gateway_ip -and [string]$n.IPAddress -eq $out.gateway_ip -and $mac -and $mac -ne '00-00-00-00-00-00') {
          $macs += $mac
        }
      }
      $out.gateway_macs = @($macs | Select-Object -Unique)
      if ($out.gateway_macs.Count -gt 0) { $out.gateway_mac = [string]$out.gateway_macs[0] }
    } catch { $out.errors += ('neighbor: ' + [string]$_.Exception.Message) }
    try {
      $cp = Get-NetConnectionProfile -InterfaceIndex $ifIndex -ErrorAction Stop | Select-Object -First 1
      if ($cp) { $out.profile_name = [string]$cp.Name; $out.profile_category = [string]$cp.NetworkCategory }
    } catch { $out.errors += ('profile: ' + [string]$_.Exception.Message) }
  }
} catch { $out.errors += ('route: ' + [string]$_.Exception.Message); $out.ok = $false }
try {
  $out.adapters = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ name=[string]$_.Name; desc=[string]$_.InterfaceDescription; status=[string]$_.Status; mac=[string]$_.MacAddress }
  })
} catch { $out.errors += ('adapters: ' + [string]$_.Exception.Message) }
try {
  $out.firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ name=[string]$_.Name; enabled=[bool]$_.Enabled }
  })
} catch { $out.errors += ('firewall: ' + [string]$_.Exception.Message) }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $out -Compress -Depth 6))
"""


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "mbcs", "gbk"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("mbcs", "replace")


def _wifi_info() -> dict:
    info = {"ssid": "", "bssid": "", "state": "", "auth": "", "cipher": "", "signal": ""}
    try:
        r = subprocess.run([paths.system_exe("netsh.exe"), "wlan", "show", "interfaces"],
                           capture_output=True, timeout=8, creationflags=CREATE_NO_WINDOW)
        text = _decode(r.stdout or b"")
    except Exception:
        return info
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        k, v = k.strip(), v.strip()
        kl = k.lower()
        if (k == "SSID" or kl == "ssid") and not info["ssid"]:
            info["ssid"] = v
        elif "bssid" in kl:
            info["bssid"] = v
        elif k in ("状态", "狀態", "State", "状态") or kl == "state":
            info["state"] = v
        elif k in ("身份验证", "驗證", "Authentication", "身份验证") or kl == "authentication":
            info["auth"] = v
        elif k in ("密码", "密碼", "Cipher", "密码"):
            info["cipher"] = v
        elif k in ("信号", "訊號", "Signal") or kl == "signal":
            info["signal"] = v
    return info


def _proxy_info() -> dict:
    out = {"enable": False, "server": "", "pac": ""}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            def gv(name):
                try:
                    v, _t = winreg.QueryValueEx(k, name)
                    return v
                except Exception:
                    return None
            out["enable"] = bool(int(gv("ProxyEnable") or 0))
            out["server"] = str(gv("ProxyServer") or "")
            out["pac"] = str(gv("AutoConfigURL") or "")
    except Exception:
        pass
    return out


def _hosts_text() -> str:
    try:
        windir = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        with open(os.path.join(windir, "System32", "drivers", "etc", "hosts"), "r",
                  encoding="utf-8", errors="replace") as f:
            return f.read(512 * 1024)
    except Exception:
        return ""


def _displaydns_text() -> str:
    try:
        r = subprocess.run([paths.system_exe("ipconfig.exe"), "/displaydns"], capture_output=True,
                           timeout=8, creationflags=CREATE_NO_WINDOW)
        return _decode(r.stdout or b"")
    except Exception:
        return ""


def collect_current(include_cache: bool = True) -> dict:
    """采集当前网络状态（只读本机配置；不发任何外网请求）。"""
    cur = {"gateway_ip": "", "gateway_mac": "", "gateway_macs": [], "dns": [], "ipv4": [],
           "iface": "", "adapters": [], "firewall": [], "profile_name": "", "profile_category": "",
           "wifi": _wifi_info(), "proxy": _proxy_info(), "ts": time.time(), "errors": []}
    try:
        import winapi
        d = winapi.run_ps_json(_PS_COLLECT, timeout=25) or {}
    except Exception as e:
        d = {"errors": ["run_ps: " + repr(e)]}
    if isinstance(d, dict):
        for k in ("gateway_ip", "gateway_mac", "iface", "profile_name", "profile_category"):
            if d.get(k) is not None:
                cur[k] = str(d.get(k) or "")
        for k in ("gateway_macs", "dns", "ipv4", "adapters", "firewall", "errors"):
            if isinstance(d.get(k), list):
                cur[k] = d.get(k)
    cur["ssid"] = str((cur.get("wifi") or {}).get("ssid") or "")
    if include_cache:
        cur["_hosts_text"] = _hosts_text()
        cur["_dns_cache"] = parse_dns_cache(_displaydns_text())
    return cur


_WIFI_SIG_CACHE = {"ts": 0.0, "val": "", "reg": ""}


def _reg_net_signature() -> str:
    """轻量签名（注册表读活动网卡 IP/网关/DNS + WiFi 名称；netsh 只在换网或每 30 秒调用一次，避免频繁起进程）。"""
    parts = []
    try:
        import winreg
        base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                    i += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def gv(name):
                            try:
                                v, _t = winreg.QueryValueEx(k, name)
                                return v
                            except Exception:
                                return None
                        ip = gv("DhcpIPAddress") or ""
                        if not ip:
                            ips = gv("IPAddress") or []
                            ip = ips[0] if isinstance(ips, list) and ips else str(ips or "")
                        ip = str(ip or "")
                        if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
                            continue
                        gw = gv("DhcpDefaultGateway") or gv("DefaultGateway") or []
                        if isinstance(gw, str):
                            gw = [gw]
                        gw = [x for x in (gw or []) if x and x != "0.0.0.0"]
                        dnsv = gv("DhcpNameServer") or gv("NameServer") or ""
                        parts.append(f"{ip}|{','.join(gw)}|{dnsv}")
                except Exception:
                    continue
    except Exception:
        pass
    reg_sig = ";".join(sorted(parts))
    now = time.time()
    try:
        if (reg_sig != _WIFI_SIG_CACHE["reg"]) or (now - float(_WIFI_SIG_CACHE["ts"]) > 30.0) or not _WIFI_SIG_CACHE["val"]:
            w = _wifi_info()
            _WIFI_SIG_CACHE["val"] = "wifi:" + str(w.get("ssid") or "") + "|" + str(w.get("bssid") or "")
            _WIFI_SIG_CACHE["ts"] = now
            _WIFI_SIG_CACHE["reg"] = reg_sig
    except Exception:
        pass
    if _WIFI_SIG_CACHE["val"]:
        parts.append(_WIFI_SIG_CACHE["val"])
    return ";".join(sorted(parts))


class NetGuard:
    def __init__(self, on_event=None, auto: bool = True, poll_interval: float = 6.0):
        self.on_event = on_event
        self.auto = bool(auto)
        self.poll_interval = max(2.0, float(poll_interval))
        self._lock = threading.RLock()
        self._started = False
        self._stop = False
        self._scanning = False
        self._scan_again = False
        self._sig = ""
        self._last = None
        self._history: list[dict] = []
        self._last_error = ""
        self._last_popup_key = ""
        self._popup_ts = 0.0
        self._thread = None
        self.baseline_path = os.path.join(paths.SECURE_DIR, "netguard_baseline.json")
        self.state_path = os.path.join(paths.DATA_DIR, "netguard_isolation.json")
        self.status_path = os.path.join(paths.DATA_DIR, "netguard_status.json")
        self._load_status()

    # ------------------------------------------------ 持久化
    def _load_json(self, path, default):
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, type(default)) else default
        except Exception:
            return default

    def _save_json(self, path, obj) -> bool:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False, indent=1)
            os.replace(tmp, path)
            return True
        except Exception:
            return False

    def _load_status(self):
        try:
            d = self._load_json(self.status_path, {})
            if isinstance(d, dict):
                if isinstance(d.get("last"), dict):
                    self._last = d["last"]
                if isinstance(d.get("history"), list):
                    self._history = d["history"][:20]
                self._sig = str(d.get("sig") or "")
                self._last_popup_key = str(d.get("last_popup_key") or "")
        except Exception:
            pass

    def _save_status(self):
        with self._lock:
            self._save_json(self.status_path, {
                "last": self._last, "history": self._history[:20], "sig": self._sig,
                "last_popup_key": self._last_popup_key, "saved_at": time.time()})

    # ------------------------------------------------ 基线
    def _baseline(self) -> dict:
        d = self._load_json(self.baseline_path, {})
        if not isinstance(d.get("nets"), dict):
            d["nets"] = {}
        return d

    def trust_current(self) -> dict:
        """把当前网络（网关 MAC / DNS）记为可信基线。"""
        with self._lock:
            cur = self._last or {}
            key = str(cur.get("network_key") or "")
            if not key:
                return {"ok": False, "msg": "还没有检查结果，请先点「立即检查」"}
            b = self._baseline()
            b["nets"][key] = {
                "gateway_ip": cur.get("gateway_ip") or "", "gateway_mac": cur.get("gateway_mac") or "",
                "gateway_macs": cur.get("gateway_macs") or [], "dns": cur.get("dns") or [],
                "ssid": cur.get("ssid") or "", "trusted_at": time.time(),
                "trusted_at_zh": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            ok = self._save_json(self.baseline_path, b)
            if ok and isinstance(self._last, dict):
                self._last["trusted"] = True
                self._save_status()
            self._last_popup_key = ""
            return {"ok": ok, "msg": "已把当前网络记为可信基线（下次连接会拿它比对网关 MAC 与 DNS）" if ok
                    else "写入基线失败（权限不足？）"}

    # ------------------------------------------------ 扫描
    def scan_now(self, reason: str = "manual") -> dict:
        try:
            cur = collect_current(include_cache=True)
            hosts_text = str(cur.pop("_hosts_text", "") or "")
            dns_cache = cur.pop("_dns_cache", {}) or {}
            hosts_text_ok = bool(hosts_text)
            b = self._baseline()
            key_pre = ((cur.get("wifi") or {}).get("ssid") or "") + "|" + str(cur.get("gateway_ip") or "")
            if not (cur.get("wifi") or {}).get("ssid"):
                key_pre = "gw:" + str(cur.get("gateway_ip") or "")
            base_net = (b.get("nets") or {}).get(key_pre)
            ev = evaluate(cur, base_net, hosts_text, dns_cache)
            now = time.time()
            last = {
                "ts": now, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": reason,
                "risk": ev["risk"], "findings": ev["findings"], "checks": ev["checks"],
                "network_key": ev["network_key"], "ssid": (cur.get("wifi") or {}).get("ssid") or "",
                "wifi": cur.get("wifi") or {}, "gateway_ip": cur.get("gateway_ip") or "",
                "gateway_mac": cur.get("gateway_mac") or "", "gateway_macs": cur.get("gateway_macs") or [],
                "dns": cur.get("dns") or [], "ipv4": cur.get("ipv4") or [], "iface": cur.get("iface") or "",
                "adapters": cur.get("adapters") or [], "firewall": cur.get("firewall") or [],
                "profile_name": cur.get("profile_name") or "",
                "profile_category": cur.get("profile_category") or "", "proxy": cur.get("proxy") or {},
                "errors": cur.get("errors") or [], "hosts_checked": hosts_text_ok,
                "trusted": bool(base_net),
            }
            with self._lock:
                self._last = last
                self._history.insert(0, {
                    "time": last["time"], "ts": now, "reason": reason, "risk": ev["risk"],
                    "ssid": last["ssid"], "gateway_ip": last["gateway_ip"],
                    "findings": [{"rule_id": f["rule_id"], "level": f["level"], "title": f["title"],
                                  "evidence": f["evidence"]} for f in ev["findings"][:8]],
                })
                del self._history[20:]
            # 首次见到该网络：写入基线（不告警），供下次比对
            if not base_net and (last["gateway_ip"] or last["ssid"]):
                b = self._baseline()
                b["nets"][ev["network_key"]] = {
                    "gateway_ip": last["gateway_ip"], "gateway_mac": last["gateway_mac"],
                    "gateway_macs": last["gateway_macs"], "dns": last["dns"], "ssid": last["ssid"],
                    "first_seen": now, "first_seen_zh": last["time"],
                }
                self._save_json(self.baseline_path, b)
            self._save_status()
            self._last_error = ""
            # 异常弹窗（每次异常组合只弹一次；同一网络 10 分钟内不重复弹）
            high = ev["risk"] in ("high", "medium") and ev["findings"]
            pkey = ev["network_key"] + "|" + ev["risk"] + "|" + ",".join(
                sorted({f["rule_id"] + ":" + f["level"] for f in ev["findings"]}))
            with self._lock:
                can_pop = bool(high) and (pkey != self._last_popup_key or now - self._popup_ts > 600)
                if can_pop:
                    self._last_popup_key = pkey
                    self._popup_ts = now
            if can_pop and callable(self.on_event):
                try:
                    self.on_event("anomaly", dict(last))
                except Exception:
                    pass
            return last
        except Exception as e:
            self._last_error = f"{type(e).__name__}: {e}"[:200]
            return {"risk": "ok", "findings": [], "checks": [], "error": self._last_error}

    def scan_async(self, reason: str = "manual"):
        with self._lock:
            if self._scanning:
                self._scan_again = True
                return
            self._scanning = True

        def _work():
            try:
                self.scan_now(reason)
            finally:
                again = False
                with self._lock:
                    self._scanning = False
                    if self._scan_again:
                        self._scan_again = False
                        again = True
                if again:
                    self.scan_async("queued")

        threading.Thread(target=_work, daemon=True, name="netguard-scan").start()

    # ------------------------------------------------ 后台网络变化监测
    def start(self):
        with self._lock:
            if self._started:
                return
            self._started = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="netguard-watch")
        self._thread.start()

    def stop(self):
        self._stop = True

    def _loop(self):
        first = True
        while not self._stop:
            try:
                sig = _reg_net_signature()
                changed = bool(sig) and sig != self._sig
                if changed:
                    old = self._sig
                    self._sig = sig
                    if self.auto and (not first or old):
                        self.scan_async("network_changed")
                    elif first and self._last is None and self.auto:
                        self.scan_async("startup")
                elif first and self._last is None and self.auto:
                    self.scan_async("startup")
                first = False
            except Exception as e:
                self._last_error = f"watch: {type(e).__name__}: {e}"[:200]
            time.sleep(self.poll_interval)

    # ------------------------------------------------ 处置动作（只断本机 / 只加本机防火墙）
    def _run_ps(self, script: str, timeout: int = 45):
        try:
            import winapi
            return winapi.run_ps_json(script, timeout=timeout)
        except Exception as e:
            self._last_error = f"ps: {e!r}"[:200]
            return None

    def isolation_state(self) -> dict:
        d = self._load_json(self.state_path, {})
        return d if isinstance(d, dict) else {}

    def disconnect_now(self, reason: str = "") -> dict:
        """立即断开本机所有处于启用状态的网络适配器（不攻击任何网络设备；可随时恢复）。"""
        try:
            import winapi
            if not winapi.is_admin():
                return {"ok": False, "msg": "需要管理员权限才能自动断开网卡；请手动关闭 WiFi 或拔掉网线"}
        except Exception:
            pass
        script = r"""
$names = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -or $_.Status -eq 'Disconnected' -or $_.Status -eq 'Degraded' } | ForEach-Object { [string]$_.Name })
$res = [ordered]@{ disabled = @(); failed = @(); planned = $names; errors = @() }
foreach ($n in $names) {
  try {
    Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction Stop
    $res.disabled += [string]$n
  } catch {
    $res.failed += [pscustomobject]@{ name = [string]$n; error = [string]$_.Exception.Message }
  }
}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 5))
"""
        r = self._run_ps(script, timeout=45) or {}
        dis = [str(x) for x in (r.get("disabled") or []) if x]
        fail = r.get("failed") or []
        planned = [str(x) for x in (r.get("planned") or []) if x]
        ok = bool(dis) and not fail
        st = {"active": bool(dis), "adapters": dis, "ts": time.time(),
              "time": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": str(reason or "")[:200],
              "failed": fail}
        self._save_json(self.state_path, st)
        try:
            import auditlog
            auditlog.write("netguard", "high", "公共网络防护：断网隔离",
                           f"已断开网卡：{', '.join(dis) or '无'}；失败 {len(fail)}；原因：{reason}"[:400])
        except Exception:
            pass
        if dis:
            return {"ok": True, "msg": "已断开本机网卡：" + "、".join(dis) + "（随时可在网络监控页点「恢复网络」重新启用）",
                    "disabled": dis, "failed": fail}
        msg = "没有可断开的网络适配器" if not fail else "断开失败：" + "；".join(
            f"{x.get('name')}: {x.get('error')}" for x in fail if isinstance(x, dict))[:180]
        return {"ok": False, "msg": msg, "disabled": [], "failed": fail}

    def restore_network(self) -> dict:
        st = self.isolation_state()
        names = [str(x) for x in (st.get("adapters") or []) if x]
        if not names:
            return {"ok": False, "msg": "当前没有通过本工具断开的网卡需要恢复"}
        try:
            import winapi
            if not winapi.is_admin():
                return {"ok": False, "msg": "需要管理员权限才能重新启用网卡（可在系统设置里手动启用）"}
        except Exception:
            pass
        import base64
        plan = base64.b64encode(json.dumps({"names": names}).encode("utf-8")).decode("ascii")
        script = r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_NG_PLAN)) | ConvertFrom-Json
$res = [ordered]@{ enabled = @(); failed = @(); errors = @() }
foreach ($n in @($plan.names)) {
  try {
    Enable-NetAdapter -Name ([string]$n) -Confirm:$false -ErrorAction Stop
    $res.enabled += [string]$n
  } catch { $res.failed += [pscustomobject]@{ name = [string]$n; error = [string]$_.Exception.Message } }
}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 5))
"""
        try:
            import winapi
            out = winapi.run_ps(script, timeout=45, extra_env={"SF_NG_PLAN": plan}) or ""
        except Exception as e:
            return {"ok": False, "msg": f"恢复脚本执行失败：{e!r}"[:160]}
        r = {}
        for line in reversed(out.splitlines()):
            if line.strip().startswith("##RES "):
                try:
                    r = json.loads(line.strip()[6:])
                except Exception:
                    pass
                break
        en = [str(x) for x in (r.get("enabled") or []) if x]
        fail = r.get("failed") or []
        if en:
            st["active"] = False
            st["restored_at"] = time.time()
            st["restored_zh"] = time.strftime("%Y-%m-%d %H:%M:%S")
            st["adapters"] = [x for x in names if x not in en]
            self._save_json(self.state_path, st)
            try:
                import auditlog
                auditlog.write("netguard", "medium", "公共网络防护：恢复网络",
                               f"已重新启用网卡：{', '.join(en)}"[:300])
            except Exception:
                pass
            return {"ok": True, "msg": "已重新启用网卡：" + "、".join(en), "enabled": en, "failed": fail}
        return {"ok": False, "msg": "恢复失败：" + "；".join(
            f"{x.get('name')}: {x.get('error')}" for x in fail if isinstance(x, dict))[:180], "failed": fail}

    def harden_firewall(self) -> dict:
        """开启所有防火墙配置文件 + 阻断入站常见扫描/横向端口 + 禁用入站文件共享/网络发现规则。"""
        try:
            import winapi
            if not winapi.is_admin():
                return {"ok": False, "msg": "需要管理员权限才能改防火墙规则"}
        except Exception:
            pass
        script = r"""
$res = [ordered]@{ ok = $false; profiles = @(); block_rule = ''; disabled_rules = 0; errors = @() }
try {
  foreach ($p in @('Domain', 'Private', 'Public')) {
    try {
      Set-NetFirewallProfile -Profile $p -Enabled True -ErrorAction Stop
      $cur = Get-NetFirewallProfile -Profile $p -ErrorAction Stop
      $res.profiles += [pscustomobject]@{ name = [string]$p; enabled = [bool]$cur.Enabled }
    } catch { $res.errors += ('profile ' + $p + ': ' + [string]$_.Exception.Message) }
  }
  try {
    Remove-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'SilverFoxNetGuard-BlockScanPorts' -Direction Inbound -Protocol TCP `
      -LocalPort 135,139,445,3389 -Action Block -Profile Any -ErrorAction Stop | Out-Null
    $res.block_rule = 'SilverFoxNetGuard-BlockScanPorts'
  } catch { $res.errors += ('block rule: ' + [string]$_.Exception.Message) }
  try {
    $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object {
      $_.Group -match ',-28502|,-28672|,-32752|,-36851|File and Printer Sharing|Network Discovery' -or
      $_.DisplayName -match '文件和打印机共享|网络发现|File and Printer Sharing|Network Discovery'
    })
    foreach ($r in $rules) {
      try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; $res.disabled_rules += 1 } catch {}
    }
  } catch { $res.errors += ('sharing rules: ' + [string]$_.Exception.Message) }
  $on = @($res.profiles | Where-Object { $_.enabled }).Count
  $res.ok = ($on -ge 1)
} catch { $res.errors += [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 5))
"""
        r = self._run_ps(script, timeout=45) or {}
        ok = bool(r.get("ok"))
        profs = r.get("profiles") or []
        dis = int(r.get("disabled_rules") or 0)
        msg = ("已开启防火墙（%s）；已阻断入站端口 135/139/445/3389；已禁用 %d 条入站文件共享/网络发现规则" % (
            "、".join(f"{p.get('name')}:{'开' if p.get('enabled') else '关'}" for p in profs if isinstance(p, dict)) or "?",
            dis)) if ok else ("开启防火墙失败：" + "；".join(str(x) for x in (r.get("errors") or [])[:3])[:180])
        try:
            import auditlog
            auditlog.write("netguard", "medium", "公共网络防护：防火墙加固", msg[:300])
        except Exception:
            pass
        return {"ok": ok, "msg": msg, "profiles": profs, "block_rule": r.get("block_rule") or "",
                "disabled_rules": dis, "errors": r.get("errors") or []}

    def status(self) -> dict:
        with self._lock:
            iso = self.isolation_state()
            return {
                "enabled": True, "auto": self.auto, "last": self._last, "history": self._history[:12],
                "scanning": self._scanning, "last_error": self._last_error,
                "isolating": {"active": bool(iso.get("active")), "adapters": iso.get("adapters") or [],
                              "time": iso.get("time") or "", "reason": iso.get("reason") or ""},
                "baseline_nets": len((self._baseline().get("nets") or {})),
            }
