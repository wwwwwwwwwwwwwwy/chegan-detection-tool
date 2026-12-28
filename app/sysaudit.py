# -*- coding: utf-8 -*-
"""免费增强 3：一键安全体检 + 安全项修复（仅修复白名单内、低风险项）。

检查：Defender 关键开关/ASR、SmartScreen、防火墙、远程桌面、445 监听、UAC、
Office 宏、WSH、HVCI/VBS、安全启动、最近补丁时间、Defender 排除项数量。
修复（需管理员 + 用户点击）：smartscreen_on / firewall_on / rdp_off / office_macro / wsh_off；
Defender 强制开启由 server 调用 defguard_enforce_now() 复用现有逻辑。
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import socket
import subprocess
import threading
import time
import winreg

import paths

CREATE_NO_WINDOW = 0x08000000
_UNDO_LOCK = threading.Lock()
_UNDO_LIMIT = 20
_HIVE_BY_NAME = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
_HIVE_NAME = {winreg.HKEY_LOCAL_MACHINE: "HKLM", winreg.HKEY_CURRENT_USER: "HKCU"}


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _r_str(root, path: str, name: str, default=None):
    try:
        with winreg.OpenKey(root, path) as k:
            v, _t = winreg.QueryValueEx(k, name)
            return v
    except Exception:
        return default


def _r_dword(root, path: str, name: str, default=None):
    v = _r_str(root, path, name, None)
    try:
        return int(v)
    except Exception:
        return default


def _w_str(root, path: str, name: str, value: str) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))
        return True
    except Exception:
        return False


def _w_dword(root, path: str, name: str, value: int) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))
        return True
    except Exception:
        return False


def _firewall_profiles() -> list[bool] | None:
    ps = ("$o=New-Object -ComObject HNetCfg.FwPolicy2; "
          "Write-Output (([bool]$o.FirewallEnabled(1)).ToString() + ',' + "
          "([bool]$o.FirewallEnabled(2)).ToString() + ',' + ([bool]$o.FirewallEnabled(4)).ToString())")
    try:
        r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        txt = (r.stdout or b"").decode("mbcs", "replace").strip().splitlines()[-1]
        vals = [x.strip().lower() == "true" for x in txt.split(",")]
        if len(vals) == 3:
            return vals
    except Exception:
        pass
    return None


def _port_listening(port: int) -> bool:
    try:
        import psutil
        for c in psutil.net_connections(kind="tcp"):
            try:
                if c.status == psutil.CONN_LISTEN and int(c.lport) == port:
                    return True
            except Exception:
                continue
    except Exception:
        try:
            s = socket.socket()
            s.settimeout(0.2)
            return s.connect_ex(("127.0.0.1", port)) == 0
        except Exception:
            return False
        finally:
            try:
                s.close()
            except Exception:
                pass
    return False


def _items_defender(dg: dict | None) -> list[dict]:
    if not dg:
        return [{"id": "defender", "name": "Microsoft Defender 防护",
                 "status": "unknown", "detail": "尚未取得 Defender 守护状态（打开设置里的 Defender 守护或等待 20 秒复查）"}]
    if not dg.get("admin") and dg.get("checked_at") in (0, 0.0, None):
        return [{"id": "defender", "name": "Microsoft Defender 防护", "status": "info",
                 "detail": "当前非管理员运行，无法读取/强制 Defender 状态"}]
    ok = bool(dg.get("ok"))
    items = []
    st = "ok" if ok else "risk"
    detail = str(dg.get("status") or "")
    if dg.get("admin") or ok:
        detail = (f"实时保护={'开' if dg.get('realtime') else '关'} · 行为监控={'开' if dg.get('behavior') else '关'}"
                  f" · IOAV={'开' if dg.get('ioav') else '关'} · 篡改防护={'开' if dg.get('tamper') else '关'}"
                  f" · ASR {dg.get('asr_count', 0)}/{dg.get('asr_total', 12)}")
    items.append({"id": "defender", "name": "Microsoft Defender 防护", "status": st, "detail": detail,
                  "fix_id": "defender_enforce" if not ok else ""})
    if dg.get("admin") or dg.get("asr_total"):
        bad_asr = list(dg.get("asr_missing") or [])
        if bad_asr:
            items.append({"id": "defender_asr", "name": "Defender ASR 内核规则", "status": "risk",
                          "detail": f"有 {len(bad_asr)} 条未处于阻断状态：{', '.join(bad_asr[:4])}",
                          "fix_id": "defender_enforce"})
        ex = int(dg.get("exclusions") or 0)
        if ex > 0:
            exl = dg.get("exclusion_list") or []
            if isinstance(exl, str):
                exl = [exl]
            exl = [str(x)[:300] for x in exl if x][:20]
            _item = {"id": "defender_exclusions", "name": "Defender 排除项", "status": "warn",
                     "detail": f"存在 {ex} 个排除项；若非本人配置，可能被用来绕过 Defender"}
            if exl:
                _item["extra"] = exl
            items.append(_item)
    return items


def _items_system() -> list[dict]:
    items = []
    # SmartScreen
    paths = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"]
    vals = [_r_str(winreg.HKEY_LOCAL_MACHINE, paths[0], "SmartScreenEnabled", None),
            _r_str(winreg.HKEY_CURRENT_USER, paths[0], "SmartScreenEnabled", None)]
    cur = next((str(v) for v in vals if v is not None), None)
    if cur is None:
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "info",
                      "detail": "未显式配置（Windows 默认开启）；可一键设为 Warn 确保开启",
                      "fix_id": "smartscreen_on"})
    elif cur.strip().lower() in ("off", "0", "false"):
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "warn",
                      "detail": f"当前为 {cur!r}，建议开启", "fix_id": "smartscreen_on"})
    else:
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "ok",
                      "detail": f"当前值：{cur}"})
    # Firewall
    fw = _firewall_profiles()
    if fw is None:
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "unknown",
                      "detail": "读取失败（需要管理员或系统接口不可用）"})
    elif all(fw):
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "ok",
                      "detail": "域/专用/公用 三个配置文件均已启用"})
    else:
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "risk",
                      "detail": f"配置文件状态（域/专用/公用）：{fw}", "fix_id": "firewall_on"})
    # RDP
    rdp = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                   "fDenyTSConnections", 1)
    if int(rdp or 0) == 0:
        items.append({"id": "rdp", "name": "远程桌面（RDP）", "status": "warn",
                      "detail": "fDenyTSConnections=0，允许远程桌面连接；不需要时建议关闭",
                      "fix_id": "rdp_off"})
    else:
        items.append({"id": "rdp", "name": "远程桌面（RDP）", "status": "ok",
                      "detail": "远程桌面未开启（fDenyTSConnections=1）"})
    # 445
    if _port_listening(445):
        items.append({"id": "smb445", "name": "SMB 445 端口", "status": "warn",
                      "detail": "本机 445 正在监听（局域网共享/打印可能使用；非必要可关闭 SMB 服务）"})
    else:
        items.append({"id": "smb445", "name": "SMB 445 端口", "status": "ok", "detail": "未监听 445"})
    # UAC
    uac = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                   "EnableLUA", 1)
    if int(uac or 0) == 0:
        items.append({"id": "uac", "name": "用户账户控制（UAC）", "status": "risk",
                      "detail": "EnableLUA=0，UAC 被关闭；会显著降低提权门槛（需重启生效，未自动修改）"})
    else:
        items.append({"id": "uac", "name": "用户账户控制（UAC）", "status": "ok", "detail": "UAC 已启用"})
    # Office macros
    macro_bad = []
    macro_ver = []
    for app in ("Word", "Excel", "PowerPoint"):
        sec = r"Software\Microsoft\Office\16.0\%s\Security" % app
        v = _r_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", None)
        if v is not None:
            macro_ver.append(f"{app}:VBAWarnings={v}")
            if v == 1:
                macro_bad.append(app)
    if macro_bad:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "warn",
                      "detail": f"{'/'.join(macro_bad)} 允许所有宏（VBAWarnings=1）",
                      "fix_id": "office_macro"})
    elif macro_ver:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "ok",
                      "detail": "；".join(macro_ver)})
    else:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "ok",
                      "detail": "未发现“启用所有宏”配置（默认阻止/提示）"})
    # WSH
    wsh = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", 1)
    if wsh == 0:
        items.append({"id": "wsh", "name": "Windows Script Host (.js/.vbs)", "status": "ok",
                      "detail": "WSH 已禁用"})
    else:
        items.append({"id": "wsh", "name": "Windows Script Host (.js/.vbs)", "status": "info",
                      "detail": "WSH 处于启用状态（银狐常借 .js/.vbs 投递；禁用可降低风险但可能影响部分登录脚本）",
                      "fix_id": "wsh_off"})
    # AutoPlay（U 盘/光盘自动运行；银狐常借 U 盘投递）
    ap = _r_dword(winreg.HKEY_CURRENT_USER,
                  r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
                  "DisableAutoplay", 0)
    if int(ap or 0) == 1:
        items.append({"id": "autoplay", "name": "自动播放（U 盘 / 光盘）", "status": "ok",
                      "detail": "自动播放已关闭（DisableAutoplay=1）"})
    else:
        items.append({"id": "autoplay", "name": "自动播放（U 盘 / 光盘）", "status": "warn",
                      "detail": "自动播放未禁用，插入 U 盘或光盘时可能自动运行其中内容；建议关闭",
                      "fix_id": "autoplay_off"})
    # SMBv1（老漏洞协议；银狐/蠕虫横向常用）
    smb1 = _r_dword(winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0)
    if int(smb1 or 0) == 1:
        items.append({"id": "smb1", "name": "SMBv1 老协议", "status": "warn",
                      "detail": "SMB1=1，服务端仍允许老 SMBv1 协议；建议关闭（重启后生效）",
                      "fix_id": "smb1_off"})
    else:
        items.append({"id": "smb1", "name": "SMBv1 老协议", "status": "ok",
                      "detail": "SMBv1 服务端协议未启用"})
    # LSA 保护（RunAsPPL；1/2 都算启用）
    ppl = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 0)
    if int(ppl or 0) in (1, 2):
        items.append({"id": "lsa_ppl", "name": "LSA 凭据保护（RunAsPPL）", "status": "ok",
                      "detail": "已启用（RunAsPPL=%d）" % int(ppl or 0)})
    else:
        items.append({"id": "lsa_ppl", "name": "LSA 凭据保护（RunAsPPL）", "status": "info",
                      "detail": "未启用 LSA 保护；可防止部分凭据窃取，但需改注册表并重启（未自动修改）"})
    # 易受攻击驱动阻止列表（BYOVD 防护；Win11 默认开启）
    vdb = _r_dword(winreg.HKEY_LOCAL_MACHINE,
                   r"SYSTEM\CurrentControlSet\Control\CI\Config",
                   "VulnerableDriverBlocklistEnable", None)
    if vdb == 1:
        items.append({"id": "driver_blocklist", "name": "易受攻击驱动阻止列表", "status": "ok",
                      "detail": "已启用（Windows 自带 BYOVD 防护）"})
    elif vdb == 0:
        items.append({"id": "driver_blocklist", "name": "易受攻击驱动阻止列表", "status": "warn",
                      "detail": "被关闭：银狐等会借有漏洞的合法驱动绕过检测，建议开启（重启后生效）",
                      "fix_id": "driver_blocklist_on"})
    else:
        items.append({"id": "driver_blocklist", "name": "易受攻击驱动阻止列表", "status": "info",
                      "detail": "未显式配置（Windows 11 默认启用；由系统策略管理）"})
    # HVCI / VBS / Secure Boot
    hvci = _r_dword(winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                    "Enabled", 0)
    if hvci == 1:
        items.append({"id": "hvci", "name": "HVCI / 内存完整性", "status": "ok", "detail": "已启用"})
    else:
        items.append({"id": "hvci", "name": "HVCI / 内存完整性", "status": "info",
                      "detail": "未检测到 HVCI 开启（取决于硬件/BIOS；开启需重启，未自动修改）"})
    sb = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                  "UEFISecureBootEnabled", None)
    if sb == 1:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "ok", "detail": "已启用"})
    elif sb == 0:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "warn",
                      "detail": "未启用（需进入 UEFI 开启，未自动修改）"})
    else:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "unknown",
                      "detail": "未读到 SecureBoot 状态（可能为传统 BIOS 或权限不足）"})
    # Windows Update：先读注册表 LastSuccessTime；Win11 上常见为空，回退到已安装补丁最新日期（Get-HotFix，6 小时缓存）
    lu = _r_str(winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
                "LastSuccessTime", None)
    if lu:
        try:
            ts = time.mktime(time.strptime(str(lu)[:19], "%Y-%m-%d %H:%M:%S"))
            days = max(0, int((time.time() - ts) // 86400))
            if days > 60:
                items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "warn",
                              "detail": f"上次成功安装约 {days} 天前（{str(lu)[:10]}），建议检查更新"})
            else:
                items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "ok",
                              "detail": f"{lu}（约 {days} 天前）"})
        except Exception:
            items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "info", "detail": str(lu)})
    else:
        hf = _latest_hotfix_ps()
        day = kb = ""
        if hf and "|" in hf:
            kb, day = hf.split("|", 1)
        if day:
            try:
                ts = time.mktime(time.strptime(day[:10], "%Y-%m-%d"))
                days = max(0, int((time.time() - ts) // 86400))
                src = "来源：已安装补丁 Get-HotFix；注册表无 Windows Update 记录"
                if days > 60:
                    items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "warn",
                                  "detail": f"最近补丁 {kb} 安装于 {day[:10]}（约 {days} 天前），建议检查更新（{src}）"})
                else:
                    items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "ok",
                                  "detail": f"最近补丁 {kb} 安装于 {day[:10]}（约 {days} 天前；{src}）"})
            except Exception:
                items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "unknown",
                              "detail": "未读到 Windows Update 成功安装时间（注册表无记录，补丁日期解析失败）"})
        else:
            items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "unknown",
                          "detail": "未读到 Windows Update 成功安装时间（注册表无记录，Get-HotFix 不可用）"})
    return items


_HOTFIX_CACHE = {"ts": 0.0, "text": ""}
_HOTFIX_TTL = 6 * 3600.0


def _latest_hotfix_ps() -> str:
    """Get-HotFix 最新安装补丁（'KBxxxx|YYYY-MM-DD'）；6 小时内存缓存，经 winapi.run_ps 调用（登记自家子进程）。"""
    now = time.time()
    if _HOTFIX_CACHE["ts"] and (now - float(_HOTFIX_CACHE["ts"])) < _HOTFIX_TTL:
        return str(_HOTFIX_CACHE.get("text") or "")
    txt = ""
    try:
        import winapi
        ps = ("Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | "
              "Sort-Object InstalledOn -Descending | Select-Object -First 1 | "
              "ForEach-Object { $_.HotFixID + '|' + $_.InstalledOn.ToString('yyyy-MM-dd') }")
        out = winapi.run_ps(ps, timeout=25) or ""
        for line in str(out).splitlines():
            line = line.strip()
            if "|" in line and len(line) < 60:
                txt = line
                break
    except Exception:
        txt = ""
    _HOTFIX_CACHE["ts"] = now
    _HOTFIX_CACHE["text"] = txt
    return txt


def audit(dg: dict | None = None) -> dict:
    """执行只读体检；dg 为 server 的 defguard_state 字典（可缺省）。"""
    items = []
    try:
        items.extend(_items_defender(dg))
    except Exception as e:
        items.append({"id": "defender", "name": "Microsoft Defender 防护", "status": "unknown",
                      "detail": f"检查异常：{type(e).__name__}"})
    try:
        items.extend(_items_system())
    except Exception as e:
        items.append({"id": "system", "name": "系统安全项", "status": "unknown",
                      "detail": f"检查异常：{type(e).__name__}: {str(e)[:100]}"})
    counts = {"ok": 0, "warn": 0, "risk": 0, "info": 0, "unknown": 0}
    for it in items:
        counts[it.get("status", "unknown")] = counts.get(it.get("status", "unknown"), 0) + 1
    return {"ok": True, "checked_at": time.time(), "checked_at_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            "admin": _is_admin(), "counts": counts, "items": items,
            "fixable": [it["id"] for it in items if it.get("fix_id")]}


_CARD_CSS = """
*{box-sizing:border-box}body{margin:0;background:#eff2f7;color:#101828;font:14px/1.65 "Segoe UI","PingFang SC","Microsoft YaHei UI",sans-serif}
.wrap{max-width:860px;margin:0 auto;padding:28px 20px 36px}
.card{background:#fff;border:1px solid rgba(16,24,40,.08);border-radius:16px;padding:24px 26px;box-shadow:0 1px 2px rgba(16,24,40,.04)}
.head{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.score{width:92px;height:92px;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;border:6px solid #d0d5dd;flex:none}
.score b{font-size:30px;line-height:1;font-variant-numeric:tabular-nums}.score span{font-size:11px;color:#667085;margin-top:3px}
.good .score{border-color:#24a35a}.mid .score{border-color:#d97706}.bad .score{border-color:#cf2e2e}
.good h1{color:#188748}.mid h1{color:#a15c00}.bad h1{color:#cf2e2e}
h1{margin:0 0 4px;font-size:22px;letter-spacing:-.02em}
.sub{margin:0;color:#475467;font-size:13px}
.meta{margin-top:10px;color:#667085;font-size:12px}
.counts{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0 4px}
.c{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;border-radius:999px;background:#f4f6fa;font-size:12px;font-weight:600;color:#344054}
.c i{width:7px;height:7px;border-radius:50%;background:#98a2b3}
.c.ok i{background:#24a35a}.c.warn i{background:#d97706}.c.risk i{background:#cf2e2e}.c.info i{background:#0b63e5}
hr{border:none;border-top:1px solid rgba(16,24,40,.08);margin:20px 0}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:8px 10px;background:#f8fafc;color:#667085;font-size:11.5px;font-weight:600;border-bottom:1px solid rgba(16,24,40,.10)}
td{padding:10px;border-bottom:1px solid rgba(16,24,40,.06);vertical-align:top}
td.n{font-weight:600;white-space:nowrap}td.d{color:#475467}td.w{color:#667085;font-size:12px}
.st{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11.5px;font-weight:600;margin-left:6px}
.st.ok{background:rgba(24,135,72,.10);color:#188748}.st.warn{background:rgba(176,88,0,.10);color:#a15c00}
.st.risk{background:rgba(207,46,46,.10);color:#cf2e2e}.st.info{background:rgba(11,99,229,.08);color:#0b63e5}
.st.unknown{background:rgba(16,24,40,.06);color:#475467}
.fix{display:inline-block;margin-left:6px;padding:1px 7px;border-radius:6px;font-size:11px;font-weight:600;background:rgba(11,99,229,.08);color:#0b63e5}
.foot{margin-top:16px;color:#667085;font-size:12px;line-height:1.7}
@media print{body{background:#fff}.card{border:none;box-shadow:none;padding:0}}
"""


def _score_of(counts: dict) -> int:
    c = counts or {}
    s = 100 - int(c.get("risk") or 0) * 10 - int(c.get("warn") or 0) * 4 - int(c.get("info") or 0) * 1
    return max(0, min(100, s))


def build_card_html(res: dict, version: str = "") -> str:
    """把一次体检结果导出成可离线打开的 HTML 体检卡（与页面同一套评分/状态口径）。"""
    res = res if isinstance(res, dict) else {}
    c = res.get("counts") or {}
    items = res.get("items") or []
    score = _score_of(c)
    cls, grade = ("good", "状况良好") if score >= 90 else (("mid", "需要留意") if score >= 70 else ("bad", "存在风险"))
    st_map = {"ok": "正常", "warn": "提醒", "risk": "风险", "info": "信息", "unknown": "未知"}
    why = {
        "defender": "Windows 自带杀毒防护（实时保护、行为监控、IOAV、篡改防护、ASR 规则）。",
        "defender_asr": "Defender 攻击面缩减规则，拦截 Office 宏 / 脚本宿主等常见入口。",
        "defender_exclusions": "Defender 排除项是不扫描的白名单；非本人配置的排除项可能被用来藏木马。",
        "smartscreen": "打开来路不明的下载程序前先拦一下，防钓鱼 / 防木马下载。",
        "firewall": "Windows 防火墙按域 / 专用 / 公用三套配置开关。",
        "rdp": "远程桌面允许别人从网络登录这台电脑，个人电脑不用就该关。",
        "smb445": "445 端口是文件共享入口，也是蠕虫横向传播常用通道。",
        "uac": "用户账户控制：管理员操作前的确认弹窗。",
        "office_macro": "Office 宏可能被银狐借带宏附件投递木马。",
        "wsh": "Windows 脚本宿主运行 .vbs/.js，银狐常拿它当第一棒。",
        "autoplay": "插 U 盘 / 光盘自动运行里面内容；银狐会借 U 盘传播。",
        "smb1": "三十年前的老文件共享协议，漏洞多（永恒之蓝）。",
        "lsa_ppl": "LSA 保护让系统凭据更难被读内存偷走，需重启生效。",
        "driver_blocklist": "微软维护的有漏洞驱动黑名单，防止拿旧驱动绕过杀软。",
        "hvci": "基于虚拟化的内存完整性，阻止有问题的驱动进内核。",
        "secureboot": "安全启动：开机只信任被签名的引导程序。",
        "update": "Windows 更新：补丁堵住已知漏洞；这里只看最近成功安装时间。",
    }
    rows = []
    for it in items:
        st = str(it.get("status") or "unknown")
        nm = str(it.get("name") or it.get("id") or "")
        rows.append(
            "<tr><td class='n'>%s<span class='st %s'>%s</span>%s</td><td class='d'>%s</td><td class='w'>%s</td></tr>" % (
                str(nm).replace("<", "&lt;"),
                st if st in st_map else "unknown",
                st_map.get(st, st),
                "<span class='fix'>可一键修复</span>" if it.get("fix_id") else "",
                str(it.get("detail") or "").replace("<", "&lt;"),
                str(why.get(str(it.get("id") or ""), "")).replace("<", "&lt;"),
            ))
    counts_html = "".join(
        "<span class='c %s'><i></i>%s %d</span>" % (k, st_map.get(k, k), int(c.get(k) or 0))
        for k in ("ok", "warn", "risk", "info", "unknown") if int(c.get(k) or 0) > 0
    )
    checked = str(res.get("checked_at_str") or time.strftime("%Y-%m-%d %H:%M:%S"))
    return """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>车干的检测工具 · 安全体检卡</title>
<style>%s</style></head><body><div class="wrap"><div class="card %s">
<div class="head"><div class="score"><b>%d</b><span>健康分</span></div>
<div><h1>%s</h1><p class="sub">车干的检测工具 · 安全体检卡：共检查 %d 项，%s 项可一键修复。</p>
<p class="meta">体检时间：%s%s</p></div></div>
<div class="counts">%s</div><hr>
<table><thead><tr><th style="width:31%%">检查项</th><th>当前状态</th><th style="width:29%%">这项是干什么的</th></tr></thead>
<tbody>%s</tbody></table>
<div class="foot">说明：体检本身只读；页面上标“可一键修复”的项只修改白名单内的系统设置，并记录原值支持撤销。本工具不安装内核驱动、不使用 PPL 保护，同权限管理员仍可改回相关设置。修复记录与撤销入口在程序「一键体检」页。</div>
</div></div></body></html>""" % (
        _CARD_CSS, cls, score, grade, len(items), len(res.get("fixable") or []), checked,
        (" · 版本 " + version) if version else "", counts_html, "".join(rows) or "<tr><td colspan='3'>无检查项</td></tr>")


def full_audit(dg: dict | None = None) -> dict:
    """体检结果 + 可撤销记录状态 + 最近修复历史（供 API / 一键体检页使用）。"""
    res = audit(dg)
    try:
        res["undo"] = undo_status()
    except Exception:
        res["undo"] = {"available": False, "count": 0, "last": None}
    try:
        res["history"] = history()
    except Exception:
        res["history"] = []
    return res


def history(limit: int = 8) -> list:
    """最近修复记录（按批次归并，新的在前）：[{label, time, items, fix_ids}]。"""
    with _UNDO_LOCK:
        entries = _load_undo()
    out = []
    i = len(entries) - 1
    while i >= 0 and len(out) < limit:
        last = entries[i]
        grp = _batch_group(entries[:i + 1], str(last.get("batch") or ""))
        if len(grp) > 1:
            label = "一键全修（" + "、".join(str(x.get("label") or x.get("fix_id") or "") for x in grp) + "）"
        else:
            label = str(last.get("label") or last.get("fix_id") or "")
        out.append({"label": label, "time": str(last.get("time_str") or ""), "items": len(grp),
                    "fix_ids": [str(x.get("fix_id") or "") for x in grp]})
        i -= max(1, len(grp))
    return out


FIXABLE = {"smartscreen_on", "firewall_on", "rdp_off", "office_macro", "wsh_off",
           "autoplay_off", "smb1_off", "driver_blocklist_on"}

_FIX_LABELS = {
    "smartscreen_on": "开启 SmartScreen",
    "firewall_on": "开启 Windows 防火墙",
    "rdp_off": "关闭远程桌面",
    "office_macro": "禁用 Office 所有宏",
    "wsh_off": "禁用 Windows Script Host",
    "autoplay_off": "关闭自动播放",
    "smb1_off": "关闭 SMBv1",
    "driver_blocklist_on": "开启易受攻击驱动阻止列表",
}


def _undo_path() -> str:
    try:
        return paths.secure_state_file("baseline_undo.json", migrate=False)
    except Exception:
        return os.path.join(paths.DATA_DIR, "baseline_undo.json")


def _load_undo() -> list:
    try:
        with open(_undo_path(), "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except Exception:
        return []


def _save_undo(entries: list) -> None:
    p = _undo_path()
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(entries[-_UNDO_LIMIT:], f, ensure_ascii=False)
        os.replace(tmp, p)
    except Exception:
        pass


def _batch_group(entries: list, batch: str) -> list:
    """同一批修复（batch 相同）的连续记录；单次修复 batch 为空只取最后一条。"""
    if not batch:
        return entries[-1:]
    out = []
    for e in reversed(entries):
        if e.get("batch") == batch:
            out.append(e)
        else:
            break
    return list(reversed(out))


def undo_status() -> dict:
    with _UNDO_LOCK:
        entries = _load_undo()
    if not entries:
        return {"available": False, "count": 0, "last": None}
    last = entries[-1]
    grp = _batch_group(entries, str(last.get("batch") or ""))
    if len(grp) > 1:
        label = "一键全修（" + "、".join(str(x.get("label") or x.get("fix_id") or "") for x in grp) + "）"
    else:
        label = str(last.get("label") or last.get("fix_id") or "")
    return {"available": True, "count": len(entries),
            "last": {"fix_id": last.get("fix_id"), "label": label,
                     "time": last.get("time_str"), "changes": len(last.get("changes") or []),
                     "batch_items": len(grp)}}


def _snap_reg(hive, path: str, name: str) -> dict:
    item = {"kind": "reg", "hive": _HIVE_NAME.get(hive, "HKLM"), "path": path, "name": name,
            "existed": False, "value": None, "type": None}
    try:
        with winreg.OpenKey(hive, path) as k:
            v, t = winreg.QueryValueEx(k, name)
            item["existed"] = True
            item["value"] = v
            item["type"] = int(t)
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return item


def _apply_changes(changes: list) -> tuple:
    """把撤销记录里的变更恢复回修改前状态。"""
    restored = []
    ok_all = True
    for ch in changes or []:
        if not isinstance(ch, dict):
            continue
        if ch.get("kind") == "reg":
            hive = _HIVE_BY_NAME.get(ch.get("hive"), winreg.HKEY_LOCAL_MACHINE)
            path = str(ch.get("path") or "")
            name = str(ch.get("name") or "")
            try:
                with winreg.CreateKeyEx(hive, path, 0, winreg.KEY_SET_VALUE) as k:
                    if ch.get("existed"):
                        typ = int(ch.get("type") or winreg.REG_SZ)
                        val = ch.get("value")
                        if typ == winreg.REG_DWORD:
                            val = int(val or 0)
                        winreg.SetValueEx(k, name, 0, typ, val)
                    else:
                        try:
                            winreg.DeleteValue(k, name)
                        except FileNotFoundError:
                            pass
                restored.append("注册表 " + path + "\\" + name)
            except Exception as e:
                ok_all = False
                restored.append("注册表恢复失败 " + path + "\\" + name + "：" + str(e)[:60])
        elif ch.get("kind") == "firewall":
            profs = ch.get("profiles") or [True, True, True]
            names = ("domainprofile", "privateprofile", "publicprofile")
            for i, pname in enumerate(names):
                state = "on" if (i < len(profs) and profs[i]) else "off"
                try:
                    r = subprocess.run([paths.system_exe("netsh.exe"), "advfirewall", "set", pname, "state", state],
                                       capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
                    if r.returncode != 0:
                        ok_all = False
                except Exception:
                    ok_all = False
            restored.append("防火墙配置恢复为：域/专用/公用 = " + "/".join("开" if x else "关" for x in profs))
    return ok_all, restored


def _record_undo(fix_id: str, changes: list, batch: str = "") -> None:
    if not changes:
        return
    with _UNDO_LOCK:
        entries = _load_undo()
        entries.append({
            "fix_id": fix_id,
            "label": _FIX_LABELS.get(fix_id, fix_id),
            "time": time.time(),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            "batch": batch or "",
            "changes": changes,
        })
        _save_undo(entries)


def apply_fix(fix_id: str, batch: str | None = None) -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能修复"}
    fid = str(fix_id or "")
    changes = []
    if fid == "smartscreen_on":
        path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
        changes = [_snap_reg(winreg.HKEY_LOCAL_MACHINE, path, "SmartScreenEnabled"),
                   _snap_reg(winreg.HKEY_CURRENT_USER, path, "SmartScreenEnabled")]
        a = _w_str(winreg.HKEY_LOCAL_MACHINE, path, "SmartScreenEnabled", "Warn")
        b = _w_str(winreg.HKEY_CURRENT_USER, path, "SmartScreenEnabled", "Warn")
        ok = bool(a or b)
        msg = "已把 SmartScreen 设为 Warn（如浏览器仍拦截，请重启浏览器）" if ok else "写入 SmartScreen 设置失败"
    elif fid == "firewall_on":
        profs = _firewall_profiles()
        if profs:
            changes = [{"kind": "firewall", "profiles": [bool(x) for x in profs]}]
        try:
            r = subprocess.run([paths.system_exe("netsh.exe"), "advfirewall", "set", "allprofiles", "state", "on"],
                               capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
            ok = r.returncode == 0
        except Exception:
            ok = False
        msg = "已开启 Windows 防火墙全部配置文件" if ok else "开启防火墙失败（需要管理员）"
    elif fid == "rdp_off":
        path = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
        changes = [_snap_reg(winreg.HKEY_LOCAL_MACHINE, path, "fDenyTSConnections")]
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, path, "fDenyTSConnections", 1)
        msg = "已禁用远程桌面连接（fDenyTSConnections=1）；已建立的会话可能需重新登录生效" if ok else "写入 RDP 设置失败"
    elif fid == "office_macro":
        changed = []
        for app in ("Word", "Excel", "PowerPoint"):
            sec = r"Software\Microsoft\Office\16.0\%s\Security" % app
            v = _r_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", None)
            if v == 1:
                changes.append(_snap_reg(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings"))
                if _w_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", 3):
                    changed.append(app)
        ok = True
        msg = ("已将 " + "/".join(changed) + " 改为禁止未签名宏（VBAWarnings=3）") if changed else "未发现需要修改的 Office 宏设置"
    elif fid == "wsh_off":
        path = r"SOFTWARE\Microsoft\Windows Script Host\Settings"
        changes = [_snap_reg(winreg.HKEY_LOCAL_MACHINE, path, "Enabled")]
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, path, "Enabled", 0)
        msg = "已禁用 Windows Script Host（如需运行 .vbs/.js 脚本可在同一注册表值改回 1）" if ok else "写入 WSH 设置失败"
    elif fid == "autoplay_off":
        path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
        changes = [_snap_reg(winreg.HKEY_CURRENT_USER, path, "DisableAutoplay")]
        ok = _w_dword(winreg.HKEY_CURRENT_USER, path, "DisableAutoplay", 1)
        msg = "已关闭自动播放（DisableAutoplay=1）" if ok else "写入自动播放设置失败"
    elif fid == "smb1_off":
        path = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
        changes = [_snap_reg(winreg.HKEY_LOCAL_MACHINE, path, "SMB1")]
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, path, "SMB1", 0)
        msg = "已把 SMBv1 服务端开关设为 0（重启后生效）" if ok else "写入 SMBv1 设置失败"
    elif fid == "driver_blocklist_on":
        path = r"SYSTEM\CurrentControlSet\Control\CI\Config"
        changes = [_snap_reg(winreg.HKEY_LOCAL_MACHINE, path, "VulnerableDriverBlocklistEnable")]
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, path, "VulnerableDriverBlocklistEnable", 1)
        msg = "已开启易受攻击驱动阻止列表（重启后完全生效）" if ok else "写入驱动阻止列表设置失败"
    else:
        return {"ok": False, "msg": "不支持的修复项"}
    if ok and changes:
        _record_undo(fid, changes, batch or "")
    return {"ok": bool(ok), "msg": msg, "fix_id": fid, "undo": bool(ok and changes)}


def undo_last() -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能撤销修复"}
    with _UNDO_LOCK:
        entries = _load_undo()
        if not entries:
            return {"ok": False, "msg": "没有可撤销的修复记录"}
        last = entries[-1]
        grp = _batch_group(entries, str(last.get("batch") or ""))
        for _ in grp:
            entries.pop()
        _save_undo(entries)
    ok_all = True
    restored: list = []
    # 逆序撤销：后做的先还原
    for e in reversed(grp):
        ok, r = _apply_changes(e.get("changes") or [])
        ok_all = ok_all and bool(ok)
        restored.extend(r)
    if len(grp) > 1:
        label = "一键全修（%d 项）" % len(grp)
    else:
        label = str(last.get("label") or last.get("fix_id"))
    return {"ok": bool(ok_all), "fix_id": last.get("fix_id"), "items": len(grp),
            "msg": ("已撤销：" + label) if ok_all else "部分撤销失败，请查看明细",
            "restored": restored}


def apply_fixes(fix_ids: list, defender_fn=None) -> dict:
    """批量执行修复；defender_fn 由 server 传入（调用 defguard_enforce_now）。"""
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能修复", "results": [], "applied": [], "failed": []}
    seen = []
    for x in fix_ids or []:
        x = str(x or "").strip()
        if x and x not in seen:
            seen.append(x)
    results, applied, failed = [], [], []
    batch = "b%d" % int(time.time() * 1000)
    for fid in seen:
        if fid == "defender_enforce":
            if callable(defender_fn):
                try:
                    r = defender_fn() or {}
                except Exception as e:
                    r = {"ok": False, "msg": "Defender 修复异常：" + str(e)[:80]}
            else:
                r = {"ok": False, "msg": "未提供 Defender 修复入口"}
            r = {"ok": bool(r.get("ok")), "msg": str(r.get("msg") or "")}
        else:
            r = apply_fix(fid, batch=batch)
        results.append({"fix_id": fid, "ok": bool(r.get("ok")), "msg": str(r.get("msg") or "")})
        (applied if r.get("ok") else failed).append(fid)
    return {"ok": not failed, "results": results, "applied": applied, "failed": failed,
            "msg": ("已修复 %d 项" % len(applied)) + (("，失败 %d 项" % len(failed)) if failed else "")}
