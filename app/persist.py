# -*- coding: utf-8 -*-
"""免费增强 2：持久化面补全（快照 + 变更告警）。

补现有任务/服务/驱动/hosts/注册表启动项之外的常见银狐持久化位置：
  · Run / RunOnce（HKLM/HKCU，含 WOW6432Node）
  · Winlogon Shell / Userinit、AppInit_DLLs、IFEO Debugger
  · HKCU COM 劫持（复用 winapi.get_com_hijack）
  · 启动文件夹文件
  · 浏览器扩展（Chrome / Edge，审计 nativeMessaging / debugger / proxy 等高危权限）
  · WMI 事件订阅（CommandLineEventConsumer / ActiveScriptEventConsumer 等，忽略系统自带 SCM 事件）
  · BITS 后台传输任务
首次运行只建立基线，并对“本身即高危”的配置（WMI 消费者、被改的 Winlogon、危险 COM 劫持等）告警；
之后每次只报“新增/变化”。基线文件写在数据目录 persist_baseline.json（损坏时重建，不删除文件）。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import winreg

import paths

CREATE_NO_WINDOW = 0x08000000
WRITABLE_MARKERS = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\programdata\\",
                    "\\users\\public\\", "\\desktop\\", "\\$recycle.bin\\")
DANGEROUS_PERMS = {"nativeMessaging", "debugger", "proxy", "management"}
RUN_SUBKEYS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU", winreg.HKEY_CURRENT_USER),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU", winreg.HKEY_CURRENT_USER),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
]
DEFAULT_WINLOGON = {
    "Shell": "explorer.exe",
    "Userinit": r"C:\Windows\system32\userinit.exe,",
}


def _reg_values(root, sub: str) -> dict[str, str]:
    out = {}
    try:
        with winreg.OpenKey(root, sub) as k:
            i = 0
            while True:
                try:
                    name, val, _typ = winreg.EnumValue(k, i)
                    out[str(name)] = str(val)
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return out


def _reg_value(root, sub: str, name: str, default=""):
    try:
        with winreg.OpenKey(root, sub) as k:
            v, _t = winreg.QueryValueEx(k, name)
            return v
    except Exception:
        return default


def _norm_run(snapshot: dict) -> dict[str, str]:
    return dict(snapshot.get("run") or {})


def _collect_browser_ext() -> dict[str, dict]:
    roots = [
        ("Chrome", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"Google\Chrome\User Data\Default\Extensions")),
        ("Edge", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"Microsoft\Edge\User Data\Default\Extensions")),
        ("Brave", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"BraveSoftware\Brave-Browser\User Data\Default\Extensions")),
    ]
    out = {}
    for browser, root in roots:
        if not os.path.isdir(root):
            continue
        try:
            ids = os.listdir(root)
        except Exception:
            continue
        for eid in ids[:500]:
            ep = os.path.join(root, eid)
            if not os.path.isdir(ep):
                continue
            try:
                vers = sorted([v for v in os.listdir(ep) if os.path.isdir(os.path.join(ep, v))])
            except Exception:
                continue
            if not vers:
                continue
            ver = vers[-1]
            name, perms = eid, []
            try:
                with open(os.path.join(ep, ver, "manifest.json"), "r", encoding="utf-8-sig") as f:
                    man = json.load(f)
                if isinstance(man, dict):
                    nm = man.get("name")
                    if isinstance(nm, str) and not nm.startswith("__MSG_"):
                        name = nm[:120]
                    p = man.get("permissions") or []
                    if isinstance(p, list):
                        perms = [str(x) for x in p][:30]
            except Exception:
                pass
            dangerous = sorted(set(x for x in perms if x in DANGEROUS_PERMS or x == "<all_urls>"))
            key = f"{browser}:{eid}"
            out[key] = {"browser": browser, "id": eid, "version": ver, "name": name,
                        "permissions": perms, "dangerous": dangerous}
    return out


def _collect_wmi_ps() -> str:
    return r"""
$o=[ordered]@{filters=@(); cmdline=@(); script=@(); bindings=@()}
try { $o.filters=@(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object -ExpandProperty Name) } catch {}
try { $o.cmdline=@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; cmd=[string]$_.CommandLineTemplate; executable=[string]$_.ExecutablePath} }) } catch {}
try { $o.script=@(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; script=[string]$_.ScriptText} }) } catch {}
try { $o.bindings=@(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | ForEach-Object { [string]$_.Consumer + ' <- ' + [string]$_.Filter }) } catch {}
ConvertTo-Json -InputObject $o -Compress -Depth 4
"""


def _norm_wmi(d) -> dict:
    out = {"filters": [], "cmdline": [], "script": [], "bindings": []}
    if not isinstance(d, dict):
        return out
    filt = [str(x) for x in (d.get("filters") or []) if isinstance(x, (str, int))]
    # 只保留非系统自带 SCM 部分
    filt = [x for x in filt if x != "SCM Event Log Filter"]
    out["filters"] = filt
    cmdl = []
    for x in d.get("cmdline") or []:
        if isinstance(x, dict):
            cmdl.append({"name": str(x.get("name") or ""), "cmd": str(x.get("cmd") or "")[:500],
                         "executable": str(x.get("executable") or "")[:300]})
    out["cmdline"] = cmdl
    scr = []
    for x in d.get("script") or []:
        if isinstance(x, dict):
            scr.append({"name": str(x.get("name") or ""), "script": str(x.get("script") or "")[:500]})
    out["script"] = scr
    binds = []
    for x in d.get("bindings") or []:
        s = str(x)
        if "SCM Event Log" in s or "NTEventLogEventConsumer" in s:
            continue
        binds.append(s[:400])
    out["bindings"] = binds
    return out


def _collect_wmi() -> dict:
    out = {"filters": [], "cmdline": [], "script": [], "bindings": []}
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(_collect_wmi_ps(), timeout=25)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _collect_wmi_ps()],
                               capture_output=True, timeout=25, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return out
    raw = (raw or "").strip()
    try:
        start = raw.find("{")
        d = json.loads(raw[start:]) if start >= 0 else {}
    except Exception:
        return out
    return _norm_wmi(d)


def _collect_tasks_ps() -> str:
    return r"""
$o=@()
try { $o=@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $a=@($_.Actions | ForEach-Object { ("{0} {1}" -f [string]$_.Execute, [string]$_.Arguments).Trim() }) -join ' ; '
  [ordered]@{ name=([string]$_.TaskName); path=([string]$_.TaskPath); state=([string]$_.State); action=$a }
}) } catch {}
ConvertTo-Json -InputObject @($o | Select-Object -First 500) -Compress -Depth 3
"""


def _collect_tasks_live() -> dict:
    """红队 R69：采集非 Microsoft 内置计划任务（用户可创建 ONCE 任务作为持久化）。"""
    out = {}
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(_collect_tasks_ps(), timeout=25)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _collect_tasks_ps()],
                               capture_output=True, timeout=25, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return out
    try:
        i = raw.find("[")
        d = json.loads(raw[i:]) if i >= 0 else []
        if isinstance(d, dict):
            d = [d]
        for x in d[:500]:
            if not isinstance(x, dict):
                continue
            name = str(x.get("name") or "").strip()
            if not name:
                continue
            path = str(x.get("path") or "\\")
            key = (path + name)[:300]
            out[key] = {"name": name[:200], "path": path[:200], "state": str(x.get("state") or "")[:40],
                        "action": str(x.get("action") or "")[:600]}
    except Exception:
        pass
    return out


_TASKS_CACHE_TTL = 600.0


def _tasks_cache_file() -> str:
    return os.path.join(paths.DATA_DIR, "persist_tasks_cache.json")


def _tasks_fp() -> str:
    """计划任务目录非 Microsoft 部分指纹：任务文件增删改都会让缓存失效，没变就不起 PowerShell。"""
    h = hashlib.sha1()
    try:
        tdir = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "Tasks")
        tnorm = os.path.normcase(tdir)
        for dp, dn, fn in os.walk(tdir):
            dn.sort()
            fn.sort()
            if os.path.normcase(dp) == tnorm:
                dn[:] = [d for d in dn if d.lower() != "microsoft"]
            for f in fn:
                fp = os.path.join(dp, f)
                try:
                    st = os.stat(fp)
                    h.update(("%s|%d|%d\n" % (fp.lower(), st.st_mtime_ns, st.st_size)).encode("utf-8", "replace"))
                except OSError:
                    pass
    except Exception:
        pass
    return h.hexdigest()[:20]


def _collect_tasks() -> dict:
    fp = _tasks_fp()
    cp = _tasks_cache_file()
    try:
        with open(cp, "r", encoding="utf-8") as f:
            c = json.load(f)
        if isinstance(c, dict) and c.get("fp") == fp and isinstance(c.get("tasks"), dict) \
                and 0 <= time.time() - float(c.get("ts") or 0.0) < _TASKS_CACHE_TTL:
            return c["tasks"]
    except Exception:
        pass
    live = _collect_tasks_live()
    if live:
        try:
            os.makedirs(os.path.dirname(cp), exist_ok=True)
            tmp = cp + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"fp": fp, "ts": time.time(), "tasks": live}, f, ensure_ascii=False)
            os.replace(tmp, cp)
        except Exception:
            pass
    return live


def _collect_services() -> dict:
    """R102：从注册表采集服务/驱动注册（HKLM\\SYSTEM\\CurrentControlSet\\Services）用于新增/修改比对。"""
    out = {}
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            i = 0
            while i < 1600:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        img = ""
                        typ = 0
                        try:
                            img = str(winreg.QueryValueEx(sk, "ImagePath")[0] or "")
                        except Exception:
                            pass
                        try:
                            typ = int(winreg.QueryValueEx(sk, "Type")[0] or 0)
                        except Exception:
                            pass
                        if not img:
                            continue
                        out[str(sub)[:160]] = {"image": img[:500], "type": typ}
                except Exception:
                    continue
    except Exception:
        pass
    return out


def _norm_bits(d) -> list[dict]:
    if isinstance(d, dict):
        d = [d]
    if not isinstance(d, list):
        return []
    return [{"name": str(x.get("name") or ""), "state": str(x.get("state") or ""),
             "owner": str(x.get("owner") or "")} for x in d if isinstance(x, dict)][:100]


def _collect_bits() -> list[dict]:
    ps = r"try { $j=@(Get-BitsTransfer -AllUsers -ErrorAction Stop); ConvertTo-Json -InputObject @($j | ForEach-Object { [ordered]@{name=[string]$_.DisplayName; state=[string]$_.JobState; owner=[string]$_.OwnerAccount} }) -Compress } catch { '[]' }"
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(ps, timeout=20)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return []
    try:
        i = raw.find("[")
        d = json.loads(raw[i:]) if i >= 0 else []
    except Exception:
        return []
    return _norm_bits(d)


# 2027-01-02 性能：WMI 订阅 + BITS 合并到一次 PowerShell 调用（省掉一次 ~350ms 的 PowerShell 启动）
_WMI_BITS_PS = r"""
$w=[ordered]@{filters=@(); cmdline=@(); script=@(); bindings=@()}
try { $w.filters=@(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object -ExpandProperty Name) } catch {}
try { $w.cmdline=@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; cmd=[string]$_.CommandLineTemplate; executable=[string]$_.ExecutablePath} }) } catch {}
try { $w.script=@(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; script=[string]$_.ScriptText} }) } catch {}
try { $w.bindings=@(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | ForEach-Object { [string]$_.Consumer + ' <- ' + [string]$_.Filter }) } catch {}
$b=@()
try { $j=@(Get-BitsTransfer -AllUsers -ErrorAction Stop); $b=@($j | ForEach-Object { [ordered]@{name=[string]$_.DisplayName; state=[string]$_.JobState; owner=[string]$_.OwnerAccount} }) } catch {}
ConvertTo-Json -InputObject ([ordered]@{wmi=$w; bits=$b}) -Compress -Depth 5
"""


def _collect_wmi_and_bits() -> tuple:
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(_WMI_BITS_PS, timeout=25)
    except Exception:
        raw = ""
    if not raw.strip():
        return _collect_wmi(), _collect_bits()
    raw = raw.strip()
    try:
        start = raw.find("{")
        d = json.loads(raw[start:]) if start >= 0 else {}
    except Exception:
        return _collect_wmi(), _collect_bits()
    if not isinstance(d, dict) or "wmi" not in d:
        return _collect_wmi(), _collect_bits()
    return _norm_wmi(d.get("wmi")), _norm_bits(d.get("bits"))


def collect_snapshot(include_wmi: bool = True, include_bits: bool = True,
                     include_browser: bool = True, include_tasks: bool = True,
                     include_services: bool = True) -> dict:
    run = {}
    for sub, label, hive in RUN_SUBKEYS:
        for name, val in _reg_values(hive, sub).items():
            run[f"{label}\\{sub}\\{name}"] = str(val)
    wl = {}
    wl_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name in ("Shell", "Userinit"):
        v = _reg_value(winreg.HKEY_LOCAL_MACHINE, wl_base, name, "")
        wl[name] = str(v)
    appinit = {
        "AppInit_DLLs": str(_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "")),
        "LoadAppInit_DLLs": int(_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "LoadAppInit_DLLs", 0) or 0),
    }
    ifeo = {}
    ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_base) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                    i += 1
                except OSError:
                    break
                dbg = _reg_value(winreg.HKEY_LOCAL_MACHINE, ifeo_base + "\\" + sub, "Debugger", "")
                if dbg:
                    ifeo[str(sub)] = str(dbg)
                if i > 1500:
                    break
    except Exception:
        pass
    com = {}
    try:
        import winapi
        for x in winapi.get_com_hijack()[:500]:
            if not isinstance(x, dict):
                continue
            guid = str(x.get("guid") or "")
            field = str(x.get("field") or "")
            exe = str(x.get("exe") or "")
            if not guid or not exe:
                continue
            # 指向不存在文件的残留注册（卸载后遗留）不进入持久化快照，避免基线/差异刷屏
            if not exe.lower().startswith(("http://", "https://")) and not os.path.isfile(exe):
                continue
            key = f"{guid}|{field}"
            raw = str(x.get("path") or "")[:400]
            com[key] = {"exe": exe, "raw": raw, "path": raw,
                        "hklm_exists": bool(x.get("hklm_exists"))}
    except Exception:
        pass
    startup = []
    for d in (os.path.join(os.environ.get("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup"),
              os.path.join(os.environ.get("PROGRAMDATA") or r"C:\ProgramData", r"Microsoft\Windows\Start Menu\Programs\Startup")):
        try:
            for n in sorted(os.listdir(d)):
                fp = os.path.join(d, n)
                if os.path.isfile(fp) and n.lower() != "desktop.ini":
                    startup.append(fp)
        except Exception:
            pass
    empty_wmi = {"filters": [], "cmdline": [], "script": [], "bindings": []}
    wmi_d, bits_d = empty_wmi, []
    if include_wmi and include_bits:
        wmi_d, bits_d = _collect_wmi_and_bits()
    elif include_wmi:
        wmi_d = _collect_wmi()
    elif include_bits:
        bits_d = _collect_bits()
    hijack = {}
    try:
        for hp in collect_hijack_points():
            hijack[hp["type"] + "|" + hp["key"]] = hp.get("value") or ""
    except Exception:
        pass
    return {
        "run": run,
        "winlogon": wl,
        "appinit": appinit,
        "ifeo": ifeo,
        "com": com,
        "startup": startup,
        "hijack": hijack,
        "browser_ext": _collect_browser_ext() if include_browser else {},
        "wmi": wmi_d,
        "bits": bits_d,
        "tasks": _collect_tasks() if include_tasks else {},
        "services": _collect_services() if include_services else {},
    }


def _cmd_risky(cmd: str) -> bool:
    low = str(cmd or "").lower()
    return any(k in low for k in ("powershell", "wscript", "cscript", "mshta", "rundll32",
                                  "regsvr32", "-enc", "hidden", "http://", "https://",
                                  "cmd /c", "cmd.exe /c", "\\\\")) or any(m in low for m in WRITABLE_MARKERS)


def _f(rule_id, level, title, evidence, advice=""):
    return {"rule_id": rule_id, "level": level, "title": title,
            "evidence": str(evidence)[:600], "advice": advice}


def _com_suspicious(info: dict) -> bool:
    """COM 劫持条目是否指向可写位置或脚本宿主解释器（避免把路径空格解析残缺误判为高危）。"""
    raw = str((info or {}).get("raw") or (info or {}).get("path") or (info or {}).get("exe") or "")
    exe = str((info or {}).get("exe") or "")
    # 文件已不存在的残留注册（软件卸载后遗留的 HKCU CLSID）无法被加载执行，不算可疑
    if exe and not exe.lower().startswith(("http://", "https://")) and not os.path.isfile(exe):
        return False
    low = raw.lower()
    if any(m in low for m in WRITABLE_MARKERS):
        return True
    if re.search(r"(?i)(powershell|wscript|cscript|mshta|rundll32|regsvr32|cmd\.exe|/c\s+)", raw):
        return True
    return False


# ============================================================ 深度劫持点采集（2027-01-02）
# 屏保 / AppCertDlls / BootExecute / Winlogon 扩展值 / 登录脚本环境变量 / 启动目录重定向 /
# Active Setup / LSA 通知包 / 打印监视器 / NetSh 助手 / 时间提供程序。
_HIJACK_HIGH_TYPES = {"appcertdlls", "bootexecute", "winlogon", "logon_script", "startup_redirect",
                      "screensaver", "lsa_notification"}
_PRINT_MONITOR_BUILTIN = {"local port", "standard tcp/ip port", "usb monitor", "wsd port",
                          "microsoft shared fax monitor", "microsoft shared fax monitor (redirected)"}


def _hk_str(hive, path: str, name: str, default: str = "") -> str:
    try:
        with winreg.OpenKey(hive, path) as k:
            v = winreg.QueryValueEx(k, name)[0]
        if isinstance(v, (list, tuple)):
            return " ".join(str(x) for x in v if str(x).strip())
        return str(v or "")
    except Exception:
        return default


def _hk_values(hive, path: str) -> dict:
    out = {}
    try:
        with winreg.OpenKey(hive, path) as k:
            i = 0
            while i < 500:
                try:
                    n, v, t = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if t in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                    out[str(n)] = str(v or "")
    except Exception:
        pass
    return out


def _hk_multi(hive, path: str, name: str) -> list:
    try:
        with winreg.OpenKey(hive, path) as k:
            v = winreg.QueryValueEx(k, name)[0]
        if isinstance(v, (list, tuple)):
            return [str(x) for x in v if str(x).strip()]
        return [x for x in str(v or "").replace("\x00", "\n").splitlines() if x.strip()]
    except Exception:
        return []


def _hk_subkeys(hive, path: str, limit: int = 400) -> list:
    out = []
    try:
        with winreg.OpenKey(hive, path) as k:
            for i in range(min(winreg.QueryInfoKey(k)[0], limit)):
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
    except Exception:
        pass
    return out


def _hijack_path_risk(text: str) -> str:
    """粗判路径/命令是否落在可写目录 / 临时目录 / 脚本宿主 / 网络地址：是则返回 'risk'。"""
    low = str(text or "").lower()
    if not low.strip():
        return ""
    if _cmd_risky(low) or any(m in low for m in WRITABLE_MARKERS):
        return "risk"
    return ""


def _hijack_cmd_suspicious(cmd: str) -> bool:
    """命令是否真正可疑：落在可写/临时目录、脚本宿主、编码/隐藏参数、网络地址；
    仅用 rundll32 加载系统目录内 DLL（如 mscories.dll,Install）不算可疑。"""
    low = str(cmd or "").lower()
    if not low.strip():
        return False
    if any(m in low for m in WRITABLE_MARKERS):
        return True
    if any(k in low for k in ("-enc", "-windowstyle hidden", "frombase64string", "http://", "https://", "\\\\")):
        return True
    if any(k in low for k in ("powershell", "pwsh", "wscript", "cscript", "mshta", "regsvr32", "cmd /c", "cmd.exe /c")):
        return True
    if "rundll32" in low:
        toks = [t.strip('",') for t in str(cmd or "").split() if t.strip('",')]
        for t in toks[1:]:
            if ".dll" in t.lower():
                return not _is_under_sysroot(t.split(",")[0])
        return False
    return False


def _startup_redirect_bad(actual: str, expected: str) -> bool:
    """User Shell Folders 的 Startup / Common Startup 是否被改到别处。"""
    a_raw = str(actual or "").strip()
    if not a_raw:
        return False
    try:
        a = os.path.normcase(os.path.normpath(os.path.expandvars(a_raw.strip('"'))))
        e = os.path.normcase(os.path.normpath(os.path.expandvars(str(expected or "").strip('"'))))
        return a != e
    except Exception:
        return a_raw.strip('"').lower() != str(expected or "").strip('"').lower()


def _bootexecute_extra(value: str) -> str:
    toks = [t for t in str(value or "").replace("\t", " ").split(" ") if t]
    defaults = {"autocheck", "autochk", "*"}
    return " ".join(t for t in toks if t.lower() not in defaults)


def _is_under_sysroot(p: str) -> bool:
    try:
        root = os.path.normcase(os.path.expandvars(os.environ.get("SystemRoot") or r"C:\Windows"))
        full = os.path.normcase(os.path.expandvars(str(p or "").strip().strip('"')))
        if not os.path.isabs(full):
            return False
        return full == root or full.startswith(root + os.sep)
    except Exception:
        return False


def collect_hijack_points() -> list:
    """采集经典登录/劫持持久化点（只返回非默认或可疑的项，正常系统大多数为空）。"""
    pts = []

    def add(typ, key, label, value, location, risk, reason):
        if risk not in ("ok", "warn", "risk"):
            risk = "warn"
        pts.append({"type": typ, "key": str(key)[:80], "label": label, "value": str(value or "")[:300],
                    "location": location, "risk": risk, "reason": reason})

    try:
        HKLM, HKCU = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER
        # 1) 屏幕保护程序（空闲即执行）
        scr = _hk_str(HKCU, r"Control Panel\Desktop", "SCRNSAVE.EXE").strip()
        if scr:
            r = _hijack_path_risk(scr) or ("warn" if not _is_under_sysroot(scr.strip('"')) else "warn")
            add("screensaver", "SCRNSAVE.EXE", "屏幕保护程序（空闲自动运行）", scr,
                r"HKCU\Control Panel\Desktop", "risk" if r == "risk" else "warn",
                "屏幕保护程序会在空闲时自动启动；请确认是你本人设置的 .scr")
        # 2) AppCertDlls（每个进程创建时加载 DLL，正常为空）
        for nm, val in _hk_values(HKLM, r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls").items():
            add("appcertdlls", nm, "AppCertDlls 进程启动注入", val,
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls", "risk",
                "AppCertDlls 会让系统在每个进程启动时加载该 DLL；正常 Windows 默认没有这一项")
        # 3) BootExecute（启动阶段原生程序）
        be = _hk_str(HKLM, r"SYSTEM\CurrentControlSet\Control\Session Manager", "BootExecute").strip()
        extra = _bootexecute_extra(be)
        if extra:
            add("bootexecute", "BootExecute", "BootExecute 启动前原生命令", be,
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
                "risk" if _hijack_path_risk(extra) else "warn",
                "BootExecute 默认只有 autocheck autochk *，出现额外命令请核对来源")
        # 4) Winlogon 扩展值
        wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        for nm in ("AppSetup", "Taskman", "Notify", "GinaDLL"):
            v = _hk_str(HKLM, wl, nm).strip()
            if v:
                add("winlogon", nm, "Winlogon 扩展值 " + nm, v, "HKLM\\" + wl,
                    "risk" if _hijack_path_risk(v) else "risk", "Winlogon " + nm + " 默认不存在，被写入通常意味着登录劫持")
        dbg = _hk_str(HKLM, wl, "DebugServerCommand").strip()
        if dbg and dbg.lower() != "no":
            add("winlogon", "DebugServerCommand", "Winlogon DebugServerCommand", dbg, "HKLM\\" + wl, "risk",
                "Winlogon DebugServerCommand 默认应为 no")
        vma = _hk_str(HKLM, wl, "VMApplet").strip()
        if vma and vma.lower() != "systempropertiesperformance.exe /pagefile":
            add("winlogon", "VMApplet", "Winlogon VMApplet", vma, "HKLM\\" + wl,
                "risk" if _hijack_path_risk(vma) else "warn", "VMApplet 默认是 SystemPropertiesPerformance.exe /pagefile")
        # 5) 用户登录脚本环境变量
        mpr = _hk_str(HKCU, r"Environment", "UserInitMprLogonScript").strip()
        if mpr:
            add("logon_script", "UserInitMprLogonScript", "登录脚本环境变量 UserInitMprLogonScript", mpr,
                r"HKCU\Environment", "risk" if _hijack_path_risk(mpr) else "warn",
                "UserInitMprLogonScript 会在每次登录时运行；正常个人系统默认不设置")
        # 6) 启动目录被重定向（User Shell Folders / Shell Folders）
        appdata = os.environ.get("APPDATA") or ""
        progdata = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        exp_user_start = os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup")
        exp_common_start = os.path.join(progdata, r"Microsoft\Windows\Start Menu\Programs\Startup")
        for hive_name, hive, root in (("HKCU", HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer"),
                                      ("HKLM", HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer")):
            for sub in ("User Shell Folders", "Shell Folders"):
                usf = _hk_values(hive, root + "\\" + sub)
                if hive == HKCU or sub == "User Shell Folders":
                    act = usf.get("Startup") or ""
                    if _startup_redirect_bad(act, exp_user_start):
                        add("startup_redirect", f"{hive}\\{sub}\\Startup", f"启动文件夹被重定向（{hive} {sub}）", act,
                            f"{hive}\\{root}\\{sub}", "risk" if _hijack_path_risk(act) else "risk",
                            "用户 Startup 目录被改到非常规位置，开机启动的文件会被转移到别处")
                actc = usf.get("Common Startup") or ""
                if _startup_redirect_bad(actc, exp_common_start):
                    add("startup_redirect", f"{hive}\\{sub}\\Common Startup", f"公共启动文件夹被重定向（{hive} {sub}）", actc,
                        f"{hive}\\{root}\\{sub}", "risk" if _hijack_path_risk(actc) else "risk",
                        "公共 Startup 目录被改到非常规位置")
        # 7) Active Setup 自启动 StubPath（只列可疑：可写目录 / 临时目录 / 脚本宿主 / 网络地址）
        for root, tag in ((r"SOFTWARE\Microsoft\Active Setup\Installed Components", "64"),
                          (r"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components", "32")):
            n_hit = 0
            for nm in _hk_subkeys(HKLM, root, 300):
                sp = _hk_str(HKLM, root + "\\" + nm, "StubPath").strip()
                if not sp or sp.lower() == "u":
                    continue
                if _hijack_cmd_suspicious(sp):
                    add("active_setup", f"{tag}:{nm}", "Active Setup 可疑 StubPath", sp, "HKLM\\" + root + "\\" + nm,
                        "risk", "Active Setup 的 StubPath 指向可写/临时目录或脚本宿主，会在新用户首次登录时运行")
                    n_hit += 1
                    if n_hit >= 10:
                        break
        # 8) LSA 通知包
        pkgs = _hk_multi(HKLM, r"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages")
        for p in pkgs:
            if p.strip().lower() not in ("scecli",):
                add("lsa_notification", "Notification Packages", "LSA 通知包", p, r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                    "risk" if _hijack_path_risk(p) else "warn", "LSA 通知包默认只有 scecli；多出来的模块会被 lsass 加载")
        # 9) 打印监视器（打印服务加载其 DLL）
        pm_root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors"
        for nm in _hk_subkeys(HKLM, pm_root, 100):
            if nm.strip().lower() in _PRINT_MONITOR_BUILTIN:
                continue
            drv = _hk_str(HKLM, pm_root + "\\" + nm, "Driver").strip()
            add("print_monitor", nm, "第三方打印监视器", drv or "(无 Driver)", "HKLM\\" + pm_root + "\\" + nm,
                "risk" if _hijack_path_risk(drv) else "warn",
                "非系统自带打印监视器会随打印服务加载 DLL；若是打印机/虚拟打印软件自带可忽略，否则请核对")
        # 10) NetSh 助手（只列可疑路径）
        for nm, val in _hk_values(HKLM, r"SOFTWARE\Microsoft\NetSh").items():
            if _hijack_path_risk(val) == "risk" or (os.path.isabs(val.strip('"')) and not _is_under_sysroot(val)):
                add("netsh", nm, "NetSh 助手 DLL", val, r"HKLM\SOFTWARE\Microsoft\NetSh",
                    "risk" if _hijack_path_risk(val) else "warn", "NetSh 助手指向非常规 DLL 路径")
        # 11) 时间提供程序（非系统 DLL）
        tp_root = r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders"
        for nm in _hk_subkeys(HKLM, tp_root, 40):
            dll = _hk_str(HKLM, tp_root + "\\" + nm, "DllName").strip()
            if not dll:
                continue
            full = os.path.expandvars(dll.strip('"'))
            if _hijack_path_risk(dll) == "risk" or (os.path.isabs(full) and not _is_under_sysroot(full)):
                add("time_provider", nm, "时间提供程序", dll, r"HKLM\\" + tp_root + "\\" + nm,
                    "risk" if _hijack_path_risk(dll) else "warn", "时间提供程序加载了系统目录以外的 DLL")
    except Exception:
        pass
    return pts


def _task_noise(key: str, info: dict) -> str:
    """系统 / 应用自动维护的计划任务噪声分类；返回非空表示不应进入告警时间线。

    · self：本工具自身及其自愈任务（SilverFoxSentinelHeal 等）
    · com_handler：Windows SoftLanding（Spotlight/资讯建议）等由系统按内容生成的 COM 处理任务（无命令行动作）
    · ms_updater：Microsoft Edge / EdgeUpdate 自带更新与体验任务（微软签名程序）
    """
    k = str(key or "").lower()
    act = str((info or {}).get("action") or "").strip()
    low = act.lower()
    if "silverfoxsentinel" in k or "车干的检测工具" in k or "silverfoxsentinel" in low:
        return "self"
    if k.startswith("\\softlanding\\") or "\\softlanding\\" in k:
        return "com_handler"
    if not act:
        return "com_handler"
    if any(x in low for x in ("\\microsoft\\edge\\", "microsoftedgeupdate", "\\edgeupdate\\", "platform_experiences_helper")):
        return "ms_updater"
    if "\\windows\\system32\\" in low and any(x in low for x in ("usoclient", "microsoftedgeupdate", "edgeupdate")):
        return "ms_updater"
    return ""


def _baseline_findings(cur: dict) -> list[dict]:
    """首次运行只报“本身即高危”的持久化异常；普通已有启动项/扩展/COM 仅纳入基线。"""
    out = []
    wmi = cur.get("wmi") or {}
    if wmi.get("cmdline") or wmi.get("script"):
        out.append(_f("PS008", "critical", "存在 WMI 事件订阅消费者（可执行命令/脚本）",
                      f"CommandLine={wmi.get('cmdline')} Script={wmi.get('script')}",
                      "WMI 永久事件订阅是银狐常用持久化方式；确认来源后禁用任务并隔离对应脚本/程序"))
    elif wmi.get("filters") or wmi.get("bindings"):
        out.append(_f("PS008", "high", "存在非默认 WMI 事件订阅",
                      f"filters={wmi.get('filters')} bindings={wmi.get('bindings')}",
                      "核对是否为你自己安装的运维/监控软件；否则按持久化后门处理"))
    wl = cur.get("winlogon") or {}
    shell = str(wl.get("Shell") or "").strip()
    userinit = str(wl.get("Userinit") or "").strip()
    if shell and shell.lower() != "explorer.exe":
        out.append(_f("PS002", "critical", "Winlogon Shell 被修改", f"Shell = {shell!r}",
                      "正常应为 explorer.exe；被修改通常意味着登录即执行木马"))
    if userinit and "userinit.exe" not in userinit.lower():
        out.append(_f("PS002", "critical", "Winlogon Userinit 被修改", f"Userinit = {userinit!r}",
                      "正常包含 C:\\Windows\\system32\\userinit.exe；请核对并还原"))
    if int((cur.get("appinit") or {}).get("LoadAppInit_DLLs") or 0) and str(cur.get("appinit", {}).get("AppInit_DLLs") or "").strip():
        out.append(_f("PS003", "high", "AppInit_DLLs 注入已启用",
                      f"{cur.get('appinit')}", "全局加载 DLL 易被木马滥用；如非必要请清空并关闭 LoadAppInit_DLLs"))
    for k, v in (cur.get("ifeo") or {}).items():
        if _cmd_risky(v) or str(v or "").strip().lower().endswith((".exe", ".bat", ".cmd", ".ps1")):
            # 已有 IFEO 通常是你自己设置的调试器；仅对位于可写目录/带命令解释器的项首轮提醒
            if any(m in str(v).lower() for m in WRITABLE_MARKERS) or re.search(r"(?i)powershell|cmd\.exe|wscript|mshta", str(v)):
                out.append(_f("PS004", "high", "存在可疑的 IFEO Debugger 劫持项", f"{k} → {v}"))
    for k, v in (cur.get("tasks") or {}).items():
        if _task_noise(k, v):
            continue
        act = str((v or {}).get("action") or "")
        if act and _cmd_risky(act):
            out.append(_f("PS010", "high", "存在高风险计划任务", f"{k} -> {act[:300]}",
                          "计划任务动作含脚本宿主/编码/可写目录等高危特征，请核对来源，未知任务请禁用并删除"))
    for key, info in (cur.get("com") or {}).items():
        if _com_suspicious(info):
            out.append(_f("PS005", "high", "HKCU COM 劫持指向可写/解释器路径",
                          f"{key} → {(info or {}).get('raw') or (info or {}).get('exe')}",
                          "用户级 CLSID 覆盖会随宿主进程加载 DLL；确认后删除对应 HKCU\\Software\\Classes\\CLSID 键"))
    for hk, hv in (cur.get("hijack") or {}).items():
        htyp = str(hk).split("|", 1)[0]
        out.append(_f("PS014", "high" if (htyp in _HIJACK_HIGH_TYPES or _cmd_risky(str(hv))) else "medium",
                      "系统登录/劫持点异常（首次基线发现）", f"{hk} = {str(hv)[:220]}",
                      "该位置会在登录或进程启动/打印/时间同步时自动加载；正常系统默认为空或默认值，请核对来源"))
    return out


def diff_snapshots(prev: dict | None, cur: dict) -> list[dict]:
    out = []
    if prev is None:
        return _baseline_findings(cur)
    # 1. Run / RunOnce
    pr, cr = _norm_run(prev), _norm_run(cur)
    for k, v in cr.items():
        if k not in pr:
            lvl = "high" if _cmd_risky(v) else "medium"
            out.append(_f("PS001", lvl, "启动项新增", f"{k} = {str(v)[:300]}",
                          "新增自动启动项可能是软件安装或持久化；确认发布者与路径"))
    # 2. Winlogon
    pw, cw = prev.get("winlogon") or {}, cur.get("winlogon") or {}
    for name in ("Shell", "Userinit"):
        if str(pw.get(name) or "") != str(cw.get(name) or ""):
            out.append(_f("PS002", "critical", f"Winlogon {name} 被修改",
                          f"原值 {pw.get(name)!r} → 新值 {cw.get(name)!r}；立即确认是否你本人修改"))
    # 3. AppInit
    if prev.get("appinit") != cur.get("appinit"):
        out.append(_f("PS003", "high", "AppInit_DLLs 配置被修改",
                      f"原 {prev.get('appinit')} → 新 {cur.get('appinit')}"))
    # 4. IFEO
    pi, ci = prev.get("ifeo") or {}, cur.get("ifeo") or {}
    for k, v in ci.items():
        if pi.get(k) != v:
            out.append(_f("PS004", "high", "IFEO Debugger 被写入/修改",
                          f"{k} Debugger={v}"))
    # 5. COM
    pc, cc = prev.get("com") or {}, cur.get("com") or {}
    # 只比较注册表原始值 raw：解析器改进（例如修正含空格路径）不应被当成「COM 变化」告警
    def _com_sig(x):
        return str((x or {}).get("raw") or (x or {}).get("path") or (x or {}).get("exe") or "")
    for k, v in cc.items():
        if k not in pc or _com_sig(pc.get(k)) != _com_sig(v):
            raw = _com_sig(v)
            lvl = "high" if _com_suspicious(v) else "medium"
            out.append(_f("PS005", lvl, "HKCU COM 劫持新增/变化",
                          f"{k} → {raw}（原 {_com_sig(pc.get(k))}）"))
    # 6. Startup
    ps, cs = set(prev.get("startup") or []), set(cur.get("startup") or [])
    for fp in sorted(cs - ps):
        out.append(_f("PS006", "medium", "启动文件夹新增文件", fp))
    # 7. Browser extension
    pb, cb = prev.get("browser_ext") or {}, cur.get("browser_ext") or {}
    for k, v in cb.items():
        if k not in pb or (pb.get(k) or {}).get("version") != (v or {}).get("version"):
            danger = set((v or {}).get("dangerous") or [])
            lvl = "high" if danger & DANGEROUS_PERMS else "medium"
            out.append(_f("PS007", lvl, "浏览器扩展新增/更新",
                          f"{v.get('browser')} {v.get('name')} ({k}) v{v.get('version')} 高危权限：{sorted(danger)}"))
    # 8. WMI
    pwmi = prev.get("wmi") or {}
    cwmi = cur.get("wmi") or {}
    if cwmi.get("cmdline") != pwmi.get("cmdline") or cwmi.get("script") != pwmi.get("script"):
        out.append(_f("PS008", "critical", "WMI 事件消费者新增/变化",
                      f"cmd={cwmi.get('cmdline')} script={cwmi.get('script')}"))
    elif (cwmi.get("filters") != pwmi.get("filters") or cwmi.get("bindings") != pwmi.get("bindings")):
        out.append(_f("PS008", "high", "WMI 事件订阅过滤器/绑定变化",
                      f"filters={cwmi.get('filters')} bindings={cwmi.get('bindings')}"))
    # 9. BITS
    # 旧基线没有 tasks 键（升级迁移）：首轮只把现有任务纳入基线，不报“新增”，避免误报全盘任务
    if "tasks" in prev:
        pt, ct = prev.get("tasks") or {}, cur.get("tasks") or {}
        for k, v in ct.items():
            if k in pt:
                continue
            if _task_noise(k, v):
                continue
            act = str((v or {}).get("action") or "")
            lvl = "high" if _cmd_risky(act) else "medium"
            out.append(_f("PS010", lvl, "计划任务新增", f"{k} -> {act[:300]}",
                          "新增计划任务可能是软件安装或持久化；请核对任务动作与创建来源，未知任务请禁用并删除"))
    if "tasks" in prev:
        _pt2, _ct2 = prev.get("tasks") or {}, cur.get("tasks") or {}
        for _k, _v in _ct2.items():
            _ov = _pt2.get(_k)
            if not isinstance(_ov, dict):
                continue
            if _task_noise(_k, _v):
                continue
            _oa = str(_ov.get("action") or "")
            _na = str((_v or {}).get("action") or "")
            if _na and _oa != _na:
                _lvl = "high" if (_cmd_risky(_na) or _cmd_risky(_oa)) else "medium"
                out.append(_f("PS011", _lvl, "计划任务被修改", f"{_k} -> {_na[:300]}",
                              "既有计划任务动作被修改可能是持久化或劫持；请核对任务动作与创建来源"))
    if "services" in prev:
        _psv, _csv = prev.get("services") or {}, cur.get("services") or {}
        for _k, _v in _csv.items():
            _v = _v or {}
            _img = str(_v.get("image") or "")
            _is_drv = bool(int(_v.get("type") or 0) & 3)
            _risky = _cmd_risky(_img) or any(m in _img.lower() for m in WRITABLE_MARKERS)
            _ov = _psv.get(_k)
            if not isinstance(_ov, dict):
                _lvl = "high" if (_is_drv or _risky) else "medium"
                out.append(_f("PS012", _lvl, "系统服务/驱动注册新增", f"{_k} -> {_img[:300]}",
                              "新增服务/驱动可能是软件安装或持久化；请核对 ImagePath 与数字签名来源"))
            elif str(_ov.get("image") or "") != _img or int(_ov.get("type") or 0) != int(_v.get("type") or 0):
                _lvl = "high" if (_is_drv or _risky) else "medium"
                out.append(_f("PS013", _lvl, "系统服务/驱动注册被修改",
                              f"{_k} -> {_img[:300]} (原 {str(_ov.get('image') or '')[:160]})",
                              "服务/驱动注册表项被修改可能是持久化或劫持；请核对来源"))
    # 10. 深度劫持点（屏保 / AppCertDlls / BootExecute / Winlogon 扩展值 / 登录脚本 / 启动目录重定向 /
    #     Active Setup / LSA 通知包 / 打印监视器 / NetSh / 时间提供程序）——旧基线没有该键时首轮静默纳入基线
    if "hijack" in prev:
        ph, ch = prev.get("hijack") or {}, cur.get("hijack") or {}
        for _k, _v in ch.items():
            if ph.get(_k) == _v:
                continue
            _typ = str(_k).split("|", 1)[0]
            _lvl = "high" if (_typ in _HIJACK_HIGH_TYPES or _cmd_risky(str(_v))) else "medium"
            out.append(_f("PS014", _lvl, "持久化劫持点新增/变化", f"{_k} -> {str(_v)[:240]}",
                          "屏保 / AppCertDlls / BootExecute / Winlogon 扩展值 / 登录脚本 / 启动目录重定向 / Active Setup / LSA 通知包 / 打印监视器 / NetSh / 时间提供程序位置被写入；请核对是否本人或正规软件所为"))
    pbits, cbits = prev.get("bits") or [], cur.get("bits") or []
    seen_p = {(b.get("name"), b.get("owner")) for b in pbits if isinstance(b, dict)}
    for b in cbits:
        if not isinstance(b, dict):
            continue
        if (b.get("name"), b.get("owner")) not in seen_p:
            out.append(_f("PS009", "low", "BITS 后台传输任务新增",
                          f"{b.get('name')} state={b.get('state')} owner={b.get('owner')}",
                          "后台传输任务变化噪声较大，仅面板展示不进入告警时间线；如来源未知请人工核查"))
    return out


class PersistScanner:
    def __init__(self, baseline_file: str | None = None, collector=None):
        self.baseline_file = baseline_file or paths.secure_state_file("persist_baseline.json")
        self._collector = collector or collect_snapshot
        self.prev: dict | None = None
        self.initialized = False
        self.last_scan = 0.0
        self.last_error = ""
        self.last_findings: list[dict] = []
        self.total = 0
        self._seen: set[str] = set()
        self._loaded = False
        self.last_collect_ms = 0

    def _load(self):
        if self._loaded:
            return
        self._loaded = True
        try:
            with open(self.baseline_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.prev = d
                self.initialized = True
        except Exception:
            self.prev = None
            self.initialized = False

    def _save(self, cur: dict):
        try:
            os.makedirs(os.path.dirname(self.baseline_file), exist_ok=True)
            tmp = self.baseline_file + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cur, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.baseline_file)
            return True
        except Exception:
            return False

    def poll(self, force: bool = True) -> list[dict]:
        self._load()
        t0 = time.time()
        try:
            cur = self._collector()
            if not isinstance(cur, dict):
                raise ValueError("collector 返回非 dict")
        except Exception as e:
            self.last_error = f"collect: {e}"[:200]
            return []
        self.last_collect_ms = int((time.time() - t0) * 1000)
        findings = diff_snapshots(self.prev, cur)
        new = []
        for f in findings:
            key = f.get("rule_id", "") + "|" + str(f.get("evidence", ""))[:200]
            if key in self._seen:
                continue
            self._seen.add(key)
            new.append(f)
        self._save(cur)
        self.prev = cur
        self.initialized = True
        self.last_scan = time.time()
        self.last_error = ""
        if new:
            self.last_findings = (new + self.last_findings)[:60]
            self.total += len(new)
        return new

    def status(self) -> dict:
        self._load()
        cur = self.prev or {}

        def _c(name):
            x = cur.get(name)
            return len(x) if hasattr(x, "__len__") else 0

        return {
            "initialized": self.initialized,
            "last_scan": self.last_scan,
            "collect_ms": self.last_collect_ms,
            "last_error": self.last_error,
            "counts": {
                "run": _c("run"), "startup": _c("startup"), "com": _c("com"),
                "browser_ext": _c("browser_ext"), "ifeo": _c("ifeo"),
                "wmi_filters": len((cur.get("wmi") or {}).get("filters") or []),
                "wmi_consumers": len((cur.get("wmi") or {}).get("cmdline") or []) + len((cur.get("wmi") or {}).get("script") or []),
                "bits": len(cur.get("bits") or []),
                "tasks": len(cur.get("tasks") or {}),
                "services": len(cur.get("services") or {}),
            },
            "total_findings": self.total,
            "findings": list(self.last_findings[:30]),
        }
