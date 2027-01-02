# -*- coding: utf-8 -*-
"""启动与登录项管理（2026-12-22 新增）。

列出开机/登录会自动运行的东西：
  · 注册表 Run / RunOnce / Policies Run（HKCU、HKLM 64/32 位）
  · 启动文件夹（用户 + 公共，.lnk 解析目标）
  · 登录/开机触发的第三方计划任务
  · 自动启动服务（Start=2，含我们禁用后记录在案的）
  · 只读登录点：Winlogon Shell/Userinit、IFEO 调试器、COM 劫持、WMI 事件订阅
安全禁用/恢复：
  · Run 值：备份原值/类型到安全状态目录后删除，可恢复
  · 启动文件夹文件：移到数据目录 startup_disabled/，可移回
  · 计划任务：schtasks /Change /DISABLE，可 /ENABLE
  · 服务：sc config start= disabled，按原 Start/延迟标记恢复
  · 所有禁用记录存 secure_state_file("startup_state.json")，支持单项恢复与全部恢复
边界：同权限管理员可以改回；这里不做驱动/内核级拦截，也不删除任何文件。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
import time
import winreg

import paths

CREATE_NO_WINDOW = 0x08000000
_HIVE = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
_CACHE_TTL = 15.0
_CACHE = {"ts": 0.0, "data": None}
_LOCK = threading.RLock()
_SIG_CACHE: dict[str, tuple] = {}
_SIG_LOCK = threading.Lock()
_RISKY_HARD_RE = re.compile(
    r"(-enc(odedcommand)?\b|-windowstyle\s+hidden|-w\s+hidden\b|frombase64string|"
    r"\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\|https?://)", re.I
)
_SCRIPT_HOST_RE = re.compile(
    r"(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd(\.exe)?[\"']?\s*/c)", re.I
)
_RISKY_RE = re.compile(_RISKY_HARD_RE.pattern + "|" + _SCRIPT_HOST_RE.pattern, re.I)
_DISK_TTL = 15 * 60.0
_REFRESH_GATE = {"ts": 0.0}
_USER_WRITABLE_RE = re.compile(
    r"^(?:[a-z]:\\)?(?:users\\[^\\]+\\(?:appdata|downloads|desktop|documents)|"
    r"programdata\\|users\\public\\|windows\\temp\\|temp\\)", re.I
)
_SELF_RE = re.compile(r"(silverfox|车干的检测工具|chegan)", re.I)

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "用户登录启动项（HKCU Run）", "run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "用户一次性启动项（HKCU RunOnce）", "run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "所有用户登录启动项（HKLM Run）", "run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "所有用户一次性启动项（HKLM RunOnce）", "run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "32 位程序登录启动项（HKLM Run）", "run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "32 位程序一次性启动项（HKLM RunOnce）", "run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "策略启动项（HKLM Policies Run）", "run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "策略启动项（HKCU Policies Run）", "run"),
]


def _state_file() -> str:
    try:
        return paths.secure_state_file("startup_state.json", migrate=False)
    except Exception:
        return os.path.join(paths.DATA_DIR, "startup_state.json")


def _disabled_dir() -> str:
    return os.path.join(paths.DATA_DIR, "startup_disabled")


def _load_state() -> dict:
    try:
        with open(_state_file(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("disabled"), dict):
            return d
    except Exception:
        pass
    return {"disabled": {}}


def _save_state(st: dict) -> bool:
    p = _state_file()
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, p)
        return True
    except Exception:
        return False


def _item_id(kind: str, *parts) -> str:
    h = hashlib.sha1(("|".join([kind] + [str(x) for x in parts])).encode("utf-8", "replace")).hexdigest()
    return h[:16]


def _sysroot() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _fuel_expand(p: str) -> str:
    s = str(p or "").strip()
    if s.startswith("\\??\\"):
        s = s[4:]
    if s.lower().startswith("\\systemroot\\"):
        s = _sysroot() + s[len("\\systemroot"):]
    s = os.path.expandvars(s)
    return s.strip().strip('"')


def _extract_exe(cmd: str) -> str:
    s = str(cmd or "").strip()
    if not s:
        return ""
    if s.startswith('"'):
        end = s.find('"', 1)
        exe = s[1:end] if end > 0 else s.strip('"')
    else:
        low = s.lower()
        best = None
        for ext in (".exe", ".com", ".bat", ".cmd", ".sys", ".dll", ".scr", ".lnk"):
            i = low.find(ext)
            if i >= 0:
                j = i + len(ext)
                if best is None or j < best:
                    best = j
        if best:
            exe = s[:best].strip().strip('"')
        else:
            exe = s.split()[0].strip('"')
    return _fuel_expand(exe)


def _is_under(path: str, root: str) -> bool:
    try:
        p = os.path.normcase(os.path.abspath(path))
        r = os.path.normcase(os.path.abspath(root))
        return p == r or p.startswith(r.rstrip("\\/") + os.sep)
    except Exception:
        return False


def _is_user_writable(exe: str) -> bool:
    if not exe:
        return False
    full = os.path.normcase(exe)
    parts = [x for x in full.split("\\") if x]
    if len(parts) >= 4 and parts[0].endswith(":") and parts[1] == "users" and parts[2] not in (
            "public", "default", "default user", "all users"):
        tail = "\\".join(parts[3:])
        if tail.startswith(("appdata\\", "downloads\\", "desktop\\", "documents\\")):
            return True
    if "\\programdata\\" in full or "\\windows\\temp\\" in full or "\\users\\public\\" in full:
        return True
    return False


def _ps_json(script: str, timeout: int = 25):
    """跑一段 PowerShell 并解析 JSON。脚本里只有常量，不拼用户输入。

    优先走 winapi.run_ps：子进程 PID 登记进 _OWN_CHILDREN 并放进 Job，
    不会被本工具自己误报成可疑 PowerShell，也不会在主进程退出后留下孤儿。
    """
    txt = ""
    try:
        import winapi
        txt = winapi.run_ps(script, timeout=timeout) or ""
    except Exception:
        txt = ""
    if not txt.strip():
        ps = paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        try:
            r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", script],
                               capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
            txt = (r.stdout or b"").decode("mbcs", "replace")
        except Exception:
            return None
    i = txt.find("{")
    if i < 0:
        i = txt.find("[")
    if i < 0:
        return None
    try:
        return json.loads(txt[i:])
    except Exception:
        return None


_TASKS_LNKS_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$tasks=@()
try {
  foreach($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })){
    $tr=@($t.Triggers | ForEach-Object { [string]$_.CimClass.CimClassName })
    $hit=@($tr | Where-Object { $_ -match 'Logon|Boot|Registration' })
    if($hit.Count -gt 0){
      $acts=@($t.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() })
      $tasks += [ordered]@{name=[string]$t.TaskName; path=[string]$t.TaskPath; state=[string]$t.State; action=($acts -join ' ; '); author=[string]$t.Author; triggers=($hit -join ','); user=[string]$t.Principal.UserId}
    }
  }
} catch {}
$lnks=@{}
try {
  $ws=New-Object -ComObject WScript.Shell
  $dirs=@((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
  foreach($d in $dirs){
    if(Test-Path -LiteralPath $d){
      foreach($f in (Get-ChildItem -LiteralPath $d -File -Filter *.lnk)){
        try{
          $s=$ws.CreateShortcut($f.FullName)
          $lnks[[string]$f.FullName]=[ordered]@{target=[string]$s.TargetPath; args=[string]$s.Arguments}
        }catch{}
      }
    }
  }
} catch {}
ConvertTo-Json -InputObject ([ordered]@{tasks=$tasks; lnks=$lnks}) -Compress -Depth 4
"""


_SIG_DISK_LOADED = False


def _sig_disk_file() -> str:
    return os.path.join(paths.DATA_DIR, "startup_sigcache.json")


def _sig_disk_load() -> None:
    """首次用时把上次的 Authenticode 结果读进内存（按 mtime_ns + size 失效）。"""
    global _SIG_DISK_LOADED
    if _SIG_DISK_LOADED:
        return
    _SIG_DISK_LOADED = True
    try:
        with open(_sig_disk_file(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            for k, v in d.items():
                if isinstance(v, dict) and isinstance(v.get("r"), dict) and "m" in v and "s" in v:
                    key = str(k)
                    if key not in _SIG_CACHE:
                        _SIG_CACHE[key] = ((int(v["m"]), int(v["s"])), v["r"])
    except Exception:
        pass


def _sig_disk_save() -> None:
    p = _sig_disk_file()
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        payload = {}
        for k, (tok, r) in list(_SIG_CACHE.items())[:800]:
            if isinstance(tok, tuple) and len(tok) == 2 and isinstance(r, dict):
                payload[k] = {"m": int(tok[0]), "s": int(tok[1]), "r": r}
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, p)
    except Exception:
        pass


def _sig_lookup(paths_list: list) -> dict:
    _sig_disk_load()
    need = []
    for p in paths_list:
        if not p:
            continue
        try:
            if not os.path.isfile(p):
                continue
            st = os.stat(p)
            token = (st.st_mtime_ns, st.st_size)
        except Exception:
            continue
        key = os.path.normcase(p)
        hit = _SIG_CACHE.get(key)
        if not hit or hit[0] != token:
            need.append((key, p, token))
    if need:
        uniq = list({p for _, p, _ in need})
        try:
            import winapi
            res = winapi.verify_signatures(uniq, timeout=60)
        except Exception:
            res = {}
        changed = False
        with _SIG_LOCK:
            for key, p, token in need:
                r = res.get(p.lower()) or res.get(key) or {}
                if r:
                    _SIG_CACHE[key] = (token, r)
                    changed = True
        if changed:
            _sig_disk_save()
    out = {}
    for p in paths_list:
        if not p:
            continue
        hit = _SIG_CACHE.get(os.path.normcase(p))
        if hit and hit[1]:
            out[os.path.normcase(p)] = hit[1]
    return out


def _sig_info(exe: str, sigmap: dict) -> tuple:
    if not exe:
        return "", ""
    r = sigmap.get(os.path.normcase(exe))
    if not r:
        return "", ""
    kind = str(r.get("kind") or "")
    cn = str(r.get("cn") or r.get("signer") or "")
    if kind == "unsigned":
        return "unsigned", "未签名"
    if kind == "ok":
        return "ok", cn or "签名有效"
    if kind == "forged":
        return "forged", cn or "签名异常"
    if kind == "untrusted":
        return "untrusted", cn or "签名不受信任"
    return kind or "unknown", cn or (r.get("status_zh") or "校验异常")


def _assess(cmd: str, exe: str, sigkind: str, publisher: str, exists: bool) -> tuple:
    """返回 (risk, reason)。risk: risk / warn / ok / info。

    2026-12-28 调优：脚本宿主 / 命令行解释器单独出现只算留意（很多自用脚本用它启动）；
    只有同时命中隐藏窗口 / 编码参数 / 临时目录 / 公共目录 / 网络地址才判可疑。
    """
    c = str(cmd or "")
    if _RISKY_HARD_RE.search(c):
        return "risk", "启动命令包含隐藏窗口 / 编码参数 / 临时目录 / 网络地址等高危特征"
    if _SCRIPT_HOST_RE.search(c):
        return "warn", "通过脚本宿主或命令行解释器启动（单独出现只算留意；配合隐藏窗口 / 编码 / 临时目录 / 网络地址才判可疑）"
    if exe and not exists and not exe.lower().startswith(("http://", "https://")):
        return "warn", "指向的程序文件当前不存在"
    if sigkind == "forged":
        return "risk", "数字签名被篡改或伪造"
    if sigkind == "unsigned" and _is_user_writable(exe):
        return "risk", "未签名程序且位于用户可写目录"
    if _is_user_writable(exe):
        if sigkind == "unsigned":
            return "warn", "位于用户可写目录"
        return "ok", ""
    if sigkind == "unsigned":
        return "warn", "未签名程序"
    if sigkind == "untrusted":
        return "warn", "签名证书不受信任"
    return "ok", ""


def _service_path(raw: str) -> str:
    s = _fuel_expand(raw)
    return _extract_exe(s)


def _collect_reg_run(active_ids: list, st: dict) -> list:
    out = []
    dis = st.get("disabled") or {}
    for hive_name, sub, label, kind in RUN_KEYS:
        hive = _HIVE.get(hive_name, winreg.HKEY_LOCAL_MACHINE)
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while i < 500:
                    try:
                        name, val, typ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if typ not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                        continue
                    iid = _item_id("run", hive_name, sub, name)
                    cmd = _fuel_expand(str(val)) if typ == winreg.REG_EXPAND_SZ else str(val)
                    out.append({
                        "id": iid, "kind": "run", "name": str(name), "command": cmd,
                        "location": label, "source": "登录启动项", "enabled": True,
                        "manageable": True, "hive": hive_name, "reg_path": sub,
                        "value": str(val), "type": int(typ), "exe": _extract_exe(cmd),
                    })
                    active_ids.append(iid)
        except Exception:
            continue
    for iid, rec in dis.items():
        if rec.get("kind") != "run" or iid in active_ids:
            continue
        cmd = _fuel_expand(str(rec.get("value") or "")) if int(rec.get("type") or 1) == winreg.REG_EXPAND_SZ else str(rec.get("value") or "")
        out.append({
            "id": iid, "kind": "run", "name": str(rec.get("name") or ""), "command": cmd,
            "location": str(rec.get("label") or "登录启动项"), "source": "登录启动项",
            "enabled": False, "manageable": True, "hive": rec.get("hive") or "HKCU",
            "reg_path": rec.get("reg_path") or "", "value": str(rec.get("value") or ""),
            "type": int(rec.get("type") or 1), "exe": _extract_exe(cmd),
            "disabled_at": rec.get("disabled_at") or "",
        })
    return out


def _startup_dirs() -> list:
    return [
        (os.path.join(os.environ.get("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup"), "当前用户启动文件夹"),
        (os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", r"Microsoft\Windows\Start Menu\Programs\Startup"), "公共启动文件夹"),
    ]


def _collect_startup_files(ps, st: dict) -> list:
    out = []
    dis = st.get("disabled") or {}
    lnks = {}
    try:
        raw_lnks = (ps or {}).get("lnks") or {}
        for k, v in raw_lnks.items():
            lnks[os.path.normcase(str(k))] = v if isinstance(v, dict) else {}
    except Exception:
        lnks = {}
    seen = set()
    for d, label in _startup_dirs():
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except Exception:
            continue
        for fn in names:
            if fn.lower() == "desktop.ini":
                continue
            fp = os.path.join(d, fn)
            if not os.path.isfile(fp):
                continue
            iid = _item_id("startup_file", os.path.normcase(fp))
            seen.add(iid)
            cmd = fp
            exe = fp if fp.lower().endswith((".exe", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js")) else ""
            if fp.lower().endswith(".lnk"):
                lk = lnks.get(os.path.normcase(fp)) or {}
                tgt = str(lk.get("target") or "")
                args = str(lk.get("args") or "")
                if tgt:
                    cmd = (('"' + tgt + '"') if " " in tgt else tgt) + ((" " + args) if args else "")
                    exe = tgt
            out.append({"id": iid, "kind": "startup", "name": fn, "command": cmd,
                        "location": label, "source": "启动文件夹", "enabled": True,
                        "manageable": True, "file": fp, "exe": exe})
    for iid, rec in dis.items():
        if rec.get("kind") != "startup_file" or iid in seen:
            continue
        src = str(rec.get("src") or "")
        out.append({"id": iid, "kind": "startup", "name": os.path.basename(src),
                    "command": src, "location": str(rec.get("label") or "启动文件夹"),
                    "source": "启动文件夹", "enabled": False, "manageable": True,
                    "file": src, "backup": rec.get("backup") or "",
                    "exe": src if src.lower().endswith((".exe", ".bat", ".cmd", ".com", ".scr")) else "",
                    "disabled_at": rec.get("disabled_at") or ""})
    return out


def _collect_tasks(ps, st: dict) -> list:
    out = []
    dis = st.get("disabled") or {}
    raws = (ps or {}).get("tasks") or []
    if isinstance(raws, dict):
        raws = [raws]
    for x in raws:
        if not isinstance(x, dict):
            continue
        name = str(x.get("name") or "").strip()
        path = str(x.get("path") or "\\")
        if not name:
            continue
        full = (path if path.endswith("\\") else path + "\\") + name
        state = str(x.get("state") or "").strip()
        action = str(x.get("action") or "").strip()
        iid = _item_id("task", full.lower())
        enabled = state.lower() != "disabled" and iid not in (st.get("disabled") or {})
        out.append({
            "id": iid, "kind": "task", "name": name, "command": action,
            "location": "登录计划任务 " + path, "source": "登录计划任务",
            "enabled": enabled, "manageable": True, "task_full": full,
            "task_state": state, "triggers": str(x.get("triggers") or ""),
            "author": str(x.get("author") or ""), "exe": _extract_exe(action),
            "disabled_at": (dis.get(iid) or {}).get("disabled_at") or "",
        })
    return out


def _collect_services(st: dict) -> list:
    out = []
    dis = st.get("disabled") or {}
    sysroot = os.path.normcase(_sysroot())
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            n = winreg.QueryInfoKey(k)[0]
            for idx in range(min(n, 1600)):
                try:
                    name = winreg.EnumKey(k, idx)
                except OSError:
                    break
                try:
                    with winreg.OpenKey(k, name) as sk:
                        typ = int(winreg.QueryValueEx(sk, "Type")[0] or 0)
                        if not ((typ & 0x30) or (typ & 0x40)):
                            continue  # 跳过驱动/适配器
                        start = int(winreg.QueryValueEx(sk, "Start")[0] or 4)
                        img = str(winreg.QueryValueEx(sk, "ImagePath")[0] or "")
                        try:
                            disp = str(winreg.QueryValueEx(sk, "DisplayName")[0] or "")
                        except Exception:
                            disp = ""
                        try:
                            delayed = int(winreg.QueryValueEx(sk, "DelayedAutoStart")[0] or 0)
                        except Exception:
                            delayed = 0
                except Exception:
                    continue
                iid = _item_id("service", name.lower())
                rec = dis.get(iid)
                if start != 2 and not rec:
                    continue
                exe = _service_path(img)
                in_win = bool(exe) and os.path.normcase(os.path.abspath(exe)).startswith(sysroot + os.sep) if exe else False
                shown = disp.strip() if disp and not disp.strip().startswith("@") else name
                out.append({
                    "id": iid, "kind": "service", "name": shown,
                    "svc_name": name, "command": _fuel_expand(img),
                    "location": "自动启动服务（" + ("自动" if start == 2 else "已禁用") + (" · 延迟启动" if delayed else "") + "）",
                    "source": "自动启动服务", "enabled": start == 2, "manageable": True,
                    "exe": exe, "microsoft": in_win, "delayed": bool(delayed),
                    "original_start": int((rec or {}).get("original_start") or 2),
                    "disabled_at": (rec or {}).get("disabled_at") or "",
                })
    except Exception:
        pass
    return out


def _collect_other(st: dict, persist_snapshot: dict | None) -> list:
    out = []
    wl_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for nm, default in (("Shell", "explorer.exe"), ("Userinit", r"C:\Windows\system32\userinit.exe,")):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, wl_base) as k:
                v = str(winreg.QueryValueEx(k, nm)[0] or "")
        except Exception:
            v = default
        suspicious = bool(_RISKY_RE.search(v)) or (nm == "Shell" and v.strip().lower() != "explorer.exe") or (nm == "Userinit" and "userinit.exe" not in v.lower())
        out.append({"id": _item_id("other", "winlogon", nm), "kind": "other", "name": "Winlogon\\" + nm,
                    "command": v, "location": "Winlogon 登录初始化", "source": "其他登录点",
                    "enabled": True, "manageable": False, "exe": _extract_exe(v),
                    "risk_hint": ("risk", "登录初始化被改成了非默认命令") if suspicious else ("ok", "")})
    ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_base) as k:
            for idx in range(min(winreg.QueryInfoKey(k)[0], 1500)):
                try:
                    sub = winreg.EnumKey(k, idx)
                except OSError:
                    break
                try:
                    with winreg.OpenKey(k, ifeo_base + "\\" + sub) as sk:
                        dbg = str(winreg.QueryValueEx(sk, "Debugger")[0] or "")
                except Exception:
                    continue
                if not dbg:
                    continue
                out.append({"id": _item_id("other", "ifeo", sub), "kind": "other", "name": "IFEO\\" + sub,
                            "command": dbg, "location": "映像劫持（IFEO Debugger）", "source": "其他登录点",
                            "enabled": True, "manageable": False, "exe": _extract_exe(dbg),
                            "risk_hint": ("risk", "设置了 IFEO Debugger：可劫持指定程序的启动")})
    except Exception:
        pass
    snap = persist_snapshot if isinstance(persist_snapshot, dict) else {}
    try:
        wmi = snap.get("wmi") or {}
        if isinstance(wmi, dict):
            for it in (wmi.get("filters") or [])[:10]:
                nm = it.get("name") if isinstance(it, dict) else str(it)
                out.append({"id": _item_id("other", "wmi_filter", nm), "kind": "other", "name": "WMI 事件过滤器：" + str(nm),
                            "command": json.dumps(it, ensure_ascii=False)[:300] if isinstance(it, dict) else str(it)[:300],
                            "location": "WMI 事件订阅", "source": "其他登录点", "enabled": True, "manageable": False,
                            "exe": "", "risk_hint": ("warn", "存在 WMI 事件订阅，请核对是否为本人/正规软件创建")})
            for it in (wmi.get("cmdline") or [])[:10] + (wmi.get("script") or [])[:10]:
                nm = it.get("name") if isinstance(it, dict) else str(it)
                out.append({"id": _item_id("other", "wmi_consumer", nm), "kind": "other", "name": "WMI 消费者：" + str(nm),
                            "command": json.dumps(it, ensure_ascii=False)[:300] if isinstance(it, dict) else str(it)[:300],
                            "location": "WMI 事件订阅", "source": "其他登录点", "enabled": True, "manageable": False,
                            "exe": "", "risk_hint": ("warn", "存在 WMI 事件消费者，可被用于无文件持久化")})
        com = snap.get("com") or {}
        if isinstance(com, dict):
            # HKCU COM 覆盖里绝大多数是正规软件的用户级注册（WPS / Steam++ / OpenCode 等）；
            # 只有指向可写目录或脚本解释器的才列为可疑，避免把正常软件全标成“劫持”吓人。
            try:
                import persist as _persist
                _com_bad = _persist._com_suspicious
            except Exception:
                _com_bad = lambda info: False
            for key, it in list(com.items())[:200]:
                try:
                    if not _com_bad(it if isinstance(it, dict) else {"raw": str(it)}):
                        continue
                except Exception:
                    continue
                exe = it.get("exe") if isinstance(it, dict) else str(it)
                out.append({"id": _item_id("other", "com", key), "kind": "other", "name": "可疑 COM 覆盖：" + str(key)[:60],
                            "command": str(exe)[:300], "location": "当前用户 COM 组件覆盖（HKCU）", "source": "其他登录点",
                            "enabled": True, "manageable": False, "exe": _extract_exe(str(exe)),
                            "risk_hint": ("risk", "HKCU COM 覆盖指向用户可写目录或脚本解释器，可被用于劫持组件加载")})
    except Exception:
        pass
    # 深度劫持点（2027-01-02）：屏保 / AppCertDlls / BootExecute / Winlogon 扩展值 / 登录脚本 /
    # 启动目录重定向 / Active Setup / LSA 通知包 / 打印监视器 / NetSh / 时间提供程序 —— 只读展示
    try:
        import persist as _persist
        for hp in _persist.collect_hijack_points():
            out.append({
                "id": _item_id("other", "hijack", hp.get("type"), hp.get("key")),
                "kind": "other",
                "name": (str(hp.get("label") or "登录/劫持点") + "：" + str(hp.get("key") or ""))[:90],
                "command": str(hp.get("value") or "")[:300],
                "location": str(hp.get("location") or "其他登录点"),
                "source": "其他登录点", "enabled": True, "manageable": False,
                "exe": _extract_exe(str(hp.get("value") or "")),
                "risk_hint": (str(hp.get("risk") or "warn"), str(hp.get("reason") or "")),
            })
    except Exception:
        pass
    return out


def _trust_file() -> str:
    return os.path.join(paths.DATA_DIR, "startup_trust.json")


def _disk_cache_file() -> str:
    return os.path.join(paths.DATA_DIR, "startup_cache.json")


def _load_trust() -> dict:
    try:
        with open(_trust_file(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("items"), dict):
            return d["items"]
    except Exception:
        pass
    return {}


def _save_trust(items_map: dict) -> bool:
    p = _trust_file()
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"items": items_map}, f, ensure_ascii=False)
        os.replace(tmp, p)
        return True
    except Exception:
        return False


def _trust_fp(it: dict) -> str:
    parts = [str(it.get(k) or "") for k in ("kind", "name", "command")]
    return hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()[:20]


def _save_disk_cache(data: dict) -> None:
    try:
        p = _disk_cache_file()
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp.%d" % os.getpid()
        payload = {"ts": data.get("ts") or time.time(), "counts": data.get("counts") or {},
                   "items": data.get("items") or [], "admin": bool(data.get("admin"))}
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, p)
    except Exception:
        pass


def _load_disk_cache() -> dict | None:
    try:
        with open(_disk_cache_file(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("items"), list) and isinstance(d.get("counts"), dict):
            return d
    except Exception:
        pass
    return None


def _refresh_async(persist_snapshot: dict | None = None) -> None:
    """后台重扫一次（用于秒开旧缓存后自动更新）。8 秒内只起一个线程。"""
    now = time.time()
    with _LOCK:
        if now - float(_REFRESH_GATE.get("ts") or 0.0) < 8.0:
            return
        _REFRESH_GATE["ts"] = now

    def _work():
        try:
            list_items(force=True, persist_snapshot=persist_snapshot)
        except Exception:
            pass

    try:
        threading.Thread(target=_work, daemon=True, name="sf-startup-refresh").start()
    except Exception:
        pass


def _apply_trust_overlay(data: dict, trust_map: dict | None = None) -> dict:
    """按信任表重算条目的 risk/trusted 与 counts（不重扫，仅改传入的数据对象）。"""
    if trust_map is None:
        trust_map = _load_trust()
    items = data.get("items") or []
    for it in items:
        if "risk_base" not in it:
            it["risk_base"] = it.get("risk") or "ok"
            it["risk_reason_base"] = it.get("risk_reason") or ""
        rec = trust_map.get(it.get("id") or "")
        if it.get("manageable") and (not it.get("protected")) and rec and rec.get("fp") == _trust_fp(it):
            it["trusted"] = True
            it["trusted_at"] = str(rec.get("time") or "")
            it["risk"] = "ok"
            it["risk_reason"] = "已标记为可信（" + (it["trusted_at"] or "手动") + "）"
        else:
            it["trusted"] = False
            it.pop("trusted_at", None)
            it["risk"] = it.get("risk_base") or "ok"
            it["risk_reason"] = it.get("risk_reason_base") or ""
    c = dict(data.get("counts") or {})   # 复制一份：别改到旧结果共享的 counts 字典
    c["risk"] = len([x for x in items if x.get("risk") == "risk"])
    c["warn"] = len([x for x in items if x.get("risk") == "warn"])
    c["trusted"] = len([x for x in items if x.get("trusted")])
    data["counts"] = c
    order = {"risk": 0, "warn": 1, "info": 2, "ok": 3}
    items.sort(key=lambda x: (order.get(x.get("risk"), 9), 0 if x.get("enabled") else 1,
                              0 if not x.get("microsoft") else 1, x.get("source") or "", (x.get("name") or "").lower()))
    return data


def prewarm(persist_snapshot: dict | None = None) -> dict:
    """服务启动后后台预热：扫一次并写磁盘缓存，用户首次打开启动项页即可秒开。"""
    try:
        return list_items(force=True, persist_snapshot=persist_snapshot)
    except Exception:
        return {"ok": False, "items": [], "counts": {}}


_PS_CACHE_TTL = 300.0


def _ps_cache_file() -> str:
    return os.path.join(paths.DATA_DIR, "startup_tasks_cache.json")


def _tasks_fp() -> str:
    """给计划任务目录 + 启动文件夹做轻量指纹：新增/删除/改动任务文件或快捷方式后缓存自动失效。"""
    h = hashlib.sha1()
    try:
        tdir = os.path.join(_sysroot(), "System32", "Tasks")
        for dp, dn, fn in os.walk(tdir):
            dn.sort()
            fn.sort()
            if os.path.normcase(dp) == os.path.normcase(tdir):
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
    for d, _label in _startup_dirs():
        try:
            for n in sorted(os.listdir(d)):
                fp = os.path.join(d, n)
                try:
                    if os.path.isfile(fp):
                        st = os.stat(fp)
                        h.update(("S|%s|%d|%d\n" % (fp.lower(), st.st_mtime_ns, st.st_size)).encode("utf-8", "replace"))
                except OSError:
                    pass
        except OSError:
            pass
    return h.hexdigest()[:20]


def _load_ps_cache(fp: str):
    try:
        with open(_ps_cache_file(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and d.get("fp") == fp and isinstance(d.get("ps"), dict):
            if 0 <= time.time() - float(d.get("ts") or 0.0) < _PS_CACHE_TTL:
                return d["ps"]
    except Exception:
        pass
    return None


def _save_ps_cache(fp: str, ps: dict) -> None:
    try:
        p = _ps_cache_file()
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"fp": fp, "ts": time.time(), "ps": ps}, f, ensure_ascii=False)
        os.replace(tmp, p)
    except Exception:
        pass


def _invalidate_ps_cache() -> None:
    try:
        os.remove(_ps_cache_file())
    except OSError:
        pass


def list_items(force: bool = False, persist_snapshot: dict | None = None) -> dict:
    now = time.time()
    with _LOCK:
        if not force and _CACHE["data"] is not None and (now - _CACHE["ts"]) < _CACHE_TTL:
            d = dict(_CACHE["data"])
            d["cached"] = True
            d["stale"] = False
            return d
    if not force:
        disk = _load_disk_cache()
        if disk is not None:
            age = now - float(disk.get("ts") or 0.0)
            if 0 <= age < _DISK_TTL:
                _refresh_async(persist_snapshot)
                return {"ok": True, "ts": float(disk.get("ts") or now),
                        "ts_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(disk.get("ts") or now))),
                        "counts": disk.get("counts") or {}, "items": disk.get("items") or [],
                        "cached": True, "stale": True, "refreshing": True, "admin": bool(disk.get("admin"))}
    _fp = _tasks_fp()
    ps = _load_ps_cache(_fp)
    if ps is None:
        ps = _ps_json(_TASKS_LNKS_PS, timeout=25)
        if isinstance(ps, dict):
            _save_ps_cache(_fp, ps)
    st = _load_state()
    with _LOCK:
        active_ids = []
        run_items = _collect_reg_run(active_ids, st)
        startup_items = _collect_startup_files(ps, st)
        task_items = _collect_tasks(ps, st)
        service_items = _collect_services(st)
        other_items = _collect_other(st, persist_snapshot)
        items = run_items + startup_items + task_items + service_items + other_items
        # 裸程序名（如 powershell.exe）补全到 System32，便于校验签名与判断是否存在
        _root = _sysroot()
        for it in items:
            exe = it.get("exe") or ""
            if exe and not any(ch in exe for ch in ("\\", "/")) and not exe.lower().startswith(("http:", "https:")):
                cand = os.path.join(_root, "System32", exe)
                if os.path.isfile(cand):
                    it["exe"] = cand
        # 签名/发布者：只检查非微软服务的 exe + 启动项/任务/其他的 exe
        sig_paths = []
        for it in items:
            if it.get("kind") == "service" and it.get("microsoft"):
                continue
            if it.get("exe") and os.path.isfile(it["exe"]):
                sig_paths.append(it["exe"])
        sigmap = _sig_lookup(sig_paths)
        sysroot = os.path.normcase(_sysroot())
        trust_map = _load_trust()
        for it in items:
            if it.get("kind") == "service" and it.get("microsoft"):
                it["sig"] = "ok"
                it["publisher"] = "Microsoft Windows"
            else:
                sk, pub = _sig_info(it.get("exe") or "", sigmap)
                it["sig"] = sk
                it["publisher"] = pub
                if it.get("kind") == "service" and "microsoft" in (pub or "").lower():
                    it["microsoft"] = True
            # 受保护项：系统自带/系统目录内服务、本工具自身与自愈任务，禁止在本页禁用
            prot_reason = ""
            is_self_item = False
            if it.get("kind") == "service":
                exe_n = os.path.normcase(it.get("exe") or "")
                if it.get("microsoft") or (exe_n and exe_n.startswith(sysroot + os.sep)):
                    prot_reason = "Windows 自带或系统目录内的服务，本页不允许禁用（避免误关系统功能）"
            if not prot_reason:
                blob = " ".join(str(it.get(k) or "") for k in ("name", "command", "task_full", "svc_name", "file"))
                if _SELF_RE.search(blob):
                    prot_reason = "本工具自身或其自愈/守护任务，禁止在这里禁用"
                    is_self_item = True
            it["protected"] = bool(prot_reason)
            it["protected_reason"] = prot_reason
            hint = it.pop("risk_hint", None)
            if hint:
                it["risk"], it["risk_reason"] = hint
            else:
                exists = bool(it.get("exe")) and os.path.isfile(it["exe"]) if it.get("exe") else False
                risk, reason = _assess(it.get("command") or "", it.get("exe") or "", it.get("sig") or "", it.get("publisher") or "", exists)
                it["risk"], it["risk_reason"] = risk, reason
            pub = it.get("publisher") or ""
            if it.get("kind") in ("run", "startup", "task"):
                it["microsoft"] = "microsoft" in pub.lower()
            # 本工具自身任务（受保护）不参与风险/提醒统计，避免自己报自己
            if is_self_item:
                it["risk"] = "ok"
                it["risk_reason"] = "本工具自身任务（受保护，不计入风险）"
            # 记录未叠加信任前的基准评估，供 set_trust 即时重算
            it["risk_base"] = it.get("risk") or "ok"
            it["risk_reason_base"] = it.get("risk_reason") or ""
        _apply_trust_overlay({"items": items, "counts": {}}, trust_map)
        counts = {
            "total": len(items),
            "run": len([x for x in items if x.get("kind") == "run"]) + len([x for x in items if x.get("kind") == "startup"]),
            "task": len(task_items),
            "service": len(service_items),
            "service_third": len([x for x in service_items if not x.get("microsoft")]),
            "other": len(other_items),
            "disabled": len([x for x in items if not x.get("enabled")]),
            "managed_disabled": len(st.get("disabled") or {}),
            "risk": len([x for x in items if x.get("risk") == "risk"]),
            "warn": len([x for x in items if x.get("risk") == "warn"]),
            "trusted": len([x for x in items if x.get("trusted")]),
            "enabled": len([x for x in items if x.get("enabled")]),
        }
        data = {"ok": True, "ts": now, "ts_str": time.strftime("%Y-%m-%d %H:%M:%S"),
                "counts": counts, "items": items, "cached": False, "stale": False,
                "admin": _is_admin()}
        with _LOCK:
            _CACHE["ts"] = now
            _CACHE["data"] = data
        _save_disk_cache(data)
        return dict(data)


def _is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(args: list, timeout: int = 25) -> tuple:
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        txt = (r.stdout + r.stderr).decode("mbcs", "replace").strip()
        return r.returncode, txt[:400]
    except Exception as e:
        return -1, str(e)[:200]


def _find_item(item_id: str, persist_snapshot: dict | None = None) -> dict | None:
    d = list_items(force=True, persist_snapshot=persist_snapshot)
    for it in d.get("items") or []:
        if it.get("id") == item_id:
            return it
    return None


def set_enabled(item_id: str, enable: bool, persist_snapshot: dict | None = None) -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能修改启动项"}
    item_id = str(item_id or "")
    if not item_id:
        return {"ok": False, "msg": "缺少条目编号"}
    with _LOCK:
        it = _find_item(item_id, persist_snapshot)
        if not it:
            return {"ok": False, "msg": "找不到该启动项（可能已被删除或刷新）"}
        if not it.get("manageable"):
            return {"ok": False, "msg": "该登录点风险较高，为安全起见只读展示，不提供自动修改"}
        if not enable and it.get("protected"):
            return {"ok": False, "msg": str(it.get("protected_reason") or "受保护项，不能在这里禁用")}
        st = _load_state()
        if enable:
            ok, msg = _do_enable(it, st)
        else:
            ok, msg = _do_disable(it, st)
        if ok:
            _save_state(st)
            _invalidate_ps_cache()
            _CACHE["ts"] = 0.0
            _CACHE["data"] = None
        return {"ok": ok, "msg": msg, "id": item_id, "enabled": bool(enable)}


def set_trust(item_id: str, trust: bool, persist_snapshot: dict | None = None) -> dict:
    """把某个可管理的启动项标记为可信 / 取消信任。

    信任按 kind + name + command 的指纹绑定：命令被改过之后自动失效，不会把改过的条目继续当可信。
    只需写用户数据目录的 startup_trust.json，不需要管理员权限。
    """
    item_id = str(item_id or "")
    if not item_id:
        return {"ok": False, "msg": "缺少条目编号"}
    with _LOCK:
        data = None
        if _CACHE["data"] is not None:
            data = _CACHE["data"]
        else:
            disk = _load_disk_cache()
            if disk is not None:
                data = {"ok": True, "ts": disk.get("ts"), "ts_str": "", "admin": disk.get("admin"),
                        "counts": dict(disk.get("counts") or {}),
                        "items": [dict(x) for x in (disk.get("items") or [])]}
        it = None
        if data is not None:
            for x in data.get("items") or []:
                if x.get("id") == item_id:
                    it = x
                    break
        if it is None:
            try:
                data = list_items(force=True, persist_snapshot=persist_snapshot)
                for x in data.get("items") or []:
                    if x.get("id") == item_id:
                        it = x
                        break
            except Exception:
                it = None
        if it is None:
            return {"ok": False, "msg": "找不到该启动项（可能已被删除，请刷新列表）"}
        if not it.get("manageable"):
            return {"ok": False, "msg": "只读登录点不提供信任标记"}
        if it.get("protected"):
            return {"ok": False, "msg": "受保护项已不计入风险，无需标记可信"}
        tmap = _load_trust()
        name = str(it.get("name") or it.get("svc_name") or it.get("task_full") or "")
        if trust:
            tmap[item_id] = {"fp": _trust_fp(it), "name": name,
                             "command": str(it.get("command") or "")[:300],
                             "time": time.strftime("%Y-%m-%d %H:%M:%S")}
            msg = "已标记为可信：" + name + "（不再计入风险 / 提醒，可随时取消）"
        else:
            tmap.pop(item_id, None)
            msg = "已取消信任：" + name
        if not _save_trust(tmap):
            return {"ok": False, "msg": "保存信任设置失败"}
        if data is not None:
            _apply_trust_overlay(data, tmap)
            with _LOCK:
                _CACHE["ts"] = float(data.get("ts") or time.time())
                _CACHE["data"] = data
            _save_disk_cache(data)
            return {"ok": True, "msg": msg, "id": item_id, "trusted": bool(trust), "list": data}
        return {"ok": True, "msg": msg, "id": item_id, "trusted": bool(trust)}


def _do_disable(it: dict, st: dict) -> tuple:
    kind = it.get("kind")
    iid = it.get("id")
    if not it.get("enabled"):
        return False, "该条目已经是禁用状态"
    now_s = time.strftime("%Y-%m-%d %H:%M:%S")
    if kind == "run":
        hive = _HIVE.get(it.get("hive") or "HKCU", winreg.HKEY_CURRENT_USER)
        path = str(it.get("reg_path") or "")
        name = str(it.get("name") or "")
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except Exception as e:
            return False, "删除启动项失败：" + str(e)[:80]
        st.setdefault("disabled", {})[iid] = {
            "kind": "run", "hive": it.get("hive") or "HKCU", "reg_path": path, "name": name,
            "value": it.get("value") or "", "type": int(it.get("type") or winreg.REG_SZ),
            "label": it.get("location") or "登录启动项", "disabled_at": now_s,
        }
        return True, "已禁用登录启动项：" + name + "（可在本页点「启用」恢复）"
    if kind == "startup":
        fp = str(it.get("file") or "")
        if not fp or not os.path.isfile(fp):
            return False, "启动文件不存在，无法禁用"
        dd = _disabled_dir()
        try:
            os.makedirs(dd, exist_ok=True)
            backup = os.path.join(dd, iid + "_" + os.path.basename(fp))
            os.replace(fp, backup)
        except Exception as e:
            return False, "移动启动文件失败：" + str(e)[:80]
        st.setdefault("disabled", {})[iid] = {
            "kind": "startup_file", "src": fp, "backup": backup,
            "label": it.get("location") or "启动文件夹", "disabled_at": now_s,
        }
        return True, "已把这个文件移出启动文件夹：" + os.path.basename(fp) + "（点「启用」移回）"
    if kind == "task":
        full = str(it.get("task_full") or "")
        if not full:
            return False, "缺少计划任务名称"
        rc, txt = _run([paths.system_exe("schtasks.exe"), "/Change", "/TN", full, "/DISABLE"])
        if rc != 0:
            return False, "禁用计划任务失败：" + txt[:160]
        st.setdefault("disabled", {})[iid] = {
            "kind": "task", "full": full, "name": it.get("name") or "",
            "label": it.get("location") or "登录计划任务", "disabled_at": now_s,
        }
        return True, "已禁用计划任务：" + str(it.get("name") or "") + "（点「启用」恢复）"
    if kind == "service":
        name = str(it.get("svc_name") or "")
        if not name:
            return False, "缺少服务名"
        rc, txt = _run([paths.system_exe("sc.exe"), "config", name, "start=", "disabled"])
        if rc != 0:
            return False, "禁用服务失败：" + txt[:160]
        st.setdefault("disabled", {})[iid] = {
            "kind": "service", "name": name, "original_start": int(it.get("original_start") or 2),
            "delayed": bool(it.get("delayed")), "label": "自动启动服务", "disabled_at": now_s,
        }
        return True, "已禁用自动服务：" + name + "（点「启用」恢复为原来的启动类型）"
    return False, "该类型不支持禁用"


def _do_enable(it: dict, st: dict) -> tuple:
    iid = it.get("id")
    rec = (st.get("disabled") or {}).get(iid)
    kind = (rec or {}).get("kind") or it.get("kind")
    if it.get("enabled") and not rec:
        return False, "该条目已经是启用状态"
    if kind == "run":
        rec = rec or {"hive": it.get("hive"), "reg_path": it.get("reg_path"), "name": it.get("name"),
                      "value": it.get("value"), "type": it.get("type")}
        hive = _HIVE.get(rec.get("hive") or "HKCU", winreg.HKEY_CURRENT_USER)
        path = str(rec.get("reg_path") or "")
        name = str(rec.get("name") or "")
        val = rec.get("value") or ""
        typ = int(rec.get("type") or winreg.REG_SZ)
        try:
            with winreg.CreateKeyEx(hive, path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, name, 0, typ, val)
        except Exception as e:
            return False, "恢复启动项失败：" + str(e)[:80]
        (st.get("disabled") or {}).pop(iid, None)
        return True, "已启用登录启动项：" + name
    if kind == "startup_file":
        src = str((rec or {}).get("src") or it.get("file") or "")
        backup = str((rec or {}).get("backup") or it.get("backup") or "")
        if not backup or not os.path.isfile(backup):
            return False, "备份文件不存在，无法恢复"
        if os.path.exists(src):
            return False, "原位置已有同名文件，未覆盖；请先处理该文件"
        try:
            os.makedirs(os.path.dirname(src), exist_ok=True)
            os.replace(backup, src)
        except Exception as e:
            return False, "移回启动文件夹失败：" + str(e)[:80]
        (st.get("disabled") or {}).pop(iid, None)
        return True, "已把文件移回启动文件夹：" + os.path.basename(src)
    if kind == "task":
        full = str((rec or {}).get("full") or it.get("task_full") or "")
        rc, txt = _run([paths.system_exe("schtasks.exe"), "/Change", "/TN", full, "/ENABLE"])
        if rc != 0:
            return False, "启用计划任务失败：" + txt[:160]
        (st.get("disabled") or {}).pop(iid, None)
        return True, "已启用计划任务：" + str(it.get("name") or "")
    if kind == "service":
        name = str((rec or {}).get("name") or it.get("svc_name") or "")
        orig = int((rec or {}).get("original_start") or 2)
        delayed = bool((rec or {}).get("delayed"))
        val = "delayed-auto" if (delayed and orig == 2) else ("auto" if orig == 2 else "demand")
        rc, txt = _run([paths.system_exe("sc.exe"), "config", name, "start=", val])
        if rc != 0:
            return False, "启用服务失败：" + txt[:160]
        (st.get("disabled") or {}).pop(iid, None)
        return True, "已启用服务：" + name + "（启动类型：" + val + "）"
    return False, "该类型不支持启用"


def restore_all(persist_snapshot: dict | None = None) -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能恢复禁用项"}
    with _LOCK:
        st = _load_state()
        dis = dict(st.get("disabled") or {})
        if not dis:
            return {"ok": True, "msg": "没有被本工具禁用的启动项", "restored": [], "failed": []}
        restored, failed = [], []
        for iid, rec in list(dis.items()):
            kind = rec.get("kind")
            fake = {"id": iid, "name": rec.get("name") or "", "task_full": rec.get("full") or "",
                    "svc_name": rec.get("name") or "", "file": rec.get("src") or "",
                    "backup": rec.get("backup") or "", "hive": rec.get("hive"),
                    "reg_path": rec.get("reg_path"), "value": rec.get("value"), "type": rec.get("type"),
                    "kind": "run" if kind == "run" else ("startup" if kind == "startup_file" else kind)}
            ok, msg = _do_enable(fake, st)
            if ok:
                restored.append(msg)
            else:
                failed.append(msg)
        _save_state(st)
        _invalidate_ps_cache()
        _CACHE["ts"] = 0.0
        _CACHE["data"] = None
        return {"ok": not failed, "restored": restored, "failed": failed,
                "msg": ("已恢复 %d 项" % len(restored)) + (("，失败 %d 项" % len(failed)) if failed else "")}
