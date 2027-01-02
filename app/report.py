# -*- coding: utf-8 -*-
"""一键举报：把风险对象整理成本机举报材料（不自动上传），并给出官方举报入口（2027-01-02 新增）。

· 只写本机报告文件（数据目录\\reports\\举报材料-*.txt / .json），不发起任何网络请求；
· 官方渠道 URL 为公开入口，由用户点击后在浏览器里自行提交；工具不代替用户提交，也不自动上传样本。
"""
from __future__ import annotations

import json
import os
import re
import time

import paths

CHANNELS = [
    {"id": "12321", "name": "12321 网络不良与垃圾信息举报受理中心",
     "url": "https://www.12321.cn/",
     "desc": "不良 APP / 网站 / 诈骗信息 / 个人信息泄露（工信部委托受理）"},
    {"id": "cyberpolice", "name": "公安部 · 网络违法犯罪举报网站",
     "url": "https://cyberpolice.mps.gov.cn/wfjb/html/index.shtml",
     "desc": "网络诈骗、木马病毒、网络违法犯罪线索"},
    {"id": "cverc", "name": "国家计算机病毒应急处理中心 · 病毒协同分析平台",
     "url": "https://virus.cverc.org.cn/",
     "desc": "病毒 / 可疑样本分析上报（也可邮件联系 contact@cverc.org.cn）"},
    {"id": "12377", "name": "12377 违法和不良信息举报中心",
     "url": "https://www.12377.cn/",
     "desc": "违法和不良信息举报（中央网信办）"},
    {"id": "microsoft", "name": "Microsoft 文件提交（误报 / 恶意软件）",
     "url": "https://www.microsoft.com/zh-cn/wdsi/filesubmission",
     "desc": "提交给微软安全情报（需 Microsoft 账号）"},
    {"id": "virustotal", "name": "VirusTotal 多引擎查毒",
     "url": "https://www.virustotal.com/gui/home/upload",
     "desc": "第三方在线查毒：上传样本会离开本机，请自行判断"},
]

_LEVEL_ZH = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "clean": "正常", "ok": "正常"}


def _s(v, n=600) -> str:
    s = str(v if v is not None else "").strip()
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return s if len(s) <= n else s[: n - 1] + "…"


def _rules_text(item: dict) -> list[str]:
    out = []
    rs = item.get("reasons") or item.get("rules") or item.get("findings") or []
    for r in rs[:12]:
        if not isinstance(r, dict):
            continue
        rid = _s(r.get("rule_id") or r.get("id"), 24)
        title = _s(r.get("title") or r.get("name"), 120)
        ev = _s(r.get("evidence") or r.get("desc"), 360)
        line = ("[%s] %s" % (rid, title)).strip()
        if ev:
            line += "：" + ev
        out.append(line)
    return out


def normalize(kind: str, item: dict) -> dict:
    """把告警 / 隔离项 / 进程详情 / 网络详情统一成举报对象。"""
    it = item if isinstance(item, dict) else {}
    kind = _s(kind or "alert", 24)
    out = {"kind": kind, "name": "", "level": _s(it.get("level"), 16),
           "path": "", "sha256": _s(it.get("sha256"), 80), "pid": 0, "exe": _s(it.get("exe"), 400),
           "remote": "", "domain": "", "geo": "", "rules": [], "note": _s(it.get("note"), 300)}
    if kind == "quarantine":
        out["name"] = _s(it.get("name"), 200)
        out["path"] = _s(it.get("original_path") or it.get("path"), 400)
        out["sha256"] = _s(it.get("sha256"), 80)
        out["rules"] = ["检测原因：" + _s(it.get("reason"), 300)] if it.get("reason") else []
        out["level"] = "high"
    elif kind == "proc":
        out["name"] = _s(it.get("name"), 200)
        out["path"] = _s(it.get("exe"), 400)
        try:
            out["pid"] = int(it.get("pid") or 0)
        except Exception:
            out["pid"] = 0
        out["level"] = _s(it.get("level"), 16)
        out["rules"] = _rules_text({"findings": it.get("findings") or []})
        conns = it.get("connections") or []
        remotes = []
        for c in conns[:6]:
            if isinstance(c, dict) and c.get("raddr"):
                remotes.append(_s(c.get("raddr") + "（" + str(c.get("status") or "") + "）", 80))
        if remotes:
            out["remote"] = "；".join(remotes)
        out["note"] = _s((it.get("signature") or {}).get("cn") or (it.get("signature") or {}).get("status_zh"), 160)
    elif kind == "flow":
        out["name"] = _s(it.get("name"), 120) + (" → " + _s(it.get("rip"), 60) + ":" + _s(it.get("rport"), 8))
        out["path"] = _s(it.get("exe"), 400)
        try:
            out["pid"] = int(it.get("pid") or 0)
        except Exception:
            out["pid"] = 0
        out["level"] = _s(it.get("level"), 16)
        out["remote"] = _s(it.get("rip"), 60) + ":" + _s(it.get("rport"), 8)
        out["domain"] = _s(it.get("domain") or ", ".join(it.get("domains") or []), 200)
        out["geo"] = _s(it.get("geo_region"), 160)
        out["rules"] = _rules_text({"findings": it.get("findings") or []})
        if it.get("official_zh"):
            out["rules"].append("官方地址核验：" + _s(it.get("official_zh"), 300))
        out["note"] = _s("进程发布者：" + str(it.get("signer_cn") or "未知"), 160)
    else:
        out["name"] = _s(it.get("name"), 200)
        exe = it.get("exe")
        if isinstance(exe, str) and len(exe) > 0:
            # 告警里 exe 常是证据文本，不是路径
            out["note"] = _s(exe, 300)
        try:
            out["pid"] = int(it.get("pid") or 0)
        except Exception:
            out["pid"] = 0
        out["rules"] = _rules_text(it)
        if it.get("time"):
            out["note"] = (_s(it.get("time"), 20) + " · " + out["note"]).strip(" ·")
    return out


def build_text(obj: dict, version: str = "") -> str:
    lines = ["【疑似恶意程序 / 网络风险举报材料】",
             "生成时间：" + time.strftime("%Y-%m-%d %H:%M:%S"),
             "生成工具：车干的检测工具" + ((" v" + version) if version else "")]
    lines.append("检测对象：" + (obj.get("name") or "（未命名）"))
    if obj.get("level"):
        lines.append("风险等级：" + _LEVEL_ZH.get(obj["level"], obj["level"]))
    if obj.get("path"):
        lines.append("文件 / 程序路径：" + obj["path"])
    if obj.get("sha256"):
        lines.append("SHA-256：" + obj["sha256"])
    if obj.get("pid"):
        lines.append("进程 PID：" + str(obj["pid"]))
    if obj.get("remote"):
        lines.append("外联地址：" + obj["remote"])
    if obj.get("domain"):
        lines.append("域名：" + obj["domain"])
    if obj.get("geo"):
        lines.append("IP 归属地（离线库）：" + obj["geo"])
    if obj.get("note"):
        lines.append("补充：" + obj["note"])
    if obj.get("rules"):
        lines.append("命中规则 / 检测依据：")
        for r in obj["rules"]:
            lines.append("  - " + r)
    lines.append("说明：以上为“车干的检测工具”在本机检测所得的记录，供核实处理；样本与文件未自动上传。")
    lines.append("官方举报时请如实填写，勿夸大；如涉及财产损失请同时拨打 110 或 96110（反诈专线）。")
    return "\n".join(lines)


def bundle(kind: str, item: dict, version: str = "") -> dict:
    """生成本机举报材料文件（.txt + .json），返回文本、路径与官方渠道。"""
    obj = normalize(kind, item or {})
    text = build_text(obj, version)
    os.makedirs(paths.REPORT_DIR, exist_ok=True)
    safe_kind = re.sub(r"[^a-z0-9_]", "", obj["kind"]) or "item"
    stem = "举报材料-%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), safe_kind)
    txt_path = os.path.join(paths.REPORT_DIR, stem + ".txt")
    json_path = os.path.join(paths.REPORT_DIR, stem + ".json")
    n = 1
    while os.path.exists(txt_path):
        n += 1
        stem += "-%d" % n
        txt_path = os.path.join(paths.REPORT_DIR, stem + ".txt")
        json_path = os.path.join(paths.REPORT_DIR, stem + ".json")
    try:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump({"object": obj, "text": text, "generated_at": time.time()}, f, ensure_ascii=False, indent=1)
    except Exception as e:
        return {"ok": False, "msg": "写入举报材料失败：%r" % (e,), "text": text, "channels": CHANNELS}
    try:
        import auditlog
        auditlog.write("report", "info", "生成举报材料：" + (obj.get("name") or obj.get("kind")),
                       "文件 %s；类别 %s；对象 %s" % (os.path.basename(txt_path), obj["kind"], obj.get("name"))[:400])
    except Exception:
        pass
    return {"ok": True, "msg": "举报材料已生成在本机（未上传）", "text": text,
            "path": txt_path, "json_path": json_path, "object": obj, "channels": CHANNELS}
