# -*- coding: utf-8 -*-
"""网络流量情报增强（2027-01-02）：域名 / 官方地址核验 / 离线 IP 归属地。

· 域名：只用本机 DNS 缓存（dnsmon.ip_domains，ipconfig /displaydns），不发起任何 DNS 查询；
· 官方地址：按进程数字签名的发布者（signer_cn）与内置的常见厂商官方域名表比对：
    - official   域名属于该发布者的官方域名（如 Microsoft 进程 → *.microsoft.com）
    - mismatch   域名属于另一个已知厂商（发布者与域名对不上，最值得警惕）
    - thirdparty 域名是已知厂商的，但进程发布者未知/未签名
    - unofficial 不在内置对照表里的域名（需核对）
    - unknown    本机 DNS 缓存里没有该 IP 的域名记录（直连 IP / 加密 DNS）
· IP 位置：geodb 离线 ip2region 库（国家 / 省 / 市 / ISP），公网 IP 才查，内网等只显示范围。
"""
from __future__ import annotations

import geodb

# 厂商 key → (中文名, 官方根域/后缀列表)
VENDORS = {
    "microsoft": ("微软", ("microsoft.com", "microsoftonline.com", "windowsupdate.com", "windows.com", "msedge.net",
                         "msftconnecttest.com", "msftncsi.com", "live.com", "office.com", "office365.com", "office.net",
                         "azure.com", "azureedge.net", "msn.com", "bing.com", "skype.com", "xboxlive.com",
                         "sharepoint.com", "aka.ms", "windows.net", "msecnd.net", "visualstudio.com", "msftauth.net",
                         "msauth.net", "sfx.ms", "microsofttranslator.com", "microsoftstore.com", "s-microsoft.com")),
    "google": ("谷歌", ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
                      "google-analytics.com", "googletagmanager.com", "googleadservices.com", "googlesyndication.com",
                      "doubleclick.net", "youtube.com", "ytimg.com", "ggpht.com", "gvt1.com", "gvt2.com", "1e100.net",
                      "gmail.com", "google.cn", "google.com.hk", "withgoogle.com", "android.com", "gcr.io",
                      "google", "goo.gl", "g.co", "recaptcha.net", "googletagservices.com")),
    "tencent": ("腾讯", ("qq.com", "tencent.com", "tencent-cloud.net", "tencent-cloud.com", "qcloud.com", "gtimg.com",
                       "gtimg.cn", "qpic.cn", "qlogo.cn", "qzone.com", "weixin.qq.com", "wechat.com", "weixinbridge.com",
                       "wx.qq.com", "myqcloud.com", "tencentmusic.com", "qqmusic.com", "gdtimg.com", "idqqimg.com",
                       "qqmail.com", "tencent-cloud.cn", "tencentgames.com", "wegame.com", "wegame.com.cn")),
    "alibaba": ("阿里", ("alibaba.com", "aliyun.com", "alicdn.com", "alipay.com", "taobao.com", "tmall.com", "tmall.hk",
                       "tbcdn.cn", "alimg.com", "mmstat.com", "tanx.com", "alibabacloud.com", "dingtalk.com",
                       "amap.com", "ucweb.com", "uc.cn", "ele.me", "youku.com", "cainiao.com", "1688.com",
                       "alisoft.com", "alibaba-inc.com", "antfin.com", "antgroup.com", "tb.cn", "alipayobjects.com")),
    "bytedance": ("字节跳动", ("bytedance.com", "bytecdn.cn", "byteimg.com", "bytedns.net", "douyin.com", "douyinpic.com",
                           "douyinvod.com", "toutiao.com", "snssdk.com", "ixigua.com", "ixiguavideo.com", "feishu.cn",
                           "larkoffice.com", "volccdn.com", "volces.com", "pstatp.com", "bytegoofy.com", "zijieapi.com",
                           "toutiaoimg.com", "douyincdn.com", "byteintlapi.com")),
    "baidu": ("百度", ("baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com", "bdurl.cn", "baidustatic.com",
                      "baidupan.com", "iqiyi.com", "hao123.com", "baidubce.com", "bdydns.com", "baiduyun.com")),
    "kingsoft": ("金山 / WPS", ("wps.cn", "wps.com", "kdocs.cn", "kingsoft.com", "icloudsan.com", "wpscdn.cn",
                              "wpsshop.com", "docer.com", "kdocs.com", "wpsgo.com")),
    "apple": ("苹果", ("apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "apple-dns.net", "itunes.com",
                     "cdn-apple.com", "icloud-content.com", "apple-cloudkit.com", "me.com")),
    "nvidia": ("英伟达", ("nvidia.com", "nvidia.cn", "geforce.com", "nvidiagrid.net", "nvidia.com.cn")),
    "intel": ("英特尔", ("intel.com", "intel.cn", "intelcorp.com")),
    "amd": ("AMD", ("amd.com", "radeon.com")),
    "valve": ("Valve / Steam", ("steampowered.com", "steamstatic.com", "steamcontent.com", "steamusercontent.com",
                               "steamcommunity.com", "valvesoftware.com", "steamgames.com")),
    "netease": ("网易", ("163.com", "126.com", "126.net", "127.net", "netease.com", "youdao.com", "163yun.com",
                       "nie.netease.com", "netease.im", "163.com")),
    "xiaomi": ("小米", ("mi.com", "xiaomi.com", "miui.com", "xiaomi.net", "mi-img.com", "mijia.com")),
    "huawei": ("华为", ("huawei.com", "huaweicloud.com", "hicloud.com", "dbankcdn.com", "huawei.cn")),
    "bilibili": ("哔哩哔哩", ("bilibili.com", "bilivideo.com", "hdslb.com", "biliimg.com", "biliapi.com",
                           "biliapi.net", "b23.tv", "acg.tv")),
    "jetbrains": ("JetBrains", ("jetbrains.com", "jb.gg")),
    "adobe": ("Adobe", ("adobe.com", "adobe.io", "adobelogin.com", "typekit.net")),
    "mozilla": ("Mozilla", ("mozilla.org", "mozilla.net", "mozilla.com", "firefox.com")),
    "realtek": ("瑞昱", ("realtek.com", "realtek.com.tw")),
    "asus": ("华硕", ("asus.com", "asus.com.cn", "asus.com.tw")),
    "lenovo": ("联想", ("lenovo.com", "lenovo.com.cn")),
    "deepseek": ("DeepSeek", ("deepseek.com", "deepseek.ai")),
    "opencode": ("OpenCode", ("opencode.ai",)),
    "python": ("Python", ("python.org", "pythonhosted.org", "pypi.org", "files.pythonhosted.org")),
    "github": ("GitHub", ("github.com", "githubusercontent.com", "githubassets.com", "github.io")),
    "cloudflare": ("Cloudflare", ("cloudflare.com", "cloudflare-dns.com", "cloudflareclient.com")),
    "akamai": ("Akamai", ("akamai.net", "akamaiedge.net", "akamaitechnologies.com", "akamaihd.net")),
    "amazon": ("亚马逊 / AWS", ("amazonaws.com", "aws.amazon.com", "cloudfront.net", "amazon.com", "awsstatic.com")),
    "fastly": ("Fastly", ("fastly.net", "fastlylb.net")),
}

# 发布者签名 CN（小写子串）→ 厂商 key
_SIGNER_KEYS = [
    ("microsoft", "microsoft"), ("google", "google"), ("tencent", "tencent"), ("tencent technology", "tencent"),
    ("shenzhen tencent", "tencent"), ("腾讯", "tencent"), ("alibaba", "alibaba"), ("阿里巴巴", "alibaba"),
    ("阿里云计算", "alibaba"), ("alipay", "alibaba"), ("支付宝", "alibaba"), ("bytedance", "bytedance"),
    ("字节跳动", "bytedance"), ("baidu", "baidu"), ("百度", "baidu"), ("kingsoft", "kingsoft"), ("金山", "kingsoft"),
    ("wps", "kingsoft"), ("apple", "apple"), ("nvidia", "nvidia"), ("intel", "intel"),
    ("advanced micro devices", "amd"), ("valve", "valve"), ("netease", "netease"), ("网易", "netease"),
    ("xiaomi", "xiaomi"), ("小米", "xiaomi"), ("huawei", "huawei"), ("华为", "huawei"),
    ("bilibili", "bilibili"), ("哔哩哔哩", "bilibili"), ("jetbrains", "jetbrains"), ("adobe", "adobe"),
    ("mozilla", "mozilla"), ("realtek", "realtek"), ("瑞昱", "realtek"), ("asustek", "asus"), ("asus", "asus"),
    ("华硕", "asus"), ("lenovo", "lenovo"), ("联想", "lenovo"), ("deepseek", "deepseek"), ("github", "github"),
    ("anomaly innovations", "opencode"),
]


def vendor_from_signer(signer_cn: str) -> str:
    s = str(signer_cn or "").lower()
    if not s:
        return ""
    for sub, key in _SIGNER_KEYS:
        if sub in s:
            return key
    return ""


def vendor_from_domain(domain: str) -> str:
    d = str(domain or "").strip().rstrip(".").lower()
    if not d or "." not in d:
        return ""
    for key, (_zh, suffixes) in VENDORS.items():
        for suf in suffixes:
            if d == suf or d.endswith("." + suf):
                return key
    return ""


def _pick_domain(domains: list, prefer_vendor: str = "") -> str:
    """一个 IP 在 DNS 缓存里可能对应多个域名：优先选属于进程发布者官方域名的，其次任意已知厂商域名，最后取第一个。"""
    ds = [str(x).strip().rstrip(".").lower() for x in (domains or []) if str(x).strip()]
    if prefer_vendor:
        for d in ds:
            if vendor_from_domain(d) == prefer_vendor:
                return d
    for d in ds:
        if vendor_from_domain(d):
            return d
    return ds[0] if ds else ""


def classify_official(domain: str, signer_cn: str, domains: list) -> dict:
    """返回 {domain, domains, official_status, official_zh, signer_vendor, domain_vendor}。"""
    sv = vendor_from_signer(signer_cn)
    d = _pick_domain(([domain] if domain else []) + list(domains or []), sv)
    dv = vendor_from_domain(d) if d else ""
    signer_zh = VENDORS.get(sv, ("", ()))[0] or (str(signer_cn or "")[:40] if signer_cn else "")
    dom_zh = VENDORS.get(dv, ("", ()))[0] if dv else ""
    if not d:
        status = "unknown"
        zh = "域名未知（本机 DNS 缓存没有该 IP 的记录：可能是直连 IP 或走了加密 DNS）"
        if signer_zh:
            zh += " · 进程发布者：" + signer_zh
    elif dv:
        if sv and sv == dv:
            status = "official"
            zh = "官方地址：" + d + "（属于进程发布者 " + signer_zh + " 的官方域名）"
        elif sv:
            status = "mismatch"
            zh = ("非发布者官方域名：" + d + " 属于 " + dom_zh + "，但进程签名发布者是 " + signer_zh +
                  "（浏览器 / 通用运行时 / 聊天软件访问第三方网站属正常；系统进程或服务访问陌生厂商域名请重点核对）")
        else:
            status = "thirdparty"
            if signer_cn:
                zh = ("已知厂商域名（" + dom_zh + "）：" + d + "；但进程发布者（" + str(signer_cn)[:40] +
                      "）不在内置厂商对照表里，无法按发布者确认是否为其官方域名，需核对")
            else:
                zh = "已知厂商域名（" + dom_zh + "）：" + d + "；但进程发布者未知 / 未签名"
    else:
        status = "unofficial"
        if sv:
            zh = "不在内置官方域名对照表内：" + d + "（进程发布者：" + signer_zh + "，需核对是否为其官方或 CDN 域名）"
        elif signer_zh:
            zh = "不在内置官方域名对照表内：" + d + "（进程发布者：" + signer_zh + "，需核对）"
        else:
            zh = "未知名域名：" + d + "（不在内置官方域名对照表内，进程发布者也未确认，需核对）"
    return {"domain": d, "domains": [str(x) for x in (domains or [])][:6], "official_status": status,
            "official_zh": zh, "signer_vendor": sv, "domain_vendor": dv, "signer_zh": signer_zh, "domain_vendor_zh": dom_zh}


_SCOPE_GEO_ZH = {
    "private": "内网地址（局域网，无公网归属地）",
    "cgnat": "运营商级 NAT 地址（无公网归属地）",
    "loopback": "本机回环地址",
    "linklocal": "链路本地地址",
    "multicast": "组播地址",
    "unspecified": "未指定地址",
    "unknown": "未知地址",
}


def geo_of(ip: str, scope: str) -> dict:
    """离线归属地：公网 IP 查 ip2region（国家/省/市/ISP），其余给范围说明。"""
    out = {"geo_ok": False, "geo_region": "", "geo_country": "", "geo_province": "", "geo_city": "",
           "geo_isp": "", "geo_source": "离线 ip2region"}
    sc = str(scope or "")
    if sc != "public":
        out["geo_region"] = _SCOPE_GEO_ZH.get(sc, sc or "未知地址")
        return out
    try:
        g = geodb.lookup(ip)
    except Exception:
        g = {"ok": False}
    if g.get("ok"):
        out.update({"geo_ok": True, "geo_region": g.get("region_zh") or "",
                    "geo_country": g.get("country") or "", "geo_province": g.get("province") or "",
                    "geo_city": g.get("city") or "", "geo_isp": g.get("isp") or ""})
        if not out["geo_region"]:
            out["geo_region"] = "公网地址（离线库无记录）"
    else:
        out["geo_region"] = "公网地址（离线归属地库无此 IP 记录）"
    return out


def enrich_flow(flow: dict, dns_map: dict | None = None) -> dict:
    """给一条网络流（slim 或 detail）补上域名 / 官方核验 / IP 位置字段（原地修改并返回）。"""
    if not isinstance(flow, dict):
        return flow
    try:
        rip = str(flow.get("rip") or "")
        dm = dns_map if isinstance(dns_map, dict) else {}
        domains = dm.get(rip) or []
        if isinstance(domains, str):
            domains = [domains]
        signer = str(flow.get("signer_cn") or "")
        info = classify_official("", signer, domains)
        flow.update(info)
        scope = str(flow.get("ip_scope") or "")
        if not scope:
            scope = "public" if flow.get("ip_scope_zh") == "公网" else "unknown"
        geo = geo_of(rip, scope)
        flow.update(geo)
        # 仅对确有异常信号的公网流标红位置；单纯的「域名 ≠ 进程发布者」不作为异常（浏览器访问任何网站都会如此）
        abnormal = (str(flow.get("level") or "") in ("critical", "high") or bool(flow.get("ioc_ip"))
                    or bool(flow.get("proc_untrusted")))
        flow["geo_highlight"] = bool(abnormal and scope == "public")
    except Exception:
        pass
    return flow


def enrich_snapshot(net: dict | None, dns_map: dict | None = None) -> dict | None:
    if not isinstance(net, dict):
        return net
    flows = net.get("flows")
    if isinstance(flows, list):
        for f in flows:
            enrich_flow(f, dns_map)
    return net
