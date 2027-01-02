# -*- coding: utf-8 -*-
"""离线 IP 归属地查询（2027-01-02 新增）。

数据：ip2region v4 xdb（lionsoul2014/ip2region，Apache-2.0），压缩后随程序分发在
`app/geoip_v4.bin`（gzip 压缩的 ip2region_v4.xdb，4.2MB → 解压 11MB 载入内存）。
特性：完全离线、不发起任何网络请求；首次查询时懒加载，加载失败返回空结果而不是报错。
"""
from __future__ import annotations

import gzip
import ipaddress
import os
import struct
import threading

_LOCK = threading.Lock()
_BUF: bytes | None = None
_FAILED = False
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "geoip_v4.bin")
_COUNTRY_ZH = {
    "united states": "美国", "japan": "日本", "south korea": "韩国", "korea": "韩国", "singapore": "新加坡",
    "germany": "德国", "united kingdom": "英国", "france": "法国", "netherlands": "荷兰", "thailand": "泰国",
    "malaysia": "马来西亚", "vietnam": "越南", "india": "印度", "russia": "俄罗斯", "canada": "加拿大",
    "australia": "澳大利亚", "brazil": "巴西", "china": "中国", "hong kong": "中国香港", "taiwan": "中国台湾",
    "macao": "中国澳门", "macau": "中国澳门", "ireland": "爱尔兰", "spain": "西班牙", "sweden": "瑞典",
    "switzerland": "瑞士", "italy": "意大利", "indonesia": "印度尼西亚", "philippines": "菲律宾",
    "turkey": "土耳其", "poland": "波兰", "belgium": "比利时", "finland": "芬兰", "norway": "挪威",
    "denmark": "丹麦", "austria": "奥地利", "ukraine": "乌克兰", "israel": "以色列", "mexico": "墨西哥",
    "argentina": "阿根廷", "south africa": "南非", "new zealand": "新西兰", "czech republic": "捷克",
    "czechia": "捷克", "romania": "罗马尼亚", "portugal": "葡萄牙", "greece": "希腊", "chile": "智利",
    "colombia": "哥伦比亚", "pakistan": "巴基斯坦", "bangladesh": "孟加拉国", "kazakhstan": "哈萨克斯坦",
    "saudi arabia": "沙特阿拉伯", "united arab emirates": "阿联酋", "iran": "伊朗", "egypt": "埃及",
}


def _load() -> bytes | None:
    global _BUF, _FAILED
    if _BUF is not None or _FAILED:
        return _BUF
    with _LOCK:
        if _BUF is not None or _FAILED:
            return _BUF
        try:
            with gzip.open(DATA_FILE, "rb") as f:
                _BUF = f.read()
        except Exception:
            _FAILED = True
            _BUF = None
    return _BUF


def available() -> bool:
    b = _load()
    return bool(b and len(b) > 1024 * 1024)


def lookup(ip: str) -> dict:
    """查询 IPv4 归属地。返回 {ok, region, country, province, city, isp, region_zh}。"""
    out = {"ok": False, "region": "", "country": "", "province": "", "city": "", "isp": "", "cc": "", "region_zh": ""}
    s = str(ip or "").strip()
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return out
    if a.version != 4:
        return out
    buf = _load()
    if not buf or len(buf) < 4096:
        return out
    try:
        ipb = a.packed
        i0, i1 = ipb[0], ipb[1]
        idx = 256 + (i0 * 256 + i1) * 8
        s_ptr, e_ptr = struct.unpack_from("<II", buf, idx)
        if not s_ptr or not e_ptr or s_ptr >= len(buf):
            return out
        # v4 xdb 的索引 IP 为小端字节序，和网络序的 ipb 逐字节反向比较
        key = ipb[::-1]
        low, high = 0, max(0, (e_ptr - s_ptr) // 14)
        region = ""
        while low <= high:
            mid = (low + high) >> 1
            ptr = s_ptr + mid * 14
            if ptr + 14 > len(buf):
                break
            sb = bytes(buf[ptr:ptr + 4])
            eb = bytes(buf[ptr + 4:ptr + 8])
            if key < sb:
                high = mid - 1
            elif key > eb:
                low = mid + 1
            else:
                d_len, d_ptr = struct.unpack_from("<HI", buf, ptr + 8)
                if d_len and d_ptr + d_len <= len(buf):
                    region = bytes(buf[d_ptr:d_ptr + d_len]).decode("utf-8", "replace")
                break
        if not region:
            return out
        parts = (region.split("|") + ["", "", "", "", ""])[:5]

        def _c(x: str) -> str:
            return "" if x in ("0", "") else str(x)

        # ip2region v4 xdb 记录格式：国家|省份(州)|城市|ISP|国家代码
        country, province, city, isp, cc = _c(parts[0]), _c(parts[1]), _c(parts[2]), _c(parts[3]), _c(parts[4])
        country_zh = _COUNTRY_ZH.get(country.strip().lower(), country)
        uniq = []
        for x in (country_zh, province, city):
            if x and x not in uniq:
                uniq.append(x)
        out.update({
            "ok": True, "region": region, "country": country, "province": province, "city": city, "isp": isp,
            "cc": cc,
            "region_zh": " ".join(uniq) + ((" · " + isp) if isp else ""),
        })
    except Exception:
        return out
    return out
