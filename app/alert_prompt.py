# -*- coding: utf-8 -*-
"""通用置顶告警弹窗（独立进程 + 原生 Win32，无第三方依赖；2027-01-02 新增）。

由服务端按需拉起（用户不需要手动运行）：
    python.exe -X utf8 app/alert_prompt.py <ticket>

读取数据目录里的 popup_<ticket>.json：
  {title, heading, lines:[...], footnote, buttons:[{id,label,default}], timeout_sec,
   timeout_action, close_action, port, token}
用户点按钮后 POST 本机 http://127.0.0.1:<port>/api/prompt/decision {ticket, action}，
服务端执行对应动作（还原被隔离的文件 / 断网隔离 / 开防火墙 / 信任网络 / 忽略）。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import sys
import time
import unicodedata
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)
import paths  # noqa: E402

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
gdi32 = ctypes.windll.gdi32

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM)

WS_CHILD = 0x40000000
WS_VISIBLE = 0x10000000
WS_POPUP = 0x80000000
WS_CAPTION = 0x00C00000
WS_SYSMENU = 0x00080000
WS_TABSTOP = 0x00010000
WS_EX_TOPMOST = 0x00000008
BS_PUSHBUTTON = 0x00000000
BS_DEFPUSHBUTTON = 0x00000001
SS_LEFT = 0x00000000
SS_NOPREFIX = 0x00000080
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
WM_SETFONT = 0x0030
SW_SHOW = 5
HWND_TOPMOST = ctypes.c_void_p(-1)
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_SHOWWINDOW = 0x0040
SPI_GETWORKAREA = 0x0030
DEFAULT_CHARSET = 1
CLEARTYPE_QUALITY = 5
FW_NORMAL = 400
FW_BOLD = 700
TIMER_ID = 1


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
    ]


def _setup_api():
    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wt.ATOM
    user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, ctypes.c_void_p,
    ]
    user32.CreateWindowExW.restype = wt.HWND
    user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wt.BOOL
    user32.UpdateWindow.argtypes = [wt.HWND]
    user32.UpdateWindow.restype = wt.BOOL
    user32.SetForegroundWindow.argtypes = [wt.HWND]
    user32.SetForegroundWindow.restype = wt.BOOL
    user32.BringWindowToTop.argtypes = [wt.HWND]
    user32.BringWindowToTop.restype = wt.BOOL
    user32.SetFocus.argtypes = [wt.HWND]
    user32.SetFocus.restype = wt.HWND
    user32.SetWindowPos.argtypes = [wt.HWND, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, wt.UINT]
    user32.SetWindowPos.restype = wt.BOOL
    user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
    user32.SetTimer.restype = ctypes.c_size_t
    user32.KillTimer.argtypes = [wt.HWND, ctypes.c_size_t]
    user32.KillTimer.restype = wt.BOOL
    user32.DestroyWindow.argtypes = [wt.HWND]
    user32.DestroyWindow.restype = wt.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.SetWindowTextW.argtypes = [wt.HWND, wt.LPCWSTR]
    user32.SetWindowTextW.restype = wt.BOOL
    user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
    user32.GetDlgItem.restype = wt.HWND
    user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wt.BOOL
    user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.SendMessageW.restype = LRESULT
    user32.IsDialogMessageW.argtypes = [wt.HWND, ctypes.POINTER(wt.MSG)]
    user32.IsDialogMessageW.restype = wt.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.TranslateMessage.restype = wt.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.AdjustWindowRectEx.argtypes = [ctypes.POINTER(wt.RECT), wt.DWORD, wt.BOOL, wt.DWORD]
    user32.AdjustWindowRectEx.restype = wt.BOOL
    user32.SystemParametersInfoW.argtypes = [wt.UINT, wt.UINT, ctypes.c_void_p, wt.UINT]
    user32.SystemParametersInfoW.restype = wt.BOOL
    user32.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
    user32.LoadCursorW.restype = wt.HANDLE
    user32.GetDpiForSystem.restype = wt.UINT
    user32.GetDpiForSystem.argtypes = []
    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wt.HMODULE
    gdi32.CreateFontW.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD,
                                  wt.DWORD, wt.DWORD, wt.LPCWSTR]
    gdi32.CreateFontW.restype = wt.HFONT
    gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
    gdi32.DeleteObject.restype = wt.BOOL


def _set_dpi_aware():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass


def _scale_val(scale: float, v: int) -> int:
    return int(round(v * scale))


def _units(ch: str) -> int:
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def wrap_mixed(text: str, max_units: int = 84) -> list[str]:
    """按半角宽度折行（中文算 2 个单位），保证 STATIC 控件不依赖系统自动换行。"""
    out: list[str] = []
    for para in str(text or "").splitlines() or [""]:
        cur, w = "", 0
        for ch in para:
            cw = _units(ch)
            if cur and w + cw > max_units:
                out.append(cur)
                cur, w = "", 0
            cur += ch
            w += cw
        out.append(cur)
    return out


def _post_decision(port: int, token: str, ticket: str, action: str) -> tuple[bool, str]:
    base = "http://127.0.0.1:%d" % int(port)
    body = json.dumps({"ticket": ticket, "action": action}).encode("utf-8")
    req = urllib.request.Request(
        base + "/api/prompt/decision", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-Yinhu-Token": token, "Origin": base})
    last = ""
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=3.0) as r:
                raw = r.read().decode("utf-8", "replace")
            try:
                d = json.loads(raw)
            except Exception:
                d = {}
            if isinstance(d, dict) and d.get("ok"):
                return True, ""
            last = str((d or {}).get("msg") or raw[:120])
        except Exception as e:
            last = str(e)
        time.sleep(0.25)
    return False, last


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    ticket = str(sys.argv[1] or "")
    fp = os.path.join(paths.DATA_DIR, "popup_%s.json" % ticket)
    try:
        with open(fp, "r", encoding="utf-8") as f:
            pl = json.load(f)
    except Exception:
        return 3
    buttons = [b for b in (pl.get("buttons") or []) if isinstance(b, dict) and b.get("id")]
    if not buttons:
        buttons = [{"id": "ok", "label": "知道了", "default": True}]
    buttons = buttons[:4]
    port = int(pl.get("port") or 0)
    token = str(pl.get("token") or "")
    timeout_sec = float(pl.get("timeout_sec") or 0.0)
    deadline = (time.time() + timeout_sec) if timeout_sec > 0 else 0.0
    close_action = str(pl.get("close_action") or buttons[0]["id"])
    timeout_action = str(pl.get("timeout_action") or close_action)

    _set_dpi_aware()
    try:
        _setup_api()
    except Exception:
        pass
    try:
        dpi = int(user32.GetDpiForSystem()) or 96
    except Exception:
        dpi = 96
    scale = max(1.0, dpi / 96.0)

    max_units = 82
    body_lines: list[str] = []
    for ln in (pl.get("lines") or []):
        body_lines.extend(wrap_mixed(str(ln), max_units))
    if len(body_lines) > 13:
        body_lines = body_lines[:12] + ["…（更多细节见界面告警时间线与防护面板）"]
    foot_lines = wrap_mixed(str(pl.get("footnote") or ""), 86) if pl.get("footnote") else []

    base_w = 680
    pad = 24
    y_head = 16
    h_head = 36
    y_body = y_head + h_head + 6
    h_body = max(24, len(body_lines) * 23 + 6)
    y_foot = y_body + h_body + 6
    h_foot = max(0, len(foot_lines) * 19 + 4)
    y_btn = y_foot + h_foot + (12 if h_foot else 14)
    h_btn = 38
    base_h = y_btn + h_btn + 20

    cw, ch = _scale_val(scale, base_w), _scale_val(scale, base_h)
    style = WS_POPUP | WS_CAPTION | WS_SYSMENU
    ex_style = WS_EX_TOPMOST
    rc = wt.RECT(0, 0, cw, ch)
    try:
        user32.AdjustWindowRectEx(ctypes.byref(rc), style, False, ex_style)
    except Exception:
        pass
    ww, wh = rc.right - rc.left, rc.bottom - rc.top
    work = wt.RECT(0, 0, 1920, 1080)
    try:
        user32.SystemParametersInfoW(SPI_GETWORKAREA, 0, ctypes.byref(work), 0)
    except Exception:
        pass
    x = max(0, (work.right - work.left - ww) // 2)
    y = max(0, (work.bottom - work.top - wh) // 2)

    hinst = kernel32.GetModuleHandleW(None)
    cls_name = "SilverFoxAlertPromptWnd"
    state = {"hwnd": None, "decided": False, "fonts": [], "status": None, "default_btn": None}
    closed_evt = __import__("threading").Event()

    def finish(action: str):
        if state["decided"]:
            return
        state["decided"] = True
        hwnd = state.get("hwnd")
        try:
            if hwnd:
                user32.KillTimer(hwnd, TIMER_ID)
        except Exception:
            pass
        ok = False
        try:
            if port > 0 and token:
                ok, err = _post_decision(port, token, ticket, action)
            else:
                err = "缺少服务端口或令牌"
        except Exception as e:
            ok, err = False, str(e)
        if not ok and state.get("status"):
            try:
                user32.SetWindowTextW(state["status"], "保存选择失败（监视器可能已退出）：请直接在界面里操作")
                time.sleep(0.9)
            except Exception:
                pass
        try:
            if hwnd:
                user32.DestroyWindow(hwnd)
        except Exception:
            pass

    def wndproc(hwnd, msg, wp, lp):
        try:
            if msg == WM_COMMAND:
                cid = int(wp) & 0xFFFF
                if 1 <= cid <= len(buttons):
                    finish(str(buttons[cid - 1]["id"]))
                return 0
            if msg == WM_CLOSE:
                finish(close_action)
                return 0
            if msg == WM_TIMER:
                if int(wp) == TIMER_ID and deadline > 0 and state.get("status"):
                    rem = deadline - time.time()
                    if rem <= 0:
                        finish(timeout_action)
                        return 0
                    tlabel = next((b.get("label") for b in buttons if b.get("id") == timeout_action), timeout_action)
                    try:
                        user32.SetWindowTextW(state["status"], "剩余 %d 秒未选择将自动执行：%s" % (int(rem + 0.99), tlabel))
                    except Exception:
                        pass
                return 0
            if msg == WM_DESTROY:
                closed_evt.set()
                try:
                    user32.KillTimer(hwnd, TIMER_ID)
                except Exception:
                    pass
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return user32.DefWindowProcW(hwnd, msg, wp, lp)

    proc_ref = WNDPROC(wndproc)
    wc = WNDCLASSW()
    wc.style = 0
    wc.lpfnWndProc = proc_ref
    wc.cbClsExtra = 0
    wc.cbWndExtra = 0
    wc.hInstance = hinst
    wc.hIcon = None
    try:
        wc.hCursor = user32.LoadCursorW(None, ctypes.c_void_p(32512))
    except Exception:
        wc.hCursor = None
    wc.hbrBackground = wt.HBRUSH(16)
    wc.lpszMenuName = None
    wc.lpszClassName = cls_name
    try:
        user32.RegisterClassW(ctypes.byref(wc))
    except Exception:
        pass

    def mkfont(px: int, weight: int):
        try:
            hf = gdi32.CreateFontW(-int(px * scale), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET,
                                   0, 0, CLEARTYPE_QUALITY, 0, "Microsoft YaHei UI")
            if hf:
                state["fonts"].append(hf)
            return hf
        except Exception:
            return None

    f_title = mkfont(19, FW_BOLD)
    f_body = mkfont(14, FW_NORMAL)
    f_small = mkfont(12, FW_NORMAL)

    title = str(pl.get("title") or "车干的检测工具 · 安全提醒")[:120]
    hwnd = user32.CreateWindowExW(ex_style, cls_name, title, style, x, y, ww, wh, None, None, hinst, None)
    if not hwnd:
        return 4
    state["hwnd"] = hwnd

    def ctl(cls, text, st, bx, by, bw, bh, cid, font):
        h = user32.CreateWindowExW(
            0, cls, text, st | WS_CHILD | WS_VISIBLE,
            _scale_val(scale, bx), _scale_val(scale, by), _scale_val(scale, bw), _scale_val(scale, bh),
            hwnd, ctypes.c_void_p(cid) if cid else None, hinst, None)
        if h and font:
            try:
                user32.SendMessageW(h, WM_SETFONT, font, 1)
            except Exception:
                pass
        return h

    ctl("STATIC", str(pl.get("heading") or "安全提醒")[:120], SS_LEFT | SS_NOPREFIX,
        pad, y_head, base_w - pad * 2, h_head, 0, f_title)
    ctl("STATIC", "\n".join(body_lines), SS_LEFT | SS_NOPREFIX,
        pad, y_body, base_w - pad * 2, h_body, 0, f_body)
    if foot_lines:
        ctl("STATIC", "\n".join(foot_lines), SS_LEFT | SS_NOPREFIX,
            pad, y_foot, base_w - pad * 2, h_foot, 0, f_small)

    n = len(buttons)
    avail = base_w - pad * 2
    gap = 10
    bw = min(188, (avail - gap * (n - 1)) // n)
    total = n * bw + (n - 1) * gap
    x0 = pad + (avail - total)
    default_h = None
    for i, b in enumerate(buttons):
        is_def = bool(b.get("default")) or (default_h is None and i == n - 1)
        st = WS_TABSTOP | (BS_DEFPUSHBUTTON if is_def else BS_PUSHBUTTON)
        hb = ctl("BUTTON", str(b.get("label") or b.get("id"))[:20], st,
                 x0 + i * (bw + gap), y_btn, bw, h_btn, i + 1, f_body)
        if is_def:
            default_h = hb
    state["default_btn"] = default_h

    status_text = ""
    if deadline > 0:
        tlabel = next((b.get("label") for b in buttons if b.get("id") == timeout_action), timeout_action)
        status_text = "剩余 %d 秒未选择将自动执行：%s" % (int(timeout_sec + 0.99), tlabel)
    if status_text:
        state["status"] = ctl("STATIC", status_text, SS_LEFT | SS_NOPREFIX,
                              pad, y_btn + 10, 250, 24, 0, f_small)

    try:
        user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
        user32.ShowWindow(hwnd, SW_SHOW)
        user32.UpdateWindow(hwnd)
        user32.SetForegroundWindow(hwnd)
        user32.BringWindowToTop(hwnd)
        if default_h:
            user32.SetFocus(default_h)
    except Exception:
        pass
    if deadline > 0:
        try:
            user32.SetTimer(hwnd, TIMER_ID, 200, None)
        except Exception:
            pass

    msg = wt.MSG()
    try:
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if not user32.IsDialogMessageW(hwnd, ctypes.byref(msg)):
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
    except Exception:
        pass
    for hf in state["fonts"]:
        try:
            gdi32.DeleteObject(hf)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
