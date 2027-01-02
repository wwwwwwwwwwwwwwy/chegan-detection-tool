# -*- coding: utf-8 -*-
"""置顶告警弹窗调度器（2027-01-02 新增）。

· 需要用户拍板的告警统一走这里排队，一次只弹一个（app/alert_prompt.py 独立进程 Win32 置顶窗）；
· 用户点击按钮 → 辅助进程 POST /api/prompt/decision → decide() → 这里回调 on_decision(kind, action, ctx)；
· 辅助进程异常退出（被杀/崩溃）→ 用 ctx["close_action"]（默认取按钮里的 default 或最后一个）兜底，不会卡住队列；
· 队列上限 max_queue，防止告警风暴堆出一屏弹窗。
"""
from __future__ import annotations

import collections
import json
import os
import subprocess
import threading
import time
import traceback
import uuid

CREATE_NO_WINDOW = 0x08000000


class PopupManager:
    def __init__(self, app_dir: str, data_dir: str, on_decision=None, helper_python: str = "",
                 max_queue: int = 4):
        self.app_dir = app_dir
        self.data_dir = data_dir
        self.on_decision = on_decision
        self.helper_python = helper_python or ""
        self.max_queue = max(1, int(max_queue))
        self._lock = threading.RLock()
        self._pending: dict[str, dict] = {}
        self._queue: collections.deque[str] = collections.deque()
        self._active: str = ""
        self._proc = None
        self._last_error: str = ""
        self.dropped = 0
        self.shown = 0
        self.last_decision: dict = {}

    @property
    def helper(self) -> str:
        return os.path.join(self.app_dir, "alert_prompt.py")

    def available(self) -> bool:
        return bool(self.helper_python and os.path.isfile(self.helper_python) and os.path.isfile(self.helper))

    def submit(self, kind: str, ctx: dict | None, title: str, heading: str, lines: list,
               buttons: list, footnote: str = "", timeout_sec: float = 0.0, timeout_action: str = "",
               close_action: str = "", port: int = 0, token: str = "") -> str:
        """排队一个弹窗，返回 ticket（队列满/弹窗组件不可用时返回空串）。"""
        if not self.available():
            self._last_error = "弹窗组件不可用（缺少 python 或 app/alert_prompt.py）"
            return ""
        btns = [b for b in (buttons or []) if isinstance(b, dict) and b.get("id")]
        if not btns:
            btns = [{"id": "ok", "label": "知道了", "default": True}]
        btns = btns[:4]
        if not close_action:
            close_action = next((b["id"] for b in btns if b.get("default")), btns[-1]["id"])
        if timeout_sec and not timeout_action:
            timeout_action = close_action
        with self._lock:
            if not port or not token:
                self._last_error = "缺少本地服务端口或会话令牌"
                return ""
            if self._active and len(self._queue) >= self.max_queue:
                self.dropped += 1
                return ""
            ticket = uuid.uuid4().hex[:12]
            ent = {
                "ticket": ticket, "kind": str(kind or "alert"), "ctx": dict(ctx or {}),
                "decided": False, "action": "", "created": time.time(),
                "payload": {
                    "ticket": ticket, "title": title, "heading": heading,
                    "lines": [str(x) for x in (lines or [])][:14], "footnote": str(footnote or ""),
                    "buttons": btns, "timeout_sec": float(timeout_sec or 0.0),
                    "timeout_action": str(timeout_action or ""), "close_action": str(close_action),
                    "port": int(port), "token": str(token),
                },
                "close_action": str(close_action),
            }
            self._pending[ticket] = ent
            self._queue.append(ticket)
            self._pump_locked()
            return ticket

    def _pump_locked(self):
        if self._active or not self._queue:
            return
        ticket = self._queue.popleft()
        ent = self._pending.get(ticket)
        if not ent:
            return
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            fp = os.path.join(self.data_dir, "popup_%s.json" % ticket)
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(ent["payload"], f, ensure_ascii=False, indent=1)
        except Exception as e:
            self._last_error = "write popup json: %r" % (e,)
            self._pending.pop(ticket, None)
            self._pump_locked()
            return
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            out = subprocess.DEVNULL
            try:
                out = open(os.path.join(self.data_dir, "popup.log"), "ab")
            except Exception:
                out = subprocess.DEVNULL
            proc = subprocess.Popen(
                [self.helper_python, "-X", "utf8", self.helper, ticket],
                cwd=os.path.dirname(self.app_dir) or self.app_dir, env=env,
                creationflags=CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                stdout=out, stderr=out)
            try:
                if hasattr(out, "close"):
                    out.close()
            except Exception:
                pass
            self._proc = proc
            self._active = ticket
            self.shown += 1
            self._last_error = ""
        except Exception as e:
            self._last_error = "launch popup helper: %r" % (e,)
            self._pending.pop(ticket, None)
            self._pump_locked()
            return
        threading.Thread(target=self._wait_helper, args=(ticket, proc), daemon=True,
                         name="popup-wait").start()

    def _wait_helper(self, ticket: str, proc):
        try:
            proc.wait()
        except Exception:
            pass
        with self._lock:
            ent = self._pending.get(ticket)
            still = bool(ent and not ent.get("decided") and not ent.get("_helper_done"))
            if ent:
                ent["_helper_done"] = True
            action = str((ent or {}).get("close_action") or "dismiss")
        if still:
            self.decide(ticket, action, by="helper-exit")

    def decide(self, ticket: str, action: str, by: str = "user") -> dict:
        """记录用户决定并执行回调；同一 ticket 只生效一次。"""
        ticket = str(ticket or "")
        action = str(action or "")
        with self._lock:
            ent = self._pending.get(ticket)
            if not ent or ent.get("decided"):
                return {"ok": False, "msg": "弹窗已处理或不存在"}
            ent["decided"] = True
            ent["action"] = action
            kind = ent["kind"]
            ctx = dict(ent["ctx"])
            cb = self.on_decision
        result = None
        if callable(cb):
            try:
                result = cb(kind, action, ctx)
            except Exception as e:
                traceback.print_exc()
                result = {"ok": False, "msg": repr(e)}
        with self._lock:
            self._pending.pop(ticket, None)
            self.last_decision = {"ticket": ticket, "kind": kind, "action": action, "by": by,
                                  "ts": time.time(), "result": result}
            if self._active == ticket:
                self._active = ""
                self._proc = None
            try:
                os.remove(os.path.join(self.data_dir, "popup_%s.json" % ticket))
            except Exception:
                pass
            self._pump_locked()
        return {"ok": True, "action": action, "result": result}

    def status(self) -> dict:
        with self._lock:
            return {
                "available": self.available(),
                "active": bool(self._active),
                "active_kind": (self._pending.get(self._active) or {}).get("kind", "") if self._active else "",
                "queued": len(self._queue),
                "shown": self.shown,
                "dropped": self.dropped,
                "last_error": self._last_error,
                "last_decision": self.last_decision,
            }
