# -*- coding: utf-8 -*-
"""多层虚拟机诱捕分析（2027-01-02 新增，VirtualBox + Alpine Linux 无盘联网实验环境）。

拓扑（全部在 VirtualBox 内部网络 intnet「sflab」中，与真实局域网/外网隔离）：
  sf-decoy       10.7.0.1  第一层「诱饵机」：模拟暴露弱口令的内网文件服务器（80 假管理页 / 8080 测试载荷 / 8081 回连收集）
  sf-analysis-1..N         第二层「分析机」（N 可 1–3 台）：从诱饵机下载测试载荷到 /tmp/drop/，执行后释放进程并回连诱饵机；
                           分析机内运行的 shell agent 轮询 /proc /tmp/drop /proc/net/tcp，把事件经串口发给主机（VMLAB_EVT）。
主机侧解析串口事件 → 告警时间线（tag 虚拟机诱捕）→ 界面「诱捕沙箱」实时展示。

边界：
· 只使用本机 VirtualBox 的 intnet 内部网络，不桥接、不 NAT，不接触真实网络；
· 默认只运行无害测试脚本（写入 /tmp/drop、启动 busybox sleep、访问诱捕机），不是真实恶意样本；
· 分析机与诱饵机均为 Alpine 内存系统（无磁盘），停止即销毁运行状态；VirtualBox 不接受宿主机路径直接注入，脚本经串口 base64 下发；
· 规避/复杂恶意样本（反虚拟机检测、持久化、Windows PE）需要后续 Windows 镜像或额外 agent，本版尚未实现。
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import traceback
import uuid

import paths

BASE_DIR = r"D:\SilverFoxVMLab"
ISO_FILE = os.path.join(BASE_DIR, "iso", "alpine-virt-3.25.1-x86_64.iso")
VM_DIR = os.path.join(BASE_DIR, "vms")
LOG_DIR = os.path.join(BASE_DIR, "logs")
REG_FILE = os.path.join(paths.DATA_DIR, "vmlab.json")
VBOX_CANDIDATES = [
    r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
    r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
]
INTNET = "sflab"
PORT_MIN, PORT_MAX = 45200, 45290
MAX_ANALYSIS = 3
CREATE_NO_WINDOW = 0x08000000

_AGENT_SH = r"""#!/bin/sh
# vmlab agent (busybox ash) — 只读轮询，不改系统；事件经串口 VMLAB_EVT 发给主机
NODE="__NODE__"
TTY=/dev/ttyS0
evt() { printf 'VMLAB_EVT %s\n' "$1" > $TTY; }
jesc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'; }
mkdir -p /tmp/drop /tmp/vmlab_agent
: > /tmp/vmlab_agent/seen_pids
: > /tmp/vmlab_agent/seen_files
: > /tmp/vmlab_agent/seen_nets
evt "{\"node\":\"$NODE\",\"type\":\"agent_ready\",\"pid\":$$}"
( while true; do
    for f in /tmp/drop/*; do
      [ -e "$f" ] || continue
      b=$(basename "$f"); sz=$(wc -c < "$f" 2>/dev/null || echo 0)
      if ! grep -qx "$b:$sz" /tmp/vmlab_agent/seen_files 2>/dev/null; then
        echo "$b:$sz" >> /tmp/vmlab_agent/seen_files
        evt "{\"node\":\"$NODE\",\"type\":\"file\",\"name\":\"$(jesc "$b")\",\"size\":${sz:-0}}"
      fi
    done
    sleep 0.3
  done ) &
( while true; do
    for d in /proc/[0-9]*; do
      pid=${d#/proc/}
      [ -d "$d" ] || continue
      if ! grep -qx "$pid" /tmp/vmlab_agent/seen_pids 2>/dev/null; then
        echo "$pid" >> /tmp/vmlab_agent/seen_pids
        [ "$pid" = "$$" ] && continue
        cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
        [ -z "$cmd" ] && continue
        exe=$(readlink "$d/exe" 2>/dev/null)
        comm=$(cat "$d/comm" 2>/dev/null)
        case "$exe $cmd" in
          *"/tmp/drop/"*)
            ppid=$(awk '{print $4}' "$d/stat" 2>/dev/null)
            evt "{\"node\":\"$NODE\",\"type\":\"proc\",\"pid\":$pid,\"ppid\":${ppid:-0},\"comm\":\"$(jesc "$comm")\",\"exe\":\"$(jesc "$exe")\",\"cmd\":\"$(jesc "$cmd")\"}"
            ;;
        esac
      fi
    done
    sleep 0.25
  done ) &
( while true; do
    awk 'NR>1 { split($3,a,":"); if (a[1]=="0100070A") print a[2] }' /proc/net/tcp 2>/dev/null | sort -u | while read h; do
      if ! grep -qx "$h" /tmp/vmlab_agent/seen_nets 2>/dev/null; then
        echo "$h" >> /tmp/vmlab_agent/seen_nets
        port=$((0x$h))
        evt "{\"node\":\"$NODE\",\"type\":\"net\",\"remote\":\"10.7.0.1\",\"port\":$port}"
      fi
    done
    sleep 0.2
  done ) &
( while true; do sleep 10; evt "{\"node\":\"$NODE\",\"type\":\"heartbeat\"}"; done ) &
echo AGENT_STARTED
"""

_PAYLOAD_SH = r"""#!/bin/sh
# vmlab 无害测试载荷（仅写入 /tmp/drop 并回连诱捕机，不修改系统、不攻击任何真实网络）
cat > /tmp/drop/update_agent <<'EOF'
#!/bin/sh
# 模拟常驻“恶意进程”：只 sleep，不做任何真实操作
sleep 90
EOF
chmod +x /tmp/drop/update_agent 2>/dev/null
echo "VMLAB benign test payload $(date)" > /tmp/drop/readme.txt
sh /tmp/drop/update_agent &
wget -q -O /dev/null "http://10.7.0.1:8081/checkin?node=$(hostname)&pid=$$" 2>/dev/null
sleep 1
"""

_DECOY_SETUP = r"""#!/bin/sh
mkdir -p /www
cat > /www/index.html <<'EOF'
<!doctype html><html><head><meta charset="utf-8"><title>内网文件服务器（VMLab 诱饵）</title></head>
<body><h1>公司内网文件服务器 · 弱口令演示诱饵</h1>
<p>本页面仅存在于 VirtualBox 隔离内网（intnet sflab）中的 Alpine 诱饵虚拟机，没有真实权限。</p>
<p>演示用默认口令：admin / admin123</p>
<ul><li><a href="/secret.txt">secret.txt</a></li><li><a href="http://10.7.0.1:8080/payload.sh">payload.sh（无害测试脚本）</a></li></ul>
</body></html>
EOF
printf 'VMLAB bait secret (fake)\n' > /www/secret.txt
: > /tmp/hits.log
(while true; do { L=$(wc -c < /www/index.html); printf 'HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' "$L"; cat /www/index.html; } | nc -l -p 80 >> /tmp/hits.log 2>&1; done) &
(while true; do { L=$(wc -c < /www/payload.sh); printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' "$L"; cat /www/payload.sh; } | nc -l -p 8080 >> /tmp/hits.log 2>&1; done) &
(while true; do { printf 'HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'; } | nc -l -p 8081 >> /tmp/hits.log 2>&1; done) &
( tail -n +1 -f /tmp/hits.log | awk '{ print "VMLAB_HIT " $0; fflush() }' ) &
echo DECOY_READY
"""


def _log(msg):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, "vmlab-host.log"), "a", encoding="utf-8", errors="replace") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def _free_port(used: set[int] | None = None) -> int:
    used = used or set()
    for p in range(PORT_MIN, PORT_MAX):
        if p in used:
            continue
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            s.close()
            return p
        except Exception:
            try:
                s.close()
            except Exception:
                pass
    return PORT_MIN


class SerialConn:
    """VirtualBox 串口 TCP 连接：后台读线程持续累积输出并写日志。"""

    def __init__(self, port: int, log_path: str = ""):
        self.port = port
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.settimeout(0.2)
        self.lock = threading.Lock()
        self.buf = ""
        self.closed = False
        self.log_path = log_path
        self.logf = None
        if log_path:
            try:
                os.makedirs(os.path.dirname(log_path), exist_ok=True)
                self.logf = open(log_path, "a", encoding="utf-8", errors="replace")
            except Exception:
                self.logf = None
        self.thread = threading.Thread(target=self._loop, daemon=True, name="vmlab-serial-%d" % port)
        self.thread.start()

    def _loop(self):
        while not self.closed:
            try:
                d = self.sock.recv(4096)
                if not d:
                    break
                txt = d.decode("utf-8", "replace").replace("\r", "")
                with self.lock:
                    self.buf += txt
                    if len(self.buf) > 2000000:
                        self.buf = self.buf[-1000000:]
                if self.logf:
                    try:
                        self.logf.write(txt)
                        self.logf.flush()
                    except Exception:
                        pass
            except socket.timeout:
                continue
            except Exception:
                break

    def mark(self) -> int:
        with self.lock:
            return len(self.buf)

    def since(self, pos: int) -> str:
        with self.lock:
            return self.buf[pos:]

    def tail(self, n: int = 2500) -> str:
        with self.lock:
            return self.buf[-n:]

    def wait_for(self, pat: str, timeout: float = 15.0, pos: int = 0):
        rx = re.compile(pat)
        t0 = time.time()
        while time.time() - t0 < timeout:
            with self.lock:
                txt = self.buf[pos:]
            m = rx.search(txt)
            if m:
                return m
            time.sleep(0.1)
        return None

    def send(self, text: str):
        self.sock.sendall(text.encode("utf-8", "replace"))

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            if self.logf:
                self.logf.close()
        except Exception:
            pass


def parse_event_line(line: str, role: str = "") -> dict | None:
    """解析串口中的一行：VMLAB_EVT {json} / VMLAB_HIT method path ...。返回事件 dict 或 None。"""
    s = (line or "").strip()
    if "VMLAB_EVT " in s:
        body = s.split("VMLAB_EVT ", 1)[1].strip()
        try:
            d = json.loads(body)
        except Exception:
            return None
        if not isinstance(d, dict) or not d.get("type"):
            return None
        d["role"] = role
        return d
    if "VMLAB_HIT " in s:
        body = s.split("VMLAB_HIT ", 1)[1].strip()
        mm = re.match(r"(GET|POST|HEAD|PUT|DELETE|OPTIONS)\s+(\S+)", body)
        if not mm:
            return None
        return {"type": "bait_hit", "role": "decoy", "method": mm.group(1), "path": mm.group(2)[:200]}
    return None


def classify_event(ev: dict, decoy_ip: str = "10.7.0.1") -> dict:
    """把原始事件补上 severity / summary（用于界面与告警）。"""
    t = str(ev.get("type") or "")
    node = str(ev.get("node") or ev.get("role") or "vm")
    out = dict(ev)
    if t == "file":
        out["severity"] = "medium"
        out["summary"] = "新落地文件：%s（%s 字节）" % (ev.get("name"), ev.get("size", 0))
    elif t == "proc":
        out["severity"] = "high"
        out["summary"] = "释放进程：PID %s %s ← %s" % (ev.get("pid"), ev.get("comm") or "?", (ev.get("cmd") or ev.get("exe") or "")[:100])
    elif t == "net":
        out["severity"] = "high"
        out["summary"] = "外联诱捕机：%s:%s（疑似回连）" % (ev.get("remote") or decoy_ip, ev.get("port", "?"))
    elif t == "bait_hit":
        path = str(ev.get("path") or "")
        if "checkin" in path:
            out["severity"] = "high"
            out["summary"] = "诱捕机收到回连请求：%s %s" % (ev.get("method", "GET"), path)
        elif "payload" in path or "sample" in path:
            out["severity"] = "medium"
            out["summary"] = "诱捕机上的测试载荷被下载：%s %s" % (ev.get("method", "GET"), path)
        else:
            out["severity"] = "info"
            out["summary"] = "诱捕机收到访问：%s %s" % (ev.get("method", "GET"), path)
    elif t == "agent_ready":
        out["severity"] = "info"
        out["summary"] = "分析机探针就绪（PID %s）" % ev.get("pid", "?")
    elif t == "heartbeat":
        out["severity"] = "info"
        out["summary"] = "探针心跳"
    else:
        out["severity"] = "info"
        out["summary"] = str(ev)[:160]
    return out


class VMLab:
    def __init__(self, on_event=None):
        self.on_event = on_event
        self._lock = threading.RLock()
        self.vbox = ""
        self.version = ""
        self.env = {}
        self.nodes: list[dict] = []
        self.conns: dict[str, SerialConn] = {}
        self.parsers: dict[str, dict] = {}
        self.events: list[dict] = []
        self.phase = "idle"
        self.run_id = ""
        self.error = ""
        self.started_at = 0.0
        self.finished_at = 0.0
        self.analysis_count = 1
        self.auto_stop = True
        self.auto_stopped = False
        self._runner = None
        self._monitor_stop = False
        self._monitor_thread = None
        self._last_log_tail: dict[str, str] = {}
        self.registry = self._load_registry()
        self._env_cache = {"ts": 0.0, "data": None}
        try:
            self._cleanup_orphans()
        except Exception:
            pass
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True, name="vmlab-monitor")
        self._monitor_thread.start()

    # ---------------------------------------------------------------- 环境与注册表
    def _load_registry(self) -> dict:
        try:
            with open(REG_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("vms"), dict):
                return d
        except Exception:
            pass
        return {"vms": {}}

    def _save_registry(self):
        try:
            os.makedirs(os.path.dirname(REG_FILE), exist_ok=True)
            tmp = REG_FILE + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.registry, f, ensure_ascii=False, indent=1)
            os.replace(tmp, REG_FILE)
        except Exception:
            pass

    def _vbm(self, *args, timeout: float = 30.0) -> tuple[int, str]:
        if not self.vbox:
            return 127, "VBoxManage not found"
        try:
            r = subprocess.run([self.vbox] + [str(a) for a in args], capture_output=True, timeout=timeout,
                               creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
            txt = (r.stdout + r.stderr).decode("utf-8", "replace")
            return r.returncode, txt.strip()
        except Exception as e:
            return 1, "%s: %s" % (type(e).__name__, e)

    def env_info(self, force: bool = False) -> dict:
        with self._lock:
            if not force and self._env_cache["data"] is not None and time.time() - self._env_cache["ts"] < 60:
                return dict(self._env_cache["data"])
        vbox = ""
        for c in VBOX_CANDIDATES:
            if os.path.isfile(c):
                vbox = c
                break
        self.vbox = vbox
        ver = ""
        if vbox:
            rc, out = self._vbm("--version", timeout=15)
            ver = out.splitlines()[0].strip() if rc == 0 and out else ""
        self.version = ver
        iso_ok = os.path.isfile(ISO_FILE)
        iso_size = os.path.getsize(ISO_FILE) if iso_ok else 0
        issues = []
        if not vbox:
            issues.append("未找到 VirtualBox（VBoxManage.exe）；请安装 VirtualBox 7.x")
        if not iso_ok or iso_size < 20000000:
            issues.append("缺少 Alpine 虚拟镜像：%s" % ISO_FILE)
        if not os.path.isdir(VM_DIR):
            issues.append("VM 目录不存在：%s" % VM_DIR)
        info = {"vbox": vbox, "version": ver, "vbox_ok": bool(vbox and ver), "iso": ISO_FILE,
                "iso_ok": bool(iso_ok and iso_size > 20000000), "iso_size": iso_size,
                "base_dir": BASE_DIR, "intnet": INTNET, "ready": not issues, "issues": issues,
                "analysis_max": MAX_ANALYSIS}
        with self._lock:
            self._env_cache = {"ts": time.time(), "data": info}
            self.env = info
        return dict(info)

    def _cleanup_orphans(self):
        """服务重启后，把上次遗留的 sf-* 实验 VM 强制断电（只动我们注册表里的 VM）。"""
        self.env_info()
        names = list((self.registry.get("vms") or {}).keys())
        if not names or not self.vbox:
            return
        for name in names:
            rc, out = self._vbm("showvminfo", name, "--machinereadable", timeout=10)
            if rc == 0 and ('VMState="running"' in out or 'VMState="paused"' in out or 'VMState="stuck"' in out):
                self._vbm("controlvm", name, "poweroff", timeout=15)
                _log("cleanup orphan VM " + name)

    def _vm_names(self, analysis: int) -> list[dict]:
        nodes = [{"name": "sf-decoy", "role": "decoy", "ip": "10.7.0.1", "mac": "080027A1B201", "label": "诱饵机"}]
        for i in range(1, max(1, int(analysis)) + 1):
            nodes.append({"name": "sf-analysis-%d" % i, "role": "analysis", "ip": "10.7.0.%d" % (1 + i),
                          "mac": "080027A1B2%02X" % (0x10 + i), "label": "分析机 %d" % i})
        return nodes

    def _port_for(self, name: str, used: set) -> int:
        reg = (self.registry.get("vms") or {}).get(name) or {}
        p = int(reg.get("serial_port") or 0)
        if p and p not in used:
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", p))
                s.close()
                used.add(p)
                return p
            except Exception:
                try:
                    s.close()
                except Exception:
                    pass
        p = _free_port(used)
        used.add(p)
        self.registry.setdefault("vms", {})[name] = {"serial_port": p}
        return p

    def _ensure_vm(self, node: dict, serial_port: int) -> tuple[bool, str]:
        name = node["name"]
        rc, out = self._vbm("showvminfo", name, "--machinereadable", timeout=15)
        exists = (rc == 0)
        if not exists:
            os.makedirs(VM_DIR, exist_ok=True)
            rc, out = self._vbm("createvm", "--name", name, "--ostype", "Linux_64", "--register",
                                "--basefolder", VM_DIR, timeout=30)
            if rc != 0:
                return False, "createvm 失败：" + out[-200:]
            rc, out = self._vbm("storagectl", name, "--name", "SATA", "--add", "sata",
                                "--controller", "IntelAhci", "--portcount", "2", "--bootable", "on", timeout=20)
            if rc != 0:
                return False, "storagectl 失败：" + out[-200:]
        else:
            # 已在运行则先断电
            if 'VMState="running"' in out or 'VMState="paused"' in out:
                self._vbm("controlvm", name, "poweroff", timeout=15)
                time.sleep(0.8)
        args = ["modifyvm", name, "--memory", "384", "--cpus", "1", "--acpi", "on", "--ioapic", "on",
                "--rtc-use-utc", "on", "--paravirt-provider", "default",
                "--nic1", "intnet", "--intnet1", INTNET, "--nictype1", "virtio", "--cableconnected1", "on",
                "--macaddress1", node["mac"], "--audio-enabled", "off", "--usb", "off", "--vram", "16",
                "--graphicscontroller", "vmsvga", "--boot1", "dvd", "--boot2", "none", "--boot3", "none",
                "--boot4", "none", "--uart1", "0x3F8", "4", "--uart-mode1", "tcpserver", str(serial_port)]
        rc, out = self._vbm(*args, timeout=30)
        if rc != 0:
            return False, "modifyvm 失败：" + out[-240:]
        rc, out = self._vbm("storageattach", name, "--storagectl", "SATA", "--port", "0", "--device", "0",
                            "--type", "dvddrive", "--medium", ISO_FILE, timeout=30)
        if rc != 0:
            return False, "挂载 ISO 失败：" + out[-200:]
        return True, ""

    # ---------------------------------------------------------------- 串口与命令
    def _connect_serial(self, port: int, log_path: str, timeout: float = 12.0) -> SerialConn | None:
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                return SerialConn(port, log_path)
            except Exception:
                time.sleep(0.2)
        return None

    def _login(self, conn: SerialConn, timeout: float = 35.0) -> bool:
        pos = conn.mark()
        t0 = time.time()
        sent_nl = 0.0
        while time.time() - t0 < timeout:
            txt = conn.since(pos)
            if "login:" in txt:
                conn.send("root\n")
                if conn.wait_for(r"localhost:~#|/ #|# ", timeout=10, pos=pos):
                    time.sleep(0.3)
                    conn.send("stty -echo 2>/dev/null; echo SHELL_READY\n")
                    if conn.wait_for(r"SHELL_READY", timeout=6, pos=pos):
                        return True
                    return True
                return False
            if time.time() - sent_nl > 1.5:
                conn.send("\n")
                sent_nl = time.time()
            time.sleep(0.15)
        return False

    def _push_file(self, conn: SerialConn, remote: str, content: str | bytes, timeout: float = 20.0) -> bool:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        b64 = base64.b64encode(raw).decode("ascii")
        tag = "PUSHOK_" + uuid.uuid4().hex[:8]
        pos = conn.mark()
        conn.send("rm -f /tmp/.vmlab_b64\n")
        for i in range(0, len(b64), 300):
            conn.send("echo '%s' >> /tmp/.vmlab_b64\n" % b64[i:i + 300])
            time.sleep(0.004)
        conn.send("base64 -d /tmp/.vmlab_b64 > '%s'; chmod +x '%s' 2>/dev/null; echo %s $(wc -c < '%s' 2>/dev/null)\n" % (
            remote, remote, tag, remote))
        return bool(conn.wait_for(re.escape(tag) + r"\s+" + str(len(raw)) + r"\b", timeout=timeout, pos=pos))

    def _run_cmd(self, conn: SerialConn, cmd: str, tag: str, timeout: float = 15.0) -> str:
        pos = conn.mark()
        conn.send(cmd + " ; echo %s\n" % tag)
        m = conn.wait_for(re.escape(tag), timeout=timeout, pos=pos)
        out = conn.since(pos)
        if m:
            out = out[:m.start()] if m.start() < len(out) else out
        return out[-4000:]

    # ---------------------------------------------------------------- 事件解析
    def _monitor_loop(self):
        while not self._monitor_stop:
            try:
                with self._lock:
                    items = list(self.parsers.items())
                for name, st in items:
                    conn = st.get("conn")
                    if not conn:
                        continue
                    txt = conn.since(st["pos"])
                    if not txt:
                        continue
                    # 只处理到最后一个换行；未完成行留在下轮（按位置回退）
                    idx = txt.rfind("\n")
                    if idx < 0:
                        continue
                    chunk = txt[:idx + 1]
                    st["pos"] += len(chunk)
                    for line in chunk.splitlines():
                        ev = parse_event_line(line, role=st.get("role", ""))
                        if not ev:
                            continue
                        ev.setdefault("node", name)
                        self._handle_event(ev)
            except Exception:
                pass
            time.sleep(0.25)

    def _handle_event(self, ev: dict):
        ev = classify_event(ev)
        ev["ts"] = time.time()
        ev["time"] = time.strftime("%H:%M:%S")
        ev["run_id"] = self.run_id
        with self._lock:
            self.events.insert(0, ev)
            del self.events[300:]
        _log("event %s" % json.dumps({k: ev.get(k) for k in ("node", "type", "severity", "summary")}, ensure_ascii=False))
        if callable(self.on_event) and ev.get("severity") in ("medium", "high"):
            try:
                self.on_event(ev)
            except Exception:
                traceback.print_exc()

    # ---------------------------------------------------------------- 启动 / 停止
    def _set(self, **kw):
        with self._lock:
            for k, v in kw.items():
                setattr(self, k, v)

    def start_lab(self, analysis: int = 1, auto_stop: bool = True) -> dict:
        with self._lock:
            if self.phase in ("starting", "running", "stopping"):
                return {"ok": False, "msg": "诱捕链路已经在运行或正在切换（当前：%s）" % self.phase}
            self.analysis_count = max(1, min(MAX_ANALYSIS, int(analysis or 1)))
            self.auto_stop = bool(auto_stop)
            self.auto_stopped = False
            self.phase = "starting"
            self.error = ""
            self.events = []
            self.run_id = time.strftime("%H%M%S") + "-" + uuid.uuid4().hex[:4]
            self.started_at = time.time()
            self.finished_at = 0.0
        self._runner = threading.Thread(target=self._run_lab, daemon=True, name="vmlab-run")
        self._runner.start()
        return {"ok": True, "msg": "已开始搭建诱捕链路（%d 台分析机），启动约需 30–60 秒" % self.analysis_count, "run_id": self.run_id}

    def _run_lab(self):
        nodes = []
        try:
            env = self.env_info()
            if not env.get("ready"):
                raise RuntimeError("；".join(env.get("issues") or ["环境未就绪"]))
            self._stop_serial_only()
            used: set[int] = set()
            nodes = self._vm_names(self.analysis_count)
            for i, n in enumerate(nodes):
                n["label"] = n["label"]
                n["serial_port"] = self._port_for(n["name"], used)
            with self._lock:
                self.nodes = [dict(n, state="starting", serial_tail="") for n in nodes]
            # 1) 建立/启动 VM
            for idx, n in enumerate(nodes):
                ok, err = self._ensure_vm(n, n["serial_port"])
                if not ok:
                    raise RuntimeError("%s：%s" % (n["name"], err))
                rc, out = self._vbm("startvm", n["name"], "--type", "headless", timeout=40)
                if rc != 0:
                    raise RuntimeError("启动 %s 失败：%s" % (n["name"], out[-200:]))
                _log("started VM %s port %s" % (n["name"], n["serial_port"]))
                conn = self._connect_serial(n["serial_port"], os.path.join(LOG_DIR, "%s-serial.log" % n["name"]), timeout=12)
                if not conn:
                    raise RuntimeError("%s 串口连接失败" % n["name"])
                self.conns[n["name"]] = conn
                if not self._login(conn):
                    raise RuntimeError("%s 登录 Alpine 超时（串口无响应）" % n["name"])
                tail = self._run_cmd(conn, "ip link set eth0 up 2>/dev/null; ip addr add %s/24 dev eth0 2>/dev/null; hostname %s; echo NET_%s" % (
                    n["ip"], n["name"], n["ip"]), "NETOK_" + uuid.uuid4().hex[:6], timeout=8)
                with self._lock:
                    for nn in self.nodes:
                        if nn["name"] == n["name"]:
                            nn["state"] = "online"
                self.parsers[n["name"]] = {"conn": conn, "role": n["role"], "pos": 0}
            # 2) 配置诱饵机
            decoy = nodes[0]
            dconn = self.conns[decoy["name"]]
            self._run_cmd(dconn, "mkdir -p /www", "MKWWW_" + uuid.uuid4().hex[:6], timeout=6)
            if not self._push_file(dconn, "/www/payload.sh", _PAYLOAD_SH):
                raise RuntimeError("下发测试载荷到诱饵机失败")
            if not self._push_file(dconn, "/tmp/decoy_setup.sh", _DECOY_SETUP):
                raise RuntimeError("下发诱饵机配置脚本失败")
            out = self._run_cmd(dconn, "sh /tmp/decoy_setup.sh", "DECOYOK_" + uuid.uuid4().hex[:6], timeout=15)
            # 3) 配置分析机
            for n in nodes[1:]:
                aconn = self.conns[n["name"]]
                agent = _AGENT_SH.replace("__NODE__", n["name"])
                if not self._push_file(aconn, "/tmp/agent.sh", agent):
                    raise RuntimeError("下发分析机探针到 %s 失败" % n["name"])
                if not self._push_file(aconn, "/tmp/payload.sh", _PAYLOAD_SH):
                    raise RuntimeError("下发测试载荷到 %s 失败" % n["name"])
                self._run_cmd(aconn, "mkdir -p /tmp/drop; sh /tmp/agent.sh", "AGENTOK_" + uuid.uuid4().hex[:6], timeout=12)
                time.sleep(0.5)
            self._set(phase="running")
            # 4) 触发：所有分析机从诱饵机下载并释放测试载荷
            time.sleep(1.0)
            for n in nodes[1:]:
                aconn = self.conns[n["name"]]
                tag = "TRIG_" + uuid.uuid4().hex[:6]
                cmd = ("wget -q -O /tmp/drop/payload.sh http://10.7.0.1:8080/payload.sh; sleep 0.5; "
                       "chmod +x /tmp/drop/payload.sh; (sh /tmp/drop/payload.sh >/dev/null 2>&1 &); echo %s" % tag)
                aconn.send(cmd + "\n")
                aconn.wait_for(re.escape(tag), timeout=12)
                time.sleep(0.3)
            # 5) 等待事件收集
            time.sleep(9.0)
            self._set(phase="done", finished_at=time.time())
            _log("lab run finished %s events=%d" % (self.run_id, len(self.events)))
            # 6) 完成后默认自动关闭虚拟机，避免 3 台 VM 长期空闲占用 CPU/内存（日志与事件保留）
            if self.auto_stop:
                for _ in range(12):
                    time.sleep(1.0)
                    if self.phase != "done":
                        return
                self._poweroff_vms()
                with self._lock:
                    for nn in self.nodes:
                        nn["state"] = "stopped"
                    self.auto_stopped = True
                _log("auto stopped VMs after done")
        except Exception as e:
            tb = traceback.format_exc()
            _log("lab error: %s\n%s" % (e, tb))
            self._set(phase="error", error=str(e)[:300], finished_at=time.time())
            try:
                self._poweroff_vms()
            except Exception:
                pass

    def _stop_serial_only(self):
        for c in list(self.conns.values()):
            try:
                c.close()
            except Exception:
                pass
        self.conns = {}
        self.parsers = {}

    def _poweroff_vms(self):
        names = [n["name"] for n in (self.nodes or [])] or list((self.registry.get("vms") or {}).keys())
        for c in list(self.conns.values()):
            try:
                c.send("poweroff -f\n")
            except Exception:
                pass
        time.sleep(1.0)
        for name in names:
            rc, out = self._vbm("showvminfo", name, "--machinereadable", timeout=10)
            if rc == 0 and ('VMState="running"' in out or 'VMState="paused"' in out or 'VMState="stuck"' in out):
                self._vbm("controlvm", name, "poweroff", timeout=15)
        self._stop_serial_only()

    def stop_lab(self) -> dict:
        with self._lock:
            if self.phase in ("stopping",):
                return {"ok": True, "msg": "正在停止"}
            old = self.phase
            self.phase = "stopping"
        try:
            self._poweroff_vms()
        except Exception:
            traceback.print_exc()
        with self._lock:
            for n in self.nodes:
                n["state"] = "stopped"
            self.phase = "idle"
            self.finished_at = time.time()
        return {"ok": True, "msg": "已停止并退出全部诱捕虚拟机" + ("" if old != "idle" else "（原本没有在运行）")}

    # ---------------------------------------------------------------- 状态
    def status(self) -> dict:
        env = self.env_info()
        with self._lock:
            nodes = []
            for n in self.nodes:
                c = self.conns.get(n["name"])
                nodes.append({"name": n["name"], "role": n["role"], "label": n.get("label") or n["name"],
                              "ip": n["ip"], "serial_port": n.get("serial_port", 0), "state": n.get("state", ""),
                              "tail": (c.tail(1200) if c else "")})
            return {
                "ok": True, "env": env, "phase": self.phase, "run_id": self.run_id, "error": self.error,
                "started_at": self.started_at, "finished_at": self.finished_at,
                "analysis_count": self.analysis_count, "auto_stop": self.auto_stop,
                "auto_stopped": self.auto_stopped, "nodes": nodes,
                "events": list(self.events[:120]),
                "event_counts": {"file": sum(1 for e in self.events if e.get("type") == "file"),
                                 "proc": sum(1 for e in self.events if e.get("type") == "proc"),
                                 "net": sum(1 for e in self.events if e.get("type") == "net"),
                                 "bait_hit": sum(1 for e in self.events if e.get("type") == "bait_hit")},
                "notes": [
                    "虚拟机只连 VirtualBox 内部网络 intnet（%s），与真实局域网/外网隔离" % INTNET,
                    "默认运行无害测试脚本（写入 /tmp/drop、启动 sleep 进程、回连诱捕机），不攻击任何真实网络；每台 VM 384MB / 1 vCPU，完成后默认约 12 秒自动关闭",
                    "Alpine 为内存系统（无磁盘），停止后运行状态即清除；虚拟机定义保留在 D:\\SilverFoxVMLab\\vms",
                ],
            }
