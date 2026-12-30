#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""M6 CLI/JSON 黑盒验收（真实 EXE + 随机非 4823 回环 mock）。

默认验收 dist/keildbg-rs.exe（0.4.1）。对另一个 EXE 或解压包补测：
    python -B tests/m6_cli.py --exe <EXE路径> --report <结果JSON路径>
无原版 Python CLI/协议层的环境加 --skip-legacy，仍执行全部 M6 EXE 用例。

安全边界：mock 只绑定 127.0.0.1:0（断言非 4823）；EXE 网络调用显式使用随机非 4823 端口；
原 Python 仅运行 status/read(C标识符)/mem/regs/console/bp list；不使用真实 UV4、DLL 或板卡；
锁、guard、TMP/TEMP 与子进程 cwd 全部隔离到本次临时目录。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_PORT = 4823
HOST = "127.0.0.1"
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

ACTIONS_21 = [
    "status", "read", "eval", "mem", "regs", "write", "bp list", "bp set", "bp clear",
    "run", "stop", "reset", "step", "enter", "exit", "console", "cmd", "launch",
    "build", "flash", "doctor",
]
CONFIRM_SPECS = [
    ("enter", "enter", ["enter"]), ("exit", "exit", ["exit"]),
    ("run", "run", ["run"]), ("stop", "stop", ["stop"]), ("reset", "reset", ["reset"]),
    ("step", "step", ["step"]), ("bp set", "bp-set", ["bp", "set"]),
    ("bp clear", "bp-clear", ["bp", "clear"]), ("launch", "launch", ["launch"]),
    ("build", "build", ["build"]), ("flash", "flash", ["flash"]),
    ("write", "write", ["write"]), ("eval", "eval", ["eval"]), ("cmd", "cmd", ["cmd"]),
]
DEFAULT_BPS = [
    {"number": 0, "kind": "exec", "access": None, "address": "0x08000DB4",
     "length": None, "expr": "main", "count": 1, "enabled": True},
    {"number": 2, "kind": "access", "access": "WR", "address": "0x20000000",
     "length": 4, "expr": "0x20000000", "count": 3, "enabled": False},
]
FORBIDDEN_WIRE_CMDS = {
    0x1000, 0x1001, 0x1006, 0x1007, 0x1008, 0x1009, 0x100A, 0x100C,
    0x2000, 0x2001, 0x2002, 0x2003, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009,
    0x200C, 0x200D, 0x200E, 0x2010, 0x2012, 0x2014, 0x2016, 0x2029,
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def strict_json_bytes(raw: bytes):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        return None, f"stdout 非严格 UTF-8: {e}", ""
    s = text.strip()
    if not s:
        return None, "stdout 为空", text
    if s.startswith("\ufeff"):
        return None, "stdout 含 BOM", text
    try:
        return json.loads(s), None, text
    except Exception as e:  # noqa: BLE001
        return None, f"stdout 非单一 JSON: {e}", text


def compact(value, limit: int = 260):
    if isinstance(value, str):
        if len(value) <= limit:
            return value
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        return f"{value[:limit]}...(len={len(value)},sha256={digest})"
    if isinstance(value, list):
        if len(value) > 80:
            return [compact(v, limit) for v in value[:80]] + [f"...(共 {len(value)} 项)"]
        return [compact(v, limit) for v in value]
    if isinstance(value, dict):
        return {k: compact(v, limit) for k, v in value.items()}
    return value


def norm_int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            s = v.strip()
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


def norm_hex(v):
    return re.sub(r"[\s:]", "", v).lower() if isinstance(v, str) else None


def norm_type(v):
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    if s.startswith("vtt_"):
        s = s[4:]
    aliases = {
        "uint": "unsigned int", "int32": "int", "int32_t": "int",
        "uint32": "unsigned int", "uint32_t": "unsigned int",
        "uint16": "unsigned short", "uint16_t": "unsigned short", "ushort": "unsigned short",
        "uint8": "unsigned char", "uint8_t": "unsigned char",
    }
    return aliases.get(s, s)


def same_value(a, b) -> bool:
    if isinstance(a, (int, float)) and not isinstance(a, bool) and \
            isinstance(b, (int, float)) and not isinstance(b, bool):
        if isinstance(a, float) or isinstance(b, float):
            return abs(float(a) - float(b)) <= 1e-5
        return int(a) == int(b)
    return a == b


def frame(ecmd: int, payload: bytes) -> bytes:
    return struct.pack("<3IQdI", 32 + len(payload), ecmd, len(payload), 0, 0.0, 0) + payload


def resp(cmd: int, status: int, body: bytes = b"") -> bytes:
    header = struct.pack("<3IQdI", 40 + len(body), cmd, len(body), 0, 0.0, 0)
    return header + struct.pack("<II", cmd, status) + body


def cframe(text: str) -> bytes:
    b = text.encode("utf-8")
    return frame(0x5020, struct.pack("<i", len(b) + 1) + b + b"\x00")


def aframe(origin: int, status: int, text: str) -> bytes:
    return frame(0x4000, struct.pack("<II", origin, status) + text.encode("utf-8"))


def vset_bytes(vtype: int, val, name: str) -> bytes:
    union = struct.pack("<f", float(val)) if vtype == 10 else (
        struct.pack("<d", float(val)) if vtype == 11 else struct.pack("<q", int(val)))
    nb = name.encode("utf-8")
    return struct.pack("<I", vtype) + union[:8].ljust(8, b"\x00") + struct.pack("<i", len(nb)) + nb


def render_bl(b: dict) -> str:
    head = (f"A {b.get('access') or 'WR'} {b['address']} len={b.get('length') or 1}"
            if b.get("kind") == "access" else f"E {b['address']}")
    state = "enabled" if b.get("enabled", True) else "disabled"
    return f"{b['number']}: ({head}) '{b['expr']}', CNT={b.get('count', 0)}, {state}"


def exec_text(data: bytes) -> str:
    if len(data) >= 36:
        nlen = struct.unpack("<i", data[32:36])[0]
        if 0 < nlen <= 256 and 36 + nlen <= len(data):
            return data[36:36 + nlen].decode("utf-8", "replace").rstrip("\x00")
    return data.decode("utf-8", "replace").rstrip("\x00")


class UvMock:
    """线程安全 UVSOCK mock，只绑定 127.0.0.1:0。"""

    def __init__(self, cfg: dict | None = None, role: str = "rust"):
        self.cfg = dict(cfg or {})
        if "status_sequence" in self.cfg:
            self.cfg["status_sequence"] = list(self.cfg["status_sequence"])
        self.role = role
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, 0))
        self.host, self.port = self.sock.getsockname()[:2]
        self.port = int(self.port)
        assert self.host == HOST and self.port != FORBIDDEN_PORT
        self.sock.listen(32)
        self.sock.settimeout(0.1)
        self.stop_event = threading.Event()
        self.lock = threading.RLock()
        self.open_conns, self.timers, self.threads = {}, [], []
        self.accept_thread = None
        self.requests, self.bad_frames = [], []
        self.conn_count = 0
        self.cmd_counts = {}
        self.debugging = self.cfg.get("debugging", True)
        self.running = self.cfg.get("running", False)
        self.pc = self.cfg.get("pc", 0x08000DB4)
        self.target = self.cfg.get("target", "T1")
        self.mem = bytearray(0x20000)
        struct.pack_into("<i", self.mem, 0, 0x11223344)
        struct.pack_into("<I", self.mem, 4, 0xDEADBEEF)
        struct.pack_into("<f", self.mem, 8, 3.14)
        struct.pack_into("<H", self.mem, 12, 0xABCD)
        self.var_table = {
            "v0": (4, 0x20000000, 4), "v1": (5, 0x20000004, 4),
            "v2": (10, 0x20000008, 4), "v3": (7, 0x2000000C, 2),
            "main": (5, 0x08000DB5, 4),
        }
        self.bl_table = ([dict(b) for b in self.cfg["bps"]] if "bps" in self.cfg
                         else [dict(b) for b in DEFAULT_BPS])
        self.calcs, self.execs, self.mem_reads, self.writes, self.steps = [], [], [], [], []

    def __enter__(self):
        self.accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.accept_thread.start()
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            pairs = list(self.open_conns.items())
        for conn, _lk in pairs:
            try:
                conn.shutdown(socket.SHUT_RDWR)
                conn.close()
            except OSError:
                pass
        for t in list(self.timers):
            t.cancel()
        if self.accept_thread is not None:
            self.accept_thread.join(timeout=2.0)
        for t in list(self.threads):
            t.join(timeout=2.0)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            lk = threading.Lock()
            with self.lock:
                self.conn_count += 1
                self.open_conns[conn] = lk
            t = threading.Thread(target=self._conn_loop, args=(conn, lk), daemon=True)
            self.threads.append(t)
            t.start()

    @staticmethod
    def _send(conn, lk, blob: bytes):
        if blob:
            with lk:
                conn.sendall(blob)

    def _conn_loop(self, conn, lk):
        try:
            conn.settimeout(0.1)
            if self.cfg.get("connect_frames"):
                self._send(conn, lk, b"".join(self.cfg["connect_frames"]))
            buf = b""
            while not self.stop_event.is_set():
                try:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                except socket.timeout:
                    continue
                except OSError:
                    break
                while len(buf) >= 4:
                    total = struct.unpack("<I", buf[:4])[0]
                    if total < 32 or total > 65536:
                        with self.lock:
                            self.bad_frames.append({"reason": "bad total", "total": total})
                        return
                    if len(buf) < total:
                        break
                    raw, buf = buf[:total], buf[total:]
                    cmd = struct.unpack("<I", raw[4:8])[0]
                    nbuf = struct.unpack("<I", raw[8:12])[0]
                    data = raw[32:]
                    with self.lock:
                        if total != len(raw) or nbuf != len(data):
                            self.bad_frames.append({"cmd": cmd, "total": total, "nbuf": nbuf})
                        self.cmd_counts[cmd] = self.cmd_counts.get(cmd, 0) + 1
                        self.requests.append({"cmd": cmd, "data": data, "detail": self._detail(cmd, data)})
                    frames, drop = self._handle(cmd, data, conn, lk)
                    try:
                        self._send(conn, lk, b"".join(frames))
                    except OSError:
                        return
                    if drop:
                        self._drain_until_close(conn)
                        return
        finally:
            with self.lock:
                self.open_conns.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass

    def _drain_until_close(self, conn):
        deadline = time.monotonic() + 15.0
        try:
            while not self.stop_event.is_set() and time.monotonic() < deadline:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    return
        except OSError:
            pass

    @staticmethod
    def _detail(cmd: int, data: bytes) -> str:
        if cmd == 0x200A and len(data) >= 16:
            n = struct.unpack("<i", data[12:16])[0]
            return "CALC:" + data[16:16 + max(0, n)].decode("utf-8", "replace")
        if cmd == 0x200B and len(data) >= 12:
            a, n = struct.unpack("<QI", data[:12])
            return f"MEM_READ:0x{a:08X}+{n}"
        if cmd == 0x2020:
            return "EXEC_CMD:" + exec_text(data)
        return f"CMD_0x{cmd:04X}"

    def snapshot(self) -> dict:
        with self.lock:
            cmds = [r["cmd"] for r in self.requests]
            forbidden = []
            for r in self.requests:
                c = r["cmd"]
                if c in FORBIDDEN_WIRE_CMDS:
                    forbidden.append(r["detail"])
                elif c == 0x2020 and self.role == "legacy" and exec_text(r["data"]) != "BL":
                    forbidden.append(r["detail"])
            return {
                "role": self.role, "host": self.host, "port": self.port,
                "port_non_4823": self.port != FORBIDDEN_PORT, "connections": self.conn_count,
                "request_count": len(self.requests),
                "cmd_hex_sequence": [f"0x{c:04X}" for c in cmds],
                "cmd_counts": {f"0x{k:04X}": v for k, v in sorted(self.cmd_counts.items())},
                "execs": list(self.execs), "bl_count": sum(1 for t in self.execs if t == "BL"),
                "calcs": list(self.calcs), "mem_reads": list(self.mem_reads),
                "writes_count": len(self.writes), "steps": list(self.steps),
                "bad_frames": list(self.bad_frames), "forbidden_requests": forbidden,
                "time_info_0x200D_count": sum(1 for c in cmds if c == 0x200D),
            }

    def _handle(self, cmd: int, data: bytes, conn, lk):
        cfg = self.cfg
        with self.lock:
            if cmd in cfg.get("drop_cmds", set()):
                if cmd == 0x2020:
                    self.execs.append(exec_text(data))
                return [], True
            if cmd == 0x0001:
                return [resp(cmd, cfg.get("version_status", 0), cfg.get("version_body", b"V5.2.0"))], False
            if cmd == 0x2004:
                if self.cfg.get("auto_stop_remaining") is not None and self.running:
                    self.cfg["auto_stop_remaining"] -= 1
                    if self.cfg["auto_stop_remaining"] <= 0:
                        self.running = False
                        self.pc = cfg.get("auto_stop_pc", 0x08002002)
                        self.cfg["auto_stop_remaining"] = None
                if cfg.get("status_sequence"):
                    st, body = cfg["status_sequence"].pop(0)
                    return [resp(cmd, st, body)], False
                if "status_always" in cfg:
                    st, body = cfg["status_always"]
                    return [resp(cmd, st, body)], False
                if not self.debugging:
                    return [resp(cmd, 6, b"Target is not in debug mode")], False
                return [resp(cmd, 0, bytes([1 if self.running else 0]))], False
            if cmd == 0x1017:
                body = cfg["target_body"] if "target_body" in cfg else self.target.encode("utf-8")
                return [resp(cmd, cfg.get("target_status", 0), body)], False
            if cmd == 0x200A:
                return [self._calc(cmd, data)], False
            if cmd == 0x200B:
                addr, n = struct.unpack("<QI", data[:12])
                self.mem_reads.append((addr, n))
                fault = cfg.get("mem_fault")
                custom = fault(self, addr, n) if callable(fault) else None
                if custom is not None:
                    return [resp(cmd, custom[0], custom[1])], False
                off = addr - 0x20000000
                if 0 <= off and off + n <= len(self.mem):
                    body = struct.pack("<QIQI", addr, n, 0, 0) + bytes(self.mem[off:off + n])
                    return [resp(cmd, 0, body)], False
                return [resp(cmd, 34, b"")], False
            if cmd == 0x200C:
                addr, n, _ea, _ne = struct.unpack("<QIQI", data[:24])
                payload = bytes(data[24:24 + n])
                self.writes.append((addr, payload))
                off = addr - 0x20000000
                if not cfg.get("write_ignore", False) and 0 <= off and off + n <= len(self.mem):
                    self.mem[off:off + n] = payload
                body = struct.pack("<QIQI", addr, n, 0, 0)
                return [resp(cmd, cfg.get("write_status", 0), body)], False
            if cmd == 0x2000:
                if not cfg.get("enter_ignores", False):
                    self.debugging, self.running = True, False
                return [resp(cmd, cfg.get("enter_status", 0), b"")], False
            if cmd == 0x2001:
                if self.running:
                    return [resp(cmd, 11, b"")], False
                self.debugging, self.running = False, False
                return [resp(cmd, 0, b"")], False
            if cmd == 0x2002:
                if not cfg.get("run_ignores", False):
                    self.running = True
                    if cfg.get("auto_stop_after_status"):
                        self.cfg["auto_stop_remaining"] = cfg["auto_stop_after_status"]
                return [resp(cmd, cfg.get("run_status", 0), b"")], False
            if cmd == 0x2003:
                if not cfg.get("stop_ignores", False):
                    self.running = False
                return [resp(cmd, cfg.get("stop_status", 0), b"")], False
            if cmd == 0x2005:
                rst = cfg.get("reset_status", 0)
                if rst == 0 and not cfg.get("reset_ignores", False):
                    self.debugging = True
                    self.running = bool(cfg.get("reset_auto_run", False))
                    self.pc = cfg.get("reset_pc", 0x08000100)
                    if cfg.get("auto_stop_after_status"):
                        self.cfg["auto_stop_remaining"] = cfg["auto_stop_after_status"]
                return [resp(cmd, rst, b"")], False
            if cmd in (0x2006, 0x2007, 0x2008, 0x2009):
                self.steps.append(cmd)
                if not cfg.get("step_ignores", False):
                    self.pc = (self.pc + cfg.get("step_delta", 4)) & 0xFFFFFFFF
                return [resp(cmd, cfg.get("step_status", 0), b"")], False
            if cmd == 0x2020:
                return self._exec_cmd(cmd, data, conn, lk), False
            return [resp(cmd, 28, b"")], False

    def _calc(self, cmd: int, data: bytes) -> bytes:
        cfg = self.cfg
        nlen = struct.unpack("<i", data[12:16])[0] if len(data) >= 16 else 0
        expr = data[16:16 + max(0, nlen)].decode("utf-8", "replace")
        self.calcs.append(expr)
        if expr in cfg.get("calc_status_overrides", {}):
            return resp(cmd, cfg["calc_status_overrides"][expr], b"")
        extra = list(cfg.get("calc_extra_frames", {}).get(expr, []))
        if expr in cfg.get("calc_value_overrides", {}):
            vt, val = cfg["calc_value_overrides"][expr]
            return b"".join(extra) + resp(cmd, 0, vset_bytes(vt, val, expr))
        if expr.startswith("&") and expr[1:] in self.var_table:
            return b"".join(extra) + resp(cmd, 0, vset_bytes(5, self.var_table[expr[1:]][1], expr))
        m = re.fullmatch(r"sizeof\((\w+)\)", expr)
        if m and m.group(1) in self.var_table:
            return b"".join(extra) + resp(cmd, 0, vset_bytes(5, self.var_table[m.group(1)][2], expr))
        if expr in ("__currentPC()", "PC", "R15"):
            return b"".join(extra) + resp(cmd, 0, vset_bytes(5, self.pc, expr))
        if expr in ("__currentLR()", "LR", "R14"):
            return b"".join(extra) + resp(cmd, 0, vset_bytes(5, 0x08000DC4, expr))
        if expr in ("__currentSP()", "SP", "R13"):
            return b"".join(extra) + resp(cmd, 0, vset_bytes(5, 0x2002FF00, expr))
        if expr in self.var_table:
            vt, addr, _sz = self.var_table[expr]
            fmt = {4: "<i", 5: "<I", 7: "<H", 10: "<f"}.get(vt, "<I")
            val = struct.unpack_from(fmt, self.mem, addr - 0x20000000)[0]
            return b"".join(extra) + resp(cmd, 0, vset_bytes(vt, val, expr))
        if "eval_fallback" in cfg:
            vt, val = cfg["eval_fallback"]
            return b"".join(extra) + resp(cmd, 0, vset_bytes(vt, val, expr))
        return b"".join(extra) + resp(cmd, 13, b"")

    def _exec_cmd(self, cmd: int, data: bytes, conn, lk) -> list[bytes]:
        cfg = self.cfg
        text = exec_text(data)
        self.execs.append(text)
        if text == "BL":
            frames = [cframe("BL")] if cfg.get("bl_echo", True) else []
            custom = cfg.get("bl_custom_lines")
            lines = list(custom) if custom is not None else [render_bl(b) for b in self.bl_table]
            if custom is None and not lines and cfg.get("bl_explicit_empty", True):
                lines.append(cfg.get("bl_empty_text", "No breakpoints"))
            lines.extend(cfg.get("bl_extra_lines", []))
            frames.extend(cframe(x) for x in lines)
            for delay_s, delayed_text in cfg.get("bl_delayed", []):
                t = threading.Timer(float(delay_s), self._delayed_line, args=(conn, lk, delayed_text))
                t.daemon = True
                self.timers.append(t)
                t.start()
            if cfg.get("bl_uv524"):
                # μVision 5.24: response, echo, optional rows, structured completion.
                # The eight bytes preceding SSTR can contain stale display text.
                ok = b"Command Executed OK\0"
                body = struct.pack("<II8sI", cmd, 0, b"DEMO", len(ok)) + ok
                return [resp(cmd, 0), *frames, frame(0x4000, body)]
            frames.append(resp(cmd, cfg.get("bl_status", 0), b""))
            return frames
        if text.startswith("BS "):
            expr = text[3:]
            err = cfg.get("bs_error")
            if err:
                return [cframe(text), cframe(err), resp(cmd, cfg.get("bs_status", 0), b"")]
            if expr in self.var_table:
                addr = self.var_table[expr][1]
            elif expr.lower().startswith("0x"):
                try:
                    addr = int(expr, 16)
                except ValueError:
                    addr = 0x08002000
            else:
                addr = 0x08000DB4 if expr == "main" else 0x08002000 + 2 * len(self.bl_table)
            num = max([b.get("number") for b in self.bl_table] + [-1]) + 1
            self.bl_table.append({"number": num, "kind": "exec", "access": None,
                                  "address": f"0x{addr:08X}", "length": None,
                                  "expr": expr, "count": 0, "enabled": True})
            return [cframe(text), resp(cmd, cfg.get("bs_status", 0), b"")]
        if text.startswith("BK "):
            arg = text[3:].strip()
            frames = [cframe(text)]
            err = cfg.get("bk_error")
            if err:
                return [cframe(text), cframe(err), resp(cmd, 0, b"")]
            if not cfg.get("bk_noop", False) and arg.isdigit():
                n = int(arg)
                self.bl_table = [b for b in self.bl_table if b.get("number") != n]
            frames.append(resp(cmd, cfg.get("bk_status", 0), b""))
            return frames
        frames = [cframe(text)] + [cframe(x) for x in cfg.get("cmd_console", ["uwTick = 42"])]
        if cfg.get("cmd_error"):
            frames.append(cframe(cfg["cmd_error"]))
        if cfg.get("cmd_async"):
            st, msg = cfg["cmd_async"]
            frames.append(aframe(0x2020, st, msg))
        frames.append(resp(cmd, cfg.get("cmd_status", 0), cfg.get("cmd_body", b"")))
        return frames

    def _delayed_line(self, conn, lk, text: str):
        try:
            self._send(conn, lk, cframe(text))
        except OSError:
            pass


class Ctx:
    def __init__(self, args, exe: Path, work_root: Path):
        self.args = args
        self.exe = exe
        self.work_root = work_root
        self.cases = []
        self.mock_audits = []
        self.run_seq = 0
        self.legacy_cli = None if args.skip_legacy or not args.legacy_cli else Path(args.legacy_cli).resolve()
        self.legacy_mdkdebug = None if args.skip_legacy or not args.legacy_mdkdebug else Path(args.legacy_mdkdebug).resolve()
        self.legacy_python = None if args.skip_legacy else self._pick_legacy_python(args)
        self.legacy_enabled = bool(
            not args.skip_legacy and self.legacy_cli and self.legacy_cli.is_file()
            and self.legacy_mdkdebug and (self.legacy_mdkdebug / "mdkdebug" / "client.py").is_file()
            and self.legacy_python and Path(self.legacy_python).is_file()
        )
        self.legacy_skip_reason = None if self.legacy_enabled else "指定 --skip-legacy 或未找到原 Python CLI/协议层/解释器"
        self.legacy_files_before = self._legacy_file_state()
        self.legacy_invocations = 0
        self.exe_child_paths = set()
        self.exe_env_forbidden_keys = set()
        self.advisories = []
        self.action_case_map = {a: [] for a in ACTIONS_21}

    def _pick_legacy_python(self, args) -> str | None:
        if args.python_exe:
            return args.python_exe
        env_py = os.environ.get("KEILDBG_PY")
        if env_py and Path(env_py).is_file():
            return env_py
        if self.legacy_mdkdebug:
            venv = self.legacy_mdkdebug / ".venv" / "Scripts" / "python.exe"
            if venv.is_file():
                return str(venv)
        return sys.executable

    def _legacy_file_state(self) -> dict:
        files = {}
        if self.legacy_cli and self.legacy_cli.is_file():
            files[str(self.legacy_cli)] = sha256_file(self.legacy_cli)
        if self.legacy_mdkdebug:
            for rel in ("mdkdebug/client.py", "mdkdebug/uvsock.py", "mdkdebug/interface.py"):
                p = self.legacy_mdkdebug / rel
                if p.is_file():
                    files[str(p)] = sha256_file(p)
        pycs = set()
        if self.legacy_mdkdebug:
            for sub in ("mdkdebug", "tests"):
                d = self.legacy_mdkdebug / sub
                if d.is_dir():
                    pycs.update(str(p) for p in d.rglob("*.pyc"))
        return {"sha256": files, "pyc_set": sorted(pycs)}

    def mock(self, cfg: dict | None = None, role: str = "rust"):
        ctx_self = self

        class _CM:
            def __enter__(self):
                self.m = UvMock(cfg, role=role)
                self.m.__enter__()
                return self.m

            def __exit__(self, *exc):
                try:
                    return self.m.__exit__(*exc)
                finally:
                    ctx_self.mock_audits.append(self.m.snapshot())

        return _CM()

    @staticmethod
    def _clean_windows_path() -> str:
        root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        return os.pathsep.join([root, os.path.join(root, "System32"), os.path.join(root, "System32", "Wbem")])

    def _new_env_cwd(self, label: str, for_python: bool = False):
        self.run_seq += 1
        safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:60]
        base = self.work_root / f"r{self.run_seq:04d}-{safe_label}"
        tmp, cwd, guard, locks = (base / n for n in ("tmp", "cwd", "guard", "locks"))
        for d in (tmp, cwd, guard):
            d.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        banned_exact = {
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "KEILDBG_MDKDEBUG_DIR",
            "KEILDBG_PY", "KEILDBG_LEGACY_CLI", "KEILDBG_UV4",
        }
        for k in list(env):
            uk = k.upper()
            if uk in banned_exact or uk.startswith(("RUST", "CARGO", "PYTHON")) or uk == "PATH":
                env.pop(k, None)
        env.update({
            "Path": self._clean_windows_path(),
            "TEMP": str(tmp), "TMP": str(tmp), "TMPDIR": str(tmp),
            "KEILDBG_RS_LOCK_DIR": str(locks), "KEILDBG_RS_LOCK_WAIT_MS": "2000",
            "MDKDEBUG_GUARD_DIR": str(guard), "NO_PROXY": "*", "no_proxy": "*",
        })
        if for_python:
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            if self.legacy_mdkdebug:
                env["KEILDBG_MDKDEBUG_DIR"] = str(self.legacy_mdkdebug)
        return env, cwd, locks

    def run_argv(self, argv: list[str], timeout_s: float = 20.0, label: str = "proc", for_python: bool = False) -> dict:
        env, cwd, locks = self._new_env_cwd(label, for_python=for_python)
        if not for_python:
            self.exe_child_paths.add(env.get("Path", ""))
            for k in env:
                uk = k.upper()
                if uk.startswith(("RUST", "CARGO", "PYTHON")) or uk in ("KEILDBG_MDKDEBUG_DIR", "KEILDBG_PY"):
                    self.exe_env_forbidden_keys.add(k)
        t0 = time.perf_counter()
        rc, out_b, err_b, timed_out, launch_err = None, b"", b"", False, None
        try:
            p = subprocess.run(argv, cwd=str(cwd), env=env, capture_output=True,
                               timeout=timeout_s, stdin=subprocess.DEVNULL)
            rc, out_b, err_b = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            timed_out, out_b, err_b = True, e.stdout or b"", e.stderr or b""
        except Exception as e:  # noqa: BLE001
            launch_err = f"{type(e).__name__}: {e}"
        dur_ms = round((time.perf_counter() - t0) * 1000, 2)
        obj, jerr, text = strict_json_bytes(out_b)
        return {
            "argv": argv, "rc": rc, "timed_out": timed_out, "launch_error": launch_err,
            "duration_ms": dur_ms, "stdout_bytes": out_b, "stderr_bytes": err_b,
            "stdout_text": text, "stderr_text": err_b.decode("utf-8", "replace"),
            "json": obj, "json_error": jerr, "lock_dir_created": locks.exists(),
        }

    def exe_run(self, args: list[str], port: int, json_mode: bool = True,
                position: str = "before", host: str = HOST, timeout_s: float = 20.0) -> dict:
        assert isinstance(port, int) and 1 <= port <= 65535 and port != FORBIDDEN_PORT, f"禁止端口 {port}"
        g = ["--host", host, "--port", str(port)] + (["--json"] if json_mode else [])
        if position == "before":
            tail = g + list(args)
        elif position == "after":
            tail = list(args) + g
        elif position == "around":
            assert args
            tail = ["--host", host, args[0], "--port", str(port)] + list(args[1:]) + (["--json"] if json_mode else [])
        else:
            raise ValueError(position)
        return self.run_argv([str(self.exe)] + tail, timeout_s, "exe")

    def exe_raw(self, tail: list[str], timeout_s: float = 20.0) -> dict:
        return self.run_argv([str(self.exe)] + list(tail), timeout_s, "exe_raw")

    def legacy_guard_check(self, args: list[str]):
        if not args:
            raise ValueError("禁止空参数调用原 Python")
        cmd = args[0]
        if cmd in ("status", "regs", "console"):
            assert len(args) == 1, f"原 Python 参数越界: {args}"
        elif cmd == "read":
            assert len(args) == 2 and IDENT_RE.fullmatch(args[1]), f"原 Python read 仅限 C 标识符: {args}"
        elif cmd == "mem":
            assert len(args) == 3 and re.fullmatch(r"(0[xX])?[0-9A-Fa-f]+", args[1]), f"原 Python mem 地址非法: {args}"
            assert re.fullmatch(r"-?[0-9]+", args[2]) or args[2] == "abc", f"原 Python mem 长度非法: {args}"
        elif cmd == "bp":
            assert len(args) == 2 and args[1] == "list", f"原 Python bp 仅限 list: {args}"
        else:
            raise ValueError(f"禁止向原 Python 发送命令: {cmd}")

    def legacy_run(self, args: list[str], port: int, json_mode: bool = True) -> dict:
        self.legacy_guard_check(args)
        assert port != FORBIDDEN_PORT
        self.legacy_invocations += 1
        g = ["--host", HOST, "--port", str(port)] + (["--json"] if json_mode else [])
        argv = [str(self.legacy_python), "-B", str(self.legacy_cli)] + g + list(args)
        return self.run_argv(argv, timeout_s=25.0, label="legacy", for_python=True)

    def pair_read(self, args: list[str], cfg: dict, json_mode: bool = True):
        if self.legacy_enabled:
            with self.mock(cfg, "legacy") as ml:
                rl = self.legacy_run(args, ml.port, json_mode=json_mode)
                sl = ml.snapshot()
        else:
            rl, sl = None, None
        with self.mock(cfg, "rust") as mr:
            rr = self.exe_run(args, mr.port, json_mode=json_mode)
            sr = mr.snapshot()
        return rl, sl, rr, sr

    def mock_pair_runs(self, cfg: dict, args: list[str], json_mode: bool = True, position: str = "before"):
        with self.mock(cfg, "rust") as m:
            r = self.exe_run(args, m.port, json_mode=json_mode, position=position)
            s = m.snapshot()
        return r, s

    def run_case(self, cid: str, action, fn):
        errors, evidence = [], {}
        t0 = time.perf_counter()
        try:
            ev = fn(errors)
            if isinstance(ev, dict):
                evidence = ev
        except Exception as e:  # noqa: BLE001
            errors.append(f"用例未捕获异常 {type(e).__name__}: {e}")
            evidence["traceback_tail"] = traceback.format_exc()[-1800:]
        entry = {
            "id": cid, "action": action, "passed": not errors,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "errors": errors[:20], "evidence": compact(evidence, 320),
        }
        self.cases.append(entry)
        acts = [action] if isinstance(action, str) else (action or [])
        for a in acts:
            if a in self.action_case_map and cid not in self.action_case_map[a]:
                self.action_case_map[a].append(cid)


def run_brief(r: dict | None) -> dict | None:
    if r is None:
        return None
    return {
        "argv": r["argv"], "rc": r["rc"], "timed_out": r["timed_out"],
        "duration_ms": r["duration_ms"], "json_error": r["json_error"],
        "json": compact(r["json"]), "stdout_preview": r["stdout_text"][:600],
        "stderr_preview": r["stderr_text"][:600], "stdout_len": len(r["stdout_bytes"]),
        "stderr_len": len(r["stderr_bytes"]),
        "stdout_sha256": hashlib.sha256(r["stdout_bytes"]).hexdigest().upper(),
        "stderr_sha256": hashlib.sha256(r["stderr_bytes"]).hexdigest().upper(),
        "lock_dir_created": r.get("lock_dir_created"),
    }


def pair_ev(rl, rr, extra=None) -> dict:
    out = {"legacy": run_brief(rl), "rust": run_brief(rr)}
    if extra:
        out.update(extra)
    return out


def pair4_ev(rl, sl, rr, sr, extra=None) -> dict:
    out = pair_ev(rl, rr, {"legacy_wire": sl, "rust_wire": sr})
    if extra:
        out.update(extra)
    return out


def check(cond, msg: str, errors: list) -> bool:
    if not cond:
        errors.append(msg)
    return bool(cond)


def check_rjson(r: dict, errors: list, rc=None, ok=None, allow_array: bool = False):
    j = r.get("json")
    check(not r["timed_out"] and not r.get("launch_error"), f"进程超时或启动失败: {r.get('launch_error')}", errors)
    check(r["json_error"] is None, f"stdout 非单一 JSON: {r['json_error']} preview={r['stdout_text'][:200]!r}", errors)
    check(r["stderr_bytes"] == b"", f"--json stderr 非空({len(r['stderr_bytes'])}B): {r['stderr_text'][:200]}", errors)
    if rc is not None:
        check(r["rc"] == rc, f"退出码期望 {rc} 实得 {r['rc']} stdout={r['stdout_text'][:300]}", errors)
    if isinstance(j, dict):
        if "exit_code" in j:
            check(j["exit_code"] == r["rc"], f"JSON exit_code={j.get('exit_code')} != 进程 rc={r['rc']}", errors)
        if ok is not None:
            check(j.get("ok") is ok, f"ok 期望 {ok} 实得 {j.get('ok')}: {compact(j)}", errors)
        if r["rc"] != 0:
            for k in ("ok", "kind", "stage", "error", "exit_code"):
                check(k in j and j[k] not in (None, ""), f"失败 JSON 缺字段 {k}: {compact(j)}", errors)
    elif allow_array and rc == 0:
        check(isinstance(j, list), "期望 JSON 数组", errors)
    else:
        errors.append(f"JSON 顶层类型非对象: {type(j).__name__}")
    return j


def check_legacy_j(r: dict, errors: list, rc=None):
    check(not r["timed_out"] and not r.get("launch_error"), f"原 Python 超时/启动失败: {r.get('launch_error')}", errors)
    check(r["json_error"] is None, f"原 Python --json stdout 非单一 JSON: {r['json_error']}", errors)
    if rc is not None:
        check(r["rc"] == rc, f"原 Python 退出码期望 {rc} 实得 {r['rc']}", errors)
    return r["json"]


def count_cmd(snap: dict, cmd: int) -> int:
    return snap["cmd_counts"].get(f"0x{cmd:04X}", 0)


def norm_cmp_read(jl: dict, jr: dict, kind: str, errors: list):
    if not (isinstance(jl, dict) and isinstance(jr, dict)):
        errors.append("新旧 JSON 非对象，无法字段比较")
        return
    if kind == "status":
        check(jl.get("uvsock", {}).get("ok") is True and jr.get("uvsock", {}).get("ok") is True, "status uvsock 非 ok", errors)
        for k in ("ok", "status", "running", "debugging"):
            check(jl.get("debug", {}).get(k) == jr.get("debug", {}).get(k), f"status.debug.{k} 不一致", errors)
    elif kind == "read":
        check(jl.get("ok") is True and jr.get("ok") is True, "read 应双方 ok=true", errors)
        check(jl.get("name") == jr.get("name"), "read.name 不一致", errors)
        check(norm_int(jl.get("address")) == norm_int(jr.get("address")), "read.address 不一致", errors)
        check(same_value(jl.get("value"), jr.get("value")), "read.value 不一致", errors)
        check(norm_type(jl.get("value_type")) == norm_type(jr.get("value_type")), "read.value_type 不一致", errors)
        if "memory_hex" in jl and "memory_hex" in jr:
            check(norm_hex(jl["memory_hex"]) == norm_hex(jr["memory_hex"]), "read.memory_hex 不一致", errors)
    elif kind == "mem":
        check(norm_int(jl.get("addr")) == norm_int(jr.get("addr")) and jl.get("n_bytes") == jr.get("n_bytes"), "mem addr/n_bytes 不一致", errors)
        check(norm_hex(jl.get("data_hex")) == norm_hex(jr.get("data_hex")), "mem.data_hex 不一致", errors)
    elif kind == "regs":
        for k in ("pc", "lr", "sp"):
            check(norm_int(jl.get("registers", {}).get(k)) == norm_int(jr.get("registers", {}).get(k)), f"regs.{k} 不一致", errors)
    elif kind == "bp":
        check(jl.get("count") == jr.get("count"), "bp.count 不一致", errors)
        lb, rb = jl.get("breakpoints") or [], jr.get("breakpoints") or []
        check(len(lb) == len(rb), "breakpoints 长度不一致", errors)
        for i, (a, b) in enumerate(zip(lb, rb)):
            for k in ("number", "kind", "access", "length", "expr", "count", "enabled"):
                check(a.get(k) == b.get(k), f"bp[{i}].{k} 不一致", errors)
            check(norm_int(a.get("address")) == norm_int(b.get("address")), f"bp[{i}].address 不一致", errors)


def make_project_files(d: Path, name: str = "Demo", target: str = "T1", ufbd: str = "0") -> Path:
    d.mkdir(parents=True, exist_ok=True)
    proj, opt = d / f"{name}.uvprojx", d / f"{name}.uvoptx"
    proj.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<Project><Targets><Target><TargetName>{target}</TargetName><TargetOption>
<TargetCommonOption><Device>STM32F407VG</Device><FlashUtilSpec></FlashUtilSpec>
<OutputDirectory>.\\Out\\</OutputDirectory><OutputName>Demo</OutputName>
<CreateExecutable>1</CreateExecutable><CreateHexFile>0</CreateHexFile>
<BeforeCompile><RunUserProg1>0</RunUserProg1><UserProg1Name></UserProg1Name></BeforeCompile>
<BeforeMake><RunUserProg1>0</RunUserProg1><UserProg1Name></UserProg1Name></BeforeMake>
<AfterMake><RunUserProg1>0</RunUserProg1><UserProg1Name></UserProg1Name></AfterMake>
</TargetCommonOption>
<Utilities><Flash1><UseTargetDll>1</UseTargetDll><UseExternalTool>0</UseExternalTool><UpdateFlashBeforeDebugging>{ufbd}</UpdateFlashBeforeDebugging></Flash1></Utilities>
</TargetOption></Target></Targets></Project>
""", encoding="utf-8")
    opt.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<ProjectOpt><Target><TargetName>{target}</TargetName><TargetOption>
<OPTFL><IsCurrentTarget>1</IsCurrentTarget></OPTFL>
<DebugOpt><uSim>0</uSim><tLdApp>0</tLdApp><tIfile></tIfile><pMon>STLink\\ST-LINKIII-KEIL_SWO.dll</pMon></DebugOpt>
</TargetOption></Target></ProjectOpt>
""", encoding="utf-8")
    return proj


def make_map_file(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    p = d / "write_demo.map"
    p.write_text("""Image Symbol Table
    Local Symbols
    Symbol Name                              Value     Ov Type        Size  Object(Section)
    Heap_Mem                                 0x20001000   Data         512  startup.o(HEAP)
    Stack_Mem                                0x20001200   Data         512  startup.o(STACK)
    Global Symbols
    buf4                                     0x20000000   Data         4    main.o
Memory Map of the image
    Execution Region RW_IRAM1 (Exec base: 0x20000000, Load base: 0x08000000, Size: 0x00002000, Max: 0x00020000, ABSOLUTE)
    Exec Addr    Load Addr    Size         Type   Attr      Idx    E Section Name        Object
    0x20000000   0x08000000   0x00000060   Data   RW            5    .data               main.o
    0x20001000        -       0x00000200   Zero   RW          100    HEAP                startup.o
Image component sizes
""", encoding="utf-8")
    return p


def test_identity_globals(ctx: Ctx):
    expected_ver = ctx.args.expect_version

    def c_identity(errors):
        tv = ctx.exe_raw(["--version"])
        jv_r = ctx.exe_raw(["--json", "--version"])
        jv = check_rjson(jv_r, errors, rc=0, ok=True)
        ver = jv.get("version") if isinstance(jv, dict) else None
        check(tv["rc"] == 0 and tv["stderr_bytes"] == b"" and tv["stdout_text"].strip() == f"keildbg-rs {ver}",
              f"--version 文本异常: {tv['stdout_text']!r}", errors)
        check(isinstance(ver, str) and jv.get("name") == "keildbg-rs" and jv.get("kind") == "version", "版本 JSON 字段异常", errors)
        if expected_ver:
            check(ver == expected_ver, f"版本期望 {expected_ver}，实得 {ver}", errors)
        return {"version": ver, "matches_expected": (ver == expected_ver) if expected_ver else None,
                "text": run_brief(tv), "json": run_brief(jv_r)}
    ctx.run_case("id_version", None, c_identity)

    def c_help(errors):
        ht = ctx.exe_raw(["--help"])
        hj_r = ctx.exe_raw(["--json", "--help"])
        hj_after = ctx.exe_raw(["--help", "--json"])
        shj = ctx.exe_raw(["status", "--help", "--json"])
        sht = ctx.exe_raw(["status", "--help"])
        for r in (ht, hj_r, hj_after, shj, sht):
            check(r["rc"] == 0 and r["stderr_bytes"] == b"", "帮助出口 rc/stderr 异常", errors)
        hj = check_rjson(hj_r, errors, rc=0, ok=True)
        check_rjson(hj_after, errors, rc=0, ok=True)
        check(hj_after["json"] == hj and shj["json"] == hj, "不同位置 --json --help 内容不一致", errors)
        names = [x.get("name") for x in hj.get("commands", [])] if isinstance(hj, dict) else []
        check(len(names) == 21 and set(names) == set(ACTIONS_21), f"--json --help 不是 21 动作: {names}", errors)
        check(hj.get("defaults") == {"host": "127.0.0.1", "port": 4823}, "help 默认端点字段不符", errors)
        check(not (set(hj.get("rejected_commands", [])) & set(ACTIONS_21)), "已迁移命令误入 rejected_commands", errors)
        for needle in ACTIONS_21 + ["--confirm", "--host", "--port", "--json"]:
            check(needle in ht["stdout_text"], f"--help 文本缺 {needle}", errors)
        check("分工" not in json.dumps(hj, ensure_ascii=False) and "分工" not in ht["stdout_text"], "help 含分工字样", errors)
        check(sht["stdout_text"] == ht["stdout_text"], "子命令位置 --help 预期当前全局帮助文本", errors)
        ctx.advisories.append({
            "id": "subcommand_help_is_global", "severity": "info",
            "summary": "status --help / doctor --help 等子命令位置 --help 输出全局帮助；旧 argparse 输出子命令专属帮助。--json --help 为单 JSON 且含 21 动作。",
        })
        return {"help_command_names": names, "help_text_preview": ht["stdout_text"][:500],
                "subcommand_help_equals_global": sht["stdout_text"] == ht["stdout_text"],
                "help_json_core": {k: v for k, v in hj.items() if k != "text"}}
    ctx.run_case("id_help", None, c_help)

    def c_positions(errors):
        variants = [
            ("before", ["--host", HOST, "--port", "{p}", "--json", "status"]),
            ("after", ["status", "--host", HOST, "--port", "{p}", "--json"]),
            ("after_json_first", ["status", "--json", "--port", "{p}", "--host", HOST]),
            ("equals_mixed", ["--host=" + HOST, "status", "--port={p}", "--json"]),
            ("inside_bp", ["bp", "--host", HOST, "list", "--port", "{p}", "--json"]),
            ("around_read", ["--json", "read", "v0", "--host", HOST, "--port", "{p}"]),
        ]
        out = []
        for name, tpl in variants:
            with ctx.mock({}) as m:
                r = ctx.exe_raw([x.replace("{p}", str(m.port)) for x in tpl])
            j = check_rjson(r, errors, rc=0, ok=True)
            check(isinstance(j, dict), f"{name} JSON 非对象", errors)
            out.append({"name": name, "rc": r["rc"], "duration_ms": r["duration_ms"]})
        with Sentinel() as s:
            no_j = ctx.exe_run([], s.port)
            no_t = ctx.exe_run([], s.port, json_mode=False)
            check_rjson(no_j, errors, rc=2, ok=False)
            check(no_t["rc"] == 2 and no_t["stdout_bytes"] == b"" and b"ERROR:" in no_t["stderr_bytes"],
                  "非 json 缺子命令应 stdout 空/stderr ERROR/rc2", errors)
            for bad in (["--json", "--port", "0", "status"], ["status", "--port", "65536", "--json"],
                        ["--port", "abc", "--json", "status"], ["status", "--port", "--json"]):
                r = ctx.exe_raw(bad)
                j = check_rjson(r, errors, rc=2, ok=False)
                check(j.get("kind") == "invalid_argument", f"非法端口 kind 异常: {j.get('kind')}", errors)
            check(s.snapshot_count() == 0, "全局参数错误意外连接哨兵端口", errors)
        return {"variants": out, "missing_subcommand_json": run_brief(no_j),
                "missing_subcommand_text_rc_stderr": [no_t["rc"], no_t["stderr_text"].strip()]}
    ctx.run_case("global_positions", "status", c_positions)

    def c_legacy_position_parse(errors):
        ev = {"legacy_skipped": not ctx.legacy_enabled}
        with ctx.mock({}) as m:
            rn = ctx.exe_run(["mem", "0x20000000", "abc"], m.port)
            jn = check_rjson(rn, errors, rc=2, ok=False)
            check(jn.get("kind") == "invalid_argument", "M6 mem 非十进制长度 kind 异常", errors)
            ev["m6_mem_bad_len"] = run_brief(rn)
            if ctx.legacy_enabled:
                rl = ctx.legacy_run(["mem", "0x20000000", "abc"], m.port)
                check(rl["rc"] == 2 and rl["stdout_bytes"] == b"" and rl["stderr_bytes"] != b"",
                      "旧 argparse 非法长度应 rc2/stdout空/stderr usage", errors)
                argv = [str(ctx.legacy_python), "-B", str(ctx.legacy_cli), "status", "--port", str(m.port), "--json"]
                rp = ctx.run_argv(argv, 15.0, "legacy_pos", for_python=True)
                check(rp["rc"] == 2 and rp["stdout_bytes"] == b"" and "unrecognized arguments" in rp["stderr_text"],
                      "旧版子命令后 --port 预期 argparse 拒绝且不输出 JSON", errors)
                ev["legacy_mem_bad_len"] = run_brief(rl)
                ev["legacy_global_after_subcommand"] = run_brief(rp)
            check(m.snapshot()["connections"] == 0, "参数解析拒绝不应连接 mock", errors)
            ev["mock_connections_total"] = m.snapshot()["connections"]
        ctx.advisories.append({
            "id": "global_options_after_subcommand", "severity": "info",
            "summary": "M6 全局 --host/--port/--json 支持子命令前后；旧 argparse 放在子命令后报 unrecognized arguments（rc2、stdout 空、stderr usage）。",
        })
        return ev
    ctx.run_case("global_legacy_position_and_parse", "status", c_legacy_position_parse)

    def c_connect_no_fallback(errors):
        reserve = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reserve.bind((HOST, 0))
        closed_port = int(reserve.getsockname()[1])
        reserve.close()
        assert closed_port != FORBIDDEN_PORT
        with ctx.mock({}) as live:
            r = ctx.exe_run(["status"], closed_port)
            j = check_rjson(r, errors, rc=2, ok=False)
            check(j.get("kind") in ("connect_failed", "connection_error"), f"连接失败 kind 异常: {j.get('kind')}", errors)
            rc2 = ctx.exe_run(["run", "--target", "T1", "--confirm", "run"], closed_port)
            jc = check_rjson(rc2, errors, rc=2, ok=False)
            check(jc.get("sent") is False and jc.get("outcome") == "not_sent", "控制连接失败应 sent=false/not_sent", errors)
            check(live.snapshot()["connections"] == 0, "指定端口失败时误连其它 mock（疑似端点回退）", errors)
            return {"closed_random_port": closed_port, "status": run_brief(r), "run": run_brief(rc2),
                    "other_mock_connections": live.snapshot()["connections"]}
    ctx.run_case("endpoint_no_silent_fallback", None, c_connect_no_fallback)


def gated_base(label: str, proj: Path, map_path: Path, missing_uv4: Path) -> tuple[list[str], str | None, str]:
    confirm = dict((a, c) for a, c, _ in CONFIRM_SPECS)[label]
    target_required = label not in ("launch", "build", "flash")
    if label == "enter":
        args = ["enter", "--project", str(proj)]
    elif label == "bp set":
        args = ["bp", "set", "main"]
    elif label == "bp clear":
        args = ["bp", "clear", "3"]
    elif label == "launch":
        args = ["launch", str(proj), "--uv4", str(missing_uv4)]
    elif label == "build":
        args = ["build", str(proj), "--uv4", str(missing_uv4)]
    elif label == "flash":
        args = ["flash", str(proj), "-t", "T1", "--uv4", str(missing_uv4)]
    elif label == "write":
        args = ["write", "0x20000000", "1", "w", "--ram", "0x20000000:0x1000", "--map", str(map_path)]
    elif label == "eval":
        args = ["eval", "v0 + 1"]
    elif label == "cmd":
        args = ["cmd", "WS uwTick"]
    else:
        args = [label]
    return args, target_required, confirm


def test_gates(ctx: Ctx, tmp_dir: Path):
    proj = make_project_files(tmp_dir / "proj_safe", "Safe", "T1", "0")
    risk_proj = make_project_files(tmp_dir / "proj_risk", "Risk", "T1", "1")
    map_path = make_map_file(tmp_dir)
    missing_uv4 = tmp_dir / "must_not_spawn_UV4.exe"

    def with_target_confirm(base, confirm, target="T1"):
        a = list(base)
        if target is not None:
            a += ["--target", target]
        if confirm is not None:
            a += ["--confirm", confirm]
        return a

    def c_missing_confirm(errors):
        subs = []
        with Sentinel() as s:
            for i, (label, expected_c, _prefix) in enumerate(CONFIRM_SPECS):
                base, _t, conf = gated_base(label, proj, map_path, missing_uv4)
                assert conf == expected_c
                pos = ("before", "after", "around")[i % 3]
                r = ctx.exe_run(with_target_confirm(base, None), s.port, position=pos)
                j = check_rjson(r, errors, rc=2, ok=False)
                ok_one = (j.get("kind") == "confirmation_required" and not r["lock_dir_created"])
                check(ok_one, f"{label} 缺确认门禁不符 kind={j.get('kind')} lock={r['lock_dir_created']}", errors)
                subs.append({"action": label, "position": pos, "rc": r["rc"], "kind": j.get("kind"),
                             "lock_dir_created": r["lock_dir_created"], "passed": ok_one})
            check(s.snapshot_count() == 0, f"缺确认拒绝出现 {s.snapshot_count()} 次 TCP 连接", errors)
            return {"subcases": subs, "sentinel_connections": s.snapshot_count(),
                    "example": run_brief(r)}
    ctx.run_case("gate_missing_confirm_14", [x[0] for x in CONFIRM_SPECS], c_missing_confirm)

    def c_wrong_confirm(errors):
        subs = []
        with Sentinel() as s:
            for label, _tok, conf in CONFIRM_SPECS:
                base, _t, _ = gated_base(label, proj, map_path, missing_uv4)
                wrong = "yes" if label in ("enter", "run", "stop", "exit", "reset", "step") else "write"
                if label == "write":
                    wrong = "eval"
                a = with_target_confirm(base, wrong)
                r = ctx.exe_run(a, s.port)
                j = check_rjson(r, errors, rc=2, ok=False)
                ok_one = j.get("kind") == "confirmation_mismatch" and not r["lock_dir_created"]
                check(ok_one, f"{label} 错确认门禁不符: {j.get('kind')}", errors)
                subs.append({"action": label, "rc": r["rc"], "kind": j.get("kind"), "passed": ok_one})
            check(s.snapshot_count() == 0, "错确认拒绝发生意外 TCP 连接", errors)
            return {"subcases": subs, "sentinel_connections": s.snapshot_count()}
    ctx.run_case("gate_wrong_confirm_14", [x[0] for x in CONFIRM_SPECS], c_wrong_confirm)

    def c_missing_target(errors):
        subs = []
        with Sentinel() as s:
            confirm_of = {l: c for l, c, _ in CONFIRM_SPECS}
            for label, _expected, _prefix in CONFIRM_SPECS:
                base, need_target, _ = gated_base(label, proj, map_path, missing_uv4)
                if not need_target:
                    continue
                a = with_target_confirm(base, confirm_of[label], target=None)
                r = ctx.exe_run(a, s.port)
                j = check_rjson(r, errors, rc=2, ok=False)
                ok_one = j.get("kind") == "target_required" and not r["lock_dir_created"]
                check(ok_one, f"{label} 缺 --target 门禁不符: {j.get('kind')}", errors)
                subs.append({"action": label, "rc": r["rc"], "kind": j.get("kind"), "passed": ok_one})
            check(s.snapshot_count() == 0, "缺 --target 拒绝发生意外 TCP 连接", errors)
            return {"subcases": subs, "sentinel_connections": s.snapshot_count()}
    online_labels = ["enter", "exit", "run", "stop", "reset", "step", "bp set", "bp clear", "write", "eval", "cmd"]
    ctx.run_case("gate_missing_target_11", online_labels, c_missing_target)

    def c_wildcard_and_banned(errors):
        cases = [
            ("bp clear *", ["bp", "clear", "*", "--target", "T1", "--confirm", "bp-clear"], "wildcard_clear_denied", ["bp clear"]),
            ("bp clear main*", ["bp", "clear", "main*", "--target", "T1", "--confirm", "bp-clear"], "wildcard_clear_denied", ["bp clear"]),
            ("bp set no arg", ["bp", "set"], "invalid_argument", ["bp set"]),
            ("bp bad op", ["bp", "bogus"], "invalid_argument", []),
            ("close", ["close"], "dangerous_command", []),
            ("erase", ["erase"], "dangerous_command", []),
            ("download", ["download"], "dangerous_command", []),
            ("program", ["program"], "dangerous_command", []),
            ("kill", ["kill"], "dangerous_command", []),
            ("unknown", ["frobnicate"], "unknown_command", []),
        ]
        subs = []
        with Sentinel() as s:
            for name, a, expected_kind, acts in cases:
                r = ctx.exe_run(a, s.port)
                j = check_rjson(r, errors, rc=2, ok=False)
                ok_one = j.get("kind") == expected_kind and not r["lock_dir_created"]
                check(ok_one, f"{name} 预期 {expected_kind} 实得 {j.get('kind')}", errors)
                subs.append({"name": name, "rc": r["rc"], "kind": j.get("kind"), "lock_dir_created": r["lock_dir_created"], "passed": ok_one})
            check(s.snapshot_count() == 0, "通配/危险/未知命令拒绝发生 TCP 连接", errors)
            return {"subcases": subs, "sentinel_connections": s.snapshot_count()}
    ctx.run_case("gate_wildcard_dangerous_unknown", ["bp set", "bp clear"], c_wildcard_and_banned)

    def c_static_prechecks(errors):
        specs = []
        specs.append(("enter 缺 --project", ["enter", "--target", "T1", "--confirm", "enter"], "enter"))
        for expr in ("v0=1", "func()", "a.b"):
            specs.append((f"read 非标识符 {expr}", ["read", expr], "read"))
        for addr, ln in (("0xFFFFFFFF", "2"), ("-1", "4"), ("0x20000000", "0"),
                         ("0x20000000", "0x10"), ("0x20000000", "1048577")):
            specs.append((f"mem {addr} {ln}", ["mem", addr, ln], "mem"))
        specs.append(("step 非法模式", ["step", "bad", "--target", "T1", "--confirm", "step"], "step"))
        specs.append(("bp set 注入", ["bp", "set", "main;BK*", "--target", "T1", "--confirm", "bp-set"], "bp set"))
        specs.append(("write 缺 --map", ["write", "0x20000000", "1", "w", "--target", "T1", "--ram", "0x20000000:0x100", "--confirm", "write"], "write"))
        specs.append(("write 未对齐", ["write", "0x20000002", "1", "w", "--target", "T1", "--ram", "0x20000000:0x100", "--map", str(map_path), "--confirm", "write"], "write"))
        specs.append(("eval 换行", ["eval", "v0\n1", "--target", "T1", "--confirm", "eval"], "eval"))
        specs.append(("eval 超长", ["eval", "a" * 256, "--target", "T1", "--confirm", "eval"], "eval"))
        specs.append(("cmd 换行", ["cmd", "BL\nBK *", "--target", "T1", "--confirm", "cmd"], "cmd"))
        specs.append(("cmd 超长", ["cmd", "x" * 256, "--target", "T1", "--confirm", "cmd"], "cmd"))
        specs.append(("launch 缺工程参数", ["launch", "--confirm", "launch"], "launch"))
        specs.append(("build 非默认端口拒绝", ["build", str(proj), "--confirm", "build"], "build"))
        specs.append(("flash 非默认端口拒绝", ["flash", str(proj), "-t", "T1", "--confirm", "flash"], "flash"))
        subs = []
        with Sentinel() as s:
            for name, a, act in specs:
                r = ctx.exe_run(a, s.port)
                j = check_rjson(r, errors, rc=2, ok=False)
                if act in ("build", "flash"):
                    check(j.get("kind") == "unsupported_endpoint" and j.get("sent") is False,
                          f"{name} 预期 unsupported_endpoint/sent=false: {j.get('kind')}", errors)
                subs.append({"name": name, "action": act, "rc": r["rc"], "kind": j.get("kind"),
                             "stage": j.get("stage"), "lock_dir_created": r["lock_dir_created"]})
            check(s.snapshot_count() == 0, f"模块静态预检发生 {s.snapshot_count()} 次 TCP 连接", errors)
            check(not missing_uv4.exists(), "哨兵 UV4 路径不应被创建", errors)
            return {"subcases": subs, "sentinel_connections": s.snapshot_count()}
    ctx.run_case("gate_static_prechecks_zero_net", None, c_static_prechecks)

    def c_launch_flash_gates_extra(errors):
        subs = []
        with Sentinel() as s:
            for name, a in (
                ("build 非回环参数以外端点检查-非4823", ["build", str(proj), "-t", "T1", "--uv4", str(missing_uv4), "--confirm", "build"]),
                ("flash 非4823端口前置拒绝", ["flash", str(proj), "-t", "T1", "--device", "STM32F407VG",
                                              "--probe", "pMon", "--board", "OfflineBoard", "--sha256", "0" * 64,
                                              "--uv4", str(missing_uv4), "--confirm", "flash"]),
                ("launch 未知选项", ["launch", str(proj), "--bogus", "x", "--confirm", "launch"]),
            ):
                r = ctx.exe_run(a, s.port)
                j = check_rjson(r, errors, rc=2, ok=False)
                subs.append({"name": name, "kind": j.get("kind"), "rc": r["rc"], "json": compact(j)})
            check(s.snapshot_count() == 0, "工程命令门禁意外 TCP 连接", errors)
            check(not missing_uv4.exists(), "假 UV4 哨兵文件不应被创建/替换", errors)
        return {"subcases": subs, "safe_project": proj.name, "risk_project": risk_proj.name}
    ctx.run_case("gate_project_extra", ["launch", "build", "flash"], c_launch_flash_gates_extra)


def test_readonly_and_doctor(ctx: Ctx, tmp_dir: Path):
    def pair_case(cid, action, args, cfg, checker, text=False):
        def fn(errors):
            rl, sl, rr, sr = ctx.pair_read(args, cfg, json_mode=not text)
            checker(rl, sl, rr, sr, errors)
            for label, s in (("legacy", sl), ("rust", sr)):
                if s is not None:
                    check(s["port_non_4823"] and not s["bad_frames"], f"{label} mock 端口/帧异常", errors)
                    check(not s["forbidden_requests"], f"{label} 只读对照出现副作用线上命令: {s['forbidden_requests']}", errors)
            return pair4_ev(rl, sl, rr, sr, {"json_mode": not text})
        ctx.run_case(cid, action, fn)

    def st_ok_pair(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=0, ok=True)
        if jl is not None:
            check("ok" not in jl, "旧 status JSON 顶层无 ok（当前基线事实）", errors)
            norm_cmp_read(jl, jr, "status", errors)
        check(jr.get("ok") is True, "M6 status 顶层 ok=true", errors)
    pair_case("ro_status_paused_pair", "status", ["status"], {"debugging": True, "running": False}, st_ok_pair)
    pair_case("ro_status_idle_pair", "status", ["status"], {"debugging": False, "running": False}, st_ok_pair)

    def c_read_pairs(errors):
        out = {}
        for text in (False, True):
            rl, sl, rr, sr = ctx.pair_read(["read", "v0"], {}, json_mode=not text)
            if text:
                check(rr["rc"] == 0 and rr["stderr_bytes"] == b"", "read 文本 M6 应 rc0 且 stderr 空", errors)
                for token in ("name=v0", "value=287454020", "address=0x20000000"):
                    check(token in rr["stdout_text"], f"read 文本 M6 缺 {token}", errors)
                if rl is not None:
                    check(rl["rc"] == 0, "read 文本原版应 rc0", errors)
                    for token in ("name=v0", "value=287454020", "address=0x20000000"):
                        check(token in rl["stdout_text"] and token in rr["stdout_text"], f"read 文本缺 {token}", errors)
                out["text"] = {"legacy": rl["stdout_text"] if rl else None, "rust": rr["stdout_text"],
                               "exact_equal": (rl["stdout_text"] == rr["stdout_text"]) if rl else None,
                               "rust_wire": sr}
            else:
                jl = check_legacy_j(rl, errors, rc=0) if rl else None
                jr = check_rjson(rr, errors, rc=0, ok=True)
                if jl is not None:
                    norm_cmp_read(jl, jr, "read", errors)
                    check(isinstance(jr.get("address"), str) and jr["address"].startswith("0x"), "M6 read.address 保持 hex 字符串", errors)
                out["json"] = pair4_ev(rl, sl, rr, sr)
        return out
    ctx.run_case("ro_read_pairs", "read", c_read_pairs)

    def c_mem_pairs(errors):
        out = {}
        for text in (False, True):
            rl, sl, rr, sr = ctx.pair_read(["mem", "0x20000000", "32"], {}, json_mode=not text)
            if text:
                check(rr["rc"] == 0 and rr["stderr_bytes"] == b"", "mem 文本 M6 应 rc0 且 stderr 空", errors)
                norm_equal = (rr["stdout_text"].replace("\r\n", "\n") == rl["stdout_text"].replace("\r\n", "\n")) if rl is not None else None
                check("0000" in rr["stdout_text"] and norm_equal is not False, "mem hexdump 文本行内容异常", errors)
                if rl is not None:
                    check(rl["rc"] == 0 and rl["stderr_bytes"] == b"", "mem 文本原版应 rc0", errors)
                out["text_equal_normalized_lf"] = norm_equal if rl else None
                out["rust_line_ending"] = "LF" if "\r\n" not in rr["stdout_text"] else "CRLF"
                out["legacy_line_ending"] = ("CRLF" if "\r\n" in rl["stdout_text"] else "LF") if rl else None
            else:
                jl = check_legacy_j(rl, errors, rc=0) if rl else None
                jr = check_rjson(rr, errors, rc=0, ok=True)
                if jl is not None:
                    norm_cmp_read(jl, jr, "mem", errors)
                check(isinstance(jr.get("data_hex"), str) and len(jr["data_hex"]) == 64, "mem.data_hex 字段长度异常", errors)
                out["json"] = pair4_ev(rl, sl, rr, sr)
        return out
    ctx.run_case("ro_mem_pairs", "mem", c_mem_pairs)
    ctx.advisories.append({
        "id": "output_formatting_compact_lf_vs_indent_crlf", "severity": "info",
        "summary": "--json 均为单一 JSON 文档；旧版 json.dumps(indent=1) 多行并经 print 输出 CRLF，M6 输出紧凑单行 JSON + LF。非 --json 成功文本行内容在 mem/regs 归一换行后一致，M6 使用 LF（旧版 Windows 为 CRLF）。",
    })

    def c_regs_pairs(errors):
        out = {}
        for text in (False, True):
            rl, sl, rr, sr = ctx.pair_read(["regs"], {}, json_mode=not text)
            if text:
                check(rr["rc"] == 0 and rr["stderr_bytes"] == b"", "regs 文本 M6 rc/stderr 异常", errors)
                check("pc=" in rr["stdout_text"] and "lr=" in rr["stdout_text"] and "sp=" in rr["stdout_text"], "regs 文本缺寄存器", errors)
                if rl is not None:
                    check(rl["rc"] == 0, "regs 文本原版 rc 异常", errors)
                out["text_exact_equal"] = rr["stdout_text"] == rl["stdout_text"] if rl else None
                out["text_equal_normalized_lf"] = (rr["stdout_text"].replace("\r\n", "\n") == rl["stdout_text"].replace("\r\n", "\n")) if rl else None
                check(out["text_equal_normalized_lf"] is not False, "regs 文本行内容（归一换行后）不一致", errors)
            else:
                jl = check_legacy_j(rl, errors, rc=0) if rl else None
                jr = check_rjson(rr, errors, rc=0, ok=True)
                if jl is not None:
                    norm_cmp_read(jl, jr, "regs", errors)
                for k in ("pc", "lr", "sp"):
                    check(isinstance(jr.get(k), int) and jr.get("registers", {}).get(k) == jr[k], f"M6 regs 顶层 {k} 兼容字段缺失", errors)
                out["json"] = pair4_ev(rl, sl, rr, sr)
        return out
    ctx.run_case("ro_regs_pairs", "regs", c_regs_pairs)

    def c_console_window(errors):
        cfg = {"connect_frames": [cframe("window-only-line")]}
        rl, sl, rr, sr = ctx.pair_read(["console"], cfg, json_mode=True)
        jr = check_rjson(rr, errors, rc=0, allow_array=True)
        expected = [{"type": "output", "text": "window-only-line"}]
        check(jr == expected, f"M6 console 仅 0x5020 数组结构不符: {jr}", errors)
        check(sr["request_count"] == 0 and sr["connections"] == 1, "console 不应发送 UVSOCK 请求帧", errors)
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=0)
            check(isinstance(jl, list) and sl["request_count"] == 0, f"旧 console JSON 应保持数组且零请求: {jl}", errors)
        with ctx.mock(cfg, "rust") as mt:
            t_run = ctx.exe_run(["console"], mt.port, json_mode=False)
        check(t_run["rc"] == 0 and t_run["stderr_bytes"] == b"" and "window-only-line" in t_run["stdout_text"], "M6 console 非json文本异常", errors)
        return {"json": pair4_ev(rl, sl, rr, sr), "rust_text": t_run["stdout_text"]}
    ctx.run_case("ro_console_window_pair", "console", c_console_window)

    def c_console_mixed_empty(errors):
        mixed_cfg = {"connect_frames": [cframe("window-line"), aframe(0x2020, 1, "async-only-line")]}
        rl, sl, rr, sr = ctx.pair_read(["console"], mixed_cfg, json_mode=True)
        jr = check_rjson(rr, errors, rc=0, allow_array=True)
        rtexts = [x.get("text") for x in jr if isinstance(x, dict)]
        check("window-line" in rtexts and "async-only-line" in rtexts, f"M6 console 混合输入应观察到两类文本: {jr}", errors)
        check(all(x.get("type") == "output" for x in jr if isinstance(x, dict)), "M6 console 当前均标 type=output", errors)
        legacy_texts = []
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=0)
            check(isinstance(jl, list), "旧 console JSON 应为数组", errors)
            legacy_texts = [x.get("text") for x in jl if isinstance(x, dict)]
            check("async-only-line" not in legacy_texts,
                  f"旧 console 只返回 0x5020 通道（非 0x4000）的通道边界不符: {jl}", errors)
        ctx.advisories.append({
            "id": "console_merges_0x4000_as_output", "severity": "info",
            "summary": "已知差异（确认保留 M2 行为）：M6 console 保持 JSON 数组形式，合并 0x5020 窗口文本与非空 0x4000 异步文本并标 type=output；旧 console 只返回 0x5020，且连接后立即非阻塞快照（连接瞬间到达的帧存在到达竞态），M6 则 collect(200ms)。",
            "case_id": "ro_console_mixed_0x4000",
        })
        with ctx.mock({}, "rust") as me:
            empty_r = ctx.exe_run(["console"], me.port)
            empty_s = me.snapshot()
        je = check_rjson(empty_r, errors, rc=0, allow_array=True)
        check(je == [] and empty_s["request_count"] == 0, f"空 console 应为空数组且零请求: {je}", errors)
        return {"mixed_legacy_texts": legacy_texts, "mixed_rust_items": jr, "empty_json": run_brief(empty_r)}
    ctx.run_case("ro_console_mixed_0x4000", "console", c_console_mixed_empty)

    # bp list 正常、空表、假空表、解析与延迟场景。
    def bp_pair_case(cid, args, cfg, checker, text=False):
        def fn(errors):
            rl, sl, rr, sr = ctx.pair_read(args, cfg, json_mode=not text)
            checker(rl, sl, rr, sr, errors)
            for label, s in (("legacy", sl), ("rust", sr)):
                if s is not None:
                    check(not s["forbidden_requests"] and not s["bad_frames"], f"{label} bp list 线上安全违规", errors)
                    check(count_cmd(s, 0x200C) == 0 and s["time_info_0x200D_count"] == 0, f"{label} bp list 出现写/时间控制帧", errors)
            return pair4_ev(rl, sl, rr, sr, {"json_mode": not text})
        ctx.run_case(cid, "bp list", fn)

    def bp_nonempty(rl, sl, rr, sr, errors):
        jr = check_rjson(rr, errors, rc=0, ok=True)
        check(jr.get("count") == 2 and isinstance(jr.get("breakpoints"), list) and len(jr["breakpoints"]) == 2, "bp list 非空数组/count 不符", errors)
        check(sr["bl_count"] == 1, f"M6 bp list 非空应只发 1 次 BL，实发 {sr['bl_count']}", errors)
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=0)
            norm_cmp_read(jl, jr, "bp", errors)
            check(sl["bl_count"] == 1, "非空表旧版也应 1 次 BL", errors)
            check("NOT_A_BREAKPOINT_SENTINEL" not in json.dumps(jr.get("breakpoints"), ensure_ascii=False), "噪声被解析成断点", errors)
    bp_pair_case("bp_list_nonempty_noise_pair", ["bp", "list"],
                 {"bl_extra_lines": ["Connected to target", "NOT_A_BREAKPOINT_SENTINEL ordinary log"]}, bp_nonempty)

    def bp_empty(rl, sl, rr, sr, errors):
        jr = check_rjson(rr, errors, rc=0, ok=True)
        check(jr.get("count") == 0 and jr.get("breakpoints") == [] and jr.get("errors") == [], f"M6 显式空表字段不符: {jr}", errors)
        check(sr["bl_count"] == 1, f"显式空表 M6 应只发 1 次 BL，实发 {sr['bl_count']}", errors)
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=0)
            check(jl.get("count") == 0 and jl.get("breakpoints") == [], "旧版显式空表失败", errors)
            check(sl["bl_count"] == 3, f"旧版空表预期复查至 3 次 BL，实得 {sl['bl_count']}", errors)
    bp_pair_case("bp_list_explicit_empty_pair", ["bp", "list"], {"bps": [], "bl_explicit_empty": True}, bp_empty)

    def bp_empty_zh_pair(rl, sl, rr, sr, errors):
        jr = check_rjson(rr, errors, rc=0, ok=True)
        check(jr.get("count") == 0 and jr.get("breakpoints") == [] and sr["bl_count"] == 1, "中文无断点提示未确认空表", errors)
    bp_pair_case("bp_list_empty_zh_m6", ["bp", "list"], {"bps": [], "bl_empty_text": "无断点"}, bp_empty_zh_pair)

    def bp_echo_only(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "bp_list_timeout" and jr.get("saw_bl_echo") is True and jr.get("parsed_so_far") == 0,
              f"仅 BL 回显应报 bp_list_timeout: {jr}", errors)
        check(sr["bl_count"] == 1 and rr["duration_ms"] < 9000, "bp_list_timeout 应只发 1 次 BL 且限时退出", errors)
        if jl is not None:
            check(jl.get("ok") is True and jl.get("count") == 0 and sl["bl_count"] == 3,
                  "旧版仅回显误报空表的对照基线不符", errors)
        ctx.advisories.append({
            "id": "bp_empty_semantics_fixed", "severity": "info",
            "summary": "仅 BL 回显时旧版报 ok=true/count=0（3 次 BL），M6 报 bp_list_timeout（1 次 BL、exit 1）；显式无断点提示双方成功但 M6 只发 1 次 BL（旧版 3 次）。",
            "case_id": "bp_list_echo_only_pair",
        })
    bp_pair_case("bp_list_echo_only_pair", ["bp", "list"], {"bps": [], "bl_explicit_empty": False, "bl_echo": True}, bp_echo_only)

    def bp_silence(errors):
        rr, sr = ctx.mock_pair_runs({"bps": [], "bl_explicit_empty": False, "bl_echo": False}, ["bp", "list"])
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "bp_list_timeout" and jr.get("saw_bl_echo") is False and sr["bl_count"] == 1,
              f"BL 完全静默不能冒充空表: {jr}", errors)
        check(rr["duration_ms"] < 9000, "BL 静默超时未在限期内退出", errors)
        return {"rust": run_brief(rr), "wire": sr}
    ctx.run_case("bp_list_silence_timeout_m6", "bp list", bp_silence)

    def bp_unparsed(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "bp_list_parse" and len(jr.get("unparsed", [])) == 1, f"不可解析编号行应 bp_list_parse: {jr}", errors)
        check(sr["bl_count"] == 1 and rr["duration_ms"] < 4000, "bp_list_parse 应只发 1 次 BL 且及时退出", errors)
        if jl is not None:
            check(jl.get("ok") is True and jl.get("count") == 0, "旧版忽略不可解析编号行并报空表的基线不符", errors)
    bp_pair_case("bp_list_unparsed_pair", ["bp", "list"],
                 {"bps": [], "bl_explicit_empty": True, "bl_extra_lines": ["12: NOT_A_BREAKPOINT_SENTINEL"]}, bp_unparsed)

    def bp_bl6(rl, sl, rr, sr, errors):
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "uvsock_status" and jr.get("status") == 6, f"BL status=6 应 uvsock_status/6: {jr}", errors)
        check(sr["bl_count"] == 1, "BL 失败时 M6 不应重发 BL", errors)
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=1)
            check(jl.get("ok") is False and sl["bl_count"] == 1, "旧版 BL status=6 应失败且不盲重试", errors)
    bp_pair_case("bp_list_bl_status6_pair", ["bp", "list"], {"bl_status": 6}, bp_bl6)

    def bp_delayed(errors):
        row1 = render_bl(DEFAULT_BPS[0])
        row2 = "5: (E 0x08002000) 'late_func', CNT=0, enabled"
        rr, sr = ctx.mock_pair_runs({"bl_custom_lines": [row1], "bl_delayed": [(0.25, row2)]}, ["bp", "list"])
        jr = check_rjson(rr, errors, rc=0, ok=True)
        exprs = [b.get("expr") for b in jr.get("breakpoints", [])]
        check(jr.get("count") == 2 and "main" in exprs and "late_func" in exprs and sr["bl_count"] == 1,
              f"迟到但早于静默窗口的断点行应合并为完整表: {exprs}", errors)
        return {"rust": run_brief(rr), "wire": sr}
    ctx.run_case("bp_list_delayed_row_m6", "bp list", bp_delayed)

    # 原版故障错误语义 vs M6 修正语义。
    def f_mem_short(declared):
        def mf(_srv, addr, n):
            if addr == 0x20000000 and n == 4:
                payload = struct.pack("<QIQI", addr, declared, 0, 0) + b"\x01\x02"
                return (0, payload)
            return None
        return {"mem_fault": mf}

    def c_short4(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "short_read" and jr.get("expected") == 4 and jr.get("received") == 2 and jr.get("status") == 0,
              f"4字节只回2字节应 short_read/4/2/status=0: {jr}", errors)
        check("data_hex" not in jr, "短读失败不得返回冒充有效的 data_hex", errors)
        if jl is not None:
            check(jl.get("ok") is True and jl.get("n_bytes") == 4 and len(norm_hex(jl.get("data_hex"))) == 4,
                  f"旧版短读误报成功基线不符: {compact(jl)}", errors)
    pair_case("fault_mem_short_4of2_pair", "mem", ["mem", "0x20000000", "4"], f_mem_short(4), c_short4)

    def c_short_decl2(rl, sl, rr, sr, errors):
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=0)
            check(jl.get("ok") is True and len(norm_hex(jl.get("data_hex"))) == 4, "旧版声明2实收2仍 ok=true 基线不符", errors)
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "short_read" and jr.get("declared") == 2 and jr.get("received") == 2,
              f"声明2实收2应 short_read/declared=2/received=2: {jr}", errors)
    pair_case("fault_mem_declared2_pair", "mem", ["mem", "0x20000000", "4"], f_mem_short(2), c_short_decl2)

    def mf_nerr(_s, addr, n):
        if addr == 0x20000000 and n == 4:
            return (0, struct.pack("<QIQI", addr, n, addr + 1, 7) + b"\x01\x02\x03\x04")
        return None

    def c_nerr(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "device_error" and jr.get("n_err") == 7 and jr.get("status") == 0,
              f"nErr=7/r_status=0 应 device_error 且保留 status=0: {jr}", errors)
        if jl is not None:
            check(jl.get("ok") is True and jl.get("status") == 0, "旧版忽略 AMEM nErr 报成功基线不符", errors)
    pair_case("fault_mem_nerr7_pair", "mem", ["mem", "0x20000000", "4"], {"mem_fault": mf_nerr}, c_nerr)

    def mf_wrong_addr(_s, addr, n):
        if addr == 0x20000000 and n == 4:
            return (0, struct.pack("<QIQI", addr + 4, n, 0, 0) + b"\x01\x02\x03\x04")
        return None

    def c_addr_mismatch(errors):
        rr, sr = ctx.mock_pair_runs({"mem_fault": mf_wrong_addr}, ["mem", "0x20000000", "4"])
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "address_mismatch" and jr.get("status") == 0, f"响应地址不符应 address_mismatch: {jr}", errors)
        return {"rust": run_brief(rr), "wire": sr}
    ctx.run_case("fault_mem_address_mismatch_m6", "mem", c_addr_mismatch)

    def mf_second_short(_s, addr, n):
        if addr == 0x20004000 and n == 2:
            return (0, struct.pack("<QIQI", addr, 1, 0, 0) + b"\x99")
        return None

    def c_second_short(errors):
        rr, sr = ctx.mock_pair_runs({"mem_fault": mf_second_short}, ["mem", "0x20000000", "16386"])
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "short_read" and jr.get("offset") == 16384 and jr.get("completed_bytes") == 16384
              and jr.get("expected") == 2 and jr.get("received") == 1, f"第二块短读位置字段不符: {jr}", errors)
        check("data_hex" not in jr and sr["mem_reads"] == [(0x20000000, 16384), (0x20004000, 2)], "中途短读分块或 data_hex 泄露异常", errors)
        return {"rust": run_brief(rr), "wire": sr}
    ctx.run_case("fault_mem_second_chunk_short_m6", "mem", c_second_short)

    def c_rstatus34(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=1) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "uvsock_status" and jr.get("status") == 34, f"r_status=34 应 uvsock_status/34: {jr}", errors)
        if jl is not None:
            check(jl.get("ok") is False and jl.get("status") == 34, "旧版对非零 r_status=34 应判失败（与 nErr/短读不同）", errors)
    pair_case("fault_mem_rstatus34_pair", "mem", ["mem", "0x60000000", "4"], {}, c_rstatus34)

    def c_rstatus34_text(rl, sl, rr, sr, errors):
        if rl is not None:
            check(rl["rc"] == 1 and rl["stderr_bytes"] == b"" and b"ERROR:" in rl["stdout_bytes"],
                  "旧版非json mem 失败打印在 stdout", errors)
        check(rr["rc"] == 1 and rr["stdout_bytes"] == b"" and b"ERROR:" in rr["stderr_bytes"] and b"kind=uvsock_status" in rr["stderr_bytes"],
              "M6 非json失败应 stdout 空/stderr 结构化 ERROR/rc1", errors)
    pair_case("fault_mem_failure_stream_text_pair", "mem", ["mem", "0x60000000", "4"], {}, c_rstatus34_text, text=True)

    def c_neg_len(rl, sl, rr, sr, errors):
        if rl is not None:
            jl = check_legacy_j(rl, errors, rc=1)
            check(jl.get("ok") is False and count_cmd(sl, 0x200B) == 0, "旧版负长度应为本地 ok=false/exit1 且不发 MEM_READ", errors)
        jr = check_rjson(rr, errors, rc=2, ok=False)
        check(jr.get("kind") == "invalid_argument" and sr["request_count"] == 0, "M6 负长度应参数错误 exit2/零联网", errors)
    pair_case("fault_mem_negative_len_pair", "mem", ["mem", "0x20000000", "-1"], {}, c_neg_len)

    def c_running_mem(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "target_running" and count_cmd(sr, 0x200B) == 0 and count_cmd(sr, 0x2003) == 0,
              "运行中 mem 应拒绝且不读内存、不隐式 stop", errors)
        if jl is not None:
            check(jl.get("ok") is True and count_cmd(sl, 0x200B) == 1 and count_cmd(sl, 0x2004) == 0,
                  "旧版运行中 mem 不查状态直接读的基线不符", errors)
    pair_case("fault_mem_running_policy_pair", "mem", ["mem", "0x20000000", "4"], {"running": True}, c_running_mem)

    def c_status_r1(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "uvsock_status" and jr.get("status") == 1, f"0x2004 status=1 应 uvsock_status/1: {jr}", errors)
        check(sr["cmd_hex_sequence"] == ["0x0001", "0x2004"], f"M6 status 请求序列异常: {sr['cmd_hex_sequence']}", errors)
        if jl is not None:
            check(jl.get("debug", {}).get("ok") is True and jl["debug"].get("status") == 1, "旧版 get_status 对 r_status=1 报 ok=true 基线不符", errors)
    pair_case("fault_status_debug_r1_pair", "status", ["status"], {"status_always": (1, b"")}, c_status_r1)

    def c_status_empty(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "status" and jr.get("status") == 0, f"status=0 空数据应 kind=status/status=0: {jr}", errors)
        if jl is not None:
            check(jl.get("debug", {}).get("ok") is True and jl["debug"].get("status_text") == "已停止",
                  "旧版 status=0 空 data 回退为已停止的基线不符", errors)
    pair_case("fault_status_empty_data_pair", "status", ["status"], {"status_always": (0, b"")}, c_status_empty)

    def c_ver_fail(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=1) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "uvsock_status" and jr.get("stage") == "version" and jr.get("status") == 1, "版本查询失败字段不符", errors)
        check(sr["cmd_hex_sequence"] == ["0x0001"], "版本失败 M6 不应继续查 debug 状态", errors)
        if jl is not None:
            check(jl.get("uvsock", {}).get("ok") is False and jl.get("debug", {}).get("ok") is True, "旧版版本失败仍查 debug 的基线不符", errors)
    pair_case("fault_status_version_fail_pair", "status", ["status"], {"version_status": 1}, c_ver_fail)

    def c_read_unknown(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=1) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "uvsock_status" and jr.get("status") == 13, "未知变量 M6 应保留 status=13", errors)
        if jl is not None:
            check(jl.get("ok") is False and "message" in jl and "kind" not in jl, "旧版未知变量 message/detail 错误结构基线不符", errors)
        check(count_cmd(sr, 0x200B) == 0 and (sl is None or count_cmd(sl, 0x200B) == 0), "未知变量不应读内存", errors)
    pair_case("fault_read_unknown_pair", "read", ["read", "missing_var"], {}, c_read_unknown)

    def c_read_valfail(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("status") == 13 and count_cmd(sr, 0x200B) == 0, "取值失败 M6 应立即失败且不读内存", errors)
        if jl is not None:
            check(jl.get("ok") is True and "value" not in jl and "memory_hex" in jl,
                  f"旧版有地址但取值失败仍 ok=true 的基线不符: {compact(jl)}", errors)
    pair_case("fault_read_value_fail_pair", "read", ["read", "v0"], {"calc_status_overrides": {"v0": 13}}, c_read_valfail)

    def c_read_short(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "short_read" and jr.get("received") == 2 and "memory_hex" not in jr, f"read 内存短读应 short_read: {jr}", errors)
        if jl is not None:
            check(jl.get("ok") is True and len(norm_hex(jl.get("memory_hex"))) == 4, "旧版 read 内存短读仍 ok=true 基线不符", errors)
    pair_case("fault_read_mem_short_pair", "read", ["read", "v0"], f_mem_short(4), c_read_short)

    def c_regs_partial(rl, sl, rr, sr, errors):
        jl = check_legacy_j(rl, errors, rc=0) if rl else None
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("kind") == "registers" and "lr" in (jr.get("missing") or []) and not jr.get("registers"),
              f"LR 缺失应 registers 失败且不冒充完整寄存器: {jr}", errors)
        if jl is not None:
            regs = jl.get("registers") or {}
            check(jl.get("ok") is True and "pc" in regs and "lr" not in regs,
                  "旧版缺 LR 但其余寄存器成功仍 ok=true 基线不符", errors)
    pair_case("fault_regs_partial_pair", "regs", ["regs"],
              {"calc_status_overrides": {k: 13 for k in ("__currentLR()", "LR", "R14")}}, c_regs_partial)

    # doctor：显式不存在的假路径（不触碰真实 UV4/DLL）+ 随机回环 mock status。
    def c_doctor(errors):
        missing_uv4 = tmp_dir / "absent-static-UV4.exe"
        missing_dll = tmp_dir / "absent-static-UVSC64.dll"
        args = ["doctor", "--uv4", str(missing_uv4), "--uvsc", str(missing_dll)]
        rr, sr = ctx.mock_pair_runs({}, args, json_mode=True, position="after")
        jr = check_rjson(rr, errors, rc=1, ok=False)
        check(jr.get("static_ok") is False and jr.get("connection", {}).get("ok") is True,
              f"doctor 预期静态缺文件但 UVSOCK status 连接成功: {compact(jr)}", errors)
        check(jr.get("endpoint", {}).get("port") == sr["port"] and sr["cmd_hex_sequence"] == ["0x0001", "0x2004"],
              "doctor 必须连接显式指定随机端口做 status 且不加载/启动 UV4", errors)
        check(jr.get("uv4", {}).get("exists") is False and jr.get("uvsc64", {}).get("exists") is False, "doctor 假路径存在性标记异常", errors)
        with ctx.mock({}, "rust") as m:
            bad = ctx.exe_run(["doctor", "unexpected_pos"], m.port, position="after")
            bad_s = m.snapshot()
        jb = check_rjson(bad, errors, rc=2, ok=False)
        check(bad_s["connections"] == 0, "doctor 参数错误应连接前拒绝", errors)
        with ctx.mock({}, "rust") as mt:
            text_r = ctx.exe_run(args, mt.port, json_mode=False, position="after")
        check(text_r["rc"] == 1 and text_r["stdout_bytes"] == b"" and b"UV4" in text_r["stderr_bytes"],
              "doctor 非json失败应走 stderr 且 rc1", errors)
        return {"doctor_json": run_brief(rr), "wire": sr, "param_reject": run_brief(bad),
                "text_failure": {"rc": text_r["rc"], "stderr_preview": text_r["stderr_text"][:600]},
                "happy_path_ok_true_verified": False}
    ctx.run_case("doctor_static_missing_mock_status", "doctor", c_doctor)


def test_target_1017_matrix(ctx: Ctx, tmp_dir: Path):
    map_path = make_map_file(tmp_dir / "gate_map")
    online = [
        ("exit", ["exit", "--target", "T1", "--confirm", "exit"]),
        ("run", ["run", "--target", "T1", "--confirm", "run"]),
        ("stop", ["stop", "--target", "T1", "--confirm", "stop"]),
        ("reset", ["reset", "--target", "T1", "--confirm", "reset"]),
        ("step", ["step", "over", "--target", "T1", "--confirm", "step"]),
        ("bp set", ["bp", "set", "main", "--target", "T1", "--confirm", "bp-set"]),
        ("bp clear", ["bp", "clear", "3", "--target", "T1", "--confirm", "bp-clear"]),
        ("write", ["write", "0x20000000", "1", "w", "--target", "T1", "--ram", "0x20000000:0x1000",
                   "--map", str(map_path), "--confirm", "write"]),
        ("eval", ["eval", "v0 + 1", "--target", "T1", "--confirm", "eval"]),
        ("cmd", ["cmd", "WS uwTick", "--target", "T1", "--confirm", "cmd"]),
    ]
    faults = [
        ("status3", "无工程/写保护状态 status=3", {"target_status": 3, "target_body": b""}, "uvsock_status", 3),
        ("status4", "无目标状态 status=4", {"target_status": 4, "target_body": b""}, "uvsock_status", 4),
        ("empty_body", "status=0 空正文", {"target_status": 0, "target_body": b""}, "target_unconfirmed", 0),
        ("empty_prefix", "status=0 零长度前缀", {"target_status": 0, "target_body": b"\x00\x00\x00\x00"}, "target_unconfirmed", 0),
        ("mismatch", "Target 名称不一致", {"target_status": 0, "target_body": b"OtherTarget"}, "target_mismatch", 0),
    ]
    for suffix, title, tcfg, expected_kind, expected_status in faults:
        def fn(errors, title=title, tcfg=tcfg, expected_kind=expected_kind, expected_status=expected_status):
            subs = []
            for label, argv in online:
                with ctx.mock(tcfg, "rust") as m:
                    r = ctx.exe_run(argv, m.port)
                    s = m.snapshot()
                j = check_rjson(r, errors, rc=1, ok=False)
                ok_one = (j.get("kind") == expected_kind and j.get("status") == expected_status
                          and j.get("sent") is False and j.get("outcome") == "not_sent" and j.get("stage") == "target"
                          and s["cmd_hex_sequence"] == ["0x1017"] and s["connections"] == 1)
                check(ok_one, f"{title} / {label} 0x1017 门禁不符: kind={j.get('kind')} sent={j.get('sent')} wire={s['cmd_hex_sequence']}", errors)
                subs.append({"action": label, "passed": ok_one, "rc": r["rc"], "kind": j.get("kind"),
                             "status": j.get("status"), "sent": j.get("sent"), "outcome": j.get("outcome"),
                             "wire_cmds": s["cmd_hex_sequence"], "connections": s["connections"],
                             "duration_ms": r["duration_ms"]})
            return {"scenario": title, "subcases": subs, "all_wire_only_0x1017": all(x["wire_cmds"] == ["0x1017"] for x in subs)}
        ctx.run_case(f"target_1017_{suffix}", [x[0] for x in online], fn)


def test_control_and_bp(ctx: Ctx, tmp_dir: Path):
    safe_proj = make_project_files(tmp_dir / "enter_safe", "SafeEnter", "T1", "0")
    risk_proj = make_project_files(tmp_dir / "enter_risk", "RiskEnter", "T1", "1")

    def c_enter_gates(errors):
        subs = []
        with ctx.mock({}, "rust") as mr:
            r_risk = ctx.exe_run(["enter", "--project", str(risk_proj), "--target", "T1", "--confirm", "enter"], mr.port)
            s_risk = mr.snapshot()
        jr = check_rjson(r_risk, errors, ok=False)
        check(jr.get("stage") == "check_enter" and jr.get("sent") is False and jr.get("outcome") == "not_sent"
              and r_risk["rc"] != 0 and s_risk["connections"] == 0 and s_risk["request_count"] == 0,
              f"enter 下载风险应在连接前拒绝且零 TCP: {compact(jr)} conn={s_risk['connections']}", errors)
        subs.append({"name": "download_risk_precheck", "run": run_brief(r_risk), "wire": s_risk})

        with ctx.mock({}, "rust") as mr:
            r_open = ctx.exe_run(["enter", "--project", str(safe_proj), "--target", "T1", "--confirm", "enter"], mr.port,
                                 position="after")
            s_open = mr.snapshot()
        jo = check_rjson(r_open, errors, ok=False)
        check(jo.get("stage") == "verify_open" and jo.get("kind") == "port_owner_mismatch"
              and jo.get("sent") is False and jo.get("outcome") == "not_sent" and r_open["rc"] != 0
              and s_open["connections"] == 0 and s_open["request_count"] == 0,
              f"enter verify_open 非 UV4 监听端口应拒绝且零 UVSOCK 连接: {compact(jo)}", errors)
        subs.append({"name": "verify_open_owner_gate", "run": run_brief(r_open), "wire": s_open})
        return {"subcases": subs, "online_0x2000_in_real_exe_blackbox": "未执行（要求监听端口属打开该工程的 UV4 窗口进程）",
                "supplement": "由 Rust control TCP 测试（真实 Wire + 注入 ProjectGate）覆盖在线 enter 成功/丢失/超时"}
    ctx.run_case("enter_precheck_and_verify_open_exe", "enter", c_enter_gates)

    def simple_control(cid, action, cfg, tail, expected_rc, verify):
        def fn(errors):
            with ctx.mock(cfg, "rust") as m:
                r = ctx.exe_run(tail, m.port)
                s = m.snapshot()
            j = check_rjson(r, errors, rc=expected_rc, ok=(expected_rc == 0))
            verify(j, s, errors)
            check(s["time_info_0x200D_count"] == 0 and not s["bad_frames"], "控制测试出现 0x200D 或坏帧", errors)
            check(s["cmd_hex_sequence"] and s["cmd_hex_sequence"][0] == "0x1017", f"{action} 首帧应为 0x1017 核对目标: {s['cmd_hex_sequence']}", errors)
            return {"rust": run_brief(r), "wire": s}
        ctx.run_case(cid, action, fn)

    def v_exit(j, s, e):
        check(count_cmd(s, 0x2003) == 0, "已暂停时不应再暂停", e)
        check(j.get("state") == "idle" and count_cmd(s, 0x2001) == 1 and count_cmd(s, 0x2000) == 0, "exit 单次下发并确认 idle 不符", e)
    simple_control("exit_paused_once", "exit", {}, ["exit", "--target", "T1", "--confirm", "exit"], 0, v_exit)

    def v_exit_running(j, s, e):
        actions = [c for c in s["cmd_hex_sequence"] if c in ("0x1017", "0x2003", "0x2001", "0x2002", "0x2005")]
        check(actions == ["0x1017", "0x2003", "0x1017", "0x2001"], f"运行态退出顺序异常 {actions}", e)
        check(j.get("state_before") == "running" and j.get("state_after") == "idle"
              and j.get("stop", {}).get("halt_verified") and j.get("exit_sent"), "退出证据不全", e)
    simple_control("exit_running_once", "exit", {"running": True}, ["exit", "--target", "T1", "--confirm", "exit"], 0, v_exit_running)

    def v_exit_rejected(j, s, e):
        check(j.get("stop_sent") and j.get("exit_sent") is False and count_cmd(s, 0x2003) == 1
              and count_cmd(s, 0x2001) == 0, "暂停失败时必须停止退出流程", e)
    simple_control("exit_stop_rejected", "exit", {"running": True, "stop_status": 5, "stop_ignores": True},
                   ["exit", "--target", "T1", "--confirm", "exit"], 1, v_exit_rejected)

    def v_exit_idle(j, s, e):
        check(count_cmd(s, 0x2001) == 0 and j.get("sent") in (None, False), "未调试 exit 不应下发 0x2001", e)
    simple_control("exit_idle_precondition", "exit", {"debugging": False}, ["exit", "--target", "T1", "--confirm", "exit"], 1, v_exit_idle)

    def v_run(j, s, e):
        check(j.get("state") == "running" and count_cmd(s, 0x2002) == 1 and count_cmd(s, 0x2003) == 0, "run 单次下发并确认 running 不符", e)
    simple_control("run_paused_once", "run", {}, ["run", "--target", "T1", "--confirm", "run"], 0, v_run)

    def c_run_preconditions(errors):
        subs = []
        for cfg_name, cfg in (("already_running", {"running": True}), ("not_debugging", {"debugging": False})):
            with ctx.mock(cfg, "rust") as m:
                r = ctx.exe_run(["run", "--target", "T1", "--confirm", "run"], m.port)
                s = m.snapshot()
            check_rjson(r, errors, rc=1, ok=False)
            ok_one = count_cmd(s, 0x2002) == 0 and r["json"].get("sent") in (None, False)
            check(ok_one, f"run {cfg_name} 前置拒绝不应发 0x2002", errors)
            subs.append({"state": cfg_name, "rc": r["rc"], "kind": r["json"].get("kind"), "sent": r["json"].get("sent"), "count_0x2002": count_cmd(s, 0x2002), "passed": ok_one})
        return {"subcases": subs}
    ctx.run_case("run_precondition_rejections", "run", c_run_preconditions)

    def v_stop(j, s, e):
        check(j.get("stopped") is True and j.get("halt_verified") is True and j.get("state") == "paused" and count_cmd(s, 0x2003) == 1, "stop 运行中暂停与停稳回查不符", e)
    simple_control("stop_running_to_halt", "stop", {"running": True},
                   ["stop", "--target", "T1", "--confirm", "stop"], 0, v_stop)

    def v_stop_already(j, s, e):
        check(j.get("already_stopped") is True and j.get("sent") is False and count_cmd(s, 0x2003) == 0, "已暂停 stop 幂等不应重发 0x2003", e)
    simple_control("stop_already_paused_idempotent", "stop", {},
                   ["stop", "--target", "T1", "--confirm", "stop"], 0, v_stop_already)

    def v_reset_plain(j, s, e):
        check(j.get("reset_ok") is True and j.get("run_sent") is False and j.get("reset_sent") is True, "普通 reset 字段不符", e)
        check(count_cmd(s, 0x2005) == 1 and count_cmd(s, 0x2002) == 0 and count_cmd(s, 0x2003) == 0,
              "普通 reset 应 1 次 0x2005，0 次隐式 stop/run", e)
    simple_control("reset_plain_running_no_stop_no_run", "reset", {"running": True},
                   ["reset", "--target", "T1", "--confirm", "reset"], 0, v_reset_plain)

    def c_reset_run(errors):
        subs = []
        with ctx.mock({}, "rust") as m:
            r1 = ctx.exe_run(["reset", "--run", "--target", "T1", "--confirm", "reset"], m.port)
            s1 = m.snapshot()
        j1 = check_rjson(r1, errors, rc=0, ok=True)
        ok_a = j1.get("reset_ok") is True and j1.get("run_ok") is True and j1.get("run_sent") is True and count_cmd(s1, 0x2005) == 1 and count_cmd(s1, 0x2002) == 1
        check(ok_a, f"reset --run 应先复位后单次 run: {compact(j1)} counts={s1['cmd_counts']}", errors)
        subs.append({"case": "normal_reset_then_one_run", "passed": ok_a, "run": run_brief(r1), "wire": s1})

        with ctx.mock({"reset_auto_run": True}, "rust") as m:
            r2 = ctx.exe_run(["reset", "--run", "--target", "T1", "--confirm", "reset"], m.port)
            s2 = m.snapshot()
        j2 = check_rjson(r2, errors, rc=0, ok=True)
        ok_b = count_cmd(s2, 0x2002) == 0 and count_cmd(s2, 0x2005) == 1 and j2.get("reset_ok") is True
        check(ok_b, f"复位后已自行运行时不应重复发 run: {compact(j2)}", errors)
        subs.append({"case": "already_running_after_reset_no_second_run", "passed": ok_b, "run": run_brief(r2), "wire": s2})
        return {"subcases": subs}
    ctx.run_case("reset_run_once_and_already_running", "reset", c_reset_run)

    def c_reset_run_edge(errors):
        subs = []
        with ctx.mock({"auto_stop_after_status": 2, "auto_stop_pc": 0x08002002}, "rust") as m:
            r1 = ctx.exe_run(["reset", "--run", "--target", "T1", "--confirm", "reset"], m.port)
            s1 = m.snapshot()
        j1 = check_rjson(r1, errors, rc=0, ok=True)
        ok_a = count_cmd(s1, 0x2005) == 1 and count_cmd(s1, 0x2002) == 1 and j1.get("pc") == 0x08002002
        check(ok_a, f"reset --run 启动后立即命中停止不应重发 run 且应报真实停点: {compact(j1)}", errors)
        subs.append({"case": "immediate_breakpoint_stop_no_resend", "passed": ok_a, "pc": j1.get("pc"), "run": run_brief(r1)})

        with ctx.mock({"reset_status": 11}, "rust") as m:
            r2 = ctx.exe_run(["reset", "--run", "--target", "T1", "--confirm", "reset"], m.port)
            s2 = m.snapshot()
        j2 = check_rjson(r2, errors, rc=1, ok=False)
        ok_b = j2.get("reset_ok") is False and j2.get("run_sent") is False and count_cmd(s2, 0x2005) == 1 and count_cmd(s2, 0x2002) == 0
        check(ok_b, f"复位失败不得继续 run: {compact(j2)}", errors)
        subs.append({"case": "reset_failed_no_run", "passed": ok_b, "run": run_brief(r2), "wire": s2})
        return {"subcases": subs}
    ctx.run_case("reset_run_immediate_stop_and_reset_fail", "reset", c_reset_run_edge)

    def c_step_modes(errors):
        specs = [
            ("default", [], "into", 0x2007),
            ("pos_into", ["into"], "into", 0x2007),
            ("pos_over", ["over"], "over", 0x2006),
            ("pos_out", ["out"], "out", 0x2009),
            ("pos_instruction", ["instruction"], "instruction", 0x2008),
            ("opt_mode_over", ["--mode", "over"], "over", 0x2006),
        ]
        subs = []
        for name, mode_args, expected_mode, opcode in specs:
            tail = ["step"] + mode_args + ["--target", "T1", "--confirm", "step"]
            with ctx.mock({}, "rust") as m:
                r = ctx.exe_run(tail, m.port)
                s = m.snapshot()
            j = check_rjson(r, errors, rc=0, ok=True)
            ok_one = j.get("mode") == expected_mode and j.get("step_completed") is True and s["steps"] == [opcode]
            check(ok_one, f"step {name} 模式/opcode 不符: mode={j.get('mode')} steps={s['steps']}", errors)
            subs.append({"name": name, "mode": j.get("mode"), "steps": s["steps"], "expected_opcode": opcode, "passed": ok_one})
        return {"subcases": subs}
    ctx.run_case("step_all_modes_real_exe", "step", c_step_modes)

    def c_step_timeout(errors):
        with ctx.mock({"step_ignores": True, "step_status": 12}, "rust") as m:
            r = ctx.exe_run(["step", "over", "--target", "T1", "--confirm", "step"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        check(j.get("kind") == "step_timeout" and j.get("step_completed") is False and s["steps"] == [0x2006],
              f"status=12 单独不能冒充 step 完成: {compact(j)}", errors)
        check(r["duration_ms"] < 7000, "step 完成确认超时超过上限", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("step_status12_no_completion_timeout", "step", c_step_timeout)

    def c_stop_wire_timeout(errors):
        with ctx.mock({"running": True, "drop_cmds": {0x2003}}, "rust") as m:
            r = ctx.exe_run(["stop", "--target", "T1", "--confirm", "stop"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        check(j.get("kind") == "timeout" and j.get("sent") is True and j.get("outcome") == "unknown",
              f"stop 响应超时 JSON 应 kind=timeout/sent=true/outcome=unknown: {compact(j)}", errors)
        check(count_cmd(s, 0x2003) == 1 and s["connections"] == 1 and count_cmd(s, 0x200C) == 0,
              f"stop 超时不得重发或重连: {s['cmd_counts']} conn={s['connections']}", errors)
        check(4500 <= r["duration_ms"] < 9000, f"stop Wire 5s 超时时长异常: {r['duration_ms']}ms", errors)
        return {"rust": run_brief(r), "wire": s, "elapsed_ms": r["duration_ms"]}
    ctx.run_case("control_timeout_json_no_resend", ["stop", "reset", "step"], c_stop_wire_timeout)

    # bp set / bp clear（只打 mock，保护已有断点）。
    def c_bp_uv524(errors):
        cfg = {"bps": [], "bl_explicit_empty": False, "bl_uv524": True}
        outputs = []
        addr = "0x0800033C"
        with ctx.mock(cfg, "rust") as m:
            for args, count in [(["list"], 0), (["set", addr], 1), (["clear", "0"], 0), (["list"], 0)]:
                flags = [] if args[0] == "list" else ["--target", "T1", "--confirm", "bp-" + args[0]]
                r = ctx.exe_run(["bp", *args, *flags], m.port)
                j = check_rjson(r, errors, rc=0, ok=True)
                check(j.get("count") == count, f"μVision 5.24 {args} 条目数错误", errors)
                outputs.append(run_brief(r))
            s = m.snapshot()
        check(s["execs"] == ["BL", "BL", "BS " + addr, "BL", "BL", "BK 0", "BL", "BL"],
              f"首个设置/末个清除不应重复发送: {s['execs']}", errors)
        return {"rust": outputs, "wire": s}
    ctx.run_case("bp_uv524_first_and_last", ["bp list", "bp set", "bp clear"], c_bp_uv524)

    def c_bp_uv524_late(errors):
        row = "0: (E 0x0800033C) 'main', CNT=1, enabled"
        cfg = {"bps": [], "bl_explicit_empty": False, "bl_uv524": True, "bl_delayed": [(0.25, row)]}
        with ctx.mock(cfg, "rust") as m:
            r = ctx.exe_run(["bp", "list"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=0, ok=True)
        check(j.get("count") == 1 and s["bl_count"] == 1, "完成消息后仍须等待迟到断点", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("bp_uv524_late_row", "bp list", c_bp_uv524_late)

    def c_bp_untrusted_ok(errors):
        cfg = {"bps": [], "bl_explicit_empty": False, "bl_extra_lines": ["Command Executed OK", "10 breakpoints"]}
        with ctx.mock(cfg, "rust") as m:
            r = ctx.exe_run(["bp", "set", "main", "--target", "T1", "--confirm", "bp-set"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        check(j.get("kind") == "bp_list_timeout" and not j.get("sent") and s["execs"] == ["BL"],
              "普通控制台文本不能授权首个断点", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("bp_uv524_console_only_rejected", "bp set", c_bp_untrusted_ok)

    existing_one = [{"number": 3, "kind": "exec", "access": None, "address": "0x08001000",
                     "length": None, "expr": "other_func", "count": 0, "enabled": True}]

    def c_bp_set_create(errors):
        with ctx.mock({"bps": existing_one, "bs_status": 22}, "rust") as m:
            r = ctx.exe_run(["bp", "set", "main", "--target", "T1", "--confirm", "bp-set"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=0, ok=True)
        nums = sorted(b.get("number") for b in j.get("breakpoints", []))
        bs_cmds = [t for t in s["execs"] if t.startswith("BS")]
        bk_cmds = [t for t in s["execs"] if t.startswith("BK")]
        check(j.get("created") is True and j.get("already_exists") is False and j.get("status") == 22 and nums == [3, 4],
              f"bp set 状态22归一与回查不符: {compact(j)}", errors)
        check(bs_cmds == ["BS main"] and not bk_cmds and j.get("count") == 2, "bp set 应单次 BS 且无 BK", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("bp_set_create_status22_preserve_old", "bp set", c_bp_set_create)

    def c_bp_set_dup(errors):
        bps = [dict(existing_one[0], expr="main", enabled=False)]
        with ctx.mock({"bps": bps}, "rust") as m:
            r = ctx.exe_run(["bp", "set", "main", "--target", "T1", "--confirm", "bp-set"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=0, ok=True)
        check(j.get("already_exists") is True and j.get("created") is False and j.get("sent") is False and j.get("enabled") is False,
              f"已有禁用断点重复 set 不应启用或重发 BS: {compact(j)}", errors)
        check(s["bl_count"] == 1 and not [t for t in s["execs"] if t.startswith(("BS", "BK"))], "bp set 查重命中后不应再发 BS/BK", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("bp_set_duplicate_preserves_disabled", "bp set", c_bp_set_dup)

    def c_bp_set_err(errors):
        with ctx.mock({"bs_error": "*** error 57: illegal address (0x08000001)"}, "rust") as m:
            r = ctx.exe_run(["bp", "set", "0x08000001", "--target", "T1", "--confirm", "bp-set"], m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        bs_cmds = [t for t in s["execs"] if t.startswith("BS ")]
        check(j.get("kind") == "command_error" and j.get("status") == 0 and j.get("sent") is True and bs_cmds == ["BS 0x08000001"],
              f"BS status=0 窗口报错应 command_error/status=0/单次不重发: {compact(j)} execs={s['execs']}", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("bp_set_window_error_status0", "bp set", c_bp_set_err)

    def c_bp_clear_cases(errors):
        bps = [
            {"number": 3, "kind": "exec", "access": None, "address": "0x08001000", "length": None, "expr": "main", "count": 1, "enabled": True},
            {"number": 7, "kind": "access", "access": "WR", "address": "0x20000000", "length": 4, "expr": "0x20000000", "count": 0, "enabled": True},
        ]
        subs = []
        with ctx.mock({"bps": bps}, "rust") as m:
            r1 = ctx.exe_run(["bp", "clear", "0x20000000", "--target", "T1", "--confirm", "bp-clear"], m.port)
            s1 = m.snapshot()
        j1 = check_rjson(r1, errors, rc=0, ok=True)
        bk1 = [t for t in s1["execs"] if t.startswith("BK ")]
        ok_a = j1.get("command") == "BK 7" and j1.get("bp_number") == 7 and j1.get("count") == 1 and bk1 == ["BK 7"] and [b["number"] for b in j1.get("breakpoints", [])] == [3]
        check(ok_a, f"按观察点地址清应解析编号后只发 BK 7 并保留 3: {compact(j1)} BK={bk1}", errors)
        subs.append({"case": "clear_access_by_addr_sends_BK7_keeps_3", "passed": ok_a, "run": run_brief(r1), "wire": s1})

        with ctx.mock({"bps": bps}, "rust") as m:
            r2 = ctx.exe_run(["bp", "clear", "99", "--target", "T1", "--confirm", "bp-clear"], m.port)
            s2 = m.snapshot()
        j2 = check_rjson(r2, errors, rc=1, ok=False)
        bk2 = [t for t in s2["execs"] if t.startswith("BK ")]
        ok_b = j2.get("kind") == "bp_not_found" and j2.get("sent") is False and not bk2
        check(ok_b, f"不存在断点编号应 bp_not_found 且不发 BK: {compact(j2)} execs={s2['execs']}", errors)
        subs.append({"case": "not_found_sends_zero_BK", "passed": ok_b, "run": run_brief(r2), "wire": s2})

        with ctx.mock({"bps": bps, "bk_error": "*** error 72: invalid item number"}, "rust") as m:
            r3 = ctx.exe_run(["bp", "clear", "3", "--target", "T1", "--confirm", "bp-clear"], m.port)
            s3 = m.snapshot()
        j3 = check_rjson(r3, errors, rc=1, ok=False)
        bk3 = [t for t in s3["execs"] if t.startswith("BK ")]
        ok_c = j3.get("status") == 0 and j3.get("sent") is True and bk3 == ["BK 3"] and j3.get("kind") in ("command_error", "bp_verify")
        check(ok_c, f"BK status=0 窗口 error72 应失败且只发一次: {compact(j3)} execs={s3['execs']}", errors)
        subs.append({"case": "BK_window_error_status0_no_retry", "passed": ok_c, "kind": j3.get("kind"), "run": run_brief(r3), "wire": s3})
        return {"subcases": subs, "cleared_by_note": "M6 bp clear 统一解析 Keil 编号后按 BK <number> 清除，故地址入参成功时 cleared_by 也为 number（与旧版 resolve_breakpoint_number 路径一致）"}
    ctx.run_case("bp_clear_exact_preserve_and_errors", "bp clear", c_bp_clear_cases)


def test_high_impact_mock(ctx: Ctx, tmp_dir: Path):
    map_path = make_map_file(tmp_dir / "hi_map")

    def ram_tail(addr: str, val: str, width: str | None) -> list[str]:
        a = ["write", addr, val]
        if width:
            a.append(width)
        return a + ["--target", "T1", "--ram", "0x20000000:0x1000", "--map", str(map_path), "--confirm", "write"]

    def c_write_widths(errors):
        specs = [
            ("default_w", "0x20000000", "0x12345678", None, "w", "78563412", 4),
            ("half_h", "0x20000000", "0x1234", "h", "h", "3412", 2),
            ("byte_b", "0x20000001", "0xAB", "b", "b", "ab", 1),
        ]
        subs = []
        for name, addr_s, val_s, warg, expected_w, expected_hex, nbytes in specs:
            with ctx.mock({}, "rust") as m:
                r = ctx.exe_run(ram_tail(addr_s, val_s, warg), m.port)
                snap = m.snapshot()
                with m.lock:
                    off = int(addr_s, 16) - 0x20000000
                    mem_hex = bytes(m.mem[off:off + nbytes]).hex()
            j = check_rjson(r, errors, rc=0, ok=True)
            ok_one = (j.get("width") == expected_w and j.get("written") == nbytes
                      and j.get("readback_verified") is True and j.get("readback_hex") == expected_hex
                      and mem_hex == expected_hex and count_cmd(snap, 0x200C) == 1)
            check(ok_one, f"write {name} 宽度/回读不符: {compact(j)} mem={mem_hex}", errors)
            check(sum(1 for a, _n in snap["mem_reads"] if a == int(addr_s, 16)) == 1, f"write {name} 应回读一次目标地址", errors)
            subs.append({"case": name, "passed": ok_one, "width": j.get("width"), "readback_hex": j.get("readback_hex"),
                         "writes_0x200C": count_cmd(snap, 0x200C), "duration_ms": r["duration_ms"]})
        return {"subcases": subs}
    ctx.run_case("write_ram_widths_and_readback", "write", c_write_widths)

    def c_write_mismatch(errors):
        with ctx.mock({"write_ignore": True}, "rust") as m:
            r = ctx.exe_run(ram_tail("0x20000000", "0x12345678", "w"), m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        initial_hex = struct.pack("<i", 0x11223344).hex()
        check(j.get("kind") == "readback_mismatch" and j.get("expected_hex") == "78563412" and j.get("actual_hex") == initial_hex,
              f"写后回读不符字段异常: {compact(j)}", errors)
        check(count_cmd(s, 0x200C) == 1 and sum(1 for a, _n in s["mem_reads"] if a == 0x20000000) == 1 and j.get("sent") is True,
              "回读不符不得自动重写", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("write_readback_mismatch_no_rewrite", "write", c_write_mismatch)

    def c_write_periph(errors):
        tail = ["write", "0x40020014", "5", "w", "--target", "T1",
                "--periph-range", "0x40020000:0x400", "--periph-mode", "write-only",
                "--periph-source", "RM0090 GPIOx_ODR", "--confirm", "write"]
        with ctx.mock({}, "rust") as m:
            r = ctx.exe_run(tail, m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=0, ok=True)
        check(j.get("readback") is False and j.get("readback_verified") is False and isinstance(j.get("warning"), str),
              f"write-only 外设须明确 readback=false/warning: {compact(j)}", errors)
        check(count_cmd(s, 0x200C) == 1 and all(a != 0x40020014 for a, _n in s["mem_reads"]),
              "write-only 外设禁止自动回读目标地址", errors)
        return {"rust": run_brief(r), "wire": s}
    ctx.run_case("write_periph_write_only_no_readback", "write", c_write_periph)

    def c_write_timeout(errors):
        with ctx.mock({"drop_cmds": {0x200C}}, "rust") as m:
            r = ctx.exe_run(ram_tail("0x20000000", "0x12345678", "w"), m.port)
            s = m.snapshot()
        j = check_rjson(r, errors, rc=1, ok=False)
        check(j.get("kind") == "timeout" and j.get("sent") is True and j.get("outcome") == "unknown",
              f"0x200C 超时结果应 unknown/sent=true: {compact(j)}", errors)
        check(count_cmd(s, 0x200C) == 1 and all(a != 0x20000000 for a, _n in s["mem_reads"]),
              "写入未确认超时时禁止重发写入或继续回读冒充确认", errors)
        check(4500 <= r["duration_ms"] < 9000 and s["connections"] == 1, "write 超时时长/单连接不符", errors)
        return {"rust": run_brief(r), "wire": s, "elapsed_ms": r["duration_ms"]}
    ctx.run_case("write_timeout_no_replay_no_readback", "write", c_write_timeout)

    def c_eval_cases(errors):
        subs = []
        with ctx.mock({"calc_value_overrides": {"v0 + 1": (5, 1235)}}, "rust") as m:
            r1 = ctx.exe_run(["eval", "v0 + 1", "--target", "T1", "--confirm", "eval"], m.port)
            s1 = m.snapshot()
        j1 = check_rjson(r1, errors, rc=0, ok=True)
        ok_a = j1.get("value") == 1235 and j1.get("value_type") == "unsigned int" and j1.get("status") == 0 and s1["calcs"] == ["v0 + 1"]
        check(ok_a, f"eval 普通求值不符: {compact(j1)} calcs={s1['calcs']}", errors)
        subs.append({"case": "scalar_success_single_0x200A", "passed": ok_a, "run": run_brief(r1), "calcs": s1["calcs"]})

        with ctx.mock({"calc_value_overrides": {"x = 1": (5, 1)}}, "rust") as m:
            r2 = ctx.exe_run(["eval", "x = 1", "--target", "T1", "--confirm", "eval"], m.port)
            s2 = m.snapshot()
        j2 = check_rjson(r2, errors, rc=0, ok=True)
        ok_b = j2.get("value") == 1 and s2["calcs"] == ["x = 1"]
        check(ok_b, "eval 在独立确认后应允许表达式/赋值语法（仅 mock）", errors)
        subs.append({"case": "assignment_syntax_requires_confirm_mock_only", "passed": ok_b, "run": run_brief(r2), "calcs": s2["calcs"]})

        cfg_e = {"calc_value_overrides": {"bad()": (5, 0)},
                 "calc_extra_frames": {"bad()": [cframe("*** error 57: illegal address")]}}
        with ctx.mock(cfg_e, "rust") as m:
            r3 = ctx.exe_run(["eval", "bad()", "--target", "T1", "--confirm", "eval"], m.port)
            s3 = m.snapshot()
        j3 = check_rjson(r3, errors, rc=1, ok=False)
        ok_c = j3.get("kind") == "command_error" and j3.get("status") == 0 and j3.get("sent") is True and s3["calcs"] == ["bad()"]
        check(ok_c, f"eval status=0 伴随窗口报错应 command_error 且不重发: {compact(j3)}", errors)
        subs.append({"case": "window_error_with_status0_no_retry", "passed": ok_c, "run": run_brief(r3), "calcs": s3["calcs"]})
        return {"subcases": subs, "legacy_python_sent": False}
    ctx.run_case("eval_gated_success_error_no_retry", "eval", c_eval_cases)

    def c_cmd_cases(errors):
        subs = []
        with ctx.mock({"cmd_console": ["uwTick = 42"]}, "rust") as m:
            r1 = ctx.exe_run(["cmd", "WS uwTick", "--target", "T1", "--confirm", "cmd"], m.port)
            s1 = m.snapshot()
        j1 = check_rjson(r1, errors, rc=0, ok=True)
        ok_a = j1.get("command") == "WS uwTick" and "uwTick = 42" in (j1.get("console") or []) and s1["execs"] == ["WS uwTick"]
        check(ok_a, f"cmd 成功数组与单次 0x2020 不符: {compact(j1)} execs={s1['execs']}", errors)
        subs.append({"case": "success_json_single_exec", "passed": ok_a, "run": run_brief(r1), "execs": s1["execs"]})

        with ctx.mock({"bk_error": "*** error 72: invalid item number"}, "rust") as m:
            r2 = ctx.exe_run(["cmd", "BK 99", "--target", "T1", "--confirm", "cmd"], m.port)
            s2 = m.snapshot()
        j2 = check_rjson(r2, errors, rc=1, ok=False)
        codes = [x.get("code") for x in (j2.get("errors") or []) if isinstance(x, dict)]
        ok_b = j2.get("kind") == "command_error" and j2.get("status") == 0 and 72 in codes and j2.get("sent") is True and s2["execs"] == ["BK 99"]
        check(ok_b, f"cmd status=0 窗口 error72 应 command_error/code=72/不重发: {compact(j2)}", errors)
        subs.append({"case": "window_error72_status0_single_send", "passed": ok_b, "run": run_brief(r2), "execs": s2["execs"]})

        with ctx.mock({"cmd_console": ["uwTick = 42"]}, "rust") as m:
            r3 = ctx.exe_run(["cmd", "WS uwTick", "--target", "T1", "--confirm", "cmd"], m.port, json_mode=False)
            s3 = m.snapshot()
        check(r3["rc"] == 0 and r3["stderr_bytes"] == b"" and "uwTick = 42" in r3["stdout_text"] and not r3["stdout_text"].lstrip().startswith("{"),
              f"cmd 非json文本输出异常: {r3['stdout_text']!r}", errors)
        check(s3["execs"] == ["WS uwTick"], "cmd 非json不应改变发送次数", errors)
        subs.append({"case": "text_stdout_lines", "rc": r3["rc"], "stdout": r3["stdout_text"]})
        return {"subcases": subs, "legacy_python_sent": False}
    ctx.run_case("cmd_gated_success_error_text", "cmd", c_cmd_cases)


def build_action_summary(ctx: Ctx, rust_block: dict | None) -> tuple[list[dict], bool]:
    rust_passed = bool(rust_block and rust_block.get("required_passed"))
    meta = {}
    for a in ("status", "read", "mem", "regs"):
        legacy_note = "含原 Python 同输入对照" if ctx.legacy_enabled else "本轮未跑原 Python 子进程对照（外部 9 项对照另列）"
        meta[a] = ("实测通过", f"被测 EXE 在随机非 4823 回环 mock 实测成功/失败/运行中策略（{legacy_note}）")
    meta["console"] = ("实测有差异（数组兼容）", "被测 EXE 实测数组形式、零 UVSOCK 请求、0x5020 一致；0x4000 文本并入且标 type=output 的差异已记录")
    meta["bp list"] = ("实测通过", "被测 EXE 实测非空/显式空表/仅回显/静默/不可解析行/BL status6/迟到行；假空表修正为失败")
    for a in ("bp set", "bp clear"):
        meta[a] = ("实测通过（离线 mock）", "被测 EXE 实测确认/--target/0x1017 门禁、单次 BS 或 BK 编号、已有断点保留、窗口报错不重发；真机未测")
    meta["exit"] = ("实测通过（离线 mock）", "被测 EXE 实测确认/--target/0x1017、前置 idle 拒绝、单次 0x2001 与连续 idle 回查；真机未测")
    meta["run"] = ("实测通过（离线 mock）", "被测 EXE 实测门禁、paused 前置拒绝、单次 0x2002 与运行确认；真机未测")
    meta["stop"] = ("实测通过（离线 mock）", "被测 EXE 实测 running->paused 停稳回查、已暂停幂等不重发、响应超时 sent=true/unknown 不重发；真机未测")
    meta["reset"] = ("实测通过（离线 mock）", "被测 EXE 实测普通 reset 不隐式 stop/run、reset --run 单次启动/已运行不重发/立即命中停点/复位失败不 run、0x1017 门禁；真机未测")
    meta["step"] = ("实测通过（离线 mock）", "被测 EXE 实测 4 模式与默认 into/--mode、单次 opcode、status=12 无 PC 变化超时不假成功、控制超时无重发；真机未测")
    meta["enter"] = ("部分实测", "被测 EXE 实测 --confirm/--target、check_enter 下载风险与 verify_open 端口归属在连接前拒绝；在线 0x2000 路径由已运行的 Rust 真实 TCP Wire+注入门禁测试及丢失/超时单测补充；真实 EXE 不经注入门禁的端到端 0x2000 未测（verify_open 要求监听者属对应 UV4 窗口进程，纯 Python mock 无法越过，故 0x1017 异常矩阵黑盒覆盖其余 10 个在线动作）；真机未测")
    meta["launch"] = ("部分实测", "被测 EXE 实测 --confirm、缺工程参数、未知选项等进程前拒绝；启动/窗口/端口归属与 verify_open 判定由已运行的 Rust 纯函数矩阵单测补充；为避免弹窗未在本轮跑完整假 UV4 窗口创建/复用流程，真实 UV4 未测")
    for a in ("build", "flash"):
        extra = "代表性假 UV4 批处理测试（增量编译/成功下载三层字段）已通过 Rust 离线测试补充；" if rust_passed else "假 UV4 批处理补充测试未在本轮外部结果块中确认；"
        meta[a] = ("部分实测", f"被测 EXE 实测 --confirm 门禁与随机非 4823 --port 的 unsupported_endpoint 拒绝（exit 2、零联网、零 UV4 启动）；{extra}（本轮为代表性增量编译/成功假烧录用例，非全量 M4 矩阵）；build/flash 设计要求默认端口参数且不打开 UVSOCK，真实 UV4/真实烧录未测")
    for a in ("write", "eval", "cmd"):
        meta[a] = ("实测通过（离线 mock）", "被测 EXE 实测独立 --confirm/--target/0x1017 门禁（含 status3/4/空值零后续帧）、静态参数边界、单次下发、status=0 窗口/异步报错、超时/回读保护；真机未测")
    meta["doctor"] = ("部分实测", "被测 EXE 实测显式假路径静态缺失 + 指定随机 mock status 分支、参数拒绝、非 json stderr；为避免触碰真实 Keil 文件未测有效 UV4/UVSC64 使整体 ok=true 的分支，Rust 合成 PE 单测补充")
    meta["write"] = (meta["write"][0], meta["write"][1] + "；RAM 宽度/严格回读/外设 write-only 不回读/写入超时禁止重放已实测")

    by_id = {c["id"]: c for c in ctx.cases}
    actions = []
    all_mapped_ok = True
    for name in ACTIONS_21:
        ids = ctx.action_case_map.get(name, [])
        passed_n = sum(1 for cid in ids if by_id.get(cid, {}).get("passed"))
        st, scope = meta[name]
        if not ids:
            st, all_mapped_ok = "未实测", False
        elif passed_n != len(ids):
            st, all_mapped_ok = "未通过（关联用例有失败）", False
        actions.append({
            "action": name, "verification_status": st, "scope_and_limits": scope,
            "cases_total": len(ids), "cases_passed": passed_n, "case_ids": ids,
        })
    return actions, all_mapped_ok


def load_comparison(path_arg: str | None, exe_sha: str) -> tuple[dict | None, bool]:
    if not path_arg:
        return None, True
    p = Path(path_arg).resolve()
    if not p.is_file():
        return {"path": str(p), "passed": False, "error": "对照报告不存在"}, False
    try:
        r = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return {"path": str(p), "passed": False, "error": f"对照报告解析失败: {e}"}, False
    env = r.get("environment", {})
    s = r.get("summary", {})
    sha_report = (env.get("release_exe_sha256") or "").upper()
    cases = r.get("cases", [])
    ok = (s.get("failed") == 0 and s.get("passed") == s.get("expected_total") == 9
          and s.get("integrity_ok") is True and r.get("hashes_unchanged") is True
          and r.get("plan_prefixes_ok") is True and sha_report == exe_sha)
    return {
        "path": str(p), "sha256": sha256_file(p), "passed": ok,
        "reported_exe_sha256": sha_report, "matches_current_exe": sha_report == exe_sha,
        "summary": s,
        "cases": [{"id": c.get("id"), "passed": c.get("passed"),
                   "legacy_exit_code": (c.get("legacy") or {}).get("exit_code"),
                   "rust_exit_code": (c.get("rust") or {}).get("exit_code"),
                   "mock_endpoint": c.get("mock_endpoint")} for c in cases],
    }, ok


def load_rust_results(path_arg: str | None) -> tuple[dict | None, bool]:
    if not path_arg:
        return None, True
    p = Path(path_arg).resolve()
    if not p.is_file():
        return {"passed": False, "error": f"Rust 结果文件不存在: {p}"}, False
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return {"passed": False, "error": f"Rust 结果文件解析失败: {e}"}, False
    items = raw.get("results", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        return {"passed": False, "error": "Rust 结果为空或非数组"}, False
    required = [x for x in items if x.get("required", True)]
    passed = bool(required) and all(x.get("passed") is True and x.get("rc") == 0 for x in required)
    return {
        "source_file": str(p), "source_sha256": sha256_file(p), "required_passed": passed,
        "required_total": len(required),
        "required_passed_count": sum(1 for x in required if x.get("passed") and x.get("rc") == 0),
        "results": compact(items, 400),
    }, passed


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="M6 CLI/JSON 黑盒验收（仅随机非 4823 回环 mock）")
    ap.add_argument("--exe", default=str(ROOT / "dist" / "keildbg-rs.exe"),
                    help="被测 keildbg-rs.exe 路径；相对路径按当前工作目录解析（默认项目 dist/keildbg-rs.exe）")
    ap.add_argument("--report", default=str(ROOT / "evidence" / "cli.json"),
                    help="结果 JSON 输出路径；相对路径按当前工作目录解析（默认项目 evidence/cli.json）")
    ap.add_argument("--expect-version", default="0.4.1",
                    help="期望 EXE 版本（默认 0.4.1）；传空字符串 --expect-version \"\" 可关闭精确版本限制")
    ap.add_argument("--skip-legacy", action="store_true",
                    help="完全不调用原 Python CLI（解压包/无原协议环境补测时使用）")
    ap.add_argument("--legacy-cli", default=os.environ.get("KEILDBG_LEGACY_CLI", ""))
    ap.add_argument("--legacy-mdkdebug", default=os.environ.get("KEILDBG_MDKDEBUG_DIR", ""))
    ap.add_argument("--python-exe", default=None, help="原 Python 解释器路径（默认 KEILDBG_PY、原 venv 或当前 Python）")
    ap.add_argument("--comparison-report", default=None,
                    help="可选：兼容性对照 JSON 报告；传入时要求通过且 EXE SHA 与本 EXE 一致")
    ap.add_argument("--rust-results", default=None, help="可选：外部 Rust 测试汇总 JSON（含 results 数组）")
    ap.add_argument("--temp-dir", default=None, help="本次测试临时根目录的父目录（默认系统临时目录）")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    exe_path = Path(args.exe).expanduser().resolve()
    report_path = Path(args.report).expanduser().resolve()
    p_lower = str(exe_path).lower()
    if (not exe_path.is_file() or exe_path.suffix.lower() != ".exe" or exe_path.name.lower() == "uv4.exe"
            or "keil_v5" in p_lower or "\\keil\\" in p_lower):
        print(f"安全/路径拒绝：被测 EXE 无效或指向 Keil UV4: {exe_path}", file=sys.stderr)
        return 2
    if args.temp_dir:
        Path(args.temp_dir).expanduser().resolve().mkdir(parents=True, exist_ok=True)

    started = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    sha_before = sha256_file(exe_path)
    size_bytes = exe_path.stat().st_size
    overall_error = None

    with tempfile.TemporaryDirectory(prefix="m6_cli_", dir=args.temp_dir, ignore_cleanup_errors=True) as td:
        ctx = Ctx(args, exe_path, Path(td))
        pre = ctx.run_argv([str(exe_path), "--json", "--version"], 10.0, "preflight_version")
        pre_j = pre.get("json") if isinstance(pre.get("json"), dict) else {}
        version = pre_j.get("version")
        binary = {
            "name": exe_path.name, "path": str(exe_path), "size_bytes": size_bytes,
            "sha256_before": sha_before, "version": version,
            "expected_version": args.expect_version or None,
            "preflight_version": run_brief(pre),
        }
        pre_ok = (pre["rc"] == 0 and pre["json_error"] is None and pre_j.get("ok") is True and isinstance(version, str)
                  and (not args.expect_version or version == args.expect_version))
        binary["preflight_ok"] = pre_ok
        if pre_ok:
            groups = [
                ("帮助/全局参数/端点", lambda: test_identity_globals(ctx)),
                ("确认/target/静态门禁", lambda: test_gates(ctx, Path(td))),
                ("只读对照/故障语义/bp list/doctor", lambda: test_readonly_and_doctor(ctx, Path(td))),
                ("0x1017 状态3/4/空值矩阵", lambda: test_target_1017_matrix(ctx, Path(td))),
                ("调试控制/bp set/clear", lambda: test_control_and_bp(ctx, Path(td))),
                ("write/eval/cmd mock", lambda: test_high_impact_mock(ctx, Path(td))),
            ]
            for title, fn in groups:
                print(f"[m6_cli] 运行 {title} ...", file=sys.stderr, flush=True)
                try:
                    fn()
                except Exception as e:  # noqa: BLE001
                    ctx.cases.append({"id": f"group_exception_{title}", "action": None, "passed": False,
                                      "duration_ms": 0, "errors": [f"{type(e).__name__}: {e}"],
                                      "evidence": {"traceback": traceback.format_exc()[-2500:]}})
        else:
            overall_error = f"EXE 版本/预检不符：期望 {args.expect_version or '(不限)'}，实得 {version}，已停止后续用例"

        sha_after = sha256_file(exe_path)
        binary["sha256_after"] = sha_after
        binary["sha256_unchanged_during_run"] = (sha_before == sha_after)

        legacy_after = ctx._legacy_file_state()
        legacy_integrity = {
            "enabled": ctx.legacy_enabled, "skip_reason": ctx.legacy_skip_reason,
            "legacy_process_runs": ctx.legacy_invocations,
            "sha256_before": ctx.legacy_files_before["sha256"], "sha256_after": legacy_after["sha256"],
            "source_files_unchanged": ctx.legacy_files_before["sha256"] == legacy_after["sha256"],
            "pyc_set_unchanged": ctx.legacy_files_before["pyc_set"] == legacy_after["pyc_set"],
        }

    legacy_mocks = [m for m in ctx.mock_audits if m["role"] == "legacy"]
    all_mocks_bad_frames = sum(len(m["bad_frames"]) for m in ctx.mock_audits)
    time_info_frames = sum(m["time_info_0x200D_count"] for m in ctx.mock_audits)
    bk_star_execs = sum(1 for m in ctx.mock_audits for t in m["execs"] if t.strip().startswith("BK") and "*" in t)
    legacy_forbidden = sum(len(m["forbidden_requests"]) for m in legacy_mocks)
    safety = {
        "mock_instances_total": len(ctx.mock_audits),
        "mock_instances_all_loopback_non_4823": all(m["host"] == HOST and m["port_non_4823"] for m in ctx.mock_audits),
        "bad_uvsock_frames_total": all_mocks_bad_frames,
        "time_control_0x200D_frames_total": time_info_frames,
        "bk_star_commands_total": bk_star_execs,
        "legacy_mock_instances": len(legacy_mocks),
        "legacy_mock_side_effect_or_nonBL_requests": legacy_forbidden,
        "exe_child_path_values": sorted(ctx.exe_child_paths),
        "exe_child_path_is_windows_system32_wbem_only": ctx.exe_child_paths == {Ctx._clean_windows_path()},
        "exe_child_forbidden_env_keys": sorted(ctx.exe_env_forbidden_keys),
    }
    safety["ok"] = (
        safety["mock_instances_all_loopback_non_4823"] and all_mocks_bad_frames == 0
        and time_info_frames == 0 and bk_star_execs == 0 and legacy_forbidden == 0
        and safety["exe_child_path_is_windows_system32_wbem_only"] and not ctx.exe_env_forbidden_keys
    )
    legacy_ok = (legacy_integrity["source_files_unchanged"] and legacy_integrity["pyc_set_unchanged"]
                 and legacy_forbidden == 0)

    comp_block, comp_ok = load_comparison(args.comparison_report, sha_before)
    rust_block, rust_ok = load_rust_results(args.rust_results)
    actions, actions_mapped_ok = build_action_summary(ctx, rust_block)

    cases_passed = sum(1 for c in ctx.cases if c["passed"])
    cases_total = len(ctx.cases)
    overall_ok = bool(
        pre_ok and not overall_error and cases_total > 0 and cases_passed == cases_total
        and binary["sha256_unchanged_during_run"] and safety["ok"] and legacy_ok
        and comp_ok and rust_ok and actions_mapped_ok
    )
    summary = {
        "overall_ok": overall_ok, "cases_total": cases_total, "cases_passed": cases_passed,
        "cases_failed": cases_total - cases_passed, "actions_total": len(actions),
        "actions_with_cases": sum(1 for a in actions if a["cases_total"] > 0),
        "actions_by_verification_status": {},
        "advisories_count": len(ctx.advisories),
        "overall_error": overall_error,
    }
    for a in actions:
        key = a["verification_status"]
        summary["actions_by_verification_status"][key] = summary["actions_by_verification_status"].get(key, 0) + 1

    report = {
        "schema_version": "m6-cli-v1", "suite": "M6 CLI/JSON 黑盒验收",
        "started_at": started, "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "overall_ok": overall_ok, "summary": summary, "binary": binary, "safety": safety,
        "legacy_integrity_and_boundary": legacy_integrity,
        "external_comparison_9": comp_block, "external_rust_tests": rust_block,
        "actions": actions, "advisories": ctx.advisories, "cases": ctx.cases,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = report_path.with_name(report_path.name + ".tmp")
    tmp_out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_out, report_path)

    print(f"M6 CLI 黑盒: overall_ok={overall_ok} | 用例通过 {cases_passed}/{cases_total} | 动作覆盖 {len(actions)}/21 | "
          f"EXE {binary['version']} SHA256={sha_before}")
    print(f"安全审计: 全随机非4823={safety['mock_instances_all_loopback_non_4823']} | 0x200D={time_info_frames} | "
          f"BK*={bk_star_execs} | 原Python副作用请求={legacy_forbidden} | 原文件哈希未变={legacy_integrity['source_files_unchanged']}")
    print(f"报告: {report_path}")
    for c in ctx.cases:
        if not c["passed"]:
            print(f"  [FAIL] {c['id']}: {c['errors'][:2]}", file=sys.stderr)
    if overall_error:
        print(f"  [ERROR] {overall_error}", file=sys.stderr)
    return 0 if overall_ok else 1


class Sentinel:
    """非 4823 回环监听哨兵：统计连接，证明提前拒绝零联网。"""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((HOST, 0))
        self.port = int(self.sock.getsockname()[1])
        assert self.port != FORBIDDEN_PORT
        self.sock.listen(16)
        self.sock.settimeout(0.05)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.count = 0
        self.conns = []
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.stop_event.set()
        self.sock.close()
        self.thread.join(timeout=2.0)
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.count += 1
                self.conns.append(c)

    def snapshot_count(self) -> int:
        with self.lock:
            return self.count


if __name__ == "__main__":
    sys.exit(main())
