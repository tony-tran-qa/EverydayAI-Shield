"""Start one local MCP server, ask it for its list of tools, and end it. No tool is ever used.

It speaks the way with a greeting (protocol 2025-11-25 and earlier) and, when the server refuses that, the way without one (2026-07-28).
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import signal
import subprocess
import threading
import time

from process_utils import popen_hidden, run_hidden

GREETING = "2025-06-18"
MODERN = "2026-07-28"
ME = {"name": "EverydayAI-Shield", "version": "1"}
TIME_LIMIT = 60                                # a first start with npx or uvx may download the server
MAX_LINE = 20 * 1024 * 1024
MAX_TOOLS, MAX_PAGES = 2000, 50


class AskError(Exception):
    """The server gave no list; the text is for the owner."""


class _Talk:
    def __init__(self, process, deadline):
        self.process, self.deadline, self._id, self._in = process, deadline, 0, queue.Queue()
        self.reader = threading.Thread(target=self._listen, daemon=True)
        self.reader.start()

    def _listen(self):
        try:
            while line := self.process.stdout.readline(MAX_LINE + 1):
                if len(line) > MAX_LINE:
                    break
                self._in.put(line)
        except (OSError, ValueError):
            pass
        self._in.put(None)

    def send(self, message):
        try:
            self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self.process.stdin.flush()
        except (OSError, ValueError):
            raise AskError("it ended before it answered") from None

    def request(self, method, params):
        """The result, or AskError. An error answer raises Refused."""
        self._id += 1
        self.send({"id": self._id, "method": method, "params": params})
        while True:
            try:
                line = self._in.get(timeout=max(0.01, self.deadline - time.monotonic()))
            except queue.Empty:
                raise AskError(f"no answer within {TIME_LIMIT} seconds") from None
            if line is None:
                raise AskError("it ended before it answered")
            try:
                got = json.loads(line)
            except ValueError:
                continue                       # some servers write other text here as well
            if not isinstance(got, dict):
                continue
            if "method" in got and "id" in got:                    # a question from the server: it gets nothing
                self.send({"id": got["id"], **({"result": {}} if got["method"] == "ping" else {"result": {"roots": []}} if got["method"] == "roots/list" else
                                               {"error": {"code": -32601, "message": "not supported"}})})
            elif got.get("id") == self._id:
                if isinstance(got.get("result"), dict):
                    return got["result"]
                raise Refused("it answered with an error")


class Refused(AskError):
    pass


def _group(process):
    """Windows: put the server in a job, so everything it starts can be ended together. None when Windows does not allow it."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype, k.CreateJobObjectW.argtypes = wintypes.HANDLE, [ctypes.c_void_p, wintypes.LPCWSTR]
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.AssignProcessToJobObject.argtypes, k.CloseHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE], [wintypes.HANDLE]
    job, limits = k.CreateJobObjectW(None, None), Extended()
    limits.Basic.LimitFlags = 0x2000                                       # end all of them when the job is closed
    if not job:
        return None
    if k.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) and k.AssignProcessToJobObject(job, int(process._handle)):
        return lambda: k.CloseHandle(job)
    k.CloseHandle(job)
    return None


def _end(process, end_group, reader):
    """End the server and what it started."""
    try:
        process.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        process.wait(2)                        # the polite way: a server ends when its input is closed
    except subprocess.TimeoutExpired:
        pass
    if os.name == "nt":
        if process.poll() is None:               # also what it started before it was in the job
            try:
                run_hidden(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, timeout=20)
            except (OSError, subprocess.SubprocessError):
                pass
        if end_group:
            end_group()                          # and what stayed behind after the server ended by itself
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        pass
    reader.join(2)
    if not reader.is_alive():                  # closing it while the other thread reads would wait for whoever still holds it
        process.stdout.close()


def ask(server, limit=TIME_LIMIT) -> list:
    """The server's tools as it gives them. Raises AskError."""
    if server.problem:
        raise AskError(server.problem)
    env = {**os.environ, **server.env}
    program = shutil.which(server.command, path=env.get("PATH"))
    if not program:
        raise AskError("its program was not found")
    try:
        process = popen_hidden([program, *server.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                               cwd=server.cwd if server.cwd and os.path.isdir(server.cwd) else None, start_new_session=os.name != "nt")
    except (OSError, ValueError) as exc:
        raise AskError(f"it could not be started ({type(exc).__name__})") from None
    end_group, talk, meta = _group(process), _Talk(process, time.monotonic() + limit), {}
    try:
        try:
            talk.request("initialize", {"protocolVersion": GREETING, "capabilities": {}, "clientInfo": ME})
            talk.send({"method": "notifications/initialized"})
        except Refused:
            meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": ME, "io.modelcontextprotocol/clientCapabilities": {}}}
        tools, cursor = [], None
        for _page in range(MAX_PAGES):
            got = talk.request("tools/list", {**meta, **({"cursor": cursor} if cursor else {})})
            if not isinstance(got.get("tools"), list):
                raise AskError("its answer holds no list of tools")
            tools += got["tools"]
            cursor = got.get("nextCursor")
            if len(tools) > MAX_TOOLS:
                break
            if not cursor:
                return tools
        raise AskError("its list does not end")
    finally:
        _end(process, end_group, talk.reader)
