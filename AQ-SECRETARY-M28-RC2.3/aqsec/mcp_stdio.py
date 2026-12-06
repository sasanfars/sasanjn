"""Minimal MCP client over stdio (JSON-RPC 2.0, newline-delimited).

Used to drive Microsoft Playwright MCP (`@playwright/mcp`) as a child process.
stdio only: no TCP port is opened, so no browser-debugging or MCP port is
ever published. Stdlib only.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time

PROTOCOL_VERSION = "2025-06-18"


class MCPError(Exception):
    pass


class MCPStdioClient:
    def __init__(self, argv: list[str], env: dict | None = None, cwd: str | None = None,
                 timeout: float = 60.0, stderr_path: str | None = None):
        self.argv = list(argv)
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self.stderr_path = stderr_path
        self.proc: subprocess.Popen | None = None
        self._next = 0
        self._pending: dict[int, queue.Queue] = {}
        self._lock = threading.Lock()
        self.server_info: dict = {}
        self.notifications: list[dict] = []
        self._err = None

    # -- lifecycle -------------------------------------------------------------
    def start(self) -> dict:
        err = open(self.stderr_path, "ab") if self.stderr_path else subprocess.DEVNULL
        self._err = err if self.stderr_path else None
        flags = 0
        if os.name == "nt":
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                     env=self.env, cwd=self.cwd, creationflags=flags,
                                     start_new_session=(os.name != "nt"))
        threading.Thread(target=self._reader, daemon=True).start()
        res = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                          "clientInfo": {"name": "aq-secretary", "version": "0.29"}})
        self.server_info = res.get("serverInfo", {})
        self.notify("notifications/initialized", {})
        return res

    def alive(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)

    def close(self, grace: float = 3.0) -> None:
        p, self.proc = self.proc, None
        if not p:
            return
        try:
            if p.stdin:
                p.stdin.close()
        except OSError:
            pass
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            self.kill(p)
            return
        if os.name != "nt":  # the MCP server exited; make sure no browser child outlives it
            try:
                import signal
                os.killpg(p.pid, signal.SIGTERM)
            except Exception:
                pass
        self._cleanup(p)

    def _cleanup(self, p: subprocess.Popen) -> None:
        for f in (p.stdin, p.stdout):
            try:
                if f:
                    f.close()
            except Exception:
                pass
        if self._err:
            try:
                self._err.close()
            except Exception:
                pass
            self._err = None

    def kill(self, p: subprocess.Popen | None = None) -> None:
        """Emergency stop: terminate the whole process tree (browser included)."""
        p = p or self.proc
        if not p:
            return
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, timeout=15)
            else:
                import signal
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
        try:
            p.wait(timeout=5)
        except Exception:
            pass
        if p is self.proc:
            self.proc = None
        self._cleanup(p)
        for q in list(self._pending.values()):
            q.put({"error": {"message": "process killed"}})

    # -- JSON-RPC ----------------------------------------------------------------
    def _send(self, msg: dict) -> None:
        if not self.alive():
            raise MCPError("MCP server not running")
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict, timeout: float | None = None) -> dict:
        with self._lock:
            self._next += 1
            rid = self._next
            q: queue.Queue = queue.Queue()
            self._pending[rid] = q
        try:
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            try:
                msg = q.get(timeout=timeout or self.timeout)
            except queue.Empty:
                raise MCPError(f"timeout waiting for {method}") from None
        finally:
            self._pending.pop(rid, None)
        if "error" in msg:
            raise MCPError(str(msg["error"].get("message", "error"))[:300])
        return msg.get("result", {})

    def _reader(self) -> None:
        p = self.proc
        try:
            for line in p.stdout:
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    q = self._pending.get(msg["id"])
                    if q:
                        q.put(msg)
                elif "id" in msg and "method" in msg:
                    # Server -> client request. We expose no capabilities (no roots, no sampling).
                    result = {"roots": []} if msg["method"] == "roots/list" else None
                    reply = {"jsonrpc": "2.0", "id": msg["id"]}
                    if result is not None or msg["method"] == "ping":
                        reply["result"] = result or {}
                    else:
                        reply["error"] = {"code": -32601, "message": "method not supported by client"}
                    try:
                        self._send(reply)
                    except Exception:
                        pass
                else:
                    self.notifications.append({"at": time.time(), "method": msg.get("method")})
                    del self.notifications[:-50]
        except Exception:
            pass
        finally:
            for q in list(self._pending.values()):
                q.put({"error": {"message": "MCP server exited"}})

    # -- MCP helpers ---------------------------------------------------------------
    def list_tools(self) -> list[dict]:
        return self.request("tools/list", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict, timeout: float | None = None) -> dict:
        res = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        text = "\n".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        return {"is_error": bool(res.get("isError")), "text": text,
                "images": [c for c in res.get("content", []) if c.get("type") == "image"]}
