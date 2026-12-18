"""Local HTTP server for Zhuque web detection.

POST /detect  {"text": "..."}  -> blocks until the browser page returns a result.
GET  /health                   -> service + browser state.
GET  /stats                    -> request counters.

The browser work is done by driver.mjs (Patchright + real Chrome).  The server
keeps one browser window, serializes requests, waits 5s between them, rotates
the fingerprint every 4 requests or on "limited", lets the user solve captchas
manually (window is brought to front), returns evil_level errors immediately,
and opens a circuit breaker after 5 consecutive failures.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROTATE_AFTER = 4
MIN_INTERVAL = 5.0
MAX_CONSECUTIVE_FAILURES = 5
CAPTCHA_TIMEOUT_MS = 60000
MIN_TEXT_CHARS = 350
DEFAULT_PORT = 0  # 0 = pick a free 5-digit port


def _node_env() -> dict[str, str]:
    env = os.environ.copy()
    # allow overriding the profile directory / headless mode
    env.setdefault("ZHUQUE_PROFILE", str(Path.home() / ".zhuque" / "browser-profile"))
    return env


class DriverError(Exception):
    def __init__(self, error: str, message: str = "", extra: dict[str, Any] | None = None):
        super().__init__(message or error)
        self.error = error
        self.message = message
        self.extra = extra or {}


class BrowserDriver:
    """Manages the node driver process and correlates request/response by id."""

    def __init__(self, driver_path: Path | None = None):
        self.driver_path = driver_path or Path(__file__).with_name("driver.mjs")
        self.proc: subprocess.Popen[str] | None = None
        self.lock = threading.Lock()
        self.next_id = 0
        self.pending: dict[int, dict[str, Any]] = {}

    def _start(self) -> None:
        if self.proc and self.proc.poll() is None:
            return
        node = os.environ.get("ZHUQUE_NODE", "node")
        self.proc = subprocess.Popen(
            [node, str(self.driver_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", bufsize=1, env=_node_env(),
        )
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            rid = msg.get("id")
            slot = self.pending.get(rid)
            if not slot:
                continue
            event = msg.get("event")
            if event == "captcha":
                slot["events"].append(msg)
                if slot.get("on_event"):
                    slot["on_event"](msg)
            elif event in ("result", "error"):
                slot["final"] = msg
                slot["done"].set()
            elif event in ("rotated", "progress"):
                slot["events"].append(msg)

    def _read_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        for line in self.proc.stderr:
            sys.stderr.write("[driver] " + line)

    def request(self, op: str, payload: dict[str, Any] | None = None, *, timeout: float = 300.0,
                on_event=None) -> dict[str, Any]:
        with self.lock:
            self._start()
            assert self.proc and self.proc.stdin
            self.next_id += 1
            rid = self.next_id
            slot = {"done": threading.Event(), "final": None, "events": [], "on_event": on_event}
            self.pending[rid] = slot
            msg = {"id": rid, "op": op, **(payload or {})}
            self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
            self.proc.stdin.flush()
            if not slot["done"].wait(timeout):
                self.pending.pop(rid, None)
                raise DriverError("driver_timeout", f"driver did not answer within {timeout}s")
            self.pending.pop(rid, None)
            final = slot["final"] or {}
            if final.get("event") == "error":
                raise DriverError(final.get("error") or "driver_error", final.get("message") or "", final)
            return final

    def stop(self) -> None:
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.stdin.write(json.dumps({"id": 0, "op": "quit"}) + "\n")
                self.proc.stdin.flush()
                self.proc.wait(timeout=5)
        except Exception:
            try:
                if self.proc:
                    self.proc.kill()
            except Exception:
                pass


class Detector:
    def __init__(self, driver: BrowserDriver, *, captcha_timeout_ms: int = CAPTCHA_TIMEOUT_MS,
                 interval: float = MIN_INTERVAL, max_failures: int = MAX_CONSECUTIVE_FAILURES):
        self.driver = driver
        self.captcha_timeout_ms = captcha_timeout_ms
        self.interval = interval
        self.max_failures = max_failures
        self.lock = threading.Lock()
        self.last_request_at = 0.0
        self.successes = 0
        self.failures_consecutive = 0
        self.total_requests = 0
        self.total_success = 0
        self.total_failed = 0
        self.last_error: str | None = None

    def stats(self) -> dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "total_success": self.total_success,
            "total_failed": self.total_failed,
            "consecutive_failures": self.failures_consecutive,
            "last_error": self.last_error,
        }

    def detect(self, text: str) -> dict[str, Any]:
        with self.lock:
            self.total_requests += 1
            if self.failures_consecutive >= self.max_failures:
                self.failures_consecutive = 0
                self.total_failed += 1
                self.last_error = "circuit_open"
                return {
                    "ok": False, "error": "circuit_open",
                    "message": f"连续失败 {self.max_failures} 次，已停止本次检测；请检查网络/验证码后重试",
                    "consecutive_failures": self.max_failures,
                }
            wait = self.interval - (time.monotonic() - self.last_request_at)
            if wait > 0:
                time.sleep(wait)
            try:
                result = self._detect_once(text)
                self.successes += 1
                self.failures_consecutive = 0
                self.total_success += 1
                return result
            except DriverError as exc:
                self.failures_consecutive += 1
                self.total_failed += 1
                self.last_error = exc.error
                out: dict[str, Any] = {"ok": False, "error": exc.error, "message": exc.message or exc.error}
                if exc.extra.get("evil_level") is not None:
                    out["evil_level"] = exc.extra.get("evil_level")
                out["consecutive_failures"] = self.failures_consecutive
                if self.failures_consecutive >= self.max_failures:
                    out["message"] = (out.get("message") or "") + f"（已连续失败 {self.failures_consecutive} 次）"
                return out
            finally:
                self.last_request_at = time.monotonic()

    def _detect_once(self, text: str) -> dict[str, Any]:
        for attempt in range(2):
            try:
                final = self.driver.request(
                    "detect",
                    {"text": text, "captcha_timeout_ms": self.captcha_timeout_ms},
                    timeout=self.captcha_timeout_ms / 1000.0 + 200.0,
                )
                return self._format_report(final.get("data") or {}, final.get("elapsed_ms"))
            except DriverError as exc:
                if exc.error == "limited" and attempt == 0:
                    # driver already rotated the fingerprint; retry once with the new one
                    continue
                raise
        raise DriverError("limited", "limited")

    @staticmethod
    def _format_report(data: dict[str, Any], elapsed_ms: int | None = None) -> dict[str, Any]:
        ratio = data.get("labels_ratio") or {}
        try:
            human = float(ratio.get("0", 0) or 0)
            ai = float(ratio.get("1", 0) or 0)
            suspect = float(ratio.get("2", 0) or 0)
        except (TypeError, ValueError):
            human = ai = suspect = 0.0
        segments = []
        for i, seg in enumerate(data.get("segment_labels") or []):
            item = {
                "index": seg.get("order", i + 1),
                "label": seg.get("label"),
                "conf": seg.get("conf"),
                "position": seg.get("position"),
                "text": seg.get("text", ""),
            }
            segments.append(item)
        worst = sorted(segments, key=lambda s: float(s.get("conf") or 0), reverse=True)
        out = {
            "ok": True,
            "ai_rate": round((ai + suspect) * 100.0, 2),
            "confidence": data.get("confidence"),
            "labels_ratio": {"0": human, "1": ai, "2": suspect},
            "labels_percent": {
                "human": round(human * 100.0, 2),
                "ai": round(ai * 100.0, 2),
                "suspect": round(suspect * 100.0, 2),
            },
            "segments": segments,
            "worst_segments": worst,
            "raw": data,
        }
        if elapsed_ms is not None:
            out["elapsed_ms"] = elapsed_ms
        return out


def find_free_port() -> int:
    """Pick a free 5-digit TCP port on 127.0.0.1."""
    for _ in range(200):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        finally:
            s.close()
        if 10000 <= port <= 65535:
            return port
    raise RuntimeError("no free 5-digit port found")


def make_handler(detector: Detector):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ZhuqueWeb/0.2"

        def _send_json(self, status: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"ok": True, "service": "zhuque-web", **detector.stats()})
            elif self.path == "/stats":
                self._send_json(200, detector.stats())
            else:
                self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/detect":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return
            text = payload.get("text")
            if not isinstance(text, str) or not text.strip():
                self._send_json(400, {"ok": False, "error": "empty_text", "message": "text must be a non-empty string"})
                return
            if len(text.strip()) < MIN_TEXT_CHARS:
                self._send_json(400, {"ok": False, "error": "text_too_short",
                                      "message": f"朱雀网页端要求文本不少于 {MIN_TEXT_CHARS} 字"})
                return
            result = detector.detect(text)
            self._send_json(200 if result.get("ok") else 502, result)

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write("[zhuque-web] " + (fmt % args) + "\n")

    return Handler


def serve(port: int = DEFAULT_PORT, *, host: str = "127.0.0.1") -> None:
    driver = BrowserDriver()
    detector = Detector(driver)
    if not port:
        port = find_free_port()
    httpd = ThreadingHTTPServer((host, port), make_handler(detector))
    print(json.dumps({"ok": True, "service": "zhuque-web", "url": f"http://{host}:{port}",
                      "endpoints": ["POST /detect", "GET /health", "GET /stats"]}, ensure_ascii=False), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        driver.stop()


if __name__ == "__main__":
    p = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PORT
    serve(p)
