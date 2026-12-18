"""Tests for the local Zhuque web HTTP server (no browser needed)."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from zhuque import server


class FakeDriver:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, op, payload=None, *, timeout=300.0, on_event=None):
        self.calls.append((op, payload))
        if not self.responses:
            return {"event": "result", "data": {}}
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _sample_raw():
    return {
        "confidence": 0.9,
        "labels_ratio": {"0": 0.2, "1": 0.5, "2": 0.3},
        "segment_labels": [
            {"order": 1, "label": 2, "conf": 0.91, "position": [0, 10], "text": "aaa"},
            {"order": 2, "label": 0, "conf": 0.1, "position": [10, 20], "text": "bbb"},
        ],
    }


class FormatReportTest(unittest.TestCase):
    def test_format_report(self):
        out = server.Detector._format_report(_sample_raw(), 1234)
        self.assertTrue(out["ok"])
        self.assertEqual(out["ai_rate"], 80.0)
        self.assertEqual(out["labels_percent"], {"human": 20.0, "ai": 50.0, "suspect": 30.0})
        self.assertEqual(len(out["segments"]), 2)
        self.assertEqual(out["worst_segments"][0]["conf"], 0.91)
        self.assertEqual(out["worst_segments"][0]["text"], "aaa")
        self.assertEqual(out["elapsed_ms"], 1234)


class DetectorTest(unittest.TestCase):
    def test_success_resets_failures(self):
        driver = FakeDriver([{"event": "result", "data": _sample_raw()}])
        det = server.Detector(driver, interval=0)
        det.failures_consecutive = 3
        out = det.detect("x" * 400)
        self.assertTrue(out["ok"])
        self.assertEqual(det.failures_consecutive, 0)
        self.assertEqual(det.total_success, 1)

    def test_circuit_breaker_after_five_failures(self):
        driver = FakeDriver([server.DriverError("evil_level", "evil")] * 5)
        det = server.Detector(driver, interval=0, max_failures=5)
        for _ in range(5):
            out = det.detect("x" * 400)
            self.assertFalse(out["ok"])
        self.assertEqual(det.failures_consecutive, 5)
        out = det.detect("x" * 400)
        self.assertEqual(out["error"], "circuit_open")
        self.assertIn("连续失败", out["message"])
        # breaker reset after tripping; next call gets to try again
        self.assertEqual(det.failures_consecutive, 0)

    def test_limited_retries_once_with_new_fp(self):
        driver = FakeDriver([
            server.DriverError("limited", "limited"),
            {"event": "result", "data": _sample_raw()},
        ])
        det = server.Detector(driver, interval=0)
        out = det.detect("x" * 400)
        self.assertTrue(out["ok"])
        self.assertEqual(len(driver.calls), 2)

    def test_limited_twice_is_failure(self):
        driver = FakeDriver([
            server.DriverError("limited", "limited"),
            server.DriverError("limited", "limited"),
        ])
        det = server.Detector(driver, interval=0)
        out = det.detect("x" * 400)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "limited")
        self.assertEqual(det.failures_consecutive, 1)

    def test_evil_level_not_retried(self):
        driver = FakeDriver([server.DriverError("evil_level", "风控", {"evil_level": 100})])
        det = server.Detector(driver, interval=0)
        out = det.detect("x" * 400)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "evil_level")
        self.assertEqual(out["evil_level"], 100)
        self.assertEqual(len(driver.calls), 1)


class HttpTest(unittest.TestCase):
    def setUp(self):
        class FakeDet:
            def stats(self):
                return {"total_requests": 1}
            def detect(self, text):
                return {"ok": True, "ai_rate": 0.0, "len": len(text)}
        self.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(FakeDet()))
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def call(self, path, data=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_health(self):
        status, body = self.call("/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_detect_validation(self):
        self.assertEqual(self.call("/detect", {"text": ""})[0], 400)
        self.assertEqual(self.call("/detect", {"text": "太短"})[1]["error"], "text_too_short")
        self.assertEqual(self.call("/detect", {"text": "测" * 400})[0], 200)

    def test_unknown_path(self):
        self.assertEqual(self.call("/nope")[0], 404)

    def test_free_port_is_five_digits(self):
        p = server.find_free_port()
        self.assertTrue(10000 <= p <= 65535)


if __name__ == "__main__":
    unittest.main()
