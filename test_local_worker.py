"""Unit test for tools/local_worker.py with mocked HTTP responses (H-01..H-05)."""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from tools.local_worker import (
    LocalWorkerError,
    audit_file_chunks,
    detect_local_endpoint,
    query_local_worker,
    validate_loopback_url,
)


class _FakeHttpResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestLocalWorker(unittest.TestCase):
    def test_01_local_worker_discovery_chunking_h01_h05_and_mocked_http(self) -> None:
        def fake_urlopen(req, timeout=0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/api/tags"):
                return _FakeHttpResponse({"models": [{"name": "llama3:8b"}, {"name": "qwen2.5:7b"}]})
            if url.endswith("/api/generate"):
                body = json.loads(req.data.decode("utf-8"))
                self.assertIn("H-01..H-05", body["system"])
                self.assertEqual(body["model"], "qwen2.5:7b")
                return _FakeHttpResponse({"response": "OK_ASCII\u2014cleaned\r\n"})
            raise urllib.error.URLError("connection refused")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ep = detect_local_endpoint()
            self.assertIsNotNone(ep)
            assert ep is not None
            self.assertEqual(ep["kind"], "ollama")
            self.assertEqual(ep["model"], "qwen2.5:7b")

            res = query_local_worker("Audit policy", endpoint=ep)
            self.assertEqual(res["status"], "OK")
            self.assertEqual(res["response"], "OK_ASCIIcleaned\n")
            self.assertEqual(res["dropped_non_ascii"], 1)

            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                doc = root / "sample.md"
                doc.write_text("alpha " * 40, encoding="ascii")
                rep = audit_file_chunks("sample.md", "Check claims", repo_root=root, max_chunk_bytes=80, endpoint=ep)
                self.assertEqual(rep["status"], "OK")
                self.assertEqual(rep["consumed_chunks"], rep["total_chunks"])
                self.assertGreaterEqual(rep["total_chunks"], 3)

                with self.assertRaises(LocalWorkerError) as esc:
                    audit_file_chunks("../outside.md", "Check", repo_root=root, endpoint=ep)
                self.assertEqual(esc.exception.code, "H-02_ROOT_ESCAPE")

        with self.assertRaises(LocalWorkerError) as net_err:
            validate_loopback_url("https://api.openai.com/v1/chat/completions")
        self.assertEqual(net_err.exception.code, "H-02_NON_LOOPBACK_DENY")

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            self.assertIsNone(detect_local_endpoint())
            offline = query_local_worker("Audit", endpoint=None)
            self.assertEqual(offline["status"], "LOCAL_ENDPOINT_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
