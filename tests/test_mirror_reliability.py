# tests/test_mirror_reliability.py
"""Mirror builder retries/gzip/freshness, workflow structure guardrails, and proxy redirect handling."""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

os.environ.setdefault("VPNGATE_DATA_DIR", tempfile.mkdtemp())

from scripts import build_vpngate_mirror as bm
import snapshot_utils
import vpngate_manager as m

_GOOD_CONFIG = "\n".join(
    [
        "client",
        "dev tun",
        "proto udp",
        "remote 203.0.113.7 1194",
        "remote-cert-tls server",
        "<ca>",
        "Y2E=",
        "</ca>",
        "<cert>",
        "Y2VydA==",
        "</cert>",
        "<key>",
        "a2V5",
        "</key>",
    ]
)

_HEADER = (
    "HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,"
    "OpenVPN_ConfigData_Base64"
)
_ENCODED_CFG = base64.b64encode(_GOOD_CONFIG.encode("utf-8")).decode("ascii")
VALID_CSV = "\n".join(
    [
        _HEADER,
        ",".join(["host-a", "203.0.113.7", "1000", "21", "100000", "Japan", "JP", "10", _ENCODED_CFG]),
    ]
)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _parse_workflow_sections(text: str) -> tuple[str, dict[str, str]]:
    """Minimal stdlib parser returning (permissions_block, {job_name: job_block})."""
    lines = text.splitlines()
    permissions_lines: list[str] = []
    jobs: dict[str, list[str]] = {}

    section = None
    current_job: str | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if stripped.startswith("permissions:"):
                section = "permissions"
                current_job = None
            elif stripped.startswith("jobs:"):
                section = "jobs"
                current_job = None
            else:
                section = None
                current_job = None
            continue

        if section == "permissions":
            permissions_lines.append(line)
        elif section == "jobs":
            if indent == 2 and stripped.endswith(":"):
                current_job = stripped[:-1].strip()
                jobs[current_job] = []
            elif current_job is not None:
                jobs[current_job].append(line)

    return "\n".join(permissions_lines), {k: "\n".join(v) for k, v in jobs.items()}


class TestBuildVpngateMirror(unittest.TestCase):
    def test_retries_on_transient_timeout_and_succeeds(self):
        calls = 0
        sleeps: list[float] = []

        def fake_urlopen(req, timeout=0):
            nonlocal calls
            calls += 1
            if calls < 3:
                raise TimeoutError("The read operation timed out")
            return _FakeResponse(VALID_CSV.encode("utf-8"))

        with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
            text, summary = bm.fetch_and_validate_with_retries(
                "https://www.vpngate.net/api/iphone/",
                timeout=30,
                retries=4,
                retry_delay=5.0,
                sleep_fn=sleeps.append,
            )

        self.assertEqual(calls, 3)
        self.assertEqual(sleeps, [5.0, 10.0])
        self.assertEqual(summary["row_count"], 1)
        self.assertEqual(text, VALID_CSV)

    def test_retries_on_truncated_snapshot_then_succeeds(self):
        responses = [
            _FakeResponse(b"HostName,IP\ntruncated"),
            _FakeResponse(VALID_CSV.encode("utf-8")),
        ]
        sleeps: list[float] = []

        with mock.patch.object(bm.urllib.request, "urlopen", side_effect=responses):
            text, summary = bm.fetch_and_validate_with_retries(
                "https://www.vpngate.net/api/iphone/",
                timeout=30,
                retries=3,
                retry_delay=2.0,
                sleep_fn=sleeps.append,
            )

        self.assertEqual(sleeps, [2.0])
        self.assertEqual(summary["row_count"], 1)
        self.assertEqual(text, VALID_CSV)

    def test_handles_gzip_response_and_rejects_gzip_bomb(self):
        compressed_ok = gzip.compress(VALID_CSV.encode("utf-8"))
        with mock.patch.object(
            bm.urllib.request,
            "urlopen",
            return_value=_FakeResponse(compressed_ok, headers={"Content-Encoding": "gzip"}),
        ):
            text = bm.fetch_snapshot("https://www.vpngate.net/api/iphone/", timeout=30)
        self.assertEqual(text, VALID_CSV)

        bomb = gzip.compress(b"A" * (snapshot_utils.MAX_SNAPSHOT_BYTES + 1024))
        with mock.patch.object(
            bm.urllib.request,
            "urlopen",
            return_value=_FakeResponse(bomb, headers={"Content-Encoding": "gzip"}),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                bm.fetch_snapshot("https://www.vpngate.net/api/iphone/", timeout=30)
        self.assertIn("size limit", str(ctx.exception))

    def test_main_writes_snapshot_and_github_output_on_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            gh_out = Path(tmp) / "gh_output.txt"
            with mock.patch.object(
                bm.urllib.request,
                "urlopen",
                return_value=_FakeResponse(VALID_CSV.encode("utf-8")),
            ):
                rc = bm.main(
                    [
                        "--output-dir",
                        str(out_dir),
                        "--retries",
                        "1",
                        "--retry-delay",
                        "0",
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual((out_dir / "vpngate.csv").read_text(encoding="utf-8"), VALID_CSV)
            meta = json.loads((out_dir / "vpngate.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["row_count"], 1)
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_deploy=true")

    def test_schedule_skips_deploy_when_transient_failure_and_live_mirror_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            gh_out = Path(tmp) / "gh_output.txt"
            fresh_meta = json.dumps(
                {"generated_at": time.time() - 1800, "row_count": 90}
            ).encode("utf-8")

            def fake_urlopen(req, timeout=0):
                if "meta.json" in req.full_url:
                    return _FakeResponse(fresh_meta)
                raise TimeoutError("upstream slow")

            with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
                rc = bm.main(
                    [
                        "--output-dir",
                        str(out_dir),
                        "--retries",
                        "1",
                        "--retry-delay",
                        "0",
                        "--allow-skip-if-fresh",
                        "--existing-meta-url",
                        "https://ofind.cn/smart-vpngate/vpngate.meta.json",
                        "--max-stale-hours",
                        "12",
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertFalse((out_dir / "vpngate.csv").exists())
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_deploy=false")

    def test_schedule_fails_when_live_mirror_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            stale_meta = json.dumps(
                {"generated_at": time.time() - 15 * 3600, "row_count": 90}
            ).encode("utf-8")

            def fake_urlopen(req, timeout=0):
                if "meta.json" in req.full_url:
                    return _FakeResponse(stale_meta)
                raise TimeoutError("upstream slow")

            with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
                with self.assertRaises(bm.TransientFetchError):
                    bm.main(
                        [
                            "--output-dir",
                            str(out_dir),
                            "--retries",
                            "1",
                            "--retry-delay",
                            "0",
                            "--allow-skip-if-fresh",
                            "--existing-meta-url",
                            "https://ofind.cn/smart-vpngate/vpngate.meta.json",
                            "--max-stale-hours",
                            "12",
                        ]
                    )

    def test_schedule_fails_on_validation_error_even_if_live_mirror_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            fresh_meta = json.dumps(
                {"generated_at": time.time() - 600, "row_count": 90}
            ).encode("utf-8")

            def fake_urlopen(req, timeout=0):
                if "meta.json" in req.full_url:
                    return _FakeResponse(fresh_meta)
                return _FakeResponse(b"completely broken csv payload")

            with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
                with self.assertRaises(ValueError):
                    bm.main(
                        [
                            "--output-dir",
                            str(out_dir),
                            "--retries",
                            "1",
                            "--retry-delay",
                            "0",
                            "--allow-skip-if-fresh",
                            "--existing-meta-url",
                            "https://ofind.cn/smart-vpngate/vpngate.meta.json",
                            "--max-stale-hours",
                            "12",
                        ]
                    )

    def test_non_schedule_fails_on_transient_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                bm.urllib.request,
                "urlopen",
                side_effect=TimeoutError("upstream slow"),
            ):
                with self.assertRaises(bm.TransientFetchError):
                    bm.main(
                        [
                            "--output-dir",
                            str(Path(tmp) / "_site"),
                            "--retries",
                            "1",
                            "--retry-delay",
                            "0",
                        ]
                    )

    def test_schedule_skips_deploy_when_sha256_unchanged_and_recent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            gh_out = Path(tmp) / "gh_output.txt"
            sha = bm.hashlib.sha256(VALID_CSV.encode("utf-8")).hexdigest()
            meta = json.dumps(
                {"generated_at": time.time() - 3600, "row_count": 1, "sha256": sha}
            ).encode("utf-8")

            def fake_urlopen(req, timeout=0):
                if "meta.json" in req.full_url:
                    return _FakeResponse(meta)
                return _FakeResponse(VALID_CSV.encode("utf-8"))

            with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
                rc = bm.main(
                    [
                        "--output-dir",
                        str(out_dir),
                        "--retries",
                        "1",
                        "--retry-delay",
                        "0",
                        "--skip-if-unchanged",
                        "--existing-meta-url",
                        "https://ofind.cn/smart-vpngate/vpngate.meta.json",
                        "--max-stale-hours",
                        "24",
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertFalse((out_dir / "vpngate.csv").exists())
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_deploy=false")

    def test_schedule_refreshes_deploy_when_sha256_unchanged_but_aging(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            gh_out = Path(tmp) / "gh_output.txt"
            sha = bm.hashlib.sha256(VALID_CSV.encode("utf-8")).hexdigest()
            meta = json.dumps(
                {"generated_at": time.time() - 14 * 3600, "row_count": 1, "sha256": sha}
            ).encode("utf-8")

            def fake_urlopen(req, timeout=0):
                if "meta.json" in req.full_url:
                    return _FakeResponse(meta)
                return _FakeResponse(VALID_CSV.encode("utf-8"))

            with mock.patch.object(bm.urllib.request, "urlopen", side_effect=fake_urlopen):
                rc = bm.main(
                    [
                        "--output-dir",
                        str(out_dir),
                        "--retries",
                        "1",
                        "--retry-delay",
                        "0",
                        "--skip-if-unchanged",
                        "--existing-meta-url",
                        "https://ofind.cn/smart-vpngate/vpngate.meta.json",
                        "--max-stale-hours",
                        "24",
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "vpngate.csv").exists())
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_deploy=true")


class TestMirrorWorkflowContract(unittest.TestCase):
    def setUp(self):
        self.workflow_path = ROOT_DIR / ".github" / "workflows" / "update-vpngate-mirror.yml"
        self.workflow_text = self.workflow_path.read_text(encoding="utf-8")
        self.permissions, self.jobs = _parse_workflow_sections(self.workflow_text)

    def test_build_and_deploy_are_separate_jobs(self):
        self.assertIn("build", self.jobs)
        self.assertIn("deploy", self.jobs)
        self.assertRegex(self.jobs["deploy"], r"(?m)^\s+needs:\s*build\s*$")
        self.assertIn("actions/upload-pages-artifact", self.jobs["build"])
        self.assertNotIn("actions/upload-pages-artifact", self.jobs["deploy"])
        self.assertIn("actions/deploy-pages", self.jobs["deploy"])
        self.assertNotIn("actions/deploy-pages", self.jobs["build"])

    def test_required_permissions_present(self):
        self.assertRegex(self.permissions, r"(?m)^\s+actions:\s*read\s*$")
        self.assertRegex(self.permissions, r"(?m)^\s+pages:\s*write\s*$")
        self.assertRegex(self.permissions, r"(?m)^\s+id-token:\s*write\s*$")

    def test_deploy_waits_for_artifact_and_retries_once(self):
        deploy = self.jobs["deploy"]
        self.assertIn("Wait for Pages artifact metadata", deploy)
        self.assertIn("artifacts?name=github-pages", deploy)
        self.assertIn("steps.deployment.outcome == 'failure'", deploy)
        self.assertGreaterEqual(deploy.count("actions/deploy-pages"), 2)

    def test_build_uses_retries_and_timeout_guardrails(self):
        build = self.jobs["build"]
        self.assertIn("scripts/build_vpngate_mirror.py", build)
        self.assertIn("--retries", build)
        self.assertIn("--timeout", build)
        self.assertGreaterEqual(bm.DEFAULT_RETRIES, 3)
        self.assertGreaterEqual(bm.DEFAULT_TIMEOUT, 30)

    def test_schedule_is_low_frequency_to_prevent_notification_spam(self):
        crons = re.findall(r"""cron:\s*["']([^"']+)["']""", self.workflow_text)
        self.assertGreaterEqual(len(crons), 1)
        for expr in crons:
            fields = expr.split()
            self.assertEqual(len(fields), 5, f"Unexpected cron expression: {expr}")
            minute, hour, _dom, _month, _dow = fields
            self.assertTrue(minute.isdigit(), f"Cron minute must run at most once per scheduled hour: {expr}")
            self.assertNotEqual(hour, "*", f"Cron hour must not run every hour: {expr}")
            if hour.startswith("*/"):
                self.assertGreaterEqual(
                    int(hour[2:]),
                    4,
                    f"Cron hour step must be at least 4 hours to avoid noise: {expr}",
                )
        self.assertGreaterEqual(bm.DEFAULT_MAX_STALE_HOURS, 24.0)


class _MockHttpProxy:
    def __init__(self, handler):
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self.requests: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket):
        try:
            conn.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            request_line = data.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
            parts = request_line.split()
            target = parts[1] if len(parts) >= 2 else ""
            self.requests.append(target)
            response = self._handler(target)
            conn.sendall(response)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _http_response(status: str, body: bytes = b"", extra_headers: list[str] | None = None) -> bytes:
    headers = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", "Connection: close"]
    if extra_headers:
        headers.extend(extra_headers)
    return ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body


class TestProxyRedirectAndMirrorDefaults(unittest.TestCase):
    def test_proxy_follows_301_redirect_to_200(self):
        def handler(target: str) -> bytes:
            if target == "http://zhuzhuyule.github.io/smart-vpngate/vpngate.csv":
                return _http_response(
                    "301 Moved Permanently",
                    extra_headers=["Location: http://ofind.cn/smart-vpngate/vpngate.csv"],
                )
            if target == "http://ofind.cn/smart-vpngate/vpngate.csv":
                return _http_response("200 OK", VALID_CSV.encode("utf-8"))
            return _http_response("404 Not Found", b"not found")

        proxy = _MockHttpProxy(handler)
        try:
            body = m.fetch_api_text_via_proxy(
                "http://zhuzhuyule.github.io/smart-vpngate/vpngate.csv",
                "http",
                "127.0.0.1",
                proxy.port,
            )
        finally:
            proxy.close()

        self.assertEqual(body, VALID_CSV)
        self.assertEqual(
            proxy.requests,
            [
                "http://zhuzhuyule.github.io/smart-vpngate/vpngate.csv",
                "http://ofind.cn/smart-vpngate/vpngate.csv",
            ],
        )

    def test_proxy_follows_relative_redirect(self):
        def handler(target: str) -> bytes:
            if target == "http://mirror.example/v1/vpngate.csv":
                return _http_response(
                    "302 Found",
                    extra_headers=["location: /v2/vpngate.csv"],
                )
            if target == "http://mirror.example/v2/vpngate.csv":
                return _http_response("200 OK", b"ok-v2")
            return _http_response("404 Not Found", b"not found")

        proxy = _MockHttpProxy(handler)
        try:
            body = m.fetch_api_text_via_proxy(
                "http://mirror.example/v1/vpngate.csv",
                "http",
                "127.0.0.1",
                proxy.port,
            )
        finally:
            proxy.close()

        self.assertEqual(body, "ok-v2")
        self.assertEqual(
            proxy.requests,
            [
                "http://mirror.example/v1/vpngate.csv",
                "http://mirror.example/v2/vpngate.csv",
            ],
        )

    def test_proxy_rejects_redirect_loop(self):
        def handler(target: str) -> bytes:
            return _http_response("302 Found", extra_headers=[f"Location: {target}"])

        proxy = _MockHttpProxy(handler)
        try:
            with self.assertRaises(RuntimeError) as ctx:
                m.fetch_api_text_via_proxy(
                    "http://loop.example/vpngate.csv",
                    "http",
                    "127.0.0.1",
                    proxy.port,
                    max_redirects=3,
                )
        finally:
            proxy.close()

        self.assertIn("redirect", str(ctx.exception).lower())

    def test_proxy_rejects_unsafe_redirect_scheme(self):
        def handler(_target: str) -> bytes:
            return _http_response("302 Found", extra_headers=["Location: file:///etc/passwd"])

        proxy = _MockHttpProxy(handler)
        try:
            with self.assertRaises(RuntimeError) as ctx:
                m.fetch_api_text_via_proxy(
                    "http://mirror.example/vpngate.csv",
                    "http",
                    "127.0.0.1",
                    proxy.port,
                )
        finally:
            proxy.close()

        self.assertIn("unsupported redirect", str(ctx.exception).lower())

    def test_default_mirror_urls_prefer_direct_https(self):
        env = os.environ.copy()
        env.pop("VPNGATE_MIRROR_URL_1", None)
        env.pop("VPNGATE_MIRROR_URL_2", None)
        with tempfile.TemporaryDirectory() as tmp:
            env["VPNGATE_DATA_DIR"] = tmp
            proc = subprocess.run(
                [sys.executable, "-c", "import json, vpngate_manager as m; print(json.dumps(m.MIRROR_URLS))"],
                cwd=str(ROOT_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
        self.assertEqual(
            json.loads(proc.stdout.strip()),
            [
                "https://ofind.cn/smart-vpngate/vpngate.csv",
                "https://zhuzhuyule.github.io/smart-vpngate/vpngate.csv",
            ],
        )


if __name__ == "__main__":
    unittest.main()
