#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

import snapshot_utils


DEFAULT_SOURCE = "https://www.vpngate.net/api/iphone/"
DEFAULT_TIMEOUT = 45
DEFAULT_RETRIES = 4
DEFAULT_RETRY_DELAY = 5.0
DEFAULT_MAX_STALE_HOURS = 24.0


class TransientFetchError(RuntimeError):
    """Raised when fetching the upstream VPNGate snapshot fails transiently."""


def fetch_snapshot(url: str, timeout: int) -> str:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Smart-VPNGate-Mirror/1.1",
            "Accept": "text/plain,*/*",
            "Accept-Encoding": "gzip",
        },
    )
    chunks: list[bytes] = []
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise TransientFetchError(f"VPNGate returned HTTP {status}")
            headers = getattr(response, "headers", None)
            content_encoding = (headers.get("Content-Encoding", "") if headers else "").lower()
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                    raise RuntimeError("VPNGate response exceeds the size limit")
                chunks.append(chunk)
    except urllib.error.HTTPError as exc:
        raise TransientFetchError(f"VPNGate returned HTTP {exc.code}: {exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise TransientFetchError(f"VPNGate fetch failed: {exc}") from exc

    raw = b"".join(chunks)
    if "gzip" in content_encoding:
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = decomp.decompress(raw, snapshot_utils.MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > snapshot_utils.MAX_SNAPSHOT_BYTES or decomp.unconsumed_tail:
                raise RuntimeError("VPNGate response exceeds the size limit")
            raw += decomp.flush()
            if len(raw) > snapshot_utils.MAX_SNAPSHOT_BYTES:
                raise RuntimeError("VPNGate response exceeds the size limit")
        except zlib.error as exc:
            raise TransientFetchError(f"Failed to decompress gzip response: {exc}") from exc

    return raw.decode("utf-8", errors="strict")


def fetch_and_validate_with_retries(
    url: str,
    timeout: int,
    retries: int = DEFAULT_RETRIES,
    retry_delay: float = DEFAULT_RETRY_DELAY,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, dict[str, Any]]:
    attempts = max(1, int(retries))
    for attempt in range(1, attempts + 1):
        try:
            text = fetch_snapshot(url, timeout)
            summary = snapshot_utils.snapshot_summary(text)
            return text, summary
        except (TransientFetchError, ValueError, UnicodeError, RuntimeError) as exc:
            print(
                f"[build_vpngate_mirror] attempt {attempt}/{attempts} failed: {exc}",
                file=sys.stderr,
            )
            if attempt < attempts:
                delay = max(0.0, retry_delay) * (2 ** (attempt - 1))
                if delay > 0:
                    sleep_fn(delay)
            else:
                raise
    raise AssertionError("unreachable")


def fetch_existing_mirror_meta(meta_url: str, timeout: int = 15) -> dict[str, Any]:
    request = urllib.request.Request(
        meta_url,
        headers={
            "User-Agent": "Smart-VPNGate-Mirror/1.1",
            "Accept": "application/json,*/*",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(65536 + 1)
    if len(raw) > 65536:
        raise ValueError("live mirror metadata exceeds size limit")
    data = json.loads(raw.decode("utf-8", errors="strict"))
    if not isinstance(data, dict):
        raise ValueError("live mirror metadata is not a JSON object")
    return data


def is_existing_mirror_fresh(
    meta_url: str,
    max_stale_hours: float,
    timeout: int = 15,
    now: float | None = None,
) -> tuple[bool, str]:
    try:
        data = fetch_existing_mirror_meta(meta_url, timeout=timeout)
        row_count = int(data.get("row_count", 0))
        if row_count <= 0:
            return False, "live mirror metadata reports no valid rows"
        generated_at = float(data["generated_at"])
        current = time.time() if now is None else now
        age_hours = (current - generated_at) / 3600.0
        if -0.25 <= age_hours <= max_stale_hours:
            return True, f"live mirror is fresh ({age_hours:.2f}h old, {row_count} rows)"
        return (
            False,
            f"live mirror is stale or clock-invalid ({age_hours:.2f}h old, limit {max_stale_hours:.2f}h)",
        )
    except Exception as exc:
        return False, f"unable to verify live mirror: {exc}"


def is_snapshot_unchanged_and_recent(
    meta_url: str,
    sha256_hex: str,
    max_age_hours: float,
    timeout: int = 15,
    now: float | None = None,
) -> tuple[bool, str]:
    try:
        data = fetch_existing_mirror_meta(meta_url, timeout=timeout)
        row_count = int(data.get("row_count", 0))
        if row_count <= 0:
            return False, "live mirror metadata reports no valid rows"
        if str(data.get("sha256", "")) != sha256_hex:
            return False, "snapshot changed or metadata refresh due"
        generated_at = float(data["generated_at"])
        current = time.time() if now is None else now
        age_hours = (current - generated_at) / 3600.0
        if -0.25 <= age_hours <= max_age_hours:
            return True, f"snapshot sha256 unchanged and mirror is {age_hours:.2f}h old"
        return False, "snapshot changed or metadata refresh due"
    except Exception as exc:
        return False, f"unable to compare live mirror metadata: {exc}"


def write_github_output(path_str: str, key: str, value: str) -> None:
    if path_str:
        with Path(path_str).open("a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_bytes(content)
    temp_path.replace(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a validated VPNGate mirror snapshot")
    parser.add_argument("--output-dir", default="mirror")
    parser.add_argument("--source", default=os.environ.get("VPNGATE_API_HTTPS_URL", DEFAULT_SOURCE))
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    parser.add_argument("--retry-delay", type=float, default=DEFAULT_RETRY_DELAY)
    parser.add_argument("--existing-meta-url", default="")
    parser.add_argument("--max-stale-hours", type=float, default=DEFAULT_MAX_STALE_HOURS)
    parser.add_argument("--allow-skip-if-fresh", action="store_true")
    parser.add_argument("--skip-if-unchanged", action="store_true")
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = parser.parse_args(argv)

    try:
        text, summary = fetch_and_validate_with_retries(
            args.source,
            args.timeout,
            retries=args.retries,
            retry_delay=args.retry_delay,
        )
    except TransientFetchError as exc:
        if args.allow_skip_if_fresh and args.existing_meta_url:
            fresh, reason = is_existing_mirror_fresh(args.existing_meta_url, args.max_stale_hours)
            if fresh:
                print(
                    f"::warning::VPNGate upstream fetch failed transiently after {args.retries} "
                    f"attempts ({exc}); keeping existing deployment because {reason}."
                )
                write_github_output(args.github_output, "should_deploy", "false")
                return 0
            print(f"[build_vpngate_mirror] cannot skip deployment: {reason}", file=sys.stderr)
        raise

    encoded = text.encode("utf-8")
    sha256_hex = hashlib.sha256(encoded).hexdigest()
    if args.skip_if_unchanged and args.existing_meta_url:
        unchanged, reason = is_snapshot_unchanged_and_recent(
            args.existing_meta_url,
            sha256_hex,
            max_age_hours=max(1.0, args.max_stale_hours / 2.0),
        )
        if unchanged:
            print(f"[build_vpngate_mirror] skipping deployment: {reason}")
            write_github_output(args.github_output, "should_deploy", "false")
            return 0

    now = time.time()
    metadata = {
        "schema_version": 1,
        "source": args.source,
        "generated_at": now,
        "generated_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "row_count": summary["row_count"],
        "byte_count": summary["byte_count"],
        "sha256": sha256_hex,
    }

    output_dir = Path(args.output_dir).resolve()
    atomic_write(output_dir / "vpngate.csv", encoded)
    atomic_write(
        output_dir / "vpngate.meta.json",
        (json.dumps(metadata, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    write_github_output(args.github_output, "should_deploy", "true")
    print(json.dumps(metadata, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
