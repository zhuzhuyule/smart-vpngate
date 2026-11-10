# tests/test_startup_cleanup.py
"""启动清理逻辑：缺少 ip 命令的非 Linux 环境不应阻断服务启动。"""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("VPNGATE_DATA_DIR", tempfile.mkdtemp())

import vpngate_manager as m


class TestStartupCleanup(unittest.TestCase):
    def test_missing_ip_command_does_not_crash(self):
        def no_ip(*_args, **_kwargs):
            raise FileNotFoundError("No such file or directory: 'ip'")

        with mock.patch.object(m.subprocess, "run", side_effect=no_ip):
            m.cleanup_stale_exit_devices()

    def test_ip_command_oserror_does_not_crash(self):
        with mock.patch.object(m.subprocess, "run", side_effect=OSError("ip failed")):
            m.cleanup_stale_exit_devices()


if __name__ == "__main__":
    unittest.main()
