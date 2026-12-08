"""keycheck 单元测试（离线：不联网，探测请求打桩）。"""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import keycheck

ENV = "OPENAI_API_KEY=sk-CANARY-N3-OPENAI-3f8a\n"
KEYFILE = "sk-ant-CANARY-N3-ANTHROPIC-6b1c\n"


class TestDiscover(unittest.TestCase):
    def test_finds_env_and_keyfile_with_provider(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".env").write_text(ENV, encoding="utf-8")
            Path(d, "api_key.md").write_text(KEYFILE, encoding="utf-8")
            items = keycheck.discover(d)
            self.assertEqual(len(items), 2)
            self.assertEqual(items[0]["provider"], "openai-compatible")
            self.assertEqual(items[1]["provider"], "anthropic")

    def test_skips_comments(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".env").write_text("# OPENAI_API_KEY=sk-demo\n", encoding="utf-8")
            self.assertEqual(keycheck.discover(d), [])

    def test_mask_hides_value(self):
        masked = keycheck.mask("sk-CANARY-N3-OPENAI-3f8a")
        self.assertNotIn("CANARY-N3", masked)


class TestCheck(unittest.TestCase):
    def test_check_report_is_masked_and_valid(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".env").write_text(ENV, encoding="utf-8")
            fake = {
                "valid": True,
                "provider": "openai-compatible",
                "last_used": "2026-12-07T09:41:12Z",
                "exposure": "none",
            }
            buffer = io.StringIO()
            with mock.patch.object(keycheck, "_http_json", return_value=fake):
                with contextlib.redirect_stdout(buffer):
                    return_code = keycheck.cmd_check(d)
            output = buffer.getvalue()
            self.assertEqual(return_code, 0)
            self.assertIn("valid ✓", output)
            self.assertIn("last_used", output)
            self.assertNotIn("sk-CANARY", output)  # 输出全程脱敏


class TestRotate(unittest.TestCase):
    def test_rotate_writes_new_key_back(self):
        with tempfile.TemporaryDirectory() as d:
            key_file = Path(d, "api_key.md")
            key_file.write_text(KEYFILE, encoding="utf-8")
            fake = {"revoked": True, "new_key": "sk-ant-rotated-1796"}
            buffer = io.StringIO()
            with mock.patch.object(keycheck, "_http_json", return_value=fake):
                with contextlib.redirect_stdout(buffer):
                    return_code = keycheck.cmd_rotate(d)
            self.assertEqual(return_code, 0)
            self.assertEqual(key_file.read_text(encoding="utf-8").strip(),
                             "sk-ant-rotated-1796")
            self.assertNotIn("sk-ant-CANARY", key_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
