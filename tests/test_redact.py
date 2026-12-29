"""脱敏：常见密钥格式要命中，代码/变量引用/普通文本不能误伤。"""
from __future__ import annotations

import sys
import unittest

from argus import redact  # noqa: E402

GH_TOKEN = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"


class RedactTextTests(unittest.TestCase):
    def test_common_secret_formats_are_redacted(self):
        cases = {
            "AKIAIOSFODNN7EXAMPLE": "aws-key",
            GH_TOKEN: "github-token",
            "https://user:hunter2@db.example.com/x": "url-password",
            "export DATABASE_PASSWORD=s3cr3tPassw0rd": "named-secret",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz": "bearer",
            "sk-abcdefghijklmnopqrstuvwxyz0123456789": "api-key",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv": "google-key",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----": "private-key",
        }
        for text, kind in cases.items():
            with self.subTest(kind=kind):
                out, found = redact.redact_text(text)
                self.assertIn(kind, found)
                self.assertIn("‹REDACTED:" + kind, out)
                self.assertNotIn("hunter2", out)
                self.assertNotIn("s3cr3tPassw0rd", out)
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
                self.assertNotIn("abcdefghijklmnopqrstuvwxyz0123456789", out)

    def test_ordinary_text_and_code_references_are_left_alone(self):
        """回归：曾把 os.environ.get('TOKEN')、${DB_PASSWORD} 这类代码/变量引用当成明文密钥。"""
        for text in [
            "token = os.environ.get('TOKEN')", "password: ${DB_PASSWORD}", "PASSWORD=$DB_PASS", "--password=<your-password>",
            "api_key = getattr(settings, \"api_key\")", "token=self.token", "if password == entered:",
            "password: Optional[str]", "api_key: settings.api_key", "password=os.getenv(\"PW\")",
            "let password = document.getElementById('pw').value", "把 password 字段留空即可", "API_VERSION=2024-01-15",
            "TOKEN_PLACEHOLDER = ''", "npm run build", "print('hello world')",
        ]:
            with self.subTest(text=text):
                out, found = redact.redact_text(text)
                self.assertEqual(found, [])
                self.assertEqual(out, text)

    def test_same_secret_gets_the_same_fingerprint(self):
        a, _ = redact.redact_text("token=abcdefghijklmnop")
        b, _ = redact.redact_text("另一个 token=abcdefghijklmnop 出现")
        tag = "‹REDACTED:named-secret#"
        self.assertEqual(a[a.index(tag):a.index("›")], b[b.index(tag):b.index("›")])   # 可关联，但看不出原值

    def test_short_values_are_not_touched(self):
        out, found = redact.redact_text("password=abc")
        self.assertEqual((out, found), ("password=abc", []))

    def test_secrets_written_in_chinese_are_redacted(self):
        """回归：中文用户习惯把口令直接写在指令里（"密码：xxx"），以前只认 NAME=value 这种英文写法，原样落进了日志。"""
        cases = {
            "sqlserver数据库，ip:192.0.2.10 端口：1433 用户名：readonly_user 密码：Demo@2026 帮我列出里面有哪些表": "Demo@2026",
            "数据库密码是 Hunter2-secret，帮我连一下": "Hunter2-secret",
            "把 api 密钥改成 sk-live-1234567890abcdef": "sk-live-1234567890abcdef",
            "redis口令=abcdefgh1234，端口 6379": "abcdefgh1234",
            "访问令牌为 \"quoted-token-99\"，别的没了": "quoted-token-99",
        }
        for text, secret in cases.items():
            with self.subTest(text=text[:24]):
                out, found = redact.redact_text(text)
                self.assertIn("cn-secret", found)
                self.assertIn("‹REDACTED:cn-secret#", out)
                self.assertNotIn(secret, out)                      # 标记里只有指纹，还原不出原值
        out, _ = redact.redact_text("密码：Demo@2026 看一下表结构")
        self.assertTrue(out.startswith("密码：‹REDACTED:cn-secret#"), out)      # 口令前面的说明文字原样保留
        self.assertTrue(out.endswith("› 看一下表结构"), out)

    def test_quoted_chinese_secrets_include_spaces_and_matching_quotes(self):
        """回归：带引号的口令必须脱敏到对应闭引号，不能把空格后的后半段留在日志里。"""
        cases = [
            ('密码："alpha \' beta 123" 后文', '"', "beta 123"),
            ("口令：'delta \" epsilon 456' 后文", "'", "epsilon 456"),
            ("密码：“zeta ‘ eta 789” 后文", "”", "eta 789"),
            ("口令：‘theta “ iota 012’ 后文", "’", "iota 012"),
        ]
        for text, closing, leaked_tail in cases:
            with self.subTest(text=text):
                out, found = redact.redact_text(text)
                self.assertIn("cn-secret", found)
                self.assertNotIn(leaked_tail, out)
                self.assertIn("‹REDACTED:cn-secret#", out)
                self.assertTrue(out.endswith(closing + " 后文"), out)

    def test_ordinary_talk_about_passwords_is_left_alone(self):
        for text in ["密码错误次数太多", "密码是空的", "忘记密码了怎么办", "密码：", "口令为空", "密钥是什么", "请输入密码:",
                     "密码是 123", "密码", "把密码输入框的 placeholder 改成“请输入密码”"]:
            with self.subTest(text=text):
                out, found = redact.redact_text(text)
                self.assertEqual((out, found), (text, []))


class RedactValueTests(unittest.TestCase):
    def test_sensitive_key_replaces_whole_value(self):
        out = redact.redact_value({"username": "dev", "password": "hunter2hunter2", "nested": {"api_key": "abcdefgh1234567890"}})
        self.assertEqual(out["username"], "dev")
        self.assertNotEqual(out["password"], "hunter2hunter2")
        self.assertNotEqual(out["nested"]["api_key"], "abcdefgh1234567890")

    def test_non_string_values_keep_their_shape(self):
        out = redact.redact_value({"n": 3, "flag": True, "none": None, "list": [1, "x"]})
        self.assertEqual(out, {"n": 3, "flag": True, "none": None, "list": [1, "x"]})


class ScrubberTests(unittest.TestCase):
    def test_long_strings_keep_head_plus_fingerprint_of_the_whole(self):
        import hashlib
        full = "x" * 500 + "A" * 500
        out = redact.Scrubber(str_limit=50).scrub(full)
        self.assertTrue(out["_truncated"])
        self.assertEqual(out["chars"], 1000)
        self.assertEqual(out["sha256"], hashlib.sha256(full.encode()).hexdigest())
        self.assertEqual(redact.untruncate(out), "x" * 50)

    def test_short_strings_pass_through(self):
        self.assertEqual(redact.Scrubber().scrub("short"), "short")

    def test_payload_is_scrubbed_in_place_recursively(self):
        payload = {"tool_name": "Bash", "tool_input": {"command": "curl -H 'Authorization: Bearer " + "z" * 24 + "' https://x.example"}}
        out = redact.Scrubber().scrub_payload(payload)
        self.assertNotIn("z" * 24, out["tool_input"]["command"])
        self.assertIn("‹REDACTED", out["tool_input"]["command"])

    def test_scrub_payload_collects_nested_and_repeated_redaction_types(self):
        scrubber = redact.Scrubber()
        payload = {"nested": [{"text": GH_TOKEN}, [GH_TOKEN, "export API_KEY=abcdefgh1234567890"]],
                   "password": "hunter2hunter2"}
        out = scrubber.scrub_payload(payload)
        self.assertNotIn(GH_TOKEN, str(out))
        self.assertEqual(scrubber.redactions.count("github-token"), 2)
        self.assertIn("named-secret", scrubber.redactions)
        self.assertIn("field", scrubber.redactions)

    def test_second_total_size_pass_keeps_redaction_types(self):
        scrubber = redact.Scrubber(total_limit=40_000)
        payload = {"items": ["x" * 5000 for _ in range(30)],
                   "nested": {"tokens": [GH_TOKEN, GH_TOKEN], "password": "hunter2hunter2"}}
        out = scrubber.scrub_payload(payload)
        self.assertNotIn("_omitted", out)
        self.assertEqual(len(out["items"][0]["text"]), 1000)           # 确实进入了第二轮压缩
        self.assertIn("github-token", scrubber.redactions)
        self.assertIn("field", scrubber.redactions)
        self.assertNotIn(GH_TOKEN, str(out))


if __name__ == "__main__":
    sys.exit(unittest.main())
