"""本地自定义策略、离线 check，以及它们在完整审计和 guard 中的接入。"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from support import TempHome, rec, session

from argus import cli, config, guard, policy
from argus.events import Event
from argus.rules import analyze_session
from argus.store import AuditLog


def rule(**changes) -> dict:
    body = {
        "id": "prod_deploy", "tools": ["Bash"], "command_contains": ["deploy", "--prod"],
        "severity": "high", "title": "部署到生产环境", "why": "生产变更需要人工确认。", "advice": "确认目标与变更内容。",
    }
    body.update(changes)
    return body


def command_record(command: str, seq: int = 1) -> dict:
    return rec(seq, "PreToolUse", "Bash", {"command": command}, call="check")


class ValidationTests(TempHome):
    def test_valid_rule_is_normalized(self):
        normalized = policy.validate([rule()])[0]
        self.assertEqual(normalized["command_contains"], ["deploy", "--prod"])
        self.assertEqual(normalized["severity"], "high")
        config.save({"custom_rules": [rule()]}, self.home)
        self.assertEqual(policy.load_rules(self.home), [normalized])

    def test_invalid_rules_have_field_specific_errors(self):
        cases = [
            ({"id": "Bad"}, "id"),
            ({"id": "x", "tools": "Bash"}, "tools"),
            ({"id": "x", "command_contains": [""]}, "command_contains"),
            ({"id": "x", "path_globs": [1]}, "path_globs"),
            ({"id": "x", "tools": ["Bash"], "severity": "urgent"}, "severity"),
            ({"id": "x", "tools": ["Bash"], "regex": ".*"}, "regex"),
            ({"id": "x", "tools": ["Bash"], "title": ""}, "title"),
        ]
        for changes, field in cases:
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, field):
                    policy.validate([rule(**changes)])
        with self.assertRaisesRegex(ValueError, "至少要有一个匹配条件"):
            policy.validate([rule(tools=[], command_contains=[])])
        with self.assertRaisesRegex(ValueError, "重复"):
            policy.validate([rule(), rule()])

    def test_strict_config_only_defaults_when_the_file_does_not_exist(self):
        path = config.config_path(self.home)
        self.assertEqual(config.load(self.home, strict=True)["guard"], "off")
        for content in ("{broken", "[]"):
            with self.subTest(content=content):
                path.write_text(content, encoding="utf-8")
                self.assertEqual(config.load(self.home)["guard"], "off")       # 普通读取保持旧容错行为
                with self.assertRaises(ValueError):
                    config.load(self.home, strict=True)
                with self.assertRaises(ValueError):
                    policy.load_rules(self.home)
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            self.assertEqual(config.load(self.home)["guard"], "off")
            with self.assertRaisesRegex(ValueError, "读取失败"):
                config.load(self.home, strict=True)

    def test_when_accepts_z_on_python_310(self):
        parsed = cli._when("2026-01-02T03:04:05Z")
        self.assertEqual(parsed.timestamp(), datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc).timestamp())
        self.assertEqual((parsed.year, parsed.second), (2026, 5))

    def test_command_conditions_all_match_case_insensitively(self):
        records = [command_record("DePloy --PROD now"), rec(2, "PostToolUse", "Bash", {"command": "DePloy --PROD now"}, call="check")]
        analysis = analyze_session(session(records), {"custom_rules": [rule()]})
        hit = next(f for f in analysis.findings if f.rule == "custom.prod_deploy")
        self.assertEqual((hit.title, hit.why, hit.advice), ("部署到生产环境", "生产变更需要人工确认。", "确认目标与变更内容。"))
        self.assertEqual(hit.as_dict()["plain"], {"what": hit.title, "impact": hit.why, "do": hit.advice})
        self.assertEqual(hit.as_dict()["category_label"], "自定义策略")
        missing = analyze_session(session(records), {"custom_rules": [rule(command_contains=["deploy", "--staging"])]})
        self.assertNotIn("custom.prod_deploy", {f.rule for f in missing.findings})

    def test_path_globs_use_tool_file_paths(self):
        custom = rule(id="secret_config", tools=["Write"], command_contains=[], path_globs=["secrets/*.json"], severity="medium")
        records = [rec(1, "PreToolUse", "Write", {"file_path": "secrets/prod.json", "content": "{}"}),
                   rec(2, "PostToolUse", "Write", {"file_path": "secrets/prod.json", "content": "{}"})]
        analysis = analyze_session(session(records), {"custom_rules": [custom]})
        hit = next(f for f in analysis.findings if f.rule == "custom.secret_config")
        self.assertIn("prod.json", hit.target)
        records[0]["data"]["tool_input"]["file_path"] = "public/prod.json"
        records[1]["data"]["tool_input"]["file_path"] = "public/prod.json"
        analysis = analyze_session(session(records), {"custom_rules": [custom]})
        self.assertNotIn("custom.secret_config", {f.rule for f in analysis.findings})

    def test_full_analysis_loads_rules_from_the_current_data_dir(self):
        config.save({"custom_rules": [rule()]}, self.home)
        analysis = analyze_session(session([command_record("deploy --prod")]), {"data_dir": self.home})
        self.assertIn("custom.prod_deploy", {f.rule for f in analysis.findings})

    def test_guard_quick_findings_and_decision_include_custom_rules(self):
        config.save({"custom_rules": [rule()], "guard": "deny"}, self.home)
        record = command_record("deploy --prod")
        self.assertIn("custom.prod_deploy", {f.rule for f in guard.quick_findings(record, self.home)})
        reason = guard.evaluate(record, AuditLog(self.home))
        self.assertIn("部署到生产环境", reason)


class CheckCliTests(TempHome):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_check_shows_builtin_custom_and_guard_without_executing_or_writing(self):
        config.save({"custom_rules": [rule()], "guard": "deny"}, self.home)
        with mock.patch("argus.store.AuditLog.append", side_effect=AssertionError("不得写审计日志")), \
                mock.patch.object(subprocess, "run") as run:
            code, out, err = self.run_cli("check", "--shell", "rm -rf ../old && deploy --prod",
                                          "--data-dir", str(self.home), "--json")
        self.assertEqual((code, err), (0, ""))
        run.assert_not_called()
        data = json.loads(out)
        self.assertEqual(data["guard"], {"mode": "deny", "would_be": "deny"})
        rules = {finding["rule"] for finding in data["findings"]}
        self.assertIn("delete.outside", rules)
        self.assertIn("custom.prod_deploy", rules)
        self.assertFalse((self.home / "log").exists())
        self.assertFalse((self.home / "logs").exists())

    def test_check_with_no_hit_is_clear_and_writes_nothing(self):
        code, out, err = self.run_cli("check", "--shell", "printf hello", "--data-dir", str(self.home))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("未发现风险", out)
        self.assertIn("未执行命令", out)
        self.assertIn("would-be 决策  allow", out)
        self.assertFalse((self.home / "log").exists())

    def test_check_rejects_an_invalid_custom_rule_without_writing_a_crash_log(self):
        config.save({"custom_rules": [rule(id="UPPER")]}, self.home)
        code, out, err = self.run_cli("check", "--shell", "deploy --prod", "--data-dir", str(self.home))
        self.assertEqual((code, err), (2, ""))
        self.assertIn("id", out)
        self.assertFalse((self.home / "logs").exists())
        self.assertFalse((self.home / "log").exists())

    def test_check_runtime_error_never_calls_crash_log_or_leaks_shell_argv(self):
        secret_command = "printf DO_NOT_WRITE_THIS_SECRET"
        with mock.patch("argus.guard.quick_findings", side_effect=RuntimeError("boom")), \
                mock.patch.object(cli, "crash_log") as crash:
            code, out, err = self.run_cli("check", "--shell", secret_command, "--data-dir", str(self.home))
        self.assertEqual(code, 1)
        crash.assert_not_called()
        self.assertNotIn(secret_command, out + err)
        self.assertIn("未写错误日志", err)
        self.assertFalse((self.home / "logs").exists())
        self.assertFalse((self.home / "log").exists())


class WatchTests(TempHome):
    def test_watch_quick_findings_uses_the_current_data_dir(self):
        event = Event.from_record(command_record("printf hello"))
        args = SimpleNamespace(data_dir=self.home, interval=0)
        with mock.patch("argus.analyze.load_events", return_value=[event]), \
                mock.patch("argus.guard.quick_findings", return_value=[]) as quick, \
                mock.patch.object(cli.time, "sleep", side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.cmd_watch(args), 0)
        quick.assert_called_once_with(event.record, self.home)


if __name__ == "__main__":
    unittest.main()
