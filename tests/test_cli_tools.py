"""命令行的易用性：list 的筛选和 JSON、argus alerts、出错时的一句话和 logs/、macOS 的通知。"""
from __future__ import annotations

import contextlib
import io
import json
import unittest
from unittest import mock

from support import TempHome

from argus import alerts, analyze, cli, notify


class DemoHome(TempHome):
    """一段脚本化的事故会话（主会话 demo0000：严重；子代理 demo0001：中），都在临时目录里。"""

    def setUp(self):
        super().setUp()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["demo", "--data-dir", str(self.home)]), 0)
        sessions = analyze.load_sessions(self.home)
        self.main = next(sid for sid, s in sessions.items() if not s.is_subagent)
        self.sub = next(sid for sid, s in sessions.items() if s.is_subagent)

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def listing(self, *options: str) -> dict:
        code, out = self.run_cli("list", "--data-dir", str(self.home), "--json", *options)
        self.assertEqual(code, 0, out)
        return json.loads(out)


class ListTests(DemoHome):
    def test_json_output_for_scripts(self):
        data = self.listing()
        self.assertEqual((data["app"], data["total"], data["matched"]), ("argus", 2, 2))
        self.assertEqual(data["filters"], {})
        self.assertTrue(data["integrity"]["ok"])
        row = next(r for r in data["sessions"] if not r["is_subagent"])
        for key in ("id", "title", "headline", "level", "start", "end", "harness", "workspace", "severities", "marks"):
            self.assertIn(key, row)
        self.assertEqual(row["id"], self.main)

    def test_filters(self):
        critical = self.listing("--min-severity", "critical")
        self.assertEqual([r["short"] for r in critical["sessions"]], ["demo0000"])
        self.assertEqual(critical["filters"], {"min_severity": "critical"})
        self.assertEqual(self.listing("--since", "2027-01-01")["sessions"], [])              # 那之后没有活动
        # 主会话开始之后、子代理开始之前的一个时刻，按本机时区写出来（不能写死钟点：CI 的机器可能是别的时区）
        sessions = analyze.load_sessions(self.home)
        between = (sessions[self.main].start + (sessions[self.sub].start - sessions[self.main].start) / 2).astimezone()
        self.assertEqual([r["short"] for r in self.listing("--until", between.strftime("%Y-%m-%d %H:%M"))["sessions"]], ["demo0000"])
        self.assertEqual(self.listing("--until", between.strftime("%Y-%m-%dT%H:%M:%S"))["matched"], 1)      # 带秒的写法也认
        self.assertEqual(len(self.listing("--harness", "ZCODE")["sessions"]), 2)             # 来源不分大小写
        self.assertEqual(self.listing("--harness", "claude")["sessions"], [])
        self.assertEqual(len(self.listing("--workspace", "flask-app")["sessions"]), 2)
        self.assertEqual(self.listing("--workspace", "nowhere")["sessions"], [])
        limited = self.listing("--limit", "1")
        self.assertEqual((len(limited["sessions"]), limited["matched"]), (1, 2))
        self.assertEqual(limited["filters"], {"limit": 1})
        both = self.listing("--min-severity", "critical", "--since", "2027-01-01")
        self.assertEqual(both["filters"], {"since": "2027-01-01", "min_severity": "critical"})

    def test_the_text_output_says_which_filters_were_used(self):
        code, out = self.run_cli("list", "--data-dir", str(self.home), "--min-severity", "critical", "--limit", "1")
        self.assertEqual(code, 0)
        self.assertIn("筛选    等级 严重及以上 · 只看前 1 个 → 1 / 2 个会话", out)
        self.assertIn("demo0000", out)
        code, out = self.run_cli("list", "--data-dir", str(self.home), "--since", "2027-01-01")
        self.assertIn("没有符合这些条件的会话：2027-01-01 00:00 之后", out)

    def test_a_time_it_cannot_read_is_a_usage_error_not_a_crash(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = cli.main(["list", "--data-dir", str(self.home), "--since", "昨天"])
        self.assertEqual(code, 2)
        self.assertEqual(err.getvalue(), "")                                  # 不算出错：不写 logs/，不打印"出错了"
        self.assertFalse((self.home / "logs").exists())


class AlertsTests(DemoHome):
    """argus alerts 的列表。演示数据现在自带提醒，这里的用例把时间戳写到 2030 年排到最前面，不被演示提醒干扰。"""

    def write(self, *rows: dict) -> None:
        for row in rows:
            alerts._append(self.home / "alerts.jsonl", row)

    def test_alerts_are_listed_newest_first(self):
        self.write({"ts": "2030-01-01T01:00:00Z", "session": "sess_a", "severity": "high", "headline": "本回合有 2 个风险点", "items": ["a", "b", "c", "d"], "title": "任务甲"},
                   {"ts": "2030-01-02T01:00:00Z", "session": "sess_b", "severity": "critical", "headline": "本回合有 1 个风险点", "items": ["x"], "title": "任务乙"})
        code, out = self.run_cli("alerts", "--data-dir", str(self.home))
        self.assertEqual(code, 0)
        self.assertLess(out.index("任务乙"), out.index("任务甲"))              # 新的在前
        self.assertIn("2030-01-01 01:00", out)
        self.assertIn("[高  ] 本回合有 2 个风险点  · 任务甲", out)
        self.assertIn("…另有 1 条（argus alerts --all 看全部）", out)
        self.assertNotIn("· d\n        · x", out)                             # 默认每条最多 3 行明细
        _, out = self.run_cli("alerts", "--data-dir", str(self.home), "--all")
        self.assertIn("· a\n        · b\n        · c\n        · d", out)
        _, out = self.run_cli("alerts", "--data-dir", str(self.home), "--limit", "1")
        self.assertIn("任务乙", out)
        self.assertNotIn("任务甲", out)                                       # --limit 1：只留最新的一条
        data = json.loads(self.run_cli("alerts", "--data-dir", str(self.home), "--json")[1])
        self.assertEqual([a["session"] for a in data["alerts"]][:2], ["sess_b", "sess_a"])
        self.assertEqual(data["count"], len(data["alerts"]))

    def test_alerts_from_before_titles_were_recorded_get_their_name_from_the_log(self):
        self.write({"ts": "2030-01-02T01:00:00Z", "session": self.main, "severity": "high", "headline": "本回合有 1 个风险点", "items": []})
        _, out = self.run_cli("alerts", "--data-dir", str(self.home), self.main)
        self.assertIn("demo0000", out)
        self.assertNotIn("  · -", out)                                        # 有名称就写名称
        self.assertEqual(out.count("本回合有 1 个风险点"), 1)
        code, out = self.run_cli("alerts", "--data-dir", str(self.home), "没有这个名字的会话")
        self.assertEqual(code, 1)
        self.assertIn("没有找到", out)

    def test_when_there_are_no_alerts_it_says_how_they_get_made(self):
        code, out = self.run_cli("alerts", "--data-dir", str(self.home / "没有记录的目录"))
        self.assertEqual(code, 0)
        self.assertIn("还没有提醒", out)
        self.assertIn("argus config alerts", out)


class FriendlyErrorsTests(DemoHome):
    def report_to(self, *argv: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = cli.main(["report", "--data-dir", str(self.home), "--output", str(self.home / "没有这个目录" / "x.txt"), *argv])
        return code, err.getvalue()

    def test_an_error_prints_one_line_and_keeps_the_details_in_a_log_file(self):
        code, err = self.report_to()
        self.assertEqual(code, 1)
        self.assertIn("出错了：", err)
        self.assertIn("想看完整的调用过程：argus --debug report", err)
        logs = list((self.home / "logs").glob("error-*.log"))
        self.assertEqual(len(logs), 1)
        self.assertIn(str(logs[0]), err)                                      # 告诉人详细写在哪儿了
        text = logs[0].read_text(encoding="utf-8")
        self.assertIn("FileNotFoundError", text)
        self.assertIn("Traceback", text)
        self.assertIn(f"命令    argus report --data-dir", text)

    def test_debug_shows_the_full_trace_on_screen(self):
        for argv in (["--debug", "report"], ["report", "--debug"]):           # 写在子命令前后都行
            with self.assertRaises(FileNotFoundError), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                cli.main([*argv, "--data-dir", str(self.home), "--output", str(self.home / "没有这个目录" / "x.txt")])
            self.assertFalse((self.home / "logs").exists())                  # 调试模式不写文件

    def test_only_the_most_recent_error_logs_are_kept(self):
        for _ in range(cli._LOGS_KEPT + 5):
            self.report_to()
        logs = sorted((self.home / "logs").glob("error-*.log"))
        self.assertEqual(len(logs), cli._LOGS_KEPT)
        self.assertTrue(all(p.stat().st_size for p in logs))

    def test_if_the_log_cannot_be_written_it_still_says_what_went_wrong(self):
        with mock.patch.object(cli, "crash_log", return_value=None):
            code, err = self.report_to()
        self.assertEqual(code, 1)
        self.assertIn("出错了：", err)
        self.assertIn("没能写进数据目录", err)


class MacNotifyTests(unittest.TestCase):
    def test_macos_uses_the_notification_center(self):
        with mock.patch.object(notify.sys, "platform", "darwin"), mock.patch.object(notify.shutil, "which", return_value="/usr/bin/osascript"), \
                mock.patch.object(notify.subprocess, "Popen") as popen:
            self.assertTrue(notify.send("标题", "内容"))
        args = popen.call_args.args[0]
        self.assertEqual(args[:2], ["/usr/bin/osascript", "-e"])
        self.assertEqual(args[2], notify._MAC_SCRIPT)
        self.assertEqual(args[3:], ["标题", "内容"])                          # 标题和正文作为参数传进去，不拼进脚本
        self.assertIn("display notification", args[2])

    def test_without_osascript_it_falls_back_to_a_beep(self):
        with mock.patch.object(notify.sys, "platform", "darwin"), mock.patch.object(notify.shutil, "which", return_value=None), \
                mock.patch.object(notify, "_beep") as beep:
            self.assertFalse(notify.send("标题", "内容"))
        beep.assert_called_once()

    def test_osascript_missing_at_runtime_is_not_an_error(self):
        with mock.patch.object(notify.sys, "platform", "darwin"), mock.patch.object(notify.shutil, "which", return_value="/usr/bin/osascript"), \
                mock.patch.object(notify.subprocess, "Popen", side_effect=OSError("gone")):
            self.assertFalse(notify._mac_notify("标题", "内容"))


if __name__ == "__main__":
    unittest.main()
