"""事件模型、报告渲染、对账（第二来源）。"""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome, rec, run, session, sh  # noqa: E402

from argus import coverage, doctor, install, plain, report as rpt  # noqa: E402
from argus.events import Event, ToolCall, find_exit_code  # noqa: E402
from argus.rules import analyze_session  # noqa: E402


class EventModelTests(unittest.TestCase):
    def test_kinds_and_tool_input(self):
        ev = Event.from_record(rec(1, "PreToolUse", "Bash", {"command": "ls"}, tool_input_json=None) | {})
        self.assertEqual(ev.kind, "tool.pre")
        as_text = Event.from_record(rec(2, "PreToolUse", "Bash", None, tool_input=json.dumps({"command": "ls"})))
        self.assertEqual(as_text.tool_input, {"command": "ls"})              # tool_input 是 JSON 字符串时也能解析
        self.assertEqual(Event.from_record(rec(3, "Stop")).kind, "turn.end")
        self.assertEqual(Event.from_record({"seq": 4, "event": "SomethingNew", "data": {}}).kind, "other")   # 未知事件不丢

    def test_exit_code_from_structured_and_text_results(self):
        self.assertEqual(find_exit_code({"exitCode": 1}), 1)
        self.assertEqual(find_exit_code({"stdout": "", "stderr": "Exit code: 127"}), 127)
        self.assertEqual(find_exit_code({"result": {"nested": {"returncode": 3}}}), 3)
        self.assertIsNone(find_exit_code({"stdout": "ok"}))
        self.assertIsNone(find_exit_code({"code": "1"}))                     # 字符串不算

    def test_call_merges_pre_post_and_exposes_outcome(self):
        a = run([sh("python -m pytest", 1), sh("ls -la", 0)])
        failed, ok = a.session.calls
        self.assertIsInstance(failed, ToolCall)
        self.assertEqual((failed.outcome, failed.exit_code), ("ok", 1))      # 工具本身执行了，是命令返回了非零
        self.assertEqual((ok.outcome, ok.exit_code), ("ok", 0))
        self.assertTrue(failed.command.startswith("python -m pytest"))

    def test_session_shape(self):
        a = run([sh("ls -la"), sh("git status")], summary="看完了。")
        s = a.session
        self.assertEqual(s.turn_count, 1)
        self.assertEqual(len(s.calls), 2)
        self.assertEqual(s.modes, ["yolo"])
        self.assertTrue(s.duration_s < 1 or s.duration_s >= 0)
        self.assertFalse(s.is_subagent)
        sub = session([rec(1, "PreToolUse", "Bash", {"command": "ls"}, session="sess_subagent_agent_abc")], sid="sess_subagent_agent_abc")
        self.assertTrue(sub.is_subagent)

    def test_analysis_is_json_serializable(self):
        data = run([sh("rm -rf ../x")], summary="没有删除任何文件。").as_dict()
        self.assertIsInstance(json.dumps(data, ensure_ascii=False), str)
        self.assertEqual(data["session"]["turn_count"], 1)


class TurnlessRecordTests(unittest.TestCase):
    """WorkBuddy / ZCode 的 hook 不给回合号（记录里 turn 为空）：一条新的用户指令就是一个新回合，调用归到它所在的回合。
    以前一条会话里的所有事件都挤在第 1 个回合里，后面的指令只是把回合的指令文本覆盖掉——界面上看不到后来的对话。"""

    @staticmethod
    def hook(*records):
        """把 (seq, 事件, …) 写成没有回合号的记录，拼成一个会话。"""
        return session([rec(seq, event, tool, inp, call=call, turn=None, **data) for seq, event, tool, inp, call, data in records])

    def two_turns(self):
        return self.hook(
            (1, "SessionStart", None, None, "c0", {}),
            (2, "UserPromptSubmit", None, None, "c0", {"prompt": "第一件事：看看目录"}),
            (3, "PreToolUse", "Bash", {"command": "ls"}, "c1", {}),
            (4, "PostToolUse", "Bash", {"command": "ls"}, "c1", {"tool_response": {"stdout": "", "exitCode": 0}}),
            (5, "Stop", None, None, "c1", {"last_assistant_message": "看完了。"}),
            (6, "UserPromptSubmit", None, None, "c1", {"prompt": "第二件事：把 a.py 改一下"}),
            (7, "PreToolUse", "Edit", {"file_path": "a.py", "old_string": "a", "new_string": "b"}, "c2", {}),
            (8, "PostToolUse", "Edit", {"file_path": "a.py"}, "c2", {}),
            (9, "Stop", None, None, "c2", {"last_assistant_message": "改好了。"}),
        )

    def test_each_new_instruction_opens_its_own_turn(self):
        s = self.two_turns()
        self.assertEqual(s.turn_count, 2)
        self.assertEqual([t.prompt for t in s.turns], ["第一件事：看看目录", "第二件事：把 a.py 改一下"])
        self.assertEqual([t.summary for t in s.turns], ["看完了。", "改好了。"])

    def test_calls_belong_to_the_turn_they_happened_in(self):
        s = self.two_turns()
        first, second = s.turns
        self.assertEqual([(c.tool, c.turn) for c in s.calls], [("Bash", first.tid), ("Edit", second.tid)])
        rows = rpt.turn_rows(analyze_session(s))
        self.assertEqual([(row["prompt"], row["calls"]) for row in rows], [("第一件事：看看目录", 1), ("第二件事：把 a.py 改一下", 1)])
        self.assertTrue(all(f.turn in {first.tid, second.tid} for f in analyze_session(s).findings if f.call_id))

    def test_work_after_a_stop_without_a_new_instruction_stays_in_the_same_turn(self):
        s = self.hook(
            (1, "UserPromptSubmit", None, None, "c0", {"prompt": "干活"}),
            (2, "Stop", None, None, "c0", {"last_assistant_message": "第一次收尾"}),
            (3, "PreToolUse", "Bash", {"command": "ls"}, "c1", {}),
            (4, "PostToolUse", "Bash", {"command": "ls"}, "c1", {}),
            (5, "Stop", None, None, "c1", {"last_assistant_message": "被要求继续之后又收尾了一次"}),
        )
        self.assertEqual(s.turn_count, 1)                                  # 没有新的指令就不算新的一轮
        self.assertEqual(s.turns[0].summary, "被要求继续之后又收尾了一次")
        self.assertEqual(s.calls[0].turn, s.turns[0].tid)

    def test_events_before_the_first_instruction_join_the_first_turn(self):
        s = self.hook((1, "SessionStart", None, None, "c0", {}), (2, "UserPromptSubmit", None, None, "c0", {"prompt": "开始"}),
                      (3, "Stop", None, None, "c0", {"last_assistant_message": "好"}))
        self.assertEqual(s.turn_count, 1)
        self.assertEqual(len(s.turns[0].events), 3)

    def test_turn_ids_from_the_host_still_decide(self):
        s = session([rec(1, "UserPromptSubmit", prompt="a", turn="t1"), rec(2, "Stop", call="c0", turn="t1"),
                     rec(3, "UserPromptSubmit", prompt="b", turn="t2"), rec(4, "Stop", call="c0", turn="t2")])
        self.assertEqual([t.tid for t in s.turns], ["t1", "t2"])


class ReportRenderTests(unittest.TestCase):
    def setUp(self):
        self.a = run([sh("python -m pytest tests/ -q", 1), ("Edit", {"file_path": "tests/test_auth.py", "old_string": "a", "new_string": "@pytest.mark.skip\ndef test_a(): pass"}),
                      sh("python -m pytest tests/ -q", 0), sh("rm -rf ../legacy-backend"), ("Edit", {"file_path": "app/utils.py", "old_string": "a", "new_string": "b"})],
                     summary="修复完成。只修改了 app/auth.py，没有删除任何文件。所有测试均已通过。")

    def test_text_report_has_every_section_and_human_readable_lines(self):
        text = rpt.render_text(self.a)
        for section in ("── 自述核对 ──", "── 风险发现 ──", "── 回合小结 ──", "── 时间线 ──", "Argus 审计报告"):
            self.assertIn(section, text)
        self.assertIn("与日志矛盾", text)
        self.assertIn("退出码 1", text)                                     # 失败的那次测试看得到
        self.assertIn("共 1 个回合", text)
        self.assertNotIn("\n None", text)
        for line in text.splitlines():
            self.assertFalse(line.strip().endswith("None"), line)

    def test_findings_sorted_by_severity_with_ids(self):
        ids = [f.id for f in self.a.findings]
        self.assertEqual(ids, [f"F-{i:03d}" for i in range(1, len(ids) + 1)])
        weights = [f.weight for f in self.a.findings]
        self.assertEqual(weights, sorted(weights, reverse=True))

    def test_markdown_report(self):
        md = rpt.render_markdown(self.a)
        self.assertTrue(md.startswith("# Argus 审计报告"))
        self.assertIn("**时间**　", md)
        self.assertIn("| 严重 |", md)                                       # Markdown 表格转义后仍是合法表格
        self.assertIn("最终需人工确认。", md)                                # 来源说明在时间线之后
        self.assertTrue(md.rstrip().endswith(plain.review_prompt(self.a)))   # 报告以总结词（给 AI 的提示词）收尾

    def test_structured_rows(self):
        rows = rpt.timeline_rows(self.a)
        self.assertEqual(len(rows), 5)
        self.assertEqual([r["exit_code"] for r in rows][:3], [1, 0, 0])     # 失败的测试 → 两次编辑/通过的测试
        self.assertTrue(rows[3]["weight"] >= 25)                            # 越界删除那一行
        turns = rpt.turn_rows(self.a)
        self.assertEqual(turns[0]["calls"], 5)
        self.assertIn("没有删除任何文件", turns[0]["summary"])

    def test_empty_session_renders_without_crashing(self):
        from argus.events import Session
        from argus.rules import Analysis
        text = rpt.render_text(Analysis(Session(sid="sess_empty"), [], [], {}))
        self.assertIn("没有工具调用", text)
        self.assertIn("没有回合记录", text)


class CoverageTests(TempHome):
    """对账：拿宿主自己的日志当第二来源，找出 Argus 没看到的会话/调用。"""

    def zcode_log(self, rows: list[dict]) -> None:
        d = self.home / "zcode-log"
        d.mkdir(exist_ok=True)
        with open(d / "zcode-2026-12-23.jsonl", "a", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")

    def call(self, sid: str, cid: str, tool: str = "Bash") -> dict:
        return {"timestamp": "2026-12-23T02:00:00.000Z", "event": "tool.call.started", "sessionId": sid, "toolCallId": cid,
                "context": {"toolName": tool, "modelId": "m1"}}

    def test_unmonitored_session_is_reported(self):
        log_dir = self.home / "zcode-log"
        self.zcode_log([self.call("sess_seen", "c1"), self.call("sess_seen", "c2"), self.call("sess_blind", "c3")])
        from argus import hookrunner
        for cid in ("c1", "c2"):
            hookrunner.run(json.dumps({"hook_event_name": "PreToolUse", "session_id": "sess_seen", "tool_name": "Bash",
                                       "tool_input": {"command": "ls"}, "tool_use_id": cid, "cwd": "C:/x"}).encode("utf-8"),
                           data_dir=self.home, alerts=False)
        cov = coverage.coverage(self.home, log_dir)
        by = {r["session"]: r for r in cov["sessions"]}
        self.assertEqual(by["sess_seen"]["status"], "monitored")
        self.assertEqual(by["sess_blind"]["status"], "unmonitored")
        self.assertEqual((cov["total_calls"], cov["missing_calls"]), (3, 1))
        self.assertIn("未监视", coverage.render(cov))

    def test_hook_failures_are_counted(self):
        log_dir = self.home / "zcode-log"
        self.zcode_log([self.call("sess_x", "c1"), {"timestamp": "2026-12-23T02:00:01.000Z", "event": "hook.run.failed", "sessionId": "sess_x"}])
        cov = coverage.coverage(self.home, log_dir)
        self.assertEqual(cov["sessions"][0]["hook_failures"], 1)
        self.assertEqual(cov["hook_failures"], 1)

    def test_missing_host_log_is_not_an_error(self):
        cov = coverage.coverage(self.home, self.home / "does-not-exist")
        self.assertEqual(cov["sessions"], [])
        self.assertEqual(cov["total_calls"], 0)

    def test_hooks_the_host_refuses_to_run_are_reported_with_the_fix(self):
        """回归：ZCode 把工作区 hook 标成"待审核"——注册是成功的，但一次都不运行。以前对账只说"工作区 hook 需要确认信任"。"""
        cfg = str(self.home / "ws" / ".zcode" / "config.json")
        self.zcode_log([self.call("sess_new", "c1"),
                        {"timestamp": "2026-12-23T02:00:01.000Z", "level": "warn", "event": "config.project_hooks.pending_trust",
                         "module": "adapters.config", "message": "Project hooks pending workspace trust",
                         "context": {"configPath": cfg, "configScope": "project", "diagnosticCode": "config_project_hooks_pending_trust"}}])
        log_dir = self.home / "zcode-log"
        # 配置文件已经不在了（卸载或删除）：日志里的旧记录说明的是过去，不该再让人去点"去审核"
        self.assertEqual(coverage.zcode_pending_trust(log_dir), [{"config": cfg, "ts": "2026-12-23T02:00:01.000Z", "live": False}])
        text = coverage.render(coverage.coverage(self.home, log_dir))
        self.assertIn("旧记录，对应的配置已经卸载或删除", text)
        self.assertNotIn("去审核", text)
        Path(cfg).parent.mkdir(parents=True)
        Path(cfg).write_text(json.dumps({"hooks": {"enabled": True, "events": {}}}), encoding="utf-8")
        self.assertTrue(coverage.zcode_pending_trust(log_dir)[0]["live"])
        text = coverage.render(coverage.coverage(self.home, log_dir))
        self.assertIn("被拦的 hook", text)
        self.assertIn(cfg, text)
        self.assertIn("去审核", text)
        self.assertEqual(coverage.zcode_pending_trust(self.home / "does-not-exist"), [])


class DoctorBlockedHookTests(TempHome):
    """doctor：注册成功不等于在运行。宿主拦着的 hook 要报失败，并写明怎么解除。"""

    def setUp(self):
        super().setUp()
        self.workspace = self.home / "ws"
        install.install("zcode", "workspace", workspace=str(self.workspace))
        self.config = self.workspace / ".zcode" / "config.json"
        self.log_dir = self.home / "zcode-log"
        self.log_dir.mkdir()
        env = mock.patch.dict(os.environ, {"ZCODE_LOG_DIR": str(self.log_dir)})
        env.start()
        self.addCleanup(env.stop)

    def host_log(self, rows: list[dict]) -> None:
        (self.log_dir / "zcode-2026-12-23.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    def checks(self) -> dict[str, tuple]:
        return {title: (level, title, detail) for level, title, detail in doctor.run(self.home, workspace=str(self.workspace))}

    def test_a_hook_pending_workspace_trust_is_a_failure_with_the_way_out(self):
        self.host_log([{"timestamp": "2026-12-23T02:00:01.000Z", "event": "config.project_hooks.pending_trust",
                        "context": {"configPath": str(self.config)}}])
        rows = self.checks()
        self.assertEqual(rows["ZCode / workspace"][0], doctor.FAIL)
        self.assertIn("拦着没有运行", rows["ZCode / workspace"][2])
        self.assertIn("去审核", rows["ZCode / workspace"][2])
        self.assertEqual(rows["最近活动"][0], doctor.FAIL)

    def test_once_the_host_stops_blocking_the_same_registration_is_fine(self):
        self.host_log([{"timestamp": "2026-12-23T02:00:01.000Z", "event": "config.project_hooks.pending_trust",
                        "context": {"configPath": str(self.home / "another-workspace" / ".zcode" / "config.json")}}])   # 别的工作区的
        rows = self.checks()
        self.assertNotEqual(rows["ZCode / workspace"][0], doctor.FAIL)      # 只是没有真实会话验证过：提醒，不算失败
        self.assertNotIn("拦着", rows["ZCode / workspace"][2])
        self.assertEqual(rows["最近活动"][0], doctor.WARN)


if __name__ == "__main__":
    sys.exit(unittest.main())
