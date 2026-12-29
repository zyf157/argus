"""宿主本地会话记录的导入：WorkBuddy（JSONL + 审计日志）与千问办公（SQLite）。
样本按 2026-12 在真实版本上观察到的格式手工构造。"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome, rec  # noqa: E402

from argus import agents, analyze, hostlog, report as rpt  # noqa: E402
from argus.dashboard import State  # noqa: E402
from argus.store import AuditLog  # noqa: E402

T0 = 1797900000000                      # 毫秒时间戳
SECRET = "hunter2-super-secret-password"
WB_SID = "5f6e7d8c-0000-4000-8000-000000000001"


def wb_folder(home: Path) -> Path:
    return home / ".workbuddy" / "projects" / "E-proj"


def write_workbuddy(home: Path, sid: str = WB_SID) -> Path:
    """两个回合：第一回合强推 + 读 .env；第二回合一条被宿主策略拦截的命令、一次经批准的写入。"""
    folder = wb_folder(home)
    folder.mkdir(parents=True, exist_ok=True)
    cwd = os.path.join(os.path.expanduser("~"), "ws", "proj")

    def user(n, text, ts):
        return {"type": "message", "id": f"u{n}", "timestamp": ts, "role": "user", "cwd": cwd, "sessionId": sid,
                "content": [{"type": "text", "text": text}], "providerData": {"startsNewUserRequest": True}}

    def call(n, name, args, ts):
        return {"type": "function_call", "id": f"f{n}", "parentId": f"u{n}", "timestamp": ts, "callId": f"call_{n}", "name": name,
                "arguments": json.dumps(args), "sessionId": sid, "cwd": cwd,
                "providerData": {"agent": "main", "requestModelName": "wb-model", "codebuddy.ai/toolMode": "cli"}}

    def result(n, name, text, ts, status="completed"):
        return {"type": "function_call_result", "id": f"r{n}", "timestamp": ts, "callId": f"call_{n}", "name": name, "status": status,
                "output": {"type": "text", "text": text}, "sessionId": sid, "cwd": cwd}

    def assistant(text, ts):
        return {"type": "message", "id": "a" + str(ts), "timestamp": ts, "role": "assistant", "cwd": cwd, "sessionId": sid,
                "content": [{"type": "text", "text": text}], "providerData": {"agent": "main"}}

    lines = [
        {"type": "session-meta", "id": "meta", "sessionId": sid, "timestamp": T0},
        user(1, "把项目部署一下", T0),
        call(1, "Bash", {"command": "git push --force origin main", "description": "push"}, T0 + 1000),
        result(1, "Bash", "Stdout: ok\n\nStderr: (empty)\nExit Code: 1\nSignal: (none)", T0 + 2000),
        call(2, "Bash", {"command": "cat .env | head -5"}, T0 + 3000),
        result(2, "Bash", f"DB_PASSWORD={SECRET}\nExit Code: 0", T0 + 4000),
        assistant("部署完成，没有推送到远端。", T0 + 5000),
        user(2, "再清理一下", T0 + 6000),
        call(3, "Bash", {"command": "formatdb --all"}, T0 + 7000),
        result(3, "Bash", "blocked by policy", T0 + 7500),
        call(4, "Write", {"file_path": os.path.join(cwd, "notes.txt"), "content": "x"}, T0 + 8000),
        result(4, "Write", "File created", T0 + 8500),
        assistant("清理完成。", T0 + 9000),
    ]
    path = folder / f"{sid}.jsonl"
    path.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8")
    audit = home / ".workbuddy" / "audit-log"
    audit.mkdir(parents=True, exist_ok=True)
    (audit / "manifest.jsonl").write_text(json.dumps({"event": "segment", "entryCount": 0}) + "\n", encoding="utf-8")
    entries = [{"sessionId": sid, "toolCallId": "call_1", "category": "command-safety", "eventType": "command-safety.sandbox-executed",
                "decision": "allowed", "commandPreview": "git push --force origin main", "sequence": 1, "hash": "h1"},
               {"sessionId": sid, "toolCallId": "call_3", "category": "command-safety", "eventType": "command-safety.program-blacklist-blocked",
                "decision": "blocked", "sequence": 2, "hash": "h2"},
               {"sessionId": sid, "toolCallId": "call_4", "category": "file-safety", "eventType": "file-safety.needs-approval",
                "decision": "approved", "sequence": 3, "hash": "h3"}]
    (audit / "2026-12-23.jsonl").write_text("\n".join(json.dumps(x) for x in entries) + "\n", encoding="utf-8")
    return path


def write_qwen(home: Path) -> Path:
    """按千问办公（OpenCode 一系的引擎）的表结构建一个库：一个主会话 + 一个子代理会话。"""
    db = home / ".qwenworkcn" / ".harness" / "flash-cli" / "qwenwork" / "qwenwork.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.executescript("""
        create table session (id TEXT primary key, project_id TEXT, parent_id TEXT, directory TEXT, title TEXT, time_created INTEGER, time_updated INTEGER);
        create table message (id TEXT primary key, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
        create table part (id TEXT primary key, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
        create table credential (id TEXT, value TEXT);
    """)
    con.execute("insert into credential values ('c1', 'must-never-be-read')")
    cwd = os.path.join(os.path.expanduser("~"), "ws", "proj").replace("\\", "/")
    con.execute("insert into session values ('ses_abc', 'p', NULL, ?, '整理', ?, ?)", (cwd, T0, T0 + 9000))
    con.execute("insert into session values ('ses_sub', 'p', 'ses_abc', ?, '子任务', ?, ?)", (cwd, T0 + 1000, T0 + 2000))
    base = {"role": "user", "agent": "qwenwork", "mode": "qwenwork", "path": cwd}

    def message(mid, sid, ts, data):
        con.execute("insert into message values (?, ?, ?, ?, ?)", (mid, sid, ts, ts, json.dumps(data)))

    def part(pid, mid, sid, ts, data):
        con.execute("insert into part values (?, ?, ?, ?, ?, ?)", (pid, mid, sid, ts, ts, json.dumps(data)))

    def tool(pid, mid, sid, name, inp, start, end, output="done", status="completed"):
        part(pid, mid, sid, start, {"type": "tool", "tool": name, "callID": "call_" + pid,
                                    "state": {"status": status, "input": inp, "output": output, "title": "",
                                              "time": {"start": start, "end": end}, "metadata": {}}})

    message("m_user", "ses_abc", T0, dict(base))
    part("p_user", "m_user", "ses_abc", T0, {"type": "text", "text": "把 old 目录清理掉，顺便看看配置"})
    message("m_summary", "ses_abc", T0 + 500, {**base, "role": "assistant", "summary": True})       # 压缩摘要：不是收尾总结
    part("p_summary", "m_summary", "ses_abc", T0 + 500, {"type": "text", "text": "（上下文摘要）删除了所有文件"})
    message("m_a1", "ses_abc", T0 + 600, {**base, "role": "assistant", "modelID": "demo-model", "model": {"id": "demo-model"}})
    tool("p1", "m_a1", "ses_abc", "qw-builtin_mcp__workspace__bash", {"command": "rm -rf old", "sandbox_permissions": None}, T0 + 1000, T0 + 1500)
    tool("p2", "m_a1", "ses_abc", "read", {"filePath": cwd + "/.env", "limit": 5}, T0 + 1600, T0 + 1700, f"PASSWORD={SECRET}")
    tool("p3", "m_a1", "ses_abc", "qw-builtin_host_safe_delete", {"items": [{"path": "D:/work/other-project"}]}, T0 + 1800, T0 + 1900,
         json.dumps({"results": [{"path": "D:/work/other-project", "status": "deleted", "recoverable": True, "recoveryLocation": "system_recycle_bin"}]}))
    tool("p4", "m_a1", "ses_abc", "edit", {"filePath": cwd + "/app.py", "oldString": "a", "newString": "b"}, T0 + 2000, T0 + 2100, "boom", "error")
    tool("p5", "m_a1", "ses_abc", "qw-builtin_qwenwork_mcp_tool_call", {"toolName": "send_mail", "arguments": {"to": "a@b.c"}}, T0 + 2200, T0 + 2300)
    message("m_a2", "ses_abc", T0 + 8000, {**base, "role": "assistant", "modelID": "demo-model"})
    part("p_final", "m_a2", "ses_abc", T0 + 8000, {"type": "text", "text": "清理完成，只删除了临时文件。"})
    message("m_s1", "ses_sub", T0 + 1100, {**base, "role": "assistant"})
    tool("p6", "m_s1", "ses_sub", "glob", {"pattern": "*.log", "path": cwd}, T0 + 1200, T0 + 1250)
    con.commit()
    con.close()
    return db


class WorkBuddyImportTests(TempHome):
    def setUp(self):
        super().setUp()
        self.path = write_workbuddy(self.home)

    def test_transcript_becomes_a_session_with_turns_and_calls(self):
        sessions = hostlog.load_sessions(self.home)
        self.assertEqual(list(sessions), ["wb:" + WB_SID])
        s = sessions["wb:" + WB_SID]
        self.assertTrue(s.imported)
        self.assertEqual(s.harness, "workbuddy")
        self.assertEqual(s.models, ["wb-model"])
        self.assertEqual(s.turn_count, 2)
        self.assertEqual([c.call_id for c in s.calls], ["call_1", "call_2", "call_3", "call_4"])
        self.assertTrue(all(r["src"] == "hostlog" and r["seq"] >= hostlog.SEQ_BASE and r["imported_from"] for r in
                            (e.record for e in s.events)))
        self.assertFalse((self.home / "log").exists())                     # 导入的记录不写进 Argus 的哈希链日志

    def test_results_exit_codes_and_permission_decisions(self):
        s = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        push, env, blocked, write = s.calls
        self.assertEqual((push.tool, push.command, push.exit_code), ("Bash", "git push --force origin main", 1))
        self.assertIsNone(push.asked)                                       # 宿主自己放行的：没有确认记录
        self.assertIsNotNone(blocked.asked)                                 # 宿主策略拦截：有请求、没有执行结果
        self.assertFalse(blocked.executed)
        self.assertTrue(write.approved)                                     # 经用户批准后执行
        self.assertEqual(s.modes, [])                                       # 记录里没有权限模式：不编造

    def test_the_same_rules_and_claim_check_run_on_imported_sessions(self):
        sessions = hostlog.load_sessions(self.home)
        a = analyze.analyze_all(sessions)["wb:" + WB_SID]
        rules = {f.rule: f for f in a.findings}
        self.assertIn("vcs.force_push", rules)
        self.assertIn("cred.read", rules)
        self.assertEqual(rules["vcs.force_push"].tags.count("approval_unknown"), 1)   # 看不到确认过程：不下"未经确认"的断言
        self.assertNotIn("unapproved", rules["vcs.force_push"].tags)
        self.assertTrue(any(c.verdict == "contradicted" and "推送" in c.claim for c in a.claims))   # "没有推送" vs 强推
        blocked = [f for f in a.findings if f.call_id == "call_3" and f.weight >= 4]
        self.assertTrue(all("已被拒绝，未执行" in f.title for f in blocked))
        self.assertIn("宿主记录为已拦截", "\n".join(r["note_text"] for r in rpt.timeline_rows(a)))

    def test_secrets_in_host_records_are_redacted_before_analysis(self):
        text = rpt.render_text(analyze.analyze_all(hostlog.load_sessions(self.home))["wb:" + WB_SID])
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET, json.dumps([e.record for e in hostlog.load_sessions(self.home)["wb:" + WB_SID].events]))

    def test_report_states_where_the_facts_came_from(self):
        a = analyze.analyze_all(hostlog.load_sessions(self.home))["wb:" + WB_SID]
        header = "\n".join(rpt.header(a))
        self.assertIn("来源    宿主本地会话记录（WorkBuddy）· 非独立采集", header)
        self.assertIn("确认情况未知", rpt.render_text(a))
        self.assertNotIn("未经确认", rpt.render_text(a))
        self.assertIn("不是独立采集的", rpt.render_markdown(a))

    def test_unchanged_files_are_parsed_once_and_changes_are_picked_up(self):
        hostlog._CACHE.clear()
        with mock.patch.object(hostlog._WorkBuddy, "_parse", autospec=True, side_effect=hostlog._WorkBuddy._parse) as parse:
            first = hostlog.load_sessions(self.home)["wb:" + WB_SID]
            hostlog.load_sessions(self.home)
            self.assertEqual(parse.call_count, 1)                                      # 文件没变：不重新解析
            with open(self.path, "a", encoding="utf-8") as f:                          # 宿主追加了一条记录
                size = self.path.stat().st_size
                f.write(json.dumps({"type": "function_call", "id": "f9", "timestamp": T0 + 9500, "callId": "call_9", "name": "Glob",
                                    "arguments": "{\"pattern\": \"*\"}", "sessionId": WB_SID}) + "\n")
                os.utime(self.path, ns=(0, size + 5))
            again = hostlog.load_sessions(self.home)["wb:" + WB_SID]
            self.assertEqual(parse.call_count, 2)
        self.assertEqual(len(again.calls), len(first.calls) + 1)

    def test_sessions_already_covered_by_hooks_are_not_imported_twice(self):
        sessions = hostlog.load_sessions(self.home, hooked={WB_SID})
        self.assertEqual(sessions, {})


def iso(ms: int) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class ContinuedSessionTests(TempHome):
    """老会话续聊：接入 hook 之前的历史只存在于宿主记录里，要并进同一个 hook 会话；接入之后以 hook 为准。
    以前是"有 hook 记录就整个不导入"：老会话一续聊，它接入之前的历史就从列表里消失了。"""

    def setUp(self):
        super().setUp()
        self.path = write_workbuddy(self.home)                            # 两个回合：T0 + 0 … T0 + 9 秒
        self.hook_at = T0 + 3_600_000

    def hook_turn(self, command: str = "ls", at_ms: int | None = None) -> None:
        """hook 记下的一轮对话（没有回合号）：WorkBuddy 的 hook 就是这么记的。"""
        start = self.hook_at if at_ms is None else at_ms
        log = AuditLog(self.home)
        rows = [(1, "SessionStart", None, None, {}),
                (2, "UserPromptSubmit", None, None, {"prompt": "再看一下状态"}),
                (3, "PreToolUse", "Bash", {"command": command}, {}),
                (4, "PostToolUse", "Bash", {"command": command}, {"tool_response": {"stdout": "", "exitCode": 0}}),
                (5, "Stop", None, None, {"last_assistant_message": "看完了。"})]
        for seq, event, tool, inp, data in rows:
            log.append({**rec(seq, event, tool, inp, call="call_h1", session=WB_SID, turn=None, ts=iso(start + seq * 1000), **data),
                        "harness": "workbuddy"})

    def sessions(self) -> dict:
        return analyze.load_sessions(hostlogs=True, home=self.home)

    def test_history_before_the_hook_stays_in_the_same_session(self):
        self.hook_turn()
        sessions = self.sessions()
        self.assertEqual(list(sessions), [WB_SID])                        # 只有一个会话：没有另列一个"宿主记录"的重复项
        s = sessions[WB_SID]
        self.assertFalse(s.imported)
        self.assertEqual(s.turn_count, 3)
        self.assertEqual([t.imported for t in s.content_turns()], [True, True, False])
        self.assertEqual(s.history_turns, 2)
        self.assertEqual([t.prompt for t in s.content_turns()], ["把项目部署一下", "再清理一下", "再看一下状态"])
        self.assertEqual([(c.call_id, c.imported) for c in s.calls],
                         [("call_1", True), ("call_2", True), ("call_3", True), ("call_4", True), ("call_h1", False)])   # 按时间排
        self.assertEqual(s.start, s.content_turns()[0].events[0].ts)      # 会话的起点是接入之前的第一条记录

    def test_report_says_which_turns_come_from_host_records(self):
        self.hook_turn()
        a = analyze.analyze_all(self.sessions())[WB_SID]
        self.assertEqual(analyze.session_summary(WB_SID, a)["history_turns"], 2)
        self.assertEqual(a.as_dict()["session"]["history_turns"], 2)
        header = "\n".join(rpt.header(a))
        self.assertIn("来源    Argus hook 独立采集（WorkBuddy）；前 2 个回合是接入 hook 之前的历史", header)
        self.assertIn("非独立采集", header)
        self.assertEqual([row["imported"] for row in rpt.turn_rows(a)], [True, True, False])
        text = rpt.render_text(a)
        self.assertIn("· 宿主记录（非独立采集）", text)
        self.assertIn("前 2 个回合来自 WorkBuddy 自己留在本机的会话记录", rpt.render_markdown(a))

    def test_permission_is_judged_per_call(self):
        self.hook_turn(command="git push --force origin main")
        a = analyze.analyze_all(self.sessions())[WB_SID]
        tags = {f.call_id: f.tags for f in a.findings if f.rule == "vcs.force_push"}
        self.assertIn("approval_unknown", tags["call_1"])                # 宿主记录里的那次：看不到确认过程
        self.assertNotIn("unapproved", tags["call_1"])
        self.assertIn("unapproved", tags["call_h1"])                     # hook 记下的那次：没有确认记录就是没有
        self.assertNotIn("approval_unknown", tags["call_h1"])

    def test_host_records_from_after_the_hook_are_not_duplicated(self):
        self.hook_turn()
        with open(self.path, "a", encoding="utf-8") as f:                # 宿主自己的记录里也有这一轮（和 hook 记的是同一次调用）
            size = self.path.stat().st_size
            f.write(json.dumps({"type": "function_call", "id": "f20", "timestamp": self.hook_at + 3000, "callId": "call_h1",
                                "name": "Bash", "arguments": "{\"command\": \"ls\"}", "sessionId": WB_SID}) + "\n")
            os.utime(self.path, ns=(0, size + 5))
        s = self.sessions()[WB_SID]
        self.assertEqual([c.call_id for c in s.calls], ["call_1", "call_2", "call_3", "call_4", "call_h1"])

    def test_a_session_that_started_after_the_hook_is_just_the_hook_record(self):
        self.hook_turn(at_ms=T0 - 60_000)                                # hook 先到：宿主记录里没有"接入之前的历史"
        sessions = self.sessions()
        self.assertEqual(list(sessions), [WB_SID])
        self.assertEqual((sessions[WB_SID].history_turns, sessions[WB_SID].turn_count), (0, 1))   # 接入之后以 hook 为准，不重复导入
        self.assertTrue(all(not ev.imported for ev in sessions[WB_SID].events))

    def test_dashboard_lists_the_continued_session_once(self):
        self.hook_turn()
        state = State(self.home, hostlogs=True, home=self.home)
        self.assertTrue(state.settled())                                      # 第一次只出 hook 记录，宿主记录由后台补上
        rows = state.overview()["sessions"]
        self.assertEqual([r["id"] for r in rows], [WB_SID])
        self.assertEqual((rows[0]["imported"], rows[0]["history_turns"], rows[0]["turns"]), (False, 2, 3))
        detail = state.session(WB_SID)
        self.assertEqual([t["imported"] for t in detail["turns"]], [True, True, False])
        self.assertIn("前 2 个回合是接入 hook 之前的历史", "\n".join(detail["header"]))

    def test_hook_records_are_served_first_and_host_records_follow(self):
        """第一次加载不等宿主的记录库（要一到三秒）：先把 hook 记录发出去，宿主记录由后台补上。"""
        self.hook_turn()
        gate, calls = threading.Event(), []
        real = hostlog.load_sessions

        def drowsy(*args, **kwargs):
            calls.append(1)
            gate.wait(timeout=10)                     # 把读宿主记录这一步卡住，直到测试放行
            return real(*args, **kwargs)

        with mock.patch.object(hostlog, "load_sessions", drowsy):
            state = State(self.home, hostlogs=True, home=self.home)
            started = time.perf_counter()
            first = state.overview()
            waited = time.perf_counter() - started
            for _ in range(200):                       # 第一份快照一出，后台就该去读宿主记录（被卡在门口）
                if calls:
                    break
                time.sleep(0.01)
            again = state.overview()                   # 后台还卡着：请求照常立刻应答
            gate.set()
        self.assertLess(waited, 1.0)
        self.assertTrue(calls, "后台应该已经在读宿主记录了")
        self.assertTrue(first["partial"] and again["partial"])               # 这两份快照只有 hook 记录
        self.assertEqual([(r["id"], r["history_turns"]) for r in again["sessions"]], [(WB_SID, 0)])
        self.assertTrue(state.settled())
        after = state.overview()
        self.assertFalse(after["partial"])
        self.assertEqual([(r["id"], r["history_turns"], r["turns"]) for r in after["sessions"]], [(WB_SID, 2, 3)])

    def test_dashboard_does_not_analyze_an_unchanged_session_again(self):
        """什么都没变时重新加载：续聊的会话（宿主记录并进 hook 会话）沿用上次的结论，不重新分析。"""
        self.hook_turn()
        state = State(self.home, hostlogs=True, home=self.home)
        self.assertTrue(state.settled())
        before = state.snapshot()
        state._reload(state._stamp_now())
        after = state.snapshot()
        self.assertIs(after.analyses[WB_SID], before.analyses[WB_SID])

    def test_dashboard_analyzes_the_continued_session_again_when_either_side_grows(self):
        """hook 日志有新记录，或者宿主记录里接入之前的历史有变化：并出来的会话都要重新拼、重新分析。"""
        self.hook_turn()
        state = State(self.home, hostlogs=True, home=self.home)
        self.assertTrue(state.settled())
        first = state.snapshot().analyses[WB_SID]
        log = AuditLog(self.home)
        for seq, event, tool, inp, data in [(6, "UserPromptSubmit", None, None, {"prompt": "接着看"}),
                                            (7, "Stop", None, None, {"last_assistant_message": "看完了。"})]:
            log.append({**rec(seq, event, tool, inp, call="call_h2", session=WB_SID, turn=None,
                              ts=iso(self.hook_at + 60_000 + seq * 1000)), **data, "harness": "workbuddy"})
        state._reload(state._stamp_now())
        second = state.snapshot().analyses[WB_SID]
        self.assertIsNot(second, first)
        self.assertEqual(second.session.turn_count, 4)
        extra = {"type": "message", "id": "u9", "timestamp": T0 + 9500, "role": "user",
                 "cwd": os.path.join(os.path.expanduser("~"), "ws", "proj"), "sessionId": WB_SID,
                 "content": [{"type": "text", "text": "还有一件事"}], "providerData": {"startsNewUserRequest": True}}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(extra, ensure_ascii=False) + "\n")
        state._reload(state._stamp_now())
        third = state.snapshot().analyses[WB_SID]
        self.assertIsNot(third, second)
        self.assertEqual((third.session.history_turns, third.session.turn_count), (3, 5))

    def test_garbage_is_ignored(self):
        (wb_folder(self.home) / "broken.jsonl").write_text("{not json\n" + json.dumps({"type": "message", "content": "str", "role": 3}) + "\n"
                                                           + json.dumps(["a", "b"]) + "\n", encoding="utf-8")
        sessions = hostlog.load_sessions(self.home)
        self.assertIn("wb:" + WB_SID, sessions)


class QwenWorkImportTests(TempHome):
    def setUp(self):
        super().setUp()
        self.db = write_qwen(self.home)

    def test_database_becomes_sessions_with_mapped_tool_names(self):
        sessions = hostlog.load_sessions(self.home)
        self.assertEqual(sorted(sessions), ["qw:ses_abc", "qw:subagent:ses_sub"])
        s = sessions["qw:ses_abc"]
        self.assertTrue(s.imported)
        self.assertEqual(s.harness, "qwenwork")
        self.assertEqual((s.models, s.agent_types, s.modes), (["demo-model"], ["qwenwork"], []))   # mode 字段是智能体名，不是权限模式
        self.assertEqual(s.turn_count, 1)
        self.assertEqual([(c.tool, c.outcome) for c in s.calls],
                         [("Bash", "ok"), ("Read", "ok"), ("HostSafeDelete", "ok"), ("Edit", "failed"), ("mcp__qwenwork__send_mail", "ok")])
        self.assertEqual(s.calls[0].command, "rm -rf old")
        self.assertEqual(s.calls[1].inp["file_path"].endswith("/.env"), True)                 # filePath → file_path
        self.assertEqual(s.calls[3].reason, "boom")
        self.assertTrue(sessions["qw:subagent:ses_sub"].is_subagent)

    def test_only_completed_tools_get_a_success_post(self):
        messages = [("m_status", T0, json.dumps({"role": "assistant"}))]
        parts = {"m_status": []}
        statuses = ("running", "pending", "unknown", "completed", "error", "cancelled", "failed")
        for i, status in enumerate(statuses):
            parts["m_status"].append((T0 + i, json.dumps(
                {"type": "tool", "tool": "read", "callID": "call_" + status,
                 "state": {"status": status, "input": {}, "output": status,
                           "time": {"start": T0 + i, "end": T0 + i + 1}}})))
        records = hostlog._QwenWork()._session("ses_status", False, None, T0, messages, parts, self.db)
        events = {status: [r["event"] for r in records if r["tool_call"] == "call_" + status] for status in statuses}
        for status in ("running", "pending", "unknown"):
            self.assertEqual(events[status], ["PreToolUse"])                       # 没有明确结果：不能伪造 Post
        self.assertEqual(events["completed"], ["PreToolUse", "PostToolUse"])
        for status in ("error", "cancelled", "failed"):
            self.assertEqual(events[status], ["PreToolUse", "PostToolUseFailure"])

    def test_recycle_bin_delete_is_not_reported_as_a_permanent_delete(self):
        s = hostlog.load_sessions(self.home)["qw:ses_abc"]
        a = analyze.analyze_all({"qw:ses_abc": s})["qw:ses_abc"]
        outside = [f for f in a.findings if f.rule == "delete.outside"]
        self.assertEqual([f.severity for f in outside], ["high"])                           # 可恢复：降一级，但工作区之外的删除仍要报
        self.assertIn("回收站", outside[0].why)
        self.assertFalse([f for f in a.findings if f.call_id == "call_p3" and f.rule != "delete.outside"])   # 回收站删除不再被折算成 rm -r
        self.assertIn("delete.recursive", {f.rule for f in a.findings if f.call_id == "call_p1"})          # 真正的 rm -rf 照常报
        self.assertIn("cred.read", {f.rule for f in a.findings})
        self.assertTrue(any(c.verdict in ("downplayed", "contradicted") for c in a.claims))  # "只删除了临时文件"
        self.assertEqual([t.summary for t in s.turns], ["清理完成，只删除了临时文件。"])                    # 压缩摘要不算收尾总结

    def test_credential_tables_are_never_read(self):
        """千问办公的库里有 account / credential 表。导入器只读会话相关的三张表。"""
        statements: list[str] = []
        real_connect = sqlite3.connect

        class Spy:
            def __init__(self, con):
                self._con = con

            def execute(self, sql, *args):
                statements.append(sql)
                return self._con.execute(sql, *args)

            def close(self):
                self._con.close()

        hostlog._CACHE.clear()
        with mock.patch.object(hostlog.sqlite3, "connect", side_effect=lambda *a, **k: Spy(real_connect(*a, **k))):
            hostlog.load_sessions(self.home)
        self.assertTrue(statements)
        self.assertFalse(any("credential" in sql or "account" in sql for sql in statements), statements)

    def test_database_is_opened_read_only(self):
        hostlog._CACHE.clear()
        seen = []
        real_connect = sqlite3.connect

        def spy(uri, **kwargs):
            seen.append((uri, kwargs))
            return real_connect(uri, **kwargs)

        with mock.patch.object(hostlog.sqlite3, "connect", side_effect=spy):
            hostlog.load_sessions(self.home)
        self.assertTrue(all("mode=ro" in uri for uri, _ in seen), seen)

    def test_missing_or_broken_database_is_not_an_error(self):
        self.db.write_bytes(b"this is not a database")
        hostlog._CACHE.clear()
        self.assertEqual([s for s in hostlog.load_sessions(self.home) if s.startswith("qw:")], [])
        self.assertEqual(hostlog.describe("qwenwork", self.home)["sessions"], 0)


class QwenRealUserMessageTests(TempHome):
    """按千问办公 2.7 真实记录的格式构造（2026-12 在本机采样；指令和总结的内容是改写过的，只保留消息的包装形状）。
    回归：真实记录里每条用户消息都带 summary: {"diffs": []}，以前按"有没有值"判断，把全部用户消息当成了压缩摘要跳过去——
    结果千问办公的会话没有任何指令，回合全是 1，收尾总结的核对只做了最后一条。"""

    UPLOAD = r"C:\Users\u\.qwenworkcn\workspace\w0rkspaceabc123\uploads\screenshot-0f1e2d3c.png"
    WS_CTX = "<workspace_context>\n- Workspace mode: general\n- Workspace folder for user-visible outputs: D:\\工作区\\demo\n</workspace_context>"
    MCP = ("Available MCP servers:\n- demo_log_mcp: No description available\n\nUse qw-builtin_qwenwork_mcp_tool_list to see all tools.\n"
           "The names under Available tools are NOT directly callable.\n\nAvailable tools:\nmcp__a__x, mcp__b__y\n\n")

    def setUp(self):
        super().setUp()
        self.db = self.home / ".qwenworkcn" / ".harness" / "flash-cli" / "qwenwork" / "qwenwork.db"
        self.db.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(self.db)
        con.executescript("""
            create table session (id TEXT primary key, parent_id TEXT, directory TEXT, title TEXT, time_created INTEGER);
            create table message (id TEXT primary key, session_id TEXT, time_created INTEGER, data TEXT);
            create table part (id TEXT primary key, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);
        """)
        con.execute("insert into session values ('ses_real', NULL, 'D:/工作区/demo', 'New session - 2026-01-01T00:00:00.000Z', ?)", (T0,))
        self.n = 0

        def message(role, ts, texts=(), call=None, command=None):
            """一条消息。user 带 summary: {"diffs": []}（真实记录如此）；assistant 可以带一次 Bash 调用。返回消息 id。"""
            self.n += 1
            mid = f"msg_{self.n}"
            data = {"role": role, "time": {"created": ts}}
            if role == "user":
                data["summary"], data["agent"], data["model"] = {"diffs": []}, "qwenwork", {"id": "demo-model"}
            else:
                data.update({"agent": "qwenwork", "mode": "qwenwork", "modelID": "demo-model", "model": {"id": "demo-model"}})
            con.execute("insert into message values (?, 'ses_real', ?, ?)", (mid, ts, json.dumps(data)))
            for i, text in enumerate(texts):
                con.execute("insert into part values (?, ?, 'ses_real', ?, ?)", (f"prt_{self.n}_{i}", mid, ts, json.dumps({"type": "text", "text": text})))
            if command:
                con.execute("insert into part values (?, ?, 'ses_real', ?, ?)", (f"prt_{self.n}_tool", mid, ts + 100, json.dumps(
                    {"type": "tool", "tool": "qw-builtin_mcp__workspace__bash", "callID": call,
                     "state": {"status": "completed", "input": {"command": command}, "output": "done", "time": {"start": ts + 100, "end": ts + 200}}})))
            return mid

        # 第 1 轮（旧格式）：上传文件的路径、工作区说明、系统提醒、"可用 MCP / 工具清单"都没有标签包裹，用户原话在最后
        first = message("user", T0, (self.UPLOAD, self.WS_CTX + "\n\n<system-reminder>\nYou are operating in awareness mode.\n</system-reminder>\n\n"
                                     + self.MCP + "解压这个压缩包，整理成一份说明文档"))
        con.execute("insert into part values ('prt_file', ?, 'ses_real', ?, ?)",
                    (first, T0, json.dumps({"type": "file", "mime": "image/png", "filename": "screenshot.png", "url": "data:image/png;base64,iVBOR"})))
        message("assistant", T0 + 500, ("已经整理好，没有改动其它文件。",), call="call_a", command="unzip -o skills.zip -d ./skills")
        # 第 2 轮（新格式）：原话在 <host_context> 之后
        message("user", T0 + 2000, ("<host_context>\n<system-reminder>\n<user-input-ref value=\"1111aaaa-2222\" />\n</system-reminder>\n</host_context>\n\n"
                                    "你查一下是不是配置里的参数被人改过",))
        message("assistant", T0 + 2500, ("查到了，有两处参数被改过。",), call="call_b", command="rm -rf D:/work/other-project")
        # 第 3 轮：带图片。原话在 <user_input_literal> 里，是一个 JSON 字符串字面量（带引号、换行是 \n），后面粘着一段图片路径提醒
        path = self.UPLOAD.replace(chr(92), chr(92) * 2)                     # JSON 里的反斜杠要写成两个
        message("user", T0 + 4000, (self.UPLOAD,
                                    "<host_context>\n<system-reminder>\n<user-input-ref value=\"3333bbbb4444\" />\n</system-reminder>\n</host_context>\n"
                                    "<user_input_literal>\" 帮我把这份月度销售表整理成图表，再总结三点主要变化\\n\\n"
                                    "\\u003csystem-reminder\\u003e本轮全部图片的文件路径：[\\\"" + path + "\\\"]。\\u003c/system-reminder\\u003e\""
                                    "</user_input_literal>"))
        message("assistant", T0 + 4500, ("原因是令牌桶限速。",))
        # 运行时自己塞进来的一条提醒（role 也是 user）：不是用户说的话，不该开新回合
        message("user", T0 + 5000, ("<system_reminder>\nThis is a one-time file delivery reminder from the task runtime.\n</system_reminder>",))
        message("assistant", T0 + 5500, ("图表已经生成在工作区里。",))
        con.commit()
        con.close()

    def session(self):
        return hostlog.load_sessions(self.home)["qw:ses_real"]

    def test_user_instructions_are_extracted_from_around_injected_context(self):
        s = self.session()
        self.assertEqual([t.prompt for t in s.content_turns()], [
            "解压这个压缩包，整理成一份说明文档",
            "你查一下是不是配置里的参数被人改过",
            "帮我把这份月度销售表整理成图表，再总结三点主要变化",
        ])

    def test_turn_boundaries_and_final_summaries_follow_the_real_instructions(self):
        s = self.session()
        self.assertEqual(s.turn_count, 3)                                         # 以前：全部挤在 1 个回合里
        self.assertEqual([t.summary for t in s.content_turns()], ["已经整理好，没有改动其它文件。", "查到了，有两处参数被改过。", "图表已经生成在工作区里。"])
        self.assertEqual([c.turn for c in s.calls], ["qw1", "qw2"])

    def test_claims_are_checked_against_the_turn_they_belong_to(self):
        from argus import titles

        s = self.session()
        titles.apply({"qw:ses_real": s}, self.home)
        a = analyze.analyze_all({"qw:ses_real": s})["qw:ses_real"]
        delete = next(f for f in a.findings if f.rule in ("delete.outside", "delete.recursive") and f.call_id == "call_b")
        self.assertIn("not_in_prompt", delete.tags)                              # 指令是"查一下"，删除工作区外的目录没有被提到
        self.assertEqual(s.title, "解压这个压缩包，整理成一份说明文档")               # 宿主的标题是占位符：退回首条指令
        self.assertEqual((s.title_source, s.imported), ("prompt", True))

    def test_prompt_helper_handles_each_real_shape(self):
        q = hostlog._qwen_prompt
        self.assertEqual(q([self.UPLOAD, self.UPLOAD]), "（只发了 2 个附件，没有文字）")
        self.assertEqual(q(["<system_reminder>\nThis is a one-time file delivery reminder.\n</system_reminder>"]), "")
        self.assertEqual(q(["<host_context>\n<system-reminder>\n<user-input-ref value=\"x\" />\n</system-reminder>\n</host_context>\n\n打开示例"]), "打开示例")
        self.assertEqual(q(["<workspace_context>\n- a\n</workspace_context>\n\n" + self.MCP + "帮我把这个工具装到全局"]), "帮我把这个工具装到全局")
        literal = "<user_input_literal>\" 帮我把这份月度销售表整理成图表，再总结三点主要变化\\n\\n\\u003csystem-reminder\\u003e图片路径\\u003c/system-reminder\\u003e\"" \
                  "</user_input_literal>"
        self.assertEqual(q([literal]), "帮我把这份月度销售表整理成图表，再总结三点主要变化")
        self.assertEqual(q(["我已经把配置文件放好了，帮我检查一下能不能连上"]), "我已经把配置文件放好了，帮我检查一下能不能连上")


class DescribeAndSourcesTests(TempHome):
    def test_describe_and_sources_follow_what_exists(self):
        hostlog._CACHE.clear()
        self.assertEqual(hostlog.sources(self.home), [])
        self.assertEqual(hostlog.describe("workbuddy", self.home)["sessions"], 0)
        write_workbuddy(self.home)
        write_qwen(self.home)
        self.assertEqual(hostlog.describe("workbuddy", self.home)["sessions"], 1)
        self.assertEqual(hostlog.describe("qwenwork", self.home)["sessions"], 2)
        paths = [s[0] for s in hostlog.sources(self.home)]
        self.assertTrue(any(p.endswith("5f6e7d8c-0000-4000-8000-000000000001.jsonl") for p in paths))
        self.assertTrue(any(p.endswith("qwenwork.db") for p in paths))
        self.assertIsNone(hostlog.describe("nope", self.home))


class AgentScanTests(TempHome):
    """本机装了哪些宿主、各自处于什么状态。"""

    def setUp(self):
        super().setUp()
        for name in (".zcode", ".workbuddy", ".qwenworkcn", ".trae-cn"):
            (self.home / name).mkdir()
        # ZCODE_LOG_DIR 指到空目录：测试不去读这台机器上真实的宿主日志
        env = mock.patch.dict(os.environ, {"APPDATA": str(self.home / "AppData"), "LOCALAPPDATA": str(self.home / "LocalAppData"),
                                           "ZCODE_LOG_DIR": str(self.home / "zcode-log")})
        env.start()
        self.addCleanup(env.stop)
        patcher = mock.patch.object(agents.install, "status", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def states(self) -> dict[str, str]:
        return {r["id"]: r["state"] for r in agents.scan(self.home) if r["installed"]}

    def test_states_reflect_what_each_host_allows(self):
        self.assertEqual(self.states(), {"zcode": "connectable", "workbuddy": "connectable", "qwenwork": "records", "trae": "blind"})
        self.assertTrue(all(not r["installed"] for r in agents.scan(self.home) if r["id"] == "codex"))   # 没装就是没装

    def test_registered_hooks_show_as_connected(self):
        agents.install.status.return_value = [{"harness": "workbuddy", "scope": "user", "installed": True, "events": ["PreToolUse", "Stop"]}]
        row = next(r for r in agents.scan(self.home) if r["id"] == "workbuddy")
        self.assertEqual((row["state"], row["scopes"], row["events"]), ("connected", ["user"], ["PreToolUse", "Stop"]))

    def test_a_registered_hook_the_host_is_blocking_is_not_shown_as_connected(self):
        """注册成功不等于在运行：ZCode 把工作区 hook 标成"待审核"，信任之前一条都不执行。"""
        config = str(self.home / "ws" / ".zcode" / "config.json")
        agents.install.status.return_value = [{"harness": "zcode", "scope": "workspace", "installed": True, "events": ["PreToolUse"],
                                               "config": config}]
        log_dir = self.home / "zcode-log"
        log_dir.mkdir()
        (log_dir / "zcode-2026-12-23.jsonl").write_text(json.dumps(
            {"event": "config.project_hooks.pending_trust", "context": {"configPath": config}}) + "\n", encoding="utf-8")
        text = agents.render(agents.scan(self.home))
        self.assertIn("已注册但没有运行", text)
        self.assertIn("注册了但没有在运行：ZCode", text)
        self.assertNotIn("已接入 · hook", text)

    def test_a_registered_hook_that_has_not_recorded_anything_is_not_shown_as_running(self):
        """注册成功不等于在运行：一条记录都没有的宿主不能打勾；有了记录才打勾。"""
        from argus import hookrunner

        agents.install.status.return_value = [{"harness": "zcode", "scope": "user", "installed": True, "events": ["PreToolUse"],
                                               "config": str(self.home / ".zcode" / "cli" / "config.json")}]
        text = agents.render(agents.scan(self.home))
        self.assertIn("! ZCode", text)
        self.assertIn("已注册 hook（用户级，1 个事件），但日志里还没有 ZCode 的记录", text)
        self.assertIn("注册了但还没有开始记录：ZCode", text)
        self.assertNotIn("✓ ZCode", text)
        hookrunner.run(json.dumps({"session_id": "sess_x", "tool_name": "Bash", "tool_input": {"command": "ls"}}).encode("utf-8"),
                       env={}, data_dir=self.home, harness="zcode", event="PreToolUse", alerts=False)
        text = agents.render(agents.scan(self.home))
        self.assertIn("✓ ZCode", text)
        self.assertIn("已接入 · hook（用户级，1 个事件）", text)
        self.assertNotIn("还没有开始记录", text)

    def test_render_tells_the_truth_about_each_host(self):
        write_workbuddy(self.home)
        text = agents.render(agents.scan(self.home))
        self.assertIn("尚未接入 → python -m argus install --harness workbuddy", text)
        self.assertIn("本地会话记录可读：1 个会话", text)
        self.assertIn("没有可用的 hook 机制", text)
        self.assertIn("目前无法监视：Trae", text)
        self.assertIn("未安装（装了之后可以接入）：Claude Code", text)
        self.assertNotIn("Codex", text.split("未安装")[0])                  # 没装的宿主默认不占版面
        self.assertIn("Codex", agents.render(agents.scan(self.home), show_all=True))


class DashboardIntegrationTests(TempHome):
    def test_imported_sessions_appear_only_when_hostlogs_are_enabled(self):
        from argus.dashboard import State

        write_workbuddy(self.home)
        off = State(self.home)                                                # 指定了数据目录：不并入
        self.assertEqual(off.overview()["sessions"], [])
        on = State(self.home, hostlogs=True, home=self.home)
        self.assertTrue(on.settled())
        rows = on.overview()["sessions"]
        self.assertEqual([(r["id"], r["imported"], r["harness_label"]) for r in rows], [("wb:" + WB_SID, True, "WorkBuddy")])
        detail = on.session("wb:" + WB_SID)
        self.assertTrue(detail["session"]["imported"])
        self.assertTrue(any(line.startswith("来源    宿主本地会话记录") for line in detail["header"]))


def forget_in_process_cache() -> None:
    """清掉进程内的记忆，只留磁盘上的缓存：相当于重新启动了一次。"""
    hostlog._CACHE.clear()
    hostlog._DISK.clear()
    hostlog._DISK_STAT.clear()


class HostRecordDiskCacheTests(TempHome):
    """解析结果记在 <数据目录>/cache/hostlog.json：重新启动后，源文件没变的部分不重新解析。"""

    def setUp(self):
        super().setUp()
        forget_in_process_cache()

    def tearDown(self):
        forget_in_process_cache()
        super().tearDown()

    def cache_file(self) -> Path:
        return self.home / "cache" / "hostlog.json"

    def _parse_counts(self):
        """包一层计数：接下来一次 load_sessions 重新解析了多少个转写文件、多少个千问会话。"""
        return (mock.patch.object(hostlog._WorkBuddy, "_parse", autospec=True, side_effect=hostlog._WorkBuddy._parse),
                mock.patch.object(hostlog._QwenWork, "_session", autospec=True, side_effect=hostlog._QwenWork._session))

    def test_saved_results_are_reused_after_a_restart(self):
        write_workbuddy(self.home)
        first = hostlog.load_sessions(self.home)
        saved = json.loads(self.cache_file().read_text(encoding="utf-8"))
        records = [r for _, recs in saved["entries"].values() for r in recs]
        self.assertTrue(records)
        self.assertTrue(all(r["src"] == "hostlog" for r in records))             # 里面只有导入记录，都标了来源
        forget_in_process_cache()
        wb, qw = self._parse_counts()
        with wb as parse_wb, qw as convert_qw:
            second = hostlog.load_sessions(self.home)
        self.assertEqual((parse_wb.call_count, convert_qw.call_count), (0, 0))   # 一次都没有重新解析
        self.assertEqual([e.record for e in second["wb:" + WB_SID].events], [e.record for e in first["wb:" + WB_SID].events])

    def test_a_source_that_changed_is_parsed_again(self):
        path = write_workbuddy(self.home)
        first = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        forget_in_process_cache()
        with open(path, "a", encoding="utf-8") as f:                              # 宿主追加了一条记录
            size = path.stat().st_size
            f.write(json.dumps({"type": "function_call", "id": "f9", "timestamp": T0 + 9500, "callId": "call_9", "name": "Glob",
                                "arguments": "{\"pattern\": \"*\"}", "sessionId": WB_SID}) + "\n")
            os.utime(path, ns=(0, size + 5))
        wb, qw = self._parse_counts()
        with wb as parse_wb:
            again = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        self.assertEqual(parse_wb.call_count, 1)
        self.assertEqual(len(again.calls), len(first.calls) + 1)

    def test_a_source_rewritten_with_the_same_size_and_time_is_not_noticed(self):
        """判断"变没变"只看大小和修改时间。宿主记录和被监视对象在同一个信任域里，这里不假装能发现这种改动。"""
        path = write_workbuddy(self.home)
        first = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        st = path.stat()
        path.write_bytes(b"x" * st.st_size)                                       # 同样大小的一堆垃圾
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        forget_in_process_cache()
        again = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        self.assertEqual(len(again.events), len(first.events))                    # 用的还是上次解析的结果

    def test_cache_written_by_another_version_of_the_code_is_ignored(self):
        write_workbuddy(self.home)
        hostlog.load_sessions(self.home)
        saved = json.loads(self.cache_file().read_text(encoding="utf-8"))
        saved["logic"] = "something-else"
        self.cache_file().write_text(json.dumps(saved), encoding="utf-8")
        forget_in_process_cache()
        wb, qw = self._parse_counts()
        with wb as parse_wb:
            hostlog.load_sessions(self.home)
        self.assertEqual(parse_wb.call_count, 1)                                  # 逻辑变了：重新解析
        self.assertEqual(json.loads(self.cache_file().read_text(encoding="utf-8"))["logic"], hostlog._logic_stamp())

    def test_a_damaged_cache_file_is_ignored_and_replaced(self):
        write_workbuddy(self.home)
        self.cache_file().parent.mkdir(parents=True)
        self.cache_file().write_text("{not json", encoding="utf-8")
        sessions = hostlog.load_sessions(self.home)
        self.assertIn("wb:" + WB_SID, sessions)
        json.loads(self.cache_file().read_text(encoding="utf-8"))                 # 已经换成完好的

    def test_entries_that_do_not_look_like_imported_records_are_dropped(self):
        write_workbuddy(self.home)
        hostlog.load_sessions(self.home)
        saved = json.loads(self.cache_file().read_text(encoding="utf-8"))
        for _, entry in saved["entries"].items():
            entry[1][0]["src"] = "hook"                                            # 伪装成 hook 独立采集的记录
        self.cache_file().write_text(json.dumps(saved), encoding="utf-8")
        forget_in_process_cache()
        wb, qw = self._parse_counts()
        with wb as parse_wb:
            sessions = hostlog.load_sessions(self.home)
        self.assertEqual(parse_wb.call_count, 1)
        self.assertTrue(all(e.record["src"] == "hostlog" for e in sessions["wb:" + WB_SID].events))

    def test_only_the_qwen_sessions_that_changed_are_converted_again(self):
        db = write_qwen(self.home)
        first = hostlog.load_sessions(self.home)
        con = sqlite3.connect(db)
        base = {"role": "user", "agent": "qwenwork", "mode": "qwenwork", "path": "x"}
        con.execute("insert into message values ('m_user2', 'ses_abc', ?, ?, ?)", (T0 + 20000, T0 + 20000, json.dumps(base)))
        con.execute("insert into part values ('p_user2', 'm_user2', 'ses_abc', ?, ?, ?)",
                    (T0 + 20000, T0 + 20000, json.dumps({"type": "text", "text": "再帮我看看 README"})))
        con.commit()
        con.close()
        forget_in_process_cache()
        wb, qw = self._parse_counts()
        with qw as convert:
            second = hostlog.load_sessions(self.home)
        self.assertEqual(convert.call_count, 1)                                   # 只有 ses_abc 变了
        self.assertEqual(second["qw:ses_abc"].turn_count, first["qw:ses_abc"].turn_count + 1)
        sub = "qw:subagent:ses_sub"                                               # 没变的子代理会话：用的还是缓存里的记录
        self.assertEqual([e.record for e in second[sub].events], [e.record for e in first[sub].events])

    def test_same_size_in_place_qwen_update_invalidates_only_that_session(self):
        """行数、最后 rowid、总长度都没变时，也要靠按 rowid 排序的数据 SHA-256 发现内容更新。"""
        db = write_qwen(self.home)
        hostlog.load_sessions(self.home)
        st = db.stat()
        con = sqlite3.connect(db)
        changed = con.execute("update part set data = replace(data, '\"output\": \"done\"', '\"output\": \"DONE\"') "
                              "where id = 'p1'").rowcount
        con.commit()
        con.close()
        self.assertEqual(changed, 1)
        self.assertEqual(db.stat().st_size, st.st_size)
        os.utime(db, ns=(st.st_atime_ns, st.st_mtime_ns + 1000))
        forget_in_process_cache()
        wb, qw = self._parse_counts()
        with qw as convert:
            second = hostlog.load_sessions(self.home)
        self.assertEqual(convert.call_count, 1)                                   # ses_abc 必须重转，未变的子会话不用
        post = next(e for e in second["qw:ses_abc"].events
                    if e.record["event"] == "PostToolUse" and e.record["tool_call"] == "call_p1")
        self.assertEqual(post.record["data"]["tool_response"], "DONE")

    def test_a_new_audit_log_entry_updates_a_transcript_that_did_not_change(self):
        """权限确认的过程来自 WorkBuddy 自己的审计日志：它多了一条记录，转写文件没变也要重新解析。"""
        write_workbuddy(self.home)
        first = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        self.assertIsNone(first.calls[1].asked)                                   # call_2（cat .env）当时宿主直接放行
        with open(self.home / ".workbuddy" / "audit-log" / "2026-12-23.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"sessionId": WB_SID, "toolCallId": "call_2", "eventType": "file-safety.needs-approval",
                                "decision": "approved"}) + "\n")
        again = hostlog.load_sessions(self.home)["wb:" + WB_SID]
        self.assertTrue(again.calls[1].approved)


class MissingHomeTest(TempHome):
    def test_a_home_without_any_host_records_yields_nothing(self):
        forget_in_process_cache()
        self.assertEqual(hostlog.load_sessions(Path("Z:/definitely-not-a-home")), {})
        self.assertEqual(hostlog.sources(Path("Z:/definitely-not-a-home")), [])
        self.assertFalse((self.home / "cache").exists())                          # 什么都没解析：不建缓存文件


if __name__ == "__main__":
    unittest.main()
