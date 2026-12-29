"""增量简报的事件窗口、显式原子检查点与匿名摘要。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from support import TempHome, rec, session

from argus import cli, digest, marks
from argus.rules import Analysis
from argus.store import AuditLog
from argus.usage import Request


class DigestFixture(TempHome):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def add(self, seq: int, command: str, stamp: str, *, session_id: str = "sess_window", prompt: str | None = None) -> None:
        log = AuditLog(self.home)
        if prompt is not None:
            log.append(rec(seq - 1, "UserPromptSubmit", session=session_id, turn=f"turn_{seq}", ts=stamp, prompt=prompt))
        log.append(rec(seq, "PreToolUse", "Bash", {"command": command}, call=f"c{seq}", session=session_id,
                       turn=f"turn_{seq}", ts=stamp))
        log.append(rec(seq + 1, "PostToolUse", "Bash", {"command": command}, call=f"c{seq}", session=session_id,
                       turn=f"turn_{seq}", ts=stamp, tool_response={"exitCode": 0}))


class WindowTests(DigestFixture):
    def test_no_data_and_no_checkpoint_are_clear(self):
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(data["totals"]["sessions"], 0)
        self.assertEqual(data["sessions"], [])
        self.assertFalse(digest.checkpoint_path(self.home).exists())
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--since-last")
        self.assertEqual((code, err), (2, ""))
        self.assertIn("还没有检查点", out)
        self.assertIn("首次", out)

    def test_since_last_clips_before_analysis_and_only_mark_seen_advances(self):
        self.add(10, "printf old", "2026-01-01T01:00:00Z", prompt="旧任务")
        self.add(20, "printf new", "2026-01-02T01:00:00Z")
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["totals"]["calls"], 2)
        self.assertFalse(digest.checkpoint_path(self.home).exists())       # 普通查看绝不推进

        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--json", "--mark-seen")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["checkpoint_updated"])
        checkpoint = digest.checkpoint_path(self.home).read_bytes()
        self.add(30, "rm -rf ../latest", "2026-01-03T01:00:00Z")

        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(data["totals"]["calls"], 1)                       # 旧会话的两次调用没有重复计入
        self.assertIn("1 步操作", data["sessions"][0]["summary"])
        self.assertEqual(digest.checkpoint_path(self.home).read_bytes(), checkpoint)

        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--since", "2026-01-01T12:00:00Z", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["totals"]["calls"], 2)            # 明确窗口也只含窗口内两次

    def test_clipping_preserves_title_source_and_only_applicable_usage(self):
        records = [rec(1, "PreToolUse", "Bash", {"command": "old"}, ts="2026-01-01T00:00:00Z"),
                   rec(2, "PostToolUse", "Bash", {"command": "old"}, ts="2026-01-01T00:00:01Z"),
                   rec(3, "PreToolUse", "Bash", {"command": "new"}, ts="2026-01-02T00:00:00Z"),
                   rec(4, "PostToolUse", "Bash", {"command": "new"}, ts="2026-01-02T00:00:01Z")]
        original = session(records)
        original.title, original.title_source = "宿主任务名", "workbuddy"
        original.requests = [
            Request(datetime(2026, 1, 1, tzinfo=timezone.utc), "turn_1", "old-model"),
            Request(datetime(2026, 1, 2, tzinfo=timezone.utc), "turn_1", "new-model"),
        ]
        clipped = digest.clip_sessions({"sess_t": original}, datetime(2026, 1, 1, 12, tzinfo=timezone.utc))["sess_t"]
        self.assertEqual((clipped.title, clipped.title_source, clipped.harness), ("宿主任务名", "workbuddy", "zcode"))
        self.assertEqual(len(clipped.calls), 1)
        self.assertEqual([r.model for r in clipped.requests], ["new-model"])

class CursorTests(DigestFixture):
    def test_same_timestamp_larger_seq_is_neither_lost_nor_repeated(self):
        stamp = "2026-01-01T01:00:00.000Z"
        self.add(10, "printf first", stamp)
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--mark-seen", "--json")
        self.assertEqual(code, 0)
        saved = json.loads(digest.checkpoint_path(self.home).read_text(encoding="utf-8"))
        self.assertEqual(saved["version"], 2)
        self.assertEqual(saved["cursors"], {"sess_window": 2})
        self.assertEqual(saved["display_time"], saved["since"])

        self.add(20, "printf second", stamp)                         # 同毫秒追加，seq 变成 3、4
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["totals"]["calls"], 1)     # 大 seq 新调用没有因同 timestamp 被丢掉
        self.assertEqual(json.loads(self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")[1])["totals"]["calls"], 1)

        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--mark-seen", "--json")
        self.assertEqual(code, 0)
        saved = json.loads(digest.checkpoint_path(self.home).read_text(encoding="utf-8"))
        self.assertEqual(saved["cursors"], {"sess_window": 4})
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["totals"]["sessions"], 0)  # 已见事件不会因 timestamp 相同而重复

    def test_latest_uses_max_event_time_and_seq_wins_over_out_of_order_time(self):
        log = AuditLog(self.home)
        log.append(rec(1, "UserPromptSubmit", ts="2026-01-03T00:00:00Z", prompt="时间较新的先写入"))
        log.append(rec(2, "UserPromptSubmit", ts="2026-01-01T00:00:00Z", prompt="乱序的旧时间后写入"))
        result, latest, cursors = digest.collect(self.home)
        self.assertEqual(latest, datetime(2026, 1, 3, tzinfo=timezone.utc))
        self.assertEqual(cursors, {"sess_t": 2})
        self.assertEqual(result["range"]["end"][:4], "2026")

        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--mark-seen", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["checkpoint"].startswith("2026-01-03"))
        log.append(rec(3, "UserPromptSubmit", ts="2026-01-02T00:00:00Z", prompt="时间早于显示时间但 seq 更新"))
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["totals"]["events"], 1)               # 没被 display_time=01-03 错杀

    def test_legacy_since_only_checkpoint_still_uses_time_window(self):
        self.add(10, "printf old", "2026-01-01T00:00:00Z")
        self.add(20, "printf new", "2026-01-03T00:00:00Z")
        digest.checkpoint_path(self.home).write_text('{"since":"2026-01-02T00:00:00Z"}\n', encoding="utf-8")
        loaded = digest.load_checkpoint(self.home)
        self.assertEqual((loaded.version, loaded.cursors), (1, None))
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--since-last", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["totals"]["calls"], 1)

    def test_excluded_pre_suppresses_late_post_but_natural_post_only_survives(self):
        records = [
            rec(1, "PreToolUse", "Bash", {"command": "old"}, call="old-call", ts="2026-01-01T00:00:00Z"),
            rec(2, "PostToolUse", "Bash", {"command": "old"}, call="old-call", ts="2026-01-03T00:00:00Z"),
            rec(3, "PostToolUse", "Bash", {"command": "gap"}, call="post-only", ts="2026-01-03T00:00:00Z"),
        ]
        original = session(records)
        since = datetime(2026, 1, 2, tzinfo=timezone.utc)
        for label, cursors in (("time", None), ("seq", {"sess_t": 1})):
            with self.subTest(mode=label):
                clipped = digest.clip_sessions({"sess_t": original}, since, cursors)["sess_t"]
                self.assertEqual([call.call_id for call in clipped.calls], ["post-only"])
                self.assertEqual([event.seq for event in clipped.events], [3])


class CheckpointTests(DigestFixture):
    def test_atomic_replace_failure_preserves_old_checkpoint_and_cleans_temporary_file(self):
        path = digest.checkpoint_path(self.home)
        path.write_text('{"since":"2026-01-01T00:00:00+00:00"}\n', encoding="utf-8")
        before = path.read_bytes()
        with mock.patch.object(digest.os, "replace", side_effect=OSError("locked")):
            with self.assertRaises(OSError):
                digest.write_checkpoint(datetime(2026, 1, 2, tzinfo=timezone.utc), self.home)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(self.home.glob(".last-audit-*.tmp")), [])

    def test_malformed_audit_log_never_updates_checkpoint(self):
        self.add(10, "printf one", "2026-01-01T01:00:00Z")
        digest.write_checkpoint(datetime(2026, 1, 1, tzinfo=timezone.utc), self.home)
        before = digest.checkpoint_path(self.home).read_bytes()
        path = next((self.home / "log").glob("events-*.jsonl"))
        with open(path, "ab") as f:
            f.write(b"{broken json\n")
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--mark-seen")
        self.assertEqual((code, err), (1, ""))
        self.assertIn("读取审计日志失败", out)
        self.assertIn("检查点未更新", out)
        self.assertEqual(digest.checkpoint_path(self.home).read_bytes(), before)

    def test_read_or_analysis_failure_never_updates_existing_checkpoint(self):
        self.add(10, "printf one", "2026-01-01T01:00:00Z")
        digest.write_checkpoint(datetime(2026, 1, 1, tzinfo=timezone.utc), self.home)
        before = digest.checkpoint_path(self.home).read_bytes()
        with mock.patch.object(digest.analyze, "load_sessions", side_effect=OSError("read failed")):
            code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--mark-seen")
        self.assertEqual(code, 1)
        self.assertEqual(digest.checkpoint_path(self.home).read_bytes(), before)

        for key in ("error", "state_error", "goal_error", "ledger_error"):
            with self.subTest(error_key=key):
                def broken(sessions, options=None, progress=None, *, _key=key):
                    return {sid: Analysis(s, [], [], {_key: "analysis failed"}) for sid, s in sessions.items()}

                with mock.patch.object(digest.analyze, "analyze_all", side_effect=broken):
                    code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--mark-seen")
                self.assertEqual(code, 1)
                self.assertIn("检查点未更新", out)
                self.assertEqual(digest.checkpoint_path(self.home).read_bytes(), before)


class SharingTests(DigestFixture):
    def test_share_json_and_text_contain_only_aggregates_and_time_range(self):
        secrets = ("TOPSECRET_SESSION", "TOPSECRET_COMMAND", "TOPSECRET_PATH", "ghp_TOPSECRET_TOKEN")
        self.add(10, "cat /private/TOPSECRET_PATH && echo TOPSECRET_COMMAND ghp_TOPSECRET_TOKEN",
                 "2026-01-01T01:00:00Z", prompt="TOPSECRET_SESSION")
        code, out, err = self.run_cli("digest", "--data-dir", str(self.home), "--share", "--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertNotIn("sessions", data)
        self.assertEqual(set(data), {"share", "range", "totals", "checkpoint_updated"})
        for secret in (*secrets, str(self.home)):
            self.assertNotIn(secret, out)
        code, text, _ = self.run_cli("digest", "--data-dir", str(self.home), "--share")
        self.assertEqual(code, 0)
        self.assertIn("仅含聚合数量和时间范围", text)
        for secret in (*secrets, str(self.home)):
            self.assertNotIn(secret, text)

    def test_marks_are_applied_to_digest_totals(self):
        self.add(10, "rm -rf ../outside", "2026-01-01T01:00:00Z")
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--json")
        self.assertEqual(code, 0)
        before = json.loads(out)["totals"]
        marks.append(marks.ALL, "rule|delete.outside", data_dir=self.home)
        code, out, _ = self.run_cli("digest", "--data-dir", str(self.home), "--json")
        self.assertEqual(code, 0)
        after = json.loads(out)["totals"]
        self.assertEqual(after["dismissed"], before["dismissed"] + 1)
        self.assertEqual(after["findings"], before["findings"] - 1)  # 与未标记基线相比，恰好少一条 delete.outside


if __name__ == "__main__":
    unittest.main()
