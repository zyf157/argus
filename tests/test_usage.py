"""模型请求的用量记录（usage.py）：只读、只查用得上的几列、库不在时如实返回空、库没变就不重读。
model_usage 的表结构按 ZCode 2026-12 的真实版本手工构造。"""
from __future__ import annotations

import contextlib
import io
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from support import TempHome  # noqa: E402

from argus import analyze, cli, usage  # noqa: E402

SID = "sess_1a2b3c40-0000-4000-8000-000000000004"
OTHER = "sess_1a2b3c40-0000-4000-8000-000000000005"
DEMO = "sess_demo0000-0000-4000-8000-000000000000"
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
SECRET = "this-must-never-be-read"
COLUMNS = """id logical_request_id attempt_index session_id turn_id trace_id span_id assistant_message_id parent_user_message_id
query_source provider_id model_id variant agent mode task_type status started_at first_token_at completed_at duration_ms
time_to_first_token_ms finish_reason tool_call_count input_tokens output_tokens reasoning_tokens cache_creation_input_tokens
cache_read_input_tokens provider_total_tokens computed_total_tokens retry_count retryable cancelled_by_user context_exceeded
error_type error_code error_message raw_usage_json provider_metadata_json""".split()
NUMERIC = {"attempt_index", "started_at", "first_token_at", "completed_at", "duration_ms", "time_to_first_token_ms", "tool_call_count",
           "input_tokens", "output_tokens", "reasoning_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
           "provider_total_tokens", "computed_total_tokens", "retry_count"}


def ms(seconds: float) -> int:
    return int((T0 + timedelta(seconds=seconds)).timestamp() * 1000)


def row(sid: str = SID, seconds: float = 0.0, **fields) -> dict:
    """一行 model_usage。没写的列一律是空；错误原文和两份原始报文里放上哨兵，测试它们没被读到。"""
    values = {name: None for name in COLUMNS}
    values.update(id=int(seconds) + 1, session_id=sid, turn_id="turn_1", query_source="main_turn", provider_id="bigmodel",
                  model_id="GLM-5.4", variant="max", status="completed", started_at=ms(seconds), input_tokens=50000, output_tokens=300,
                  cache_read_input_tokens=49000, error_message=SECRET, raw_usage_json=SECRET, provider_metadata_json=SECRET)
    return {**values, **fields}


def write(home, rows: list[dict], create: bool = True) -> None:
    """建库（或往已有的库里追加行）。"""
    db = home / ".zcode" / "cli" / "db" / "db.sqlite"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    try:
        if create:
            kinds = (f"{name} {'integer' if name in NUMERIC or name.endswith('_id') else 'text'}" for name in COLUMNS)
            con.execute("create table if not exists model_usage (" + ", ".join(kinds) + ")")
        for values in rows:
            con.execute(f"insert into model_usage ({', '.join(values)}) values ({', '.join('?' for _ in values)})", list(values.values()))
        con.commit()
    finally:
        con.close()                                        # Windows 上连接不关，临时目录就删不掉


def counting() -> tuple:
    """包住 usage._rows：记下执行过的 SQL，好数查了几次库。"""
    real, seen = usage._rows, []
    return mock.patch.object(usage, "_rows", side_effect=lambda db, sql, ids: seen.append(sql) or real(db, sql, ids)), seen


class UsageTests(TempHome):
    def test_requests_are_read_with_what_the_rules_need(self):
        write(self.home, [row(seconds=20, turn_id="turn_2"), row(seconds=0), row(seconds=10, error_type="rate_limited", retry_count=2),
                          row(sid=OTHER, seconds=5)])
        out = usage.lookup([SID], self.home)
        first, second, third = out[SID]
        self.assertEqual([r.turn for r in out[SID]], ["turn_1", "turn_1", "turn_2"])    # 只拿这个会话的，按时间排好
        self.assertEqual((first.started, first.model, first.variant, first.source, first.status, first.error, first.retries),
                         (T0, "GLM-5.4", "max", "main_turn", "completed", "", 0))
        self.assertEqual((second.limited, second.retries, second.name), (True, 2, "GLM-5.4（档位 max）"))
        self.assertEqual(third.key, (first.provider, first.model, first.variant))        # 同一个模型、同一档
        self.assertEqual(usage.lookup([OTHER], self.home)[OTHER][0].started, T0 + timedelta(seconds=5))
        self.assertEqual(first.context, 50000)           # 上下文长度就是 input_tokens：命中缓存的那些已经在里面，不再相加
        self.assertEqual((first.output, first.duration_ms), (300, None))

    def test_error_text_and_raw_payloads_are_never_read(self):
        write(self.home, [row(error_type="model_error", error_code="E1")])
        patch, seen = counting()
        with patch:
            out = usage.lookup([SID], self.home)
            usage.lookup([SID, OTHER], self.home)
        self.assertNotIn(SECRET, repr(out))
        self.assertEqual(len(seen), 2)                       # 第二次只查新问到的那个会话：前一个上一回已经查过了
        self.assertIn("session_id in (?)", seen[0])
        self.assertIn("session_id in (?)", seen[1])
        for column in ("error_message", "raw_usage_json", "provider_metadata_json", "error_code", "trace_id", "span_id"):
            self.assertNotIn(column, seen[0])
        for column in ("session_id", "turn_id", "model_id", "variant", "query_source", "status", "error_type", "retry_count",
                       "started_at", "input_tokens"):
            self.assertIn(column, seen[0])

    def test_missing_or_broken_store_means_no_records(self):
        self.assertEqual(usage.lookup([SID], self.home), {SID: []})                     # 库不在
        write(self.home, [row()])
        db = self.home / ".zcode" / "cli" / "db" / "db.sqlite"
        db.write_bytes(b"this is not a database at all, really" * 100)                   # 文件坏了
        self.assertEqual(usage.lookup([SID], self.home), {SID: []})
        db.unlink()
        con = sqlite3.connect(db)
        con.execute("create table something_else (id text)")
        con.close()
        self.assertEqual(usage.lookup([SID], self.home), {SID: []})                     # 表改名了
        self.assertEqual(usage.lookup([], self.home), {})
        self.assertEqual(usage.lookup([None, ""], self.home), {})

    def test_the_store_is_not_read_again_until_it_changes(self):
        write(self.home, [row()])
        patch, seen = counting()
        with patch:
            self.assertEqual(len(usage.lookup([SID], self.home)[SID]), 1)
            self.assertEqual(len(usage.lookup([SID], self.home)[SID]), 1)                # 库没变：不再查
            self.assertEqual(len(usage.lookup([SID, OTHER], self.home)[OTHER]), 0)       # 新问到的会话查一次，记住“没有记录”
            self.assertEqual(len(seen), 2)
            self.assertEqual(len(usage.lookup([SID, OTHER], self.home)[OTHER]), 0)
            self.assertEqual(len(seen), 2)
            write(self.home, [row(seconds=10)], create=False)                            # 宿主又记了一次请求
            self.assertEqual(len(usage.lookup([SID], self.home)[SID]), 2)
            self.assertEqual(len(seen), 3)

    def test_seconds_and_milliseconds_are_both_understood(self):
        write(self.home, [row(), row(seconds=30, started_at=int(T0.timestamp()) + 30), row(seconds=60, started_at=None)])
        self.assertEqual([r.started for r in usage.lookup([SID], self.home)[SID]], [T0, T0 + timedelta(seconds=30)])   # 认不出时间的行不要

    def test_limited_covers_the_ways_a_provider_says_it_is_busy(self):
        def limited(error: str) -> bool:
            return usage.Request(T0, "t", "m", error=error).limited
        self.assertTrue(all(limited(text) for text in ("rate_limited", "rate_limit_exceeded", "too_many_requests", "overloaded_error", "HTTP 429")))
        self.assertFalse(any(limited(text) for text in ("", "model_error", "context_exceeded", "cancelled", "invalid_api_key")))

    def test_attach_fills_only_sessions_of_a_host_that_records_usage(self):
        write(self.home, [row()])
        zcode, other, none = mock.Mock(sid=SID, harness="zcode"), mock.Mock(sid=SID, harness="claude"), mock.Mock(sid=OTHER, harness="zcode")
        sessions = {SID: zcode, "x": other, OTHER: none}
        usage.attach(sessions, self.home)
        self.assertEqual(len(zcode.requests), 1)
        self.assertEqual((other.requests, none.requests), ([], []))
        zcode.requests.clear()
        self.assertEqual(len(usage.lookup([SID], self.home)[SID]), 1)                    # 会话拿到的是副本：改它不会弄脏缓存
        self.assertEqual(usage.key(zcode.requests), ())                                   # 用量记录变了没有，仪表盘靠这个比

    def test_sessions_loaded_for_reports_carry_their_requests(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["demo", "--data-dir", str(self.home)]), 0)
        host = self.home / "host"                                                         # 另一个“用户目录”：放假的宿主数据
        sessions = analyze.load_sessions(self.home, home=host)
        self.assertEqual(sessions[DEMO].requests, [])
        self.assertEqual(analyze.analyze_all({DEMO: sessions[DEMO]})[DEMO].stats["state"], {"known": False, "lines": []})
        write(host, [row(sid=DEMO, seconds=0), row(sid=DEMO, seconds=10, query_source="compact"),
                     row(sid=DEMO, seconds=20, model_id="GLM-5.3-Flash")])
        sessions = analyze.load_sessions(self.home, home=host)
        self.assertEqual([r.source for r in sessions[DEMO].requests], ["main_turn", "compact", "main_turn"])
        self.assertTrue(analyze.analyze_all({DEMO: sessions[DEMO]})[DEMO].stats["state"]["known"])


if __name__ == "__main__":
    unittest.main()
