"""会话任务名称：从各宿主自己的存储里查名称、查不到时退回首条指令；以及按名称搜索（命令行 / 界面接口）。
各宿主的名称库按 2026-12 在真实版本上看到的表结构手工构造。"""
from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import time
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome  # noqa: E402

from argus import analyze, cli, hookrunner, report as rpt, titles  # noqa: E402
from argus.dashboard import State  # noqa: E402
from argus.events import Event, build_sessions  # noqa: E402

WB_SID = "1a2b3c4d-0000-4000-8000-000000000001"
WB_SID2 = "1a2b3c4e-0000-4000-8000-000000000002"
ZC_SID = "sess_1a2b3c40-0000-4000-8000-000000000004"


def sqlite_file(path: Path, script: str, rows: list[tuple] | None = None) -> Path:
    """建一个 SQLite 文件。rows 是 (表名, 行数据元组) 的列表。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    try:
        con.executescript(script)
        for table, values in rows or []:
            con.execute(f"insert into {table} values ({', '.join('?' for _ in values)})", values)
        con.commit()
    finally:
        con.close()                                        # Windows 上连接不关，临时目录就删不掉
    return path


def workbuddy_db(home: Path) -> Path:
    return home / ".workbuddy" / "workbuddy.db"


def write_workbuddy_titles(home: Path) -> None:
    """按 WorkBuddy 5.13 的表结构建库：sessions 里有标题列，也有一列账号令牌（必须不被读到）；另有 accounts 表。"""
    sqlite_file(workbuddy_db(home), """
        create table sessions (id TEXT primary key, title TEXT, custom_title TEXT, permission_mode TEXT, account_token TEXT);
        create table accounts (id TEXT, oauth_refresh_token TEXT);
    """, [("accounts", ("a1", "must-never-be-read")),
          ("sessions", (WB_SID, "打开示例", None, "bypassPermissions", "tok-1")),
          ("sessions", (WB_SID2, "安装 Python 环境", "装个 Python", "default", "tok-2")),
          ("sessions", ("1a2b3c4f-0000-4000-8000-000000000003", None, None, "default", "tok-3"))])


def zcode_dbs(home: Path, renamed: bool = False) -> None:
    sqlite_file(home / ".zcode" / "cli" / "db" / "db.sqlite",
                "create table session (id TEXT primary key, title TEXT, title_source TEXT); create table message (id TEXT, data TEXT);",
                [("session", (ZC_SID, "整理一份工具需求", "generated")),
                 ("session", ("sess_subagent_agent_1a2b3c41", "Research task (demo fixture)", "first_input"))])
    if renamed:
        sqlite_file(home / ".zcode" / "v2" / "tasks-index.sqlite",
                    "create table tasks (task_id TEXT primary key, title TEXT, title_overridden INTEGER, cli_title TEXT);",
                    [("tasks", (ZC_SID, "我改过的任务名", 1, None))])


def qwen_db(home: Path) -> Path:
    return sqlite_file(home / ".qwenworkcn" / ".harness" / "flash-cli" / "qwenwork" / "qwenwork.db",
                       "create table session (id TEXT primary key, title TEXT);",
                       [("session", ("ses_demo000000000000000000A1", "New session - 2026-01-01T00:00:00.000Z")),
                        ("session", ("ses_abc", "整理"))])


def hook_session(home: Path, sid: str, harness: str, prompt: str = "把项目部署一下") -> None:
    """用真实的 hook 入口写两条记录：一条用户指令、一次工具调用。"""
    for payload, event in (({"prompt": prompt}, "UserPromptSubmit"),
                           ({"tool_name": "Bash", "tool_input": {"command": "ls"}}, "PreToolUse")):
        body = dict(payload, session_id=sid, cwd="C:/ws", permissionMode="default", hook_event_name=event)
        if event == "PreToolUse":
            body["tool_use_id"] = "c1"
        hookrunner.run(json.dumps(body).encode("utf-8"), data_dir=home, alerts=False, harness=harness, event=event)


def made_session(sid: str, prompt: str | None, harness: str = "zcode") -> object:
    records = []
    if prompt is not None:
        records.append({"seq": 1, "ts": "2026-12-23T10:00:00Z", "event": "UserPromptSubmit", "session": sid, "harness": harness,
                        "turn": "t1", "data": {"prompt": prompt}})
    records.append({"seq": 2, "ts": "2026-12-23T10:00:01Z", "event": "PreToolUse", "session": sid, "harness": harness,
                    "turn": "t1", "tool_call": "c1", "data": {"tool_name": "Bash", "tool_input": {"command": "ls"}}})
    return build_sessions([Event.from_record(r) for r in records])[sid]


def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(list(argv))
    return code, out.getvalue()


class CleanTests(unittest.TestCase):
    def test_titles_are_tidied_and_placeholders_count_as_no_title(self):
        self.assertEqual(titles.clean(None), "")
        self.assertEqual(titles.clean(123), "")
        self.assertEqual(titles.clean("  打开\n 示例 \t"), "打开 示例")
        for placeholder in ["New session - 2026-01-01T00:00:00.000Z", "Untitled", "untitled session", "新任务：", "未命名", "New Chat"]:
            with self.subTest(placeholder=placeholder):
                self.assertEqual(titles.clean(placeholder), "")

    def test_real_titles_that_start_like_a_placeholder_are_kept(self):
        self.assertEqual(titles.clean("新会话管理系统设计"), "新会话管理系统设计")
        self.assertEqual(titles.clean("New Cafés"), "New Cafés")

    def test_very_long_titles_are_clipped(self):
        self.assertEqual(len(titles.clean("名" * 500)), titles.MAX_LEN)
        self.assertTrue(titles.clean("名" * 500).endswith("…"))
        self.assertEqual(titles.clean("短" * 10), "短" * 10)


class WorkBuddyTitleTests(TempHome):
    def setUp(self):
        super().setUp()
        write_workbuddy_titles(self.home)
        self.addCleanup(titles._TABLES.clear)

    def test_titles_come_from_the_session_table_and_a_custom_title_wins(self):
        table = titles.lookup("workbuddy", self.home)
        self.assertEqual(table, {WB_SID: "打开示例", WB_SID2: "装个 Python"})        # 没有标题的会话不在表里

    def test_only_the_title_columns_are_read_and_the_database_is_opened_read_only(self):
        statements, uris = [], []
        real_connect = sqlite3.connect

        class Spy:
            def __init__(self, con):
                self._con = con

            def execute(self, sql, *args):
                statements.append(sql)
                return self._con.execute(sql, *args)

            def close(self):
                self._con.close()

        with mock.patch.object(titles.sqlite3, "connect", side_effect=lambda *a, **k: uris.append(a[0]) or Spy(real_connect(*a, **k))):
            titles.lookup("workbuddy", self.home)
        self.assertEqual(statements, ["select id, title, custom_title from sessions"])
        self.assertTrue(all("mode=ro" in uri for uri in uris), uris)

    def test_unchanged_database_is_read_once_and_changes_are_picked_up(self):
        connect = mock.patch.object(titles.sqlite3, "connect", wraps=sqlite3.connect)
        with connect as spy:
            titles.lookup("workbuddy", self.home)
            titles.lookup("workbuddy", self.home)
            self.assertEqual(spy.call_count, 1)
        con = sqlite3.connect(workbuddy_db(self.home))
        con.execute("update sessions set custom_title = ' renamed 示例 ' where id = ?", (WB_SID,))
        con.commit()
        con.close()
        self.assertEqual(titles.lookup("workbuddy", self.home)[WB_SID], "renamed 示例")

    def test_missing_or_broken_database_is_not_an_error(self):
        workbuddy_db(self.home).write_bytes(b"this is not a database" * 100)
        self.assertEqual(titles.lookup("workbuddy", self.home), {})
        self.assertEqual(titles.lookup("workbuddy", Path(self.home) / "nowhere"), {})
        self.assertEqual(titles.lookup("claude", self.home), {})                    # 没有名称存储的宿主


class ZCodeTitleTests(TempHome):
    def setUp(self):
        super().setUp()
        self.addCleanup(titles._TABLES.clear)

    def test_titles_come_from_the_cli_session_table(self):
        zcode_dbs(self.home)
        self.assertEqual(titles.lookup("zcode", self.home),
                         {ZC_SID: "整理一份工具需求", "sess_subagent_agent_1a2b3c41": "Research task (demo fixture)"})

    def test_a_name_changed_in_the_desktop_app_wins(self):
        zcode_dbs(self.home, renamed=True)
        self.assertEqual(titles.lookup("zcode", self.home)[ZC_SID], "我改过的任务名")


class QwenWorkTitleTests(TempHome):
    def test_placeholder_titles_are_ignored(self):
        qwen_db(self.home)
        self.assertEqual(titles.lookup("qwenwork", self.home), {"ses_abc": "整理"})


class ApplyTests(TempHome):
    def setUp(self):
        super().setUp()
        write_workbuddy_titles(self.home)
        zcode_dbs(self.home)
        self.addCleanup(titles._TABLES.clear)

    def test_hook_sessions_get_the_name_the_agent_shows_for_them(self):
        wb, zc = made_session(WB_SID, "随便说点什么", harness="workbuddy"), made_session(ZC_SID, "随便说点什么")
        titles.apply({"a": wb, "b": zc}, self.home)
        self.assertEqual((wb.title, wb.title_source, zc.title, zc.title_source),
                         ("打开示例", "workbuddy", "整理一份工具需求", "zcode"))

    def test_imported_session_ids_resolve_to_the_native_id(self):
        imported = made_session("wb:" + WB_SID, "把项目部署一下", harness="workbuddy")
        titles.apply({"i": imported}, self.home)
        self.assertEqual((imported.title, imported.title_source), ("打开示例", "workbuddy"))

    def test_without_a_stored_name_the_first_instruction_is_used(self):
        s = made_session("sess_00000000-0000-0000-0000-000000000000", "第一行\n第二行   有   很多空格", harness="zcode")
        other = made_session("sess_unknown-host", "帮我打开示例", harness="claude")
        titles.apply({"s": s, "o": other}, self.home)
        self.assertEqual((s.title, s.title_source), ("第一行 第二行 有 很多空格", "prompt"))
        self.assertEqual((other.title, other.title_source), ("帮我打开示例", "prompt"))

    def test_a_session_without_any_instruction_has_no_title(self):
        s = made_session("sess_00000000-0000-0000-0000-000000000000", None)
        titles.apply({"s": s}, self.home)
        self.assertEqual((s.title, s.title_source), ("", ""))

    def test_a_long_first_instruction_is_clipped_and_a_title_already_set_is_kept(self):
        s = made_session("sess_00000000-0000-0000-0000-000000000000", "长" * 300)
        s.title, s.title_source = "已经有的名称", "prompt"
        titles.apply({"s": s}, self.home)
        self.assertEqual(s.title, "已经有的名称")
        s2 = made_session("sess_00000000-0000-0000-0000-000000000001", "长" * 300)
        titles.apply({"s2": s2}, self.home)
        self.assertEqual((len(s2.title), s2.title.endswith("…")), (titles.PROMPT_LEN, True))

    def test_title_databases_are_listed_as_change_sources(self):
        sources = titles.sources(self.home)
        self.assertEqual(sorted(Path(s[0]).name for s in sources), ["db.sqlite", "workbuddy.db"])


class ShortIdTests(unittest.TestCase):
    def test_imported_sessions_get_a_distinguishing_short_id(self):
        self.assertEqual(analyze.short_id("sess_1a2b3c40-0000-4000-8000-000000000004"), "1a2b3c40")
        self.assertEqual(analyze.short_id("wb:" + WB_SID), "wb:1a2b3c4d")
        self.assertEqual(analyze.short_id("qw:ses_demo000000000000000000B2"), "qw:demo0000")
        self.assertEqual(analyze.short_id("qw:subagent:ses_abc"), "子代理 abc")
        self.assertEqual(analyze.short_id("1a2b3c4d-0000-4000-8000-000000000001"), "1a2b3c4d")     # hook 采集的会话 ID 就是原生 ID


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.sessions = {
            "wb:" + WB_SID: made_session("wb:" + WB_SID, "帮我打开示例搜索天气", harness="workbuddy"),
            "qw:ses_abc": made_session("qw:ses_abc", "整理 old 目录", harness="qwenwork"),
            "sess_plain": made_session("sess_plain", "打开示例", harness="zcode"),
        }
        self.sessions["wb:" + WB_SID].title, self.sessions["wb:" + WB_SID].title_source = "打开示例", "workbuddy"
        self.sessions["qw:ses_abc"].title, self.sessions["qw:ses_abc"].title_source = "整理", "qwenwork"

    def ids(self, query: str | None) -> set[str]:
        return {sid for sid, s in self.sessions.items() if titles.matches(s, query)}

    def test_search_matches_title_id_workspace_host_and_any_instruction(self):
        self.assertEqual(self.ids(None), set(self.sessions))
        self.assertEqual(self.ids("示例"), {"wb:" + WB_SID, "sess_plain"})
        self.assertEqual(self.ids("ses_abc"), {"qw:ses_abc"})
        self.assertEqual(self.ids("千问办公"), {"qw:ses_abc"})
        self.assertEqual(self.ids("天气"), {"wb:" + WB_SID})                      # 第二轮的指令里提到的词也能搜到

    def test_several_terms_must_all_match(self):
        self.assertEqual(self.ids("示例 天气"), {"wb:" + WB_SID})
        self.assertEqual(self.ids("示例  整理"), set())

    def test_pick_prefers_an_exact_title_then_the_id_then_a_unique_title_match(self):
        self.assertEqual(cli._pick_session(self.sessions, "打开示例"), "wb:" + WB_SID)
        self.assertEqual(cli._pick_session(self.sessions, "qw:ses_abc"), "qw:ses_abc")
        self.assertEqual(cli._pick_session(self.sessions, "整理"), "qw:ses_abc")
        self.assertIsNone(cli._pick_session(self.sessions, "不存在"))


class CliTests(TempHome):
    def setUp(self):
        super().setUp()
        write_workbuddy_titles(self.home)
        zcode_dbs(self.home)
        self.addCleanup(titles._TABLES.clear)
        # 命令行不接收 home 参数：把"去哪个用户目录查名称"指到临时目录，测试不碰这台机器上真实的名称库
        patch = mock.patch.object(titles, "_root", side_effect=lambda harness, home: Path(self.home) / titles._FOLDERS[harness])
        patch.start()
        self.addCleanup(patch.stop)
        hook_session(self.home, WB_SID, "workbuddy")
        hook_session(self.home, "sess_00000000-0000-0000-0000-0000000000ff", "zcode", prompt="整理 old 目录并删除临时文件")

    def titles_in_log(self) -> dict[str, str]:
        return {sid: s.title for sid, s in analyze.load_sessions(self.home, home=self.home).items()}

    def test_sessions_loaded_from_the_log_carry_their_names(self):
        self.assertEqual(self.titles_in_log(), {WB_SID: "打开示例", "sess_00000000-0000-0000-0000-0000000000ff": "整理 old 目录并删除临时文件"})

    def test_list_shows_names_and_can_filter_by_them(self):
        code, out = run_cli("list", "--hook-only")                               # 只看这份日志，不并入本机的宿主记录
        self.assertEqual(code, 0)
        self.assertIn("名称", out.splitlines()[3])
        self.assertIn("打开示例", out)
        self.assertIn("整理 old 目录并删除临时文件", out)
        self.assertIn("1a2b3c4d", out)
        code, out = run_cli("list", "--hook-only", "--search", "示例")
        self.assertEqual((code, "搜索“示例” → 1 / 2 个会话" in out, "整理 old" in out), (0, True, False))
        code, out = run_cli("list", "--hook-only", "--search", "zzz-不存在")
        self.assertEqual(code, 0)
        self.assertIn("没有名称、ID、工作区或指令里包含“zzz-不存在”的会话", out)

    def test_report_can_be_selected_by_task_name(self):
        code, out = run_cli("report", "打开示例", "--hook-only")
        self.assertEqual(code, 0)
        self.assertIn("Argus 审计报告 · 会话 1a2b3c4d", out)
        self.assertIn("名称    打开示例  （WorkBuddy 里的任务名称）", out)
        code, out = run_cli("report", "整理", "--hook-only")
        self.assertEqual(code, 0)
        self.assertIn("名称    整理 old 目录并删除临时文件  （宿主没有给这个会话命名，这里是它的首条指令）", out)

    def test_report_says_when_the_name_matches_more_than_one_session(self):
        hook_session(self.home, "sess_00000000-0000-0000-0000-0000000000ee", "zcode", prompt="再打开一次示例")
        code, out = run_cli("report", "示例", "--hook-only")                  # 两个会话的名称里都有"示例"，没有一个正好叫"示例"
        self.assertEqual(code, 1)
        self.assertIn("有 2 个会话的名称都包含“示例”", out)
        code, out = run_cli("report", "不存在", "--hook-only")
        self.assertEqual(code, 1)
        self.assertIn("没有找到匹配的会话", out)

    def test_markdown_report_has_the_name_line(self):
        code, out = run_cli("report", "打开示例", "--hook-only", "--format", "md")
        self.assertEqual(code, 0)
        self.assertIn("**名称**　打开示例  （WorkBuddy 里的任务名称）", out)

    def test_session_table_has_a_name_column(self):
        rows = [{"id": "x", "short": "wb:1a2b3c4d", "title": "打开示例", "start": "2026-12-23T10:00:00", "end": "2026-12-23T10:05:00"}]
        line = rpt.render_sessions(rows).splitlines()[1]
        self.assertIn("1a2b3c4d", line)
        self.assertIn("打开示例", line)


class DashboardTests(TempHome):
    def setUp(self):
        super().setUp()
        write_workbuddy_titles(self.home)
        self.addCleanup(titles._TABLES.clear)
        hook_session(self.home, WB_SID, "workbuddy")

    def test_overview_and_detail_carry_the_name(self):
        state = State(self.home, home=self.home)
        row = state.overview()["sessions"][0]
        self.assertEqual((row["id"], row["short"], row["title"], row["title_source"]), (WB_SID, "1a2b3c4d", "打开示例", "workbuddy"))
        self.assertEqual(row["prompt"], "把项目部署一下")                # 首条指令（给界面做搜索用）
        detail = state.session(WB_SID)
        self.assertEqual(detail["session"]["title"], "打开示例")
        self.assertTrue(any(line.startswith("名称    打开示例") for line in detail["header"]))

    def test_renaming_the_task_in_the_agent_is_seen_without_new_events(self):
        state = State(self.home, home=self.home)
        self.assertEqual(state.overview()["sessions"][0]["title"], "打开示例")
        con = sqlite3.connect(workbuddy_db(self.home))
        con.execute("update sessions set custom_title = '示例搜索' where id = ?", (WB_SID,))
        con.commit()
        con.close()
        row = self.settled(state)                                   # 名称库变了 → 后台重载 → 下一次读取是新的
        self.assertEqual(row["title"], "示例搜索")
        self.assertEqual(state.session(WB_SID)["session"]["title"], "示例搜索")

    def settled(self, state: State, timeout: float = 5.0):
        """像页面一样反复读取，直到后台重载把改名带上来的那一刻（重载不在请求里做，第一次读到的还是旧快照）。"""
        deadline = time.time() + timeout
        while True:
            row = state.overview()["sessions"][0]
            if row["title"] == "示例搜索" or time.time() > deadline:
                return row
            time.sleep(0.05)

    def test_sessions_without_a_stored_name_show_the_first_instruction(self):
        hook_session(self.home, "sess_00000000-0000-0000-0000-0000000000ee", "zcode", prompt="帮我整理文件")
        rows = {r["id"]: r for r in State(self.home, home=self.home).overview()["sessions"]}
        row = rows["sess_00000000-0000-0000-0000-0000000000ee"]
        self.assertEqual((row["title"], row["title_source"]), ("帮我整理文件", "prompt"))


if __name__ == "__main__":
    unittest.main()
