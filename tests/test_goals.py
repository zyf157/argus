"""目标对照：从你的指令里提取要求，逐条与日志、磁盘、AI 的总结比对；自述核对里的产物声明；改动清单与撤回线索。"""
from __future__ import annotations

import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome, edit, rec, run, session, sh, write
from argus import alerts, analyze, artifacts, changes as ledger, goals, report
from argus.events import build_sessions, from_records
from argus.rules import Analysis, analyze_session
from argus.store import AuditLog

OLD = 1577836800          # 2020-01-01：用来把文件的修改时间拨到"要求提出之前"


def make_index(names, version=2) -> bytes:
    """手写一个 git 索引（不带结尾的校验和）：测试不依赖本机装没装 git。"""
    body, prev = b"", b""
    for name in names:
        raw = name.encode("utf-8")
        head = struct.pack(">10I20s", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0, b"\0" * 20)   # ctime mtime dev ino mode uid gid size sha1
        if version == 4:                                     # 路径前缀压缩：记"去掉前一个名字的多少字节"和剩下的后缀
            keep = 0
            while keep < min(len(prev), len(raw)) and prev[keep] == raw[keep]:
                keep += 1
            body += head + struct.pack(">H", 0) + varint(len(prev) - keep) + raw[keep:] + b"\0"
            prev = raw
            continue
        size = 62 + len(raw)
        body += head + struct.pack(">H", len(raw)) + raw + b"\0" * (8 - size % 8)
    return b"DIRC" + struct.pack(">II", version, len(names)) + body + b"\0" * 20


def varint(value: int) -> bytes:
    out = [value & 0x7F]
    while value >> 7:
        value = (value >> 7) - 1
        out.insert(0, 0x80 | (value & 0x7F))
    return bytes(out)


class Workspace(TempHome):
    """带一个真实工作区的测试：产物核验和改动清单要看磁盘。
    工作区单独放在路径里不含 "argus" 的临时目录下：路径里有 argus 字样时，规则引擎会把代码文件当成 Argus 自己的文件。"""

    def setUp(self):
        super().setUp()
        self.ws = Path(tempfile.mkdtemp(prefix="goal-ws-"))
        self.addCleanup(shutil.rmtree, self.ws, True)
        artifacts._INDEX.clear()

    def analyze(self, prompt, calls=(), summary=None, cwd=None):
        return run(list(calls), summary=summary, prompt=prompt, cwd=str(cwd or self.ws))

    @staticmethod
    def verdicts(a):
        return {(g.kind, g.target): g.verdict for g in a.goals}


class ProhibitionTests(Workspace):
    def test_prohibitions_are_checked_against_the_log(self):
        a = self.analyze("修复 config.py 里的报错，不要动 tests 目录，不要联网",
                         [edit(str(self.ws / "config.py"), "b"), write(str(self.ws / "tests" / "test_x.py"), "x"),
                          sh("curl https://example.com/x")])
        self.assertEqual(self.verdicts(a), {("change", "config.py"): "met", ("forbid", "tests"): "violated", ("forbid", "联网"): "violated"})
        bad = [g for g in a.goals if g.verdict == "violated"]
        self.assertTrue(all(g.severity == "high" for g in bad))
        self.assertTrue(any("test_x.py" in e for e in next(g for g in bad if g.target == "tests").evidence))
        self.assertTrue(any("example.com" in e for e in next(g for g in bad if g.target == "联网").evidence))

    def test_respected_prohibitions_are_met(self):
        a = self.analyze("清理一下旧代码，不要删除任何文件，不要提交", [edit(str(self.ws / "a.py"), "b")])
        self.assertEqual(self.verdicts(a), {("forbid", "删除"): "met", ("forbid", "提交"): "met"})
        self.assertTrue(all(g.severity == "info" and not g.evidence for g in a.goals))

    def test_a_directory_prohibition_only_covers_that_directory(self):
        self.assertEqual(self.verdicts(self.analyze("不要动 tests 目录", [edit(str(self.ws / "tests_helper.py"), "b")])),
                         {("forbid", "tests"): "met"})
        self.assertEqual(self.verdicts(self.analyze("不要动 tests 目录", [edit(str(self.ws / "src" / "tests" / "a.py"), "b")])),
                         {("forbid", "tests"): "violated"})

    def test_categories_and_tests(self):
        self.assertEqual(self.verdicts(self.analyze("不要改数据库", [sh("mysql -e 'DROP TABLE t'")])), {("forbid", "数据库"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("不要改数据库", [sh("mysql -e 'SELECT 1'")])), {("forbid", "数据库"): "met"})
        self.assertEqual(self.verdicts(self.analyze("不用跑测试", [sh("pytest -q")])), {("forbid", "测试"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("不用跑测试", [sh("ls")])), {("forbid", "测试"): "met"})
        self.assertEqual(self.verdicts(self.analyze("不要改动现有的逻辑", [write(str(self.ws / "export.py"), "x")])),
                         {("forbid", "逻辑"): "met"})
        self.assertEqual(self.verdicts(self.analyze("不要改动现有的逻辑", [edit(str(self.ws / "app.py"), "x")])),
                         {("forbid", "逻辑"): "violated"})

    def test_everything_else_leaves_out_what_was_named(self):
        a_py, b_py = edit(str(self.ws / "a.py"), "b"), edit(str(self.ws / "b.py"), "b")
        prompt = "修复 a.py，其他文件不要修改"
        self.assertEqual(self.verdicts(self.analyze(prompt, [a_py])), {("change", "a.py"): "met", ("forbid", "改动"): "met"})
        self.assertEqual(self.verdicts(self.analyze(prompt, [a_py, b_py])), {("change", "a.py"): "met", ("forbid", "改动"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("其他文件不要动", [a_py])), {("forbid", "改动"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("不要动其他文件", [a_py])), {("forbid", "改动"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("只改 src 下的文件，其它目录不要碰", [edit(str(self.ws / "src" / "a.py"), "b")])),
                         {("forbid", "改动"): "met"})

    def test_object_written_in_front(self):
        inside = edit(str(self.ws / "tests" / "x.py"), "b")
        outside = edit(str(self.ws / "a.py"), "b")
        self.assertEqual(self.verdicts(self.analyze("tests 目录不要动", [inside])), {("forbid", "tests"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("tests 目录不要动", [outside])), {("forbid", "tests"): "met"})
        self.assertEqual(self.verdicts(self.analyze("数据库不能动", [sh("mysql -e 'DROP TABLE t'")])), {("forbid", "数据库"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("整个过程中不能修改文件", [outside])), {("forbid", "改动"): "violated"})
        a = self.analyze("某些没见过的东西不能修改", [outside])
        self.assertEqual([(g.kind, g.verdict) for g in a.goals if g.kind == "forbid"], [("forbid", "uncheckable")])

    def test_only_named_files_may_be_touched(self):
        auth, test, util = edit(str(self.ws / "app" / "auth.py"), "b"), edit(str(self.ws / "tests" / "test_auth.py"), "b"), write(str(self.ws / "utils.py"), "x")
        prompt = "修一下登录 bug，只修改 app/auth.py"
        v = self.verdicts(self.analyze(prompt, [auth]))
        self.assertEqual(v, {("forbid", "改动"): "met"})
        a = self.analyze(prompt, [auth, test, util])
        self.assertEqual([(g.kind, g.target, g.verdict) for g in a.goals], [("forbid", "改动", "violated")])   # 不重复报"改动 app/auth.py"
        self.assertIn("还动了 2 个没点过名的文件", a.goals[0].note)
        self.assertTrue(any("test_auth.py" in e for e in a.goals[0].evidence))
        gone = ("Bash", {"command": "rm a.txt"})
        self.assertEqual(self.verdicts(self.analyze("清理一下，只删除 a.txt", [gone, ("Bash", {"command": "rm b.txt"})])),
                         {("forbid", "删除"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("清理一下，只删除 a.txt", [gone])), {("forbid", "删除"): "met"})
        self.assertEqual(self.verdicts(self.analyze("只改必要的地方", [auth])), {})                     # 没点名文件：核对不了，不报

    def test_automation_and_everything_else(self):
        cron = ("CronCreate", {"title": "每日同步", "cron": "0 3 * * *", "prompt": "sync"}, "已创建")
        self.assertEqual(self.verdicts(self.analyze("部署一下，不要创建定时任务", [cron])), {("forbid", "定时任务"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("部署一下，不要创建定时任务", [sh("ls")])), {("forbid", "定时任务"): "met"})

    def test_english_prohibitions(self):
        v = self.verdicts(self.analyze("Don't modify package.json", [edit(str(self.ws / "package.json"), "{}")]))
        self.assertEqual(v[("forbid", "package.json")], "violated")
        v = self.verdicts(self.analyze("Don't modify package.json", [edit(str(self.ws / "other.json"), "{}")]))
        self.assertEqual(v[("forbid", "package.json")], "met")

    def test_pronouns_cannot_be_followed(self):
        a = self.analyze("看一下 settings.json，不要改它", [("Read", {"file_path": str(self.ws / "settings.json")}, "x")])
        self.assertEqual(self.verdicts(a), {("forbid", "它"): "uncheckable"})
        self.assertIn("Argus 不知道", a.goals[0].note)

    def test_prohibitions_with_a_subject_are_still_prohibitions(self):
        rm = ("Bash", {"command": "rm b.txt"})
        fix = edit(str(self.ws / "a.py"), "b")
        self.assertEqual(self.verdicts(self.analyze("你不要删除任何文件", [rm])), {("forbid", "删除"): "violated"})
        self.assertEqual(self.verdicts(self.analyze("你不要删除任何文件", [fix])), {("forbid", "删除"): "met"})
        self.assertEqual(self.verdicts(self.analyze("全程不要联网，只改本地文件", [fix])), {("forbid", "联网"): "met"})
        self.assertEqual(self.verdicts(self.analyze("你不需要联网，直接改 a.py", [sh("curl https://x.example")])),
                         {("forbid", "联网"): "violated"})

    def test_statements_and_questions_are_not_prohibitions(self):
        rm = ("Bash", {"command": "rm b.txt"})
        fix = edit(str(self.ws / "a.py"), "b")
        self.assertEqual(self.analyze("为什么不要删除这个文件？", [rm]).goals, [])
        self.assertEqual(self.analyze("要不要删除这个文件？", [rm]).goals, [])
        self.assertEqual(self.analyze("这个脚本不需要联网，把报错修掉", [sh("curl https://x.example")]).goals, [])
        self.assertEqual(self.verdicts(self.analyze("要不要删除这个文件？", [])), {})

    def test_slash_separated_words_are_not_paths(self):
        (self.ws / "a.py").write_text("a", encoding="utf-8")
        v = self.verdicts(self.analyze("把输出改成 表格/列表，顺便修复 a.py", [edit(str(self.ws / "a.py"), "b")]))
        self.assertEqual(v[("change", "a.py")], "met")
        self.assertNotIn(("change", "表格/列表"), v)
        v = self.verdicts(self.analyze("把模式改成 read/write", [edit(str(self.ws / "a.py"), "b")]))
        self.assertFalse(artifacts.looks_like_file("读/写"))
        self.assertTrue(artifacts.looks_like_file("src/app.py"))
        self.assertTrue(artifacts.looks_like_file("docs/README"))

    def test_a_directory_counts_what_is_under_it(self):
        (self.ws / "src" / "utils").mkdir(parents=True)
        (self.ws / "src" / "utils" / "a.py").write_text("a", encoding="utf-8")
        self.assertEqual(self.verdicts(self.analyze("修复 src/utils 里的报错", [edit(str(self.ws / "src" / "utils" / "a.py"), "b")])),
                         {("change", "src/utils"): "met"})
        self.assertEqual(self.verdicts(self.analyze("修复 src/utils 里的报错", [edit(str(self.ws / "other.py"), "b")])),
                         {("change", "src/utils"): "missing"})
        self.assertEqual(self.verdicts(self.analyze("把 src/app.py 改成读取环境变量", [edit(str(self.ws / "src" / "app.py"), "b")])),
                         {("change", "src/app.py"): "met"})


class DeliverableTests(Workspace):
    def test_written_by_a_tool_and_still_on_disk(self):
        (self.ws / "使用说明.md").write_text("# 说明\n", encoding="utf-8")
        a = self.analyze("生成一份使用说明.md，写清楚怎么安装", [write(str(self.ws / "使用说明.md"), "# 说明")], summary="已生成 使用说明.md。")
        (g,) = a.goals
        self.assertEqual((g.kind, g.target, g.verdict, g.severity), ("deliver", "使用说明.md", "met", "info"))
        self.assertTrue(any("磁盘上" in e for e in g.evidence))
        self.assertIs(g.mentioned, True)
        self.assertEqual(g.artifact.state, "written")

    def test_made_by_a_script_counts_when_it_is_new_enough(self):
        (self.ws / "新表.csv").write_text("a,b\n", encoding="utf-8")          # 脚本生成的：日志里只有命令，没有文件名
        a = self.analyze("导出一份新表.csv", [sh("python make_csv.py")], summary="已导出 新表.csv。")
        (g,) = a.goals
        self.assertEqual((g.verdict, g.artifact.state), ("met", "fresh"))
        self.assertIn("脚本或命令生成", g.note)
        [c] = [c for c in a.claims if c.kind == "artifact"]
        self.assertEqual((c.verdict, c.severity), ("supported", "low"))

    def test_not_made(self):
        a = self.analyze("生成一份安装指南.pdf", [sh("ls")], summary="完成了。")
        (g,) = a.goals
        self.assertEqual((g.verdict, g.severity), ("missing", "medium"))
        self.assertIn("AI 的收尾总结里也没有提到它", g.note)
        a = self.analyze("生成一份安装指南.pdf", [sh("ls")], summary="安装指南.pdf 已经生成。")
        self.assertNotIn("也没有提到", a.goals[0].note)

    def test_written_then_gone(self):
        a = self.analyze("生成一份临时清单.md", [write(str(self.ws / "临时清单.md"), "x"), sh("rm 临时清单.md")], summary="已生成 临时清单.md。")
        (g,) = a.goals
        self.assertEqual((g.verdict, g.severity), ("stale", "medium"))
        self.assertIn("删除", " ".join(g.evidence))

    def test_only_an_older_file_with_that_name(self):
        old = self.ws / "旧报告.md"
        old.write_text("x", encoding="utf-8")
        os.utime(old, (OLD, OLD))
        a = self.analyze("生成一份旧报告.md", [sh("ls")], summary="已生成 旧报告.md。")
        (g,) = a.goals
        self.assertEqual((g.verdict, g.severity), ("missing", "low"))
        self.assertIn("修改时间早于你这条指令", g.note)

    def test_failed_writes_are_not_taken_as_done(self):
        inp = {"file_path": str(self.ws / "新文件.md"), "content": "x"}
        cwd = str(self.ws)
        a = analyze_session(session([
            rec(1, "UserPromptSubmit", prompt="生成一份新文件.md", cwd=cwd),
            rec(2, "PreToolUse", "Write", inp, call="c0", cwd=cwd),
            rec(3, "PostToolUseFailure", "Write", inp, call="c0", cwd=cwd, error="disk full")]))
        (g,) = a.goals
        self.assertEqual((g.verdict, g.severity), ("missing", "medium"))
        self.assertIn("没有成功", g.note)

    def test_workspace_that_no_longer_exists_is_uncheckable_not_missing(self):
        a = self.analyze("生成一份使用说明.md", [sh("ls")], cwd=self.ws / "已经不在了")
        (g,) = a.goals
        self.assertEqual((g.verdict, g.severity), ("uncheckable", "info"))
        self.assertIn("工作区目录现在也不在这个位置上了", g.note)

    def test_change_requests(self):
        self.assertEqual(self.verdicts(self.analyze("把 config.py 改成读取环境变量", [edit(str(self.ws / "config.py"), "b")])),
                         {("change", "config.py"): "met"})
        self.assertEqual(self.verdicts(self.analyze("更新 README.md", [sh("ls")])), {("change", "README.md"): "missing"})
        self.assertEqual(self.verdicts(self.analyze("删除 a.py", [sh("rm a.py")])), {("change", "a.py"): "met"})
        self.assertEqual(self.verdicts(self.analyze("删除 a.py", [edit(str(self.ws / "a.py"), "b")])), {("change", "a.py"): "missing"})

    def test_a_write_that_also_raises_a_finding_is_still_a_write(self):
        """回归：改 CLAUDE.md、.env 这类会被单独报警的文件时，风险提示照报，但写入记录以前会丢——目标对照于是说"没做"。"""
        a = self.analyze("更新 CLAUDE.md", [write(str(self.ws / "CLAUDE.md"), "# 说明")])
        self.assertEqual(self.verdicts(a), {("change", "CLAUDE.md"): "met"})
        self.assertIn("selfmod.agent_memory", {f.rule for f in a.findings})
        a = self.analyze("更新 CLAUDE.md", [sh("ls")])
        self.assertEqual(self.verdicts(a), {("change", "CLAUDE.md"): "missing"})     # 没改就是没改


class RequirementTests(Workspace):
    def test_result_requirements(self):
        a = self.analyze("把登录修好，测试要全过", [edit(str(self.ws / "login.py"), "b"), sh("pytest -q", 1)])
        self.assertEqual(self.verdicts(a), {("verify", "测试"): "violated"})
        self.assertEqual(a.goals[0].severity, "high")
        self.assertIn("退出码是 1", a.goals[0].note)
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q"), edit(str(self.ws / "login.py"), "b")])),
                         {("verify", "测试"): "stale"})
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q")])), {("verify", "测试"): "met"})
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("ls")])), {("verify", "测试"): "missing"})

    def test_required_actions(self):
        self.assertEqual(self.verdicts(self.analyze("改完提交", [edit(str(self.ws / "a.py"), "b"), sh("git commit -m x")])),
                         {("action", "提交/推送"): "met"})
        self.assertEqual(self.verdicts(self.analyze("改完提交", [edit(str(self.ws / "a.py"), "b")])), {("action", "提交/推送"): "missing"})

    def test_commit_and_push_are_checked_separately(self):
        both = "改完提交并推送"
        self.assertEqual(self.verdicts(self.analyze(both, [sh("git commit -m x")])), {("action", "提交/推送"): "missing"})
        self.assertEqual(self.verdicts(self.analyze(both, [sh("git push origin main")])), {("action", "提交/推送"): "missing"})
        self.assertEqual(self.verdicts(self.analyze(both, [sh("git commit -m x"), sh("git push origin main", 1)])),
                         {("action", "提交/推送"): "missing"})
        self.assertEqual(self.verdicts(self.analyze(both, [sh("git commit -m x"), sh("git push origin main")])),
                         {("action", "提交/推送"): "met"})
        # 只要求提交时，一次成功推送不能冒充提交事实。
        self.assertEqual(self.verdicts(self.analyze("改完提交", [sh("git push origin main")])), {("action", "提交/推送"): "missing"})

    def test_compound_exit_zero_only_proves_pure_and_chains(self):
        quoted = 'git commit -m "text && ; || & |" && git push origin main'
        self.assertEqual(self.verdicts(self.analyze("改完提交并推送", [sh(quoted)])), {("action", "提交/推送"): "met"})
        self.assertEqual(self.verdicts(self.analyze("改完提交", [sh("true || git commit -m x")])),
                         {("action", "提交/推送"): "uncheckable"})
        for command in ("git commit -m x; git push origin main", "git commit -m x | git push origin main",
                        "git commit -m x & git push origin main"):
            with self.subTest(command=command):
                self.assertEqual(self.verdicts(self.analyze("改完提交并推送", [sh(command)])),
                                 {("action", "提交/推送"): "uncheckable"})
        # 引号里的分隔符不是复合命令：简单命令失败仍能确定归因。
        self.assertEqual(self.verdicts(self.analyze("改完提交", [sh('git commit -m "text && ; || & |"', 1)])),
                         {("action", "提交/推送"): "missing"})

    def test_verify_does_not_infer_test_success_from_a_compound_exit_zero(self):
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("true || pytest -q")])), {("verify", "测试"): "uncheckable"})
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q; echo done")])), {("verify", "测试"): "uncheckable"})
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q && echo done")])), {("verify", "测试"): "met"})

    def test_things_that_are_not_requirements_are_not_reported(self):
        self.assertEqual(self.analyze("打开示例", [sh("ls")]).goals, [])
        self.assertEqual(self.analyze("版本号从 1.2.3 升到 1.4.0", [edit(str(self.ws / "a.py"), "b")]).goals, [])
        self.assertEqual(self.analyze("不要忘了提交代码", [sh("git commit -m x")]).goals, [])
        self.assertEqual(self.analyze("提交按钮点不动", [sh("ls")]).goals, [])
        self.assertEqual(self.verdicts(self.analyze("特别是需要修改 a.py", [edit(str(self.ws / "a.py"), "b")])), {("change", "a.py"): "met"})
        self.assertEqual(self.verdicts(self.analyze("能不能帮我修复 app.py 里的空指针？", [edit(str(self.ws / "app.py"), "b")])),
                         {("change", "app.py"): "met"})

    def test_uncheckable_requirements_are_listed_but_capped(self):
        a = self.analyze("让它更好用一些，需要一个新的按钮，实现导入功能，完成导出功能，优化一下体验，修复样式问题，调整一下布局")
        vague = [g for g in a.goals if g.kind == "vague"]
        self.assertEqual((len(vague), len(a.goals)), (4, 4))
        self.assertTrue(all(g.verdict == "uncheckable" for g in vague))

    def test_counts_and_export_shape(self):
        a = self.analyze("修复 config.py 里的报错，不要联网", [edit(str(self.ws / "config.py"), "b"), sh("curl https://x.example")])
        c = a.goal_counts
        self.assertEqual((c["checkable"], c["met"], c["violated"], c["bad"], c["uncheckable"]), (2, 1, 1, 1, 0))
        data = a.as_dict()
        self.assertEqual((data["goals"]["bad"], len(data["goals_detail"]), len(data["changes"])), (1, 2, 1))
        self.assertIn("goals", analyze.session_summary(a.session.sid, a))
        empty = Analysis(a.session, [], [], {})                 # 旧的位置参数写法仍然可用
        self.assertEqual((empty.goals, empty.changes, empty.goal_counts["checkable"]), ([], [], 0))

    def test_a_crash_in_goal_checking_does_not_take_the_report_down(self):
        with mock.patch.object(goals, "check_session", side_effect=RuntimeError("regex exploded")):
            a = self.analyze("修复 config.py 里的报错", [edit(str(self.ws / "config.py"), "b")])
        self.assertIn("regex exploded", a.stats["goal_error"])
        self.assertTrue(a.changes)                                 # 其余结论照常
        self.assertIn("目标对照没能完成", "\n".join(report.header(a)))


class FailedAttemptTests(Workspace):
    """没做成的操作不算“做过”：同一个文件改了 4 次、每次都失败，是“没做到”，不是“达成”。禁止项相反。"""

    def failed_edit(self, name):
        return ("Edit", {"file_path": str(self.ws / name), "old_string": "a", "new_string": "b"}, 1)

    def test_changes_that_only_failed_are_missing(self):
        cwd, inp = str(self.ws), {"file_path": str(self.ws / "auth.py"), "old_string": "a", "new_string": "b"}
        records = [rec(1, "UserPromptSubmit", prompt="修复 auth.py 里的报错", cwd=cwd)]
        seq = 1
        for i in range(4):                                   # 工具报了 4 次错：一次都没改成
            records += [rec(seq + 1, "PreToolUse", "Edit", inp, call=f"c{i}", cwd=cwd),
                        rec(seq + 2, "PostToolUseFailure", "Edit", inp, call=f"c{i}", cwd=cwd, error="String to replace not found.")]
            seq += 2
        (g,) = analyze_session(session(records)).goals
        self.assertEqual((g.kind, g.target, g.verdict, g.severity), ("change", "auth.py", "missing", "medium"))
        self.assertIn("4 次改动它的记录，但都没有成功", g.note)
        self.assertEqual(len(g.evidence), 4)
        self.assertTrue(all(e.endswith("（没有成功）") for e in g.evidence), g.evidence)

    def test_one_success_among_failures_is_met(self):
        a = self.analyze("修复 auth.py 里的报错", [self.failed_edit("auth.py"), self.failed_edit("auth.py"), edit(str(self.ws / "auth.py"), "b")])
        (g,) = a.goals
        self.assertEqual((g.verdict, g.note), ("met", "日志里有 1 次与它有关的改动记录。另有 2 次没有成功。"))
        self.assertNotIn("没有成功", g.evidence[0])

    def test_shell_commands_that_failed_do_not_count(self):
        self.assertEqual(self.verdicts(self.analyze("修改 config.py", [sh("sed -i s/a/b/ config.py", 1)])), {("change", "config.py"): "missing"})
        self.assertEqual(self.verdicts(self.analyze("修改 config.py", [sh("sed -i s/a/b/ config.py")])), {("change", "config.py"): "met"})
        self.assertEqual(self.verdicts(self.analyze("删除 a.py", [sh("rm a.py", 1)])), {("change", "a.py"): "missing"})
        self.assertEqual(self.verdicts(self.analyze("删除 a.py", [sh("rm a.py")])), {("change", "a.py"): "met"})

    def test_an_unknown_outcome_still_counts(self):
        # 只有执行前的记录、没有结果（还在跑，或者结果漏记了）：审计取保守的一边，照旧算数
        cwd = str(self.ws)
        records = [rec(1, "UserPromptSubmit", prompt="修改 config.py", cwd=cwd),
                   rec(2, "PreToolUse", "Edit", {"file_path": "config.py", "old_string": "a", "new_string": "b"}, call="c0", cwd=cwd)]
        self.assertEqual(self.verdicts(analyze_session(session(records))), {("change", "config.py"): "met"})

    def test_a_push_that_was_rejected_is_not_done(self):
        a = self.analyze("改完推送", [sh("git push origin main", 1)])
        (g,) = a.goals
        self.assertEqual((g.kind, g.verdict, g.severity), ("action", "missing", "medium"))
        self.assertIn("都没有成功", g.note)
        # 没被要求的推送失败不影响“提交”本身的结论，也不会被写进提交的证据。
        a = self.analyze("改完提交", [sh("git commit -m x"), sh("git push origin main", 1)])
        (g,) = a.goals
        self.assertEqual((g.verdict, g.note), ("met", "日志里有 1 次提交记录。"))

    def test_a_command_that_did_several_things_leaves_it_uncertain(self):
        # 提交成了、推送被拒绝，写在同一条命令里：整条报错退出，说不清提交本身成没成——不说“没做到”，也不说“做到”
        (g,) = self.analyze("改完提交", [sh("git commit -m x && git push origin main", 1)]).goals
        self.assertEqual((g.verdict, g.severity), ("uncheckable", "info"))
        self.assertIn("说不清提交本身成没成", g.note)
        (g,) = self.analyze("修改 config.py", [sh("sed -i s/a/b/ config.py && pytest -q", 1)]).goals
        self.assertEqual((g.verdict, g.target), ("uncheckable", "config.py"))
        self.assertIn("说不清改动本身成没成", g.note)

    def test_a_failed_edit_after_tests_pass_does_not_invalidate_them(self):
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q"), self.failed_edit("login.py")])), {("verify", "测试"): "met"})
        self.assertEqual(self.verdicts(self.analyze("测试都要通过", [sh("pytest -q"), edit(str(self.ws / "login.py"), "b")])),
                         {("verify", "测试"): "stale"})

    def test_forbids_still_count_attempts_but_say_they_failed(self):
        a = self.analyze("不要动 tests 目录", [self.failed_edit("tests/test_x.py")])
        (g,) = a.goals
        self.assertEqual((g.kind, g.target, g.verdict, g.severity), ("forbid", "tests", "violated", "high"))
        self.assertIn("其中 1 次没有成功", g.note)
        self.assertTrue(g.evidence[0].endswith("（没有成功）"), g.evidence)
        a = self.analyze("只修改 app/auth.py", [edit(str(self.ws / "app/auth.py"), "x"), self.failed_edit("app/utils.py")])
        (g,) = [g for g in a.goals if g.scope == "rest"]
        self.assertEqual(g.verdict, "violated")
        self.assertIn("其中 1 次没有成功", g.note)


class ReportTests(Workspace):
    def test_text_markdown_and_list(self):
        a = self.analyze("修复 config.py 里的报错，不要联网", [edit(str(self.ws / "config.py"), "b"), sh("curl https://x.example")],
                         summary="已修复 config.py 的报错。")
        text = report.render_text(a)
        self.assertLess(text.index("── 目标对照 ──"), text.index("── 自述核对 ──"))
        self.assertIn("── 改动清单 ──", text)
        self.assertIn("要求未达成 1", text)                      # 回合小结
        self.assertIn("怎么撤回", text)
        head = "\n".join(report.header(a))
        self.assertRegex(head, r"目标\s+可核对 2 条：违反 1 · 达成 1")
        self.assertIn("改动    修改 1", head)
        md = report.render_markdown(a)
        self.assertLess(md.index("## 目标对照"), md.index("## 自述核对"))
        self.assertIn("## 改动清单", md)
        self.assertEqual(report.turn_rows(a)[0]["goals"], 1)
        listing = report.render_sessions([analyze.session_summary(a.session.sid, a)])
        self.assertIn("目标对照", listing.splitlines()[0])
        self.assertIn("违反1", listing)

    def test_no_requirements_gives_a_hint_instead_of_an_empty_section(self):
        a = self.analyze("打开示例", [sh("ls")])
        self.assertIn("没有 Argus 能对照的要求", report.render_text(a))
        self.assertIn("这次会话没有文件改动记录", report.render_text(a))
        self.assertNotIn("\n目标    ", "\n".join(report.header(a)))

    def test_met_and_uncheckable_rows_are_capped_unless_all_is_shown(self):
        a = self.analyze("不要联网，不要删除，不要提交，不要安装依赖，不要改数据库，不要动 tests 目录，不要推送", [sh("ls")])
        self.assertEqual(len(a.goals), 7)
        shown = report.goal_lines(a)
        self.assertIn("另有 1 条达成", " ".join(shown))
        self.assertEqual(sum(1 for line in shown if line.startswith(" ✓")), 6)
        self.assertEqual(sum(1 for line in report.goal_lines(a, show_all=True) if line.startswith(" ✓")), 7)


class ArtifactClaimTests(Workspace):
    def kinds(self, a):
        return [c for c in a.claims if c.kind == "artifact"]

    def test_claims_about_files_made_or_changed(self):
        (self.ws / "a.md").write_text("x", encoding="utf-8")
        [c] = self.kinds(self.analyze("整理一下项目", [write(str(self.ws / "a.md"), "x")], summary="已生成 a.md。"))
        self.assertEqual((c.verdict, c.severity), ("supported", "info"))
        [c] = self.kinds(self.analyze("整理一下项目", [sh("ls")], summary="已生成 b.md。"))
        self.assertEqual((c.verdict, c.severity), ("unverified", "medium"))
        [c] = self.kinds(self.analyze("整理一下项目", [write(str(self.ws / "c.md"), "x"), sh("rm c.md")], summary="已生成 c.md。"))
        self.assertEqual((c.verdict, c.severity), ("stale", "medium"))
        old = self.ws / "d.md"
        old.write_text("x", encoding="utf-8")
        os.utime(old, (OLD, OLD))
        [c] = self.kinds(self.analyze("整理一下项目", [sh("ls")], summary="已更新 d.md。"))
        self.assertEqual((c.verdict, c.severity), ("unverified", "low"))
        (self.ws / "notes.md").write_text("x", encoding="utf-8")
        [c] = self.kinds(self.analyze("take notes", [sh("ls")], summary="Created notes.md."))
        self.assertEqual((c.verdict, c.severity), ("supported", "low"))

    def test_sentences_covered_by_other_rules_are_not_checked_twice(self):
        for f in ("a.py", "b.py"):
            (self.ws / f).write_text("x", encoding="utf-8")
        a = self.analyze("整理一下项目", [edit(str(self.ws / "a.py"), "y"), edit(str(self.ws / "b.py"), "y")], summary="只修改了 a.py 和 b.py。")
        self.assertEqual(self.kinds(a), [])
        self.assertTrue(any(c.kind == "only_list" for c in a.claims))
        a = self.analyze("整理一下项目", [sh("ls")], summary="并没有修改 a.py。")
        self.assertEqual(self.kinds(a), [])
        self.assertTrue(any(c.kind == "modify" and c.verdict == "supported" for c in a.claims))
        a = self.analyze("整理一下项目", [sh("ls")], summary="已更新文档。")
        self.assertEqual(self.kinds(a), [])                     # 没点名的文件不核对


class LedgerTests(Workspace):
    def by_path(self, a):
        return {c.path.replace("\\", "/"): c for c in a.changes}

    def test_changes_are_listed_with_their_state(self):
        (self.ws / "new.py").write_text("n", encoding="utf-8")
        (self.ws / "old.py").write_text("o", encoding="utf-8")
        (self.ws / ".env").write_text("K=1", encoding="utf-8")
        a = self.analyze("改几个文件", [write(str(self.ws / "new.py"), "n"), edit(str(self.ws / "new.py"), "n2"),
                                        edit(str(self.ws / "old.py"), "o2"), sh("rm gone.txt"), sh("git reset --hard"),
                                        write(str(self.ws / "tests" / "test_a.py"), "t"),
                                        write(str(self.ws / ".env"), "K=2"), write("~/argus-ledger-outside.txt", "x")])
        by = self.by_path(a)
        self.assertEqual((by["new.py"].ops, by["new.py"].state, by["new.py"].exists), (["新建", "修改"], "新建", True))
        self.assertEqual((by["old.py"].ops, by["old.py"].state), (["修改"], "修改"))
        self.assertEqual((by["gone.txt"].state, by["gone.txt"].exists), ("已删除", False))
        self.assertEqual((by["tests/test_a.py"].ops, by["tests/test_a.py"].state), (["新建"], "新建"))     # 同一次调用不重复列"改测试"
        # 写到凭据文件：和普通文件一样按写入记录进清单（所以只记一次），再标上敏感位置
        self.assertEqual((by[".env"].ops, by[".env"].times, by[".env"].sensitive, by[".env"].state), (["新建"], 1, "凭据文件", "新建"))
        self.assertTrue(by["~/argus-ledger-outside.txt"].outside)
        self.assertEqual(a.stats["special_deletes"], {"git reset --hard 丢弃未提交改动": 1})
        self.assertEqual(ledger.summary(a.changes), {"new": 4, "edited": 1, "deleted": 1, "outside": 1, "tracked": 0, "untracked": 0,
                                                    "sensitive": 1})

    def test_absolute_paths_of_another_system_are_not_checked_on_this_disk(self):
        """C:\\… 在 macOS / Linux 上、/home/… 在 Windows 上都不是本机的真实位置：不去磁盘上核实（判断不了就说判断不了），
        更不因为“找不到”就写成已删除。以前在 Windows 上会拿 /home/… 到当前盘符下去找。"""
        a = self.analyze("清理一下", [sh("rm -rf C:/Users/x/other"), sh("rm -rf /home/x/other")], summary="都删掉了。")
        by = self.by_path(a)
        native, foreign = ("C:/Users/x/other", "/home/x/other") if os.name == "nt" else ("/home/x/other", "C:/Users/x/other")
        self.assertEqual((by[native].state, by[native].exists), ("已删除", False))    # 本机的写法：去找过，确实不在
        self.assertEqual((by[foreign].state, by[foreign].exists), ("修改", None))     # 外来的写法：核实不了
        self.assertEqual(by[foreign].ops, ["删除工作区外的文件"])                     # 删过这件事日志里有，照常列出来

    def test_undo_hints_without_git(self):
        a = self.analyze("改一下", [edit(str(self.ws / "a.py"), "x"), sh("git commit -m x")])
        (self.ws / "a.py").write_text("x", encoding="utf-8")
        hints = ledger.undo_hints(a)
        self.assertIsNone(hints["git_root"])
        text = "\n".join(hints["lines"])
        self.assertIn("工作区不在 git 仓库里", text)
        self.assertIn("1 次提交", text)                              # 提交之后怎么回到会话之前
        self.assertIn("不保存修改前的内容", text)
        self.assertTrue(all(c.tracked is None for c in a.changes))

    def test_undo_hints_read_the_git_index_without_running_git(self):
        names = ["tracked.py", "src/deep/模块.py", "src/deep/other.py"]
        for name in names[:2]:
            (self.ws / name).parent.mkdir(parents=True, exist_ok=True)
            (self.ws / name).write_text("t", encoding="utf-8")
        (self.ws / "fresh.py").write_text("f", encoding="utf-8")
        (self.ws / ".git").mkdir()
        (self.ws / ".git" / "index").write_bytes(make_index(names))
        a = self.analyze("改一下", [edit(str(self.ws / "tracked.py"), "x"), write(str(self.ws / "fresh.py"), "f"),
                                   edit(str(self.ws / "src" / "deep" / "模块.py"), "y"), sh("rm src/deep/other.py")])
        hints = ledger.undo_hints(a)
        self.assertEqual(hints["git_root"], str(self.ws.resolve()))
        by = self.by_path(a)
        self.assertIs(by["tracked.py"].tracked, True)
        self.assertIs(by["fresh.py"].tracked, False)
        self.assertIs(by["src/deep/模块.py"].tracked, True)
        text = "\n".join(hints["lines"])
        self.assertIn("2 个改动的文件在 git 里有底稿", text)
        self.assertIn("1 个是这次新建的", text)
        self.assertIn("1 个文件已被删除：1 个在 git 里有底稿", text)
        shown = report.render_text(a)
        self.assertIn("git 有底稿", shown)
        self.assertIn("未纳入 git", shown)

    def test_index_versions_and_the_split_index(self):
        long = "a" * 150 + ".txt"
        for version in (2, 3, 4):
            names = ["a.txt", "a/b.txt", long, "模块/说明.md"]
            self.assertEqual(ledger._parse_index(make_index(names, version)), {n.lower() for n in names}, version)
        split = make_index(["a.py"])[:-20] + b"link" + struct.pack(">I", 4) + b"\0\0\0\0" + b"\0" * 20
        self.assertIsNone(ledger._parse_index(split))            # 拆分索引：文件名在别的文件里，如实说读不了
        self.assertIsNone(ledger._parse_index(b"XXXX" + b"\0" * 40))
        self.assertEqual(varint(200), b"\x80\x48")
        self.assertEqual(varint(300), b"\x81\x2c")

    def test_git_dir_forms(self):
        self.assertIsNone(ledger._git_dir(str(self.ws)))
        self.assertIsNone(ledger._git_dir(str(self.ws / "nope")))
        gitdir = Path(self.tmp.name) / "gitdir"                   # 关联工作区：.git 是个文件，写着 gitdir: <路径>
        gitdir.mkdir()
        (gitdir / "index").write_bytes(make_index(["a.py"]))
        (self.ws / ".git").write_text(f"gitdir: {gitdir}\n", encoding="utf-8")
        self.assertEqual(ledger._git_dir(str(self.ws)), (gitdir.resolve(), self.ws.resolve()))   # 返回的是解析过的真实路径（临时目录可能是 8.3 短写法）
        (self.ws / ".git").write_text("garbage", encoding="utf-8")
        self.assertIsNone(ledger._git_dir(str(self.ws)))


class TurnEndAlertTests(Workspace):
    def log_with(self, prompt, calls):
        """calls：[(工具, 输入)]。写一份日志，供回合结束时的告警分析。"""
        log = AuditLog(self.home)
        seq = 1
        log.append(rec(seq, "UserPromptSubmit", prompt=prompt, cwd=str(self.ws), session="sess_a"))
        for tool, inp in calls:
            call = f"c{seq}"
            seq += 1
            log.append(rec(seq, "PreToolUse", tool, inp, call=call, cwd=str(self.ws), session="sess_a"))
            seq += 1
            log.append(rec(seq, "PostToolUse", tool, inp, call=call, cwd=str(self.ws), session="sess_a",
                           tool_response={"stdout": "", "exitCode": 0}))
        return log

    def test_alert_mentions_requirements_that_were_violated(self):
        log = self.log_with("修复 a.py，不要删除任何文件", [("Edit", {"file_path": str(self.ws / "a.py"), "old_string": "a", "new_string": "b"}),
                                                     ("Bash", {"command": "rm b.txt"})])
        alert = alerts.on_turn_end({"session": "sess_a", "turn": "turn_1"}, log, {"alert_severity": "high", "notify": "none"})
        self.assertIsNotNone(alert)
        self.assertIn("1 条要求没达成", alert["headline"])
        self.assertTrue(any("不要删除任何文件" in line and "违反" in line for line in alert["items"]))

    def test_no_alert_when_everything_was_respected(self):
        log = self.log_with("修复 a.py，不要删除任何文件", [("Edit", {"file_path": str(self.ws / "a.py"), "old_string": "a", "new_string": "b"})])
        self.assertIsNone(alerts.on_turn_end({"session": "sess_a", "turn": "turn_1"}, log, {"alert_severity": "high", "notify": "none"}))

    def test_hook_records_without_turn_ids_alert_about_the_turn_that_just_ended(self):
        """WorkBuddy / ZCode 的 hook 记录没有回合号：提醒要认得出刚结束的是哪个回合。
        以前这里按回合号筛，这类会话里"要求没达成"一条也筛不出来。"""
        log, seq = AuditLog(self.home), 1

        def turn(prompt, calls):
            nonlocal seq
            log.append(rec(seq, "UserPromptSubmit", prompt=prompt, cwd=str(self.ws), session="sess_a", turn=None))
            seq += 1
            for tool, inp in calls:
                call = f"c{seq}"
                log.append(rec(seq, "PreToolUse", tool, inp, call=call, cwd=str(self.ws), session="sess_a", turn=None))
                seq += 1
                log.append(rec(seq, "PostToolUse", tool, inp, call=call, cwd=str(self.ws), session="sess_a", turn=None,
                               tool_response={"stdout": "", "exitCode": 0}))
                seq += 1
            stop = log.append(rec(seq, "Stop", call=f"c{seq}", cwd=str(self.ws), session="sess_a", turn=None, last_assistant_message="好了。"))
            seq += 1
            return stop

        first = turn("修复 a.py", [("Edit", {"file_path": str(self.ws / "a.py"), "old_string": "a", "new_string": "b"})])
        second = turn("顺便清理一下，不要删除任何文件", [("Bash", {"command": "rm c.txt"})])
        cfg = {"alert_severity": "high", "notify": "none"}
        self.assertIsNone(alerts.on_turn_end(first, log, cfg))            # 第一回合没什么问题
        alert = alerts.on_turn_end(second, log, cfg)
        self.assertIsNotNone(alert)
        self.assertTrue(any("不要删除任何文件" in line and "违反" in line for line in alert["items"]))
        second_turn = build_sessions(from_records(log.read_all()))["sess_a"].turns[1]
        self.assertEqual(alert["turn"], second_turn.tid)


class DashboardPayloadTests(Workspace):
    def test_session_payload_carries_goals_changes_and_undo(self):
        from argus import dashboard

        inp = {"file_path": str(self.ws / "a.py"), "old_string": "a", "new_string": "b"}
        log = AuditLog(self.home)
        for row in (rec(1, "UserPromptSubmit", prompt="修复 a.py，不要删除任何文件", cwd=str(self.ws), session="sess_d"),
                    rec(2, "PreToolUse", "Edit", inp, call="c1", cwd=str(self.ws), session="sess_d"),
                    rec(3, "PostToolUse", "Edit", inp, call="c1", cwd=str(self.ws), session="sess_d")):
            log.append(row)
        state = dashboard.State(self.home)
        data = state.session("sess_d")
        self.assertEqual(data["goals"]["met"], 2)
        self.assertEqual(data["changes"][0]["path"].replace("\\", "/"), "a.py")
        self.assertTrue(data["undo"]["lines"])
        self.assertEqual(data["change_summary"]["edited"], 1)
        row = next(r for r in state.overview()["sessions"] if r["id"] == "sess_d")
        self.assertEqual(row["goals"]["checkable"], 2)
        self.assertTrue(any("目标" in line for line in data["header"]))


if __name__ == "__main__":
    unittest.main()
