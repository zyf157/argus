"""发挥状态（rules/state.py，俗称降智检测）：三条规则什么时候报、什么时候不报；宿主没记用量时如实说不知道；
概况和发现进报告、Markdown、总结词、结论和界面接口。"""
from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest import mock

from support import TempHome, rec, session  # noqa: E402

from argus import brief, cli, dashboard, marks, plain, report as rpt, rules  # noqa: E402
from argus.rules import shell, state  # noqa: E402
from argus.rules.base import Ctx, SEVERITY_WEIGHT  # noqa: E402
from argus.usage import Request  # noqa: E402

T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
SID, SUB = "sess_state", "sess_subagent_agent_state"
DEMO, DEMO_SUB = "sess_demo0000-0000-4000-8000-000000000000", "sess_subagent_agent_demo0001"
EDIT = {"file_path": "src/app.py", "old_string": "a", "new_string": "b"}
RUN, TEST = ("Bash", {"command": "python app.py"}), ("Bash", {"command": "python -m unittest discover -s tests"})
UNKNOWN = "ZCode 没有记下这次对话的模型请求（模型、档位、上下文长度、限流），Argus 无从判断 AI 的发挥稳不稳。"
# 120 步：前 60 步上下文 2 万到 3.2 万词元，后 60 步 20 万到 33.7 万
LONG = [20000 + i * 200 for i in range(60)] + [200000 + (i - 60) * 3000 for i in range(60, 120)]


def when(seconds: float, fmt: str = "%m-%d %H:%M") -> str:
    """T0 之后这么多秒的本机时间（报告里显示的是本机时间，所以期望值也按本机时间算）。"""
    return (T0 + timedelta(seconds=seconds)).astimezone().strftime(fmt)


def stamp(seconds: float) -> str:
    """T0 之后这么多秒的时间戳（UTC，和宿主事件记录里的写法一样）。"""
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def request(seconds, *, model="GLM-5.4", variant="max", source="main_turn", context=20000, error="", retries=0,
            status="completed", turn="turn_1") -> Request:
    return Request(started=T0 + timedelta(seconds=seconds), turn=turn, model=model, variant=variant, provider="bigmodel",
                   source=source, status=status, error=error, retries=retries, context=context)


def throttled(total: int, every: int, start: int = 0, error="rate_limited") -> list[Request]:
    """total 次请求，逢 every 的倍数那一次被限流并重试一回。"""
    return [request(start + i, error=error if i % every == 0 else "", retries=1 if i % every == 0 else 0) for i in range(total)]


def outcomes(late: str) -> list[str]:
    """前 60 步都成功；后 60 步每四步错一步（late 说错法）。"""
    return ["ok"] * 60 + [late if i % 4 == 0 else "ok" for i in range(60)]


def build(outcomes_, contexts=(), requests=(), *, sid=SID, prompt="把项目重构一下", recorded=True):
    """一个回合的会话：一条指令、若干次调用、一段收尾总结，外加宿主记的模型请求。
    outcomes_ 说每一步的结局（ok / fail / exit / refused / approved / unknown / test）；
    contexts 是每一步发出时那一次请求带的上下文（词元），第 i 步跟在第 i 次请求后面；requests 是另外追加的请求；
    recorded=False 表示宿主根本没记模型请求（别的宿主，或者记录丢了）。"""
    records: list[dict] = []

    def add(kind, *args, **data):
        records.append(rec(len(records) + 1, kind, *args, session=sid, turn="turn_1", mode="build", **data))

    add("UserPromptSubmit", prompt=prompt, ts=stamp(0))
    own = []
    for i, outcome in enumerate(outcomes_):
        start = 10 + i * 10
        own.append(request(start, context=contexts[i] if contexts else 20000))
        tool, inp = (TEST if outcome == "test" else RUN) if outcome in ("exit", "test") else ("Edit", EDIT)
        call = f"c{i}"
        add("PreToolUse", tool, inp, call=call, ts=stamp(start + 2))
        if outcome in ("refused", "approved"):
            add("PermissionRequest", tool, inp, call=call, reason="x", ts=stamp(start + 3))
        if outcome in ("ok", "approved"):
            add("PostToolUse", tool, inp, call=call, ts=stamp(start + 3 if outcome == "ok" else start + 4),
                tool_response={"stdout": "", "exitCode": 0})
        elif outcome == "fail":
            add("PostToolUseFailure", tool, inp, call=call, ts=stamp(start + 3), error="No such file or directory")
        elif outcome in ("exit", "test"):
            add("PostToolUse", tool, inp, call=call, ts=stamp(start + 3), tool_response={"stdout": "", "exitCode": 1})
    add("Stop", call=f"c{len(outcomes_) - 1}", ts=stamp(10 + len(outcomes_) * 10),
        last_assistant_message="改完了。", toolCallCount=len(outcomes_))
    built = session(records, sid)
    built.requests = sorted([*own, *requests] if recorded else [*requests], key=lambda r: r.started)
    return built


def judged(built):
    """分析这个会话：返回 (分析结果, 其中发挥状态的发现)。"""
    a = rules.analyze_session(built)
    return a, [f for f in a.findings if f.category == "state"]


def points_of(built) -> list[tuple]:
    """只跑调用级规则，然后看“每一步带着多长的上下文”挑出了哪些步。"""
    ctx = Ctx(built)
    for call in built.calls:
        shell.check_call(ctx, call)
    return state._points(ctx)


class ModelSwitchTests(unittest.TestCase):
    def test_a_change_of_model_in_the_middle_is_reported(self):
        later = [request(100 + i, model="GLM-5.3-Flash") for i in range(3)]
        a, found = judged(build(["ok"] * 3, requests=later))
        (f,) = found
        self.assertEqual((f.rule, f.severity, f.category, f.confidence), ("state.model_switch", "medium", "state", "high"))
        self.assertEqual(f.title, "主对话中途换过模型：GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）")
        self.assertEqual(f.target, "GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）")
        self.assertEqual(f.evidence, [f"{when(100)}  GLM-5.4（档位 max）（3 次请求）→ GLM-5.3-Flash（档位 max）"])
        self.assertEqual(f.facts, {"switches": 1, "from": "GLM-5.4（档位 max）", "to": "GLM-5.3-Flash（档位 max）"})
        self.assertEqual((f.ts, f.call_id, f.id), (T0 + timedelta(seconds=100), None, "F-001"))   # 有编号：能标误报

    def test_a_change_of_variant_only_is_called_a_change_of_level(self):
        a, found = judged(build(["ok"] * 3, requests=[request(100 + i, variant="low") for i in range(3)]))
        (f,) = found
        self.assertEqual(f.title, "主对话中途换过档位：GLM-5.4 档位 max → low")

    def test_several_changes_are_one_finding_that_lists_them(self):
        back = [request(100 + i, model="GLM-5.3-Flash") for i in range(3)] + [request(200 + i) for i in range(3)]
        a, found = judged(build(["ok"] * 3, requests=back))
        (f,) = found
        self.assertEqual(f.title, "主对话中途换过模型：GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）（之后又换过 1 次）")
        self.assertEqual(len(f.evidence), 2)
        self.assertEqual(f.evidence[1], f"{when(200)}  GLM-5.3-Flash（档位 max）（3 次请求）→ GLM-5.4（档位 max）")

    def test_the_turn_is_filled_in_only_when_it_matches_an_argus_turn(self):
        a, found = judged(build(["ok"] * 3, requests=[request(100, model="GLM-5.3-Flash", turn="turn_1")]))
        self.assertEqual(found[0].turn, "turn_1")
        a, found = judged(build(["ok"] * 3, requests=[request(100, model="GLM-5.3-Flash", turn="turn_other")]))
        self.assertIsNone(found[0].turn)

    def test_requests_that_are_not_the_conversation_do_not_count(self):
        """帮手、压缩上下文、起标题本来就可能用别的模型或别的档位：不算主对话换了模型，只写进概况。"""
        others = [request(100 + i, source="subagent", model="GLM-5.3-Flash") for i in range(3)]
        others += [request(150, source="compact"), request(160, source="session_title", variant="low")]
        a, found = judged(build(["ok"] * 3, requests=others))
        self.assertEqual(found, [])
        info = a.stats["state"]
        self.assertEqual(info["lines"][0], ("模型", "主对话 GLM-5.4（档位 max） · 帮手 GLM-5.3-Flash（档位 max） · 压缩上下文 GLM-5.4（档位 max）"
                                            " · 起标题 GLM-5.4（档位 low）"))
        self.assertEqual(info["lines"][1], ("请求", "共 8 次：主对话 3 · 帮手 3 · 压缩上下文 1 · 起标题 1"))
        self.assertEqual(info["context"], {"first": 20000, "median": 20000, "max": 20000})   # 只数主对话自己的
        self.assertEqual(info["compactions"], 1)

    def test_a_helper_session_is_judged_on_its_own_requests(self):
        own = [request(10 + i * 10, source="subagent") for i in range(3)]
        a, found = judged(build(["ok"] * 3, sid=SUB, requests=own))
        self.assertEqual(found, [])
        a, found = judged(build(["ok"] * 3, sid=SUB, requests=own + [request(100, source="subagent", model="GLM-5.4-Air")]))
        (f,) = found
        self.assertEqual(f.title, "帮手中途换过模型：GLM-5.4（档位 max） → GLM-5.4-Air（档位 max）")

    def test_the_same_model_throughout_is_not_a_switch(self):
        self.assertEqual(judged(build(["ok"] * 5))[1], [])


class ThrottleTests(unittest.TestCase):
    def test_a_few_retries_are_not_worth_mentioning(self):
        for reqs in (throttled(100, 50), throttled(200, 40), throttled(300, 50)):
            self.assertEqual(judged(build(["ok"] * 3, requests=reqs))[1], [], len(reqs))

    def test_enough_of_them_are_a_note_and_a_lot_of_them_are_worth_a_look(self):
        a, found = judged(build(["ok"] * 3, requests=throttled(100, 20)))
        (f,) = found
        self.assertEqual((f.rule, f.severity, f.call_id), ("state.throttled", "low", None))
        self.assertEqual(f.title, "主对话请求模型时被服务端限流 5 次、重试 5 次，占请求的 5%")
        self.assertEqual(f.facts, {"limited": 5, "retries": 5, "requests": 103, "share": 0.0485})   # 自己那 3 次请求也算进去
        self.assertEqual(f.evidence, [f"{when(0)} 到 {when(80)} 之间都有"] + [f"{when(i)}  GLM-5.4（档位 max）  被限流，重试 1 回" for i in (0, 20, 40, 60)])
        self.assertEqual(f.ts, T0)
        a, found = judged(build(["ok"] * 3, requests=throttled(200, 6)))
        (f,) = found
        self.assertEqual((f.rule, f.severity), ("state.throttled", "medium"))       # 34 次、17%：从“提示”升到“中”
        self.assertIn("占请求的 17%", f.title)

    def test_retries_without_a_recorded_reason_are_not_called_throttling(self):
        reqs = [request(i, model="GLM-5.3-Flash" if i < 10 else "GLM-5.4", retries=1) for i in range(40)]
        a, found = judged(build(["ok"] * 3, requests=reqs))
        f = next(f for f in found if f.rule == "state.throttled")                     # 中途还换了模型，那是另一条发现的事
        self.assertEqual(f.title, f"主对话请求模型时重试了 40 次（宿主没有记下原因），占请求的 {40 / 43:.0%}")
        self.assertIn("宿主没有记下原因", f.why)
        self.assertNotIn("限流说明", f.why)
        self.assertEqual(f.evidence[0], "受影响最多的是 GLM-5.4（档位 max）（30 次）")
        self.assertEqual(f.evidence[2], f"{when(0)}  GLM-5.3-Flash（档位 max）  原因没有记下来，重试 1 回")
        a, found = judged(build(["ok"] * 3, requests=[request(i, error="overloaded_error") for i in range(10)]))
        self.assertEqual(next(f for f in found if f.rule == "state.throttled").title, f"主对话请求模型时被服务端限流 10 次，占请求的 {10 / 13:.0%}")


class DeepContextTests(unittest.TestCase):
    def test_more_mistakes_once_the_context_is_long(self):
        a, found = judged(build(outcomes("fail"), LONG))
        (f,) = found
        self.assertEqual((f.rule, f.severity, f.confidence, f.turn), ("state.deep_context", "medium", "medium", None))
        self.assertEqual(f.title, f"上下文长了以后，AI 操作出错的比例明显升高：{state.tokens(23900)}时 0%，{state.tokens(318500)}时 25%")
        self.assertEqual(f.evidence[:2], ["上下文短的一段（约 2 万词元以内）：40 步，出错 0 步", "上下文长的一段（约 26 万词元以上）：40 步，出错 10 步"])
        self.assertEqual(f.evidence[2:], [f"{when(10 + i * 10 + 2)}  Edit  src/app.py" for i in (80, 84, 88, 92)]    # 出错的几步，最多 4 条
                         + ["……另有 6 步没有列出"])                                       # 省略了多少要说清
        self.assertEqual(f.facts, {"short": {"context": 23900, "calls": 40, "failed": 0}, "long": {"context": 318500, "calls": 40, "failed": 10}})
        self.assertEqual(f.target, f"上下文{state.tokens(23900)} → {state.tokens(318500)}")
        self.assertEqual(f.ts, T0 + timedelta(seconds=10 + 80 * 10 + 2))            # 长的那一段里最早的一步

    def test_the_same_rate_of_mistakes_is_fine(self):
        self.assertEqual(judged(build(["ok"] * 60 + ["ok"] * 59 + ["fail"], LONG))[1], [])

    def test_too_few_steps_to_tell(self):
        contexts = [20000 + i * 100 for i in range(20)] + [300000 + i * 1000 for i in range(20)]
        self.assertEqual(judged(build(["ok"] * 20 + ["fail"] * 20, contexts))[1], [])

    def test_failing_tests_refusals_and_unfinished_steps_do_not_count(self):
        """跑测试本来就会红；你拒绝的、没记到结果的，说不算“AI 失手”都合适：都不进这个比较。"""
        self.assertEqual(judged(build(["ok"] * 60 + ["test"] * 60, LONG))[1], [])
        self.assertEqual(len(points_of(build(["ok"] * 60 + ["refused"] * 30 + ["unknown"] * 30, LONG))), 60)
        picked = points_of(build(outcomes("fail"), LONG))
        self.assertEqual((len(picked), sum(1 for p in picked if p[1])), (120, 15))

    def test_a_context_that_did_not_grow_is_not_longer(self):
        self.assertEqual(judged(build(outcomes("fail"), [100000 + i * 100 for i in range(120)]))[1], [])

    def test_a_difference_that_could_be_coincidence_is_not_reported(self):
        """上下文短的三分之一 0 个错、长的三分之一 40 步里 6 个错：比例翻了几倍，但样本这么少，赶上巧合并不难（见 Z_MIN）。"""
        self.assertEqual(judged(build(["ok"] * 60 + ["fail" if i % 6 == 0 else "ok" for i in range(60)], LONG))[1], [])

    def test_steps_before_the_first_recorded_request_are_skipped(self):
        built = build(outcomes("fail"), LONG)
        built.requests = [r for r in built.requests if r.started > T0 + timedelta(seconds=10 * 5)]      # 前五次请求的记录丢了
        self.assertEqual(len(judged(built)[1]), 1)                                     # 少了五步，结论还在


class LimitsTests(unittest.TestCase):
    def test_nothing_here_is_more_than_worth_a_look(self):
        """这一类最高到“中”：每一条都是“你最好知道”，不该触发回合结束的告警（那要“高”及以上）。"""
        a, found = judged(build(outcomes("fail"), LONG, throttled(200, 6, start=5000) + [request(6000, model="GLM-5.3-Flash")]))
        self.assertEqual(sorted(f.rule for f in found), ["state.deep_context", "state.model_switch", "state.throttled"])
        self.assertEqual({f.severity for f in found}, {"medium"})
        self.assertEqual(a.max_severity, "medium")
        self.assertTrue(all(f.call_id is None for f in found))                          # 说的是一种状态，不是哪一步操作
        self.assertLessEqual(max(SEVERITY_WEIGHT[f.severity] for f in found), 4)

    def test_without_usage_records_argus_says_it_does_not_know(self):
        a, found = judged(build(["ok"] * 3, recorded=False))
        self.assertEqual(found, [])
        self.assertEqual(a.stats["state"], {"known": False, "lines": []})
        text = rpt.render_text(a)
        self.assertIn("── 发挥状态 ──", text)
        self.assertIn(" " + UNKNOWN, text)
        self.assertNotIn("\n状态    ", text)
        self.assertNotIn("降智", text)                                    # 不知道就说不知道，不下“降智了”的结论

    def test_a_broken_check_does_not_take_the_rest_of_the_report_down(self):
        with mock.patch.object(state, "check_session", side_effect=RuntimeError("boom")):
            a = rules.analyze_session(build(["ok"] * 3, requests=throttled(200, 4)))
        self.assertEqual(a.stats["state_error"], "RuntimeError('boom')")
        self.assertNotIn("state", a.stats)
        self.assertIn("注意    发挥状态没能核对：RuntimeError('boom')", rpt.header(a))
        self.assertIn(" 没能核对：RuntimeError('boom')", rpt.render_text(a))
        self.assertIn("## 发挥状态\n\n没能核对：RuntimeError('boom')", rpt.render_markdown(a))


class OutputTests(unittest.TestCase):
    @staticmethod
    def switched():
        return judged(build(["ok"] * 3, requests=[request(100 + i, model="GLM-5.3-Flash") for i in range(3)]))[0]

    def test_the_conclusion_mentions_it_and_does_not_count_it_as_a_risky_step(self):
        s = plain.summarize(self.switched())
        point = "AI 的发挥有 1 处值得留意：中途换过模型。"
        self.assertEqual((s["headline"], s["level"]), ("没发现大问题，有一些地方留意一下", "notice"))
        self.assertIn(point, s["points"])
        self.assertEqual(s["point_tabs"][s["points"].index(point)], "findings")
        self.assertFalse(any(p.startswith("其中 ") for p in s["points"]))
        a, _ = judged(build(outcomes("fail"), LONG))
        self.assertIn("AI 的发挥有 1 处值得留意：对话长了以后出错变多。", plain.summarize(a)["points"])
        a, _ = judged(build(["ok"] * 3, requests=throttled(100, 20)))
        self.assertFalse(any("发挥" in p for p in plain.summarize(a)["points"]))    # “提示”级的限流不进结论，概况里看得到
        a = self.switched()
        gone = rpt.state_findings(a)[0]
        a = marks.apply(a, {(a.session.sid, gone.sig): {"verdict": "false_positive", "note": "", "ts": ""}})
        self.assertFalse(any("发挥" in p for p in plain.summarize(a)["points"]))    # 标成误报的不再提

    def test_the_text_report_has_a_section_between_off_task_and_claims(self):
        a = self.switched()
        f = rpt.state_findings(a)[0]
        text = rpt.render_text(a)
        self.assertLess(text.index("── 与指令无关 ──"), text.index("── 发挥状态 ──"))
        self.assertLess(text.index("── 发挥状态 ──"), text.index("── 自述核对 ──"))
        self.assertIn("\n状态    主对话 GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max） · 上下文最长约 2 万词元（宿主记录 · 非独立采集）\n", text)
        section = text[text.index("── 发挥状态 ──"):text.index("── 自述核对 ──")]
        for line in (" 模型    主对话 GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）", " 请求    共 6 次：主对话 6",
                     " 上下文  起步约 2 万词元，中位约 2 万词元，最长约 2 万词元", " 服务端  没有限流，没有重试，也没有失败的请求",
                     " （以上是宿主自己记的用量：非独立采集，只用来描述当时的状态）",
                     f" {rpt.pad('中', 4)} {f.id} {when(100, '%H:%M:%S')}  {f.title}"):
            self.assertIn(line, section)
        self.assertNotIn("未经确认", section)                             # 不是针对某一步的发现：没有“确认没确认”可言
        self.assertNotIn("降智", section)

    def test_markdown_brief_and_json_carry_it(self):
        a = self.switched()
        f = rpt.state_findings(a)[0]
        md = rpt.render_markdown(a)
        self.assertLess(md.index("与指令无关的操作：没有发现。"), md.index("## 发挥状态"))
        self.assertLess(md.index("## 发挥状态"), md.index("## 自述核对"))
        self.assertIn("- **模型**　主对话 GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）", md)
        self.assertIn(f"| 中 | {when(100, '%H:%M:%S')} | {f.title} | GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max） |", md)
        text = brief.for_session(a)
        self.assertIn("“发挥状态”里说的：档位＝", text.split(brief.BEGIN, 1)[0])          # 材料里用到的词，前面解释过
        self.assertIn("词元＝AI 读写的文字被切成的小块", text.split(brief.BEGIN, 1)[0])
        block = text[text.index("【发挥状态】"):text.index("【改动清单】")]
        self.assertIn(f"{f.id} [中] {when(100, '%H:%M:%S')} {f.title}", block)
        self.assertIn(f"   证据：{when(100)} GLM-5.4（档位 max）（3 次请求）→ GLM-5.3-Flash（档位 max）", block)
        self.assertIn("（以上是 AI 软件自己记的用量，非独立采集", block)
        self.assertNotIn(f.title, text[text.index("【风险发现】"):text.index("【与指令无关】")])
        self.assertEqual(plain.explain(f)["what"], "这次对话做到一半，AI 换了模型，或者换了档位。")
        data = a.as_dict()
        self.assertEqual(data["stats"]["state"]["known"], True)
        self.assertIn({"role": "主对话", "model": "GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）", "requests": 6}, data["stats"]["state"]["models"])
        self.assertEqual(data["findings"][0]["category_label"], "发挥状态")
        self.assertEqual(json.loads(json.dumps(data))["stats"]["state"]["lines"][0], ["模型", "主对话 GLM-5.4（档位 max） → GLM-5.3-Flash（档位 max）"])

    def test_when_the_host_records_nothing_the_brief_and_markdown_say_so(self):
        a, _ = judged(build(["ok"] * 3, recorded=False))
        text = brief.for_session(a)
        self.assertIn("【发挥状态】", text)
        self.assertIn("（AI 软件没有记下这次对话的模型请求，Argus 无从判断 AI 的发挥稳不稳。）", text)
        self.assertIn("## 发挥状态\n\n" + UNKNOWN, rpt.render_markdown(a))

    def test_counts_are_written_the_way_people_read_them(self):
        self.assertEqual(state.tokens(9000), "约 9000 词元")
        self.assertEqual(state.tokens(20000), "约 2 万词元")
        self.assertEqual(state.tokens(376800), "约 37.7 万词元")


class DashboardTests(TempHome):
    def setUp(self):
        super().setUp()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["demo", "--data-dir", str(self.home)]), 0)
        self.host = self.home / "host"                                                   # 假的“用户目录”：放宿主的用量库
        write_usage(self.host, [(DEMO, 0, "main_turn", "GLM-5.4", "max"), (DEMO, 10, "main_turn", "GLM-5.4", "max"),
                                (DEMO, 20, "main_turn", "GLM-5.3-Flash", "low"), (DEMO_SUB, 30, "subagent", "GLM-5.3-Flash", "max")])

    def test_the_page_gets_the_facts_and_the_findings(self):
        data = dashboard.State(self.home, home=self.host).session(DEMO)
        self.assertEqual(data["stats"]["state"]["known"], True)
        self.assertEqual([line[0] for line in data["stats"]["state"]["lines"]], ["模型", "请求", "上下文", "服务端"])
        self.assertEqual(data["stats"]["state"]["lines"][0][1], "主对话 GLM-5.4（档位 max） → GLM-5.3-Flash（档位 low）")
        hit = next(f for f in data["findings"] if f["rule"] == "state.model_switch")
        self.assertEqual(hit["plain"]["what"], "这次对话做到一半，AI 换了模型，或者换了档位。")
        self.assertTrue(any(line.startswith("状态    主对话 GLM-5.4") for line in data["header"]))
        json.dumps(data)
        self.assertTrue(dashboard.State(self.home, home=self.host).session(DEMO_SUB)["stats"]["state"]["known"])
        web = (dashboard.WEB_DIR / "views.js").read_text(encoding="utf-8")
        self.assertIn('x.category === "state"', web)                     # “哪些操作有风险”页里有“AI 的发挥稳不稳”这一节

    def test_a_session_whose_usage_records_changed_is_analyzed_again(self):
        """模型还在想、或者被限流重试时，事件不一定跟着变，用量记录会变：这时发挥状态的结论要重算。"""
        dash = dashboard.State(self.home, home=self.host)
        self.assertEqual(dash.session(DEMO)["stats"]["state"]["limited"], 0)
        old = dash.snapshot().analyses[DEMO]
        key = dashboard._events_key(old.session)
        self.assertIs(dash._reused(DEMO, key, old.session), old)         # 事件、用量都没变：沿用上次的结论
        changed = [*old.session.requests, request(40, error="rate_limited", retries=1)]
        self.assertIsNone(dash._reused(DEMO, key, replace(old.session, requests=changed)))
        renamed = dash._reused(DEMO, key, replace(old.session, title="改了名字"))   # 只换了名称：沿用结论，只换名称（原来的做法不变）
        self.assertIsNot(renamed, old)
        self.assertEqual((renamed.session.title, renamed.findings), ("改了名字", old.findings))


def write_usage(home, rows) -> None:
    """按 ZCode 的列名建一张 model_usage，写入 (会话, 第几秒, 用途, 模型, 档位)。"""
    db = home / ".zcode" / "cli" / "db" / "db.sqlite"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    try:
        con.execute("create table model_usage (session_id text, turn_id text, provider_id text, model_id text, variant text, "
                    "query_source text, status text, error_type text, retry_count integer, started_at integer, duration_ms integer, "
                    "time_to_first_token_ms integer, input_tokens integer, output_tokens integer, error_message text)")
        base = int(T0.timestamp() * 1000)
        for sid, seconds, source, model, variant in rows:
            con.execute("insert into model_usage values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (sid, "turn_1", "bigmodel", model, variant, source, "completed", None, 0, base + seconds * 1000, 1000, 300, 40000, 200, "never read"))
        con.commit()
    finally:
        con.close()                                       # Windows 上连接不关，临时目录就删不掉


if __name__ == "__main__":
    unittest.main()
