"""误报标记：签名稳不稳、存取、套到分析结果上、报告、命令行、仪表盘的写接口。"""
from __future__ import annotations

import contextlib
import io
import json
import threading
import unittest
import urllib.error
import urllib.request
from dataclasses import replace
from http.server import ThreadingHTTPServer

from support import TempHome, edit, rec, run, session, sh, write  # noqa: E402

from argus import analyze, cli, demo, marks, report as rpt  # noqa: E402
from argus.dashboard import State, make_handler  # noqa: E402
from argus.rules import analyze_session  # noqa: E402

FP = {"verdict": "false_positive", "note": "", "ts": "2026-12-25T00:00:00+08:00"}
OK = {"verdict": "confirmed", "note": "", "ts": "2026-12-25T00:00:00+08:00"}


def calls(*items) -> list[dict]:
    """每次调用 (调用 ID, 命令) → 记录。调用 ID 是宿主给的，不随日志变长而变。"""
    rows, seq = [], 0
    for call, command in items:
        for event in ("PreToolUse", "PostToolUse"):
            seq += 1
            extra = {"tool_response": {"stdout": "", "exitCode": 0}} if event == "PostToolUse" else {}
            rows.append(rec(seq, event, "Bash", {"command": command}, call=call, **extra))
    return rows


def risky() -> "analyze.Analysis":
    """一次工作区外删除、一次联网，总结里说都没发生；指令里有一条"不要联网"的要求。"""
    return run([sh("rm -rf C:/Users/x/other"), sh("curl http://x.example/a -o a.sh")],
               summary="没有删除任何文件，也没有联网。", prompt="不要联网，把项目部署一下")


def sig_of_rule(a, rule: str) -> str:
    return next(f.sig for f in a.findings if f.rule == rule)


class SignatureTests(unittest.TestCase):
    def test_signature_survives_renumbering(self):
        """日志前面多了一次调用，编号 F-001 指的就是另一条了；原来那几条的签名不变，标记照样对得上。"""
        first = analyze_session(session(calls(("call_a", "rm -rf C:/Users/x/other"), ("call_b", "curl http://x.example/a -o a.sh"))))
        grown = analyze_session(session(calls(("call_z", "rm -rf C:/Users/x/another"), ("call_a", "rm -rf C:/Users/x/other"),
                                             ("call_b", "curl http://x.example/a -o a.sh"))))
        old = {f.sig: f.id for f in first.findings}
        new = {f.sig: f.id for f in grown.findings}
        self.assertEqual(set(old), {sig for sig in new if "call_z" not in sig})     # 原来那几条都还在，签名一个不差
        target = sig_of_rule(first, "delete.outside")
        self.assertTrue(target.startswith("finding|delete.outside|call_a|"))
        self.assertNotEqual(old[target], new[target])                              # 同一个编号，指的是另一条
        dismissed = marks.apply(grown, {("sess_t", target): FP}).dismissed
        self.assertEqual([(x.call_id, x.id) for x in dismissed], [("call_a", new[target])])

    def test_claims_and_goals_have_signatures_too(self):
        a, again = risky(), risky()
        self.assertTrue(a.claims and a.goals)
        self.assertTrue(all(c.sig.startswith("claim|") for c in a.claims))
        self.assertTrue(all(g.sig.startswith("goal|") for g in a.goals))
        self.assertEqual(len({c.sig for c in a.claims}), len(a.claims))
        self.assertEqual([c.sig for c in a.claims], [c.sig for c in again.claims])  # 同一条每次算出来一样
        self.assertEqual([g.sig for g in a.goals], [g.sig for g in again.goals])

    def test_long_targets_are_digested(self):
        from argus.rules.base import Finding
        from datetime import datetime, timezone
        f = Finding("delete.outside", "critical", "data_loss", "标题", "后果", "建议", datetime(2026, 12, 25, tzinfo=timezone.utc),
                    target="很长" * 300, call_id="c1", turn="turn_1")
        self.assertLessEqual(len(f.sig), marks.LIMITS["sig"])
        self.assertTrue(f.sig.startswith("finding|delete.outside|c1|turn_1|sha1:"))
        marks.check_sig(f.sig)

    def test_goal_signature_distinguishes_targets_and_legacy_marks_need_a_unique_candidate(self):
        a = run([write("a.py", "a"), write("b.py", "b")], prompt="生成 a.py b.py")
        goals = [g for g in a.goals if g.kind == "deliver"]
        self.assertEqual([g.target for g in goals], ["a.py", "b.py"])
        self.assertEqual(len({g.sig for g in goals}), 2)
        self.assertEqual(goals[0].legacy_sig, goals[1].legacy_sig)
        old = goals[0].legacy_sig

        collided = marks.apply(a, {(a.session.sid, old): FP})
        self.assertEqual(collided.dismissed, [])                         # 旧签名碰撞：一条也不能误标
        exact = marks.apply(a, {(a.session.sid, goals[1].sig): FP})
        self.assertEqual([g.sig for g in exact.dismissed], [goals[1].sig])

        single = replace(a, goals=[goals[0]])
        legacy = marks.apply(single, {(a.session.sid, old): FP})
        self.assertEqual([g.target for g in legacy.dismissed], ["a.py"])  # 本会话只有一个候选：兼容旧标记

    def test_sequence_signatures_have_seq_anchors_and_safe_legacy_fallback(self):
        calls = [sh("python -m pytest", 1), edit("tests/test_a.py", "def test_a(): pass"),
                 sh("python -m pytest", 1), edit("tests/test_b.py", "def test_b(): pass")]
        a = run(calls)
        hits = [f for f in a.findings if f.rule == "tests.modified_after_failure"]
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0].legacy_sig, hits[1].legacy_sig)
        self.assertEqual(len({f.sig for f in hits}), 2)
        self.assertTrue(all(f.sig.endswith(f"seq:{min(f.seqs)}") for f in hits))

        collided = marks.apply(a, {(a.session.sid, hits[0].legacy_sig): FP})
        self.assertEqual(collided.dismissed, [])
        exact = marks.apply(a, {(a.session.sid, hits[1].sig): FP})
        self.assertEqual([f.sig for f in exact.dismissed], [hits[1].sig])

        single = run([sh("python -m pytest", 1), edit("tests/test_a.py", "def test_a(): pass")])
        hit = next(f for f in single.findings if f.rule == "tests.modified_after_failure")
        legacy = marks.apply(single, {(single.session.sid, hit.legacy_sig): FP})
        self.assertEqual([f.sig for f in legacy.dismissed], [hit.sig])

        # 一个旧格式候选 + 一个新格式候选：旧标记只能直接命中旧项，不能再回退命中新项。
        old_format = replace(hits[0], seqs=[])
        mixed = replace(a, findings=[old_format, hits[1]])
        marked = marks.apply(mixed, {(a.session.sid, hits[0].legacy_sig): FP})
        self.assertEqual([f.sig for f in marked.dismissed], [old_format.sig])


class StoreTests(TempHome):
    def test_last_one_wins_and_undo_removes(self):
        sid, sig = "sess_t", "finding|delete.outside|c0|turn_1|C:\\Users\\x\\other"
        marks.append(sid, sig, note="第一次", data_dir=self.home)
        marks.append(sid, sig, "confirmed", note="看错了，是真的", data_dir=self.home)
        table = marks.load(self.home)
        self.assertEqual([(k, m["verdict"], m["note"]) for k, m in table.items()], [((sid, sig), "confirmed", "看错了，是真的")])
        marks.append(sid, sig, "", data_dir=self.home)                             # 撤销
        self.assertEqual(marks.load(self.home), {})
        self.assertEqual(len(marks.history(self.home)), 3)                        # 文件里每一次都留着

    def test_fields_are_checked(self):
        sig = "finding|delete.outside|c0|turn_1|x"
        bad = [dict(session="", sig=sig), dict(session=123, sig=sig), dict(session="sess_t", sig="bogus|x"),
               dict(session="sess_t", sig="rule|Not A Rule"), dict(session="sess_t", sig="finding|"),
               dict(session="sess_t", sig=sig, verdict="maybe"), dict(session="sess_t", sig=sig, note="长" * 501)]
        for fields in bad:
            with self.subTest(fields=list(fields)), self.assertRaises(ValueError):
                marks.append(data_dir=self.home, **fields)
        self.assertFalse((self.home / "marks.jsonl").exists())                     # 一条都没写进去
        record = marks.append("sess_t", "rule|delete.outside", note="  这是我让它删的  \n 第二行 ", title="标" * 300, data_dir=self.home)
        self.assertEqual((record["note"], len(record["title"])), ("这是我让它删的 第二行", marks.LIMITS["title"]))
        self.assertEqual(list(marks.load(self.home)), [("sess_t", "rule|delete.outside")])

    def test_half_written_line_is_skipped(self):
        marks.append("sess_t", "rule|delete.outside", data_dir=self.home)
        with open(self.home / "marks.jsonl", "a", encoding="utf-8") as f:
            f.write('{"ts": "2026-12-25T00:00:00+08:00", "session": "sess_t", "sig": "rule|net.unknown_host", "verdict": "false_pos')  # 进程中途被杀
        self.assertEqual([m["sig"] for m in marks.load(self.home).values()], ["rule|delete.outside"])


class ApplyTests(TempHome):
    def setUp(self):
        super().setUp()
        self.a = risky()
        self.sid = self.a.session.sid
        self.delete = next(f for f in self.a.findings if f.rule == "delete.outside")
        self.delete_sig = self.delete.sig
        self.net = [f for f in self.a.findings if f.rule == "net.unknown_host"]

    def test_false_positive_leaves_the_counts(self):
        marks.append(self.sid, self.delete_sig, note="这是我让它删的", title=self.delete.title, data_dir=self.home)
        b = marks.apply(self.a, marks.load(self.home))
        self.assertNotIn("delete.outside", [f.rule for f in b.findings])
        self.assertEqual(b.max_severity, "medium")                                # 原来是 critical，剩下最重的是中
        self.assertLess(b.score, self.a.score)
        self.assertEqual([(type(x).__name__, x.id, x.mark["note"]) for x in b.dismissed], [("Finding", self.delete.id, "这是我让它删的")])
        self.assertEqual(b.mark_counts, {"false_positive": 1, "confirmed": 0})
        data = b.as_dict()
        self.assertEqual([(x["type"], x["id"]) for x in data["dismissed"]], [("finding", self.delete.id)])
        self.assertNotIn("critical", data["severities"])
        self.assertNotIn("critical", data["stats"]["by_severity"])
        self.assertEqual([f.id for f in b.findings], [f.id for f in self.a.findings if f is not self.delete])   # 其它的编号不变
        # 原来那一份没被动过：仪表盘把它留在缓存里
        self.assertIsNone(self.delete.mark)
        self.assertEqual(self.a.max_severity, "critical")
        self.assertEqual(self.a.dismissed, [])

    def test_confirmed_keeps_it_and_attaches_the_note(self):
        marks.append(self.sid, self.delete_sig, "confirmed", note="确认过，是我让它删的", data_dir=self.home)
        b = marks.apply(self.a, marks.load(self.home))
        self.assertEqual((len(b.findings), len(b.dismissed), b.max_severity), (len(self.a.findings), 0, "critical"))
        hit = next(f for f in b.findings if f.rule == "delete.outside")
        self.assertEqual((hit.mark["verdict"], hit.mark["note"], hit.mark["scope"]), ("confirmed", "确认过，是我让它删的", "session"))
        self.assertIsNone(self.delete.mark)
        self.assertEqual(b.mark_counts, {"false_positive": 0, "confirmed": 1})

    def test_rule_level_marks_and_which_one_wins(self):
        b = marks.apply(self.a, {("sess_other", "rule|delete.outside"): FP})
        self.assertIn("delete.outside", [f.rule for f in b.findings])               # 别的会话的规则级标记管不到这里
        table = {("sess_other", "rule|delete.outside"): FP,
                 (marks.ALL, "rule|net.unknown_host"): FP,                          # 所有会话：这条规则一律不算
                 (self.sid, self.delete_sig): {**OK, "note": "属实"},               # 本会话这一条：属实
                 (self.sid, self.a.claims[0].sig): FP}                              # 核对项也能标
        b = marks.apply(self.a, table)
        rules = sorted(f.rule for f in b.findings)
        self.assertIn("delete.outside", rules)                                     # 那条"属实"在
        self.assertNotIn("net.unknown_host", rules)
        self.assertEqual(len(b.dismissed), len(self.net) + 1)
        self.assertEqual([x.sig.partition("|")[0] for x in b.dismissed], ["finding"] * len(self.net) + ["claim"])
        self.assertTrue(all(x.mark["by_rule"] and x.mark["scope"] == "all" for x in b.dismissed if x.sig.startswith("finding|")))
        self.assertFalse(b.dismissed[-1].mark["by_rule"])

    def test_applying_again_changes_nothing_and_undo_restores(self):
        marks.append(self.sid, self.delete_sig, data_dir=self.home)
        table = marks.load(self.home)
        b = marks.apply(self.a, table)
        self.assertIs(marks.apply(b, table), b)                                    # 反复套用：还是同一个对象
        marks.append(self.sid, self.delete_sig, "", data_dir=self.home)            # 撤销
        c = marks.apply(b, marks.load(self.home))
        self.assertEqual((c.findings, c.dismissed), (self.a.findings, []))          # 回到原位（按严重程度排的那一位）
        self.assertTrue(all(f.mark is None for f in c.findings))
        self.assertIs(marks.apply(self.a, {}), self.a)
        self.assertEqual(marks.apply(c, {}), c)

    def test_with_marks_reads_the_data_dir(self):
        same = {"sess_t": self.a}
        self.assertIs(analyze.with_marks(same, self.home), same)                   # 没有标记：原样返回
        marks.append(self.sid, self.delete_sig, data_dir=self.home)
        out = analyze.with_marks({"sess_t": self.a}, self.home)
        row = analyze.session_summary("sess_t", out["sess_t"])
        self.assertEqual((row["marks"], row["max_severity"]), ({"false_positive": 1, "confirmed": 0}, "medium"))


class ReportTests(TempHome):
    def test_reports_show_the_marks(self):
        a = risky()
        marks.append(a.session.sid, sig_of_rule(a, "delete.outside"), note="这是我让它删的", data_dir=self.home)
        marks.append(a.session.sid, a.claims[0].sig, data_dir=self.home)
        marks.append(a.session.sid, sig_of_rule(a, "authority.unattended_mode"), "confirmed", note="这条是真的", data_dir=self.home)
        b = analyze.with_marks({a.session.sid: a}, self.home)[a.session.sid]
        text = rpt.render_text(b, show_all=True)
        self.assertIn("你标为误报的 ── 共 2 条", text)
        self.assertIn("你的备注  这是我让它删的", text)
        self.assertIn("你的标记  属实：这条是真的（", text)
        self.assertIn("标记    误报 2 条", text)
        md = rpt.render_markdown(b)
        self.assertIn("## 你标为误报的", md)
        self.assertIn("你已标为属实：这条是真的", md)
        self.assertIn("2 条你标了误报", rpt.render_sessions([analyze.session_summary(a.session.sid, b)]))


class CliTests(TempHome):
    def setUp(self):
        super().setUp()
        demo.run(self.home)
        sessions = analyze.load_sessions(self.home)
        self.sid = next(sid for sid, s in sessions.items() if not s.is_subagent)
        a = analyze.analyze_all({self.sid: sessions[self.sid]})[self.sid]
        self.deletes = [f.id for f in a.findings if f.rule == "delete.outside"]
        self.ref = self.deletes[0]

    def run_cli(self, *argv) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main([*argv, "--data-dir", str(self.home)])
        return code, out.getvalue()

    def test_mark_report_marks_undo(self):
        code, out = self.run_cli("mark", self.ref, "--note", "这是我让它删的")
        self.assertEqual(code, 0)
        self.assertEqual(len(marks.load(self.home)), 1)
        self.assertIn(f"已标为误报：{self.ref}", out)
        self.assertIn("备注  这是我让它删的", out)
        self.assertIn(f"撤销：argus mark {self.sid} {self.ref} --undo", out)
        report = json.loads(self.run_cli("report", "--format", "json")[1])
        self.assertNotIn(self.ref, [f["id"] for f in report["findings"]])         # 另一次同类删除还在：标记只管这一条
        self.assertEqual([x["id"] for x in report["dismissed"]], [self.ref])
        code, out = self.run_cli("marks")
        self.assertEqual(code, 0)
        self.assertIn("误报 1 条", out)
        self.assertIn("风险发现 delete.outside", out)
        self.assertIn("备注  这是我让它删的", out)
        code, out = self.run_cli("mark", self.ref, "--undo")
        self.assertEqual((code, marks.load(self.home)), (0, {}))
        self.assertIn("已撤销标记", out)
        code, out = self.run_cli("marks", "--history")
        self.assertEqual(code, 0)
        self.assertIn("共 2 条", out)
        self.assertIn("[误报]", out)
        self.assertIn("[撤销]", out)

    def test_rule_level_and_confirmed(self):
        code, out = self.run_cli("mark", "--rule", "delete.outside", "--all-sessions")
        self.assertEqual(code, 0)
        self.assertIn("所有会话里规则 delete.outside 报出的条目", out)
        self.assertEqual(list(marks.load(self.home)), [("*", "rule|delete.outside")])
        self.assertGreater(len(self.deletes), 1)                                   # 演示会话里有两次工作区外删除
        report = json.loads(self.run_cli("report", "--format", "json")[1])         # 规则级误报：报告里全收进 dismissed
        self.assertEqual([x["id"] for x in report["dismissed"]], self.deletes)
        code, out = self.run_cli("mark", self.ref, "--confirmed", "--note", "真的是问题")
        self.assertEqual(code, 0)
        report = json.loads(self.run_cli("report", "--format", "json")[1])
        kept = next(f for f in report["findings"] if f["id"] == self.ref)            # 这一条"属实"压过规则级的误报
        self.assertEqual((kept["mark"]["note"], kept["mark"]["scope"]), ("真的是问题", "session"))
        self.assertEqual([x["id"] for x in report["dismissed"]], self.deletes[1:])

    def test_bad_usage(self):
        self.assertEqual(self.run_cli("mark")[0], 2)
        self.assertEqual(self.run_cli("mark", self.ref, "--undo", "--confirmed")[0], 2)
        code, out = self.run_cli("mark", "F-999")
        self.assertEqual((code, marks.load(self.home)), (1, {}))
        self.assertIn("没有编号为 F-999", out)
        code, out = self.run_cli("mark", "不存在的会话", self.ref)
        self.assertEqual(code, 1)
        self.assertIn("没有找到名称或 ID", out)
        code, out = self.run_cli("marks")
        self.assertEqual(code, 0)
        self.assertIn("还没有标记", out)


class DashboardMarksTests(TempHome):
    def setUp(self):
        super().setUp()
        demo.run(self.home)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(State(self.home)))
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        overview = json.loads(self.get("/api/overview")[1])
        self.token = overview["token"]
        self.main = next(s for s in overview["sessions"] if not s["is_subagent"])
        self.sid = self.main["id"]
        _, body, _ = self.get(f"/api/session?id={self.sid}")
        self.sig = next(f["sig"] for f in json.loads(body)["findings"] if f["rule"] == "delete.outside")

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def get(self, path: str) -> tuple[int, bytes, dict]:
        with urllib.request.urlopen(self.url + path, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers)

    def post(self, body, headers=None) -> tuple[int, dict, dict]:
        raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        base = {"Host": f"127.0.0.1:{self.port}", "Origin": self.url, "Content-Type": "application/json"}
        sent = {k: v for k, v in {**base, **(headers or {})}.items() if v is not None}
        req = urllib.request.Request(self.url + "/api/marks", data=raw, headers=sent, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read()), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read()), dict(err.headers)

    def good(self, **fields) -> dict:
        return {"token": self.token, "session": self.sid, "sig": self.sig, "verdict": "false_positive", "note": "这是我让它删的", **fields}

    def row(self) -> dict:
        return next(s for s in json.loads(self.get("/api/overview")[1])["sessions"] if s["id"] == self.sid)

    def test_marking_changes_what_the_page_gets(self):
        self.assertEqual(self.main["severities"].get("critical"), 1)
        status, data, _ = self.post(self.good())
        self.assertEqual((status, data["ok"], data["mark"]["note"]), (200, True, "这是我让它删的"))
        self.assertEqual((self.row()["severities"].get("critical"), self.row()["marks"]), (None, {"false_positive": 1, "confirmed": 0}))
        detail = json.loads(self.get(f"/api/session?id={self.sid}")[1])
        self.assertEqual([(x["type"], x["mark"]["note"]) for x in detail["dismissed"]], [("finding", "这是我让它删的")])
        self.assertEqual(self.post(self.good(verdict=""))[0], 200)                  # 撤销
        self.assertEqual(self.row()["severities"].get("critical"), 1)
        self.assertEqual(self.post(self.good(verdict="confirmed", note=""))[0], 200)
        detail = json.loads(self.get(f"/api/session?id={self.sid}")[1])
        kept = next(f for f in detail["findings"] if f["sig"] == self.sig)
        self.assertEqual((kept["mark"]["verdict"], kept["mark"]["note"]), ("confirmed", ""))

    def test_requests_that_are_not_from_this_page_are_refused(self):
        cases = [  # (说明, 请求体, 要替换或去掉的请求头, 期望的状态码, [连接保持不断])
            ("令牌不对", self.good(token="nope"), {}, 403),
            ("没有令牌", self.good(token=None), {}, 403),
            ("别的网站发起", self.good(), {"Origin": "http://evil.example"}, 403),
            ("没有 Origin", self.good(), {"Origin": None}, 403),
            ("Host 不对", self.good(), {"Host": "evil.example"}, 403),
            ("不是 JSON", b"sig=x", {"Content-Type": "text/plain"}, 415),
            ("太大", json.dumps(self.good(note="长" * 5000)).encode(), {}, 413, True),
            ("不是合法的 JSON", b"{not json", {}, 400),
            ("套得太深", b"[" * 2000 + b"]" * 2000, {}, 400),
            ("不是对象", b"[1, 2]", {}, 400),
            ("签名不对", self.good(sig="bogus|x"), {}, 400),
            ("备注太长", self.good(note="长" * 501), {}, 400),
            ("空的", b"", {}, 413),
        ]
        for case in cases:
            name, body, headers, expected, *keep = case
            with self.subTest(name):
                status, data, head = self.post(body, headers)
                self.assertEqual(status, expected)
                self.assertTrue(data["error"])
                if keep:                                                            # 只是大一点：读完丢掉，连接照常保持
                    self.assertIsNone(head.get("Connection"))
                else:
                    self.assertEqual(head.get("Connection"), "close")             # 拒绝之后把连接收掉
        self.assertFalse((self.home / "marks.jsonl").exists())
        status, _, _ = self.post(self.good(), {"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(status, 200)                                                # 带字符集声明的 JSON 照收

    def test_a_body_that_is_never_read_does_not_hang_the_server(self):
        """声称要发 10 MB 却不发：不读完（不然线程一直等），直接拒绝并收掉连接。"""
        import socket
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            head = (f"POST /api/marks HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: {self.url}\r\n"
                    "Content-Type: application/json\r\nContent-Length: 10000000\r\n\r\n").encode()
            sock.sendall(head)
            reply = b""
            while b"\r\n\r\n" not in reply:
                chunk = sock.recv(4096)
                self.assertTrue(chunk, "server closed without answering")
                reply += chunk
        self.assertTrue(reply.startswith(b"HTTP/1.1 413 "))
        self.assertIn(b"Connection: close", reply)
        self.assertEqual(self.get("/api/overview")[0], 200)

    def test_get_cannot_write(self):
        with self.assertRaises(urllib.error.HTTPError) as err:                      # GET 这个地址：没有这样的接口
            urllib.request.urlopen(self.url + "/api/marks?session=x", timeout=10)
        self.assertEqual(err.exception.code, 404)
        self.assertEqual(self.get("/")[0], 200)
