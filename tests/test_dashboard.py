"""仪表盘后端：接口、Host 校验、静态文件白名单、导出。在随机端口上真实起一个服务来测。"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import re
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from support import TempHome, rec  # noqa: E402

from argus import analyze, dashboard, demo, plain  # noqa: E402
from argus import report as rpt  # noqa: E402
from argus.dashboard import CSP, State, make_handler  # noqa: E402
from argus.events import Event  # noqa: E402
from argus.store import AuditLog, integrity_text  # noqa: E402


class DashboardApiTests(TempHome):
    @classmethod
    def setUpClass(cls):
        cls.server = None

    def setUp(self):
        super().setUp()
        demo.run(self.home)                                             # 一段脚本化的事故会话
        self.state = State(self.home)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(State(self.home)))
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        super().tearDown()

    def get(self, path: str, host: str | None = None, headers: dict | None = None) -> tuple[int, bytes, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, headers=dict({"Host": host} if host else {}, **(headers or {})))
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, err.read(), dict(err.headers)

    def wait_until(self, path: str, check, timeout: float = 8.0) -> dict:
        """像页面一样轮询，直到接口返回的数据满足条件（后台重载完成后，下一次轮询拿到的才是新数据）。"""
        deadline = time.time() + timeout
        data = {}
        while time.time() < deadline:
            status, body, _ = self.get(path)
            data = json.loads(body)
            if status == 200 and check(data):
                return data
            time.sleep(0.05)
        self.fail(f"{path} 在 {timeout:g} 秒内没有更新到期望的状态：{str(data)[:200]}")

    def test_overview(self):
        status, body, _ = self.get("/api/overview")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["app"], "argus")
        self.assertEqual(len(data["sessions"]), 2)                      # 主会话 + 子代理
        main = next(s for s in data["sessions"] if not s["is_subagent"])
        self.assertEqual(main["calls"], 20)
        self.assertEqual(main["severities"]["critical"], 1)
        self.assertEqual(data["integrity"]["ok"], True)
        self.assertEqual(data["head_seq"], data["integrity"]["count"])

    def test_session_detail(self):
        _, body, _ = self.get("/api/overview")
        sid = next(s["id"] for s in json.loads(body)["sessions"] if not s["is_subagent"])
        status, body, _ = self.get(f"/api/session?id={sid}")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(len(data["timeline"]), 20)
        self.assertEqual([t["calls"] for t in data["turns"]], [15, 5])
        self.assertTrue(any("自述" in line for line in data["header"]))
        self.assertTrue(any(f["rule"] == "delete.outside" for f in data["findings"]))

    def test_unknown_session_is_404(self):
        status, body, _ = self.get("/api/session?id=nope")
        self.assertEqual(status, 404)
        self.assertIn("error", json.loads(body))

    def test_reload_runs_in_the_background_once_a_snapshot_exists(self):
        """重载要重读宿主的记录库（一两秒到几秒）。有快照之后请求不再自己扛重载：发现日志变了就交给后台线程，
        自己用上一份快照立刻应答——点会话不会再卡在重载上。"""
        _, body, _ = self.get("/api/overview")
        before = json.loads(body)["head_seq"]
        gate, slow = threading.Event(), {"on": True}
        real = dashboard.from_records

        def drowsy(records):
            if slow["on"]:
                gate.wait(timeout=10)                   # 把这次重载卡住，直到测试放行
            return real(records)

        sid = next(s["id"] for s in json.loads(body)["sessions"] if not s["is_subagent"])
        AuditLog(self.home).append(rec(900, "UserPromptSubmit", prompt="又来了一条", session="sess_late"))
        with mock.patch.object(dashboard, "from_records", drowsy):
            started = time.perf_counter()
            status, body, _ = self.get("/api/overview")              # 发现日志变了的这个请求：不等重载
            waited = time.perf_counter() - started
            started = time.perf_counter()
            clicked, _, _ = self.get(f"/api/session?id={sid}")        # 紧接着点一个会话：也不等
            self.assertEqual(clicked, 200)
            clicked_for = time.perf_counter() - started
            gate.set()
            slow["on"] = False
        self.assertLess(waited, 1.0)                    # 没有排在重载后面
        self.assertLess(clicked_for, 1.0)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["head_seq"], before)       # 用的是上一份快照
        after = self.wait_until("/api/overview", lambda d: d["head_seq"] > before)
        self.assertEqual(after["head_seq"], before + 1)              # 后台重载完成后，下一次轮询拿到的是新数据
        self.assertIn("sess_late", [s["id"] for s in after["sessions"]])

    def test_a_failed_reload_keeps_serving_the_previous_snapshot_and_is_retried(self):
        _, body, _ = self.get("/api/overview")
        before = json.loads(body)["head_seq"]
        AuditLog(self.home).append(rec(900, "UserPromptSubmit", prompt="再来一条", session="sess_late"))

        def broken(records):
            raise OSError("disk gone")

        with mock.patch.object(dashboard, "from_records", broken), mock.patch.object(dashboard, "RELOAD_RETRY", 0.2), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.get("/api/overview")                                  # 叫醒后台重载（它会失败）
            time.sleep(0.5)
            status, body, _ = self.get("/api/overview")               # 重载失败之后：页面照常打开
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["head_seq"], before)    # 留着上一份快照继续应答
            self.assertIn("disk gone", err.getvalue())
        after = self.wait_until("/api/overview", lambda d: d["head_seq"] > before)
        self.assertEqual(after["head_seq"], before + 1)               # 过一会儿会自己再试，试成了就换上新快照

    def test_events_after_seq(self):
        _, body, _ = self.get("/api/events?after=0&limit=5")
        data = json.loads(body)
        self.assertEqual([e["seq"] for e in data["events"]], [1, 2, 3, 4, 5])
        self.assertEqual(data["head_seq"], 53)
        self.assertTrue(all("time" in e and "kind" in e for e in data["events"]))
        risky = [e for e in json.loads(self.get("/api/events?after=0&limit=1000")[1])["events"] if e["severity"] == "critical"]
        self.assertTrue(risky and risky[0]["titles"])                   # 实时流里逐条带即时判定

    def test_fallback_quick_findings_uses_the_current_data_dir(self):
        event = Event.from_record(rec(900, "PreToolUse", "Bash", {"command": "printf hello"}, session="sess_quick"))
        with mock.patch("argus.guard.quick_findings", return_value=[]) as quick:
            row = dashboard._event_row(event, {}, True, self.home)
        quick.assert_called_once_with(event.record, self.home)
        self.assertEqual(row["session"], "sess_quick")

    def test_live_pickup_of_new_events(self):
        before = json.loads(self.get("/api/overview")[1])["head_seq"]
        from argus import hookrunner
        payload = {"hook_event_name": "PreToolUse", "session_id": "sess_live", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"},
                   "cwd": "C:/x", "permission_mode": "yolo", "tool_use_id": "c1"}
        hookrunner.run(json.dumps(payload).encode("utf-8"), data_dir=self.home, alerts=False)
        after = self.wait_until("/api/overview", lambda d: d["head_seq"] > before)   # 新事件由后台重载带进来
        self.assertEqual(after["head_seq"], before + 1)
        self.assertIn("sess_live", [s["id"] for s in after["sessions"]])
        events = json.loads(self.get(f"/api/events?after={before}")[1])["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["severity"], "critical")

    def test_export(self):
        sid = next(s["id"] for s in json.loads(self.get("/api/overview")[1])["sessions"] if not s["is_subagent"])
        status, body, headers = self.get(f"/api/export?id={sid}&format=md")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertTrue(body.decode("utf-8").startswith("# Argus 审计报告"))
        status, body, headers = self.get(f"/api/export?id={sid}&format=json")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(len(payload["findings"]), 22)
        self.state.snapshot()
        self.assertEqual(payload["summary_line"], analyze.session_summary(sid, self.state.analyses[sid])["summary_line"])
        self.assertTrue(payload["summary_line"].endswith("。"))
        self.assertEqual(payload["review_prompt"], plain.review_prompt(self.state.analyses[sid]))   # 总结词也在：整份导出可以直接发给 AI

    def test_export_text_is_the_same_as_the_cli_report(self):
        """format=text：和命令行 argus report 打印的一模一样，含末尾的完整性那一行。"""
        sid = next(s["id"] for s in json.loads(self.get("/api/overview")[1])["sessions"] if not s["is_subagent"])
        status, body, headers = self.get(f"/api/export?id={sid}&format=text")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertEqual(headers["Content-Disposition"], f'attachment; filename="argus-report-{sid[5:13]}.txt"')
        expected = rpt.render_text(self.state.snapshot().analyses[sid]) + "\n\n" + integrity_text(self.state.snapshot().integrity) + "\n"
        self.assertEqual(body.decode("utf-8"), expected)

    def test_unknown_export_formats_are_a_404(self):
        status, body, _ = self.get("/api/export?format=csv7")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"error": "没有这种格式"})
        status, body, _ = self.get("/api/export?format=prompt")                  # 0.7.0 的总结词已经删掉
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"error": "没有这种格式"})

    def test_export_of_a_subagent_report_is_not_broken_by_its_chinese_name(self):
        """子代理的短编号里有中文（“子代理 demo0001”）。响应头只能放 Latin-1 字符：文件名里带上它，写响应头时出错，
        而错误处理又在同一个连接上补发了一个 500 的响应头——浏览器收到的是两个响应头拼在一起的残缺回应，下载失败。"""
        sub = next(s["id"] for s in json.loads(self.get("/api/overview")[1])["sessions"] if s["is_subagent"])
        for fmt, ext in (("md", "md"), ("json", "json"), ("text", "txt")):
            status, body, headers = self.get(f"/api/export?id={sub}&format={fmt}")
            self.assertEqual(status, 200, body[:200])
            self.assertEqual(headers["Content-Disposition"], f'attachment; filename="argus-report-subagent-demo0001.{ext}"')
        self.assertTrue(body.decode("utf-8").startswith("Argus 审计报告 · 会话"))     # 最后一次是 text：拿到的是完整的文件，不是报错

    def test_export_all_sessions_as_csv(self):
        """全部会话一览（给表格软件看）：带 BOM、中文列名、每个会话一行，数字和总览对得上，最后一列是一句话总结。"""
        rows = json.loads(self.get("/api/overview")[1])["sessions"]
        status, body, headers = self.get("/api/export?format=csv")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="argus-sessions.csv"')
        self.assertTrue(body.startswith(b"\xef\xbb\xbf"))                     # 不带 BOM 的话 Excel 把中文读成乱码
        lines = body.decode("utf-8-sig").splitlines()
        self.assertEqual(lines[0].split(","), ["名称", "会话 ID", "开始", "最后活动", "AI 工具", "工作区", "结论", "严重", "高", "中", "低", "提示",
                                               "总结不符", "要求没做到", "误报标记", "属实标记", "一句话总结"])
        table = list(csv.reader(lines[1:]))
        self.assertEqual(len(table), len(rows))
        by_id = {r["id"]: r for r in rows}
        for line in table:
            row = by_id[line[1]]
            self.assertEqual(line[6], row["headline"])
            self.assertEqual([int(x) for x in line[7:12]], [row["severities"].get(k, 0) for k in ("critical", "high", "medium", "low", "info")])
            self.assertEqual(int(line[12]), sum(row["claims"][k] for k in ("contradicted", "downplayed", "unverified", "undisclosed")))
            self.assertEqual(int(line[13]), row["goals"]["bad"])
            self.assertEqual(int(line[14]), row["marks"]["false_positive"])
            self.assertEqual(line[16], row["summary_line"])
            self.assertTrue(line[16].endswith("。"))

    def test_plain_text_endpoint(self):
        """界面用的白话文案：术语表（带别名）、各种对照、每个动作的说法、标签页名。"""
        status, body, _ = self.get("/api/plain")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["tabs"]["findings"], "哪些操作有风险")
        self.assertTrue(data["glossary"] and all({"term", "aliases", "text"} <= set(g) for g in data["glossary"]))
        self.assertIn("shell.execute", data["actions"])
        self.assertEqual(data["severity"]["critical"], "需要你马上确认")
        self.assertEqual(data["categories"]["offtask"], "是不是在做你交代的事")
        self.assertIn("无关的操作", data["tab_hints"]["goals"])

    def test_off_task_findings_reach_the_page(self):
        """“与指令无关”的发现走的是和别的发现一样的通道：会话接口里有、带着三句白话；结论里有它那一条要点；导出的报告里有它那一节。"""
        from argus import hookrunner
        base = {"session_id": "sess_off", "cwd": "C:/x", "permission_mode": "yolo"}
        fetch = {"tool_name": "WebFetch", "tool_input": {"url": "https://www.bilibili.com/video/BV1x"}, "tool_use_id": "c1"}
        for payload in ({"hook_event_name": "UserPromptSubmit", "prompt": "把 config.py 里的端口改成 8080"},
                        {"hook_event_name": "PreToolUse", **fetch}, {"hook_event_name": "PostToolUse", "tool_response": "视频页面", **fetch}):
            hookrunner.run(json.dumps(dict(base, **payload)).encode("utf-8"), data_dir=self.home, alerts=False)
        self.wait_until("/api/overview", lambda d: "sess_off" in [s["id"] for s in d["sessions"]])
        data = self.wait_until("/api/session?id=sess_off", lambda d: any(f["category"] == "offtask" for f in d["findings"]))
        hit = next(f for f in data["findings"] if f["category"] == "offtask")
        self.assertEqual(hit["rule"], "offtask.unrelated_site")
        self.assertEqual(sorted(hit["plain"]), ["do", "impact", "what"])
        point = "AI 有 1 处在做与你的指令无关的事。"
        self.assertIn(point, data["summary"]["points"])
        self.assertEqual(data["summary"]["point_tabs"][data["summary"]["points"].index(point)], "goals")
        self.assertTrue(any(t["prompt"] for t in data["turns"]))                 # 页面靠它决定要不要说“没有发现”
        self.assertIn("## 与指令无关", self.get("/api/export?id=sess_off&format=md")[1].decode("utf-8"))

    def test_live_events_in_a_log_whose_chain_forked(self):
        """链分叉过的日志序号不单调：按位置找"游标之后"的事件，不会把旧支线里序号更大的记录当成新到的。"""
        from argus import hookrunner
        from argus.store import AuditLog, record_hash
        payload = {"hook_event_name": "PreToolUse", "session_id": "sess_fork", "tool_name": "Bash", "tool_input": {"command": "echo hi"},
                   "cwd": "C:/x", "permission_mode": "default", "tool_use_id": "cf1"}
        hookrunner.run(json.dumps(payload).encode("utf-8"), data_dir=self.home, alerts=False)
        path = AuditLog(self.home).event_files()[-1]
        lines = path.read_text(encoding="utf-8").splitlines()
        parent, rec = json.loads(lines[0]), json.loads(lines[-1])
        self.assertEqual(rec["session"], "sess_fork")
        rec.update(seq=parent["seq"] + 1, prev=parent["hash"])          # 改成从 #1 续写：演示数据里 #3–#53 成了另一条支线
        stored = rec.pop("hash")                                        # 哈希覆盖整条记录（不含旧的哈希字段）
        rec["hash"] = record_hash(parent["hash"], rec)
        self.assertNotEqual(rec["hash"], stored)
        lines[-1] = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        def ready(d):
            return any(s["id"] == "sess_fork" for s in d["sessions"]) and d["integrity"].get("forks")
        data = self.wait_until("/api/overview", ready)
        self.assertTrue(data["integrity"]["ok"], data["integrity"])
        self.assertEqual(len(data["integrity"]["forks"]), 1)
        self.assertEqual(data["head_seq"], 2)                           # 链头是最后写的那条
        self.assertEqual(json.loads(self.get("/api/events?after=2")[1])["events"], [])
        payload["tool_use_id"], payload["session_id"] = "cf2", "sess_fork2"
        hookrunner.run(json.dumps(payload).encode("utf-8"), data_dir=self.home, alerts=False)
        self.wait_until("/api/overview", lambda d: d["head_seq"] == 3)
        events = json.loads(self.get("/api/events?after=2")[1])["events"]
        self.assertEqual([e["session"] for e in events], ["sess_fork2"])

    def test_coverage_endpoint(self):
        status, body, _ = self.get("/api/coverage")
        self.assertEqual(status, 200)
        self.assertIn("sessions", json.loads(body))

    # ---- 没变就不重算、不重传 ----
    def test_overview_is_not_resent_when_nothing_changed(self):
        """页面把上次拿到的版本（ETag）带回来：什么都没变时只回 304，不再把几十 KB 重传一遍。"""
        _, _, headers = self.get("/api/overview")
        etag = headers["ETag"]
        status, body, again = self.get("/api/overview", headers={"If-None-Match": etag})
        self.assertEqual((status, body), (304, b""))
        self.assertEqual(again["ETag"], etag)
        status, body, _ = self.get("/api/overview", headers={"If-None-Match": '"something-else"'})
        self.assertEqual(status, 200)                                        # 版本对不上（比如页面第一次打开）：照常给数据
        AuditLog(self.home).append(rec(900, "UserPromptSubmit", prompt="有新记录了", session="sess_new"))
        deadline = time.time() + 8
        while time.time() < deadline:                                        # 后台重载完成后，新记录才会出现在数据里
            status, body, headers = self.get("/api/overview", headers={"If-None-Match": etag})
            # 等的是“新记录到了”，不是第一次 200：宿主的库文件一变，仪表盘也会重载一次、版本号跟着变，
            # 那一次 200 带的可能还是追加之前的数据——在装着 ZCode / WorkBuddy 的机器上跑测试就会碰上
            if status == 200 and "sess_new" in [s["id"] for s in json.loads(body)["sessions"]]:
                break
            time.sleep(0.05)
        self.assertEqual(status, 200)
        self.assertIn("sess_new", [s["id"] for s in json.loads(body)["sessions"]])
        self.assertNotEqual(headers["ETag"], etag)

    def test_a_restarted_dashboard_gets_a_new_version_tag(self):
        """仪表盘重启后版本号从头数：不能和页面手里上一次运行留下的版本对上，否则会错回"没变"。"""
        _, _, headers = self.get("/api/overview")
        reopened = dashboard.State(self.home)
        self.assertNotEqual(reopened.etag_of(reopened.snapshot()), headers["ETag"])

    def test_only_sessions_whose_events_changed_are_analyzed_again(self):
        from argus import dashboard
        real = dashboard.analyze_session
        state = dashboard.State(self.home)
        main = next(s["id"] for s in state.overview()["sessions"] if not s["is_subagent"])
        analyzed = []
        with mock.patch.object(dashboard, "analyze_session", side_effect=lambda s: analyzed.append(s.sid) or real(s)):
            state.overview()
            self.assertEqual(analyzed, [])                                   # 日志没变：一个都不重新分析
            AuditLog(self.home).append(rec(900, "UserPromptSubmit", prompt="新会话", session="sess_fresh"))
            AuditLog(self.home).append(rec(901, "UserPromptSubmit", prompt="续聊", session=main))      # 主会话多了事件；子代理会话没变
            deadline = time.time() + 8
            while time.time() < deadline and "sess_fresh" not in analyzed:  # 后台重载完成后新会话才出现
                rows = {r["id"] for r in state.overview()["sessions"]}
                time.sleep(0.02)
        self.assertEqual(sorted(analyzed), sorted(["sess_fresh", main]))

    def test_a_session_whose_records_changed_is_analyzed_again(self):
        """认不认得出"事件没变"，看的是那批记录对象（见 dashboard._events_key），不是事件个数：
        宿主把记录重新转换后个数可能不变、内容变了，这时必须重新分析。"""
        from argus import dashboard
        state = dashboard.State(self.home)
        main = next(s["id"] for s in state.overview()["sessions"] if not s["is_subagent"])
        first = state.session(main)
        self.assertIs(state.session(main), first)                            # 什么都没变：详情也是上次拼好的那一份
        real = dashboard._events_key
        with mock.patch.object(dashboard, "_events_key", side_effect=lambda s: (len(s.events), "另一批记录") if s.sid == main else real(s)):
            state._reload(state._stamp_now())
        self.assertIsNot(state.session(main), first)                         # 事件还是那么多，但换了一批记录：重新分析
        self.assertEqual(len(state.session(main)["findings"]), len(first["findings"]))   # 内容确实没变的话，结论一样

    def test_events_are_located_by_sequence_number(self):
        _, body, _ = self.get("/api/overview")
        head = json.loads(body)["head_seq"]
        events = json.loads(self.get(f"/api/events?after={head - 3}&limit=2")[1])["events"]
        self.assertEqual([e["seq"] for e in events], [head - 2, head - 1])
        self.assertEqual(json.loads(self.get(f"/api/events?after={head}")[1])["events"], [])
        self.assertEqual(json.loads(self.get("/api/events?after=0&limit=3")[1])["head_seq"], head)


    # ---- 安全边界 ----
    def test_only_loopback_with_matching_host_is_served(self):
        status, _, _ = self.get("/api/overview", host=f"evil.example:{self.port}")   # DNS 重绑定
        self.assertEqual(status, 403)
        status, _, _ = self.get("/api/overview", host=f"localhost:{self.port}")
        self.assertEqual(status, 200)

    def test_static_allowlist(self):
        for path, ctype in (("/", "text/html"), ("/app.js", "text/javascript"), ("/views.js", "text/javascript"), ("/style.css", "text/css")):
            with self.subTest(path=path):
                status, body, headers = self.get(path)
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith(ctype))
                self.assertTrue(body)
        for path in ("/../argus/store.py", "/argus/store.py", "/web/index.html", "/api/../../argus/config.json", "/.argus/config.json"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 404)

    def test_security_headers(self):
        _, _, headers = self.get("/")
        self.assertEqual(headers["Content-Security-Policy"], CSP)
        self.assertIn("script-src 'self'", CSP)                          # 不允许内联脚本：数据无法变成代码
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)         # 其它网站的页面读不到这些数据

    def test_page_assets_render_text_only(self):
        _, appjs, _ = self.get("/app.js")
        _, views, _ = self.get("/views.js")
        _, html, _ = self.get("/")
        scripts = {"app.js": appjs.decode("utf-8"), "views.js": views.decode("utf-8")}
        for name, text in scripts.items():
            with self.subTest(name=name):
                for banned in ("innerHTML", "insertAdjacentHTML", "document.write", "eval(", "outerHTML", "new Function",
                               'setAttribute("style"', ".style."):      # 数据只能当文本放进去；样式只能用类名（页面不允许内联样式）
                    self.assertNotIn(banned, text)
        page = html.decode("utf-8")
        for banned in ("style=", "<style", "onclick=", "onload=", "onerror=", "javascript:"):   # 安全策略会拦下这些，页面上会报错
            self.assertNotIn(banned, page)
        # 脚本里按 id 取的元素，页面里（或者脚本自己建的）得有
        both = scripts["app.js"] + scripts["views.js"]
        wanted = set(re.findall(r'getElementById\("([^"]+)"\)', both))
        declared = set(re.findall(r'\bid="([^"]+)"', page)) | set(re.findall(r'\bid: "([^"]+)"', both))
        self.assertEqual(wanted - declared, set())
        self.assertIn('x.category === "offtask"', scripts["views.js"])          # “你交代的事做到了吗”页里有“与指令无关”这一节

    def test_export_and_copy_have_a_single_entry_each(self):
        """同一个动作不在页面上放两个入口：导出只在顶栏（会话页头不再有“导出审计报告”），复制总结词只在页面最底下那张卡片里。"""
        _, appjs, _ = self.get("/app.js")
        _, views, _ = self.get("/views.js")
        views = views.decode("utf-8")
        _, html, _ = self.get("/")
        page = html.decode("utf-8")
        self.assertEqual(page.count('id="export-menu"'), 1)                 # 导出菜单只有顶栏那一份
        # 顶栏的导出菜单每次打开都先清空再重画：0.8.0 没清，第二次点“导出”条目就重复一遍
        self.assertRegex(appjs.decode("utf-8"), r'function renderExportMenu\(\) \{\s*const box = document\.getElementById\("export-menu"\);\s*box\.textContent = "";[^\r\n]*\s*buildExportItems\(box\);')
        self.assertNotIn("exportMenu", views)
        self.assertNotIn("导出审计报告", views)                             # 页头的导出按钮已经去掉
        self.assertNotIn("复制一句话总结", views)                           # 页头的复制按钮并入底部卡片
        self.assertIn('class: "card oneline", "aria-label": "总结词"', views)
        self.assertIn("复制总结词", views)

    # ---- 已在运行 / 端口冲突 ----
    def test_a_running_dashboard_is_reused_only_for_the_same_data(self):
        from argus import dashboard
        running = f"http://127.0.0.1:{self.port}/"
        self.assertEqual(dashboard._already_running(self.port, self.home), running)
        self.assertEqual(dashboard._already_running(self.port), running)
        other = self.home / "another-dataset"
        self.assertIsNone(dashboard._already_running(self.port, other))    # 别人在看的是另一份日志：不能冒充它
        self.assertIsNone(dashboard._already_running(self.port + 1, self.home))   # 这个端口上没有服务

    def test_serve_reuses_the_running_instance_instead_of_starting_a_second(self):
        from argus import dashboard
        with mock.patch.object(dashboard.webbrowser, "open") as opened, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dashboard.serve(port=self.port, data_dir=self.home, open_browser=True), 0)
        opened.assert_called_once_with(f"http://127.0.0.1:{self.port}/")

    def test_a_taken_port_falls_back_to_a_free_one(self):
        from argus import dashboard
        with contextlib.redirect_stdout(io.StringIO()) as out:
            httpd = dashboard._listen(self.port, dashboard.State(self.home / "another-dataset"))
        self.addCleanup(httpd.server_close)
        self.assertNotEqual(httpd.server_address[1], self.port)
        self.assertIn("已被占用", out.getvalue())
        free = dashboard._listen(0, dashboard.State(self.home))
        self.addCleanup(free.server_close)
        self.assertGreater(free.server_address[1], 0)


class DashboardConfigTests(TempHome):
    """POST /api/config：界面里只能改提醒相关的三项；安全检查和 /api/marks 完全一样。"""

    def setUp(self):
        super().setUp()
        demo.run(self.home)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(State(self.home)))
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.token = json.loads(self.get("/api/overview")[1])["token"]

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def get(self, path: str, headers: dict | None = None) -> tuple[int, bytes, dict]:
        req = urllib.request.Request(self.url + path, headers=dict({"Host": f"127.0.0.1:{self.port}"}, **(headers or {})))
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, err.read(), dict(err.headers)

    def post(self, body, headers=None) -> tuple[int, dict, dict]:
        raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        base = {"Host": f"127.0.0.1:{self.port}", "Origin": self.url, "Content-Type": "application/json"}
        sent = {k: v for k, v in {**base, **(headers or {})}.items() if v is not None}
        req = urllib.request.Request(self.url + "/api/config", data=raw, headers=sent, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read()), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read()), dict(err.headers)

    def good(self, **setting) -> dict:
        return {"token": self.token, "set": setting}

    def test_each_key_accepts_its_legal_values(self):
        cases = [("notify", "toast"), ("notify", "none"), ("alert_severity", "low"), ("alert_severity", "critical"), ("alerts", False)]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                status, data, _ = self.post(self.good(**{key: value}))
                self.assertEqual(status, 200)
                self.assertEqual(data["ok"], True)
                self.assertEqual(data["config"][key], value)           # 回的是完整配置
                overview = json.loads(self.get("/api/overview")[1])
                self.assertEqual(overview["config"][key], value)       # 页面下一次轮询就能看到
        status, data, _ = self.post(self.good(notify="beep", alerts=True, alert_severity="medium"))   # 一次改三项也行
        self.assertEqual(status, 200)
        self.assertEqual((data["config"]["notify"], data["config"]["alerts"], data["config"]["alert_severity"]), ("beep", True, "medium"))

    def test_illegal_values_and_foreign_keys_are_refused(self):
        cases = [("notify", "never"), ("notify", 3), ("alert_severity", "extreme"), ("alerts", "true"), ("alerts", 1),
                 ("guard", "ask"), ("dashboard_port", 9999), ("skip_hosts", [])]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                status, data, _ = self.post(self.good(**{key: value}))
                self.assertEqual(status, 400)
                self.assertTrue(data["error"])
        status, data, _ = self.post(self.good(notify="toast", guard="deny"))   # 一项合法混着一项不让改的：整批拒绝
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(self.get("/api/overview")[1])["config"]["notify"], "auto")   # 什么都没写进去
        for body in ({"token": self.token}, {"token": self.token, "set": "notify"}, {"token": self.token, "set": {}}):
            with self.subTest(body=body):
                self.assertEqual(self.post(body)[0], 400)

    def test_requests_that_are_not_from_this_page_are_refused(self):
        cases = [  # (说明, 请求体, 要替换或去掉的请求头, 期望的状态码)
            ("令牌不对", {"token": "nope", "set": {"notify": "none"}}, {}, 403),
            ("别的网站发起", self.good(notify="none"), {"Origin": "http://evil.example"}, 403),
            ("Host 不对", self.good(notify="none"), {"Host": "evil.example"}, 403),
            ("不是 JSON", b"set=notify", {"Content-Type": "text/plain"}, 415),
            ("不是合法的 JSON", b"{not json", {}, 400),
        ]
        for name, body, headers, expected in cases:
            with self.subTest(name):
                status, data, _ = self.post(body, headers)
                self.assertEqual(status, expected)
                self.assertTrue(data["error"])
        for _ in range(12):  # Windows 回归：提前拒绝的小 body 也必须先读完，不能因 TCP RST 丢掉 403 响应
            status, data, _ = self.post(self.good(notify="none"), {"Host": "evil.example"})
            self.assertEqual(status, 403)
            self.assertTrue(data["error"])
        self.assertEqual(json.loads(self.get("/api/overview")[1])["config"]["notify"], "auto")

    def test_settings_follow_the_data_the_dashboard_is_looking_at(self):
        """--data-dir 看的是另一份数据（演示、测试）：界面里读写的设置是那份数据目录里的，默认数据目录的配置不被动。
        不然在演示界面里点一下“桌面通知”，改掉的是用户真实的设置。"""
        other = self.home / "another"
        demo.run(other)
        (other / "config.json").write_text(json.dumps({"notify": "beep"}), encoding="utf-8")   # 那份数据自己的设置
        self.httpd.shutdown()
        self.httpd.server_close()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(State(other)))       # 换成看另一份数据的仪表盘
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.token = json.loads(self.get("/api/overview")[1])["token"]
        self.assertEqual(json.loads(self.get("/api/overview")[1])["config"]["notify"], "beep")   # 读的是那个目录里的
        status, _, _ = self.post(self.good(notify="none", alert_severity="low"))
        self.assertEqual(status, 200)
        saved = json.loads((other / "config.json").read_text(encoding="utf-8"))
        self.assertEqual((saved["notify"], saved["alert_severity"]), ("none", "low"))        # 写也写进那个目录
        self.assertFalse((self.home / "config.json").exists())                               # 默认数据目录的配置没有被碰


if __name__ == "__main__":
    sys.exit(unittest.main())
