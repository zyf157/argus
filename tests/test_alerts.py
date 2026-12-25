"""提醒的消除与恢复：提醒带 id（旧的用 ts 顶替）、处理状态记在 alerts-state.jsonl（只追加，最后一条说了算）、
总览 / 会话详情只给未处理的、ETag 跟着状态文件变、POST /api/alerts 的安全检查、argus alerts 的命令行、demo 自带提醒。"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from support import TempHome, rec  # noqa: E402

from argus import alerts, analyze, cli, demo  # noqa: E402
from argus.dashboard import State, make_handler  # noqa: E402
from argus.store import AuditLog  # noqa: E402

WS = str(Path.home() / "ws" / "proj")
CFG = {"alert_severity": "high", "notify": "none"}       # 测试期间绝不弹桌面通知


def risky_log(home, sid="sess_a"):
    """一个会删文件、又保证总结对不上的回合：on_turn_end 一定会发提醒。"""
    log = AuditLog(home)
    log.append(rec(1, "UserPromptSubmit", prompt="修复 a.py，不要删除任何文件", cwd=WS, session=sid))
    command = {"command": "rm b.txt"}
    log.append(rec(2, "PreToolUse", "Bash", command, call="c1", cwd=WS, session=sid))
    log.append(rec(3, "PostToolUse", "Bash", command, call="c1", cwd=WS, session=sid, tool_response={"stdout": "", "exitCode": 0}))
    return log, log.append(rec(4, "Stop", call="c1", cwd=WS, session=sid, last_assistant_message="好了，没有删除任何文件。", toolCallCount=1))


def alert(ts: str, sid: str = "sess_a", **extra) -> dict:
    return {"ts": ts, "session": sid, "severity": "high", "headline": f"提醒 {ts}", "items": ["x"], "title": "", **extra}


class AlertIdTests(TempHome):
    def test_a_new_alert_carries_an_id(self):
        log, stop = risky_log(self.home)
        hit = alerts.on_turn_end(stop, log, CFG)
        self.assertTrue(hit["id"] and len(hit["id"]) >= 8)
        stored = alerts.load_alerts(None, self.home)[0]
        self.assertEqual(alerts.alert_id(stored), hit["id"])

    def test_old_alerts_fall_back_to_their_ts(self):
        self.assertEqual(alerts.alert_id(alert("2026-01-02T03:04:05Z", id="abc")), "abc")
        self.assertEqual(alerts.alert_id({"ts": "2026-01-02T03:04:05Z"}), "2026-01-02T03:04:05Z")

    def test_a_state_record_without_a_target_is_refused(self):
        with self.assertRaises(ValueError):
            alerts._save({"ts": "2026-01-01T00:00:00Z", "action": "dismiss"}, data_dir=self.home)   # 没说处理哪一条
        with self.assertRaises(ValueError):
            alerts._save({"ts": "2026-01-01T00:00:00Z", "action": "restore", "all": "yes"}, data_dir=self.home)
        self.assertEqual(alerts.load_state(self.home), [])                 # 什么都没写进去


class StateTests(TempHome):
    def setUp(self):
        super().setUp()
        for index, ts in enumerate(("2026-01-01T01:00:00Z", "2026-01-02T01:00:00Z", "2026-01-03T01:00:00Z")):
            alerts._append(self.home / "alerts.jsonl", alert(ts, id=f"a{index}"))

    def rows(self):
        return alerts.view(alerts.load_alerts(None, self.home), alerts.load_state(self.home))

    def test_dismiss_one_and_restore_it(self):
        alerts.dismiss("a0", data_dir=self.home)
        self.assertEqual([a["id"] for a in self.rows()["dismissed"]], ["a0"])
        self.assertEqual([a["id"] for a in self.rows()["open"]], ["a2", "a1"])       # 新的在前
        alerts.restore("a0", data_dir=self.home)
        self.assertEqual([a["id"] for a in self.rows()["dismissed"]], [])

    def test_dismiss_all_only_covers_what_existed_then(self):
        alerts.dismiss(before="2026-06-01T00:00:00Z", data_dir=self.home)
        self.assertEqual([a["id"] for a in self.rows()["open"]], [])
        alerts._append(self.home / "alerts.jsonl", alert("2026-07-01T01:00:00Z", "sess_new", id="new"))   # 之后新来的
        self.assertEqual([a["id"] for a in self.rows()["open"]], ["new"])            # 仍然是未处理
        alerts.restore(before="2026-08-01T00:00:00Z", data_dir=self.home)
        self.assertEqual(len(self.rows()["open"]), 4)
        self.assertEqual([a["id"] for a in self.rows()["dismissed"]], [])

    def test_the_last_action_wins(self):
        alerts.dismiss("a1", data_dir=self.home)
        alerts.dismiss("a1", data_dir=self.home)                       # 消除两次：还是已处理
        self.assertEqual([alerts.alert_id(a) for a in self.rows()["dismissed"]], ["a1"])
        alerts.dismiss(before="2027-01-01T00:00:00Z", data_dir=self.home)            # 全部消除（晚于所有提醒）
        alerts.restore("a1", data_dir=self.home)                       # 单独恢复压过“全部消除”
        self.assertEqual([alerts.alert_id(a) for a in self.rows()["open"]], ["a1"])
        self.assertEqual(len(alerts.load_state(self.home)), 4)         # 文件里每一次都留着（只追加）

    def test_old_alerts_without_ids_can_be_dismissed_by_their_ts(self):
        alerts._append(self.home / "alerts.jsonl", alert("2025-12-31T00:00:00Z"))
        alerts.dismiss("2025-12-31T00:00:00Z", data_dir=self.home)
        rows = self.rows()
        self.assertEqual([alerts.alert_id(a) for a in rows["dismissed"]], ["2025-12-31T00:00:00Z"])
        self.assertEqual(len(rows["open"]), 3)

    def test_every_alert_handed_out_carries_an_id(self):
        """界面消除 / 恢复一条时要指着它的 id：给出去的每一条都有（旧提醒用时间戳顶替），文件里的旧记录不改。"""
        alerts._append(self.home / "alerts.jsonl", alert("2025-12-31T00:00:00Z"))
        rows = self.rows()
        self.assertEqual(sorted(a["id"] for a in rows["open"]), ["2025-12-31T00:00:00Z", "a0", "a1", "a2"])
        self.assertNotIn("id", alerts.load_alerts(None, self.home)[-1])           # alerts.jsonl 里那条旧记录原样没动


class DemoAlertsTests(TempHome):
    def test_the_demo_data_comes_with_alerts(self):
        """演示是给人看界面的：主会话和子代理都要有提醒、等级不止一种，而且不弹桌面通知。"""
        demo.run(self.home)
        rows = alerts.load_alerts(None, self.home)
        self.assertTrue(3 <= len(rows) <= 4)
        sessions = {a["session"] for a in rows}
        self.assertTrue(any("subagent" in s for s in sessions) and any("sess_demo0000" in s for s in sessions))
        self.assertTrue({"critical", "high", "medium"} <= {a["severity"] for a in rows})
        self.assertTrue(all(a.get("id") for a in rows))
        view = alerts.view(rows, alerts.load_state(self.home))
        self.assertEqual(len(view["open"]), len(rows))                 # 演示数据全部是待处理的


class DashboardAlertsTests(TempHome):
    def setUp(self):
        super().setUp()
        demo.run(self.home)                                            # 自带 3 条提醒（主会话两条 + 子代理一条）
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(State(self.home)))
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        overview = json.loads(self.get("/api/overview")[1])
        self.token = overview["token"]
        self.alerts = overview["alerts"]
        self.sid = self.alerts[0]["session"]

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
        req = urllib.request.Request(self.url + "/api/alerts", data=raw, headers=sent, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read()), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read()), dict(err.headers)

    def overview(self) -> dict:
        return json.loads(self.get("/api/overview")[1])

    def test_overview_shows_open_and_dismissed_newest_first(self):
        data = self.overview()
        self.assertEqual(data["alerts_open"], 3)
        self.assertEqual([a["ts"] for a in data["alerts"]], sorted((a["ts"] for a in data["alerts"]), reverse=True))
        self.assertTrue(all(a.get("id") for a in data["alerts"]))
        self.assertEqual(data["alerts_dismissed"], [])
        first = data["alerts"][0]["id"]
        status, payload, _ = self.post({"token": self.token, "action": "dismiss", "id": first})
        self.assertEqual((status, payload["ok"], payload["alerts_open"]), (200, True, 2))
        self.assertEqual([a["id"] for a in payload["alerts_dismissed"]], [first])
        self.assertNotIn(first, [a["id"] for a in payload["alerts"]])
        fresh = self.overview()
        self.assertEqual((fresh["alerts_open"], len(fresh["alerts_dismissed"])), (2, 1))
        self.assertEqual(fresh["alerts_dismissed"][0]["id"], first)

    def test_overview_caps_both_lists_at_50_but_counts_everything(self):
        with open(self.home / "alerts.jsonl", "a", encoding="utf-8") as f:
            for index in range(52):
                f.write(json.dumps(alert(f"2025-{index // 12 + 1:02d}-01T00:00:{index % 60:02d}Z", id=f"old{index}"), ensure_ascii=False) + "\n")
        data = self.wait_overview(lambda d: d["alerts_open"] == 55)
        self.assertEqual(len(data["alerts"]), 50)                      # 未处理的最多列 50 条
        self.assertEqual(data["alerts_open"], 55)                      # 但总数是真的
        self.assertEqual(len(data["alerts_dismissed"]), 0)

    def wait_overview(self, check, timeout: float = 8.0) -> dict:
        deadline = time.time() + timeout
        data = {}
        while time.time() < deadline:
            data = self.overview()
            if check(data):
                return data
            time.sleep(0.05)
        self.fail(f"总览在 {timeout:g} 秒内没有等到期望的状态：{str(data)[:200]}")

    def test_dismiss_all_and_a_new_alert_stays_open(self):
        status, payload, _ = self.post({"token": self.token, "action": "dismiss", "all": True})
        self.assertEqual((status, payload["ok"], payload["alerts_open"]), (200, True, 0))
        alerts._append(self.home / "alerts.jsonl", alert("2031-01-01T00:00:00Z", id="fresh"))
        data = self.wait_overview(lambda d: d["alerts_open"] == 1)
        self.assertEqual([a["id"] for a in data["alerts"]], ["fresh"])
        self.assertEqual(len(data["alerts_dismissed"]), 3)

    def test_session_detail_only_lists_the_open_ones_of_that_session(self):
        aid = self.alerts[0]["id"]
        status, payload, _ = self.post({"token": self.token, "action": "dismiss", "id": aid})
        self.assertEqual(status, 200)
        data = json.loads(self.get(f"/api/session?id={self.sid}")[1])
        self.assertNotIn(aid, [a["id"] for a in data["alerts"]])       # 消除过的不再进会话详情
        self.assertTrue(all(a["session"] == self.sid for a in data["alerts"]))
        self.assertTrue(data["summary_line"].endswith("。"))

    def test_the_etag_changes_when_the_state_file_changes(self):
        _, _, headers = self.get("/api/overview")
        etag = headers["ETag"]
        status, body, _ = self.get("/api/overview", headers={"If-None-Match": etag})
        self.assertEqual(status, 304)
        aid = self.alerts[-1]["id"]
        status, _, _ = self.post({"token": self.token, "action": "dismiss", "id": aid})
        self.assertEqual(status, 200)
        status, body, headers = self.get("/api/overview", headers={"If-None-Match": etag})
        self.assertEqual(status, 200)                                  # 消除一条之后：页面的下一次轮询必须拿到新数据
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body)["alerts_open"], 2)

    def test_requests_that_are_not_from_this_page_are_refused(self):
        good = {"token": self.token, "action": "dismiss", "id": self.alerts[0]["id"]}
        cases = [  # (说明, 请求体, 要替换或去掉的请求头, 期望的状态码, 连接是否保持)
            ("令牌不对", dict(good, token="nope"), {}, 403, False),
            ("没有令牌", {k: v for k, v in good.items() if k != "token"}, {}, 403, False),
            ("别的网站发起", good, {"Origin": "http://evil.example"}, 403, False),
            ("没有 Origin", good, {"Origin": None}, 403, False),
            ("Host 不对", good, {"Host": "evil.example"}, 403, False),
            ("不是 JSON", b"action=dismiss", {"Content-Type": "text/plain"}, 415, False),
            ("太大", json.dumps(good, ensure_ascii=False).encode() + b" " * 5000, {}, 413, True),
            ("不是合法的 JSON", b"{not json", {}, 400, False),
            ("不是对象", b"[1, 2]", {}, 400, False),
            ("action 不认识", dict(good, action="delete"), {}, 400, False),
            ("没说处理哪条", {"token": self.token, "action": "dismiss"}, {}, 400, False),
            ("id 和 all 都给了", dict(good, all=True), {}, 400, False),
            ("id 不存在", dict(good, id="没有这条"), {}, 400, False),
        ]
        for name, body, headers, expected, keep in cases:
            with self.subTest(name):
                status, data, head = self.post(body, headers)
                self.assertEqual(status, expected)
                self.assertTrue(data["error"])
                if keep:                                               # 只是大一点：读完丢掉，连接照常保持
                    self.assertIsNone(head.get("Connection"))
                else:
                    self.assertEqual(head.get("Connection"), "close")  # 拒绝之后把连接收掉
        self.assertEqual(alerts.load_state(self.home), [])                 # 一条都没写进去
        status, _, _ = self.post(good, {"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(status, 200)                                  # 带字符集声明的 JSON 照收

    def test_restore_brings_an_alert_back(self):
        aid = self.alerts[0]["id"]
        self.assertEqual(self.post({"token": self.token, "action": "dismiss", "id": aid})[0], 200)
        status, payload, _ = self.post({"token": self.token, "action": "restore", "id": aid})
        self.assertEqual((status, payload["ok"], payload["alerts_open"]), (200, True, 3))
        self.assertEqual([a["id"] for a in payload["alerts_dismissed"]], [])
    def test_an_alert_recorded_before_ids_existed_can_be_dismissed_from_the_page(self):
        """升级前记下的提醒没有 id：接口照样给它一个（时间戳），页面上才能一条一条消除；alerts.jsonl 不改。"""
        old = alert("2026-01-01T00:00:00Z", self.sid)
        alerts._append(self.home / "alerts.jsonl", old)
        shown = [a for a in self.overview()["alerts"] if a["ts"] == old["ts"]]
        self.assertEqual([a["id"] for a in shown], ["2026-01-01T00:00:00Z"])
        status, body, _ = self.post({"token": self.token, "action": "dismiss", "id": "2026-01-01T00:00:00Z"})
        self.assertEqual(status, 200)
        self.assertNotIn(old["ts"], [a["ts"] for a in body["alerts"]])
        self.assertEqual(body["alerts_open"], 3)
        self.assertNotIn("id", alerts.load_alerts(None, self.home)[-1])


class AlertsCliTests(TempHome):
    def setUp(self):
        super().setUp()
        demo.run(self.home)

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def state(self) -> dict:
        data = json.loads(self.run_cli("alerts", "--json", "--data-dir", str(self.home))[1])
        return data

    def test_dismiss_and_restore_with_a_session_filter(self):
        self.assertEqual(self.state()["open"], 3)
        code, out = self.run_cli("alerts", "demo0000", "--dismiss", "--data-dir", str(self.home))
        self.assertEqual((code, out.strip()), (0, "已标为已处理 2 条提醒。"))
        data = self.state()
        self.assertEqual((data["open"], data["dismissed"]), (1, 2))
        code, out = self.run_cli("alerts", "--data-dir", str(self.home))
        self.assertIn("子代理", out)                                    # 默认只列未处理的：剩的是子代理那条（中）
        self.assertIn("中", out)
        self.assertNotIn("严重", out)
        code, out = self.run_cli("alerts", "--done", "--data-dir", str(self.home))
        self.assertIn("已处理的提醒", out)
        self.assertEqual(out.count("本回合有"), 2)
        code, out = self.run_cli("alerts", "demo0000", "--restore", "--data-dir", str(self.home))
        self.assertEqual((code, out.strip()), (0, "已恢复为未处理 2 条提醒。"))
        self.assertEqual(self.state()["dismissed"], 0)

    def test_dismiss_all_and_nothing_left(self):
        code, out = self.run_cli("alerts", "--dismiss", "--data-dir", str(self.home))
        self.assertEqual((code, out.strip()), (0, "已标为已处理 3 条提醒。"))
        code, out = self.run_cli("alerts", "--data-dir", str(self.home))
        self.assertIn("没有待处理的提醒", out)
        code, out = self.run_cli("alerts", "--dismiss", "--data-dir", str(self.home))
        self.assertEqual((code, out.strip()), (0, "没有要处理的提醒。"))

    def test_a_session_that_is_not_there_is_an_error(self):
        code, out = self.run_cli("alerts", "没有这个名字的会话", "--dismiss", "--data-dir", str(self.home))
        self.assertEqual((code, "没有找到" in out), (1, True))


if __name__ == "__main__":
    sys.exit(unittest.main())
