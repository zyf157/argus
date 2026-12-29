"""本地仪表盘：只监听 127.0.0.1 的零依赖网页（静态文件在 argus/web/）。

    python -m argus dashboard [--data-dir DIR] [--port N] [--no-browser]

安全边界：
  * 只绑定回环地址，并校验 Host 头（防 DNS 重绑定：别的网站无法借浏览器读取这里的审计数据）；
  * 只提供白名单内的几个静态文件，没有任何按路径读文件的接口；
  * 页面数据全部由前端用 textContent 渲染，不拼接 HTML；日志里的敏感值在写入时就已脱敏。
  * 会写东西的接口只有三个：POST /api/marks（误报标记）、POST /api/alerts（提醒的消除 / 恢复）、
    POST /api/config（界面里改提醒开关）。它们走同一套检查：Host、Origin 必须是本机这一页，Content-Type 必须是 JSON，
    请求体不超过几 KB，还必须带上页面从 /api/overview 拿到的一次性令牌——别的网页伪造不了这样的请求。
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
from bisect import bisect_right
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from argus import __version__, analyze, changes as ledger, config, coverage, hostlog, hosts, marks, paths, plain, report as rpt, titles, usage
from argus import alerts as alert_mod
from argus.classify import tool_action
from argus.events import Event, build_sessions, from_records
from argus.rules import Analysis, analyze_session
from argus.store import AuditLog, integrity_text, now_iso

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/views.js": ("views.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
COVERAGE_TTL = 30.0   # 扫宿主日志比较重，最多每 30 秒做一次
RELOAD_PAUSE = 1.0    # 宿主连续写入时，两次重载之间歇一会儿：数据晚一两秒，仪表盘不至于一直占着一个核
RELOAD_RETRY = 5.0    # 重载出错后，隔这么久再试
HOST_STAMP_TTL = 1.0  # 宿主记录、会话名称这些文件的修改时间：一秒内不重复扫（一轮轮询里的几个请求共用一次）
WRITE_BODY_MAX = 4096  # 写接口（标记 / 提醒 / 配置）的请求体上限：一条请求连备注加起来远用不了这么多
ALERTS_SHOWN = 50     # 总览里提醒两栏各最多列多少条：未处理的总数可能更多，另有一个数字
UI_CONFIG = {"notify": ("auto", "toast", "beep", "none"), "alert_severity": ("low", "medium", "high", "critical")}
# 界面里允许改的配置项（alerts 开关是布尔值，另在 _post_config 里查）：别的键要改用命令行 argus config


class _Snapshot:
    """某一时刻的完整快照。reload 里整体换掉（一次赋值），请求线程拿到的永远是完整的一版。"""
    __slots__ = ("version", "sessions", "analyses", "events", "seqs", "by_call", "broken", "integrity", "partial")

    def __init__(self, version, sessions, analyses, events, seqs, by_call, broken, integrity, partial):
        self.version, self.sessions, self.analyses, self.events = version, sessions, analyses, events
        self.seqs, self.by_call, self.broken, self.integrity, self.partial = seqs, by_call, broken, integrity, partial


class State:
    """日志快照 + 分析缓存：日志没变就不重新读取；某个会话的事件没变就沿用上次的结论。

    重载（重读日志和宿主的记录库、重新分析有变化的会话，要一秒到几秒）不在请求里做：
    第一次加载没有快照只能等——但只等 hook 日志那部分（不到一秒），宿主自己的本地会话记录随后由后台线程补上；
    之后发现日志变了就交给后台线程，请求一律用现有的快照应答，新数据由页面的下一次轮询带回来。

    会话的结论能不能沿用，看它的事件是不是上次那一批记录对象（见 _events_key）：日志和宿主记录的读取都会
    把没变的部分原样留在手里，所以"对象还是同一个"就等于"内容一个字节都没变"。
    """

    def __init__(self, data_dir=None, hostlogs: bool | None = None, home=None):
        self.data_dir = Path(data_dir) if data_dir else paths.data_dir()
        self.log = AuditLog(self.data_dir)
        # 宿主本地会话记录只在看默认数据目录时并入：指定了数据目录（演示 / 测试 / 另一份日志）就只看那一份
        self.hostlogs = (data_dir is None) if hostlogs is None else hostlogs
        self.home = home
        self.lock = threading.Lock()            # 只用于第一次加载（没有快照只能等）
        self._busy = threading.Lock()           # 后台重载线程"有人在干活"的标记
        self._retry_after = 0.0
        self._seqs_linear = True
        self._born = time.time_ns()             # 本次启动的时间：放进总览的"版本"里，和上一次运行区分开
        self.token = secrets.token_urlsafe(32)  # 页面写标记时要带的令牌：每次启动换一个，随 /api/overview 发给页面
        self._stamp: tuple | None = None
        self._hosts_stamp: tuple | None = None
        self._hosts_stamp_at = 0.0
        self._cache: dict[str, tuple[tuple, Analysis]] = {}     # 会话 → (它的事件是哪些记录, 上次的结论)
        self._rows: dict[str, tuple[Analysis, dict]] = {}       # 总览里的一行：分析对象没换就不重新算
        self._detail: dict[str, tuple] = {}                     # 会话详情接口的结果
        self._files: dict[str, tuple] = {}                      # 告警文件 / 配置文件：文件没变不重读
        self._alertsv: tuple | None = None                      # 提醒的处理状态分好组的两拨：两份文件都没变就沿用
        self._coverage: tuple[float, dict] = (0.0, {})
        self._snap: _Snapshot | None = None                     # 当前快照：reload 里一次换掉，请求线程只读它
        # 下面几个是当前快照的入口，方便从外面看；接口一律通过 _snap 读
        self.partial = False                                    # 这份快照只有 hook 记录，宿主记录还在后台读
        self.sessions: dict = {}
        self.analyses: dict[str, Analysis] = {}
        self.events: list[Event] = []
        self.integrity = None

    @staticmethod
    def _stamp_of(log_dir: Path) -> tuple:
        rows = []
        for path in sorted(log_dir.glob("events-*.jsonl")):
            try:
                st = path.stat()
            except OSError:
                continue
            rows.append((path.name, st.st_size, st.st_mtime_ns))
        return tuple(rows)

    @staticmethod
    def _file_stamp(path: Path) -> tuple:
        try:
            st = path.stat()
            return (st.st_size, st.st_mtime_ns)
        except OSError:
            return ()

    def _host_stamp(self) -> tuple:
        """宿主本地会话记录文件的 (路径, 大小, 修改时间)：其中任何一个变了才重新导入。"""
        try:
            return tuple(hostlog.sources(self.home))
        except Exception:
            return ()

    def _title_stamp(self) -> tuple:
        """会话名称所在的库文件的 (路径, 大小, 修改时间)。
        名称是宿主事后才生成的（你也可能改了任务名），不一定伴随新事件，所以要单独盯着它。"""
        try:
            return tuple(titles.sources(self.home))
        except Exception:
            return ()

    def refresh(self) -> None:
        """日志变了就重新读取。宿主本地会话记录（非独立采集）也在这里并入。

        第一次加载没有快照，只能等它读完——只等 hook 日志那部分；之后发现日志变了就交给后台线程，
        这里立即返回——点会话、看总览的请求不会再卡在"重读宿主记录库"的那几秒上。
        """
        stamp = self._stamp_now()
        if self._snap is None:
            with self.lock:
                if self._snap is None:
                    self._reload(stamp, with_hosts=not self.hostlogs)     # 宿主记录随后的后台重载再并进来
        if stamp != self._stamp:                # 第一份快照只有 hook 记录时戳是空的：不等下一次轮询，马上把宿主记录补上
            self._wake()

    def _stamp_now(self) -> tuple:
        # hook 日志和标记、告警这几个文件，每次都看（新事件、刚标的误报、刚消除的提醒要尽快出现）；宿主那几十个文件一秒内不重复扫
        now = time.monotonic()
        if self._hosts_stamp is None or now - self._hosts_stamp_at >= HOST_STAMP_TTL:
            self._hosts_stamp = (self._host_stamp() if self.hostlogs else (), self._title_stamp())
            self._hosts_stamp_at = now
        return (self._stamp_of(self.data_dir / "log"), self._file_stamp(self.data_dir / "marks.jsonl"),
                self._file_stamp(self.data_dir / "alerts-state.jsonl")) + self._hosts_stamp

    def _wake(self) -> None:
        """叫醒后台重载。同一时间只跑一个；刚失败过的等一会儿再试（不然每次轮询都撞同一个错）。"""
        if time.time() < self._retry_after or not self._busy.acquire(blocking=False):
            return
        try:
            threading.Thread(target=self._load_loop, name="argus-reload", daemon=True).start()
        except Exception:                                   # 线程起不来：把标记还回去，下次再试
            self._busy.release()
            raise

    def _load_loop(self) -> None:
        try:
            while True:
                stamp = self._stamp_now()
                if self._snap is not None and stamp == self._stamp:
                    return
                self._reload(stamp)
                time.sleep(RELOAD_PAUSE)        # 宿主还在写：歇一下再读，把连续的写入攒成一次
        except Exception as exc:                # 重载失败：留着上一份快照继续应答，稍后再试
            self._retry_after = time.time() + RELOAD_RETRY
            print(f"仪表盘重新读取日志失败（{RELOAD_RETRY:g} 秒后重试）：{exc!r}"[:300], file=sys.stderr)
        finally:
            self._busy.release()

    def _reload(self, stamp: tuple, with_hosts: bool = True) -> None:
        """重读日志、重新分析有变化的会话，然后发布新快照。with_hosts=False 时先不并宿主记录（第一次加载用：
        先把 hook 记录发出去，宿主记录由后台重载补上）。"""
        # 日志对象一直用同一个：它记得每个文件读到哪里，没变的部分不重新解析、不重新算哈希
        records = self.log.read_all()
        events = from_records(records)
        sessions = build_sessions(events)
        hosts_in = self.hostlogs and with_hosts
        if hosts_in:
            try:
                # 老会话续聊：接入 hook 之前的历史（只在宿主记录里）并进同一个会话；接入之后以 hook 为准
                sessions = hostlog.attach_history(sessions, hostlog.load_sessions(self.home))
            except Exception:                                                   # 宿主记录读不了不影响 hook 记录的展示
                pass
        titles.apply(sessions, self.home)
        usage.attach(sessions, self.home)     # 宿主记了模型请求的（ZCode）才有：发挥状态（换模型、限流、上下文）靠它
        marked = self._marks()                     # 你标过的误报 / 属实：分析之后套上去，标一条不用重新分析
        analyses: dict[str, Analysis] = {}
        cache: dict[str, tuple[tuple, Analysis]] = {}
        by_call: dict[tuple[str, str], list] = {}
        broken: set[str] = set()
        for sid, session in sessions.items():
            key = _events_key(session)
            analysis = self._reused(sid, key, session)
            if analysis is None:
                try:
                    analysis = analyze_session(session)
                except Exception as exc:  # 单个会话出错不影响其它会话
                    analysis = Analysis(session, [], [], {"error": repr(exc)[:300]})
                    broken.add(sid)
            analysis = marks.apply(analysis, marked)   # 标成误报的不计入统计；没有标记命中时就是原来那个对象
            cache[sid] = (key, analysis)
            analyses[sid] = analysis
            for f in analysis.findings:                 # 实时事件列表要用：每次调用最重的几条发现
                if f.call_id is not None and f.weight >= 4:
                    by_call.setdefault((analysis.session.sid, f.call_id), []).append(f)
        seqs = [e.seq for e in events]
        snap = _Snapshot(version=self._snap.version + 1 if self._snap else 1,
                         sessions={sid: a.session for sid, a in analyses.items()}, analyses=analyses, events=events,
                         seqs=seqs, by_call=by_call, broken=broken, integrity=self.log.verify(records),
                         partial=self.hostlogs and not hosts_in)
        # 序号一路增大时，按序号找"某条之后的事件"可以直接二分；链分叉过的日志（见 store.verify 的 forks）序号会重叠，只能按位置找
        self._seqs_linear = all(a < b for a, b in zip(seqs, seqs[1:]))
        self._cache = cache
        self._snap = snap                               # 一次换掉整份快照：请求线程要么看到旧的，要么看到新的
        # 下面几个是同一份快照的入口，方便从外面看；接口一律通过 _snap 读
        self.sessions, self.analyses, self.events = snap.sessions, snap.analyses, snap.events
        self.integrity, self.partial = snap.integrity, snap.partial
        self._stamp = stamp if not snap.partial else None   # 戳故意留空：下一轮询会发现"变了"，叫醒后台把宿主记录补上

    def _reused(self, sid: str, key: tuple, session) -> Analysis | None:
        """这个会话的事件还是上次分析时那一批记录（key 见 _events_key）：沿用上次的结论。
        名称变了就只换名称，不重新分析。宿主记的模型请求多了或变了（事件不一定跟着变：模型还在想、只是被限流重试），
        发挥状态的结论会变：重新分析。返回的都是新对象或上次的对象，不会去改正在被请求读取的那一份。"""
        hit = self._cache.get(sid)
        if hit is None or hit[0] != key or usage.key(hit[1].session.requests) != usage.key(session.requests):
            return None
        old = hit[1].session
        if (old.title, old.title_source) == (session.title, session.title_source):
            return hit[1]
        return replace(hit[1], session=replace(old, title=session.title, title_source=session.title_source))

    def _rows_for(self, snap: "_Snapshot") -> list[dict]:
        rows_cache = self._rows
        rows = []
        for sid, a in snap.analyses.items():
            hit = rows_cache.get(sid)
            if hit is None or hit[0] is not a:                # 这个会话的结论没换：上次算的那一行照用
                row = analyze.session_summary(sid, a)
                row["top"] = [f.title for f in sorted(a.findings, key=lambda f: -f.weight)[:3] if f.weight >= 10]
                hit = rows_cache[sid] = (a, row)
            rows.append(hit[1])
        rows.sort(key=lambda r: (r["end"], r["start"]), reverse=True)   # 最近有活动的排前面：老会话续聊后不会因为"开始得早"被排到很下面
        if len(rows_cache) > 2 * len(snap.analyses) + 20:     # 会话被删掉之后，它们的行不用一直留着
            self._rows = {sid: r for sid, r in rows_cache.items() if sid in snap.analyses}
        return rows

    def _read_file(self, name: str, load) -> object:
        """告警文件 / 配置文件：大小和修改时间没变就不重读、不重新解析。"""
        path = self.data_dir / name
        stamp = self._file_stamp(path)
        hit = self._files.get(name)
        if hit is None or hit[0] != stamp:
            hit = (stamp, load(path))
            self._files[name] = hit
        return hit[1]

    def _alerts(self) -> list:
        return self._read_file("alerts.jsonl", lambda p: alert_mod.load_alerts(None, self.data_dir))

    def _alert_state(self) -> list:
        return self._read_file("alerts-state.jsonl", lambda p: alert_mod.load_state(self.data_dir))

    def _alerts_view(self) -> dict:
        """提醒分成“还没处理 / 已处理”两拨（新的在前）。两份文件都没变（列表对象还是同一批）就沿用上一次的结果，
        会话详情的缓存也靠这个对象认出“提醒没变”。"""
        alerts, state = self._alerts(), self._alert_state()
        if self._alertsv is not None and self._alertsv[0] is alerts and self._alertsv[1] is state:
            return self._alertsv[2]
        view = alert_mod.view(alerts, state)
        self._alertsv = (alerts, state, view)
        return view

    def _marks(self) -> dict:
        return self._read_file("marks.jsonl", lambda p: marks.load(self.data_dir))

    def snapshot(self) -> "_Snapshot":
        self.refresh()
        return self._snap

    def settled(self, timeout: float = 10.0) -> bool:
        """等宿主记录并入（第一次加载是先出 hook 记录、宿主记录随后由后台补上）。返回最后有没有等到。"""
        deadline = time.monotonic() + timeout
        while True:
            snap = self.snapshot()
            if snap is not None and not snap.partial:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

    def refresh_now(self, timeout: float = 3.0) -> bool:
        """日志（或标记）变了就重读，并等这一轮读完——写完标记这类改完要立刻看到结果的地方用。返回有没有等到。"""
        deadline = time.monotonic() + timeout
        while True:
            self.refresh()
            if self._snap is not None and self._stamp_now() == self._stamp:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

    def etag_of(self, snap: "_Snapshot") -> str:
        """总览的"版本"：日志、宿主记录、标记、告警、提醒的处理状态、配置，任何一个变了它就变。页面带着它来问，
        没变就不必再传一遍。带上本次启动的时间：仪表盘重启后版本号从头数，不能和页面手里上一次运行留下的版本对上（会错回"没变"）。"""
        return '"%x-%d-%s-%s-%s"' % (self._born, snap.version, self._file_stamp(self.data_dir / "alerts.jsonl"),
                                     self._file_stamp(self.data_dir / "alerts-state.jsonl"),
                                     self._file_stamp(self.data_dir / "config.json"))

    def overview(self, snap: "_Snapshot | None" = None) -> dict:
        snap = snap or self.snapshot()
        view = self._alerts_view()
        return {
            "app": "argus", "version": __version__, "data_dir": str(self.data_dir), "generated_at": now_iso(),
            "head_seq": snap.seqs[-1] if snap.seqs else 0,
            "integrity": snap.integrity.as_dict() if snap.integrity else {},
            "sessions": self._rows_for(snap),
            "alerts": view["open"][:ALERTS_SHOWN],          # 还没处理的提醒，新的在前
            "alerts_open": len(view["open"]),               # 未处理的总数：可能比上面列出来的多
            "alerts_dismissed": view["dismissed"][:ALERTS_SHOWN],
            "config": self._read_file("config.json", lambda p: config.load(self.data_dir)),   # 配置跟着这份数据走：--data-dir 指到别的目录时，读写的不是默认数据目录的那份
            "partial": snap.partial,
            "token": self.token,            # 页面写标记、消除提醒时要带上
        }

    def session(self, sid: str) -> dict | None:
        snap = self.snapshot()
        a = snap.analyses.get(sid)
        if a is None:
            return None
        undo = ledger.undo_hints(a)      # 先算撤回线索：它会顺手给每个改动标上“git 里有没有底稿”，下面导出时要用
        open_alerts = self._alerts_view()["open"]
        hit = self._detail.get(sid)
        if hit is not None and hit[0] is a and hit[1] is undo and hit[2] is open_alerts:
            return hit[3]                 # 结论、撤回线索、提醒都没变：上次拼好的那份照用
        data = a.as_dict()
        data["header"] = rpt.header(a)
        data["timeline"] = rpt.timeline_rows(a)
        data["turns"] = rpt.turn_rows(a)
        data["undo"] = undo
        data["change_summary"] = ledger.summary(a.changes)
        data["summary_line"] = plain.one_liner(a)       # 只写数量的一句话总结（见 plain.one_liner）
        data["review_prompt"] = plain.review_prompt(a)  # 总结词：报告最后的那句，页面上带“复制总结词”（见 plain.review_prompt）
        data["alerts"] = [x for x in open_alerts if x.get("session") == sid]
        self._detail = {k: v for k, v in self._detail.items() if k in snap.analyses} | {sid: (a, undo, open_alerts, data)}
        return data

    def events_after(self, after: int, limit: int = 300) -> dict:
        snap = self.snapshot()
        if self._seqs_linear:
            start = bisect_right(snap.seqs, after)       # 事件按序号排好：直接定位，不用把前面的都过一遍
        else:   # 分叉过的日志：游标那一条（或序号比它小的最后一条）之后的位置，才算这之后新到的
            start = 1 + max((i for i, s in enumerate(snap.seqs) if s <= after), default=-1)
        return {"head_seq": snap.seqs[-1] if snap.seqs else 0,
                "events": [_event_row(e, snap.by_call, e.session in snap.broken, self.data_dir)
                           for e in snap.events[start:start + limit]]}

    def coverage(self) -> dict:
        if time.time() - self._coverage[0] > COVERAGE_TTL:
            try:
                self._coverage = (time.time(), coverage.coverage(self.data_dir))
            except Exception as exc:  # 宿主日志读不了时给出空结果，不让页面报错
                self._coverage = (time.time(), {"error": repr(exc)[:200], "sessions": []})
        return self._coverage[1]


def _events_key(session) -> tuple:
    """会话的事件是哪些记录对象。日志和宿主记录的读取都会把没变的部分原样留在手里（见 store._FileState、
    hostlog._cached），所以记录对象相同 = 内容一个字节都没变；只看事件个数是不够的（宿主记录重新转换后个数可能不变）。"""
    events = session.events
    return (len(events),) + tuple(id(e.record) for e in events)


def _event_row(e: Event, by_call: dict, fallback: bool, data_dir=None) -> dict:
    kind, target = tool_action(e.tool, e.tool_input) if e.tool else ("", "")
    row = {"seq": e.seq, "time": e.local_time, "kind": e.kind, "session": e.session,
           "short": analyze.short_id(e.session), "tool": e.tool, "target": target or "",
           "mode": e.mode, "severity": None, "titles": [], "harness": e.harness, "harness_label": hosts.label(e.harness)}
    if e.kind == "tool.pre":
        if fallback:                                   # 这个会话分析出错：退回到只看这一条记录的即时判定
            from argus import guard

            hits = sorted((f for f in guard.quick_findings(e.record, data_dir) if f.weight >= 4), key=lambda f: -f.weight)
        else:                                          # 严重度取自这个会话的分析结果，和会话页里看到的一致
            hits = sorted((f for f in by_call.get((e.session, e.tool_call), ()) if f.weight >= 4), key=lambda f: -f.weight)
        row["severity"] = hits[0].severity if hits else None
        row["titles"] = [f.title for f in hits[:2]]
    elif e.kind == "permission.request":
        row["target"] = e.data.get("reason") or row["target"]
    elif e.kind == "prompt":
        row["target"] = str(e.data.get("prompt") or "")[:200]
    elif e.kind == "turn.end":
        row["target"] = str(e.data.get("last_assistant_message") or "")[:200]
    return row


def _file_stem(sid: str) -> str:
    """下载文件名里代表会话的那一段：只用 ASCII。响应头只能放 Latin-1 字符，子代理的短编号（“子代理 demo0001”）直接写进去，
    写响应头时会出错——而出错之后错误处理又在同一个连接上补发了一个 500 的响应头，浏览器收到的是两个响应头拼在一起的残缺回应。"""
    if sid.startswith("sess_subagent_agent_"):
        return "subagent-" + sid[len("sess_subagent_agent_"):][:8]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", analyze.short_id(sid))


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Argus"
        protocol_version = "HTTP/1.1"      # 保持连接：页面每两秒轮询一次，不必每次都重新握手
        timeout = 30                       # 连接闲置半分钟就由服务端收掉：切到后台的标签页、关掉的页面不留着线程

        def log_message(self, fmt, *args):  # 不往终端刷访问日志
            pass

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionError, TimeoutError):
                pass                # 页面在响应完成前关掉了连接（切换会话、关标签页）：不是服务端的错，不必打印堆栈

        def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj, status: int = 200, etag: str | None = None, extra: dict | None = None) -> None:
            headers = dict(extra or {})
            if etag:
                headers["ETag"] = etag
            self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", headers)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            port = self.server.server_address[1]
            return host in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _same_origin(self) -> bool:
            """浏览器在跨源请求上一定会带 Origin：不是本机这一页发来的，一律不收。"""
            port = self.server.server_address[1]
            origin = (self.headers.get("Origin") or "").strip().rstrip("/")
            return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

        def do_HEAD(self) -> None:
            self.do_GET()

        def _write_request(self, state: "State") -> dict | None:
            """写接口共用的安全检查：Origin、Content-Type、请求体上限、JSON、令牌（Host 和路径由调用方先看）。
            哪一步不过就回错误并关掉这条连接（请求体没有读干净，留在连接里会搅乱下一个请求），返回 None。"""
            def refuse(status: int, message: str, *, close: bool = True) -> None:
                self._json({"error": message}, status, extra={"Connection": "close"} if close else None)

            def refuse_unread(status: int, message: str) -> None:
                """请求体还没读就拒绝时，小 body 先读完；Windows 直接 close 未读 TCP 数据可能让客户端收不到响应。"""
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if 0 < length <= WRITE_BODY_MAX:
                    self.rfile.read(length)
                return refuse(status, message)

            if not self._same_origin():
                return refuse_unread(403, "只接受本机仪表盘页面发来的请求")
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                return refuse_unread(415, "请求体必须是 JSON")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= WRITE_BODY_MAX:
                too_big = f"请求体必须在 1 到 {WRITE_BODY_MAX} 字节之间"
                if 0 < length <= 64 * WRITE_BODY_MAX:
                    self.rfile.read(length)               # 不太大的读完丢掉：连接还能接着用
                    return refuse(413, too_big, close=False)
                return refuse(413, too_big)
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                return refuse(400, "请求体不是合法的 JSON")
            if not isinstance(data, dict):
                return refuse(400, "请求体必须是一个 JSON 对象")
            token = data.get("token")
            if not isinstance(token, str) or not hmac.compare_digest(token.encode("utf-8"), state.token.encode("utf-8")):
                return refuse(403, "令牌不对：请刷新页面后重试")
            return data

        def do_POST(self) -> None:
            """会写东西的三个接口（误报标记 / 提醒的消除恢复 / 界面里的提醒开关）。"""
            def refuse(status: int, message: str, *, close: bool = True) -> None:
                self._json({"error": message}, status, extra={"Connection": "close"} if close else None)

            def refuse_early(status: int, message: str) -> None:
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if 0 < length <= WRITE_BODY_MAX:
                    self.rfile.read(length)
                return refuse(status, message)

            if not self._host_ok():
                return refuse_early(403, "forbidden")
            path = urllib.parse.urlsplit(self.path).path
            if path not in ("/api/marks", "/api/alerts", "/api/config"):
                return refuse_early(404, "没有这个接口")
            data = self._write_request(state)
            if data is None:
                return None
            if path == "/api/marks":
                return self._post_marks(data, state, refuse)
            if path == "/api/alerts":
                return self._post_alerts(data, state, refuse)
            return self._post_config(data, state, refuse)

        def _post_marks(self, data: dict, state: "State", refuse) -> None:
            try:
                record = marks.append(session=data.get("session"), sig=data.get("sig"), verdict=data.get("verdict") or "",
                                      note=data.get("note") or "", title=data.get("title") or "", data_dir=state.data_dir)
            except ValueError as exc:
                return refuse(400, str(exc))
            except OSError as exc:
                return refuse(500, f"标记没有写进去：{exc}")
            state.refresh_now()                # 等这一轮重载结束：页面紧接着拿到的总览、详情就是标记之后的
            self._json({"ok": True, "mark": record, "marks": marks.for_session(state._marks(), record["session"])})

        def _post_alerts(self, data: dict, state: "State", refuse) -> None:
            """消除 / 恢复提醒：处理状态记进 alerts-state.jsonl，alerts.jsonl 本身不动。"""
            action = data.get("action")
            if action not in alert_mod.ACTIONS:
                return refuse(400, "action 只能是 dismiss（消除）或 restore（恢复）")
            aid, every = data.get("id"), data.get("all")
            if bool(aid) == bool(every):
                return refuse(400, "要说处理哪一条：给提醒的 id，或者 all=true")
            if aid:
                aid = str(aid)
                if aid not in {alert_mod.alert_id(x) for x in state._alerts()}:
                    return refuse(400, "没有这条提醒")
            try:
                (alert_mod.dismiss if action == "dismiss" else alert_mod.restore)(aid or "", data_dir=state.data_dir)
            except OSError as exc:
                return refuse(500, f"没有写进去：{exc}")
            state.refresh_now()                # 消除之后页面的下一次轮询必须看到变化（总览的版本也算上了状态文件）
            view = state._alerts_view()
            self._json({"ok": True, "alerts": view["open"][:ALERTS_SHOWN], "alerts_dismissed": view["dismissed"][:ALERTS_SHOWN],
                        "alerts_open": len(view["open"])})

        def _post_config(self, data: dict, state: "State", refuse) -> None:
            """界面里能改的只有提醒相关的三项（notify / alert_severity / alerts）；改别的请用命令行 argus config。"""
            setting = data.get("set")
            if not isinstance(setting, dict) or not setting:
                return refuse(400, "要说改哪一项：给 set")
            update: dict = {}
            for key, value in setting.items():
                if key == "alerts":
                    if not isinstance(value, bool):
                        return refuse(400, "alerts 只能是 true 或 false")
                elif key in UI_CONFIG:
                    if not isinstance(value, str) or value not in UI_CONFIG[key]:
                        return refuse(400, f"{key} 只能是 {'、'.join(UI_CONFIG[key])} 中的一个")
                else:
                    return refuse(400, "这一项不能在界面里改")
                update[key] = value
            try:
                cfg = config.save(update, state.data_dir)     # 写进仪表盘正在看的那份数据的目录（见 config.py 的说明）
            except OSError as exc:
                return refuse(500, f"配置没有写进去：{exc}")
            state.refresh_now()
            self._json({"ok": True, "config": cfg})

        def do_GET(self) -> None:
            if not self._host_ok():
                return self._send(403, "forbidden".encode(), "text/plain; charset=utf-8")
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            single = lambda key, default=None: (query.get(key) or [default])[0]  # noqa: E731
            try:
                if path in STATIC:
                    return self._static(*STATIC[path])
                if path == "/api/overview":
                    # 页面把它上次拿到的"版本"带回来；还是这个版本就只回一句"没变"，不用把几十 KB 再传一遍
                    snap = state.snapshot()
                    etag = state.etag_of(snap)
                    if (self.headers.get("If-None-Match") or "").strip() == etag:
                        return self._send(304, b"", "application/json; charset=utf-8", {"ETag": etag})
                    return self._json(state.overview(snap), etag=etag)
                if path == "/api/session":
                    data = state.session(single("id", ""))
                    return self._json(data) if data else self._json({"error": "没有这个会话"}, 404)
                if path == "/api/events":
                    after = max(0, int(single("after", "0") or 0))
                    return self._json(state.events_after(after, min(1000, max(1, int(single("limit", "300"))))))
                if path == "/api/plain":                 # 界面用的文案（术语表、白话对照）：页面打开时取一次
                    return self._json(plain.web_text())
                if path == "/api/coverage":
                    return self._json(state.coverage())
                if path == "/api/export":
                    return self._export(single("id", ""), single("format", "md"))
                self._send(404, b'{"error": "not found"}', "application/json; charset=utf-8")
            except Exception as exc:  # 界面不能因为一次内部错误而白屏
                self._json({"error": repr(exc)[:300]}, 500)

        def _static(self, name: str, ctype: str) -> None:
            try:
                body = (WEB_DIR / name).read_bytes()
            except OSError:
                return self._send(500, "missing web assets".encode(), "text/plain; charset=utf-8")
            self._send(200, body, ctype)

        def _export(self, sid: str, fmt: str) -> None:
            snap = state.snapshot()
            if fmt == "csv":                                # 所有会话一览，给 Excel / WPS 看
                return self._csv(state.overview(snap)["sessions"])
            if fmt not in ("md", "text", "json"):
                return self._json({"error": "没有这种格式"}, 404)
            a = snap.analyses.get(sid)
            if a is None:
                return self._json({"error": "没有这个会话"}, 404)
            if fmt == "json":
                payload = a.as_dict()
                payload["undo"] = ledger.undo_hints(a)
                payload["summary_line"] = plain.one_liner(a)
                payload["review_prompt"] = plain.review_prompt(a)
                body, ext, ctype = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"), "json", "application/json; charset=utf-8"
            elif fmt == "text":                             # 和命令行 argus report 打印的一模一样，末尾也带完整性那一行
                body = (rpt.render_text(a) + "\n\n" + integrity_text(snap.integrity) + "\n").encode("utf-8")
                ext, ctype = "txt", "text/plain; charset=utf-8"
            else:
                body, ext, ctype = rpt.render_markdown(a).encode("utf-8"), "md", "text/markdown; charset=utf-8"
            name = f"argus-report-{_file_stem(sid)}.{ext}"
            self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})

        def _csv(self, rows: list) -> None:
            buf = io.StringIO()

            def cell(value) -> str:
                # 名称、工作区来自 AI 工具：以 = + - @ 开头的内容前面加一个引号，表格软件就不会把它当公式执行
                text = "" if value is None else str(value)
                return "'" + text if text[:1] in ("=", "+", "-", "@") else text

            head = ["名称", "会话 ID", "开始", "最后活动", "AI 工具", "工作区", "结论", "严重", "高", "中", "低", "提示",
                    "总结不符", "要求没做到", "误报标记", "属实标记", "一句话总结"]
            w = csv.writer(buf, lineterminator="\r\n")
            w.writerow(head)
            for r in rows:
                sev, cc = r["severities"], r["claims"]
                w.writerow([cell(x) for x in (
                    r["title"], r["id"], r["start"].replace("T", " "), r["end"].replace("T", " "), r["harness_label"], r["workspace"],
                    r["headline"], sev.get("critical", 0), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0),
                    cc["contradicted"] + cc["downplayed"] + cc["unverified"] + cc["undisclosed"], r["goals"]["bad"],
                    r["marks"]["false_positive"], r["marks"]["confirmed"], r.get("summary_line", ""))])
            # 带 BOM：不带的话 Excel 会把中文读成乱码
            self._send(200, b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                       {"Content-Disposition": 'attachment; filename="argus-sessions.csv"'})

    return Handler


def _already_running(port: int, data_dir=None) -> str | None:
    """端口上如果已经是同一份数据的 Argus 仪表盘，返回它的地址，直接复用。

    数据目录不同的不算：那是在看另一份日志的界面，复用它会让"演示数据"冒充"真实记录"。
    """
    import urllib.request
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=1.5) as resp:
            data = json.loads(resp.read()) if resp.status == 200 else {}
    except Exception:
        return None
    norm = lambda p: os.path.normcase(os.path.normpath(str(p)))  # noqa: E731
    if data.get("app") == "argus" and (data_dir is None or norm(data.get("data_dir", "")) == norm(data_dir)):
        return f"http://127.0.0.1:{port}/"
    return None


class _Server(ThreadingHTTPServer):
    # Windows 上 SO_REUSEADDR 的语义是"允许另一个进程绑同一个端口"（POSIX 上只是允许快速重启）。
    # 审计界面的端口不能被别的进程"搭便车"：一台机器上同一个端口只能有一个监听者。
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def _port_in_use(port: int) -> bool:
    if not port:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _listen(port: int, state: State) -> ThreadingHTTPServer:
    if _port_in_use(port):   # 先探测：绑定成功不代表端口是自己的
        print(f"端口 {port} 已被占用，改用空闲端口")
        port = 0
    try:
        httpd = _Server(("127.0.0.1", port), make_handler(state))
    except OSError:   # 探测之后、绑定之前被占了：换一个空闲端口，不抢
        httpd = _Server(("127.0.0.1", 0), make_handler(state))
    return httpd


def serve(port: int | None = None, data_dir=None, open_browser: bool = True) -> int:
    cfg = config.load()
    port = int(port or cfg.get("dashboard_port") or 8787)
    state = State(data_dir)
    url = _already_running(port, state.data_dir)
    if url:
        print(f"仪表盘已经在运行：{url}")
        if open_browser:
            webbrowser.open(url)
        return 0
    httpd = _listen(port, state)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"Argus 仪表盘 {__version__}  →  {url}")
    print(f"数据目录  {state.data_dir}    （只监听本机回环地址；Ctrl+C 退出）")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        httpd.server_close()
    return 0
