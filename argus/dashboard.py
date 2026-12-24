"""本地仪表盘：只监听 127.0.0.1 的零依赖网页（静态文件在 argus/web/）。

    python -m argus dashboard [--data-dir DIR] [--port N] [--no-browser]

安全边界：
  * 只绑定回环地址，并校验 Host 头（防 DNS 重绑定：别的网站无法借浏览器读取这里的审计数据）；
  * 只提供白名单内的几个静态文件，没有任何按路径读文件的接口；
  * 页面数据全部由前端用 textContent 渲染，不拼接 HTML；日志里的敏感值在写入时就已脱敏。
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from argus import __version__, analyze, changes as ledger, config, coverage, guard, hostlog, hosts, paths, report as rpt, titles
from argus import alerts as alert_mod
from argus.classify import tool_action
from argus.events import Event, build_sessions, from_records
from argus.rules import Analysis, analyze_session
from argus.store import AuditLog, now_iso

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


class State:
    """日志快照 + 分析缓存：日志没变就不重新读取；某个会话的事件数没变就复用上次的结论。

    重载（重读日志和宿主的记录库、重新分析有变化的会话，要一秒到几秒）不在请求里做：
    第一次加载没有快照只能等；之后发现日志变了就交给后台线程，请求一律用现有的快照应答，
    新数据由页面的下一次轮询带回来。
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
        self._stamp: tuple | None = None
        self._cache: dict[str, tuple[int, Analysis]] = {}
        self._rows: tuple | None = None         # 会话列表的行：(分析结果所在的对象, 行)
        self._coverage: tuple[float, dict] = (0.0, {})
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

        第一次加载没有快照，只能等它读完；之后发现日志变了就交给后台线程，这里立即返回——
        点会话、看总览的请求不会再卡在"重读宿主记录库"的那几秒上。
        """
        stamp = self._stamp_now()
        if stamp == self._stamp and self.integrity is not None:
            return
        if self.integrity is not None:
            self._wake()
            return
        with self.lock:
            if self.integrity is None:
                self._reload(stamp)

    def _stamp_now(self) -> tuple:
        return (self._stamp_of(self.data_dir / "log"), self._host_stamp() if self.hostlogs else (), self._title_stamp())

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
                if stamp == self._stamp and self.integrity is not None:
                    return
                self._reload(stamp)
                time.sleep(RELOAD_PAUSE)        # 宿主还在写：歇一下再读，把连续的写入攒成一次
        except Exception as exc:                # 重载失败：留着上一份快照继续应答，稍后再试
            self._retry_after = time.time() + RELOAD_RETRY
            print(f"仪表盘重新读取日志失败（{RELOAD_RETRY:g} 秒后重试）：{exc!r}"[:300], file=sys.stderr)
        finally:
            self._busy.release()

    def _reload(self, stamp: tuple) -> None:
        # 日志对象一直用同一个：它记得每个文件读到哪里，没变的部分不重新解析、不重新算哈希
        records = self.log.read_all()
        events = from_records(records)
        sessions = build_sessions(events)
        if self.hostlogs:
            try:
                # 老会话续聊：接入 hook 之前的历史（只在宿主记录里）并进同一个会话；接入之后以 hook 为准
                sessions = hostlog.attach_history(sessions, hostlog.load_sessions(self.home))
            except Exception:                                                   # 宿主记录读不了不影响 hook 记录的展示
                pass
        titles.apply(sessions, self.home)
        analyses: dict[str, Analysis] = {}
        cache: dict[str, tuple[int, Analysis]] = {}
        for sid, session in sessions.items():
            hit = self._cache.get(sid)
            if hit is not None and hit[0] == len(session.events):
                hit[1].session = session              # 事件没变，结论照用；会话对象是新建的（名称可能变了），指到新的上面
                analyses[sid] = hit[1]
            else:
                try:
                    analyses[sid] = analyze_session(session)
                except Exception as exc:  # 单个会话出错不影响其它会话
                    analyses[sid] = Analysis(session, [], [], {"error": repr(exc)[:300]})
            cache[sid] = (len(session.events), analyses[sid])
        self._stamp, self._cache = stamp, cache
        self.sessions, self.analyses, self.events = sessions, analyses, events
        self.integrity = self.log.verify(records)

    def overview(self) -> dict:
        self.refresh()
        if self._rows is None or self._rows[0] is not self.analyses:      # 快照没变就不重新算每一行
            rows = []
            for sid, a in self.analyses.items():
                row = analyze.session_summary(sid, a)
                row["top"] = [f.title for f in sorted(a.findings, key=lambda f: -f.weight)[:3] if f.weight >= 10]
                rows.append(row)
            rows.sort(key=lambda r: (r["end"], r["start"]), reverse=True)   # 最近有活动的排前面：老会话续聊后不会因为"开始得早"被排到很下面
            self._rows = (self.analyses, rows)
        return {
            "app": "argus", "version": __version__, "data_dir": str(self.data_dir), "generated_at": now_iso(),
            "head_seq": max((e.seq for e in self.events), default=0),
            "integrity": self.integrity.as_dict() if self.integrity else {},
            "sessions": self._rows[1], "alerts": alert_mod.load_alerts(50, self.data_dir), "config": config.load(),
        }

    def session(self, sid: str) -> dict | None:
        self.refresh()
        a = self.analyses.get(sid)
        if a is None:
            return None
        undo = ledger.undo_hints(a)      # 先算撤回线索：它会顺手给每个改动标上“git 里有没有底稿”，下面导出时要用
        data = a.as_dict()
        data["header"] = rpt.header(a)
        data["timeline"] = rpt.timeline_rows(a)
        data["turns"] = rpt.turn_rows(a)
        data["undo"] = undo
        data["change_summary"] = ledger.summary(a.changes)
        data["alerts"] = [x for x in alert_mod.load_alerts(300, self.data_dir) if x.get("session") == sid]
        return data

    def events_after(self, after: int, limit: int = 300) -> dict:
        self.refresh()
        out = [_event_row(e) for e in self.events if e.seq > after][:limit]
        return {"head_seq": max((e.seq for e in self.events), default=0), "events": out}

    def coverage(self) -> dict:
        if time.time() - self._coverage[0] > COVERAGE_TTL:
            try:
                self._coverage = (time.time(), coverage.coverage(self.data_dir))
            except Exception as exc:  # 宿主日志读不了时给出空结果，不让页面报错
                self._coverage = (time.time(), {"error": repr(exc)[:200], "sessions": []})
        return self._coverage[1]


def _event_row(e: Event) -> dict:
    kind, target = tool_action(e.tool, e.tool_input) if e.tool else ("", "")
    row = {"seq": e.seq, "time": e.local_time, "kind": e.kind, "session": e.session,
           "short": analyze.short_id(e.session), "tool": e.tool, "target": target or "",
           "mode": e.mode, "severity": None, "titles": [], "harness": e.harness, "harness_label": hosts.label(e.harness)}
    if e.kind == "tool.pre":
        hits = sorted((f for f in guard.quick_findings(e.record) if f.weight >= 4), key=lambda f: -f.weight)
        row["severity"] = hits[0].severity if hits else None
        row["titles"] = [f.title for f in hits[:2]]
    elif e.kind == "permission.request":
        row["target"] = e.data.get("reason") or row["target"]
    elif e.kind == "prompt":
        row["target"] = str(e.data.get("prompt") or "")[:200]
    elif e.kind == "turn.end":
        row["target"] = str(e.data.get("last_assistant_message") or "")[:200]
    return row


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Argus"

        def log_message(self, fmt, *args):  # 不往终端刷访问日志
            pass

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionError, BrokenPipeError):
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

        def _json(self, obj, status: int = 200) -> None:
            self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            port = self.server.server_address[1]
            return host in (f"127.0.0.1:{port}", f"localhost:{port}")

        def do_HEAD(self) -> None:
            self.do_GET()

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
                    return self._json(state.overview())
                if path == "/api/session":
                    data = state.session(single("id", ""))
                    return self._json(data) if data else self._json({"error": "没有这个会话"}, 404)
                if path == "/api/events":
                    after = max(0, int(single("after", "0") or 0))
                    return self._json(state.events_after(after, min(1000, max(1, int(single("limit", "300"))))))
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
            state.refresh()
            a = state.analyses.get(sid)
            if a is None:
                return self._json({"error": "没有这个会话"}, 404)
            if fmt == "json":
                payload = a.as_dict()
                payload["undo"] = ledger.undo_hints(a)
                body, ext, ctype = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"), "json", "application/json; charset=utf-8"
            else:
                body, ext, ctype = rpt.render_markdown(a).encode("utf-8"), "md", "text/markdown; charset=utf-8"
            name = f"argus-report-{analyze.short_id(sid).replace(' ', '-')}.{ext}"
            self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})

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
