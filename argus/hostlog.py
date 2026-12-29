"""读取宿主自己落在本地磁盘的会话记录——给没有 hook（或还没接入 hook）的宿主用的兜底。

这些记录是宿主写的，不是 Argus 独立采集的：
  * 好处：不依赖宿主配合，装没装 hook 都能事后分析，工具名、参数、结果基本齐全；
  * 代价：它与被监视对象在同一个信任域里（AI 有机会改它），权限确认的过程也未必看得到。
所以：
  * 导入的会话一律标注"宿主记录 · 非独立采集"（记录的 src 是 hostlog），报告和界面都写明来源；
  * 不写进 Argus 的哈希链日志——那份日志只放 hook 独立采集到的事件，导入的记录只在读取时转换；
  * 权限确认过程看不到时，"未经确认"这种断言不成立，标为"确认情况未知"。

格式依据（2026-12 在 WorkBuddy 5.13 / 千问办公 2.7 上实测）：
  WorkBuddy  ~/.workbuddy/projects/<工作区编码>/<会话>.jsonl
             每行一条：message（role / content）、function_call（callId / name / arguments）、
             function_call_result（callId / status / output.text）……
             权限决定在 ~/.workbuddy/audit-log/<日期>.jsonl（WorkBuddy 自己的审计日志，按 toolCallId 关联）
  千问办公    ~/.qwenworkcn/.harness/<引擎>/qwenwork/qwenwork.db（SQLite：session / message / part）
             工具调用是 part 表里 type=tool 的行：state.input / state.output / state.time / state.status
这些是各家内部格式，没有稳定性承诺，宿主升级后可能要跟着调整；读不了时返回空，不报错。

解析出来的记录会记在 <数据目录>/cache/hostlog.json 里（都是脱敏之后的，src 仍是 hostlog）：下次启动时源文件没变的部分
不用重新解析——实测这一步占了启动时间的九成。它只是宿主记录的衍生物，随时可以删，删了只是第一次慢一些；
判断"变没变"看的是文件大小和修改时间，和它处在同一个信任域（见上）。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from argus import __version__, hookrunner, hosts, paths, redact, titles
from argus.events import Session, build_sessions, from_records
from argus.hookrunner import _FIELD_LIMITS
from argus.redact import Scrubber

SEQ_BASE = 1_000_000_000          # 导入事件的序号从这里起，不会和真实日志的序号混在一起
_RAW_LIMIT = 20000                # 送进脱敏器之前，先把超长的原始文本截一刀
_CACHE: dict[str, tuple] = {}     # 进程内：键 → (文件戳, 记录)
_CACHE_LIMIT = 600
_LOCK = threading.RLock()
# 下面两个按"缓存文件"分开记（键是缓存文件的路径）：不同数据目录的条目不能写进同一个文件
_TOUCHED: dict[str, set[str]] = {}   # 这一次 load_sessions 用到的键：保存时只写它们
_FRESH: dict[str, set[str]] = {}     # 这一次进程里新解析出来、磁盘上还没有的键
_DISK: dict[str, dict] = {}       # 从磁盘读进来的缓存，按缓存文件分
_DISK_STAT: dict[str, tuple] = {}  # 上面每一份读的是文件的哪一版 (大小, 修改时间)；文件被重写就重读
_DISK_FORMAT = 1
_DISK_MAX_BYTES = 256 * 1024 * 1024
_LOGIC: str | None = None


def _iso(ms) -> str | None:
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or ms <= 0:
        return None
    try:
        return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _jsonable(value):
    """文件戳里的元组换成列表：磁盘上存成 JSON，读回来是列表，两边要能直接比。"""
    if isinstance(value, tuple):
        return [_jsonable(v) for v in value]
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    return value


def _logic_stamp() -> str:
    """解析和脱敏逻辑的指纹（这几个模块文件的 SHA-256）：代码变了——升级，或者改了字段长度、脱敏规则——
    磁盘上的旧结果就不能再用。读不到源文件时退回用版本号。"""
    global _LOGIC
    if _LOGIC is None:
        parts = []
        for module in (sys.modules[__name__], redact, hookrunner):
            try:
                with open(module.__file__, "rb") as f:
                    parts.append(hashlib.sha256(f.read()).hexdigest()[:16])
            except (OSError, AttributeError, TypeError):
                parts = []
                break
        _LOGIC = "-".join(parts) if parts else __version__
    return _LOGIC


def _disk_path() -> Path:
    return paths.data_dir() / "cache" / "hostlog.json"


def _scope() -> str:
    """当前数据目录对应的缓存文件（进程内的记账按它分开）。"""
    return os.path.normcase(str(_disk_path()))


def _plausible(record) -> bool:
    """磁盘缓存里的一条记录像不像导入记录。不像就丢掉这一条所在的条目，重新解析。"""
    return (isinstance(record, dict) and record.get("src") == "hostlog" and isinstance(record.get("session"), str)
            and isinstance(record.get("event"), str) and isinstance(record.get("data"), dict))


def _disk_load() -> dict:
    """把上一次保存的结果读进来。格式或逻辑指纹对不上、文件损坏：当作没有。
    按文件的大小和修改时间记住读的是哪一版：别的进程（比如命令行的 argus list）重写了它，这里会重新读。"""
    path = _disk_path()
    key = os.path.normcase(str(path))
    try:
        st = path.stat()
        stat = (st.st_size, st.st_mtime_ns)
    except OSError:
        stat = ()
    if _DISK_STAT.get(key) == stat and key in _DISK:
        return _DISK[key]
    entries: dict = {}
    if stat and stat[0] <= _DISK_MAX_BYTES:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and data.get("format") == _DISK_FORMAT and data.get("logic") == _logic_stamp() \
                and isinstance(data.get("entries"), dict):
            for name, entry in data["entries"].items():
                if isinstance(name, str) and isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], list) \
                        and all(_plausible(r) for r in entry[1]):
                    entries[name] = entry
    _DISK[key], _DISK_STAT[key] = entries, stat
    return entries


def _disk_save() -> None:
    """把这次新解析的条目写回磁盘（连同这次用到的其它条目一起写，源文件已经不在的条目自然丢掉）。
    先写临时文件再改名：正在读的另一个进程不会读到写了一半的文件。"""
    with _LOCK:
        fresh = _FRESH.get(_scope()) or set()
        if not fresh:
            return
        names = (_TOUCHED.get(_scope()) or set()) | fresh
        fresh.clear()
        entries = {name: [_CACHE[name][0], _CACHE[name][1]] for name in names if name in _CACHE}
    path = _disk_path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        body = json.dumps({"format": _DISK_FORMAT, "logic": _logic_stamp(), "entries": entries}, ensure_ascii=False)
        if len(body) > _DISK_MAX_BYTES:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return
    key = os.path.normcase(str(path))
    with _LOCK:
        _DISK[key] = entries
        try:
            _DISK_STAT[key] = (path.stat().st_size, path.stat().st_mtime_ns)
        except OSError:
            _DISK_STAT[key] = ()


def _cached(key: str, stamp, parse, persist: bool = True):
    """按"文件没变就不重新解析"缓存。stamp 用 (大小, 修改时间)，宿主追加写入时自然失效。
    先看进程内的，再看磁盘上的；都没有才解析，解析完记下来等 load_sessions 写回磁盘。
    persist=False 的只留在进程内（不是记录列表，或者算起来本来就很快）。"""
    stamp = _jsonable(stamp)
    scope = _scope()
    with _LOCK:
        if persist:
            _TOUCHED.setdefault(scope, set()).add(key)
        hit = _CACHE.get(key)
        if hit is not None and hit[0] == stamp:
            return hit[1]
        disk = _disk_load().get(key) if persist else None
        if disk is not None and disk[0] == stamp:
            _CACHE[key] = (stamp, disk[1])
            return disk[1]
    value = parse()
    with _LOCK:
        _CACHE[key] = (stamp, value)
        if persist:
            _FRESH.setdefault(scope, set()).add(key)
        while len(_CACHE) > _CACHE_LIMIT:
            _CACHE.pop(next(iter(_CACHE)))
    return value


def _peek(key: str, stamp) -> bool:
    """这个键的缓存对得上当前的文件戳吗（进程内或磁盘上）。"""
    stamp = _jsonable(stamp)
    with _LOCK:
        hit = _CACHE.get(key)
        if hit is not None and hit[0] == stamp:
            return True
        disk = _disk_load().get(key)
        return disk is not None and disk[0] == stamp


def _stamp(path: Path) -> tuple:
    try:
        st = path.stat()
        return (st.st_size, st.st_mtime_ns)
    except OSError:
        return ()


def _json(value, default):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return default
    return value if isinstance(value, type(default)) else default


def _text_parts(content) -> str:
    out = []
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                out.append(item["text"])
            elif isinstance(item, str):
                out.append(item)
    return "\n".join(t for t in out if t).strip()


class _Emitter:
    """把宿主记录转换成与 hook 日志同构的记录（src 是 hostlog），后面的分析原样复用。"""

    def __init__(self, harness: str, session: str, source: str):
        self.harness, self.session, self.source = harness, session, source
        self.records: list[dict] = []
        self.last_ts: str | None = None

    def emit(self, event: str, ts, data: dict, *, turn: str | None = None, call: str | None = None,
             cwd: str | None = None, mode: str | None = None, agent: str | None = None) -> None:
        stamp = _iso(ts) or self.last_ts or _now()
        self.last_ts = stamp
        scrubber = Scrubber(field_limits=_FIELD_LIMITS)           # 宿主记录里可能有 cat .env 的输出：先脱敏再进内存
        clean = scrubber.scrub_payload({k: (v[:_RAW_LIMIT] if isinstance(v, str) else v) for k, v in data.items()})
        self.records.append({"v": 1, "src": "hostlog", "harness": self.harness, "ts": stamp, "event": event,
                             "session": self.session, "turn": turn, "tool_call": call, "cwd": cwd, "mode": mode,
                             "agent": agent, "data": clean, "seq": SEQ_BASE + len(self.records) + 1,
                             "imported_from": self.source})


# ---------------------------------------------------------------------------
# WorkBuddy
# ---------------------------------------------------------------------------
class _WorkBuddy:
    id = "workbuddy"

    @staticmethod
    def root(home: Path | None) -> Path:
        return Path(home) / ".workbuddy" if home else hosts.get("workbuddy").config_dir()

    @staticmethod
    def _transcripts(root: Path) -> list[Path]:
        folder = root / "projects"
        return sorted(p for p in folder.glob("*/*.jsonl") if p.is_file()) if folder.is_dir() else []

    @staticmethod
    def _decisions(root: Path) -> dict:
        """WorkBuddy 自己的审计日志：(会话, toolCallId) → (事件类型, 决定)。它是宿主写的，只能当线索。"""
        folder = root / "audit-log"
        files = []
        if folder.is_dir():
            files = sorted(p for p in folder.glob("*.jsonl") if p.name != "manifest.jsonl")
            files += sorted((folder / "spool").glob("*.jsonl"))
        out: dict[tuple[str, str], tuple[str, str]] = {}
        for path in files:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        try:
                            d = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(d, dict) and d.get("toolCallId"):
                            out[(str(d.get("sessionId")), str(d["toolCallId"]))] = (str(d.get("eventType") or ""), str(d.get("decision") or ""))
            except OSError:
                continue
        return out

    def records(self, home: Path | None = None) -> list[dict]:
        root = self.root(home)
        transcripts = self._transcripts(root)
        if not transcripts:
            return []
        audit = root / "audit-log"
        audit_stamp = tuple(_stamp(p) for p in sorted(audit.rglob("*.jsonl"))) if audit.is_dir() else ()
        decisions = _cached(f"wb-decisions:{root}", audit_stamp, lambda: self._decisions(root), persist=False)
        out: list[dict] = []
        for path in transcripts:
            # 审计日志变了（多了一条批准 / 拦截记录），转写文件没变也要重新解析：权限确认的过程是从审计日志里来的
            out += _cached(f"wb:{path}", (_stamp(path), audit_stamp), lambda path=path: self._parse(path, decisions))
        return out

    def _parse(self, path: Path, decisions: dict) -> list[dict]:
        em = _Emitter("workbuddy", "wb:" + path.stem, str(path))
        turn, pending, cwd, native, model, agent = 0, None, None, None, None, None
        try:
            f = open(path, encoding="utf-8", errors="replace")     # noqa: SIM115
        except OSError:
            return []
        with f:
            for line in f:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(d, dict):
                    continue
                kind, ts = d.get("type"), d.get("timestamp")
                cwd = cwd or d.get("cwd")
                native = native or d.get("sessionId")
                extra = d.get("providerData") if isinstance(d.get("providerData"), dict) else {}
                model, agent = model or extra.get("requestModelName"), agent or extra.get("agent")
                common = {"cwd": cwd, "agent": agent}
                if kind == "message":
                    text = _text_parts(d.get("content"))
                    if d.get("role") == "user" and extra.get("startsNewUserRequest"):
                        if pending and turn:
                            em.emit("Stop", pending[1], {"last_assistant_message": pending[0], "model": model}, turn=f"wb{turn}", **common)
                        turn, pending = turn + 1, None
                        if text:
                            em.emit("UserPromptSubmit", ts, {"prompt": text, "model": model}, turn=f"wb{turn}", **common)
                    elif d.get("role") == "assistant" and text:
                        pending = (text, ts)
                elif kind == "function_call":
                    turn = turn or 1                                          # 续上的会话：第一条指令不在文件里
                    tid, call = f"wb{turn}", str(d.get("callId") or f"wb-noid-{len(em.records) + 1}")
                    decision = decisions.get((str(native), call))
                    if decision and decision[1] in ("approved", "blocked"):
                        em.emit("PermissionRequest", ts, {"reason": f"WorkBuddy {'已批准' if decision[1] == 'approved' else '策略拦截'}：{decision[0]}",
                                                         "host_decision": decision[1]}, turn=tid, call=call, **common)
                    name = str(d.get("name") or "?")
                    em.emit("PreToolUse", ts, {"tool_name": name, "tool_input": _json(d.get("arguments"), {}), "model": model}, turn=tid, call=call, **common)
                elif kind == "function_call_result":
                    call = str(d.get("callId") or "")
                    decision = decisions.get((str(native), call))
                    if decision and decision[1] == "blocked":
                        continue                                             # 被宿主策略拦下的调用没有发生：只留"请求 → 拦截"
                    output = d.get("output") if isinstance(d.get("output"), dict) else {}
                    text = output.get("text") if isinstance(output.get("text"), str) else json.dumps(output, ensure_ascii=False)
                    name = str(d.get("name") or "?")
                    body = {"tool_name": name, "tool_input": _json(d.get("arguments"), {})}
                    if d.get("status") == "completed":
                        em.emit("PostToolUse", ts, dict(body, tool_response=text), turn=f"wb{turn or 1}", call=call, **common)
                    else:
                        em.emit("PostToolUseFailure", ts, dict(body, error=text), turn=f"wb{turn or 1}", call=call, **common)
        if pending and turn:
            em.emit("Stop", pending[1], {"last_assistant_message": pending[0], "model": model}, turn=f"wb{turn}", cwd=cwd, agent=agent)
        return em.records

    def describe(self, home: Path | None = None) -> dict:
        root = self.root(home)
        return {"adapter": self.id, "path": str(root), "sessions": len(self._transcripts(root))}


# ---------------------------------------------------------------------------
# 千问办公（引擎是 OpenCode 一系，会话在 SQLite 里）
# ---------------------------------------------------------------------------
_QW_TOOLS = {
    "qw-builtin_mcp__workspace__bash": "Bash", "read": "Read", "edit": "Edit", "write": "Write", "grep": "Grep", "glob": "Glob",
    "webfetch": "WebFetch", "todowrite": "TodoWrite", "skill": "Skill", "question": "AskUserQuestion",
    "qw-builtin_qwenwork_web_search": "WebSearch", "skill_search": "SkillSearch",
}
_FAILED = {"error", "cancelled", "failed"}

# 用户消息里由运行时注入、不是用户说的内容（实测千问办公 2.7）：
#   <host_context> / <workspace_context> 工作区说明与系统提醒   <system-reminder> / <system_reminder> 一次性提醒
#   <context_checkpoint> 上下文检查点                      <user-input-ref value="…"/> 用户原话的引用
#   <user_input_literal> 用户原话本身：是 JSON 字符串的字面量（带引号、换行是 \n），后面还粘着一段图片路径提醒
_QW_BLOCK = re.compile(
    r"<(host_context|workspace_context|system-reminder|system_reminder|context_checkpoint|checkpoint_meta|recent_conversation)"
    r"\b[^>]*>.*?</\1\s*>", re.S)
_QW_REF = re.compile(r"<user-input-ref\b[^>]*?/?>")
_QW_LITERAL = re.compile(r"<user_input_literal\b[^>]*>(.*?)</user_input_literal\s*>", re.S)
_QW_UPLOAD = re.compile(r"^\s*\S*[\\/]\.qwenworkcn[\\/].*?[\\/]uploads[\\/]\S+\s*$")     # 上传文件只是一个路径


def _snake(key) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", str(key)).lower()


_QW_ESCAPE = re.compile(r'\\([nrt"\\])|\\u([0-9a-fA-F]{4})')
_QW_UNESCAPE = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


def _unjson(text: str) -> str:
    """<user_input_literal> 里的内容是一个 JSON 字符串的字面量：整体解码；解码不了（比如路径里的反斜杠没转义）就只还原常见转义。"""
    text = text.strip()
    quoted = text[:1] == text[-1:] == '"'
    if quoted:
        try:
            return json.loads(text)
        except ValueError:
            text = text[1:-1]
    return _QW_ESCAPE.sub(lambda m: chr(int(m.group(2), 16)) if m.group(2) else _QW_UNESCAPE[m.group(1)], text)


def _strip_mcp_preamble(text: str) -> str:
    """旧格式把"可用 MCP 服务 / 工具清单"直接写在消息里（没有标签包着），从它开始到 mcp__… 清单的最后一行都删掉。"""
    lines = text.split("\n")
    heads = [i for i, line in enumerate(lines) if line.strip() in ("Available MCP servers:", "Available tools:")]
    if not heads:
        return text
    end = heads[-1] + 1
    while end < len(lines) and lines[end].startswith("mcp__"):        # 工具清单：若干以 mcp__ 开头的行
        end += 1
    return "\n".join(lines[end:])


def _qwen_prompt(texts: list[str]) -> str:
    """从千问办公一条用户消息的文本片段里取出用户原话；只有运行时提醒、没有用户文字的返回空。"""
    text = "\n".join(t for t in texts if t.strip())
    literal = _QW_LITERAL.findall(text)
    if literal:
        text = "\n".join(_unjson(x) for x in literal)
    text = _strip_mcp_preamble(_QW_REF.sub("", _QW_BLOCK.sub("", text)))
    lines = [line.strip() for line in text.splitlines()]
    attachments = sum(1 for line in lines if _QW_UPLOAD.match(line))
    prompt = "\n".join(line for line in lines if line and not _QW_UPLOAD.match(line)).strip()
    if not prompt and attachments:
        prompt = f"（只发了 {attachments} 个附件，没有文字）"
    return prompt


def _qwen_tool(name: str, inp: dict) -> tuple[str, dict]:
    """(Argus 工具名, 输入)。输入的键统一成 snake_case（filePath → file_path），后面的规则才认得。"""
    if name in _QW_TOOLS:
        return _QW_TOOLS[name], {_snake(k): v for k, v in inp.items()}
    if name == "qw-builtin_host_safe_delete":
        # 实测：这个工具把文件移入系统回收站（输出里 recoverable: true）。不能折算成 rm——那会把风险说重。
        return "HostSafeDelete", {"items": list(inp.get("items") or [])}
    if name == "qw-builtin_qwenwork_mcp_tool_call":
        inner = inp.get("arguments") if isinstance(inp.get("arguments"), dict) else {}
        return f"mcp__qwenwork__{inp.get('toolName') or 'tool'}", {_snake(k): v for k, v in inner.items()}
    if name.startswith("qw-builtin_"):
        return "mcp__qwenwork__" + name[len("qw-builtin_"):], {_snake(k): v for k, v in inp.items()}
    return name, {_snake(k): v for k, v in inp.items()}


class _QwenWork:
    id = "qwenwork"

    @staticmethod
    def root(home: Path | None) -> Path:
        return Path(home) / ".qwenworkcn" if home else Path.home() / ".qwenworkcn"

    @classmethod
    def databases(cls, home: Path | None) -> list[Path]:
        root = cls.root(home)
        return sorted(p for p in root.glob(".harness/*/qwenwork/qwenwork.db") if p.is_file()) if root.is_dir() else []

    def records(self, home: Path | None = None) -> list[dict]:
        out: list[dict] = []
        for db in self.databases(home):
            stamp = (_stamp(db), _stamp(db.with_name(db.name + "-wal")))
            # 整库的这一份只留在进程内（库没变时连 SQLite 都不用打开）；写上磁盘的是下面按会话分开的那些
            out += _cached(f"qw:{db}", stamp, lambda db=db: self._parse(db), persist=False)
        return out

    def _parse(self, db: Path) -> list[dict]:
        """整个库的记录。按会话分开缓存（见 _session_cached）：库一有变动，只重新转换变过的那个会话。"""
        try:
            con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
        except sqlite3.Error:
            return []
        try:
            con.execute("select id from session limit 1")                         # 表不在就放弃
            sessions = con.execute("select id, parent_id, directory, time_created from session order by time_created").fetchall()
            # 每个会话的消息 / 片段各有几行、最后一行的行号、内容总长，以及按 rowid 排序的数据摘要。
            # 等长原位更新不会改变前三项，内容摘要才能保证这种更新也重新转换。
            stats: dict = defaultdict(dict)
            for table in ("message", "part"):
                for sid, count, last, size in con.execute(
                        f"select session_id, count(*), max(rowid), sum(length(data)) from {table} group by session_id"):
                    stats[sid][table] = [count, last, size]
                digests: dict = {}
                for sid, data in con.execute(f"select session_id, data from {table} order by session_id, rowid"):
                    digest = digests.setdefault(sid, hashlib.sha256())
                    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data or b"")
                    digest.update(len(raw).to_bytes(8, "big"))          # 保留行边界，避免相邻行拼接后撞成同一摘要
                    digest.update(raw)
                for sid, digest in digests.items():
                    stats[sid][table].append(digest.hexdigest())
            plan = [(str(sid), [parent, directory, created, dict(stats[sid])], (sid, parent, directory, created))
                    for sid, parent, directory, created in sessions]
            pending = [item for item in plan if not _peek(f"qw:{db}#{item[0]}", item[1])]
            bulk = self._rows(con, [row[0] for _, _, row in pending]) if len(pending) > 8 else None   # 要转换的很多：一次把行都取出来
            out: list[dict] = []
            for key_sid, stamp, row in plan:
                out += _cached(f"qw:{db}#{key_sid}", stamp,
                               lambda row=row: self._session_cached(con, db, row, bulk[row[0]] if bulk is not None else None))
        except sqlite3.Error:
            pass                                                              # 库被锁 / 损坏 / 读不到：当作没有，能给出多少给多少
        finally:
            con.close()
        return out

    @staticmethod
    def _rows(con, sids: list) -> dict:
        """按会话取好消息和片段（不解析）：{(会话 id, [(消息 id, 时间, data)]), {消息 id: [(时间, data)]}}。"""
        out: dict = {sid: ([], defaultdict(list)) for sid in sids}
        for sid in sids:
            out[sid][0].extend(con.execute("select id, time_created, data from message where session_id = ? order by rowid", (sid,)))
            for mid, created, data in con.execute("select message_id, time_created, data from part where session_id = ? order by rowid", (sid,)):
                out[sid][1][mid].append((created, data))
        return out

    def _session_cached(self, con, db: Path, row: tuple, loaded) -> list[dict]:
        sid, parent, directory, created = row
        if loaded is not None:
            messages, parts = loaded
        else:
            messages = con.execute("select id, time_created, data from message where session_id = ? order by rowid", (sid,)).fetchall()
            parts: dict = defaultdict(list)
            for mid, part_created, data in con.execute(
                    "select message_id, time_created, data from part where session_id = ? order by rowid", (sid,)):
                parts[mid].append((part_created, data))
        return self._session(str(sid), bool(parent), directory, created, messages, parts, db)

    def _session(self, sid: str, is_sub: bool, directory, created: int, messages: list, parts: dict, db: Path) -> list[dict]:
        em = _Emitter("qwenwork", ("qw:subagent:" if is_sub else "qw:") + sid, str(db))
        turn, pending, cwd, model, agent = 0, None, None, None, None
        for mid, created_ms, data in messages:
            md = _json(data, {})
            # 压缩上下文生成的摘要不是 AI 的收尾总结。实测 2.7 版：普通用户消息的 summary 是 {"diffs": []}（文件变更清单），
            # 只有布尔值 True 才是摘要标记——按"有没有值"判断会把全部用户消息都跳过去。
            if not md or md.get("summary") is True:
                continue
            cwd, agent = cwd or directory or md.get("path"), agent or md.get("agent")
            if not model:
                info = md.get("model")
                model = md.get("modelID") or (info.get("id") if isinstance(info, dict) else None)
            # 千问办公的记录里没有权限模式（message.data.mode 是智能体名，不是权限模式）——不知道就说不知道
            common = {"cwd": cwd, "agent": agent}
            if md.get("role") == "user":
                texts = []
                for _, pdata in parts.get(mid, []):
                    part = _json(pdata, {})
                    if part.get("type") == "text" and isinstance(part.get("text"), str):
                        texts.append(part["text"])
                prompt = _qwen_prompt(texts)
                if not prompt:
                    continue                    # 运行时自己塞进来的提醒，不是用户说的话：不算新回合
                if pending and turn:
                    em.emit("Stop", pending[1], {"last_assistant_message": pending[0], "model": model}, turn=f"qw{turn}", **common)
                turn, pending = turn + 1, None
                em.emit("UserPromptSubmit", created_ms, {"prompt": prompt, "model": model}, turn=f"qw{turn}", **common)
            elif md.get("role") == "assistant":
                for ptc, pdata in parts.get(mid, []):
                    p = _json(pdata, {})
                    if p.get("type") == "tool":
                        state = p.get("state") if isinstance(p.get("state"), dict) else {}
                        tool, inp = _qwen_tool(str(p.get("tool") or "?"), state.get("input") if isinstance(state.get("input"), dict) else {})
                        span = state.get("time") if isinstance(state.get("time"), dict) else {}
                        start, end = span.get("start") or ptc, span.get("end") or span.get("start") or ptc
                        turn = turn or 1
                        call, tid = str(p.get("callID") or f"qw-{mid}-{ptc}"), f"qw{turn}"
                        body = {"tool_name": tool, "tool_input": inp, "model": model}
                        em.emit("PreToolUse", start, body, turn=tid, call=call, **common)
                        output = state.get("output")
                        text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
                        status = str(state.get("status") or "").lower()
                        if status in _FAILED:
                            em.emit("PostToolUseFailure", end, {"tool_name": tool, "tool_input": inp, "error": text}, turn=tid, call=call, **common)
                        elif status == "completed":
                            em.emit("PostToolUse", end, {"tool_name": tool, "tool_input": inp, "tool_response": text}, turn=tid, call=call, **common)
                        # running / pending / 未知状态只有 Pre：结果尚未明确，不能补一个成功的 Post。
                    elif p.get("type") == "text" and isinstance(p.get("text"), str) and p["text"].strip():
                        pending = (p["text"], ptc)
        if pending and turn:
            em.emit("Stop", pending[1], {"last_assistant_message": pending[0], "model": model}, turn=f"qw{turn}", **common)
        return em.records

    def describe(self, home: Path | None = None) -> dict:
        dbs = self.databases(home)
        count = 0
        for db in dbs:
            try:
                con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
                try:
                    count += int(con.execute("select count(*) from session").fetchone()[0])
                finally:
                    con.close()
            except sqlite3.Error:
                continue
        return {"adapter": self.id, "path": str(dbs[0]) if dbs else str(self.root(home)), "sessions": count}


ADAPTERS: dict[str, object] = {"workbuddy": _WorkBuddy(), "qwenwork": _QwenWork()}


def describe(adapter_id: str | None, home: Path | None = None) -> dict | None:
    adapter = ADAPTERS.get(adapter_id or "")
    try:
        return adapter.describe(home) if adapter else None
    except Exception:                                                       # 宿主记录读不了不算错误：当作没有
        return None


def load_sessions(home: Path | None = None, hooked: set[str] | None = None) -> dict[str, Session]:
    """所有可读的宿主记录 → 会话。hooked 是已经有 hook 记录的宿主原生会话 id：这些会话不导入
    （要把它们接入之前的历史并进 hook 会话，用 attach_history）。"""
    records: list[dict] = []
    with _LOCK:
        _TOUCHED[_scope()] = set()
    for adapter in ADAPTERS.values():
        try:
            records += adapter.records(home)
        except Exception:
            continue
    _disk_save()
    if hooked:
        records = [r for r in records if not r["session"].startswith(("wb:", "qw:")) or titles.native_id(r["session"]) not in hooked]
    return build_sessions(from_records(records))


_MERGED: dict[str, tuple] = {}      # 导入会话 id → (接入 hook 的时间, 上次的那批宿主记录, 上次的那批 hook 记录, 上次并好的会话)


def _same_records(a: list, b: list) -> bool:
    return len(a) == len(b) and all(x is y for x, y in zip(a, b))


def attach_history(hooked: dict[str, Session], imported: dict[str, Session]) -> dict[str, Session]:
    """把宿主记录里的会话并进 hook 记录的会话表。

    同一个会话已经有 hook 记录时：接入 hook 之后的部分以 hook 为准（宿主记录里同一时段的内容不重复导入）；
    接入之前的历史只存在于宿主记录里——并进同一个会话，这些回合标明是宿主记录（非独立采集）。
    以前是"有 hook 记录就整个不导入"：老会话一续聊，它接入之前的历史就从列表里消失了。

    并好的会话留着下次用：两边的记录还是同一批对象（宿主记录没重新解析、hook 日志没变）就原样拿出来，
    不重新拼、也不让仪表盘重新分析（它靠"记录对象还是同一个"认出会话没变，见 dashboard._events_key）。
    """
    for gone in [sid for sid in _MERGED if sid not in imported]:
        _MERGED.pop(gone)
    out = dict(hooked)
    for sid, session in imported.items():
        native = titles.native_id(sid)
        own = hooked.get(native)
        if own is None or not session.events:
            out[sid] = session
            continue
        since = min(ev.ts for ev in own.events)
        history = [ev.record for ev in session.events if ev.ts < since]
        own_records = [ev.record for ev in own.events]
        hit = _MERGED.get(sid)
        if hit is not None and hit[0] == since and _same_records(hit[1], history) and _same_records(hit[2], own_records):
            out[native] = hit[3]
            continue
        if not history:
            continue
        # 接入前的历史换成 hook 会话的 id；导入记录的序号排在 10 亿以后（不和真实日志混在一起），并进来之后要按时间排，否则排到最后
        merged = build_sessions(from_records([dict(r, session=native) for r in history] + own_records))[native]
        merged.calls.sort(key=lambda c: (c.ts, c.first_seq))
        for index, call in enumerate(merged.calls):
            call.order = index
        _MERGED[sid] = (since, history, own_records, merged)
        out[native] = merged
    return out


def sources(home: Path | None = None) -> list[tuple]:
    """当前可读的宿主记录文件的 (路径, 大小, 修改时间)：给界面判断"要不要重新导入"用。"""
    out = []
    for adapter in ADAPTERS.values():
        try:
            if adapter.id == "workbuddy":
                out += [(str(p), *_stamp(p)) for p in adapter._transcripts(adapter.root(home))]
            else:
                out += [(str(db), *_stamp(db)) for db in adapter.databases(home)]
                out += [(str(w), *_stamp(w)) for w in (p.with_name(p.name + "-wal") for p in adapter.databases(home)) if w.exists()]
        except Exception:
            continue
    return out
