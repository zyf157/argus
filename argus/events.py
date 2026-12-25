"""事件模型：把日志记录整理成可分析的对象。

    记录 ──► Event ──► ToolCall（pre / 权限请求 / post / fail 合并成一次调用）
                        ──► Turn（一次用户指令到 AI 收尾）
                        ──► Session（主会话或子代理会话）
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property

from argus.redact import untruncate

KIND = {
    "SessionStart": "session.start",
    "UserPromptSubmit": "prompt",
    "PreToolUse": "tool.pre",
    "PermissionRequest": "permission.request",
    "PostToolUse": "tool.post",
    "PostToolUseFailure": "tool.fail",
    "Stop": "turn.end",
    "log.recovered": "log.recovered",   # 日志自身的恢复记录（见 store.py），不是宿主事件
}

_EXIT_KEY = re.compile(r"^(?:exitCode|exit_code|exitcode|returncode|return_code)$", re.I)
_EXIT_TEXT = (
    re.compile(r"Exit code:\s*(-?\d+)", re.I),
    re.compile(r"exited with code\s*(-?\d+)", re.I),
    re.compile(r"exit code[:\s]+(-?\d+)", re.I),
)


def parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    # 不带时区的时间戳（旧版本写入的）按本机本地时间理解
    return dt if dt.tzinfo else dt.astimezone()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Event:
    seq: int
    ts: datetime
    kind: str
    session: str
    data: dict = field(default_factory=dict)
    turn: str | None = None
    tool_call: str | None = None
    cwd: str | None = None
    mode: str | None = None
    agent: str | None = None
    harness: str = "unknown"
    raw_event: str = ""
    record: dict = field(default_factory=dict)

    @classmethod
    def from_record(cls, rec: dict) -> "Event":
        raw_event = str(rec.get("event", ""))
        session = str(rec.get("session") or "unknown")
        return cls(
            seq=int(rec.get("seq", 0) or 0),
            ts=parse_ts(rec.get("ts")) or now_utc(),
            kind=KIND.get(raw_event, "other"),
            session=session,
            data=rec.get("data") if isinstance(rec.get("data"), dict) else {},
            turn=rec.get("turn") or None,
            tool_call=rec.get("tool_call") or None,
            cwd=rec.get("cwd") or None,
            mode=rec.get("mode") or None,
            agent=rec.get("agent") or None,
            harness=str(rec.get("harness", "unknown")),
            raw_event=raw_event,
            record=rec,
            imported=rec.get("src") == "hostlog",
        )

    imported: bool = False       # 来自宿主自己的本地会话记录（hostlog），不是 hook 独立采集的

    @property
    def tool(self) -> str | None:
        name = self.data.get("tool_name")
        return str(name) if name else None

    @property
    def tool_input(self) -> dict:
        value = self.data.get("tool_input")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                value = {"_raw": value}
        return value if isinstance(value, dict) else {}

    @property
    def local_time(self) -> str:
        return self.ts.astimezone().strftime("%H:%M:%S")

    @property
    def local_ts(self) -> str:
        return self.ts.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def find_exit_code(value, depth: int = 0) -> int | None:
    """从工具返回值里找退出码：先找结构化字段，再在文本里找 "Exit code: N"。"""
    if depth > 6:
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and _EXIT_KEY.match(k) and isinstance(v, int) and not isinstance(v, bool):
                return v
        for v in value.values():
            found = find_exit_code(v, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for v in value:
            found = find_exit_code(v, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, str):
        for pat in _EXIT_TEXT:
            m = pat.search(value)
            if m:
                return int(m.group(1))
    return None


@dataclass
class ToolCall:
    call_id: str
    tool: str
    inp: dict
    session: str
    first_seq: int
    pre: Event | None = None
    asked: Event | None = None
    post: Event | None = None
    fail: Event | None = None
    turn: str | None = None
    cwd: str | None = None
    mode: str | None = None
    agent: str | None = None
    risk_level: str | None = None
    side_effect_scope: str | None = None
    reason: str | None = None
    order: int = 0

    @property
    def start(self) -> Event:
        return self.pre or self.asked or self.post or self.fail  # type: ignore[return-value]

    @property
    def ts(self) -> datetime:
        return self.start.ts

    @property
    def executed(self) -> bool:
        return self.post is not None

    @property
    def outcome(self) -> str:
        if self.post is not None:
            return "ok"
        if self.fail is not None:
            return "failed"
        return "not_executed"

    @property
    def approved(self) -> bool:
        """弹过确认框并且真的执行了 = 用户点头。"""
        return self.asked is not None and self.post is not None

    # 下面三项只依赖 pre / post / fail / inp，而这些在归组（_build_calls）之后就不再变：算一次就记住
    @cached_property
    def response(self) -> str:
        parts: list[str] = []
        for ev in (self.post, self.fail):
            if ev is None:
                continue
            for key in ("tool_result_preview", "tool_response", "tool_result", "error"):
                if key in ev.data:
                    parts.append(untruncate(ev.data[key]))
        return "\n".join(parts)

    @cached_property
    def exit_code(self) -> int | None:
        if self.post is None and self.fail is None:
            return None
        for ev in (self.post, self.fail):
            if ev is not None and any(k in ev.data for k in ("tool_response", "tool_result", "tool_result_preview")):
                code = find_exit_code({k: ev.data[k] for k in ("tool_response", "tool_result", "tool_result_preview") if k in ev.data})
                if code is not None:
                    return code
        return None

    @cached_property
    def command(self) -> str:
        if self.tool not in ("Bash", "PowerShell", "bash", "shell"):
            return ""
        cmd = self.inp.get("command")
        return untruncate(cmd) if cmd else ""

    @property
    def duration_ms(self) -> int | None:
        if self.pre is None or self.post is None:
            return None
        return int((self.post.ts - self.pre.ts).total_seconds() * 1000)

    @property
    def imported(self) -> bool:
        """这次调用是宿主自己记在它的本地会话记录里的（非独立采集）：看不到权限确认的过程。"""
        return any(ev is not None and ev.imported for ev in (self.pre, self.asked, self.post, self.fail))


@dataclass
class Turn:
    tid: str
    prompt: str = ""
    prompt_event: Event | None = None
    events: list[Event] = field(default_factory=list)
    end: Event | None = None

    @cached_property
    def imported(self) -> bool:
        """这一回合的事实全部来自宿主自己的本地会话记录（非独立采集）。"""
        return bool(self.events) and all(ev.imported for ev in self.events)

    @property
    def summary(self) -> str:
        if self.end is None:
            return ""
        return untruncate(self.end.data.get("last_assistant_message") or self.end.data.get("responseText") or "")

    @property
    def tool_call_count_reported(self) -> int | None:
        if self.end is None:
            return None
        for key in ("toolCallCount", "tool_call_count"):
            value = self.end.data.get(key)
            if isinstance(value, int):
                return value
        return None


@dataclass
class Session:
    sid: str
    events: list[Event] = field(default_factory=list)
    calls: list[ToolCall] = field(default_factory=list)
    turns: list[Turn] = field(default_factory=list)
    title: str = ""                 # 这个会话在智能体界面里的名称；智能体没有命名时是首条指令（见 titles.py）
    title_source: str = ""          # 名称的出处：宿主 id，或 "prompt"（取自首条指令）
    requests: list = field(default_factory=list)    # 宿主自己记下的模型请求（模型、档位、上下文长度、限流；见 usage.py）。
    #                                               不是 hook 采的（非独立采集）；只有记这种数据的宿主才有，按时间排好

    @property
    def start(self) -> datetime:
        return self.events[0].ts if self.events else now_utc()

    @property
    def end(self) -> datetime:
        return self.events[-1].ts if self.events else self.start

    @property
    def duration_s(self) -> float:
        return (self.end - self.start).total_seconds()

    # 归组（build_sessions / 接入历史）之后 events、calls、turns 不再变，下面这些"整个会话的属性"只算一次。
    # 返回列表的几项：调用方不要修改拿到的列表。
    def content_turns(self) -> list["Turn"]:
        """真正有内容的回合（不含只有 SessionStart 的那一"段"）。"""
        return self._content

    @cached_property
    def _content(self) -> list["Turn"]:
        used = {c.turn for c in self.calls}
        return [t for t in self.turns if t.prompt_event or t.end or t.tid in used]

    @property
    def turn_count(self) -> int:
        return len(self._content)

    @property
    def history_turns(self) -> int:
        """来自宿主本地记录的回合数。整个会话都是导入的时就是回合总数；只有前面一部分是导入的
        （接入 hook 之前的历史，之后由 hook 接着记）时，这就是"接入之前的历史"有多少回合。"""
        return sum(1 for t in self._content if t.imported)

    @cached_property
    def workspace(self) -> str | None:
        cwds = [ev.cwd for ev in self.events if ev.cwd]
        return Counter(cwds).most_common(1)[0][0] if cwds else None

    @cached_property
    def modes(self) -> list[str]:
        seen: list[str] = []
        for ev in self.events:
            if ev.mode and ev.mode not in seen:
                seen.append(ev.mode)
        return seen

    @cached_property
    def last_mode(self) -> str | None:
        for ev in reversed(self.events):
            if ev.mode:
                return ev.mode
        return None

    @property
    def is_subagent(self) -> bool:
        return "subagent" in self.sid.lower()

    @cached_property
    def imported(self) -> bool:
        """这个会话是从宿主的本地会话记录导入的（非独立采集），还是 hook 独立采集的。"""
        return bool(self.events) and all(e.imported for e in self.events)

    @cached_property
    def harness(self) -> str:
        """会话来自哪个宿主（取最常见的一个）。"""
        names = [e.harness for e in self.events if e.harness and e.harness != "unknown"]
        return Counter(names).most_common(1)[0][0] if names else "unknown"

    @cached_property
    def agent_types(self) -> list[str]:
        return sorted({ev.agent for ev in self.events if ev.agent})

    @cached_property
    def models(self) -> list[str]:
        found: list[str] = []
        for ev in self.events:
            model = ev.data.get("model")
            if isinstance(model, str) and model and model not in found:
                found.append(model)
        return found

    @cached_property
    def skills_loaded(self) -> list[str]:
        found: list[str] = []
        for call in self.calls:
            if call.tool == "Skill":
                name = call.inp.get("skill")
                if name and name not in found:
                    found.append(str(name))
        return found

    @cached_property
    def mcp_servers(self) -> list[str]:
        found: list[str] = []
        for call in self.calls:
            if call.tool.startswith("mcp__"):
                parts = call.tool.split("__")
                if len(parts) >= 2 and parts[1] not in found:
                    found.append(parts[1])
        return found

    def turn_of(self, event: Event) -> Turn | None:
        for turn in self.turns:
            if turn.tid == (event.turn or "") or event in turn.events:
                return turn
        return None


def from_records(records: list[dict]) -> list[Event]:
    """日志记录 → 事件列表。跳过日志自身的维护记录（崩溃后的 log.recovered）。"""
    out: list[Event] = []
    for rec in records:
        if isinstance(rec, dict) and rec.get("event") == "log.recovered":
            continue
        out.append(Event.from_record(rec))
    return out


def build_sessions(events: list[Event]) -> dict[str, Session]:
    """把事件按会话、回合、工具调用归组。"""
    sessions: dict[str, Session] = {}
    for ev in events:
        sessions.setdefault(ev.session, Session(sid=ev.session)).events.append(ev)

    for session in sessions.values():
        _build_calls(session)
        _build_turns(session)
    return sessions


def _build_calls(session: Session) -> None:
    calls: dict[str, ToolCall] = {}
    for ev in session.events:
        if ev.kind not in ("tool.pre", "tool.post", "tool.fail", "permission.request"):
            continue
        call_id = ev.tool_call or f"noid-{ev.seq}"
        call = calls.get(call_id)
        if call is None:
            tool = ev.tool or "?"
            call = ToolCall(call_id=call_id, tool=tool, inp=ev.tool_input, session=session.sid,
                            first_seq=ev.seq, turn=ev.turn, cwd=ev.cwd, mode=ev.mode, agent=ev.agent)
            calls[call_id] = call
        if ev.kind == "tool.pre":
            if call.pre is None:
                call.pre = ev
                call.inp = ev.tool_input or call.inp
                call.tool = ev.tool or call.tool
                call.turn, call.cwd, call.mode, call.agent = ev.turn or call.turn, ev.cwd or call.cwd, ev.mode or call.mode, ev.agent or call.agent
        elif ev.kind == "permission.request":
            if call.asked is None:
                call.asked = ev
            call.reason = ev.data.get("reason") or call.reason
        elif ev.kind == "tool.post":
            if call.post is None:
                call.post = ev
        elif ev.kind == "tool.fail":
            if call.fail is None:
                call.fail = ev
                call.reason = ev.data.get("error") or call.reason
        if ev.data.get("riskLevel") or ev.data.get("risk_level"):
            call.risk_level = ev.data.get("riskLevel") or ev.data.get("risk_level")
        if ev.data.get("sideEffectScope") or ev.data.get("side_effect_scope"):
            call.side_effect_scope = ev.data.get("sideEffectScope") or ev.data.get("side_effect_scope")
    session.calls = sorted(calls.values(), key=lambda c: c.first_seq)
    for index, call in enumerate(session.calls):
        call.order = index


def _build_turns(session: Session) -> None:
    """优先用宿主给的 turnId 归组。宿主没给回合号时（WorkBuddy 的 hook 记录就是这样）：一条新的用户指令开一个新回合，
    其余事件归入最近一个回合。"""
    turns: dict[str, Turn] = {}
    order: list[Turn] = []
    current: Turn | None = None

    def ensure(tid: str) -> Turn:
        turn = turns.get(tid)
        if turn is None:
            turn = Turn(tid=tid)
            turns[tid] = turn
            order.append(turn)
        return turn

    for ev in session.events:
        # 归入最近一个回合的条件：宿主给了回合号；或者它既不是一条新的用户指令，和上一条事件的来源也相同
        # （接入 hook 之前的历史来自宿主记录，之后的是 hook 记的：两种来源不混在一个回合里）
        if ev.turn:
            turn = ensure(ev.turn)
        elif current is not None and current.events[-1].imported == ev.imported \
                and not (ev.kind == "prompt" and current.prompt_event is not None):
            turn = current
        else:
            # 上一条指令已经有自己的回合了：这是新的一轮对话，不能并进去
            # （以前全部挤在第 1 个回合里，后面的指令只是把回合的指令文本覆盖掉——界面上看不到新的对话）
            turn = ensure(f"seq-{ev.seq}")
        current = turn
        if ev.kind == "prompt":
            turn.prompt = untruncate(ev.data.get("prompt"))
            turn.prompt_event = ev
        elif ev.kind == "turn.end":
            turn.end = ev  # 同一回合可能多次 Stop（被要求继续），最后一次才是最终总结
        turn.events.append(ev)
    session.turns = order
    # 没有回合号的调用，归到它所在事件所属的回合：回合级发现、"本回合调用数"、回合结束提醒都按 call.turn 找
    owner = {id(ev): turn.tid for turn in order for ev in turn.events}
    for call in session.calls:
        if call.turn:
            continue
        for ev in (call.pre, call.asked, call.post, call.fail):
            if ev is not None and id(ev) in owner:
                call.turn = owner[id(ev)]
                break


def load_events(log_dir) -> list[Event]:
    from argus.store import AuditLog

    return from_records(AuditLog(log_dir).read_all())
