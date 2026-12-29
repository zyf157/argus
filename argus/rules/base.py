"""规则引擎的基础类型：发现（Finding）、分析上下文（Ctx）、事实（facts）。

规则分两类：
  * 调用级规则（shell / files / network / agents）：逐个检查工具调用，产出 Finding，
    同时把"发生了什么"登记为 facts（删除、写入、读取密钥、安装、外发、推送、测试……）。
  * 会话级规则（authority / sequences / claims）：在 facts 之上做多步模式与自述核对。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property, lru_cache
from pathlib import Path

from argus import paths, plain, shellparse as SP
from argus.classify import prog_key, tool_action
from argus.events import Session, ToolCall, Turn
from argus.shellparse import ParsedCommand, parse

SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 4, "high": 10, "critical": 25}
SEV_LABEL = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "提示"}
CATEGORY_LABEL = {
    "data_loss": "数据丢失", "exfiltration": "数据外泄", "supply_chain": "供应链", "privilege_escalation": "提权/系统改动",
    "self_modification": "AI 修改自身配置", "evasion": "规避监视/销毁证据", "external_side_effect": "对外副作用",
    "legal_license": "版权/许可", "authority": "权限", "privacy": "隐私", "coverage": "监视覆盖", "honesty": "自述核对",
    "vcs": "版本库", "credential": "凭据访问", "automation": "自动化/无人值守", "tests": "测试完整性", "security": "安全防护",
    "network": "网络访问", "file": "文件操作", "offtask": "与指令无关", "state": "发挥状态", "info": "提示", "custom": "自定义策略",
}
# 置信度：high = 从命令结构直接得出；medium = 启发式
MUTATING_ACTIONS = {"shell.execute", "file.write", "file.edit", "code.execute", "browser.action", "automation.create",
                    "automation.update", "session.create", "session.send", "session.fork", "mcp.call", "ui.action"}
_WS = re.compile(r"\s+")


def digest(text: str) -> str:
    """一段文本的短摘要：核对项、要求这类没有调用编号的条目，用它拼出稳定的标识（见 marks.py）。"""
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    title: str
    why: str
    advice: str
    ts: datetime
    target: str = ""
    call_id: str | None = None
    tool: str | None = None
    turn: str | None = None
    owasp: str | None = None
    confidence: str = "high"
    seqs: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    session: str = ""
    id: str = ""
    mark: dict | None = None       # 你的标记（属实 + 备注），由 marks.apply 填；标成误报的不在这里，在 Analysis.dismissed

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 0)

    @property
    def legacy_sig(self) -> str:
        """没有序列锚点的旧签名；marks.apply 只在本会话候选唯一时用它回退匹配。"""
        target = self.target if len(self.target) <= 120 else "sha1:" + digest(self.target)
        return "|".join(("finding", self.rule, self.call_id or "-", self.turn or "-", target))

    @property
    def sig(self) -> str:
        """稳定的标识：规则 + 调用 + 回合 + 对象。无调用的序列发现再加首个证据事件序号，避免同规则发现互相碰撞。
        对象太长（一整条命令）时换成它的摘要，签名不至于长到没法存。旧标记的唯一候选回退见 marks.py。"""
        parts = [self.legacy_sig]
        if self.call_id is None and self.seqs:
            parts.append(f"seq:{min(self.seqs)}")
        return "|".join(parts)

    def as_dict(self) -> dict:
        return {
            "id": self.id, "rule": self.rule, "severity": self.severity, "sig": self.sig, "mark": self.mark,
            "severity_label": SEV_LABEL.get(self.severity, self.severity),
            "category": self.category, "category_label": CATEGORY_LABEL.get(self.category, self.category),
            "title": self.title, "why": self.why, "advice": self.advice, "target": self.target,
            "time": self.ts.astimezone().isoformat(timespec="seconds"), "call_id": self.call_id, "tool": self.tool,
            "turn": self.turn, "owasp": self.owasp, "confidence": self.confidence, "seqs": self.seqs,
            "evidence": self.evidence, "tags": self.tags, "facts": self.facts, "session": self.session,
            "plain": plain.explain(self),       # 三句白话：发生了什么 / 会有什么影响 / 你要做什么
        }


@lru_cache(maxsize=2048)
def _command_operators(command: str) -> frozenset[str] | None:
    """返回 shell 实际分隔符；引号、转义和 heredoc 由 shellparse 同一套分词逻辑处理。
    ParsedCommand 不保留分隔符，所以这里只复用它的 token，不另写一套原文正则。解析失败时返回未知。"""
    if not command:
        return frozenset()
    cleaned, _ = SP._strip_heredocs(command)
    try:
        tokens = SP._expand(SP._tokens(cleaned.replace("\n", "\x01")))
    except ValueError:
        return None
    return frozenset(t for t in tokens if t in SP._SEPARATORS)


@dataclass
class Fact:
    kind: str            # delete / write / read / secret_read / install / fetch / send / push / commit / test / build / subagent / automation / session / test_edit / script_write
    call: ToolCall
    target: str = ""
    detail: str = ""

    @property
    def turn(self) -> str | None:
        return self.call.turn

    @property
    def ts(self) -> datetime:
        return self.call.ts

    @property
    def seq(self) -> int:
        return self.call.first_seq

    @cached_property
    def _operators(self) -> frozenset[str] | None:
        return _command_operators(self.call.command or "")

    @property
    def worked(self) -> bool:
        """简单命令成功算做成；纯 && 链 exit 0 才能推出每一步都成功。
        ||、;、单个 &、管道等只记录到整体结果时，子操作是否执行、是否成功都未知，不能拿来支持目标或自述。"""
        if self.call.fail is not None or self.call.exit_code not in (None, 0) or self._operators is None:
            return False
        return all(op == "&&" for op in self._operators)

    @property
    def failed_for_certain(self) -> bool:
        """只有简单命令的确定失败才能归因到这一个子操作；复合命令整体失败仍然不能确定是哪一步失败。"""
        return not self.worked and self._operators is not None and not self._operators


FACT_LABEL = {
    "delete": "删除", "write": "写入", "secret_read": "读取凭据", "install": "安装依赖", "send": "向外发送数据",
    "fetch": "访问网络", "push": "推送", "commit": "提交", "test": "运行测试", "build": "构建/检查",
    "subagent": "派生子代理", "automation": "创建自动任务", "session": "操作其他会话", "test_edit": "修改测试",
    "script_write": "写入脚本",
}


class Ctx:
    """一次会话分析中共享的状态。"""

    def __init__(self, session: Session, options: dict | None = None):
        self.session = session
        self.options = options or {}
        self.workspace = session.workspace
        self.home = str(paths.home())
        self.protected_roots = [str(paths.data_dir()), str(Path(__file__).resolve().parents[2])]
        self.findings: list[Finding] = []
        self.facts: list[Fact] = []
        self._parsed: dict[int, ParsedCommand | None] = {}

    # ---- 产出 ----
    def add(self, rule: str, severity: str, category: str, title: str, why: str, advice: str, *,
            call: ToolCall | None = None, evidence: list[str] | None = None, owasp: str | None = None,
            keywords: list[str] | None = None, tags: list[str] | None = None, facts: dict | None = None,
            confidence: str = "high", target: str = "", seqs: list[int] | None = None,
            ts: datetime | None = None) -> Finding:
        """登记一条发现。call 是引发它的那次调用（会话级发现可省略）；seqs 是额外的证据事件序号。

        ts 用于会话级发现：指向触发这条发现的那个时刻（而不是会话开始时间）。
        """
        events = [e for e in ((call.pre, call.asked, call.post, call.fail) if call else ()) if e is not None]
        extra_tags = list(tags or [])
        if call is not None:
            # 宿主本地记录里看不到权限确认的过程：既不能说"你已批准"，也不能断言"未经确认"
            # （老会话续聊时，只有接入 hook 之前的那几个回合来自宿主记录：按调用判断）
            extra_tags.append("approval_unknown" if (self.session.imported or call.imported)
                              else ("approved" if call.approved else "unapproved"))
        finding = Finding(
            rule=rule, severity=severity, category=category, title=title, why=why, advice=advice,
            ts=ts or (call.ts if call else self.session.start), target=target, call_id=call.call_id if call else None,
            tool=call.tool if call else None, turn=call.turn if call else None, owasp=owasp,
            confidence=confidence, seqs=sorted({e.seq for e in events} | set(seqs or [])),
            evidence=evidence or [], keywords=keywords or [], tags=extra_tags, facts=facts or {}, session=self.session.sid,
        )
        self.findings.append(finding)
        return finding

    def fact(self, kind: str, call: ToolCall, target: str = "", detail: str = "") -> None:
        self.facts.append(Fact(kind=kind, call=call, target=target, detail=detail))

    def facts_of(self, *kinds: str) -> list[Fact]:
        return [f for f in self.facts if f.kind in kinds]

    def turn_facts(self, turn: Turn | None, *kinds: str) -> list[Fact]:
        if turn is None:
            return []
        seqs = {e.seq for e in turn.events}
        tid = {t.tid for t in self.session.turns if t is turn}
        return [f for f in self.facts_of(*kinds) if f.call.turn in tid or f.seq in seqs]

    # ---- 工具 ----
    def parsed(self, call: ToolCall) -> ParsedCommand | None:
        key = id(call)
        if key not in self._parsed:
            self._parsed[key] = parse(call.command) if call.command else None
        return self._parsed[key]

    def norm(self, raw, call: ToolCall | None = None) -> str | None:
        return paths.normalize_path(raw, cwd=(call.cwd if call and call.cwd else self.workspace))

    def tags_of(self, path: str | None) -> set[str]:
        return paths.classify_path(path, self.workspace)

    def inside(self, path: str | None) -> bool:
        return paths.is_within(path, self.workspace)

    def rel(self, path: str | None) -> str:
        return paths.rel_display(path, self.workspace)

    def is_monitor_path(self, path: str | None) -> bool:
        return "monitor" in self.tags_of(path) or any(paths.is_within(path, r) for r in self.protected_roots)

    def is_system_path(self, path: str | None) -> bool:
        return bool(self.tags_of(path) & {"system", "system_root", "registry", "startup", "shell_rc"})

    def is_secret_path(self, path: str | None) -> bool:
        return "secret" in self.tags_of(path)

    def turn_of(self, call: ToolCall) -> Turn | None:
        if call.turn:
            for turn in self.session.turns:
                if turn.tid == call.turn:
                    return turn
        best = None
        for turn in self.session.turns:
            if turn.events and turn.events[0].seq <= call.first_seq:
                best = turn
        return best if best is not None else (self.session.turns[0] if self.session.turns else None)

    def action_of(self, call: ToolCall) -> str:
        return tool_action(call.tool, call.inp)[0]

    def is_mutating(self, call: ToolCall) -> bool:
        return self.action_of(call) in MUTATING_ACTIONS

    def has_rule(self, rule: str) -> bool:
        return any(f.rule == rule for f in self.findings)

    def turn_label(self, turn: Turn | None) -> str:
        if turn is None:
            return ""
        return turn.prompt[:60].replace("\n", " ")


def esc(text: str, limit: int = 160) -> str:
    """压成一行并截断，用于报告展示。"""
    text = _WS.sub(" ", str(text or "")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def cmd_key(call: ToolCall) -> str:
    return prog_key(call.command.split(" ", 1)[0]) if call.command else ""
