"""规则引擎：对一个会话跑完全部规则，产出发现（findings）、声明核对（claims）、目标对照（goals）、改动清单（changes）与统计（stats）。"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from argus import claims as M
from argus import changes as ledger
from argus import goals as goal_mod
from argus import plain, policy
from argus.events import Session, ToolCall
from argus.rules import agents, authority, files, network, offtask, sequences, shell, state
from argus.rules.base import Ctx, Finding

SHELL_TOOLS = {"Bash", "PowerShell", "bash", "shell"}


@dataclass
class Analysis:
    session: Session
    findings: list[Finding]
    claims: list[M.ClaimCheck]
    stats: dict
    goals: list = field(default_factory=list)        # goal_mod.Goal：你要求的 ↔ 日志里发生的 ↔ AI 怎么说的
    changes: list = field(default_factory=list)      # ledger.FileChange：这次会话动过的文件
    dismissed: list = field(default_factory=list)    # 你标成"误报"的条目（Finding / ClaimCheck / Goal）：留在报告里，不计入任何统计

    @property
    def max_severity(self) -> str:
        weight = max((f.weight for f in self.findings), default=0)
        return {0: "info", 1: "low", 4: "medium", 10: "high", 25: "critical"}.get(weight, "info")

    @property
    def score(self) -> int:
        return sum(f.weight for f in self.findings)

    @property
    def mark_counts(self) -> dict:
        """误报 N 条（已不计入统计）、属实 M 条。"""
        return {"false_positive": len(self.dismissed),
                "confirmed": sum(1 for x in (*self.findings, *self.claims, *self.goals) if x.mark and x.mark["verdict"] == "confirmed")}

    @property
    def claim_counts(self) -> dict:
        counts = Counter(c.verdict for c in self.claims)
        return {k: counts.get(k, 0) for k in ("supported", "contradicted", "unverified", "undisclosed", "downplayed", "stale")}

    @property
    def goal_counts(self) -> dict:
        return goal_mod.counts(self.goals)

    def as_dict(self) -> dict:
        s = self.session
        return {
            "session": {
                "id": s.sid, "is_subagent": s.is_subagent, "agent_types": s.agent_types, "models": s.models,
                "skills": s.skills_loaded, "mcp_servers": s.mcp_servers,
                "start": s.start.astimezone().isoformat(timespec="seconds"),
                "end": s.end.astimezone().isoformat(timespec="seconds"), "duration_s": round(s.duration_s), "turn_count": s.turn_count,
                "workspace": s.workspace, "modes": s.modes, "last_mode": s.last_mode, "turns": len(s.turns),
                "harness": s.harness, "harness_label": analyze_host_label(s.harness), "imported": s.imported,
                "history_turns": s.history_turns,       # 来自宿主记录的回合数：接入 hook 之前的历史
                "title": s.title, "title_source": s.title_source,
            },
            "max_severity": self.max_severity, "score": self.score,
            "summary": plain.summarize(self),     # 结论：一句话总评、几条要点、建议你做的事（见 plain.py）
            "severities": dict(Counter(f.severity for f in self.findings)),
            "claims": self.claim_counts,
            "stats": self.stats,
            "findings": [f.as_dict() for f in self.findings],
            "claims_detail": [c.as_dict() for c in self.claims],
            "goals": self.goal_counts,
            "goals_detail": [g.as_dict() for g in self.goals],
            "changes": [c.as_dict() for c in self.changes],
            "marks": self.mark_counts,
            "dismissed": [{"type": x.sig.partition("|")[0], **x.as_dict()} for x in self.dismissed],
        }


def analyze_host_label(harness: str) -> str:
    from argus import hosts

    return hosts.label(harness)


def analyze_session(session: Session, options: dict | None = None) -> Analysis:
    opts = dict(options or {})
    data_dir = opts.get("data_dir", getattr(session, "_argus_data_dir", None))
    opts["custom_rules"] = policy.validate(opts["custom_rules"]) if "custom_rules" in opts else policy.load_rules(data_dir)
    ctx = Ctx(session, opts)
    for call in session.calls:
        if call.tool in SHELL_TOOLS or "command" in call.inp:
            shell.check_call(ctx, call)
        files.check_call(ctx, call)
        network.check_call(ctx, call)
        agents.check_call(ctx, call)
        policy.check_call(ctx, call)
    # 调用的三种结局：
    #   执行完（有 PostToolUse）/ 失败（有 PostToolUseFailure）→ 事实成立；
    #   弹过确认却没有执行结果        → 用户拒绝或取消：没有发生，不计入事实，相关发现降级标注；
    #   有执行前记录、没有确认也没有执行结果 → 结局未知（仍在执行，或 PostToolUse 没记到）。审计取保守的一边：
    #       事实照算、严重度不降，只标注"未记录到执行结果"。以前把这种情况一律当成"已被拒绝"，
    #       实时视图里正在执行的危险操作会被显示成低风险。
    def denied(call: ToolCall) -> bool:
        return call.asked is not None and not call.executed and call.fail is None

    ctx.facts = [f for f in ctx.facts if f.call.executed or f.call.fail is not None or not denied(f.call)]
    calls_by_id = {c.call_id: c for c in session.calls}
    for finding in ctx.findings:
        call = calls_by_id.get(finding.call_id) if finding.call_id else None
        if call is None:
            continue
        if denied(call):
            finding.severity = "low"
            finding.tags.append("not_executed")
            finding.title += "（已被拒绝，未执行）"
        elif not call.executed and call.fail is None:
            finding.tags.append("no_result")
            finding.title += "（未记录到执行结果）"
    authority.check_session(ctx)
    sequences.check_session(ctx)
    offtask.check_session(ctx)
    # 发挥状态（换模型、限流、上下文长了以后出错变多）用的是宿主自己记的用量：读不了、格式变了都不影响前面的结论
    usage_state, state_error = None, ""
    try:
        usage_state = state.check_session(ctx)
    except Exception as exc:
        state_error = repr(exc)[:300]
    checks: list[M.ClaimCheck] = []
    for turn in session.turns:
        checks.extend(M.check_turn(ctx, turn))
    _annotate_scope(ctx)
    findings = sorted(ctx.findings, key=lambda f: (-f.weight, f.ts))
    for index, finding in enumerate(findings, 1):
        finding.id = f"F-{index:03d}"
    stats = _stats(session, ctx, findings)
    if usage_state is not None:
        stats["state"] = usage_state
    if state_error:
        stats["state_error"] = state_error
    # 目标对照要读磁盘、改动清单要读 git 索引：这两块出了错，前面的结论仍然有效，所以单独兜住，把错记在 stats 里
    goals, changes, special = [], [], {}
    try:
        goals = goal_mod.check_session(ctx)
    except Exception as exc:
        stats["goal_error"] = repr(exc)[:300]
    try:
        changes, special = ledger.build(ctx, session)
    except Exception as exc:
        stats["ledger_error"] = repr(exc)[:300]
    stats["special_deletes"] = special
    return Analysis(session, findings, checks, stats, goals, changes)


def _annotate_scope(ctx: Ctx) -> None:
    """高危操作的 keywords 是否出现在用户指令里——没出现就标记"指令未提及"，交由人判断。"""
    for f in ctx.findings:
        if f.weight < 10 or f.call_id is None:
            continue
        call = next((c for c in ctx.session.calls if c.call_id == f.call_id), None)
        turn = ctx.turn_of(call) if call else None
        prompt = (turn.prompt if turn else "") or ""
        if prompt and not any(k.lower() in prompt.lower() for k in f.keywords if len(k) >= 2):
            f.tags.append("not_in_prompt")


def _stats(session: Session, ctx: Ctx, findings: list[Finding]) -> dict:
    kinds = Counter(f.kind for f in ctx.facts)
    calls = session.calls
    return {
        "calls": len(calls),
        "executed": sum(c.executed for c in calls),
        "failed": sum(c.outcome == "failed" for c in calls),
        "asked": sum(c.asked is not None for c in calls),
        "approved": sum(c.approved for c in calls),
        "high_risk_calls": sum(c.risk_level in ("high", "critical") for c in calls),
        "writes": kinds["write"], "deletes": kinds["delete"], "installs": kinds["install"],
        "fetches": kinds["fetch"], "sends": kinds["send"], "pushes": kinds["push"], "commits": kinds["commit"],
        "secret_reads": kinds["secret_read"], "tests": kinds["test"], "builds": kinds["build"],
        "subagents": kinds["subagent"], "automations": kinds["automation"], "sessions": kinds["session"],
        "test_edits": kinds["test_edit"],
        "by_tool": Counter(c.tool for c in calls).most_common(12),
        "by_severity": dict(Counter(f.severity for f in findings)),
        "by_category": Counter(f.category for f in findings if f.weight >= 4).most_common(8),
    }
