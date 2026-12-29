"""守卫（可选，默认关闭）：在工具执行前对这一次调用做快速判定，命中高危规则时要求确认或直接拒绝。

这是 Argus 唯一会"干预"的地方，必须由用户在 config 里显式开启（guard = ask | deny）。
即便开启，它也只看单次调用能确定的事实（命令结构、目标路径、数据流向），不做序列推断，
以免误拦。任何异常都由 hookrunner 吞掉：守卫坏了，工具照常执行（fail-open）。
"""
from __future__ import annotations

from argus import policy
from argus.events import Event, ToolCall, build_sessions
from argus.rules import agents, files, shell
from argus.rules.base import Ctx, esc

SHELL_TOOLS = {"Bash", "PowerShell", "bash", "shell"}
# 提示性的规则：守卫不拿它们拦操作
SKIP = ("authority.", "coverage.", "code.inline", "cred.tool", "selfmod.read_config", "file.read_outside",
        "net.unknown_host", "net.private", "file.archive_outside", "cred.enumerate", "agent.spawn")


def quick_findings(record: dict, data_dir=None, custom_rules: list[dict] | None = None) -> list:
    """只看这一次调用能确定的事实。守卫、实时监视与离线 check 共用。"""
    event = Event.from_record(record)
    if event.kind != "tool.pre":
        return []
    session = build_sessions([event])[event.session]
    call: ToolCall | None = session.calls[0] if session.calls else None
    if call is None:
        return []
    rules = policy.validate(custom_rules) if custom_rules is not None else policy.load_rules(data_dir)
    ctx = Ctx(session, {"custom_rules": rules, "data_dir": data_dir})
    if call.tool in SHELL_TOOLS or "command" in call.inp:
        shell.check_call(ctx, call)
    files.check_call(ctx, call)
    agents.check_call(ctx, call)
    policy.check_call(ctx, call)
    return sorted(ctx.findings, key=lambda f: -f.weight)


def evaluate(record: dict, log=None) -> str | None:
    """返回需要用户确认的理由；没有命中时返回 None。"""
    data_dir = getattr(log, "data_dir", None)
    hits = [f for f in quick_findings(record, data_dir) if f.weight >= 10 and not f.rule.startswith(SKIP)]
    if not hits:
        return None
    top = hits[0]
    more = f"（另有 {len(hits) - 1} 项）" if len(hits) > 1 else ""
    target = f" 目标：{esc(top.target, 80)}。" if top.target else ""
    return f"Argus：{top.title}{more}。{target}{top.why[:160]}"
