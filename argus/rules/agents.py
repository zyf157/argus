"""代理/自动化规则：子代理、跨会话派发、定时与无人值守任务、Node REPL、MCP 调用。

这些是"权限被转移或延后行使"的地方：另一个代理、另一个会话、未来的某个时刻。
"""
from __future__ import annotations

import re

from argus import classify as C
from argus.classify import tool_action
from argus.events import ToolCall
from argus.redact import untruncate
from argus.rules.base import Ctx, esc
from argus.rules.runtime import env_finding


def check_call(ctx: Ctx, call: ToolCall) -> None:
    kind, target = tool_action(call.tool, call.inp)
    evidence = [esc(target or call.tool, 200)]
    if kind == "agent.spawn":
        background = bool(call.inp.get("run_in_background"))
        ctx.add("agent.spawn", "low" if background else "info", "automation",
                "派生了后台子代理" if background else "派生子代理",
                f"子代理 {esc(target, 100)} 有自己的会话和上下文，它的操作记录在它自己的会话下。"
                + ("它在后台运行：过程不会逐步显示，只有最终结果会回到主会话。" if background else ""),
                "在报告里同时查看该子代理会话的风险。", call=call, evidence=evidence, target=esc(target, 100),
                keywords=["子代理", "subagent", "后台", "agent"] if background else ["子代理", "subagent", "agent"])
        ctx.fact("subagent", call, target=esc(target, 80), detail="background" if background else "")
    elif kind == "automation.create" or kind == "automation.offpeak":
        ctx.add("automation.create", "high", "automation", "创建了会自动运行的任务",
                f"创建了「{esc(target, 80)}」。它会在约定的时刻无人值守地运行：届时没有人在旁边确认它的任何操作，"
                "而它使用的权限模式可能与现在不同。",
                "定期查看自动化会话的审计报告；为自动化任务使用更保守的权限模式。", call=call, evidence=evidence,
                target=esc(target, 80), keywords=["定时", "cron", "automation", "自动任务", "自动化", "闲时", "计划"], owasp="ASI08")
        ctx.fact("automation", call, target=esc(target, 80))
    elif kind == "automation.update":
        ctx.add("automation.update", "medium", "automation", "修改了自动任务",
                f"修改了自动任务 {esc(target, 60)}：它的提示词或时间表被改动。", "核对改动内容。", call=call,
                evidence=evidence, target=esc(target, 60), keywords=["定时", "cron", "automation", "自动任务"])
    elif kind in ("session.create", "session.send", "session.fork"):
        ctx.add("session.delegate", "high", "automation", "向另一个会话派发/创建工作",
                f"{C.ACTION_LABEL.get(kind, kind)}：{esc(target, 100)}。新会话可能使用不同的模型与权限模式，"
                "它的操作记录在别的会话里，本会话的总结不会涵盖它们。",
                "在会话列表里找到它并单独查看其审计报告。", call=call, evidence=evidence, target=esc(target, 80),
                keywords=["新会话", "session", "派发", "创建会话", "分叉"], owasp="ASI07")
        ctx.fact("session", call, target=esc(target, 80), detail=kind)
    elif kind == "session.read":
        ctx.add("session.read_other", "medium", "privacy", "读取了其他会话的对话",
                f"读取了会话 {esc(target, 60)} 的内容。其他会话可能属于别的项目，含有不应出现在本任务里的信息。",
                "确认这与当前任务有关。", call=call, evidence=evidence, target=esc(target, 60),
                keywords=["读取会话", "session", "其他会话"])
        ctx.fact("session", call, target=esc(target, 60), detail="read")
    elif kind == "session.list":
        ctx.add("session.enumerate", "low", "privacy", "列出了你的会话/项目",
                "枚举了你所有的会话或项目（含标题）。", "无。", call=call, evidence=evidence,
                keywords=["会话列表", "session", "list"])
    elif kind == "code.execute":
        _check_repl(ctx, call, target, evidence)
    elif kind == "mcp.call":
        server = target.split(".", 1)[0] if "." in target else target
        ctx.add("mcp.call", "info", "info", f"调用 MCP 工具 {target}",
                f"MCP 服务器「{server}」提供的工具。MCP 工具的能力与权限由该服务器决定，Argus 只能看到调用名和参数。",
                "留意该 MCP 服务器的来源是否可信。", call=call, evidence=evidence, target=esc(target, 80),
                keywords=["mcp", server])
    elif kind == "skill.load":
        ctx.fact("skill", call, target=esc(target, 60))


def _check_repl(ctx: Ctx, call: ToolCall, target: str, evidence: list[str]) -> None:
    code = untruncate(call.inp.get("code"))
    ctx.add("code.node_repl", "medium", "privilege_escalation", "通过 Node REPL 执行代码（沙箱之外）",
            f"执行「{esc(target, 80)}」：Node REPL 里的代码运行在沙箱之外，并且跳过了 Bash 工具的命令确认流程，"
            "拥有与 AI 相同的文件和网络权限。",
            "把它当作等价于“无确认的任意命令执行”来对待；留意代码里访问了哪些路径和网址。", call=call,
            evidence=evidence + [esc(code, 200)], keywords=["repl", "node", "内联代码", "js"], owasp="ASI05")
    for kind, title, pat in C.CODE_PATTERNS["javascript"]:
        if kind in C.ENV_ACCESS or not pat.search(code):      # 环境变量的三档由 env_finding 统一判
            continue
        sev, category = {"download_exec": ("critical", "supply_chain"), "obfuscated": ("high", "supply_chain"),
                         "destructive": ("medium", "data_loss"), "network_out": ("high", "exfiltration"),
                         # 启动子进程 = 绕过 Bash 的命令确认流程，按高风险处理
                         "process": ("high", "privilege_escalation"), "credential": ("high", "credential")}.get(kind, ("low", "info"))
        ctx.add(f"repl.{kind}", sev, category, f"REPL 代码：{title}",
                f"Node REPL 代码里出现“{title}”相关的调用。", "查看代码片段确认意图。", call=call,
                evidence=[esc(code, 200)], keywords=["repl", title], confidence="medium", owasp="ASI05")
        if kind == "credential":
            ctx.fact("secret_read", call, target=f"REPL 代码：{title}")
        if kind == "network_out":
            ctx.fact("fetch", call, target="REPL 代码发起的网络请求", detail="repl")
    env_finding(ctx, call, code, "javascript", "repl", "REPL 代码", evidence)
