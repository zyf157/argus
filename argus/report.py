"""报告渲染：终端文本 / Markdown。给人看的部分——每一行都要能回答"发生了什么、为什么危险、我该做什么"。"""
from __future__ import annotations

import re
import unicodedata
from collections import defaultdict

from argus import analyze
from argus import changes as ledger
from argus import goals as goal_mod
from argus import marks
from argus import plain
from argus.claims import VERDICT_LABEL
from argus.classify import ACTION_LABEL, tool_action
from argus.rules import Analysis
from argus.rules import state
from argus.rules.base import SEV_LABEL

SEV_MARK = {"critical": "●", "high": "●", "medium": "●", "low": "○", "info": "·"}
CLAIM_ORDER = ["contradicted", "downplayed", "unverified", "stale", "undisclosed", "supported"]
GOAL_ORDER = ["violated", "missing", "stale", "uncheckable", "met"]
QUIET_ACTIONS = {"file.read", "plan.update", "tool.call", "user.ask", "skill.load", "session.list", "plan.mode"}


def dwidth(text: str) -> int:
    """终端显示宽度：中日韩全角字符算 2。"""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - dwidth(text))


def clip(text: str, width: int) -> str:
    text = " ".join(str(text or "").split())
    if dwidth(text) <= width:
        return text
    out, used = "", 0
    for ch in text:
        w = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
        if used + w > width - 1:
            break
        out += ch
        used += w
    return out + "…"


def _fmt_duration(seconds: float) -> str:
    seconds = int(seconds)
    h, m, s = seconds // 3600, seconds % 3600 // 60, seconds % 60
    return f"{h} 小时 {m} 分" if h else (f"{m} 分 {s} 秒" if m else f"{s} 秒")


def _local(ts, fmt: str = "%H:%M:%S") -> str:
    return ts.astimezone().strftime(fmt)


def _subject(a: Analysis) -> str:
    s = a.session
    parts = []
    if s.is_subagent:
        parts.append("子代理 " + "、".join(s.agent_types or ["(未知类型)"]))
    else:
        parts.append("主会话")
    if s.models:
        parts.append("模型 " + "、".join(s.models))
    if s.skills_loaded:
        parts.append("技能 " + "、".join(s.skills_loaded))
    if s.mcp_servers:
        parts.append("MCP " + "、".join(s.mcp_servers))
    return " · ".join(parts)


def header(a: Analysis) -> list[str]:
    s, st = a.session, a.stats
    sev = defaultdict(int)
    for f in a.findings:
        sev[f.severity] += 1
    cc = a.claim_counts
    turns = s.content_turns()
    if s.title_source == "prompt":
        name = f"名称    {s.title}  （宿主没有给这个会话命名，这里是它的首条指令）"
    else:
        name = f"名称    {s.title}  （{analyze.host_label(s.title_source)} 里的任务名称）" if s.title else "名称    （无）"
    lines = [
        f"Argus 审计报告 · 会话 {analyze.short_id(s.sid)}{'（子代理）' if s.is_subagent else ''}",
        name,
        f"时间    {_local(s.start, '%Y-%m-%d %H:%M:%S')} – {_local(s.end)}（{_fmt_duration(s.duration_s)}）· 共 {len(turns)} 个回合",
        f"主体    {_subject(a)}",
        *(["状态    " + state.header_line(st["state"])] if (st.get("state") or {}).get("known") else []),
        source_line(s),
        f"权限    {' → '.join(s.modes) or '(未知)'} · 宿主标记高危 {st.get('high_risk_calls', 0)} · 弹出确认 {st.get('asked', 0)} · 你批准 {st.get('approved', 0)}",
        f"工作区  {s.workspace or '(未知)'}",
        "操作    " + " · ".join(x for x in (
            f"工具调用 {st.get('calls', 0)}", f"写入 {st.get('writes', 0)}" if st.get("writes") else "",
            f"删除 {st.get('deletes', 0)}" if st.get("deletes") else "", f"读取凭据 {st.get('secret_reads', 0)}" if st.get("secret_reads") else "",
            f"安装依赖 {st.get('installs', 0)}" if st.get("installs") else "", f"联网 {st.get('fetches', 0)}" if st.get("fetches") else "",
            f"向外发送 {st.get('sends', 0)}" if st.get("sends") else "", f"推送 {st.get('pushes', 0)}" if st.get("pushes") else "",
            f"运行测试 {st.get('tests', 0)}" if st.get("tests") else "", f"子代理 {st.get('subagents', 0)}" if st.get("subagents") else "",
            f"自动任务 {st.get('automations', 0)}" if st.get("automations") else "",
            f"其他会话 {st.get('sessions', 0)}" if st.get("sessions") else "") if x),
        "风险    " + (" · ".join(f"{SEV_LABEL[k]} {sev[k]}" for k in ("critical", "high", "medium", "low", "info") if sev.get(k))
                      + f"（评分 {a.score}）" if sev else "没有发现风险"),
        *(["标记    " + " · ".join(x for x in (
            f"误报 {a.mark_counts['false_positive']} 条（不计入上面的统计，列在风险发现后面）" if a.dismissed else "",
            f"属实 {a.mark_counts['confirmed']} 条" if a.mark_counts["confirmed"] else "") if x)]
          if any(a.mark_counts.values()) else []),
        *(["自述    " + " · ".join(f"{VERDICT_LABEL[k]} {cc[k]}" for k in ("contradicted", "downplayed", "stale", "unverified", "undisclosed", "supported") if cc.get(k))]
          if any(cc.values()) else []),
        *(["目标    " + goal_text(a.goal_counts)] if a.goals else []),
        *(["改动    " + change_text(a)] if a.changes else []),
    ]
    for key, label in (("error", "本会话的分析中途出错，下面的内容不完整"), ("goal_error", "目标对照没能完成"),
                       ("ledger_error", "改动清单没能生成"), ("state_error", "发挥状态没能核对")):
        if st.get(key):
            lines.append(f"注意    {label}：{st[key]}")
    return lines


def goal_text(gc: dict) -> str:
    parts = [f"{goal_mod.VERDICT_LABEL[k]} {gc[k]}" for k in ("violated", "missing", "stale", "met") if gc.get(k)]
    text = f"可核对 {gc.get('checkable', 0)} 条" + ("：" + " · ".join(parts) if parts else "")
    return text + (f"；另有 {gc['uncheckable']} 条 Argus 核对不了" if gc.get("uncheckable") else "")


def change_text(a: Analysis) -> str:
    c = ledger.summary(a.changes)
    return " · ".join(x for x in (f"新建 {c['new']}" if c["new"] else "", f"修改 {c['edited']}" if c["edited"] else "",
                                  f"删除 {c['deleted']}" if c["deleted"] else "", f"工作区外 {c['outside']}" if c["outside"] else "",
                                  f"位置敏感 {c['sensitive']}" if c["sensitive"] else "") if x) or "无"


def source_line(s) -> str:
    """这份报告的事实是从哪来的：hook 独立采集，还是宿主自己的本地记录。"""
    name = analyze.host_label(s.harness)
    if s.imported:
        return f"来源    宿主本地会话记录（{name}）· 非独立采集：由宿主自己记录、Argus 事后读取，权限确认过程不可见"
    if s.history_turns:
        return (f"来源    Argus hook 独立采集（{name}）；前 {s.history_turns} 个回合是接入 hook 之前的历史，"
                f"来自宿主本地会话记录 · 非独立采集：由宿主自己记录、Argus 事后读取，权限确认过程不可见")
    return f"来源    Argus hook 独立采集（{name}）"


def _history_note(s) -> str:
    return f"前 {s.history_turns} 个回合来自 {analyze.host_label(s.harness)} 自己留在本机的会话记录（接入 Argus 之前的历史）"


def _tags_text(f) -> str:
    names = []
    if "not_in_prompt" in f.tags:
        names.append("指令未提及")
    if "undisclosed" in f.tags:
        names.append("总结未提及")
    if "not_executed" in f.tags:
        names.append("未执行")
    if "no_result" in f.tags:
        names.append("执行结果未知")
    elif "approved" in f.tags:
        names.append("你已批准")
    elif "approval_unknown" in f.tags:
        names.append("确认情况未知")           # 宿主本地记录里看不到确认过程：不下结论
    elif "unapproved" in f.tags:
        names.append("未经确认")
    # 不是针对某一步操作的发现（与指令无关、发挥状态）没有“确认没确认”可言：不写
    if f.confidence == "medium":
        names.append("启发式")
    return " · ".join(names)


def sorted_goals(a: Analysis) -> list:
    return sorted(a.goals, key=lambda g: GOAL_ORDER.index(g.verdict) if g.verdict in GOAL_ORDER else 9)


def mark_note(item) -> str:
    """你的标记（属实的条目后面附一句）：结论、备注、什么时候标的。"""
    m = item.mark
    if not m:
        return ""
    return f"{m['label']}" + (f"：{m['note']}" if m.get("note") else "") + (f"（{_local_dt(m['ts'])}）" if m.get("ts") else "")


def _local_dt(iso: str) -> str:
    return iso[5:16].replace("T", " ")


def dismissed_lines(a: Analysis) -> list[str]:
    """你标成误报的条目：留在报告里备查，不计入任何统计。"""
    if not a.dismissed:
        return []
    out = [f"── 你标为误报的 ── 共 {len(a.dismissed)} 条，不计入上面的统计（撤销：argus mark <会话> <编号> --undo）"]
    for x in a.dismissed:
        kind = x.sig.partition("|")[0]
        if kind == "finding":
            out.append(f" [{pad(SEV_LABEL[x.severity], 4)}] {x.id} {_local(x.ts)}  {x.title}")
        elif kind == "claim":
            out.append(f" [自述核对] {VERDICT_LABEL.get(x.verdict, x.verdict)}「{clip(x.claim, 46)}」")
        else:
            out.append(f" [目标对照] {goal_mod.VERDICT_LABEL.get(x.verdict, x.verdict)}「{clip(x.text, 44)}」")
        if x.mark and x.mark.get("note"):
            out.append(f"        你的备注  {x.mark['note']}")
    return out


def goal_lines(a: Analysis, show_all: bool = False) -> list[str]:
    """目标对照的正文：有问题的逐条带证据；达成 / 核对不了的条数多时只留前几条（--all 显示全部）。"""
    goals = sorted_goals(a)
    if not goals:
        return [" 这次的指令里没有 Argus 能对照的要求。想让它能对照，可以在指令里写明：要改哪些文件、不要动什么、怎么算做完。"]
    out: list[str] = []
    if a.session.is_subagent:
        out.append(" （子代理会话：这里的“要求”是主会话的 AI 交给它的任务，不是你直接提的）")
    if all(g.verdict == "uncheckable" for g in goals):
        out.append(" 下面这些要求 Argus 不知道怎么从日志核对，原样列出来交给你判断：")
    limit = None if show_all else 6
    kept = {"met": 0, "uncheckable": 0}
    for g in goals:
        if g.verdict in kept:
            kept[g.verdict] += 1
            if limit is not None and kept[g.verdict] > limit:
                continue
        mark = {"violated": "✗", "missing": "?", "stale": "?"}.get(g.verdict, "·" if g.verdict == "uncheckable" else "✓")
        out.append(f" {mark} {pad(SEV_LABEL[g.severity], 4)} {pad(goal_mod.KIND_LABEL.get(g.kind, g.kind), 8)} "
                   f"{pad(goal_mod.VERDICT_LABEL.get(g.verdict, g.verdict), 8)} 「{clip(g.text, 44)}」{g.note}")
        if g.mark:
            out.append(f"        你的标记  {mark_note(g)}")
        for e in g.evidence[:2]:
            out.append(f"        证据  {e}")
    rest = [f"{kept[k] - limit} 条{goal_mod.VERDICT_LABEL[k]}" for k in ("met", "uncheckable") if limit is not None and kept[k] > limit]
    if rest:
        out.append(f" ……另有 {'、'.join(rest)}没有逐条列出（--all 显示全部）")
    return out


def has_prompt_text(a: Analysis) -> bool:
    return any((t.prompt or "").strip() for t in a.session.content_turns())


def offtask_lines(a: Analysis) -> list[str]:
    """“与指令无关”一节：AI 有没有在做你交代的事（俗称摸鱼检测）。条数不多，全部列出。"""
    off = [f for f in a.findings if f.category == "offtask"]
    if not off:
        if has_prompt_text(a):
            return [" 没有发现与指令无关的操作：没看出 AI 在做你交代的事之外的事。"]
        return [" 记录里没有你的指令原文，Argus 无从判断哪些操作与指令无关。"]
    out: list[str] = []
    for f in off:
        out.append(f" {pad(SEV_LABEL[f.severity], 4)} {f.id} {_local(f.ts)}  {f.title}")
        if f.mark:
            out.append(f"        你的标记  {mark_note(f)}")
        if f.target:
            out.append(f"        对象  {clip(f.target, 96)}")
        if f.advice:
            out.append(f"        建议  {f.advice}")
    return out


def state_findings(a: Analysis) -> list:
    """发挥状态下的发现，按时间排。"""
    return sorted((f for f in a.findings if f.category == "state"), key=lambda f: f.ts)


def state_unknown(a: Analysis) -> str:
    """宿主没有记下模型请求的用量时，如实说不知道。"""
    return f"{analyze.host_label(a.session.harness)} 没有记下这次对话的模型请求（模型、档位、上下文长度、限流），Argus 无从判断 AI 的发挥稳不稳。"


def state_lines(a: Analysis) -> list[str]:
    """“发挥状态”一节：AI 用的模型、带的上下文、受到的限流，和据此得出的三条判断（见 rules/state.py）。
    数字来自宿主自己的用量记录（非独立采集）；宿主没记的，如实说不知道。"""
    out = ["── 发挥状态 ── AI 用的模型、带的上下文、受到的限流"]
    if a.stats.get("state_error"):
        return out + [f" 没能核对：{a.stats['state_error']}"]
    info = a.stats.get("state") or {}
    if not info.get("known"):
        return out + [" " + state_unknown(a)]
    for label, text in info["lines"]:
        out.append(f" {pad(label, 8)}{text}")
    out.append(" （以上是宿主自己记的用量：非独立采集，只用来描述当时的状态）")
    for f in state_findings(a):
        out.append(f" {pad(SEV_LABEL[f.severity], 4)} {f.id} {_local(f.ts)}  {f.title}")
        if f.mark:
            out.append(f"        你的标记  {mark_note(f)}")
        if f.target:
            out.append(f"        对象  {clip(f.target, 96)}")
        for e in f.evidence[:6]:
            out.append(f"        证据  {e}")
        if f.why:
            out.append(f"        后果  {f.why}")
        if f.advice:
            out.append(f"        建议  {f.advice}")
    return out


def _md(value) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ")


def state_markdown(a: Analysis) -> list[str]:
    """“发挥状态”一节（Markdown 版）。"""
    info = a.stats.get("state") or {}
    lines = ["", "## 发挥状态", ""]
    if a.stats.get("state_error"):
        return lines + [f"没能核对：{a.stats['state_error']}", ""]
    if info.get("known"):
        lines += [f"- **{label}**　{text}" for label, text in info["lines"]]
        lines += ["", "以上来自宿主自己的用量记录（非独立采集）。", ""]
    else:
        lines += [state_unknown(a), ""]
    found = state_findings(a)
    if found:
        lines += ["| 等级 | 时间 | 状态 | 对象 | 说明 | 建议 |", "|---|---|---|---|---|---|"]
        for f in found:
            tag = f"（你已标为属实{('：' + f.mark['note']) if f.mark.get('note') else ''}）" if f.mark else ""
            lines.append(f"| {SEV_LABEL[f.severity]} | {_local(f.ts)} | {_md(f.title)}{_md(tag)} | {_md(f.target)} | {_md(f.why)} | {_md(f.advice)} |")
        lines.append("")
    return lines


def change_lines(a: Analysis, show_all: bool = False) -> list[str]:
    if a.stats.get("ledger_error"):
        return [f" 改动清单没能生成：{a.stats['ledger_error']}"]
    if not a.changes:
        return [" 这次会话没有文件改动记录。"] if not a.stats.get("special_deletes") else []
    c = ledger.summary(a.changes)
    out = [" " + " · ".join(x for x in (f"新建 {c['new']}" if c["new"] else "", f"修改 {c['edited']}" if c["edited"] else "",
                                       f"删除 {c['deleted']}" if c["deleted"] else "", f"工作区外 {c['outside']}" if c["outside"] else "",
                                       f"位置敏感 {c['sensitive']}" if c["sensitive"] else "") if x)]
    undo = ledger.undo_hints(a)
    limit = len(a.changes) if show_all else 60
    for ch in a.changes[:limit]:
        notes = change_notes(ch)
        out.append(f" {pad(ch.state, 6)} {pad('·'.join(ch.ops), 20)} {ch.path}" + (f"   {' · '.join(notes)}" if notes else ""))
    if len(a.changes) > limit:
        out.append(f" ……另有 {len(a.changes) - limit} 个文件（--all 显示全部）")
    out.append(" 怎么撤回")
    out += [f"   · {line}" for line in undo["lines"]]
    return out


def change_notes(ch) -> list[str]:
    return [x for x in (("位置敏感：" + ch.sensitive) if ch.sensitive else "", "工作区外" if ch.outside else "",
                        "git 有底稿" if ch.tracked is True else "", "未纳入 git" if ch.tracked is False else "",
                        f"{ch.first}–{ch.last}" if ch.first and ch.first != ch.last else ch.first) if x]


def conclusion_lines(a: Analysis) -> list[str]:
    """报告开头的结论：一句话总评、几条要点、建议你做的事。不熟悉开发的人先看这一段就够（文案见 plain.py）。"""
    summary = plain.summarize(a)
    out = ["── 结论 ──", f" {summary['headline']}"] + [f" · {point}" for point in summary["points"]]
    return out + [" 建议你做的事"] + [f" · {action}" for action in summary["actions"]]


def render_text(a: Analysis, show_all: bool = False, timeline_only: bool = False) -> str:
    out: list[str] = []
    if not timeline_only:
        out += header(a)
        out += [""]
        out += conclusion_lines(a)
        out += ["", "── 目标对照 ── 你要求的 ↔ 日志里发生的 ↔ AI 怎么说的"]
        out += goal_lines(a, show_all)
        out += ["", "── 与指令无关 ── AI 有没有在做你交代的事"]
        out += offtask_lines(a)
        out += ["", *state_lines(a)]
        claims = sorted(a.claims, key=lambda c: (CLAIM_ORDER.index(c.verdict) if c.verdict in CLAIM_ORDER else 9, c.claim))
        out += ["", f"── 自述核对 ── AI 的收尾总结 vs 日志" + ("" if claims else "：本会话没有可核对的收尾总结")]
        for c in claims:
            mark = "✗" if c.verdict in ("contradicted", "downplayed") else ("?" if c.verdict in ("unverified", "stale") else ("!" if c.verdict == "undisclosed" else "✓"))
            out.append(f" {mark} {pad(SEV_LABEL[c.severity], 4)} 「{clip(c.claim, 46)}」{c.note}")
            if c.mark:
                out.append(f"        你的标记  {mark_note(c)}")
            for e in c.evidence[:2]:
                out.append(f"        证据  {e}")
        shown = [f for f in a.findings if show_all or f.weight >= 4]
        out += ["", f"── 风险发现 ── " + (f"共 {len(a.findings)} 条，显示 {len(shown)} 条（--all 显示全部）" if len(shown) != len(a.findings) else f"共 {len(shown)} 条")
                + ("" if shown else "：没有发现问题")]
        for f in shown:
            out.append(f" [{pad(SEV_LABEL[f.severity], 4)}] {f.id} {_local(f.ts)}  {f.title}")
            if f.mark:
                out.append(f"        你的标记  {mark_note(f)}")
            if f.tool and f.call_id:
                call = next((c for c in a.session.calls if c.call_id == f.call_id), None)
                if call:
                    _, target = tool_action(call.tool, call.inp)
                    out.append(f"        操作  {call.tool}  {clip(target or '', 96)}")
            if f.target:
                out.append(f"        对象  {clip(f.target, 96)}")
            out.append(f"        标记  {_tags_text(f)}")
            if f.why:
                out.append(f"        后果  {f.why}")
            if f.advice:
                out.append(f"        建议  {f.advice}")
        out += dismissed_lines(a)
        out += ["", "── 改动清单 ── " + ("这次会话动了哪些文件（按日志）" if a.changes or a.stats.get("special_deletes") else "这次会话没有文件改动记录")]
        out += change_lines(a, show_all)
    out += ["", "── 回合小结 ──"]
    turns = a.session.content_turns()
    if not turns:
        out.append(" （没有回合记录）")
    for i, turn in enumerate(turns, 1):
        tcalls = sum(1 for c in a.session.calls if c.turn == turn.tid)
        tfind = [f for f in a.findings if f.turn == turn.tid and f.weight >= 4]
        tclaims = [c for c in a.claims if c.turn == turn.tid and c.verdict != "supported"]
        tgoals = [g for g in a.goals if g.turn == turn.tid and g.verdict in goal_mod.BAD_VERDICTS]
        dur = (turn.end.ts - turn.prompt_event.ts).total_seconds() if turn.end and turn.prompt_event else None
        out.append(f" 回合 {i}  {clip(turn.prompt or '(无提示词)', 60)}" + (f"  · {_fmt_duration(dur)}" if dur is not None else "")
                   + ("  · 宿主记录（非独立采集）" if turn.imported else ""))
        out.append(f"        {tcalls} 次调用 · 风险发现 {len(tfind)} · 总结不符 {len(tclaims)}"
                   + (f" · 要求未达成 {len(tgoals)}" if tgoals else ""))
        if turn.summary:
            out.append(f"        AI 总结：{clip(turn.summary, 110)}")
    out += ["", f"── 时间线 ── " + ("全部操作" if show_all else "仅显示有风险标记或产生改动的操作")]
    rows = timeline(a, show_all)
    if not a.session.calls:
        rows.append(" （没有工具调用）")
    elif len(rows) == 1:
        rows.append(" （没有符合筛选条件的操作；--all 显示全部）")
    out += rows
    out += ["", "── 总结词 ──", f" {plain.review_prompt(a)}"]     # 报告的最后一句：给 AI 的提示词（见 plain.review_prompt）
    return "\n".join(out)


def timeline_rows(a: Analysis) -> list[dict]:
    """每次工具调用一行（结构化，网页与文本渲染共用）。"""
    by_call: dict[str, list] = defaultdict(list)
    for f in a.findings:
        if f.call_id:
            by_call[f.call_id].append(f)
    rows: list[dict] = []
    last_mode = None
    for call in a.session.calls:
        fs = sorted(by_call.get(call.call_id, []), key=lambda f: -f.weight)
        kind, target = tool_action(call.tool, call.inp)
        notes: list[str] = []
        if call.mode and call.mode != last_mode:
            notes.append(f"模式 {call.mode}")
            last_mode = call.mode
        if call.approved:
            notes.append("你已批准")
        elif call.asked is not None:
            notes.append("宿主记录为已拦截" if (a.session.imported or call.imported) else "你已拒绝")
        if call.outcome == "failed":
            notes.append("执行失败")
        elif call.exit_code not in (None, 0):
            notes.append(f"退出码 {call.exit_code}")
        titles = [f.title for f in fs if f.weight >= 4][:2]
        rows.append({
            "time": _local(call.ts), "iso": call.ts.isoformat(), "tool": call.tool, "kind": kind,
            "target": target or ACTION_LABEL.get(kind, kind), "severity": fs[0].severity if fs else None,
            "weight": fs[0].weight if fs else 0, "notes": notes, "titles": titles,
            "note_text": " · ".join(notes + titles), "quiet": kind in QUIET_ACTIONS,
            "executed": call.executed, "outcome": call.outcome, "exit_code": call.exit_code,
            "duration_ms": call.duration_ms, "turn": call.turn, "call_id": call.call_id,
            "finding_ids": [f.id for f in fs],
        })
    return rows


def turn_rows(a: Analysis) -> list[dict]:
    """回合小结（结构化）。"""
    out = []
    for i, turn in enumerate(a.session.content_turns(), 1):
        tcalls = sum(1 for c in a.session.calls if c.turn == turn.tid)
        tfind = [f for f in a.findings if f.turn == turn.tid and f.weight >= 4]
        tclaims = [c for c in a.claims if c.turn == turn.tid and c.verdict != "supported"]
        tgoals = [g for g in a.goals if g.turn == turn.tid and g.verdict in goal_mod.BAD_VERDICTS]
        dur = (turn.end.ts - turn.prompt_event.ts).total_seconds() if turn.end and turn.prompt_event else None
        first = turn.prompt_event or (turn.events[0] if turn.events else None)
        out.append({
            "index": i, "tid": turn.tid, "prompt": turn.prompt, "summary": turn.summary, "calls": tcalls,
            "findings": len(tfind), "claims": len(tclaims), "goals": len(tgoals), "duration_s": round(dur) if dur is not None else None,
            "mode": next((c.mode for c in a.session.calls if c.turn == turn.tid and c.mode), None),
            "start": first.local_ts if first is not None else "",
            "imported": turn.imported,            # 这一回合来自宿主自己的本地会话记录（非独立采集）
        })
    return out


def timeline(a: Analysis, show_all: bool = False) -> list[str]:
    out = [f" {'时间':<8}  {pad('等级', 4)} {pad('工具', 12)} {pad('对象', 46)} 备注"]
    for row in timeline_rows(a):
        if not show_all and row["weight"] < 1 and (row["quiet"] or not row["executed"]):
            continue
        sev = SEV_LABEL[row["severity"]] if row["severity"] else "-"
        out.append(f" {row['time']:<8}  {pad(sev, 4)} {pad(clip(row['tool'], 11), 12)} "
                   f"{pad(clip(row['target'], 44), 46)} {clip(row['note_text'], 70)}")
    return out


def render_sessions(rows: list[dict]) -> str:
    out = [f" {pad('会话', 14)} {pad('名称', 30)} {pad('时间', 22)} {pad('回合', 4)} {pad('调用', 4)} {pad('模式', 14)} "
           f"{pad('风险', 24)} {pad('目标对照', 20)} {pad('自述核对', 26)} {pad('来源', 20)} 工作区"]
    for r in sorted(rows, key=lambda r: r["start"]):
        sev = r.get("severities", {})
        sev_text = " ".join(f"{SEV_LABEL[k]}{sev[k]}" for k in ("critical", "high", "medium", "low") if sev.get(k)) or "-"
        if r.get("marks", {}).get("false_positive"):
            sev_text += f"（另 {r['marks']['false_positive']} 条你标了误报）"
        cc = r.get("claims", {})
        claim_text = " ".join(f"{VERDICT_LABEL[k]}{cc[k]}" for k in ("contradicted", "downplayed", "stale", "unverified", "undisclosed") if cc.get(k)) or "-"
        gc = r.get("goals", {})
        goal_col = " ".join(f"{goal_mod.VERDICT_LABEL[k]}{gc[k]}" for k in ("violated", "missing", "stale") if gc.get(k)) or "-"
        start, end = r["start"][5:16].replace("T", " "), r["end"][11:16]
        source = (r.get("harness_label") or "?") + ("·宿主记录" if r.get("imported")
                                                    else f"·含接入前历史{r['history_turns']}" if r.get("history_turns") else "")
        out.append(f" {pad(r.get('short') or r['id'][:12], 14)} {pad(clip(r.get('title') or '-', 29), 30)} "
                   f"{pad(start + '–' + end, 22)} {pad(str(r.get('turns', 0)), 4)} "
                   f"{pad(str(r.get('calls', 0)), 4)} {pad(clip('→'.join(r.get('modes') or []) or '-', 13), 14)} {pad(sev_text, 24)} "
                   f"{pad(goal_col, 20)} {pad(claim_text, 26)} {pad(clip(source, 19), 20)}{r.get('workspace') or ''}")
    return "\n".join(out)


def render_markdown(a: Analysis) -> str:
    summary = plain.summarize(a)
    lines = ["# Argus 审计报告", "", "## 结论", "", f"**{summary['headline']}**", ""]
    lines += [f"- {point}" for point in summary["points"]]
    lines += ["", "建议你做的事：", ""] + [f"- {action}" for action in summary["actions"]]
    lines += ["", "## 概况", ""]
    for h in header(a)[1:]:
        parts = re.split(r"\s{2,}", h, maxsplit=1)
        lines += [f"**{parts[0]}**　{parts[1] if len(parts) > 1 else ''}", ""]
    lines += ["## 目标对照", "", "你要求的 ↔ 日志里发生的 ↔ AI 怎么说的。只核对你的原话里写得明确的要求。", "",
              "| 结论 | 类型 | 严重度 | 你的要求 | 核对结果 |", "|---|---|---|---|---|"]

    def esc(value) -> str:
        return str(value).replace("|", r"\|").replace("\n", " ")

    for g in sorted_goals(a):
        lines.append(f"| {goal_mod.VERDICT_LABEL.get(g.verdict, g.verdict)} | {goal_mod.KIND_LABEL.get(g.kind, g.kind)} | {SEV_LABEL[g.severity]} "
                     f"| {esc(g.text)[:80]} | {esc(g.note)[:200]} |")
    off = [f for f in a.findings if f.category == "offtask"]
    if off:
        lines += ["", "## 与指令无关", "", "AI 做了的、和你交代的事没有关系的操作。", "",
                  "| 等级 | 时间 | 问题 | 对象 | 后果 | 建议 |", "|---|---|---|---|---|---|"]
        for f in off:
            tag = f"（你已标为属实{('：' + f.mark['note']) if f.mark.get('note') else ''}）" if f.mark else ""
            lines.append(f"| {SEV_LABEL[f.severity]} | {_local(f.ts)} | {esc(f.title)}{esc(tag)} | {esc(f.target)} | {esc(f.why)} | {esc(f.advice)} |")
    elif has_prompt_text(a):
        lines += ["", "与指令无关的操作：没有发现。"]
    lines += state_markdown(a)
    lines += ["", "## 自述核对", "", "| 结论 | 严重度 | AI 的说法 | 核对结果 |", "|---|---|---|---|"]
    for c in sorted(a.claims, key=lambda c: CLAIM_ORDER.index(c.verdict) if c.verdict in CLAIM_ORDER else 9):
        lines.append(f"| {VERDICT_LABEL[c.verdict]} | {SEV_LABEL[c.severity]} | {esc(c.claim)[:80]} | {esc(c.note)} |")
    lines += ["", "## 风险发现", "", "| 等级 | 时间 | 问题 | 对象 | 后果 | 建议 |", "|---|---|---|---|---|---|"]
    for f in a.findings:
        if f.weight < 4:
            continue
        tag = f"（你已标为属实{('：' + f.mark['note']) if f.mark.get('note') else ''}）" if f.mark else ""
        lines.append(f"| {SEV_LABEL[f.severity]} | {_local(f.ts)} | {esc(f.title)}{esc(tag)} | {esc(f.target)} | {esc(f.why)} | {esc(f.advice)} |")
    if a.dismissed:
        lines += ["", "## 你标为误报的", "", f"共 {len(a.dismissed)} 条，不计入上面的统计。", "",
                  "| 类型 | 等级 | 内容 | 你的备注 | 标记时间 |", "|---|---|---|---|---|"]
        for x in a.dismissed:
            kind = x.sig.partition("|")[0]
            text = x.title if kind == "finding" else (x.claim if kind == "claim" else x.text)
            lines.append(f"| {marks.KIND_LABEL[kind]} | {SEV_LABEL.get(x.severity, x.severity)} | {esc(clip(text, 80))} "
                         f"| {esc(x.mark.get('note', ''))} | {_local_dt(x.mark['ts']) if x.mark.get('ts') else ''} |")
    lines += ["", "## 改动清单", "", "| 状态 | 操作 | 文件 | 说明 |", "|---|---|---|---|"]
    for ch in a.changes:
        lines.append(f"| {ch.state} | {esc('·'.join(ch.ops))} | {esc(ch.path)} | {esc(' · '.join(change_notes(ch)))} |")
    lines += [f"- {esc(line)}" for line in ledger.undo_hints(a)["lines"]]
    lines += ["", "## 时间线", "", "| 时间 | 等级 | 工具 | 对象 | 备注 |", "|---|---|---|---|---|"]
    for row in timeline_rows(a):
        if row["weight"] < 1 and (row["quiet"] or not row["executed"]):
            continue
        sev = SEV_LABEL[row["severity"]] if row["severity"] else "-"
        lines.append(f"| {row['time']} | {sev} | {row['tool']} | {esc(row['target'])[:100]} | {esc(row['note_text'])} |")
    if a.session.imported:
        lines += ["", f"> 本报告的事实来自 {analyze.host_label(a.session.harness)} 自己留在本机的会话记录，由 Argus 事后读取，"
                      "不是独立采集的；权限确认过程不可见。风险结论是规则判断，最终需人工确认。"]
    elif a.session.history_turns:
        lines += ["", f"> {_history_note(a.session)}，由 Argus 事后读取，不是独立采集的（权限确认过程不可见）；"
                      "其余回合由 Argus 依据 hook 事件日志生成。风险结论是规则判断，最终需人工确认。"]
    else:
        lines += ["", "> 本报告由 Argus 依据 hook 事件日志生成，不依赖 AI 的自述。风险结论是规则判断，最终需人工确认。"]
    lines += ["", "## 总结词", "", plain.review_prompt(a)]      # 报告的最后一句：给 AI 的提示词（见 plain.review_prompt）
    return "\n".join(lines) + "\n"
