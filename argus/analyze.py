"""加载日志 → 会话 → 分析：给 CLI、仪表盘、hook 共用的入口。"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from argus import paths, plain, titles, usage
from argus.events import Event, Session, build_sessions, from_records
from argus.rules import Analysis, analyze_session
from argus.store import AuditLog


def load_events(data_dir=None) -> list[Event]:
    log = AuditLog(Path(data_dir) if data_dir else paths.data_dir())
    return from_records(log.read_all())


def load_sessions(data_dir=None, hostlogs: bool = False, home=None, audit_log: AuditLog | None = None) -> dict[str, Session]:
    """hook 日志里的会话；hostlogs=True 且用的是默认数据目录时，并入宿主本地会话记录里导入的会话（非独立采集）。

    一个会话既有 hook 记录、又有接入 hook 之前的历史时，历史并进同一个会话（见 hostlog.attach_history）。
    指定了 --data-dir（演示、测试、另一份日志）时不并入：那些场景要看的就是那份日志本身。
    hook 的回合结束告警不经过这里：那条路径要快，不该被宿主记录拖累。
    home 是各宿主数据所在的用户目录（默认当前用户）：会话名称、模型请求的用量要从那里查。
    audit_log 可复用调用方的日志对象；增量简报借此检查 read_errors，读取不完整时不推进检查点。
    """
    log = audit_log or AuditLog(Path(data_dir) if data_dir else paths.data_dir())
    sessions = build_sessions(from_records(log.read_all()))
    if hostlogs and data_dir is None:
        from argus import hostlog

        sessions = hostlog.attach_history(sessions, hostlog.load_sessions(home))
    titles.apply(sessions, home)
    usage.attach(sessions, home)      # 宿主记了模型请求的（ZCode）才有；别的宿主是空的，发挥状态如实说“不知道”
    for session in sessions.values():
        session._argus_data_dir = data_dir  # 完整分析据此读取同一份数据目录的 custom_rules
    return sessions


def analyze_all(sessions: dict[str, Session], options: dict | None = None,
                progress=None) -> dict[str, Analysis]:
    out: dict[str, Analysis] = {}
    total = len(sessions)
    for index, (sid, session) in enumerate(sessions.items()):
        try:
            out[sid] = analyze_session(session, options)
        except Exception as exc:  # 单个会话分析失败不能拖垮整体
            out[sid] = Analysis(session, [], [], {"error": repr(exc)[:300]})
        if progress:
            progress(index + 1, total, sid)
    return out


def with_marks(analyses: dict[str, Analysis], data_dir=None) -> dict[str, Analysis]:
    """把你标的误报落到分析结果上（见 marks.py）：命令行出报告、列会话之前过一遍。没有标记时原样返回。"""
    from argus import marks

    table = marks.load(data_dir)
    if not table:
        return analyses
    return {sid: marks.apply(a, table) for sid, a in analyses.items()}


def session_summary(sid: str, analysis: Analysis) -> dict:
    s = analysis.session
    return {
        "id": sid, "short": short_id(sid), "is_subagent": s.is_subagent, "agent_types": s.agent_types, "models": s.models,
        "start": s.start.astimezone().isoformat(timespec="seconds"),
        "end": s.end.astimezone().isoformat(timespec="seconds"), "duration_s": round(s.duration_s),
        "workspace": s.workspace, "turns": s.turn_count, "calls": analysis.stats.get("calls", 0),
        "max_severity": analysis.max_severity, "score": analysis.score,
        "severities": dict(Counter(f.severity for f in analysis.findings)),
        "claims": analysis.claim_counts, "goals": analysis.goal_counts, "last_mode": s.last_mode, "modes": s.modes,
        "marks": analysis.mark_counts,
        # 侧栏里的一句话状态和它的级别（见 plain.py）：需要你马上确认 / 看一眼 / 留意 / 没问题
        "headline": plain.headline(analysis)[0], "level": plain.headline(analysis)[1],
        "summary_line": plain.one_liner(analysis),      # 只写数量的一句话总结（见 plain.one_liner）：会话一览和 CSV 用
        "harness": s.harness, "harness_label": host_label(s.harness), "imported": s.imported,
        "history_turns": s.history_turns,       # 来自宿主记录的回合数：接入 hook 之前的历史（见 hostlog.attach_history）
        # 名称：智能体界面里的任务名称（title_source 是宿主 id），或首条指令（title_source 是 "prompt"）
        "title": s.title, "title_source": s.title_source, "prompt": titles.clip(titles.first_prompt(s), titles.PREVIEW_LEN),
    }


def host_label(harness: str) -> str:
    from argus import hosts

    return hosts.label(harness)


def short_id(sid: str) -> str:
    """列表里显示的短 ID。从宿主记录导入的会话（wb: / qw:）ID 开头几乎都一样，取宿主原生 ID 里够区分的一段。"""
    if sid.startswith("sess_subagent_agent_"):
        return "子代理 " + sid[len("sess_subagent_agent_"):][:8]
    if sid.startswith("sess_"):
        return sid[5:13]
    native = titles.native_id(sid)
    if native != sid:                                               # 导入的会话：带上来源标记
        body = native[4:12] if native.startswith("ses_") else native[:8]      # 千问办公的 ID：ses_ 后面的 8 位
        tag = sid[: len(sid) - len(native)]
        return ("子代理 " if "subagent" in tag else tag) + body
    if len(sid) > 12 and sid[8] == "-" and all(c in "0123456789abcdef" for c in sid[:8]):
        return sid[:8]                                              # UUID（WorkBuddy 等的 hook 会话）：取第一段
    return sid[:12]
