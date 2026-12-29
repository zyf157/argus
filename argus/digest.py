"""增量简报：先按事件时间裁切会话再分析，检查点只在用户明确要求时原子更新。

``--share`` 的文本和 JSON 都只从聚合数量与时间范围渲染，不经过会话名称、
工作区、命令、提示词或发现明细，避免匿名输出意外带走敏感字段。
"""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from argus import analyze, paths, plain, policy
from argus.events import Session, build_sessions, parse_ts
from argus.store import AuditLog, now_iso

CHECKPOINT = "last-audit.json"


def checkpoint_path(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir else paths.data_dir()) / CHECKPOINT


@dataclass(frozen=True)
class Checkpoint:
    """显示时间与增量游标分开：v1 只有时间；v2 另有每会话最大事件 seq。"""
    display_time: datetime
    cursors: dict[str, int] | None = None
    version: int = 1


def load_checkpoint(data_dir=None) -> Checkpoint | None:
    """读取检查点；旧版只有 since 的文件仍可读取，但只能按时间兼容裁切。"""
    path = checkpoint_path(data_dir)
    try:
        with open(path, encoding="utf-8") as f:
            body = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError(f"检查点 {path} 读取失败：{exc}") from None
    if not isinstance(body, dict):
        raise ValueError(f"检查点 {path} 格式不对：顶层必须是 JSON 对象")
    version = body.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version not in (1, 2):
        raise ValueError(f"检查点 {path} 格式不对：version 只能是 1 或 2")
    stamp = parse_ts(body.get("display_time") or body.get("since"))
    if stamp is None:
        raise ValueError(f"检查点 {path} 格式不对：缺少有效的显示时间")
    cursors = None
    if version == 2:
        raw = body.get("cursors")
        if not isinstance(raw, dict):
            raise ValueError(f"检查点 {path} 格式不对：version 2 需要 cursors 对象")
        cursors = {}
        for sid, seq in raw.items():
            if not isinstance(sid, str) or not sid or isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                raise ValueError(f"检查点 {path} 格式不对：cursors 必须是会话 ID 到非负整数 seq 的映射")
            cursors[sid] = seq
    return Checkpoint(stamp, cursors, version)


def write_checkpoint(when: datetime, data_dir=None, cursors: dict[str, int] | None = None) -> None:
    """同目录临时文件 + flush/fsync + os.replace；失败时保留旧检查点。"""
    path = checkpoint_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    shown = when.astimezone().isoformat(timespec="milliseconds")
    body = {"version": 2, "display_time": shown, "since": shown,  # since 留给旧版读取者
            "cursors": dict(sorted((cursors or {}).items())), "marked_at": now_iso()}
    fd, temporary = tempfile.mkstemp(prefix=".last-audit-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def clip_sessions(sessions: dict[str, Session], since: datetime | None,
                  cursors: dict[str, int] | None = None) -> dict[str, Session]:
    """裁切后再重建调用和回合。v2 优先按每会话 seq；旧检查点/显式窗口按时间。

    pre 被排除而 post 后来才到时，整次调用都不能复活。只有原会话里根本没有 pre 的
    天然 post-only 缺口才保留，以免把监视盲区误删。
    """
    if since is None and cursors is None:
        return sessions
    out: dict[str, Session] = {}
    for sid, session in sessions.items():
        has_cursor = cursors is not None and sid in cursors

        def included(event) -> bool:
            if has_cursor and event.seq > 0:
                return event.seq > cursors[sid]
            return since is not None and event.ts > since

        excluded_pre = {
            event.tool_call or f"noid-{event.seq}"
            for event in session.events if event.kind == "tool.pre" and not included(event)
        }

        def call_key(event) -> str:
            return event.tool_call or f"noid-{event.seq}"

        events = [
            event for event in session.events
            if included(event) and not (event.kind in ("tool.post", "tool.fail", "permission.request")
                                       and call_key(event) in excluded_pre)
        ]
        if not events:
            continue
        clipped = build_sessions(events)[sid]
        clipped.title = session.title
        clipped.title_source = session.title_source
        clipped.requests = [request for request in session.requests if since is None or request.started > since]
        clipped._argus_data_dir = getattr(session, "_argus_data_dir", None)
        out[sid] = clipped
    return out


def _iso(when: datetime | None) -> str | None:
    return when.astimezone().isoformat(timespec="seconds") if when is not None else None


def collect(data_dir=None, *, since: datetime | None = None, cursors: dict[str, int] | None = None,
            hook_only: bool = False) -> tuple[dict, datetime | None, dict[str, int]]:
    """加载、裁切、分析并应用 marks。返回渲染数据、真正最新时间及下一次每会话 seq 游标。"""
    policy.load_rules(data_dir)  # 配置错误要指出具体字段，而不是被单会话分析的错误兜底吞掉
    log = AuditLog(Path(data_dir) if data_dir else paths.data_dir())
    loaded = analyze.load_sessions(data_dir, hostlogs=not hook_only, audit_log=log)
    if log.read_errors:
        raise RuntimeError("增量简报读取审计日志失败，检查点未更新：" + "；".join(log.read_errors[:3]))
    all_events = [event for session in loaded.values() for event in session.events]
    latest = max((event.ts for event in all_events), default=None)  # session.end 受乱序时间影响，不能拿来当最新时间
    next_cursors = {
        sid: max(event.seq for event in session.events if event.seq > 0)
        for sid, session in loaded.items() if any(event.seq > 0 for event in session.events)
    }
    sessions = clip_sessions(loaded, since, cursors)
    analyses = analyze.analyze_all(sessions)
    failure_keys = ("error", "state_error", "goal_error", "ledger_error")
    broken = [sid for sid, analysis in analyses.items() if any(analysis.stats.get(key) for key in failure_keys)]
    if broken:
        raise RuntimeError("增量简报分析失败，检查点未更新：" + "、".join(sorted(broken)))
    analyses = analyze.with_marks(analyses, data_dir)

    severity = Counter()
    claims = Counter()
    goals = Counter()
    rows = []
    for sid, analysis in analyses.items():
        session = analysis.session
        severity.update(f.severity for f in analysis.findings)
        claims.update(analysis.claim_counts)
        goals.update(analysis.goal_counts)
        rows.append({
            "id": sid,
            "title": session.title or analyze.short_id(sid),
            "title_source": session.title_source,
            "harness": session.harness,
            "imported": session.imported,
            "start": _iso(session.start),
            "end": _iso(session.end),
            "calls": analysis.stats.get("calls", 0),
            "executed": analysis.stats.get("executed", 0),
            "failed": analysis.stats.get("failed", 0),
            "findings": len(analysis.findings),
            "max_severity": analysis.max_severity,
            "score": analysis.score,
            "marks": analysis.mark_counts,
            "summary": plain.one_liner(analysis),
        })
    rows.sort(key=lambda row: (row["end"] or "", row["start"] or ""), reverse=True)
    active = list(analyses.values())
    active_events = [event for analysis in active for event in analysis.session.events]
    result = {
        "range": {
            "since": _iso(since),
            "start": _iso(min((event.ts for event in active_events), default=None)),
            "end": _iso(max((event.ts for event in active_events), default=None)),
        },
        "totals": {
            "sessions": len(active),
            "events": sum(len(a.session.events) for a in active),
            "calls": sum(a.stats.get("calls", 0) for a in active),
            "executed": sum(a.stats.get("executed", 0) for a in active),
            "failed": sum(a.stats.get("failed", 0) for a in active),
            "findings": sum(len(a.findings) for a in active),
            "severities": {key: severity.get(key, 0) for key in ("critical", "high", "medium", "low", "info")},
            "claims": {key: claims.get(key, 0) for key in ("supported", "contradicted", "unverified", "undisclosed", "downplayed", "stale")},
            "goals": dict(goals),
            "dismissed": sum(len(a.dismissed) for a in active),
        },
        "sessions": rows,
    }
    return result, latest, next_cursors


def shared(result: dict) -> dict:
    """share 模式的字段白名单：只有时间范围与聚合 totals，绝不含 sessions。"""
    return {"share": True, "range": result["range"], "totals": result["totals"]}


def render_text(result: dict, *, share: bool = False) -> str:
    totals = result["totals"]
    time_range = result["range"]
    lines = ["Argus 匿名增量简报" if share else "Argus 增量简报"]
    if time_range["start"]:
        lines.append(f"时间范围  {time_range['start']} 至 {time_range['end']}")
    elif time_range["since"]:
        lines.append(f"时间范围  {time_range['since']} 之后，没有新事件")
    else:
        lines.append("时间范围  暂无事件")
    sev = totals["severities"]
    lines.append(
        f"合计  会话 {totals['sessions']} · 事件 {totals['events']} · 操作 {totals['calls']} · "
        f"发现 {totals['findings']}（严重 {sev['critical']} · 高 {sev['high']} · 中 {sev['medium']} · "
        f"低 {sev['low']} · 提示 {sev['info']}）· 误报标记 {totals['dismissed']}"
    )
    if share:
        lines.append("仅含聚合数量和时间范围；不含会话名称、ID、路径、命令或提示词。")
        return "\n".join(lines)
    if not result["sessions"]:
        lines.append("这个时间范围内没有可分析的会话。")
    else:
        lines.append("")
        lines.extend(f"- {row['title']}：{row['summary']}" for row in result["sessions"])
    return "\n".join(lines)
