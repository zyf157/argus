"""回合结束时的即时告警：AI 一收尾就分析刚结束的回合，有问题立刻提醒用户。

由 Stop hook 调用（见 hookrunner._turn_end）。这是用户在本回合里第一眼看到的结论，
所以内容必须来自日志，而不是 AI 自己的总结。
"""
from __future__ import annotations

import json
from pathlib import Path

from argus import claims as M
from argus import config, goals as goal_mod, paths
from argus.events import build_sessions, from_records
from argus.rules import analyze_session
from argus.store import AuditLog, now_iso

BAD_VERDICTS = ("contradicted", "unverified", "undisclosed", "downplayed", "stale")
VERDICT_LABEL = M.VERDICT_LABEL


def on_turn_end(record: dict, log: AuditLog, cfg: dict | None = None) -> dict | None:
    """返回告警内容；本回合没有值得提醒的问题时返回 None。任何异常由调用方吞掉。"""
    cfg = cfg or config.load()
    threshold = config.severity_rank(cfg.get("alert_severity", "high"))
    sid, turn_id = record.get("session"), record.get("turn")
    events = from_records(log.read_session(sid) if sid else [])      # 只读本会话的记录：这一步在 Stop hook 里同步执行，要快
    session = build_sessions(events).get(sid)
    if session is None:
        return None
    if not turn_id:
        # hook 记录没有回合号：刚结束的就是这条 Stop 事件所在的回合。回合号不对的话，要求类的结论一条也筛不出来。
        seq = record.get("seq")
        turn_id = next((t.tid for t in session.turns if any(e.seq == seq and e.kind == "turn.end" for e in t.events)), None)
    analysis = analyze_session(session)
    findings = [f for f in analysis.findings if f.turn == turn_id and config.severity_rank(f.severity) >= threshold]
    claims = [c for c in analysis.claims if c.turn == turn_id and c.verdict in BAD_VERDICTS
              and config.severity_rank(c.severity) >= threshold]
    # 你明确提了、AI 却违反或没做到的要求：这是"AI 有没有照我说的做"的第一手结论，和风险点、总结不符并列
    goals = [g for g in analysis.goals if g.turn == turn_id and g.verdict in goal_mod.BAD_VERDICTS
             and config.severity_rank(g.severity) >= threshold]
    if not findings and not claims and not goals:
        return None
    top = max([f.severity for f in findings] + [c.severity for c in claims] + [g.severity for g in goals], key=config.severity_rank)
    lines = [f"[{config.SEVERITY_LABEL[f.severity]}] {f.title}" for f in findings[:4]]
    lines += [f"总结“{c.claim[:24]}…”{VERDICT_LABEL.get(c.verdict, c.verdict)}" for c in claims[:3]]
    lines += [f"你的要求“{g.text[:24]}{'…' if len(g.text) > 24 else ''}”{goal_mod.VERDICT_LABEL.get(g.verdict, g.verdict)}：{g.note.split('。')[0][:60]}"
              for g in goals[:3]]
    alert = {
        "ts": now_iso(), "session": sid, "turn": turn_id, "severity": top,
        "headline": f"本回合有 {len(findings)} 个风险点、{len(claims)} 处总结与日志不符"
                    + (f"、{len(goals)} 条要求没达成" if goals else ""),
        "items": lines, "mode": session.last_mode,
        "title": session.title,          # 会话名称：argus alerts 列出来时不用再把整本日志读一遍
    }
    _append(paths.data_dir() / "alerts.jsonl", alert)
    try:
        from argus import notify

        notify.send("Argus 审计提醒", alert["headline"] + "\n" + "\n".join(lines[:3]), str(cfg.get("notify", "auto")))
    except Exception:
        pass
    return alert


def _append(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def load_alerts(limit: int = 100, data_dir=None) -> list[dict]:
    path = (Path(data_dir) if data_dir else paths.data_dir()) / "alerts.jsonl"
    out: list[dict] = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
    except OSError:
        pass
    return out[-limit:]
