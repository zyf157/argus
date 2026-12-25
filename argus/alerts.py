"""回合结束时的即时告警：AI 一收尾就分析刚结束的回合，有问题立刻提醒用户。

由 Stop hook 调用（见 hookrunner._turn_end）。这是用户在本回合里第一眼看到的结论，
所以内容必须来自日志，而不是 AI 自己的总结。

提醒本体记在 alerts.jsonl，只追加、不删改（它是记录）；“已处理 / 恢复”记在 alerts-state.jsonl，
同样只追加（做法照 marks.py）：每处理一次记一条，按先后走、最后一条说了算。新提醒带一个 id；
接入 id 之前的旧提醒没有，用它的 ts 顶替（alert_id）。
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path

from argus import claims as M
from argus import config, goals as goal_mod, paths
from argus.events import build_sessions, from_records
from argus.rules import analyze_session
from argus.store import AuditLog, now_iso

BAD_VERDICTS = ("contradicted", "unverified", "undisclosed", "downplayed", "stale")
VERDICT_LABEL = M.VERDICT_LABEL
ACTIONS = ("dismiss", "restore")     # 处理记录的两种动作：消除（标已处理）/ 恢复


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
        "id": secrets.token_hex(6),     # 界面消除 / 恢复要指着某一条：给它一个不变的标识
        "ts": now_iso(), "session": sid, "turn": turn_id, "severity": top,
        "headline": f"本回合有 {len(findings)} 个风险点、{len(claims)} 处总结与日志不符"
                    + (f"、{len(goals)} 条要求没达成" if goals else ""),
        "items": lines, "mode": session.last_mode,
        "title": session.title,          # 会话名称：argus alerts 列出来时不用再把整本日志读一遍
    }
    _append(log.data_dir / "alerts.jsonl", alert)     # 记在哪本日志旁边，提醒就记在哪个数据目录（演示 / 测试用的 --data-dir 也是）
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


def alert_id(alert: dict) -> str:
    """一条提醒的标识：新提醒带 id；旧提醒没有，用它的 ts 顶替。"""
    return str(alert.get("id") or alert.get("ts") or "")


def load_alerts(limit: int | None = None, data_dir=None) -> list[dict]:
    """alerts.jsonl 里的提醒，旧的在前。limit 最多取最后多少条（最新的），None = 全部。"""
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
    return out if limit is None else out[-limit:]


def state_path(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir else paths.data_dir()) / "alerts-state.jsonl"


def load_state(data_dir=None) -> list[dict]:
    """处理记录（消除 / 恢复），旧的在前。文件里每一条都在（包括后来恢复的），最后一条说了算。"""
    out: list[dict] = []
    try:
        with open(state_path(data_dir), encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue                        # 写了一半的行（进程中途被杀）：跳过，和告警文件一样
                if isinstance(rec, dict) and rec.get("action") in ACTIONS and (rec.get("id") or rec.get("all")):
                    out.append(rec)
    except OSError:
        pass
    return out


def _action(kind: str, alert_id: str, before: str | None) -> dict:
    record = {"ts": now_iso(), "action": kind}
    if alert_id:
        record["id"] = str(alert_id)
    else:
        record["all"] = True
        record["before"] = before or now_iso()      # “全部”只管这一刻已存在的提醒：之后新来的仍然是未处理
    return record


def _save(record: dict, data_dir=None) -> dict:
    if not isinstance(record.get("id"), str) and record.get("all") is not True:
        raise ValueError("要说处理哪一条：给提醒的 id，或者 all=true")
    path = state_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def dismiss(alert_id: str = "", *, before: str | None = None, data_dir=None) -> dict:
    """记一条“已处理”（只追加）。给 id 消除这一条；不给就是这一刻已存在的全部（before 之后新来的不算）。"""
    return _save(_action("dismiss", alert_id, before), data_dir)


def restore(alert_id: str = "", *, before: str | None = None, data_dir=None) -> dict:
    """撤销“已处理”，提醒回到待处理。参数同 dismiss。"""
    return _save(_action("restore", alert_id, before), data_dir)


def is_dismissed(alert: dict, state: list[dict]) -> bool:
    """这条提醒现在算不算已处理：按记录的先后走，最后一条管到它的说了算（marks.load 的规矩）。
    “全部消除 / 恢复”按时间戳比（ts ≤ before 的才算“当时已存在”）。"""
    aid, ts = alert_id(alert), str(alert.get("ts") or "")
    hit = False
    for rec in state:
        if rec.get("id"):
            if rec["id"] == aid:
                hit = rec["action"] == "dismiss"
        elif rec.get("all") and ts <= str(rec.get("before") or ""):
            hit = rec["action"] == "dismiss"
    return hit


def view(alerts: list[dict], state: list[dict]) -> dict[str, list[dict]]:
    """提醒按处理状态分成两拨，新的在前：{"open": 还没处理的, "dismissed": 已处理的}。
    给出去的每一条都带 id（旧提醒用它的时间戳顶替，见 alert_id）：界面消除 / 恢复一条时要指着它。
    文件里的旧记录本身没有这个字段，也不去改它——在这里补上。"""
    out: dict[str, list[dict]] = {"open": [], "dismissed": []}
    for alert in sorted(alerts, key=lambda a: str(a.get("ts") or ""), reverse=True):
        shown = dict(alert)
        shown["id"] = alert_id(alert)
        out["dismissed" if is_dismissed(alert, state) else "open"].append(shown)
    return out
