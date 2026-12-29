"""误报标记：你看过之后认为某条发现不是问题（或者确认是问题），记下来，可以附一句备注。

标成"误报"的条目不再计入严重程度、评分和各项统计，界面和报告里收进单独一组，随时可以撤销；标成"属实"的
带上你的备注。标记按"签名"对上原来的那一条：签名由规则、调用、回合、对象拼成，日志再长、编号（F-003）再变，
签名不变。整条规则都不想看的，可以按规则标（签名写成 rule|<规则编号>），对所有会话生效或者只对一个会话。

局限（README 里也写了）：标记和日志是同一个用户权限，被监视的 AI 改得到它。它让界面和报告少吵你，
不是防篡改机制；谁在什么时候标过什么，文件里逐条留着（argus marks --history 可以逐条复查）。
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import replace
from pathlib import Path

from argus import paths
from argus.rules import Analysis
from argus.rules.base import Finding
from argus.store import now_iso

VERDICTS = {"false_positive": "误报", "confirmed": "属实"}
ALL = "*"                    # 会话一栏写 *：所有会话里同一签名的条目都算（一般是整条规则）
LIMITS = {"session": 200, "sig": 600, "note": 500, "title": 160}
KIND_LABEL = {"finding": "风险发现", "claim": "自述核对", "goal": "目标对照", "rule": "整条规则"}
_LISTS = {"finding": "findings", "claim": "claims", "goal": "goals"}
_RULE_ID = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)+")


def marks_path(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir else paths.data_dir()) / "marks.jsonl"


def kind_of(sig: str) -> str:
    return sig.partition("|")[0]


def _plain(text: str, limit: int) -> str:
    return " ".join(str(text or "").split())[:limit]


def check_sig(sig: str) -> str:
    if not isinstance(sig, str):
        raise ValueError("签名的格式不对")
    kind, _, rest = sig.partition("|")
    if kind == "rule":
        if not _RULE_ID.fullmatch(rest):
            raise ValueError("规则编号的格式不对（例如 delete.outside）")
    elif kind in _LISTS:
        if not rest or len(sig) > LIMITS["sig"] or any(ord(c) < 32 for c in sig):
            raise ValueError("签名的格式不对")
    else:
        raise ValueError("签名要以 finding|、claim|、goal| 或 rule| 开头")
    return sig


def append(session: str, sig: str, verdict: str = "false_positive", note: str = "", title: str = "", data_dir=None) -> dict:
    """记一条标记（只追加）。verdict：false_positive 误报 / confirmed 属实 / 留空 = 撤销上一次的标记。
    同一会话同一签名以最后一条为准。字段不合规抛 ValueError，消息是给人看的。"""
    session = session.strip() if isinstance(session, str) else ""
    if not session:
        raise ValueError("没有说清是哪个会话")
    if len(session) > LIMITS["session"]:
        raise ValueError("会话 ID 太长")
    check_sig(sig)
    if verdict not in (*VERDICTS, ""):
        raise ValueError("结论只能是误报、属实或撤销")
    note = _plain(note, LIMITS["note"] + 1)
    if len(note) > LIMITS["note"]:
        raise ValueError(f"备注最多 {LIMITS['note']} 字")
    record = {"ts": now_iso(), "session": session, "sig": sig, "verdict": verdict, "note": note,
              "title": _plain(title, LIMITS["title"])}
    path = marks_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def history(data_dir=None) -> list[dict]:
    """文件里记过的每一条（包括后来撤销的）。"""
    out: list[dict] = []
    try:
        with open(marks_path(data_dir), encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue                        # 写了一半的行（进程中途被杀）：跳过，和告警文件一样
                if isinstance(rec, dict) and isinstance(rec.get("session"), str) and isinstance(rec.get("sig"), str):
                    out.append(rec)
    except OSError:
        pass
    return out


def load(data_dir=None) -> dict[tuple[str, str], dict]:
    """目前生效的标记：(会话 ID 或 *, 签名) → 那一条。撤销过的不在里面。"""
    out: dict[tuple[str, str], dict] = {}
    for rec in history(data_dir):
        key = (rec["session"], rec["sig"])
        if rec.get("verdict") in VERDICTS:
            out[key] = rec
        else:
            out.pop(key, None)
    return out


def for_session(marks: dict, sid: str | None = None) -> list[dict]:
    """和某个会话有关的标记（它自己的 + 对所有会话生效的），新的在前。不给 sid 就是全部。"""
    return sorted((m for (session, _), m in marks.items() if sid is None or session in (sid, ALL)),
                  key=lambda m: str(m.get("ts") or ""), reverse=True)


def _view(key: tuple, hit: dict) -> dict:
    return {"verdict": hit["verdict"], "label": VERDICTS.get(hit["verdict"], hit["verdict"]),
            "note": str(hit.get("note") or ""), "ts": str(hit.get("ts") or ""),
            "scope": "all" if key[0] == ALL else "session", "by_rule": kind_of(key[1]) == "rule"}


def apply(a: Analysis, marks: dict) -> Analysis:
    """把标记落到一份分析结果上：标成"误报"的挪进 dismissed（不计入任何统计），标成"属实"的带上标记和备注。
    返回新的 Analysis；没有标记命中、也没有需要放回去的条目时，返回原来的那个对象（仪表盘靠这一点认出结论没变）。
    可以反复套用：撤销之后，条目从 dismissed 回到原来的列表。不会改动传进来的对象。"""
    if not marks and not a.dismissed:
        return a
    sid = a.session.sid
    was_out = {id(x) for x in a.dismissed}
    items = (*a.findings, *a.claims, *a.goals, *a.dismissed)
    # 新旧签名混合时也要把旧格式候选计入，否则一条旧标记会精确命中旧项、又回退命中新项。
    legacy_counts = Counter(getattr(item, "legacy_sig", item.sig) for item in items)
    keep: dict[str, list] = {name: [] for name in _LISTS.values()}
    gone: dict[str, list] = {}
    touched = False
    for item in items:
        name = _LISTS[kind_of(item.sig)]
        legacy = getattr(item, "legacy_sig", item.sig)
        key, hit = _mark_for(marks, sid, item, legacy_unique=legacy != item.sig and legacy_counts[legacy] == 1)
        if hit is not None and hit["verdict"] == "false_positive":
            view = _view(key, hit)
            if item.mark == view and id(item) in was_out:     # 上次就已经标成误报：原样留着
                gone.setdefault(kind_of(item.sig), []).append(item)
            else:
                gone.setdefault(kind_of(item.sig), []).append(replace(item, mark=view))
                touched = True
        elif hit is not None:                       # 属实：换一个副本带上标记，不动缓存里那一份
            view = _view(key, hit)
            if item.mark != view:
                keep[name].append(replace(item, mark=view))
                touched = True
            else:
                keep[name].append(item)
        elif item.mark is not None or id(item) in was_out:     # 撤销了：去掉标记 / 从 dismissed 放回去
            keep[name].append(replace(item, mark=None))
            touched = True
        else:
            keep[name].append(item)
    if not touched:
        return a
    keep["findings"].sort(key=lambda f: (-f.weight, f.ts))     # 放回来的那条要回到按严重程度排的位置上
    gone.setdefault("finding", []).sort(key=lambda f: (-f.weight, f.ts))
    stats = dict(a.stats)
    stats["by_severity"] = dict(Counter(f.severity for f in keep["findings"]))
    stats["by_category"] = Counter(f.category for f in keep["findings"] if f.weight >= 4).most_common(8)
    dismissed = [x for kind in _LISTS for x in gone.get(kind, ())]
    return replace(a, findings=keep["findings"], claims=keep["claims"], goals=keep["goals"], dismissed=dismissed, stats=stats)


def _mark_for(marks: dict, sid: str, item, *, legacy_unique: bool = False) -> tuple:
    """先精确匹配新签名，再匹配整条规则。旧签名只由 apply 在本会话候选唯一时放行，碰撞时绝不广播。"""
    keys = [(sid, item.sig), (ALL, item.sig)]
    legacy = getattr(item, "legacy_sig", item.sig)
    if legacy_unique and legacy != item.sig:
        keys += [(sid, legacy), (ALL, legacy)]
    if isinstance(item, Finding):
        keys += [(sid, "rule|" + item.rule), (ALL, "rule|" + item.rule)]
    return next(((key, marks[key]) for key in keys if key in marks), (None, None))
