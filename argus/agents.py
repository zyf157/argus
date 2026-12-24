"""本机装了哪些 AI 智能体、Argus 对每一个是什么状态——回答"我在用的 Agent 是不是都在被监视"。

能看见多少，取决于宿主自己开了多大的口子，分四档：

  已接入    宿主有 hook，Argus 已注册：每次工具调用都被独立记录，权限确认过程也看得见
  可接入    宿主有 hook，但还没注册：一条命令的事
  读本地记录  宿主没有可用的 hook：Argus 读它自己落在磁盘上的会话记录，事后分析（非独立采集）
  无法监视    既没有 hook，也没找到可读的本地记录

另有"暂未适配"：Argus 还没为它写接入代码，如实列出，不假装支持。
"""
from __future__ import annotations

import os
from pathlib import Path

from argus import coverage, hostlog, hosts, install, paths
from argus.report import pad
from argus.store import AuditLog

CONNECTED, CONNECTABLE, RECORDS, BLIND, UNADAPTED = "connected", "connectable", "records", "blind", "unadapted"
ORDER = {CONNECTED: 0, CONNECTABLE: 1, RECORDS: 2, BLIND: 3, UNADAPTED: 4}
BLOCKED = "已注册但没有运行：宿主把它标为“工作区 Hook 待审核”→ 在聊天窗口点“去审核”并信任，再新开会话"


def launcher() -> str:
    return "argus" if hosts.frozen() else "python -m argus"


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _recorded() -> dict[str, int]:
    """Argus 日志里每个宿主有多少条 hook 记录。注册了不等于在运行：有记录才算真的在运行。"""
    counts: dict[str, int] = {}
    try:
        for rec in AuditLog(paths.data_dir()).read_all():
            if rec.get("src") == "hook" and rec.get("harness") and not rec.get("_unchained"):
                counts[str(rec["harness"])] = counts.get(str(rec["harness"]), 0) + 1
    except Exception:
        return {}
    return counts


def scan(home: Path | None = None) -> list[dict]:
    status = {(r["harness"], r["scope"]): r for r in install.status()}
    blocked = {_norm(p["config"]) for p in coverage.zcode_pending_trust() if p["config"]}    # 注册了、却被宿主拦着不运行的
    recorded = _recorded()
    rows: list[dict] = []
    for host in hosts.HOSTS:
        found = hosts.installed(host, home)
        registered = [r for (hid, _), r in sorted(status.items()) if hid == host.id and r["installed"]]
        if host.family:
            state = CONNECTED if registered else CONNECTABLE
        else:
            state = RECORDS if host.records else BLIND
        records = hostlog.describe(host.records, home) if host.records else None
        try:
            version = host.version() if host.version else None
        except Exception:
            version = None
        rows.append({"id": host.id, "name": host.name, "vendor": host.vendor, "installed": bool(found), "evidence": found,
                     "version": version, "state": state, "scopes": [r["scope"] for r in registered],
                     "events": sorted({e for r in registered for e in r["events"]}), "tested": host.tested,
                     "blocked": [r["config"] for r in registered if r.get("config") and _norm(r["config"]) in blocked],
                     "seen": recorded.get(host.id, 0), "records": records, "note": host.note})
    for host_id, name, marker, note in hosts.UNADAPTED:
        found = hosts.evidence(marker, home)
        if found:
            rows.append({"id": host_id, "name": name, "vendor": "", "installed": True, "evidence": found, "version": None,
                         "state": UNADAPTED, "scopes": [], "events": [], "tested": False, "blocked": [], "seen": 0, "records": None,
                         "note": note})
    return sorted(rows, key=lambda r: (not r["installed"], ORDER[r["state"]], r["name"]))


def _records_text(records: dict | None) -> str:
    if not records:
        return ""
    return f"本地会话记录可读：{records['sessions']} 个会话（事后分析，非独立采集）"


def render(rows: list[dict], show_all: bool = False) -> str:
    out = ["本机的 AI 智能体 · Argus 的监视状态", ""]
    absent, silent = [], []
    for r in rows:
        if not r["installed"]:
            (absent if r["state"] == CONNECTABLE else silent).append(r["name"])
            if not show_all:
                continue
        name = r["name"] + (f" {r['version']}" if r["version"] else "")
        mark = {"connected": "✓", "connectable": "✗", "records": "!", "blind": "✗", "unadapted": "✗"}[r["state"]]
        where = "、".join({"user": "用户级", "workspace": "工作区级"}.get(s, s) for s in r["scopes"])
        if r["state"] == CONNECTED and r.get("blocked"):
            mark = "!"                                                  # 注册了不等于在运行：被宿主拦着的要看得出来
            detail = BLOCKED + f"（{where}，{len(r['events'])} 个事件）"
        elif r["state"] == CONNECTED and not r.get("seen"):
            mark = "!"                                                  # 注册了不等于在运行：一条记录都还没有，不能打勾
            detail = (f"已注册 hook（{where}，{len(r['events'])} 个事件），但日志里还没有 {r['name']} 的记录——"
                      "hook 在会话启动时加载：新开一个会话、让它做点事，再运行这个命令确认"
                      + ("" if r["tested"] else "；接入方式也还没有在真实会话里验证过"))
        elif r["state"] == CONNECTED:
            detail = f"已接入 · hook（{where}，{len(r['events'])} 个事件）" + ("" if r["tested"] else " · 接入方式尚未在真实会话里验证")
        elif r["state"] == CONNECTABLE:
            detail = f"有 hook 机制，尚未接入 → {launcher()} install --harness {r['id']}" + ("" if r["tested"] else "（接入方式尚未在真实会话里验证）")
        elif r["state"] == RECORDS:
            detail = "没有可用的 hook 机制 · " + _records_text(r["records"])
        elif r["state"] == UNADAPTED:
            detail = r["note"]
        else:
            detail = r["note"]
        out.append(f" {mark} {pad(name, 26)} {detail}")
        extra = _records_text(r["records"]) if r["state"] in (CONNECTED, CONNECTABLE) and r["records"] else ""
        if extra:
            out.append(f"   {' ' * 26} 兜底：{extra}")
    out.append("")
    if absent:
        out.append(f"未安装（装了之后可以接入）：{'、'.join(absent)}")
    if silent:
        out.append(f"未安装且没有 hook：{'、'.join(silent)}")
    blind = [r["name"] for r in rows if r["installed"] and r["state"] in (BLIND, UNADAPTED)]
    if blind:
        out.append(f"目前无法监视：{'、'.join(blind)}——这些 Agent 不会出现在 Argus 的报告里。")
    pending = [r["name"] for r in rows if r.get("blocked")]
    if pending:
        out.append(f"注册了但没有在运行：{'、'.join(pending)}——在被拦着的时间里，它们的操作不会被记录。")
    waiting = [r["name"] for r in rows if r["state"] == CONNECTED and not r.get("blocked") and not r.get("seen")]
    if waiting:
        out.append(f"注册了但还没有开始记录：{'、'.join(waiting)}——新开会话之后才会生效。")
    return "\n".join(out)
