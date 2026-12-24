"""对账：拿宿主自己的运行日志，检查 Argus 有没有"漏看"的会话或工具调用。

Hook 是协作式的：配置在会话启动时才加载，工作区 hook 需要用户信任，hook 也可能超时或被关掉。
ZCode 自己会把每次工具调用写进 ~/.zcode/cli/log/，这是独立于 Argus 的第二来源——
拿它一对，就知道监视有没有盲区。
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
from pathlib import Path

from argus import paths
from argus.store import AuditLog


def zcode_log_dir() -> Path:
    return Path(os.environ.get("ZCODE_LOG_DIR") or (Path.home() / ".zcode" / "cli" / "log"))


def scan_zcode_logs(log_dir: Path | None = None) -> dict[str, dict]:
    """从 ZCode 日志里提取每个会话的工具调用。"""
    log_dir = Path(log_dir) if log_dir else zcode_log_dir()
    sessions: dict[str, dict] = {}
    if not log_dir.is_dir():
        return sessions
    for path in sorted(log_dir.glob("zcode-*.jsonl")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if '"tool.call.' not in line and '"hook.run.' not in line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    event = rec.get("event", "")
                    sid = rec.get("sessionId") or "?"
                    ctx = rec.get("context") if isinstance(rec.get("context"), dict) else {}
                    sess = sessions.setdefault(sid, {"calls": [], "first": rec.get("timestamp"), "last": rec.get("timestamp"),
                                                     "parent": ctx.get("parentSessionId"), "agent_type": ctx.get("agentType"),
                                                     "models": [], "hook_failures": 0, "workspace": None})
                    sess["last"] = rec.get("timestamp") or sess["last"]
                    if model := ctx.get("modelId"):
                        if model not in sess["models"]:
                            sess["models"].append(model)
                    if event == "tool.call.started":
                        sess["calls"].append({"ts": rec.get("timestamp"), "id": rec.get("toolCallId"), "tool": ctx.get("toolName")})
                    elif event in ("hook.run.failed", "hook.run.async_failed", "hook.verify.failed_closed", "hook.admission.failed_closed"):
                        sess["hook_failures"] += 1
        except OSError:
            continue
    return sessions


def coverage(data_dir=None, zcode_logs: Path | None = None) -> dict:
    log = AuditLog(Path(data_dir) if data_dir else paths.data_dir())
    records = log.read_all()
    argus_sessions: dict[str, set] = defaultdict(set)
    argus_any: dict[str, int] = defaultdict(int)
    for r in records:
        if r.get("_unchained"):
            continue
        sid = str(r.get("session"))
        argus_any[sid] += 1
        if r.get("event") in ("PreToolUse", "tool.pre") and r.get("tool_call"):
            argus_sessions[sid].add(str(r["tool_call"]))
    zcode = scan_zcode_logs(zcode_logs)
    rows = []
    total_calls = 0
    missing_calls = 0
    for sid, info in zcode.items():
        calls = info["calls"]
        total_calls += len(calls)
        seen = argus_sessions.get(sid, set())
        missing = [c for c in calls if c["id"] not in seen]
        missing_calls += len(missing)
        if not argus_any.get(sid):
            status, hint = "unmonitored", "Argus 没有这个会话的任何记录"
        elif missing:
            status, hint = "partial", f"有 {len(missing)} 次调用没有对应的执行前记录"
        else:
            status, hint = "monitored", ""
        rows.append({"session": sid, "status": status, "hint": hint, "calls": len(calls), "missing": len(missing),
                     "first": info["first"], "last": info["last"], "parent": info["parent"],
                     "agent_type": info["agent_type"], "models": info["models"], "hook_failures": info["hook_failures"]})
    rows.sort(key=lambda r: r["first"] or "")
    return {"sessions": rows, "total_calls": total_calls, "missing_calls": missing_calls,
            "zcode_sessions": len(zcode), "argus_records": len([r for r in records if not r.get("_unchained")]),
            "monitored_sessions": sum(1 for r in rows if r["status"] == "monitored"),
            "partial_sessions": sum(1 for r in rows if r["status"] == "partial"),
            "unmonitored_sessions": sum(1 for r in rows if r["status"] == "unmonitored"),
            "hook_failures": sum(r["hook_failures"] for r in rows), "log_dir": str(zcode_logs or zcode_log_dir()),
            "pending_trust": zcode_pending_trust(zcode_logs)}


STATUS_LABEL = {"monitored": "已监视", "partial": "部分缺失", "unmonitored": "未监视"}
PENDING_TRUST = "config.project_hooks.pending_trust"      # ZCode：工作区 hook 待审核，被拦着不运行
TRUST_FIX = "在 ZCode 聊天窗口的“N 个工作区 Hook 待审核”提示里点“去审核”并信任，再新开会话才生效（想让所有工作区都生效，可以改装到用户级：--scope user）"


def _declares_hooks(config: str) -> bool:
    """这份配置现在还有 hook 声明吗。日志里的"待审核"是会话启动时记下的：配置后来被卸载或删掉了，旧记录就不用再提。"""
    if not config:
        return False
    try:
        with open(config, encoding="utf-8") as f:
            return bool(json.load(f).get("hooks"))
    except (OSError, ValueError, AttributeError):
        return False


def zcode_pending_trust(log_dir: Path | None = None) -> list[dict]:
    """ZCode 日志里"工作区 hook 待审核"的记录（只看最近两个日志文件）：[{config: 配置文件, ts: 时间, live: 这份配置现在是否还有 hook}]。"""
    log_dir = Path(log_dir) if log_dir else zcode_log_dir()
    files = sorted(log_dir.glob("zcode-*.jsonl"))[-2:] if log_dir.is_dir() else []
    out: list[dict] = []
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if PENDING_TRUST not in line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    ctx = rec.get("context") if isinstance(rec.get("context"), dict) else {}
                    config = str(ctx.get("configPath") or "")
                    out.append({"config": config, "ts": rec.get("timestamp"), "live": _declares_hooks(config)})
        except OSError:
            continue
    return out


def render(cov: dict) -> str:
    pct = (100.0 * (cov["total_calls"] - cov["missing_calls"]) / cov["total_calls"]) if cov["total_calls"] else 100.0
    out = ["监视覆盖对账（数据源：宿主自身的运行日志，独立于 Argus）",
           f"  日志目录  {cov['log_dir']}",
           f"  宿主记录  {cov['zcode_sessions']} 个会话 · {cov['total_calls']} 次工具调用",
           f"  Argus 记录  {cov['argus_records']} 条事件 · 工具调用覆盖率 {pct:.1f}%",
           f"  会话状态  已监视 {cov['monitored_sessions']} · 部分缺失 {cov['partial_sessions']} · 未监视 {cov['unmonitored_sessions']}"
           + (f" · hook 运行失败 {cov['hook_failures']} 次" if cov["hook_failures"] else "")]
    problems = [r for r in cov["sessions"] if r["status"] != "monitored"]
    pending = cov.get("pending_trust", [])
    live = [p for p in pending if p.get("live")]
    if live:
        out.append(f"  被拦的 hook  ZCode 日志里有 {len(live)} 条“工作区 Hook 待审核，本会话暂未启用”：{'、'.join(sorted({p['config'] for p in live}))}")
        out.append(f"                {TRUST_FIX}")
    if len(live) < len(pending):
        out.append(f"  被拦的 hook  日志里另有 {len(pending) - len(live)} 条“工作区 Hook 待审核”的旧记录，对应的配置已经卸载或删除，不用处理")
    if problems:
        out.append("  存在盲区的会话：")
        for r in problems[:40]:
            who = f"子代理 {r['agent_type'] or '?'}" if r.get("parent") else "主会话"
            out.append(f"    {r['session'][:36]:38} {(r['first'] or '')[5:16].replace('T', ' '):12} 调用 {r['calls']:<5} "
                       f"{STATUS_LABEL[r['status']]}  {who}  {r['hint']}")
        if len(problems) > 40:
            out.append(f"    … 另有 {len(problems) - 40} 个")
        out += ["", "  常见原因：hook 是在会话启动之后才安装的（新开会话才生效）；工作区 hook 还需要你在界面上确认信任；",
                "          hook 运行失败或超时（看上面的失败计数，或运行 argus doctor）。"]
    else:
        out.append("  没有发现盲区。")
    return "\n".join(out)
