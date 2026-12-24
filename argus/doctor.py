"""诊断：hook 装了没、会不会触发、日志能不能写、链是否完整、有没有盲区、本机还有哪些宿主没接入。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from argus import config, coverage, hookrunner, hostlog, hosts, install, paths
from argus.store import AuditLog

OK, WARN, FAIL = "ok", "warn", "fail"
MARK = {OK: "✓", WARN: "!", FAIL: "✗"}


def _harnesses_with_real_records(target: Path) -> set[str]:
    """日志里真的出现过哪些宿主的 hook 记录——出现过的，说明那边的接入是通的。"""
    try:
        return {str(r.get("harness")) for r in AuditLog(target).read_all()
                if r.get("src") == "hook" and r.get("event") in ("PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop")}
    except Exception:
        return set()


def _same_path_key(path: str) -> str:
    """比较两个配置文件路径时用的规范形式（Windows 不分大小写）。"""
    return os.path.normcase(os.path.abspath(path))


def _blocked_by_trust() -> list[dict]:
    """ZCode 日志里"工作区 Hook 待审核"的记录：注册了也被宿主拦着，一次都不会运行。"""
    try:
        return coverage.zcode_pending_trust()
    except Exception:
        return []


def run(data_dir=None, workspace: str | None = None) -> list[tuple[str, str, str]]:
    checks: list[tuple[str, str, str]] = []
    target = Path(data_dir) if data_dir else paths.data_dir()
    checks.append((OK if sys.version_info >= (3, 10) else FAIL, "Python",
                   f"{sys.version.split()[0]} · {sys.executable}"))
    cfg = config.load()
    rows = install.status(workspace)
    present = {h.id for h in hosts.HOOKABLE if hosts.installed(h)}          # 本机装了的宿主
    installed = [r for r in rows if r["installed"]]
    seen_harness = _harnesses_with_real_records(target)
    # ZCode 日志里"工作区 Hook 待审核"的记录：注册了也被宿主拦着，一次都不会运行
    blocked = {_same_path_key(p["config"]) for p in _blocked_by_trust() if p["config"]}
    for r in installed:                                                     # 已注册的：逐个作用域检查
        host = hosts.get(r["harness"])
        missing = []
        for hook in install.registered_hooks(install._load(Path(r["config"])), host):
            program = install.hook_target(hook)
            if program and not Path(program).exists():
                missing.append(program)
        level = FAIL if missing else (FAIL if not r["enabled"] else OK)
        detail = f"已注册 {len(r['events'])} 个事件 · {r['config']}"
        if host.family == "zcode" and not r["enabled"]:
            detail += " · 但 hooks.enabled 不是 true，不会运行"
        elif host.family == "copilot" and not r["enabled"]:
            detail += " · 但 Copilot 的 disableAllHooks 为 true，不会运行"
        if missing:
            detail += f" · hook 程序不存在：{', '.join(missing)}"
        if _same_path_key(r["config"]) in blocked:
            # 注册成功不等于会运行：ZCode 把工作区 hook 标成"待审核"，信任之前一条都不执行
            level = FAIL
            detail += " · 但 ZCode 把它拦着没有运行（工作区 Hook 待审核）——" + coverage.TRUST_FIX
        if host.id not in seen_harness:
            # 注册了、日志里却一条记录都没有：要么还没新开会话，要么被宿主拦着。这比笼统的"最近活动"更具体
            if level == OK:
                level = WARN
            detail += " · 日志里还没有这个宿主的记录（hook 在会话启动时加载：注册之后要新开会话）"
            if not host.tested:
                detail += "，接入方式也还没有在真实会话里验证过"
        checks.append((level, f"{host.name} / {r['scope']}", detail))
    for host in hosts.HOOKABLE:                                             # 装了但没注册的：一个宿主一行
        if host.id in present and host.id not in {r["harness"] for r in installed}:
            checks.append((OK, f"{host.name}", f"未接入 Argus（{host.user_config()}）"))
    if not installed:
        from argus.agents import launcher

        checks.append((FAIL, "Hook 注册", f"还没有把 Argus 的 hook 注册到任何宿主。运行：{launcher()} agents 查看怎么接入"))
    unhooked = [h for h in hosts.HOOKABLE if h.id in present and h.id not in {r["harness"] for r in installed}]
    if unhooked:
        checks.append((WARN, "宿主接入", f"本机的 {'、'.join(h.name for h in unhooked)} 支持 hook 但还没有接入 Argus——用它们的会话不会被独立记录"
                                         f"（argus agents 查看接入命令）"))
    readers = [d for d in (hostlog.describe(h.records) for h in hosts.HOSTS if h.records and hosts.installed(h)) if d and d["sessions"]]
    if readers:
        checks.append((OK, "宿主本地记录", "；".join(f"{hosts.label(d['adapter'])}：{d['sessions']} 个会话可读（非独立采集）" for d in readers)))
    # 自检：用一条样例事件走一遍记录链路（写到临时目录，不污染真实日志）
    try:
        with tempfile.TemporaryDirectory(prefix="argus-selftest-") as tmp:
            sample = {"hook_event_name": "PreToolUse", "session_id": "sess_selftest", "tool_name": "Bash",
                      "tool_input": {"command": "echo argus selftest"}, "tool_use_id": "call_selftest", "cwd": tmp,
                      "permission_mode": "build", "timestamp": "2026-01-01T00:00:00.000Z"}
            rec, out = hookrunner.run(json.dumps(sample).encode(), data_dir=Path(tmp), alerts=False)
            ok = rec is not None and AuditLog(Path(tmp)).verify().ok
            checks.append((OK if ok else FAIL, "记录链路自检", "样例事件已成功写入并通过哈希链校验" if ok else "写入或校验失败"))
    except Exception as exc:
        checks.append((FAIL, "记录链路自检", f"异常：{exc!r}"[:200]))
    # 数据目录与日志
    try:
        target.mkdir(parents=True, exist_ok=True)
        probe = target / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        writable, err = True, None
    except OSError as exc:
        writable, err = False, exc
    checks.append((OK if writable else FAIL, "数据目录", f"{target}" + ("" if writable else f" · 不可写：{err}")))
    log = AuditLog(target)
    all_records = log.read_all()
    verify = log.verify(all_records)
    records = [r for r in all_records if not r.get("_unchained")]
    hooks_only = [r for r in records if r.get("src") == "hook" and r.get("event") in ("PreToolUse", "PostToolUse")]
    checks.append((FAIL if not verify.ok else WARN if verify.forks else OK, "日志完整性",
                   f"{verify.count} 条记录 · 链头 #{verify.head_seq} {verify.head_hash[:12]}…" + ("" if verify.ok else f" · {'；'.join(verify.errors[:3])}")
                   + (f" · {len(verify.forks)} 处从旧链头重新续写（旧版本的缺陷，记录都在）" if verify.forks else "")))
    latest = records[-1].get("ts") if records else None
    if hooks_only:
        checks.append((OK, "最近活动", f"最近一次 hook 事件：{latest}"))
    elif installed:
        if blocked & {_same_path_key(r["config"]) for r in installed}:
            checks.append((FAIL, "最近活动", "hook 已注册，但 ZCode 把它拦着没有运行（工作区 Hook 待审核）——" + coverage.TRUST_FIX))
        else:
            checks.append((WARN, "最近活动", "hook 已注册，但日志里还没有任何工具调用记录。可能原因：注册后还没新开会话（hook 在会话启动时加载）；"
                                         "工作区级 hook 需要先在界面上确认信任；或 hook 运行失败。"))
    # 宿主日志里的 hook 失败与监视盲区
    try:
        cov = coverage.coverage(target)
        if cov["hook_failures"]:
            checks.append((WARN, "宿主侧 hook 失败", f"宿主日志里有 {cov['hook_failures']} 条 hook 失败记录（不一定都是 Argus 的，可用 --verbose 查看）"))
        if cov["total_calls"]:
            pct = 100.0 * (cov["total_calls"] - cov["missing_calls"]) / cov["total_calls"]
            level = OK if cov["missing_calls"] == 0 else (WARN if cov["unmonitored_sessions"] == 0 else FAIL)
            checks.append((level, "监视覆盖", f"宿主日志 {cov['total_calls']} 次工具调用，Argus 覆盖 {pct:.1f}% · "
                                              f"未监视会话 {cov['unmonitored_sessions']} 个（argus coverage 查看明细）"))
        else:
            checks.append((OK, "监视覆盖", f"宿主日志里暂无工具调用记录（{cov['log_dir']}）"))
    except Exception as exc:
        checks.append((WARN, "监视覆盖", f"无法读取宿主日志：{exc!r}"[:160]))
    checks.append((OK, "配置", f"guard={cfg['guard']} · alerts={cfg['alerts']} · alert_severity={cfg['alert_severity']} · notify={cfg['notify']}"))
    return checks


def render(checks: list[tuple[str, str, str]]) -> str:
    out = ["Argus 诊断"]
    for level, title, detail in checks:
        out.append(f" {MARK[level]} {title:<22} {detail}")
    bad = sum(1 for c in checks if c[0] == FAIL)
    warn = sum(1 for c in checks if c[0] == WARN)
    out.append("")
    out.append("结论：" + ("一切正常。" if not bad and not warn else f"{bad} 项失败，{warn} 项需要注意。"))
    return "\n".join(out)


if __name__ == "__main__":     # python -m argus.doctor
    print(render(run()))
