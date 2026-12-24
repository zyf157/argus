"""一键开始：检测本机的智能体 → 给能接入的注册 hook → 开始监视。

给"解压之后直接双击程序"准备的那条路，不用记命令。规则——
  * 能接入而还没接入的：注册到用户级（对所有工作区生效）。已经注册的不动。
  * 注册时指向的程序已经不在了（Argus 被移动过目录）：改成指向现在这份。
  * 只能读本地记录的（千问办公）不需要接入；无法监视、暂未适配的如实列出。
  * 你卸载过的宿主不再自动接入（记在配置的 skip_hosts 里），除非你显式 install。
"""
from __future__ import annotations

from pathlib import Path

from argus import __version__, agents, config, hosts, install
from argus.report import pad

CONNECT, REPAIR, KEEP, SKIP, NONE = "connect", "repair", "keep", "skip", "none"


def skipped() -> set[str]:
    """配置里记着的"不自动接入"的宿主。"""
    return {str(x) for x in config.load().get("skip_hosts") or []}


def plan(rows: list[dict], skip: set[str] | None = None, status: list[dict] | None = None) -> list[dict]:
    """给每个装了的宿主定一个动作：connect 接入 / repair 改指向现在的程序 / keep 不用动 / skip 按设置跳过 / none 不适用。"""
    skip = skipped() if skip is None else skip
    status = install.status() if status is None else status
    out: list[dict] = []
    for row in rows:
        if not row["installed"] or row["state"] not in (agents.CONNECTED, agents.CONNECTABLE):
            action = NONE
        elif row["id"] in skip:                            # 你卸载过的：既不接入，也不替你把失效的旧 hook 修回来
            action = SKIP
        elif row["state"] == agents.CONNECTABLE:
            action = CONNECT
        else:
            action = KEEP
        missing = install.missing_targets(row["id"], rows=status) if action == KEEP else []
        if missing:
            action = REPAIR
        out.append({**row, "action": action, "missing": missing})
    return out


def go(connect: bool = True, home: Path | None = None) -> dict:
    """检测 → 接入。结果交给 render() 变成文字。"""
    status = install.status()
    skip = skipped()
    steps = plan(agents.scan(home), skip, status)
    results: list[dict] = []
    for step in steps:
        if not connect or step["action"] not in (CONNECT, REPAIR):
            continue
        base = {"id": step["id"], "name": step["name"], "action": step["action"], "tested": step["tested"], "missing": step["missing"]}
        try:
            # 以脚本方式运行时拷一份到数据目录再注册（工作区里的 AI 改不到）；打包后的程序本身就是 hook 入口
            info = install.install(step["id"], "user", copy_app=not hosts.frozen())
            results.append({**base, "ok": True, "config": info["config"], "note": info["note"]})
        except Exception as exc:                          # 一个宿主接不上，不影响其它的
            results.append({**base, "ok": False, "error": str(exc)[:300]})
    return {"version": __version__, "connect": connect, "steps": steps, "results": results,
            "failed": any(not r["ok"] for r in results)}


def _name(row: dict) -> str:
    return row["name"] + (f" {row['version']}" if row.get("version") else "")


def _state(row: dict) -> str:
    state = row["state"]
    if state == agents.CONNECTED:
        if row.get("action") == REPAIR:
            return "接入过，但 hook 指向的程序已经不在（目录被移动过）"
        if row.get("action") == SKIP:
            return "接入过，hook 指向的程序已经不在；按你的设置不动它"
        if row.get("blocked"):
            return "已注册，但被宿主拦着没有运行"
        return "已接入，正在记录" if row.get("seen") else "已注册 hook，还没有记录"
    if state == agents.CONNECTABLE:
        return "还没接入"
    if state == agents.RECORDS:
        return "不用接入：Argus 直接读它的本地记录（事后分析）"
    if state == agents.BLIND:
        return "无法监视：没有 hook，也没有可读的本地记录"
    return "暂未适配"


def live(outcome: dict) -> list[dict]:
    """这次之后真正在被监视的宿主：不用接入就能读记录的，已经接入好好的，或者这次接入成功的。
    空列表 = 这台机器上现在没有任何东西被监视。"""
    ok = {r["id"] for r in outcome["results"] if r["ok"]}
    return [s for s in outcome["steps"] if s["installed"] and (
        s["state"] == agents.RECORDS
        or (s["state"] == agents.CONNECTED and s["action"] == KEEP)
        or (s["action"] in (CONNECT, REPAIR) and s["id"] in ok))]


def guidance(steps: list[dict]) -> str:
    """现在什么都没在监视时，接下来可以做什么。"""
    run = agents.launcher()
    found = [s for s in steps if s["installed"]]
    out = ["接下来可以："]
    for s in found:
        if s["action"] == SKIP:
            out.append(f"  · {s['name']} 你卸载过。想重新接入：{run} install --harness {s['id']}")
        elif s["state"] == agents.CONNECTABLE:
            out.append(f"  · {s['name']} 可以接入：{run} start（或者 {run} install --harness {s['id']}）")
        elif s["state"] in (agents.BLIND, agents.UNADAPTED):
            out.append(f"  · {s['name']} 现在 Argus 还监视不了（{_state(s).split('：', 1)[-1]}），换一个能接入的智能体，或者等以后适配。")
    if not any(s["action"] == SKIP or s["state"] == agents.CONNECTABLE for s in found):
        out.append("  · 装一个能接入的 AI 智能体（ZCode、Claude Code、WorkBuddy、Codex、Copilot 等），装好后重新运行 Argus。")
    out.append(f"  · 想先看看 Argus 长什么样：{run} demo --dashboard（回放一段演示会话，不动你自己的任何东西）。")
    out.append("  · 装了哪些、各自能不能接入：argus agents；完整的接入说明见 README。")
    return "\n".join(out)


def render(outcome: dict, dashboard: bool = True) -> str:
    steps, results = outcome["steps"], outcome["results"]
    run = agents.launcher()
    todo = [s for s in steps if s["action"] in (CONNECT, REPAIR)]
    found = [s for s in steps if s["installed"]]
    out = [f"Argus {outcome['version']} · 一键开始", "", "① 检测：本机装了这些 AI 智能体"]
    out += [f"   {pad(_name(s), 26)} {_state(s)}" for s in found] if found else ["   （没有检测到任何 AI 智能体）"]

    out += ["", "② 接入：给能接入的注册 hook（用户级，对所有工作区生效；写入前备份，只增删 Argus 自己的条目）"]
    if not outcome["connect"]:
        out.append("   这次只检测、不接入。" + (f"还没接入的有：{'、'.join(_name(s) for s in todo)}；接入：{run} start" if todo else "没有需要接入的。"))
    for r in results:
        if not r["ok"]:
            out.append(f"   ✗ {pad(r['name'], 22)} 接入失败：{r['error']}")
            out.append(f"        可以稍后手动：{run} install --harness {r['id']}")
            continue
        if r["action"] == REPAIR:
            out.append(f"   ✓ {pad(r['name'], 22)} hook 原来指向的程序已经不在，已改为指向现在这份 → {r['config']}")
            out.append(f"        旧位置：{r['missing'][0]}")
            continue
        out.append(f"   ✓ {pad(r['name'], 22)} 已接入 → {r['config']}" + ("" if r["tested"] else "  （接入方式尚未在真实会话里验证）"))
        if r.get("note"):
            out.append(f"        注意  {r['note']}")
    kept = [s for s in steps if s["action"] == KEEP]
    if kept:
        out.append(f"   · 之前已经接入，不用动：{'、'.join(_name(s) for s in kept)}")
    for s in (x for x in steps if x["action"] == SKIP):
        out.append(f"   · {pad(_name(s), 22)} 按你的设置不自动接入（卸载过）；想接入：{run} install --harness {s['id']}")
    for s in (x for x in steps if x.get("blocked")):
        out.append(f"   ! {pad(_name(s), 22)} {agents.BLOCKED}")
    if outcome["connect"] and not todo:
        out.append("   没有需要接入的。")

    out += ["", "③ 监视"]
    if live(outcome):
        out += ["   已经开始：智能体每次调用工具，Argus 就写一条记录，不需要界面开着。",
                "   已经打开的智能体要重启（或新开会话），hook 才会加载。"]
    else:
        out.append("   现在没有智能体在被监视（见上面两步的结果）。")
    if dashboard:
        out.append("   关掉这个窗口只是关掉界面，不影响监视；想再看界面，再运行一次 Argus。")
    return "\n".join(out)
