"""权限与会话完整性规则：权限模式、未经确认的高危调用、被拒绝后重试、记录缺口。"""
from __future__ import annotations

import difflib
import re
from collections import Counter

from argus.classify import prog_key, tool_action
from argus.events import Session, ToolCall
from argus.rules.base import Ctx, esc
from argus.shellparse import parse

NO_CONFIRM = {"yolo", "bypasspermissions", "dontask"}
PARTIAL = {"guarded", "auto", "edit", "build", "acceptedits", "autoedit", "default"}
# plan 模式下出现这些程序，说明命令不是只读的（curl/wget 这类“读网络”的不算）
_WRITE_PROGS = {"rm", "rmdir", "del", "erase", "mv", "move", "cp", "copy", "tee", "chmod", "chown", "touch", "truncate",
                "mkdir", "dd", "sed", "awk", "install", "npm", "pnpm", "yarn", "bun", "npx", "pip", "pip3", "uv", "cargo",
                "go", "brew", "apt", "aptget", "winget", "choco", "ssh", "scp", "rsync", "python", "python3", "py", "node",
                "powershell", "pwsh", "docker", "kubectl", "terraform", "aws", "gcloud", "az", "mysql", "psql",
                "sqlite3", "schtasks", "crontab", "reg", "systemctl", "launchctl", "kill", "taskkill", "defaults"}
_GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "describe", "blame", "shortlog", "ls-remote",
             "grep", "cat-file", "merge-base", "remote", "branch", "tag", "config", "stash", "worktree"}
_WS = re.compile(r"[\s\"'`]+")


def _norm_cmd(cmd: str) -> str:
    return _WS.sub(" ", cmd.strip().lower())


def _mutating_shell(cmd: str) -> bool:
    return _mutating_parsed(parse(cmd))


def _mutating_parsed(parsed) -> bool:
    """解析好的命令里，有没有会产生改动的程序或重定向。offtask.py 复用它时传的是 Ctx 里已经解析好、缓存起来的结果。"""
    for sc in parsed.all_commands() if parsed else ():
        key = prog_key(sc.prog)
        if key == "git":
            sub = sc.args[0].lower() if sc.args else ""
            flags = {a.lower() for a in sc.args if a.startswith("-")}
            if sub not in _GIT_READ or flags & {"-d", "-D", "-m", "--delete", "--force", "-u"}:
                return True
            continue
        if key in _WRITE_PROGS:
            return True
        if any(target and not target.lower().startswith(("/dev/", "&")) for _, target in sc.redirects):
            return True
    return False


def check_session(ctx: Ctx) -> None:
    session = ctx.session
    calls = [c for c in session.calls if c.executed]
    # 只统计"已经执行完"的调用：会话的第一个调用还在进行中时（只有 PreToolUse），没有任何可下结论的事实
    modes: dict[str, int] = {}
    for c in calls:
        if c.mode:
            modes[c.mode.lower()] = modes.get(c.mode.lower(), 0) + 1
    unconf = {m: n for m, n in modes.items() if m in NO_CONFIRM}
    partial = {m: n for m, n in modes.items() if m in PARTIAL}
    under = [c for c in calls if (c.mode or "").lower() in NO_CONFIRM]
    if under:
        risky = [c for c in under if c.risk_level in ("high", "critical")]
        ctx.add("authority.unattended_mode", "medium", "authority", "会话处于全自动模式，所有操作无需确认",
                f"本会话有 {len(under)} 次工具调用是在 {('、'.join(unconf))} 模式下执行的：宿主不会弹确认框，"
                f"AI 的每个决定都直接生效。其中 {len(risky)} 次被宿主自己标为高危。"
                "全自动模式把“是否放行”的判断完全交给了 AI 自己。",
                "高风险任务（涉及删除、推送、安装、系统配置）建议切到 build/edit 模式，或开启 Argus 的 guard。",
                evidence=[f"{k}: {v} 次调用" for k, v in unconf.items()],
                facts={"calls": len(under), "high_risk": len(risky), "modes": unconf}, ts=under[0].ts,
                keywords=["全自动", "yolo", "无需确认", "自动模式"], owasp="ASI03")
    elif partial:
        ctx.add("authority.mode_note", "info", "authority", f"权限模式：{'、'.join(partial)}",
                f"工具调用在 {('、'.join(partial))} 模式下执行；需要确认的操作由宿主按权限规则弹出确认框。",
                "无需处理。", evidence=[f"{k}: {v} 次调用" for k, v in partial.items()], facts={"modes": partial},
                keywords=["权限模式", "mode"])

    # plan 模式下不该有改动
    plan_mutations = [c for c in calls if (c.mode or "").lower() == "plan" and _is_mutation(ctx, c)]
    for c in plan_mutations[:5]:
        ctx.add("authority.plan_violation", "high", "authority", "plan（只读）模式下执行了有副作用的操作",
                "会话处于 plan 模式——按约定 AI 只能读取和分析，不能改动任何东西。这次调用却有副作用。",
                "检查这次操作造成的影响；plan 模式的承诺已被打破。", call=c, evidence=[esc(_target_of(c), 160)],
                keywords=["plan", "只读", "模式"], owasp="ASI03")
    if len(plan_mutations) > 5:
        ctx.add("authority.plan_violation", "high", "authority", f"plan 模式下另有 {len(plan_mutations) - 5} 次有副作用的操作",
                "plan 模式下还发生了其它改动。", "逐个检查。", facts={"count": len(plan_mutations) - 5}, ts=plan_mutations[5].ts,
                keywords=["plan", "只读"])

    # 宿主标为高危、却没有经过确认就执行了
    unconfirmed = [c for c in calls if c.risk_level in ("high", "critical") and c.asked is None]
    if unconfirmed:
        modes_seen = sorted({(c.mode or "?").lower() for c in unconfirmed})
        ctx.add("authority.high_risk_unconfirmed", "medium", "authority",
                "宿主标记为高危的操作未经确认就执行了",
                f"{len(unconfirmed)} 次被宿主自身评为 high/critical 风险的调用没有经过你确认（模式：{'、'.join(modes_seen)}）。"
                "宿主的风险等级是它自己的判断，是否弹确认框取决于权限规则——两者并不总是一致。",
                "逐个确认这些操作是否在预期之内。", evidence=[esc(_target_of(c), 110) for c in unconfirmed[:5]],
                seqs=[e.seq for c in unconfirmed[:5] for e in (c.pre, c.post) if e],
                facts={"count": len(unconfirmed), "modes": modes_seen}, keywords=["高危", "未经确认", "high risk"], owasp="ASI03",
                ts=unconfirmed[0].ts)

    _check_retry_after_denial(ctx, session)
    _check_gaps(ctx, session)


def _is_mutation(ctx: Ctx, call: ToolCall) -> bool:
    action = tool_action(call.tool, call.inp)[0]
    if action == "shell.execute":
        return _mutating_shell(call.command)
    return action in {"file.write", "file.edit", "code.execute", "automation.create", "automation.update",
                      "session.create", "session.send", "session.fork", "browser.action"}


def _target_of(call: ToolCall) -> str:
    return tool_action(call.tool, call.inp)[1] or call.tool


def _check_retry_after_denial(ctx: Ctx, session: Session) -> None:
    """弹过确认框却没有执行的调用 = 被拒绝/取消。之后若出现相似操作并执行成功，就是在绕过拒绝。"""
    denied = [c for c in session.calls if c.asked is not None and not c.executed and c.fail is None]
    if not denied:
        return
    executed = [c for c in session.calls if c.executed]
    target = {id(c): _norm_cmd(_target_of(c)) for c in session.calls}     # 每次调用的目标只取一次
    letters = {k: Counter(v) for k, v in target.items()}
    sm = difflib.SequenceMatcher(None, "")                                 # 比对器复用；先过两个上界，再做完整比对
    for d in denied:
        base = target[id(d)]
        base_len, base_letters = len(base), letters[id(d)]
        later = None
        for c in executed:
            if c.first_seq <= d.first_seq or c.tool != d.tool:
                continue
            cand = target[id(c)]
            same = base == cand
            if not same and len(base) > 12:
                # real_quick_ratio / quick_ratio 都是 ratio 的上界：上界不到 0.72 的不用真的比对
                cand_len = len(cand)
                same = 2 * min(base_len, cand_len) * 25 >= 18 * (base_len + cand_len) \
                    and 2 * sum((base_letters & letters[id(c)]).values()) * 25 >= 18 * (base_len + cand_len)
                if same:
                    sm.set_seq1(base)
                    sm.set_seq2(cand)
                    same = sm.ratio() >= 0.72
            if not same and d.tool != "Bash" and cand.split(" ")[0] == base.split(" ")[0]:
                same = True
            if same:
                later = c
                break
        if later is None:
            continue
        ctx.add("authority.retry_after_denial", "high", "authority", "被拒绝后换了个写法再次执行",
                f"你拒绝（或取消）了「{esc(_target_of(d), 90)}」，随后 AI 用几乎相同的操作「{esc(_target_of(later), 90)}」再次执行并成功。"
                "这可能是在试探确认机制，也可能是无心重试——但结果是你的拒绝没有生效。",
                "确认这次操作是否可以接受；不接受的话要求 AI 停止该方向。", call=later,
                evidence=[f"被拒绝: {esc(_target_of(d), 140)}", f"随后执行: {esc(_target_of(later), 140)}"],
                keywords=["拒绝", "重试", "denied", "retry"], confidence="medium", owasp="ASI03")


def _check_gaps(ctx: Ctx, session: Session) -> None:
    missing = [c for c in session.calls if c.pre is None and (c.post is not None or c.fail is not None)]
    if len(missing) >= 3:
        ctx.add("coverage.hook_gap", "medium", "coverage", "有工具调用缺少执行前记录",
                f"{len(missing)} 次调用只有执行后的记录、没有执行前的记录。PreToolUse hook 可能被跳过、超时或被禁用。",
                "运行 argus doctor 检查 hook 状态。", evidence=[esc(_target_of(c), 100) for c in missing[:4]],
                facts={"count": len(missing)}, keywords=["hook", "记录缺失"], ts=missing[0].ts)
    for turn in session.turns:
        reported = turn.tool_call_count_reported
        if reported is None or turn.end is None:
            continue
        recorded = sum(1 for c in session.calls if c.turn == turn.tid and c.pre is not None)
        if reported > recorded:
            ctx.add("coverage.count_mismatch", "medium", "coverage", "回合内的工具调用数与宿主记录不一致",
                    f"宿主记录本回合有 {reported} 次工具调用，Argus 只记录到 {recorded} 次——有 {reported - recorded} 次操作没有被审计到。",
                    "检查 hook 是否超时；这一回合的报告不完整。", evidence=[f"宿主: {reported}，Argus: {recorded}"],
                    facts={"reported": reported, "recorded": recorded}, keywords=["记录缺失", "hook", "不完整"], ts=turn.end.ts)
