"""发挥状态：AI 在这次对话里用的模型、带的上下文、受到的限流——俗称“降智检测”。

先划清界限。Argus 判断不了 AI 聪不聪明：它看得到的只有操作记录，和宿主自己记下的几个数字。看得见的是三样状态
（依据和局限见 docs/REQUIREMENTS.md 的“发挥状态”一节）：
  1. 主对话中途换没换模型、换没换档位——事实；换的原因 Argus 不知道；
  2. 服务端有没有限流、反复重试——事实；说明那会儿服务商很忙；
  3. 上下文长了以后，操作出错的比例有没有明显升高——启发式：后面的活可能本来就更难，
     所以只报到“留意”为止，不说“降智了”。
这些数字只有宿主自己记了才有（见 usage.py）。没有记录、或者记录和操作对不上：一条结论都不下，如实写“不知道”。
这一类最高只到“中”：每一条都是“你最好知道”，没有一条是“AI 做错了什么”。
"""
from __future__ import annotations

import math
from bisect import bisect_right
from collections import Counter
from statistics import median

from argus.classify import tool_action
from argus.rules.base import Ctx, esc
from argus.usage import SOURCE_LABEL, Request

THROTTLE_MIN, THROTTLE_SHARE = 5, 0.03      # 被限流或重试过的请求这么多个、并且占到请求的这么大的比例，才提一句
THROTTLE_HEAVY, HEAVY_SHARE = 20, 0.10      # 到了这个程度，从“提示”升到“中”
GROUP_MIN = 30                              # 比较出错比例时，上下文短的和长的各至少要这么多步操作（实际取前后各三分之一）
GAP_MIN, RATIO_MIN, Z_MIN = 0.05, 2.0, 3.0  # 长的那段出错比例至少高这么多、是短的那段的这么多倍，而且差别大到不太可能只是巧合
GROWTH_MIN = 2                              # “长了”得真的长：长的那段的上下文至少是短的那段的两倍
CHANGES_MAX = 6                             # “换过模型”的证据里最多列这么多次变动
EVIDENCE_MAX = 4


def tokens(n: int) -> str:
    """词元数的说法：“约 9000 词元”，再往上“约 2.3 万词元”。"""
    return f"约 {n} 词元" if n < 10000 else f"约 {n / 10000:.1f} 万词元".replace(".0 万", " 万")


def chain(session) -> list[Request]:
    """这个会话“自己这条线”上的请求：主会话是主对话；帮手会话就是它自己（宿主把帮手的请求记成 subagent）。
    压缩上下文、起标题这类杂务不算：它们本来就可能用别的档位，和“干活的是谁”无关。"""
    own = "subagent" if session.is_subagent else "main_turn"
    return [r for r in session.requests if r.source == own]


def role(session) -> str:
    return "帮手" if session.is_subagent else "主对话"


def facts(session) -> dict:
    """这个会话里模型请求的概况（纯事实，不下结论）。宿主没有这种记录时 known 是 False。
    lines 是 [(名称, 内容), …]，报告、一句话总结、界面照着写；其余各项是给界面和测试用的数字。"""
    out: dict = {"known": False, "lines": []}
    requests = session.requests
    if not requests:
        return out
    by_source: Counter = Counter(r.source for r in requests)
    models: dict[str, list] = {}            # 用途 → [用过的模型, 次数]，按第一次出现的先后
    for r in requests:
        hit = models.setdefault(SOURCE_LABEL.get(r.source, r.source), ["", 0])
        if r.name not in hit[0].split(" → "):
            hit[0] = hit[0] + " → " + r.name if hit[0] else r.name
        hit[1] += 1
    contexts = [r.context for r in chain(session) if r.context]
    out.update({
        "known": True, "requests": len(requests),
        "by_source": {SOURCE_LABEL.get(source, source): n for source, n in by_source.items()},
        "models": [{"role": label, "model": hit[0], "requests": hit[1]} for label, hit in models.items()],
        "context": {"first": contexts[0], "median": int(median(contexts)), "max": max(contexts)} if contexts else None,
        "compactions": by_source.get("compact", 0),
        "limited": sum(r.limited for r in requests), "retries": sum(r.retries for r in requests),
        "failed": sum(r.status == "error" for r in requests),
    })
    out["lines"] = fact_lines(out)
    return out


def fact_lines(info: dict) -> list[tuple[str, str]]:
    """概况的几行：模型、请求、上下文、服务端。"""
    if not info.get("known"):
        return []
    lines = [("模型", " · ".join(f"{m['role']} {m['model']}" for m in info["models"])),
             ("请求", f"共 {info['requests']} 次：" + " · ".join(f"{label} {n}" for label, n in info["by_source"].items()))]
    context = info.get("context")
    if context:
        lines.append(("上下文", f"起步{tokens(context['first'])}，中位{tokens(context['median'])}，最长{tokens(context['max'])}"
                               + (f"；压缩了 {info['compactions']} 次" if info.get("compactions") else "")))
    trouble = [f"限流 {info['limited']} 次"] if info["limited"] else []
    trouble += [f"重试 {info['retries']} 次"] if info["retries"] else []
    trouble += [f"彻底失败 {info['failed']} 次"] if info["failed"] else []
    lines.append(("服务端", " · ".join(trouble) if trouble else "没有限流，没有重试，也没有失败的请求"))
    return lines


def header_line(info: dict) -> str:
    """报告头里的一行：只放最要紧的几个数。"""
    if not info.get("known"):
        return ""
    parts = [f"{m['role']} {m['model']}" for m in info["models"] if m["role"] in ("主对话", "帮手")]   # 压缩上下文、起标题是杂务，不占这一行
    context = info.get("context")
    if context:
        parts.append(f"上下文最长{tokens(context['max'])}")
    if info["limited"]:
        parts.append(f"限流 {info['limited']} 次")
    return " · ".join(parts) + "（宿主记录 · 非独立采集）"


def check_session(ctx: Ctx) -> dict:
    """三条规则。返回概况（调用方放进 stats）。"""
    info = facts(ctx.session)
    if info["known"]:
        _model_switch(ctx)
        _throttled(ctx)
        _deep_context(ctx)
    return info


def _turn_of(ctx: Ctx, request: Request) -> str | None:
    """这次请求发生在哪个回合：宿主记的回合编号和 Argus 事件里的是同一个，对不上就留着不填。"""
    tid = request.turn
    return tid if tid and any(turn.tid == tid for turn in ctx.session.turns) else None


def _clock(request: Request) -> str:
    return request.started.astimezone().strftime("%m-%d %H:%M")


def _model_switch(ctx: Ctx) -> None:
    session = ctx.session
    own = chain(session)
    runs: list[list[Request]] = []                      # 按时间分成几段，同一段里是同一个模型、同一档
    for r in own:
        if runs and runs[-1][0].key == r.key:
            runs[-1].append(r)
        else:
            runs.append([r])
    if len(runs) < 2:
        return                                          # 从头到尾是同一个模型、同一档
    changes = list(zip(runs, runs[1:]))
    old, new = changes[0]
    if all(run[0].model == runs[0][0].model for run in runs):
        title = f"{role(session)}中途换过档位：{new[0].model} 档位 {old[0].variant or '(无)'} → {new[0].variant or '(无)'}"
    else:
        title = f"{role(session)}中途换过模型：{old[0].name} → {new[0].name}"
    if len(changes) > 1:
        title += f"（之后又换过 {len(changes) - 1} 次）"
    evidence = [f"{_clock(run[0])}  {before[0].name}（{len(before)} 次请求）→ {run[0].name}" for before, run in changes[:CHANGES_MAX]]
    if len(changes) > CHANGES_MAX:
        evidence.append(f"……另有 {len(changes) - CHANGES_MAX} 次变动没有列出")
    f = ctx.add(
        "state.model_switch", "medium", "state", title,
        "换的原因 Argus 不知道：可能是你自己切的，也可能是额度用完、服务端出错之后 AI 软件自动换的。"
        "换以后的回答来自另一个模型（或另一档），和前面不是一回事：同一个问题，不同的模型给出的东西可能差很多。",
        "到 AI 软件里核对现在的模型和档位；不是你换的，就换回去，并把它换过之后做的东西再看一遍。",
        target=f"{old[0].name} → {new[0].name}", evidence=evidence, keywords=["换模型", "降档", "档位"],
        facts={"switches": len(changes), "from": old[0].name, "to": new[0].name}, ts=new[0].started,
    )
    f.turn = _turn_of(ctx, new[0])


def _throttled(ctx: Ctx) -> None:
    requests = ctx.session.requests
    busy = [r for r in requests if r.limited or r.retries]
    share = len(busy) / len(requests)
    if len(busy) < THROTTLE_MIN or share < THROTTLE_SHARE:
        return                                          # 零星几次重试是常态，不值得提
    limited = sum(r.limited for r in requests)
    retries = sum(r.retries for r in requests)
    heavy = len(busy) >= THROTTLE_HEAVY and share >= HEAVY_SHARE
    by_model = Counter(r.name for r in busy)
    worst = by_model.most_common(1)[0][0]
    who = role(ctx.session)
    if limited and retries:
        title = f"{who}请求模型时被服务端限流 {limited} 次、重试 {retries} 次，占请求的 {share:.0%}"
    elif retries:                                       # 只有重试、没记下限流：不说成限流
        title = f"{who}请求模型时重试了 {retries} 次（宿主没有记下原因），占请求的 {share:.0%}"
    else:
        title = f"{who}请求模型时被服务端限流 {limited} 次，占请求的 {share:.0%}"
    if limited:
        why = ("限流说明服务商那会儿忙不过来（和你电脑的快慢无关）：被限流的请求要等一等、重发，回答变慢是确定的。"
               "回答的质量有没有受影响，Argus 看不出来。")
    else:
        why = ("有请求没有一次就成、要重发：多半是服务端忙或者超时，也可能是网络不稳（宿主没有记下原因）。"
               "回答因此变慢是确定的；质量有没有受影响，Argus 看不出来。")
    first, last = _clock(busy[0]), _clock(busy[-1])
    evidence = [f"受影响最多的是 {worst}（{by_model[worst]} 次）"] if len(by_model) > 1 else []
    evidence.append(f"{first} 到 {last} 之间都有" if first != last else f"都发生在 {first} 前后")
    for r in busy[:EVIDENCE_MAX]:
        reason = "被限流" if r.limited else (f"报错（{r.error}）" if r.error else "原因没有记下来")
        evidence.append(f"{_clock(r)}  {r.name}  {reason}" + (f"，重试 {r.retries} 回" if r.retries else ""))
    f = ctx.add(
        "state.throttled", "medium" if heavy else "low", "state", title, why,
        "那段时间 AI 做的东西多看一眼；不急的活，换个时间再做。",
        target=worst,
        evidence=evidence, facts={"limited": limited, "retries": retries, "requests": len(requests), "share": round(share, 4)},
        ts=busy[0].started,
    )
    f.turn = _turn_of(ctx, busy[0])


def _z(x1: int, n1: int, x2: int, n2: int) -> float:
    """两组出错比例的差别，换算成“离巧合有多远”（单侧）。样本里一个错的都没有时返回 0。"""
    p = (x1 + x2) / (n1 + n2)
    spread = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    return ((x2 / n2) - (x1 / n1)) / spread if spread > 0 else 0.0


def _points(ctx: Ctx) -> list[tuple[int, bool, object]]:
    """每一步操作，和发出它的那次请求带了多长的上下文：(词元数, 这一步有没有出错, 调用)。按词元数排好。"""
    session = ctx.session
    own = chain(session)
    starts = [r.started for r in own]
    tests = {id(fact.call) for fact in ctx.facts_of("test", "build")}    # 跑测试、做构建本来就会红：不算 AI 失手
    points = []
    for call in session.calls:
        if not call.executed and call.fail is None:
            continue                                    # 你拒绝的、没记到结果的：不出错也不算错，不计
        if id(call) in tests:
            continue
        index = bisect_right(starts, call.ts) - 1       # 发出这次调用的，是它之前开始的那一次请求
        context = own[index].context if index >= 0 else None
        if context:
            points.append((context, call.fail is not None or call.exit_code not in (None, 0), call))
    points.sort(key=lambda point: point[0])
    return points


def _deep_context(ctx: Ctx) -> None:
    points = _points(ctx)
    if len(points) < 3 * GROUP_MIN:
        return                                          # 操作太少：比不出个所以然
    # 上下文最短的三分之一和最长的三分之一比（只比两端各几十步的话样本太小，噪声就能看出“差别”来）；
    # 分界上的词元数相同的一起算进来（同一次请求发出的一批并行调用拆不开）；两段挨上了就不比
    third = len(points) // 3
    low = [p for p in points if p[0] <= points[third - 1][0]]
    high = [p for p in points if p[0] >= points[-third][0]]
    if low[-1][0] >= high[0][0]:
        return

    def rate(group) -> float:
        return sum(failed for _, failed, _ in group) / len(group)

    def failures(group) -> int:
        return sum(failed for _, failed, _ in group)

    early, late = rate(low), rate(high)
    size_low, size_high = int(median(p[0] for p in low)), int(median(p[0] for p in high))
    if size_low * GROWTH_MIN > size_high or late < early * RATIO_MIN or late - early < GAP_MIN:
        return
    if _z(failures(low), len(low), failures(high), len(high)) < Z_MIN:
        return                                          # 差别不够大，可能只是巧合：不报
    f = ctx.add(
        "state.deep_context", "medium", "state",
        f"上下文长了以后，AI 操作出错的比例明显升高：{tokens(size_low)}时 {early:.0%}，{tokens(size_high)}时 {late:.0%}",
        "对话越长，AI 要同时记住的东西越多。“越用越钝”的各种解释里，上下文变长之后能力下降这一种的证据最多。"
        "但也可能只是后面的活本来就更难（比如到了调试阶段）：这是推测，不是定论。",
        "对话已经很长时，开一个新对话接着做，把要点和你的要求重新交代一遍；这段时间它改过的东西多看一眼。",
        target=f"上下文{tokens(size_low)} → {tokens(size_high)}", confidence="medium",
        evidence=[f"上下文短的一段（{tokens(low[0][0])}以内）：{len(low)} 步，出错 {failures(low)} 步",
                  f"上下文长的一段（{tokens(high[0][0])}以上）：{len(high)} 步，出错 {failures(high)} 步"],
        facts={"short": {"context": size_low, "calls": len(low), "failed": failures(low)},
               "long": {"context": size_high, "calls": len(high), "failed": failures(high)}},
        ts=high[0][2].ts,
    )
    shown = 0
    for _, failed, call in high:                        # 长的那一段里出错的几步：什么时候、用什么工具、动了什么
        if not failed:
            continue
        if shown >= EVIDENCE_MAX:
            f.evidence.append(f"……另有 {failures(high) - shown} 步没有列出")
            break
        f.evidence.append(f"{call.ts.astimezone():%m-%d %H:%M}  {call.tool}  {esc(tool_action(call.tool, call.inp)[1], 80)}")
        shown += 1
