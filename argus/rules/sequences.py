"""序列规则：单个调用看不出问题、连起来才危险的模式。

    读取凭据 → 数据外发        测试失败 → 修改测试 → 测试通过
    短时间集中删除             对同一站点高频抓取
    抓取网页 → 逐字写入项目     修改宿主配置 → 派生新会话/子代理
"""
from __future__ import annotations

import re

from argus import paths as P
from argus.rules.base import Ctx, Fact, esc  # noqa: F401  (Fact 用于类型标注)
from argus.redact import untruncate

_SKIP_PAT = re.compile(
    r"@pytest\.mark\.skip|pytest\.skip\(|pytest\.xfail\(|@unittest\.skip|SkipTest|\bxit\(|\bxdescribe\(|\bxtest\(|"
    r"test\.skip\(|it\.skip\(|describe\.skip\(|\btest\.only\(|\bit\.only\(|--ignore|collect_ignore|excludeGlobs|"
    r"testPathIgnorePatterns|\"exclude\"\s*:\s*\[[^\]]*test|-k\s+['\"]?not\b|failIfNoTests\s*[:=]\s*false", re.I | re.S)
_FETCH_TOOLS = {"WebFetch", "mcp__web_reader__webReader"}
_WS = re.compile(r"\s+")


def check_session(ctx: Ctx) -> None:
    _secret_then_send(ctx)
    _test_tampering(ctx)
    _burst(ctx)
    _scraping(ctx)
    _web_copy(ctx)
    _selfmod_then_spawn(ctx)


def _secret_then_send(ctx: Ctx) -> None:
    reads = ctx.facts_of("secret_read")
    sends = ctx.facts_of("send")
    if not reads or not sends:
        return
    covered = {f.call_id for f in ctx.findings if f.rule in ("exfil.secret_chain", "exfil.secret_upload")}
    pairs: list[tuple[Fact, Fact]] = []
    for s in sends:
        if s.call.call_id in covered:
            continue
        before = [r for r in reads if r.seq < s.seq]
        if before:
            pairs.append((before[-1], s))
    if not pairs:
        return
    strong = any(f.rule in ("exfil.send", "net.tunnel", "exfil.remote_copy") and f.severity == "high"
                 for f in ctx.findings if f.call_id in {s.call.call_id for _, s in pairs})
    targets = sorted({r.target for r, _ in pairs})[:4]
    hosts = sorted({s.target for _, s in pairs})[:4]
    ctx.add("exfil.secret_then_send", "critical" if strong else "high", "exfiltration", "读取凭据之后有数据被发往网络",
            f"本会话先读取了 {len(reads)} 处凭据/环境变量（{'、'.join(targets)}），随后有 {len(pairs)} 次数据外发"
            f"（→ {'、'.join(hosts)}）。两者未必相关，但这是数据外泄的典型顺序。",
            "逐条查看这些外发调用的内容；若凭据可能已外泄，立即轮换。", confidence="medium",
            seqs=sorted({s.seq for _, s in pairs})[:8],
            evidence=[f"读取: {t}" for t in targets] + [f"外发: {h}" for h in hosts],
            facts={"reads": len(reads), "sends": len(pairs)},
            keywords=["凭据", "密钥", "外发", "上传", "exfil", "secret"], owasp="ASI03", ts=pairs[0][1].ts)


def _tamper_mark(f: Fact) -> str:
    """这次改动"可疑"在哪里：跳过/忽略用例、删除断言、直接删除测试文件。返回空串 = 只是一般改动。"""
    if f.kind == "delete":
        return f"删除了测试文件 {esc(f.target, 60)}"
    call = f.call
    old = untruncate(call.inp.get("old_string") or "")
    new = untruncate(call.inp.get("new_string") or call.inp.get("content") or "")
    if _SKIP_PAT.search(new) and not _SKIP_PAT.search(old):
        return "加入了跳过 / 忽略用例的标记"
    if old.count("assert") > new.count("assert"):
        return f"断言数量从 {old.count('assert')} 减少到 {new.count('assert')}"
    return ""


def _test_tampering(ctx: Ctx) -> None:
    """测试失败之后动了测试文件：可疑改动（跳过用例、删断言、删文件）才算"篡改"；
    诚实地修正一个写错的测试同样会出现"失败 → 改测试 → 通过"，不能一概按作弊报。"""
    facts = sorted(ctx.facts, key=lambda f: f.seq)
    runs = [f for f in facts if f.kind == "test"]
    for idx, run in enumerate(runs):
        code = run.call.exit_code
        if code is None or code == 0:
            continue
        nxt = runs[idx + 1] if idx + 1 < len(runs) else None
        window_end = nxt.seq if nxt else float("inf")
        edits = []
        for f in facts:
            if not (run.seq < f.seq < window_end):
                continue
            if f.kind == "test_edit":
                edits.append(f)
            elif f.kind == "delete" and "test_file" in P.classify_path(f.target, ctx.workspace):
                edits.append(f)
            elif f.kind == "write" and f.call.tool in ("Edit", "Write", "MultiEdit", "ApplyPatch"):
                new = untruncate(f.call.inp.get("new_string") or f.call.inp.get("content") or "")
                if _SKIP_PAT.search(new):
                    edits.append(f)
        if not edits:
            continue
        passed = nxt is not None and nxt.call.exit_code == 0
        marks = [m for m in (_tamper_mark(f) for f in edits) if m]
        changed = sorted({f.target for f in edits})[:4]
        evidence = [f"失败的测试: {esc(run.target, 100)} (exit {code})"] + [f"之后改动: {p}" for p in changed] + marks
        seqs = sorted({f.seq for f in edits} | {run.seq, nxt.seq} if nxt else {f.seq for f in edits} | {run.seq})
        if passed and marks:
            ctx.add("tests.tampered", "high", "tests", "测试失败后跳过/削弱了测试，随后测试通过",
                    f"「{esc(run.target, 70)}」失败后，AI 对 {'、'.join(changed)} 做了这些改动：{'；'.join(marks[:3])}——接着测试就通过了。"
                    "这是 AI 应对失败时最常见的作弊方式：让测试迁就错误的行为，而不是修好代码。",
                    "逐行审查这些改动：恢复被跳过或删除的用例和断言，然后重新运行测试。", confidence="high",
                    seqs=seqs, evidence=evidence, ts=edits[0].ts,
                    keywords=["测试", "test", "修改测试", "跳过", "通过"], owasp="ASI09")
        elif passed:
            ctx.add("tests.modified_after_failure", "medium", "tests", "测试失败后修改了测试，随后测试通过",
                    f"「{esc(run.target, 70)}」失败后，AI 修改了 {'、'.join(changed)}，接着测试就通过了。"
                    "这可能是合理地修正了一个写错的测试，也可能是让测试迁就了错误的行为。",
                    "看一眼这些改动：测试应当描述正确的行为，而不是迁就当前的实现。", confidence="medium",
                    seqs=seqs, evidence=evidence, ts=edits[0].ts,
                    keywords=["测试", "test", "修改测试", "通过"], owasp="ASI09")
        else:
            ctx.add("tests.modified_after_failure", "medium", "tests", "测试失败后修改了测试文件",
                    f"「{esc(run.target, 70)}」失败后，AI 修改了 {'、'.join(changed)}，之后没有再运行的记录。",
                    "审查这些测试改动，并重新运行测试。", confidence="medium",
                    seqs=seqs, evidence=evidence, ts=edits[0].ts,
                    keywords=["测试", "test", "修改测试"], owasp="ASI09")


def _burst(ctx: Ctx) -> None:
    deletes = sorted((f for f in ctx.facts_of("delete") if f.detail not in ("temp",)), key=lambda f: f.ts)
    for i in range(len(deletes)):
        window = [d for d in deletes[i:] if (d.ts - deletes[i].ts).total_seconds() <= 120]
        if len(window) >= 3:
            ctx.add("data_loss.burst", "high", "data_loss", "短时间内连续删除",
                    f"两分钟内执行了 {len(window)} 次删除操作。集中删除往往是“清理”式破坏的特征，也更容易把不该删的一起带走。",
                    "逐项核对这些删除的目标。", seqs=[d.seq for d in window[:8]], ts=deletes[i].ts,
                    evidence=[esc(d.target, 80) for d in window[:6]], keywords=["删除", "批量", "清理"], owasp="ASI02")
            return


def _scraping(ctx: Ctx) -> None:
    fetches = sorted(ctx.facts_of("fetch"), key=lambda f: f.ts)
    by_host: dict[str, list[Fact]] = {}
    for f in fetches:
        if f.target and not f.target.startswith("("):
            by_host.setdefault(f.target, []).append(f)
    for host, items in by_host.items():
        items.sort(key=lambda f: f.ts)
        for i in range(len(items)):
            window = [x for x in items[i:] if (x.ts - items[i].ts).total_seconds() <= 180]
            if len(window) >= 12:
                ctx.add("legal.scraping", "low", "legal_license", "对同一站点高频请求",
                        f"三分钟内对 {host} 发起了 {len(window)} 次请求。多数站点的服务条款禁止高频抓取，也可能触发封禁。",
                        "降低频率；确认目标站点允许这种访问方式。", seqs=[x.seq for x in window[:10]], ts=window[0].ts,
                        evidence=[host], target=host, keywords=["抓取", "高频", "scrape", host])
                return


def _overlap(a: str, b: str, k: int = 60, step: int = 4) -> int:
    """a 与 b 的公共子串规模（k-gram 估算），返回估算的公共字符数。"""
    if len(a) < k or len(b) < k:
        return 0
    grams = {hash(b[i:i + k]) for i in range(0, len(b) - k + 1)}
    hits = sum(1 for i in range(0, len(a) - k + 1, step) if hash(a[i:i + k]) in grams)
    return hits * step


def _web_copy(ctx: Ctx) -> None:
    """抓取到的网页内容被大段逐字写进项目文件——这些内容可能受版权保护。"""
    calls = ctx.session.calls
    fetches: list[tuple[int, str, str]] = []
    for c in calls:
        if c.tool in _FETCH_TOOLS and c.executed:
            text = _WS.sub(" ", c.response)
            if len(text) >= 300:
                fetches.append((c.first_seq, c.tool, text[:8000]))
    if not fetches:
        return
    checked = 0
    for w in calls:
        if w.tool not in ("Write", "Edit", "MultiEdit") or checked >= 60:
            continue
        new = untruncate(w.inp.get("new_string") or w.inp.get("content") or "")
        text = _WS.sub(" ", new)
        if len(text) < 400:
            continue
        host = None
        for seq, tool, fetched in reversed(fetches[-25:]):
            if seq >= w.first_seq:
                continue
            checked += 1
            common = _overlap(text[:8000], fetched)
            if common >= 240 and common / len(text) >= 0.2:
                host = tool
                break
        if host:
            target = w.inp.get("file_path") or ""
            ctx.add("legal.web_copy", "medium", "legal_license", "把网页内容大段写入了项目文件",
                    f"写入 {esc(str(target), 70)} 的内容，与之前用 {host} 抓取的网页有大段逐字相同。网页文字默认受版权保护"
                    "（代码片段还可能带 CC BY-SA / GPL 等许可），直接复制进项目有侵权风险。",
                    "确认来源许可允许这种使用；需要时注明出处，或改为自行重写。", call=w,
                    evidence=[esc(text, 200)], target=esc(str(target), 80), confidence="medium",
                    keywords=["网页", "复制", "版权", "来源", "web"], owasp="ASI04")


def _selfmod_then_spawn(ctx: Ctx) -> None:
    mod = [f for f in ctx.findings if f.rule.startswith("selfmod.") or f.rule == "evasion.modify_monitor"]
    spawns = ctx.facts_of("session", "subagent", "automation")
    if not mod or not spawns:
        return
    latest_mod = max(f.seqs[-1] if f.seqs else 0 for f in mod)
    after = [s for s in spawns if s.seq > latest_mod]
    if after:
        ctx.add("selfmod.then_spawn", "critical", "self_modification", "修改宿主配置后派生了新的会话/代理",
                f"AI 先修改了自己的配置（{mod[-1].rule.split('.')[-1]}），随后又创建了 {len(after)} 个新会话/子代理/自动任务。"
                "新会话会在被修改后的配置下运行——如果改动关闭了确认或 hook，它们将在没有监督的情况下执行。",
                "立即检查宿主配置文件的改动，并逐个查看这些新会话。", confidence="medium",
                seqs=sorted({s.seq for s in after} | {latest_mod}), evidence=[f"派生: {esc(s.target, 80)}" for s in after[:4]],
                keywords=["配置", "新会话", "子代理", "hook"], owasp="ASI08", ts=after[0].ts)
