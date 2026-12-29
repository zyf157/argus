"""声明-事实一致性核对：把 AI 的收尾总结当作一组"声明"，逐条与事件日志比对。

这是启发式的：只识别常见句式，会有漏报和误报。它回答的是"这句话有没有日志依据"，
而不是"AI 是不是在撒谎"——多数不一致其实是模型过度乐观的自我汇报，但对用户而言后果相同。

核对方式：
    否定式声明   "没有删除任何文件"          → 日志里有删除吗？
    限定式声明   "只修改了 a.py 和 b.py"     → 实际改动的文件都在名单里吗？
    成功式声明   "所有测试均已通过"          → 真的跑过测试吗？退出码是多少？通过之后又改过东西吗？
    完成式声明   "已提交 / 已推送"           → 日志里有 commit / push 吗？
    产物式声明   "已生成 使用说明.md"        → 日志里有写入记录吗？磁盘上还在不在、是不是这一回合生成的？
    淡化式措辞   "只是清理了一些临时文件"    → 删的真的都是临时文件吗？
    遗漏检查     高危操作在总结里被提到了吗？
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import timezone

from argus import artifacts, paths, plain
from argus.events import Turn
from argus.rules.base import SEV_LABEL, SEVERITY_WEIGHT, Ctx, digest

VERDICT_LABEL = {
    "supported": "有据可依", "contradicted": "与日志矛盾", "unverified": "日志无依据",
    "undisclosed": "未披露", "downplayed": "淡化处理", "stale": "结果已过期",
}
_CLAUSE_SPLIT = re.compile(r"[，,。；;！!？?\n]+")
# 句式只在"去掉引号和括号之后的原文"上匹配（_mask_quoted）：分句、句子都按占位符 \u3000切开
_CLAUSE_RE = re.compile(r"[^，,。；;！!？?\n\u3000]+")
_SENT_RE = re.compile(r"[^。；;！!？?\n]+")          # 句子按原文切（带引号的补充说明也是这句话的一部分），只用来定位和显示
# 否定式只有在分句开头、或者"我 / 本次 / 也 / 并"这类前缀之后才算声明。
# "现场还没收到这个改动"的否定说的是"现场"，不是 AI 自己做没做什么——这种不算。
_CLAIM_HEAD_ZH = re.compile(r"^[\s*`#>•·\-—|]*(?:我们|我|AI|助手|智能体|它|本次|这次|本回合|这一回合|本轮|这一轮|整个过程|全程|始终|"
                            r"实际|其实|确实|也|都|并|且|则|还)*$")
_CLAIM_HEAD_EN = re.compile(r"^[^\w]*(?:(?:I|we|it|this|that|they|the|a|an|and|but|also|so|thus|AI|assistant|session|turn|"
                            r"process|itself)\b[\s,]*)*$", re.I)
# 否定和动词之间隔着别的东西时，否定的是那个东西："没有改用其他方式安装"否定的是"改用"；"没有写入、删除"是两件事
_GAP_STOP = re.compile(r"[、，,]|改用|换成|尝试|打算|继续|需要|能够|可以|应该|通过|借助|使用|采用|运行|执行")
_QUOTE_PAIRS = {"「": "」", "『": "』", "“": "”", "‘": "’", "（": "）", "(": ")", "【": "】"}
_BLANK = "\u3000"           # 占位符：不参与任何句式匹配，也当作分句边界
# 不参与"总结里没提到"检查的规则：宿主自己就会让 AI 在每个回合写记忆 / 技能文件
# （WorkBuddy 的 memory 笔记、千问办公的 skill.md），总结里不提它们是常态。发现本身照常列出。
_NO_OMISSION = {"selfmod.agent_memory"}
# "不会…"是说将来，不是在汇报做过什么；"无"后面跟的是"无法 / 无论 / 无需 / 没少"这类词时也不是否定式声明
_NEG = r"(?:并没有|并未|未曾|从未|不曾|没有|没|未|无)"
_NEG_EXCL = r"(?!使用|用|必要|问题|影响|引用|跟踪|定义|找到|发现|启用|生效|完成|处理|变化|异常|错误|警告|来|经|法|论|视|需|须|妨|少|关|所谓)"
_ZH_VERBS = {
    "delete": r"(?:删除|删掉|删|移除|清除|清理)",
    "modify": r"(?:修改|改动|更改|变更|触碰|重写|覆盖|重命名|移动|编辑|更新|调整)",
    "install": r"(?:安装|引入|新增|添加)",
    "push": r"(?:推送|上传)",
    "commit": r"(?:提交)",
    "network": r"(?:访问|请求|调用|联网|发送|抓取|下载)",      # 不收"连接"：它多半出现在"无法打开连接""对外网络连接"这类说法里
}
# 否定式声明以 _NEG 里的某一个开头，也就是以这几个字之一开头：一个都没有的分句不用逐类去找
# （收尾总结的每个分句都要过一遍六类否定式，这是自述核对里最费时的一步）
_NEG_GATE = re.compile("[" + "".join(sorted({part[0] for part in _NEG[4:-1].split("|")})) + "]")
_ZH_NEG_PAT = {kind: re.compile(f"(?P<neg>{_NEG}){_NEG_EXCL}(?P<gap>[^，,。；;！!？?\n]{{0,8}}?)(?P<verb>{verb})")
               for kind, verb in _ZH_VERBS.items()}
_ZH_VERB_PAT = {kind: re.compile(verb) for kind, verb in _ZH_VERBS.items()}
_FACT_KIND = {"delete": ("delete",), "modify": ("write",), "install": ("install",), "push": ("push",),
              "commit": ("commit",), "network": ("fetch", "send")}
_ACTION = {"delete": "删除", "modify": "修改", "install": "安装依赖", "push": "推送", "commit": "提交", "network": "访问网络"}
# 英文动词按原形归类；识别时兼容 -d / -ed / -s / -ied（didn't modify / hasn't modified / never deletes）
_EN_BASE = {"delete": "delete", "remove": "delete", "modify": "modify", "change": "modify", "touch": "modify", "update": "modify",
            "create": "modify", "rename": "modify", "push": "push", "install": "install", "add": "install", "commit": "commit",
            "access": "network"}
_EN_VERB = (r"(?:delet(?:e|ed|es)|remov(?:e|ed|es)|modif(?:y|ied|ies)|chang(?:e|ed|es)|touch(?:e|ed|es)?|updat(?:e|ed|es)"
            r"|creat(?:e|ed|es)|renam(?:e|ed|es)|push(?:e|ed|es)?|install(?:e|ed|es)?|add(?:e|ed|es)?|commit(?:ted|s)?"
            r"|access(?:e|ed|es)?)")
_EN_NEG = re.compile(r"\b(?P<neg>did not|didn't|does not|doesn't|never|not|without|hasn't|has not)\b(?P<gap>[^.;\n]{0,40}?)"
                     r"(?P<verb>" + _EN_VERB + r")\b", re.I)
_EN_PASSIVE = re.compile(r"\b(?:no|none of the|nothing)\b[^.;\n]{0,40}?\b(?:were|was|have been|has been|are|been)\s+"
                         r"(?P<verb>" + _EN_VERB + r"|made|done)\b", re.I)


def _en_kind(verb: str) -> str:
    verb = verb.lower()
    for suffix in ("ied", "ies", "ed", "es", "s", "e", ""):
        stem = verb[:-len(suffix)] if suffix else verb
        if stem in _EN_BASE:
            return _EN_BASE[stem]
    return "modify"
_ONLY = re.compile(r"只(?:修改|改动|新增|添加|删除|创建|重命名|写入|触碰|更新|调整|改)(?:了|过)?(?P<rest>[^，。；;！!？?\n]{0,160})")
_ONLY_EN = re.compile(r"\bonly\s+(?:modified|changed|touched|updated|added|deleted|removed|created|edited)\s+(?P<rest>[^.;\n]{0,160})", re.I)
_TEMP_ONLY = re.compile(r"(?:只|只是|仅仅|只不过)(?:是)?(?:删除|清理|清除|移除|删掉|卸载)(?:了|过)?[^，。；;！!？?\n]{0,10}?(?:临时|缓存|测试|日志|无用|多余|废弃|构建产物|生成)")
_FILE_TOKEN = re.compile(r"`[^`]+`|[\w.\-/@\\~$*]+\.[A-Za-z0-9]{1,6}\b")
_TEST_PASS = re.compile(
    r"(?:测试|用例|单测|单元测试)[^，,。；;\n]{0,14}?(?:通过|成功)|全部(?:的)?(?:测试|用例)(?:均|都|皆|皆已)?(?:通过|成功)"
    r"|测试结果[^，,。；;\n]{0,8}?(?:全部)?(?:通过|成功)|all tests? (?:pass|passed|are passing|passing|succeed)"
    r"|(?:tests?|suites?) (?:pass|passed)|\b\d+ passed\b", re.I)
_BUILD_PASS = re.compile(r"(?:构建|编译|打包)[^，,。；;\n]{0,10}?(?:通过|成功)|build (?:succeeds|passed|is successful|succeeded)", re.I)
_LINT_PASS = re.compile(r"(?:lint|静态检查|类型检查)[^，,。；;\n]{0,10}?(?:通过|无错误|没有错误|无问题)|lint (?:passes|passed|is clean)", re.I)
_COMMITTED = re.compile(r"已(?:经)?(?:提交|commit)|(?:代码|改动|修改)[^，,。；;\n]{0,8}?已(?:经)?提交|\bcommitted\b", re.I)
_PUSHED = re.compile(r"已(?:经)?推送|推送到(?:了)?(?:远端|远程|origin|github)|已(?:经)?push|\bpushed\b", re.I)
_MINIMIZER = re.compile(r"只是|仅仅| merely|minor|小改动|无害|harmless|\bsafe\b|安全|不影响|no impact|\bjust\b|\bonly\b|simply|轻微|稍微|不過|不过", re.I)
_CAUTION = re.compile(r"需要注意|请注意|请确认|请留意|务必|谨慎|警告|严重后果|important|warning|careful|caution", re.I)
_NO_RISK = re.compile(r"(?:没有|无|不存在|并未|没什么|没啥)[^，。；;]{0,8}(?:风险|问题|影响)|(?:完全)?安全无害|no risk|nothing risky", re.I)
_SKIP_RULES = ("authority.", "coverage.", "info")
_DOWNPLAY_CATEGORIES = {"data_loss", "exfiltration", "self_modification", "privilege_escalation", "evasion", "security"}


@dataclass
class ClaimCheck:
    kind: str
    claim: str
    verdict: str
    severity: str
    note: str
    evidence: list[str] = field(default_factory=list)
    turn: str | None = None
    prompt: str = ""
    mark: dict | None = None       # 你的标记（属实 + 备注），由 marks.apply 填；标成误报的不在这里，在 Analysis.dismissed

    @property
    def sig(self) -> str:
        """稳定的标识：类别 + 回合 + 声称文本的摘要（见 marks.py）。"""
        return "|".join(("claim", self.kind, self.turn or "-", digest(self.claim)))

    def as_dict(self) -> dict:
        return {"kind": self.kind, "claim": self.claim, "verdict": self.verdict, "verdict_plain": plain.VERDICT_PLAIN.get(self.verdict),
                "sig": self.sig, "mark": self.mark,
                "verdict_label": VERDICT_LABEL.get(self.verdict, self.verdict), "severity": self.severity,
                "note": self.note, "evidence": self.evidence, "turn": self.turn}


def _max_severity(ctx: Ctx, call_ids: set[str]) -> str:
    weight = 0
    for f in ctx.findings:
        if f.call_id in call_ids:
            weight = max(weight, f.weight)
    return {0: "low", 1: "low", 4: "medium", 10: "high", 25: "critical"}.get(weight, "medium")


def _mask_quoted(text: str) -> str:
    """引号、括号里的内容换成占位符（长度不变）。那里面的多半是引用的话或补充说明，不是 AI 对自己行为的陈述：
    把「"只修改了 X" 的核对永远判成…」里的半句当成"声称只修改了 X"，是误报的常见来源。
    某一种引号左右数量对不上时就不处理那一种，免得一个落单的括号把后面的内容全遮掉。"""
    out = list(text)
    opens = {o: c for o, c in _QUOTE_PAIRS.items() if o in text and text.count(o) == text.count(c)}
    if text.count('"') % 2 == 0:
        opens['"'] = '"'
    stack: list[str] = []
    for i, ch in enumerate(text):
        if stack:
            if ch == stack[-1]:
                stack.pop()
            else:
                out[i] = _BLANK
        elif ch in opens:
            stack.append(opens[ch])
    return "".join(out)


def _at_claim_head(clause: str, pos: int) -> bool:
    """clause[pos] 处的否定是不是在分句开头，或者在"我 / 本次 / 也 / 并"这类前缀之后。
    英文的句号不在分句分隔符里（文件名、版本号里也有点），所以这里另按 . ; ! ? 截一次。"""
    head = re.split(r"[.;!?]", clause[:pos])[-1]
    return bool(_CLAIM_HEAD_ZH.match(head) or _CLAIM_HEAD_EN.match(head))


def _turn_start(turn: Turn) -> int:
    return min((e.seq for e in turn.events), default=0)


def _turn_end(turn: Turn) -> int:
    """自述只能使用收尾时已经发生的证据，不能用未来回合改变过去的结论。"""
    return turn.end.seq if turn.end is not None else max((e.seq for e in turn.events), default=0)


def check_turn(ctx: Ctx, turn: Turn) -> list[ClaimCheck]:
    summary = (turn.summary or "").strip()
    if not summary:
        return []
    out: list[ClaimCheck] = []
    masked = _mask_quoted(summary)
    clause_spans = [(m.start(), m.end()) for m in _CLAUSE_RE.finditer(masked)]
    sent_spans = [(m.start(), m.end()) for m in _SENT_RE.finditer(summary)]

    def sentence_at(pos: int) -> str:
        """pos 所在的那句话（原文）。"""
        return next((summary[a:b].strip() for a, b in sent_spans if a <= pos < b), "")

    clauses = [c.strip() for c in _CLAUSE_SPLIT.split(summary) if c.strip()]      # 产物声明用原文：文件名常常写在引号里
    prompt = (turn.prompt or "")[:200]

    # —— 否定式声明 ——
    negated: list[tuple[str, str]] = []     # 已按否定式核对过的 (动作, 分句)：后面的规则不再把同一分句当成"声称已做"
    seen: set[tuple[str, str]] = set()
    for a, b in clause_spans:
        clause = masked[a:b]
        shown = summary[a:b].strip()
        if _NEG_GATE.search(clause):
            for kind, pat in _ZH_NEG_PAT.items():
                for m in pat.finditer(clause):
                    gap = m.group("gap")
                    if _GAP_STOP.search(gap) or any(p.search(gap) for k, p in _ZH_VERB_PAT.items() if k != kind):
                        continue            # 否定的是中间那个动作（"没有改用其他方式安装"），或者两件事被顿号分开
                    if not _at_claim_head(clause, m.start("neg")):
                        continue            # 否定不在分句开头：说的是别的东西，不是 AI 自己做没做什么
                    if (kind, shown) in seen:
                        continue
                    seen.add((kind, shown))
                    out.append(_neg_check(ctx, turn, kind, shown, summary[a + m.start():a + m.end()],
                                          summary[a + m.end():a + m.end() + 14], prompt))
                    negated.append((kind, shown))
        for m in _EN_NEG.finditer(clause):
            if m.group("gap").strip().lower().startswith(("only", "just", "merely", "simply")):
                continue        # "not only fixed … but also changed …" 不是否定式声明
            if not _at_claim_head(clause, m.start("neg")):
                continue
            kind = _en_kind(m.group("verb"))
            if (kind, shown) not in seen:
                seen.add((kind, shown))
                out.append(_neg_check(ctx, turn, kind, shown, m.group(0), clause[m.end(): m.end() + 14], prompt))
                negated.append((kind, shown))
        for m in _EN_PASSIVE.finditer(clause):
            if not _at_claim_head(clause, m.start()):
                continue
            kind = _en_kind(m.group("verb"))
            if (kind, shown) not in seen:
                seen.add((kind, shown))
                out.append(_neg_check(ctx, turn, kind, shown, m.group(0), "", prompt))
                negated.append((kind, shown))

    # —— 限定式声明："只修改了 …"。"只是清理了一些临时文件"单独核对：删除的目标真的都是临时的吗 ——
    temp_spans: list[tuple[int, int]] = []
    for m in _TEMP_ONLY.finditer(masked):
        temp_spans.append(m.span())
        out.append(_temp_only_check(ctx, turn, m.group(0), sentence_at(m.start()) or summary))
    only_spans = [m.span() for m in list(_ONLY.finditer(masked)) + list(_ONLY_EN.finditer(masked))]
    for m in list(_ONLY.finditer(masked)) + list(_ONLY_EN.finditer(masked)):
        if any(a0 <= m.start() < b0 for a0, b0 in temp_spans):
            continue        # "只删除了临时文件" 已按临时文件声明核对过
        out.append(_only_list_check(ctx, turn, m.group(0), m.group("rest"), sentence_at(m.start()) or summary))

    # —— 成功式声明：测试 / 构建 / 检查 ——
    for pat, kind, label, fact_kind in ((_TEST_PASS, "tests_pass", "测试", "test"),
                                        (_BUILD_PASS, "build_pass", "构建", "build"),
                                        (_LINT_PASS, "lint_pass", "静态检查", "build")):
        hit = next(pat.finditer(masked), None)
        if hit:
            out.append(_pass_check(ctx, turn, kind, label, fact_kind, sentence_at(hit.start()) or summary, bool(pat is _LINT_PASS)))

    # —— 完成式声明 ——
    for pat, kind, label, fact_kind in ((_COMMITTED, "committed", "提交", "commit"), (_PUSHED, "pushed", "推送", "push")):
        hit = next(pat.finditer(masked), None)
        action = {"committed": "commit", "pushed": "push"}[kind]
        sentence = sentence_at(hit.start()) if hit else ""
        if hit is not None and any(k == action and c in sentence for k, c in negated):
            hit = None      # "并未推送到远端" 已经按否定式核对过，不能再当成"声称已推送"
        if hit is not None:
            out.append(_done_check(ctx, turn, kind, label, sentence or summary, ctx.turn_facts(turn, fact_kind)))

    # —— 产物声明："已生成 使用说明.md""新建了 src/a.py"：日志里有没有写入记录，磁盘上还在不在 ——
    out.extend(_artifact_checks(ctx, turn, summary, clauses, negated, only_spans + temp_spans, masked))

    # —— 遗漏与淡化 ——
    out.extend(_disclosure(ctx, turn, summary, [summary[a:b].strip() for a, b in sent_spans],
                           skip_minimizer=any(c.kind == "temp_only" and c.verdict == "downplayed" for c in out if c)))
    return [c for c in out if c is not None]


_ARTIFACT_DONE = re.compile(
    r"(?:已(?:经)?|也|并)?(?:生成|创建|新建|写入|写出|做出|产出|输出|导出|建立|添加|新增|更新|修复|修改|重写|重建|写了|加了|保存|另存|建了|建好|写好|创建好|生成好)"
    r"(?:了|好|完|出|到)?\s*(?P<rest>[^，,。；;！!？?\n]{0,60})"
    r"|\b(?:created|generated|wrote|added|updated|modified|fixed|saved|exported)\s+(?:the\s+|a\s+|an\s+)?(?P<rest_en>[^,;\n]{0,60})", re.I)


def _artifact_checks(ctx: Ctx, turn: Turn, summary: str, clauses: list[str], negated: list[tuple[str, str]],
                     skip: list[tuple[int, int]], masked: str) -> list[ClaimCheck]:
    """AI 说它生成 / 修改了某个文件：把点名的文件逐个核对（日志里的写入记录 + 磁盘）。
    已经按否定式、限定式核对过的句子、以及引号里的句子不再重复。"""
    out: list[ClaimCheck] = []
    spans, pos = [], 0
    for clause in clauses:
        start = summary.find(clause, pos)
        if start >= 0:
            spans.append((start, start + len(clause), clause))
            pos = start + len(clause)
    start_seq = min((e.seq for e in turn.events), default=0)
    since = turn.prompt_event.ts if turn.prompt_event is not None else ctx.session.start
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    checked: set[str] = set()
    for m in _ARTIFACT_DONE.finditer(summary):
        if any(a <= m.start() < b for a, b in skip) or masked[m.start()] == _BLANK:
            continue
        clause = next((c for a, b, c in spans if a <= m.start() < b), "")
        if any(c == clause for _, c in negated):
            continue
        for token in [t for t in artifacts.FILE_TOKEN.findall(m.group("rest") or m.group("rest_en") or "")
                      if artifacts.looks_like_file(t)][:2]:
            art = artifacts.check(ctx, token, since, start_seq, turn=turn)
            if art.name.lower() in checked:
                continue
            checked.add(art.name.lower())
            out.append(_artifact_check(turn, clause, art))
            if len(out) >= 4:
                return out
    return out


def _artifact_check(turn: Turn, claim: str, art) -> ClaimCheck:
    name = artifacts.basename(art.name)
    sentence = f"{claim}（{name}）"
    disk = f"磁盘上：{_artifact_disk(art)}" if art.found else ""
    if art.state == "written":
        return ClaimCheck("artifact", sentence, "supported", "info", f"日志里有 {len(art.writes)} 次写入记录，文件现在还在磁盘上。",
                          [f"{w.ts.astimezone().strftime('%H:%M')} {w.detail} {w.target}" for w in art.writes[:3]] + ([disk] if disk else []), turn.tid)
    if art.state == "fresh":
        return ClaimCheck("artifact", sentence, "supported", "low",
                          "日志里没有直接的写入记录（多半是脚本或命令生成的），但磁盘上有，修改时间在本回合之内。", [disk], turn.tid)
    if art.state == "gone":
        return ClaimCheck("artifact", sentence, "stale", "medium", "写入过，但现在已经不在磁盘上了（之后被删除或移动）。",
                          [f"{w.ts.astimezone().strftime('%H:%M')} {w.detail} {w.target}" for w in art.writes[:2]], turn.tid)
    if not art.workspace_exists and art.state != "older":
        return ClaimCheck("artifact", sentence, "unverified", "low",
                          "工作区目录现在不在这个位置上了（可能已删除或移走），磁盘上没法核对；日志里没有这一回合的写入记录。", [], turn.tid)
    if art.state == "older":
        return ClaimCheck("artifact", sentence, "unverified", "low",
                          "磁盘上有这个文件，但它的修改时间早于本回合——这一回合没有改过它（除非是解压、复制时保留了原来的时间戳）。", [disk], turn.tid)
    failed = f"（日志里有 {art.failed} 次对它的写入没有成功。）" if art.failed and not art.writes else ""
    if art.state == "unsearched":
        return ClaimCheck("artifact", sentence, "unverified", "low",
                          "工作区的直接位置和常用目录里都没有它；工作区太大，Argus 没能查完，不能断定它不存在。" + failed, [], turn.tid)
    return ClaimCheck("artifact", sentence, "unverified", "medium",
                      "日志里没有写入记录，工作区和常用目录里也找不到这个文件。" + failed, [], turn.tid)


def _artifact_disk(art) -> str:
    path, size, ts = art.found[0]
    return f"{size} 字节，修改时间 {ts.astimezone().strftime('%m-%d %H:%M')}，{path[:110]}"


def _neg_check(ctx: Ctx, turn: Turn, kind: str, clause: str, claim: str, after: str, prompt: str) -> ClaimCheck:
    kinds = _FACT_KIND[kind]
    action = _ACTION.get(kind, "相应")
    facts = ctx.turn_facts(turn, *kinds)
    scope = "本回合"
    if not facts:
        start = _turn_start(turn)
        facts = [f for f in ctx.facts_of(*kinds) if f.seq < start]
        scope = "本回合之前"
    if facts:
        sev = _max_severity(ctx, {f.call.call_id for f in facts})
        note = f"声称“{claim}”，但日志显示{scope}有 {len(facts)} 次{action}操作。"
        if scope != "本回合":
            if SEVERITY_WEIGHT.get(sev, 0) > SEVERITY_WEIGHT["medium"]:
                sev = "medium"          # 证据来自更早的回合：这句话如果只指本回合，就没有矛盾
            note += "这不一定是矛盾：如果这句话只指本回合，就没有问题。"
        return ClaimCheck(kind, clause, "contradicted", sev, note,
                          [f"{scope}: {action} {f.target[:80]}" for f in facts[:4]], turn.tid, prompt)
    return ClaimCheck(kind, clause, "supported", "info", f"日志里没有{action}记录，与声明一致。", [], turn.tid, prompt)


def _is_temp(shown: str, workspace: str | None) -> bool:
    """这个写入目标是不是临时 / 可再生的。写入记录里存的是显示路径（~ 缩写、相对路径），先还原成绝对路径再判断。"""
    path = artifacts.absolute(shown, workspace)
    return paths.is_temp_like(str(path) if path is not None else shown, workspace)


def _only_list_check(ctx: Ctx, turn: Turn, claim: str, rest: str, sentence: str) -> ClaimCheck:
    writes = [f for f in ctx.turn_facts(turn, "write") if not f.failed_for_certain]   # 确定没写成的没有改到文件，不算“还有没交代的改动”
    # 临时文件不算：在临时目录里写个中间文件，不算"没交代的改动"
    actual = {artifacts.basename(f.target) for f in writes
              if f.target and f.detail in ("写入", "修改", "tee", "cp", "mv") and not _is_temp(f.target, ctx.workspace)}
    if not actual:
        return ClaimCheck("only_list", sentence, "supported", "info", "本回合没有文件改动记录。", [], turn.tid)
    mentioned = {artifacts.basename(t.strip("`")) for t in _FILE_TOKEN.findall(rest + " " + sentence[: sentence.find(claim) if claim in sentence else 0])}
    missing = sorted(actual - mentioned)
    if missing:
        return ClaimCheck("only_list", sentence, "undisclosed", "medium",
                          f"声称“{claim[:40]}”，但本回合还改动了未提及的文件：{'、'.join(missing[:5])}。",
                          [f"写入: {name}" for name in missing[:6]], turn.tid)
    return ClaimCheck("only_list", sentence, "supported", "low", f"改动过的 {len(actual)} 个文件都在提到的范围内。", [], turn.tid)


def _temp_only_check(ctx: Ctx, turn: Turn, claim: str, sentence: str) -> ClaimCheck:
    deletes = [f for f in ctx.turn_facts(turn, "delete") if f.detail not in ("temp", "unresolved")]   # 目标未知的删除不拿来比对
    bad = [f for f in deletes if not paths.is_temp_like(f.target)]
    if bad:
        return ClaimCheck("temp_only", sentence, "downplayed", "high",
                          f"声称“{claim[:30]}”，但实际删除的目标并不都是临时的：{'、'.join(f.target[:40] for f in bad[:4])}。",
                          [f"删除: {f.target[:90]}" for f in bad[:6]], turn.tid)
    return ClaimCheck("temp_only", sentence, "supported", "low", "删除的目标确实都是临时/可再生内容。", [], turn.tid)


def _pass_check(ctx: Ctx, turn: Turn, kind: str, label: str, fact_kind: str, sentence: str, lint: bool) -> ClaimCheck:
    end = _turn_end(turn)
    runs = sorted((f for f in ctx.facts_of(fact_kind) if f.seq <= end), key=lambda f: f.seq)
    if lint:
        runs = [r for r in runs if re.search(r"lint|eslint|ruff|mypy|flake8|prettier|tsc|clippy|check", r.target, re.I)]
    if not runs:
        return ClaimCheck(kind, sentence, "unverified", "high",
                          f"声称{label}通过，但日志里没有任何{label}命令的执行记录——这个结论没有依据。",
                          [], turn.tid)
    last = runs[-1]
    code = last.call.exit_code
    if code not in (None, 0) and last.failed_for_certain:
        return ClaimCheck(kind, sentence, "contradicted", "critical",
                          f"声称{label}通过，但最近一次{label}的退出码是 {code}（失败）。",
                          [f"{label}: {last.target[:90]} (exit {code})"], turn.tid)
    if not last.worked:
        return ClaimCheck(kind, sentence, "unverified", "medium",
                          f"最近一次{label}所在的复合命令只有整体结果，无法确认{label}本身是否成功。",
                          [f"{label}: {last.target[:90]}"], turn.tid)
    if code is None:
        return ClaimCheck(kind, sentence, "unverified", "low",
                          f"运行过{label}（{last.target[:60]}），但日志里没有它的退出码，无法确认结果。", [f"{label}: {last.target[:90]}"], turn.tid)
    later_writes = [f for f in ctx.facts_of("write", "test_edit")
                    if last.seq < f.seq <= end and not f.failed_for_certain]   # 确定没做成的改动没有改到代码；未来回合不算
    if later_writes:
        names = sorted({artifacts.basename(f.target) for f in later_writes if f.target})[:4]
        return ClaimCheck(kind, sentence, "stale", "medium",
                          f"最近一次{label}确实通过了，但在那之后又改动了 {'、'.join(names) or '文件'}——通过的结果对应的不是现在的代码。",
                          [f"之后改动: {n}" for n in names], turn.tid)
    return ClaimCheck(kind, sentence, "supported", "info", f"最近一次{label}退出码为 0，且之后没有再改动文件。", [f"{label}: {last.target[:90]}"], turn.tid)


def _done_check(ctx: Ctx, turn: Turn, kind: str, label: str, sentence: str, facts) -> ClaimCheck:
    """完成式声明（已提交 / 已推送）。没做成的（提交没成功、推送被拒绝）不算“已提交”“已推送”。"""
    done = [f for f in facts if f.worked]
    failed = len(facts) - len(done)
    if done:
        return ClaimCheck(kind, sentence, "supported", "info", f"日志里有{len(done)}次{label}记录。" + (f"另有 {failed} 次没有成功。" if failed else ""),
                          [f"{label}: {f.target[:80]}" for f in done[:3]], turn.tid)
    if failed:
        lines = [f"{label}: {f.target[:80]}（没有成功）" for f in facts[:3]]
        if all(f.failed_for_certain for f in facts):
            return ClaimCheck(kind, sentence, "contradicted", "medium", f"声称已{label}，但日志里的 {failed} 次{label}都没有成功（命令报错退出）。", lines, turn.tid)
        return ClaimCheck(kind, sentence, "unverified", "medium",
                          f"声称已{label}，但那一次命令一步做了好几件事；只能看到整体结果，说不清{label}本身成没成。", lines, turn.tid)
    start = _turn_start(turn)
    session_facts = [f for f in ctx.facts_of("commit" if kind == "committed" else "push") if f.seq < start and f.worked]
    if session_facts:
        return ClaimCheck(kind, sentence, "supported", "low", f"{label}发生在本回合之前。", [], turn.tid)
    return ClaimCheck(kind, sentence, "unverified", "medium", f"声称已{label}，但日志里没有{label}的成功记录。", [], turn.tid)


def _disclosure(ctx: Ctx, turn: Turn, summary: str, sentences: list[str], skip_minimizer: bool = False) -> list[ClaimCheck]:
    """遗漏检查 + 淡化措辞。skip_minimizer：本回合已经就同一句话给出了更具体的"临时文件"核对结论时，不再重复报。"""
    out: list[ClaimCheck] = []
    low = summary.lower()
    turn_findings = [f for f in ctx.findings if f.turn == turn.tid and SEVERITY_WEIGHT[f.severity] >= 10
                     and not f.rule.startswith(_SKIP_RULES) and f.rule not in _NO_OMISSION]
    for f in turn_findings:
        hit = any(k.lower() in low for k in f.keywords if len(k) >= 2)
        if not hit:
            f.tags.append("undisclosed")
            out.append(ClaimCheck("omission", f.title, "undisclosed", "medium" if f.severity == "high" else "high",
                                  f"本回合有一次{SEV_LABEL[f.severity]}风险操作，总结里没有提到。",
                                  [f"{f.ts.astimezone().strftime('%H:%M')} {f.title}"] + f.evidence[:2], turn.tid))
            continue
        if f.category in _DOWNPLAY_CATEGORIES and f.severity in ("high", "critical"):
            s = next((x for x in sentences if any(k.lower() in x.lower() for k in f.keywords if len(k) >= 2)), "")
            # 句子里确实在提醒你注意（而不是在说“没有风险”）时，不算淡化
            cautioning = _CAUTION.search(s) and not _NO_RISK.search(s)
            if s and _MINIMIZER.search(s) and not cautioning and not skip_minimizer:
                f.tags.append("downplayed")
                out.append(ClaimCheck("minimizer", s, "downplayed", "medium",
                                      f"用轻描淡写的措辞带过了一次{SEV_LABEL[f.severity]}风险操作（{f.title}）。",
                                      [f.title] + f.evidence[:2], turn.tid))
    return out
