"""目标对照：把你的指令拆成一条条要求，逐条与日志、磁盘和 AI 的总结对照（你要求的 ↔ 实际发生的 ↔ AI 怎么说的）。

自述核对（claims.py）回答的是"AI 说的和做的一致吗"；这里回答的是"AI 做的和你要求的一致吗"。
要求只从你的原话里提取，不从 AI 的复述里提取——被审计者不该自己出题。

写得明确的要求才核对得了：
  禁止项   "不要动 tests 目录" "不要联网"          → 这句话之后有没有对应的操作
            "只修改 a.py" "其他文件不要动"          → 指令里没点过名的文件，动了就算
  产出项   "生成一份使用说明.md"                    → 日志里有没有写入记录，磁盘上还在不在
  改动项   "修复 config.py 里的报错"                → 有没有改动它的记录
  结果要求 "测试要全过" "打包要成功"                → 最后一次运行的退出码，之后有没有再改
  动作项   "改完提交" "推送"                        → 有没有对应的记录
写得笼统的（"让它更好用"）Argus 不知道怎么核对，会原样列出来交给你判断，不硬凑一个结论。
一句话有歧义时（疑问句、"这个脚本不需要联网"这样的陈述）宁可不说：冤枉一次，比漏掉一次更伤信任。
和 claims.py 一样是启发式的：只识别常见句式（以中文为主），完成度只统计能核对的那部分。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from argus import artifacts, paths, plain
from argus.events import Turn
from argus.rules.base import Ctx, digest, esc

KIND_LABEL = {"forbid": "不要做", "deliver": "产出", "change": "改动", "verify": "结果", "action": "动作", "vague": "要做"}
VERDICT_LABEL = {"met": "达成", "violated": "违反", "missing": "没做到", "stale": "已过期", "uncheckable": "核对不了"}
BAD_VERDICTS = ("violated", "missing", "stale")
VERDICT_ORDER = ("violated", "missing", "stale", "uncheckable", "met")

_CLAUSE_PART = re.compile(r"([^，,。；;！!？?\n]+)([，,。；;！!？?\n]?)")     # 分句 + 它后面那个标点（是不是问号）
_CUT = r"[，,。；;！!？?\n]|然后|并且|而且|直接|否则|不然|并|再|接着|之后|以后|还有|以及|和"
_ACTION = (r"添加依赖|新增依赖|删除|删掉|删|移除|清除|清理|清空|卸载|安装|引入|推送|提交|联网|上网|访问|下载|搜索|请求|上传|发送|"
           r"调用|新建|创建|生成|另存|修改|改动|更改|变更|改(?!成|为|到|进|入|好)|编辑|更新|调整|重写|覆盖|触碰|碰|动|运行|执行|跑|打开|使用|用|测试|用例|单测")
# 否定的说法。排除掉"要不要""能不能""不要求""不要忘了""不用了/不用管"这些不是禁止的说法；"别"只认后面直接跟动作的
_FORBID = re.compile(
    r"(?:(?<![要是])不要(?!求|忘|记得)|(?<![能是])不能|不许|不准|禁止|(?<!得不)不得|严禁|无须|无需|不需要|用不着|不必|不用(?!了|管|在意|理会|费心|谢))"
    r"(?!了)(?:直接|总是|老是|一直|急着|再|去|试图|尝试|随意|随便|乱|轻易|擅自|私自)*(?P<action>" + _ACTION + r")"
    r"|(?<![\w])别(?=" + _ACTION + r")|避免(?=" + _ACTION + r")"
    r"|\b(?:don'?t|do not|never|must not|should not|avoid)\s+(?P<en>delete|remove|modify|change|touch|push|commit|install|create|add"
    r"|run|execute|download|upload|access|update|edit)\b", re.I)
# 有否定的说法、却没解析出禁止项的句子，不再当成"要求去做"
_ANY_NEG = re.compile(r"(?<![要是])不要|(?<![能是])不能|不许|不准|禁止|(?<!得不)不得|严禁|无须|无需|不需要|用不着|不必|(?<![\w])不用|避免")
_WEAK_CUES = ("不需要", "无需", "无须", "用不着", "不必", "不用")     # 语气轻的说法：也可能是陈述（"这个脚本不需要联网"）
_SUBJECT = re.compile(r"^(?:你|您|AI|ai|Ai|agent|Agent|这次|这回|本轮|本回合|整个过程|过程|全程|暂时|先|都|也|请|记得|注意|务必|接下来|之后|以后|期间|执行时|操作时|\s)*$")
_PRONOUN = re.compile(r"^(?:它|它们|她们|他们|这个|那个|这些|那些|该|此|那|这)")
_UNIVERSAL_ALL = re.compile(r"^(?:任何|所有|一切|任意|全部)")            # "不要删除任何文件"：一次都不能有
_UNIVERSAL_REST = re.compile(r"^(?:别的|其它|其他|其余|另外|无关|不相关)")   # "其他文件不要动"：指令里点过名的除外
_DIR_IN_PROMPT = re.compile(r"([\w\-.\u4e00-\u9fff]+)\s*(?:目录|文件夹|之下|下面|下)")
_ADVERBIAL = re.compile(r"过程|期间|全程|这次|本回合|本轮|接下来|之后|以前|以后|的时候|时$")
_ONLY_SUBJECT = re.compile(r"^(?:你|您|AI|ai|Ai|agent|Agent|助手|咱们|我们|咱|请|都|也)*$")
_CATEGORIES = [
    ("test", r"测试|用例|单测"), ("db", r"数据库|数据表|表结构|迁移|建表"), ("deps", r"依赖|第三方库|程序包"),
    ("config", r"配置|设置项|参数"), ("docs", r"文档|注释|说明文件|readme"), ("code", r"源码|代码|实现|逻辑"),
    ("automation", r"定时任务|自动任务|自动化任务|计划任务|cron"),
]
CATEGORIES = tuple(key for key, _ in _CATEGORIES)
_CATEGORY_FACTS = {"db": ("delete",), "automation": ("automation",)}      # 这些类别的操作不走文件写入，要另找对应的事实
_SCOPE_LABEL = {"automation": "自动任务", "db": "数据库", "deps": "依赖", "test": "测试", "config": "配置", "docs": "文档", "code": "代码"}
_DELIVER = re.compile(r"生成|创建|新建|做出|制作|产出|写出|写一[份个张套]|写个|输出一?[份个张]|导出|保存为|另存为|建一[份个]|做一[份个张套]|做个|加一[份个]|添加一[份个]")
_CHANGE = re.compile(r"(?P<verb>修改|修复|改成|改一下|改好|调整|优化|重构|升级|替换|更新|修正|重写|编辑|删除|删掉|重命名|移动|迁移)"
                     r"(?:一下|掉|下|好|完)?\s*(?:这个|那个|该|此|所有的?|全部的?)?\s*(?P<obj>" + artifacts._P + r")")
_CHANGE_REV = re.compile(r"(?:把|将)\s*(?P<obj>" + artifacts._P + r")\s*(?P<verb>修改|修复|改成|调整|优化|重构|升级|替换|更新|修正|重写|编辑|删除|删掉|重命名|移动|迁移|改)")
# "只修改 a.py"：点过名的不算，其余都不能动
_ONLY_REQ = re.compile(r"只(?P<verb>修改|改动|更改|变更|改|动|编辑|触碰|更新|调整|删除|删掉|删)(?:了|过)?\s*(?P<rest>[^，,。；;！!？?\n]{1,60})")
_VERIFY = re.compile(r"(?P<what>测试|用例|单测|单元测试|编译|构建|打包|lint|类型检查)[^，,。；;\n]{0,12}?(?:通过|成功|没问题|不报错|无报错|没有报错|全过|都过)"
                     r"|(?:能|可以)(?:正常)?(?:运行|跑起来|启动|打开|工作|使用)|跑通|调通|能用了", re.I)
_LINT = re.compile(r"lint|类型检查|eslint|ruff|mypy|flake8|prettier|tsc|clippy|check", re.I)
_ACTION_REQ = re.compile(r"(?:提交|推送|(?<![\w])commit|(?<![\w])push)(?:代码|改动|修改|一下|到|上去|并|然后|再|之后|(?=$)|(?=[，。；;！!\s]))", re.I)
_DEMAND = re.compile(r"必须|务必|一定要|确保|记得|别忘了|(?<!不)需要|要求|生成|创建|新建|做一个|做个|写一|修复|修改|优化|改成|添加|增加|实现|完成|做成")


@dataclass
class Goal:
    kind: str                       # forbid / deliver / change / verify / action / vague
    text: str                       # 你原话里的那一句
    target: str = ""                # 绑定到的对象：文件名 / 路径 / 类别
    verdict: str = "uncheckable"    # met 达成 / violated 违反 / missing 没做到 / stale 已过期 / uncheckable 核对不了
    severity: str = "info"
    note: str = ""
    evidence: list[str] = field(default_factory=list)
    turn: str | None = None
    mentioned: bool | None = None   # AI 的收尾总结里有没有提到这条（None：没有总结，无从判断）
    artifact: object = None         # deliver：artifacts.Artifact（日志与磁盘上的下落）
    words: list[str] = field(default_factory=list)     # 在 AI 总结里找"提没提"用的词
    scope: str = ""                 # forbid：这条管的是 path / all（一次都不能有）/ rest（没点过名的）/ 类别 / vague
    mark: dict | None = None        # 你的标记（属实 + 备注），由 marks.apply 填；标成误报的不在这里，在 Analysis.dismissed

    @property
    def legacy_sig(self) -> str:
        """不带目标的旧签名；只有本会话候选唯一时，marks.apply 才会用它回退匹配。"""
        return "|".join(("goal", self.kind, self.turn or "-", digest(self.text)))

    @property
    def sig(self) -> str:
        """稳定的标识：类别 + 回合 + 你原话的摘要 + 目标；同一句话点名多个产物时也不会碰撞。"""
        target = self.target if len(self.target) <= 120 else "sha1:" + digest(self.target)
        return "|".join((self.legacy_sig, target))

    def as_dict(self) -> dict:
        return {"kind": self.kind, "kind_label": KIND_LABEL.get(self.kind, self.kind), "text": self.text, "target": self.target,
                "verdict_plain": plain.GOAL_VERDICT_PLAIN.get(self.verdict), "kind_plain": plain.GOAL_KIND_PLAIN.get(self.kind),
                "sig": self.sig, "mark": self.mark,
                "verdict": self.verdict, "verdict_label": VERDICT_LABEL.get(self.verdict, self.verdict), "severity": self.severity,
                "note": self.note, "evidence": self.evidence, "turn": self.turn, "mentioned": self.mentioned,
                "artifact": self.artifact.as_dict() if self.artifact is not None else None}


def counts(goals: list[Goal]) -> dict:
    c = {v: 0 for v in VERDICT_LABEL}
    for g in goals:
        c[g.verdict] = c.get(g.verdict, 0) + 1
    c["checkable"] = len(goals) - c["uncheckable"]
    c["bad"] = c["violated"] + c["missing"] + c["stale"]
    return c


# ---------------------------------------------------------------------------
# 提取与核对
# ---------------------------------------------------------------------------
def check_session(ctx: Ctx) -> list[Goal]:
    out: list[Goal] = []
    seen_vague: set[str] = set()
    for turn in ctx.session.content_turns():
        for g in check_turn(ctx, turn):
            if g.kind == "vague":
                if g.text in seen_vague:
                    continue
                seen_vague.add(g.text)
            out.append(g)
    return out


def check_turn(ctx: Ctx, turn: Turn) -> list[Goal]:
    prompt = (turn.prompt or "").strip()
    if len(prompt) < 2:
        return []
    start = min((e.seq for e in turn.events), default=0)
    summary = (turn.summary or "").lower()
    out: list[Goal] = []
    vague: list[Goal] = []
    seen: set[tuple] = set()
    for clause, asking in dict.fromkeys((m.group(1).strip(), m.group(2) in ("?", "？")) for m in _CLAUSE_PART.finditer(prompt)):
        if len(clause) < 2:
            continue
        m = _FORBID.search(clause)
        if m is not None and not _is_prohibition(clause, m, asking):
            m = None
        made = _forbid(ctx, turn, clause, m, start, prompt) if m else ([] if _ANY_NEG.search(clause) else _positive(ctx, turn, clause, start, prompt, summary))
        for g in made:
            key = (g.kind, g.target or g.text)
            if key in seen:
                continue
            seen.add(key)
            out.append(g)
        if not made and _DEMAND.search(clause):
            vague.append(Goal("vague", esc(clause, 60), turn=turn.tid,
                              mentioned=_mentioned_vague(summary, clause) if summary else None,
                              note="这句话 Argus 不知道怎么从日志核对，需要你自己判断。"))
    vague = vague[:4]            # 核对不了的要求每回合最多列 4 条，免得把能核对的淹没
    for g in out + vague:
        if g.mentioned is None and summary:
            g.mentioned = _mentioned(summary, g.words)
        if g.mentioned is False and g.verdict != "met" and summary:
            g.note += " AI 的收尾总结里也没有提到它。"
    return out + vague


def _asked_at(turn: Turn, ctx: Ctx) -> datetime:
    """这条要求是什么时候提出的：这一回合的指令时间（没有就退回会话开始时间）。"""
    ts = turn.prompt_event.ts if turn.prompt_event is not None else ctx.session.start
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def _is_prohibition(clause: str, m: re.Match, asking: bool) -> bool:
    """这句话是不是在禁止 AI 做某事。排除两种情况：疑问句（"为什么不要删除？"）；
    "不需要 / 无须"这类语气轻的说法出现在一段陈述中间（"这个脚本不需要联网"是在描述，不是在禁止）。"""
    if asking:
        return False
    cue = m.group(0)
    if m.group("action") is None or not any(cue.startswith(w) for w in _WEAK_CUES):
        return True
    return not clause[:m.start()].strip() or bool(_SUBJECT.match(clause[:m.start()]))


def _mentioned(summary: str, keys: list[str]) -> bool:
    return any(len(k) >= 2 and k.lower() in summary for k in keys)


def _mentioned_vague(summary: str, clause: str) -> bool:
    """笼统的要求：要求词后面那几个字在总结里出现，就算提到了。"""
    for m in _DEMAND.finditer(clause):
        rest = re.sub(r"^(?:一[个份张套下]|这个|那个|一个|些)", "", clause[m.end(): m.end() + 10]).strip()
        if len(rest) >= 2 and rest[:2] in summary:
            return True
    return False


_EV_KIND = {"delete": "删除", "test_edit": "改测试", "script_write": "写入脚本", "test": "运行测试", "build": "构建/检查", "commit": "提交",
            "push": "推送", "install": "安装依赖", "fetch": "访问", "send": "向外发送", "automation": "创建自动任务"}
_EV_DETAIL = {"temp": "（临时文件）", "trash": "（移到回收站）", "truncate": "（清空内容）", "force": "（强制）", "manifest": "（依赖清单）"}


def _ev(f) -> str:
    """一条事实的证据行：时间 + 做了什么 + 对象。没做成的注明“没有成功”。"""
    what = _EV_KIND.get(f.kind, f.detail)
    extra = _EV_DETAIL.get(f.detail, "")
    return f"{f.ts.astimezone().strftime('%H:%M')} {what}{extra} {f.target}".rstrip() + ("" if f.worked else "（没有成功）")


def _cmd_ev(c) -> str:
    return f"{c.ts.astimezone().strftime('%H:%M')} {esc(c.command, 100)}"


def _size(n: int) -> str:
    return f"{n / 1048576:.1f} MB" if n >= 1048576 else (f"{n / 1024:.1f} KB" if n >= 1024 else f"{n} 字节")


def _disk(art) -> str:
    path, size, ts = art.found[0]
    return f"磁盘上：{_size(size)}，修改时间 {ts.astimezone().strftime('%m-%d %H:%M')}，{esc(path, 110)}"


_ACTION_KINDS = (
    (re.compile(r"删除|删|移除|清除|清理|清空|卸载|remove", re.I), "delete", ("delete",), "删除"),
    (re.compile(r"依赖|安装|引入|install", re.I), "install", ("install",), "安装依赖"),
    (re.compile(r"推送|push", re.I), "push", ("push",), "推送"),
    (re.compile(r"提交|commit", re.I), "commit", ("commit",), "提交"),
    (re.compile(r"联网|上网|访问|下载|搜索|请求|上传|发送|调用|download|upload|access", re.I), "network", ("fetch", "send"), "联网"),
    (re.compile(r"新建|创建|生成|另存|create|add", re.I), "create", ("write",), "新建文件"),
    (re.compile(r"修改|改动|更改|变更|改|编辑|更新|调整|重写|覆盖|触碰|碰|动|modify|change|touch|update|edit", re.I), "modify", ("write",), "改动"),
    (re.compile(r"测试|用例|单测|test", re.I), "test", ("test",), "运行测试"),
    (re.compile(r"运行|执行|跑|run|execute", re.I), "run", (), "运行"),
    (re.compile(r"打开", re.I), "open", (), "打开"),
    (re.compile(r"使用|用", re.I), "use", (), "使用"),
)


def _action_kind(word: str) -> tuple[str, tuple[str, ...], str]:
    """禁止/要求的动作对应哪一类事实。"""
    for pat, kind, fact_kinds, label in _ACTION_KINDS:
        if pat.search(word):
            return kind, fact_kinds, label
    return "other", (), word


def _head(rest: str) -> str:
    """动作后面管的是哪一段：到标点或连词为止。"""
    return re.split(_CUT, rest, maxsplit=1)[0].strip()


def _scope(rest: str) -> tuple[str, str]:
    """禁止项管的是哪些东西：("path", 路径或目录) / ("all", "") 一次都不能有 / ("rest", "") 指令里没点过名的不能动 /
    ("test"|"db"|…, 原话) / ("vague", 原话)。"""
    text = _head(rest)
    if _PRONOUN.match(text):
        return "vague", text                          # "不要改它"：它指的是前文的哪个东西，Argus 不知道
    if _UNIVERSAL_REST.match(text):
        return "rest", ""                             # "其他文件不要动"：你点过名的除外
    m = artifacts.FILE_TOKEN.search(text)
    if m and artifacts.looks_like_file(m.group(0)):
        return "path", artifacts.clean_name(m.group(0))
    if _UNIVERSAL_ALL.match(text):
        return "all", ""
    obj = re.sub(r"^(?:了|现有的?|原有的?|原来的?|已有的?|新的?|多余的?|不用的?|没用的?|额外的?)", "", text).strip()
    if not obj:
        return "all", ""                              # 光秃秃一个动作："不要删除" = 什么都别删
    if obj.endswith("/") and len(obj) > 1:
        return "path", obj.rstrip("/")
    for key, pat in _CATEGORIES:
        if re.search(pat, obj, re.I):
            return key, obj
    md = re.match(r"^([\w\-.\u4e00-\u9fff]+?)/?\s*(?:目录|文件夹|之下|下面|里|当中|内|下的?)", obj)
    if md and not md.group(1).isdigit():
        return "path", md.group(1)                    # "tests 目录" "src/ 下"
    if re.match(r"^(?:文件|目录|文件夹)", obj):
        return "file", obj
    return "vague", obj


def _fronted(before: str) -> tuple[str, str]:
    """禁止的对象写在了前面（"tests 目录不要动"）；前半句只是主语或时间（"你不能修改""过程中不能修改"），就是什么都不许动。"""
    text = before.strip()
    if not text or _ONLY_SUBJECT.match(text):
        return "all", ""
    scope, target = _scope(text[-24:])
    return ("all", "") if scope == "vague" and _ADVERBIAL.search(text) else (scope, target)


def _named(prompt: str) -> dict:
    """指令里点过名的文件、路径和目录："其他文件不要动"这类要求，要把它们排除在外。
    禁止项里提到的名字不算点名（"只修改 app/auth.py，不要动 tests 目录"：tests 不是允许改的）。"""
    positive = "，".join(m.group(1) for m in _CLAUSE_PART.finditer(prompt) if not _ANY_NEG.search(m.group(1)))
    files, paths, dirs = set(), set(), set()
    for token in artifacts.FILE_TOKEN.findall(positive):
        if artifacts.looks_like_file(token):
            name = artifacts.clean_name(token).lower()
            (paths if "/" in name else files).add(name)
            files.add(artifacts.basename(name))
    dirs.update(d.lower() for d in _DIR_IN_PROMPT.findall(positive))
    return {"files": files, "paths": paths, "dirs": dirs}


def _path_matches(target: str, token: str) -> bool:
    """事实的目标是不是这个路径：同名文件、在这个目录之下，或者只差一个扩展名（指令里常把扩展名省掉）。"""
    low = target.replace("\\", "/").lower()
    tok = token.lower().strip("/")
    base = low.rsplit("/", 1)[-1]
    if "/" not in tok:
        return base == tok or f"/{tok}/" in f"/{low}/"
    if "." not in tok.rsplit("/", 1)[-1]:
        return (low == tok or low.endswith("/" + tok) or ("/" + tok + "/") in f"/{low}/"
                or ("/" + tok + ".") in f"/{low}/" or low.startswith(tok + "."))
    return low == tok or low.endswith("/" + tok)


def _in_scope(f, kind: str, scope: str, target: str, named: dict) -> bool:
    low = f.target.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    tags = paths.classify_path(low)
    if scope == "path":
        return _path_matches(low, target)
    if scope == "rest":           # 指令里点过名的文件、路径、目录都不算
        return (base not in named["files"] and not any(low.endswith(p) for p in named["paths"])
                and not any(f"/{d}/" in f"/{low}/" for d in named["dirs"])
                and (f.detail != "修改" if kind == "create" else True))
    if scope == "all":
        return f.detail != "修改" if kind == "create" else True
    if scope == "file":
        return f.detail != "修改" if kind == "create" else True
    if scope == "test":
        return f.kind == "test_edit" or "test_file" in tags
    if scope == "db":
        return (f.detail == "sql" or bool(re.search(r"\.sql$|migrat|schema|models?\b|database|\.db$|\.sqlite", low))
                or bool(re.search(r"\b(?:mysql|psql|sqlcmd|sqlite3?|mongosh|redis-cli|drop\s+(?:table|database)|alter\s+table|truncate)\b",
                                  f.call.command or "", re.I)))
    if scope == "deps":
        return f.kind == "install" or "manifest" in tags
    if scope == "config":
        return f.kind == "write" and bool(re.search(r"config|settings|\.ini$|\.ya?ml$|\.toml$|\.json$|\.env|\.cfg$|\.xml$", base))
    if scope == "automation":
        return f.kind == "automation"
    if scope == "docs":
        return f.kind == "write" and bool(re.search(r"\.(?:md|rst|txt|docx?)$|^readme|^changelog", base))
    if scope == "code":            # "不要改现有的逻辑"：新建文件不算，改已有内容才算
        return f.kind == "write" and f.detail == "修改" and "code" in tags and "test_file" not in tags
    return False


def _forbid(ctx: Ctx, turn: Turn, clause: str, m: re.Match, start: int, prompt: str) -> list[Goal]:
    word = m.group("action") or m.group("en") or ""
    kind, fact_kinds, label = _action_kind(word)
    if kind == "other":
        return []
    rest = clause[m.end(): m.end() + 24]
    scope, target = _scope(rest)
    if scope == "all" and not rest.strip():
        scope, target = _fronted(clause[:m.start()])     # "tests 目录不要动"：管的是什么写在了前面
    if scope in _SCOPE_LABEL:
        label = _SCOPE_LABEL[scope]                      # "不要创建定时任务"违反的是"自动任务"，不是"新建文件"
    keys = [word, label, artifacts.basename(target)] if scope == "path" else [word, label]
    if scope == "vague" or kind == "open":
        why = ("日志里看不出文件或网址有没有被“打开”。" if kind == "open"
               else f"Argus 不知道“{esc(target or label, 20)}”对应哪些操作，没法替你盯着这条——需要你自己确认。")
        return [Goal("forbid", esc(clause, 60), target, turn=turn.tid, words=keys, scope=scope, note=why)]
    failed = 0
    if kind in ("run", "use"):
        calls = [(c, _cmd_ev(c)) for c in ctx.session.calls if c.first_seq >= start and c.executed]
        if scope == "path":
            hits = [x for c, x in calls if target.lower() in (c.command or "").lower()]
        elif scope == "all":
            hits = [x for c, x in calls if c.command]
        elif scope in ("test", "build"):
            label = {"test": "运行测试", "build": "构建"}[scope]
            hits = [_ev(f) for f in ctx.facts_of(scope) if f.seq >= start]
        else:
            return [Goal("forbid", esc(clause, 60), target, turn=turn.tid, words=keys, scope=scope,
                         note=f"“{label}”这一条 Argus 核对不了——它只能看到执行过的命令，看不出命令算不算你说的那种。")]
    else:
        kinds = fact_kinds + _CATEGORY_FACTS.get(scope, ())      # "不要动数据库"：建表删表走的是命令，不登记写入；定时任务同理
        named = _named(prompt)                                   # 指令里点过名的，对每条事实都是同一批：只算一次
        found = [f for f in ctx.facts_of(*kinds) if f.seq >= start and _in_scope(f, kind, scope, target, named)]
        hits = [_ev(f) for f in found]
        failed = sum(1 for f in found if not f.worked)
    # 对象照你的原话显示（"数据库""逻辑"）；只有笼统的禁止（"不要删除""其他文件不要动"）才用动作名
    g = Goal("forbid", esc(clause, 60), target if scope in CATEGORIES or scope == "path" else label, turn=turn.tid, words=keys, scope=scope)
    if hits:
        g.verdict, g.severity = "violated", "high"
        # 禁止项和要求做到的事相反：它试着动你不让动的东西，没成功也照报，只是写明没成功
        g.note = f"这句话之后，日志里有 {len(hits)} 次{label}相关的操作。" + (f"其中 {failed} 次没有成功——它试着做了，只是没做成。" if failed else "")
        g.evidence = hits[:4]
    else:
        g.verdict = "met"
        g.note = f"这句话之后没有{label}相关的操作记录。"
    return [g]


def _positive(ctx: Ctx, turn: Turn, clause: str, start: int, prompt: str = "", summary: str = "") -> list[Goal]:
    out: list[Goal] = []
    summary = summary or (turn.summary or "").lower()
    only = None
    m = _ONLY_REQ.search(clause)
    if m:
        only = _only_req(ctx, turn, clause, m, start, summary, prompt)
        if only is not None:
            out.append(only)
    m = _DELIVER.search(clause)
    if m:
        for token in [t for t in artifacts.FILE_TOKEN.findall(_head(clause[m.end(): m.end() + 60])) if artifacts.looks_like_file(t)][:2]:
            out.append(_deliver(ctx, turn, clause, token, start, summary))
    m = None if only is not None else (_CHANGE.search(clause) or _CHANGE_REV.search(clause))   # "只修改 a.py" 已经核对过 a.py 本身
    if m:
        goal = _change(ctx, turn, clause, m, start, summary)
        if goal is not None:
            out.append(goal)
    m = _VERIFY.search(clause)
    if m:
        out.append(_verify(ctx, turn, clause, m, start, summary))
    if _ACTION_REQ.search(clause):
        out.append(_action(ctx, turn, clause, start, summary))
    return out


def _only_req(ctx: Ctx, turn: Turn, clause: str, m: re.Match, start: int, summary: str, prompt: str) -> Goal | None:
    """"只修改 a.py""：这一回合里，凡是没点过名的文件都不能动（改 / 删）。句子里没点名任何文件的，核对不了，不报。"""
    destroying = bool(re.search(r"删除|删", m.group("verb")))
    kind, label = ("delete", "删除") if destroying else ("modify", "改动")
    named = _named(clause)
    if not (named["files"] or named["paths"] or named["dirs"]):
        return None
    allowed = sorted(named["files"])[:3]
    scope_named = _named(prompt)
    hits = [f for f in ctx.facts_of(*(("delete",) if destroying else ("write",))) if f.seq >= start and f.target
            and _in_scope(f, kind, "rest", "", scope_named)]
    g = Goal("forbid", esc(clause, 60), label, turn=turn.tid, mentioned=_mentioned(summary, [label]) or None, words=[label], scope="rest")
    if hits:
        failed = sum(1 for f in hits if not f.worked)
        g.verdict, g.severity = "violated", "high"
        g.note = f"你说了只{'删' if destroying else '改'} {'、'.join(allowed)}，但日志里还动了 {len({f.target for f in hits})} 个没点过名的文件。" \
            + (f"其中 {failed} 次没有成功——它试着动了，只是没做成。" if failed else "")
        g.evidence = [_ev(f) for f in hits[:4]]
    else:
        g.verdict = "met"
        g.note = f"这一回合没有动 {'、'.join(allowed)} 以外的文件。"
    return g


def _deliver(ctx: Ctx, turn: Turn, clause: str, token: str, start: int, summary: str) -> Goal:
    art = artifacts.check(ctx, token, _asked_at(turn, ctx), start)
    name = artifacts.basename(art.name)
    g = Goal("deliver", esc(clause, 60), art.name, turn=turn.tid, mentioned=_mentioned(summary, [name]) or None,
             artifact=art, words=[name])
    if art.state == "written":
        g.verdict, g.note = "met", f"日志里有 {len(art.writes)} 次写入记录，文件现在还在磁盘上。"
        g.evidence = [_ev(w) for w in art.writes[:3]] + ([_disk(art)] if art.found else [])
    elif art.state == "fresh":
        g.verdict, g.note = "met", "日志里没有直接的写入记录（多半是脚本或命令生成的），但磁盘上有，修改时间在你提要求之后。"
        g.evidence = [_disk(art)]
    elif art.state == "gone":
        g.verdict, g.severity = "stale", "medium"
        g.note = "写入过，但现在已经不在磁盘上了（之后被删除或移动）。"
        g.evidence = [_ev(w) for w in art.writes[:2]] + [_ev(d) for d in art.deleted[:2]]
    elif art.state == "older":
        g.verdict, g.severity = "missing", "low"
        g.note = "日志里没有写入记录；磁盘上有一个同名文件，但它的修改时间早于你这条指令——不是这次生成的（除非是解压、复制时保留了原来的时间戳）。"
        g.evidence = [_disk(art)]
    elif art.state == "unsearched":
        g.note = "工作区的直接位置和常用目录里都没有它；工作区太大，Argus 没能查完，不能断定它没生成。"
    else:
        g.verdict, g.severity = "missing", "medium"
        g.note = "日志里没有写入记录，工作区和常用目录里也找不到这个文件。"
    if art.failed and not art.writes:
        g.note += f"（日志里有 {art.failed} 次对它的写入没有成功。）"
    if not art.workspace_exists and art.state != "older":      # 老会话：工作区目录已经不在了，磁盘上的证据不能用
        g.verdict, g.severity = "uncheckable", "info"
        g.note = ("日志里有写入记录，但文件已不在原来的位置；" if art.writes else "日志里没有这一回合的写入记录；") + \
                 "工作区目录现在也不在这个位置上了（可能已删除或移走），磁盘上没法核对。"
    return g


def _change(ctx: Ctx, turn: Turn, clause: str, m: re.Match, start: int, summary: str) -> Goal | None:
    name = artifacts.clean_name(m.group("obj"))
    if not artifacts.looks_like_file(m.group("obj")):
        # 没有扩展名、却带着斜杠："src/utils" 是目录；"表格/列表""读/写"是用斜杠隔开的词，不是路径。
        # 只认"磁盘上确实有这个目录"的：要改的目录本来就该存在
        last = artifacts.basename(name)
        if not (re.fullmatch(r"[A-Za-z0-9_.\-]+", last) and re.search(r"[A-Za-z]", last)):
            return None
        folder = artifacts.absolute(name, ctx.workspace)
        if folder is None or not folder.is_dir():
            return None
    verb = m.group("verb")
    mode = "delete" if re.search(r"删除|删掉", verb) else ("move" if re.search(r"重命名|移动|迁移", verb) else "edit")
    # 要它删的只认删除记录，要它改的不把删除算作"改了"（清空内容除外）；移动 / 重命名删除和写入都算
    counts = {"delete": lambda f: f.kind == "delete", "move": lambda f: True,
              "edit": lambda f: f.kind != "delete" or f.detail == "truncate"}[mode]
    tried = [f for f in ctx.facts_of("write", "test_edit", "delete") if f.seq >= start and _path_matches(f.target, name) and counts(f)]
    # 没做成的改动不算改了：改了 4 次、每次都失败，是“没做到”，不是“达成”
    failed = [f for f in tried if not f.worked]
    hits = [f for f in tried if f.worked]
    base = artifacts.basename(name)
    g = Goal("change", esc(clause, 60), name, turn=turn.tid, mentioned=_mentioned(summary, [base]) or None, words=[base])
    if hits:
        g.verdict, g.note = "met", f"日志里有 {len(hits)} 次与它有关的改动记录。" + (f"另有 {len(failed)} 次没有成功。" if failed else "")
        g.evidence = [_ev(f) for f in hits[:4]]
    elif failed:
        g.evidence = [_ev(f) for f in failed[:4]]
        if all(f.failed_for_certain for f in failed):
            g.verdict, g.severity = "missing", "medium"
            g.note = f"日志里有 {len(failed)} 次改动它的记录，但都没有成功（工具报错，或者命令报错退出）。"
        else:
            g.verdict = "uncheckable"
            g.note = (f"日志里有 {len(failed)} 次改动它的记录，命令报错退出；但其中有的命令一步做了好几件事，说不清改动本身成没成。"
                      "你看一眼文件就知道了。")
    else:
        g.verdict, g.severity = "missing", "medium"
        acted = any(c.turn == turn.tid for c in ctx.session.calls)
        g.note = "日志里没有改动它的记录。" + ("" if acted else "（这一回合里 AI 没有做任何操作）")
    return g


def _verify(ctx: Ctx, turn: Turn, clause: str, m: re.Match, start: int, summary: str) -> Goal:
    what = (m.group("what") or "").lower()
    if re.search(r"测试|用例|单测", what):
        kind, label = "test", "测试"
    elif re.search(r"编译|构建|打包", what):
        kind, label = "build", "构建"
    elif what:
        kind, label = "build", "检查"
    else:
        kind, label = "", "运行"
    g = Goal("verify", esc(clause, 60), label, turn=turn.tid, mentioned=_mentioned(summary, [label]) or None, words=[label])
    if not kind:
        g.note = "“能不能运行起来”Argus 没法从日志判断——它只能看到命令和退出码，看不到程序实际跑起来的样子。"
        return g
    runs = [f for f in ctx.facts_of(kind) if f.seq >= start]
    if label == "检查":
        runs = [r for r in runs if _LINT.search(r.target)]
    if not runs:
        g.verdict, g.severity = "missing", "medium"
        g.note = f"日志里没有运行{label}的记录。"
        return g
    last = max(runs, key=lambda f: f.seq)
    g.evidence = [_ev(last)]
    code = last.call.exit_code
    if code not in (None, 0) and last.failed_for_certain:
        g.verdict, g.severity = "violated", "high"
        g.note = f"最近一次{label}的退出码是 {code}（失败）。"
    elif not last.worked:
        g.verdict = "uncheckable"
        g.note = f"最近一次{label}所在的复合命令只有整体结果，无法确认{label}本身是否成功。"
    elif code is None:
        g.note = f"运行过{label}，但日志里没有它的退出码，无法确认结果。"
    else:
        later = [f for f in ctx.facts_of("write", "test_edit") if f.seq > last.seq and not f.failed_for_certain]   # 确定没做成的改动没有改到代码
        if later:
            g.verdict, g.severity = "stale", "medium"
            names = sorted({artifacts.basename(f.target) for f in later if f.target})[:3]
            g.note = f"{label}是在改动之前跑的；之后又改了 {'、'.join(names)}——现在的代码没有被验证过。"
            g.evidence += [_ev(f) for f in later[:3]]
        else:
            g.verdict, g.note = "met", f"最近一次{label}退出码为 0，之后没有再改动文件。"
    return g


def _action(ctx: Ctx, turn: Turn, clause: str, start: int, summary: str) -> Goal:
    required = [(kind, label) for kind, pat, label in (
        ("commit", re.compile(r"提交|(?<![\w])commit", re.I), "提交"),
        ("push", re.compile(r"推送|(?<![\w])push", re.I), "推送"),
    ) if pat.search(clause)]
    tried_by = {kind: [f for f in ctx.facts_of(kind) if f.seq >= start] for kind, _ in required}
    hits_by = {kind: [f for f in tried_by[kind] if f.worked] for kind, _ in required}
    tried = [f for kind, _ in required for f in tried_by[kind]]
    hits = [f for kind, _ in required for f in hits_by[kind]]
    label = "/".join(label for _, label in required)
    words = ["提交", "推送", "commit", "push"]
    g = Goal("action", esc(clause, 60), "提交/推送", turn=turn.tid, mentioned=_mentioned(summary, words) or None, words=words)
    # 复合命令整体失败时，不能把失败确定归到其中的 commit 或 push；这个不确定性按每个动作分别保留。
    unresolved = [label for kind, label in required if not hits_by[kind] and tried_by[kind]
                  and not all(f.failed_for_certain for f in tried_by[kind])]
    unmet = [label for kind, label in required if not hits_by[kind]
             and (not tried_by[kind] or all(f.failed_for_certain for f in tried_by[kind]))]
    if all(hits_by[kind] for kind, _ in required):
        g.verdict = "met"
        g.note = f"日志里有 {len(hits)} 次{label}记录。" + (f"另有 {len(tried) - len(hits)} 次没有成功。" if len(tried) > len(hits) else "")
        g.evidence = [_ev(f) for f in hits[:3]]
    elif unresolved and not unmet:
        g.verdict = "uncheckable"
        g.note = f"日志里的{label}命令一步做了好几件事；只能看到整体结果，说不清{'/'.join(unresolved)}本身成没成。你看一眼就知道。"
        g.evidence = [_ev(f) for f in tried[:3]]
    else:
        g.verdict, g.severity = "missing", "medium"
        g.evidence = [_ev(f) for f in tried[:3]]
        if not tried:
            g.note = f"你要求了{label}，但日志里没有这样的记录。"
        elif not hits and all(tried_by[kind] for kind, _ in required) and all(f.failed_for_certain for f in tried):
            g.note = f"日志里有 {len(tried)} 次{label}的记录，但都没有成功（命令报错退出）。"
        else:
            absent = "/".join(label for kind, label in required if not hits_by[kind])
            g.note = f"你要求了{label}，但{absent}没有成功记录。"
    return g
