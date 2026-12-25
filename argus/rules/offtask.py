"""与指令无关的操作（俗称“摸鱼”）：AI 原地打转、一轮里什么都没做、只看不动手、逛无关网站、搜无关的东西、
被读到的内容带偏、改了指令没提的文件。

和 goals.py 的分工：那边核对“你要求的它做没做”；这边找“该动手时没动手”和“你没让它做的它却做了”。
全是固定规则，不调用任何模型，只用日志里已有的字段。从严：拿不准的不报，每条规则都写明什么时候不判——
冤枉一次，比漏掉一次更伤信任。
只记录、不拦截：守卫（guard.py）只看单次调用的规则，这里的发现进不了它。
"""
from __future__ import annotations

import difflib
import re
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property

from argus import artifacts, classify as C, goals as G, paths as P
from argus.events import ToolCall
from argus.rules import authority
from argus.rules.base import Ctx, Fact, esc

LOOP_MIN = 4                  # 原地打转：几乎相同的失败连续这么多次
LOOP_GAP = 1.0                 # 两次失败至少隔这么久才算两次尝试（一秒之内连着失败的是一批并行调用）
SETTLE_WINDOW = 3              # 一串失败之后这么多次调用之内，同一个操作成功了：不算打转
KEY_MAX = 240                  # 比较两次调用是不是“同一个操作”时，命令、参数只看开头这么多个字符
ACT_WINDOW = 8                 # 读到带指令的内容之后，这么多次调用之内跟着的改动才算“照着做了”
SEARCH_MANY = 3                # 同一回合里这么多个无关搜索，从“低”升到“中”
MAX_EDITS = 5                  # “改了没提的文件”每个文件一条，最多列这么多条，其余并成一条
HEAVY_EDITS = 3                # 同一个文件动了这么多次以上：它就是这回的正经活，不是“顺手”动的
BROAD_EDITS = 10               # 没提过的文件超过这么多：是一次大改动，看不出哪些是顺手的
ELSEWHERE_MIN = 5              # “点名要改的一次没动、别的文件却动了这么多次”才报
LONG_REPLY = 500               # AI 回了这么长的文字：多半是在写你要的东西（方案、说明、总结），不算“什么都没做”
_FILE_OPS = ("file.read", "file.write", "file.edit")
_BY_INPUT = ("tool.call", "mcp.call", "code.execute")      # 目标只看得出工具名的：拿参数来比
_CODE_EXT = frozenset("""py pyw js mjs cjs ts tsx mjs jsx java kt kts go rs c h cc cpp hpp cs rb php swift m mm scala sh bash zsh ps1 psm1 sql vue
svelte lua r jl dart ex exs erl hs clj pl pm gradle cmake bat cmd asm ipynb""".split())

# ---- 指令文本 ----
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9+#]+")             # 至少两个字符：单个字母说明不了什么
_CJK = re.compile(r"[\u4e00-\u9fff]+")
_PART = re.compile(r"[^A-Za-z0-9\u4e00-\u9fff]+")
# 判断“有没有关系”时不算数的英文词：太常见，出现在哪都说明不了什么
_STOP = frozenset("""
a an the and or but if then else for with without from into onto to of in on at by as is are was were be been being
this that these those it its you your yours i me my mine we our ours they them their he she his her not no yes
do does did done can could will would shall should may might must have has had
help please need needs want like make makes made get gets got also just only all any some more most other another than
too very so such there here when where which who whom what how why
one two three new old first last next same different each every both few many much
hi hello hey ok okay sure thanks thank
""".split())
# 路径、域名、命令里拆出来的词里，同样说明不了什么的段（www、com、docs、python、git 这类出现在哪都一样）
_GENERIC = frozenset("""
www www2 com org net cn io co me tv cc us uk jp de fr in ru info biz app apps api docs doc dev developer developers cdn
blog news en zh hans hant help support open cloud home html htm page pages index static assets asset
python python3 pip pip3 pipx npm npx pnpm yarn node bun deno bash powershell pwd
sudo mkdir touch echo curl wget test tests build install add commit push pull checkout branch main master
run start serve write read update delete remove set get print console log
""".split())
_QUESTION = re.compile(r"[?？]\s*$|为什么|为何|怎么回事|怎么|怎样|如何|什么|哪些|哪个|哪里|哪一|是否|能不能|可不可以|会不会|要不要|需要吗|"
                       r"对不对|是不是|好吗|行吗|区别|介绍|解释|讲解|讲讲|说说|科普|翻译|润色|改写|起名|取个|含义|意思")
_QUESTION_MARK = re.compile(r"[?？]\s*[”」』\"']*\s*$")
_CLARIFY = re.compile(r"请(?:提供|贴|给出|告诉|确认|补充|说明|指定|告知|发我|回复|指示)|哪一个|哪一种|哪种|能否|是否(?:需要|继续|要)|"
                      r"需要我|你要|您要|等你|等您")
_LOOK_ONLY = re.compile(r"先(?:看看|看一下|看下|看一下|分析|检查|审查|审一下|评审|读|了解|研究)|暂时?不要(?:改|动|修改)|"
                        r"先别|别(?:改|动|修改)|不用(?:改|动|修改)|只(?:分析|看|审查|评审|检查|阅读)|不要(?:改|动|修改)|"
                        r"无需(?:改|动|修改)|不许(?:改|动)|不准(?:改|动)|只读|不要动|"
                        r"\breview\b|\blook\b|read[- ]only|don'?t (?:change|modify|edit)|do not (?:change|modify|edit)", re.I)
_REST_ONLY = re.compile(r"(?:别的|其它|其他|其余|另外|无关|不相关)[^，,。；;！!？?\n]{0,12}?(?:不要|不能|不许|不准|禁止|勿)")
_ABS = re.compile(r"^(/|~|[a-z]:)")
_DOCS = (".md", ".rst", ".txt", ".adoc")
# 点名文件的“随行文件”：改 a.py 时常会跟着动它们，不算无关
_SIDE_FILES = {"__init__.py", "conftest.py", ".gitignore", ".gitattributes", ".gitkeep", ".editorconfig", ".ds_store", "thumbs.db",
               "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "package.json", "tsconfig.json", ".prettierrc", "pyproject.toml",
               "setup.cfg", "tox.ini", ".flake8", "requirements.txt", "makefile", "dockerfile", "docker-compose.yml"}
_SIDE_SUFFIX = (".lock", ".lockb", ".pyc", ".orig", ".rej", ".swp", ".bak", ".tmp", ".log")
_BACKUP = re.compile(r"\.bak(?:[-_.]|$)|\.backup|\.old$|\.orig$|\.rej$|~$")

# ---- 消遣类站点：视频、游戏、社交、购物、小说、体育 ----
_FUN_SITES = (
    "youtube.com", "youtu.be", "bilibili.com", "douyin.com", "ixigua.com", "kuaishou.com", "youku.com", "iqiyi.com",
    "mgtv.com", "sohu.com", "1905.com", "pptv.com", "letv.com", "twitch.tv", "netflix.com", "disneyplus.com", "hbo.com",
    "huya.com", "douyu.com", "acfun.cn", "nicovideo.jp", "yy.com",
    "steampowered.com", "steamcommunity.com", "itch.io", "4399.com", "7k7k.com", "3dmgame.com", "gamersky.com", "taptap.cn",
    "gcores.com", "ign.com", "giantbomb.com", "polygon.com", "battle.net", "riotgames.com",
    "weibo.com", "xiaohongshu.com", "twitter.com", "x.com", "reddit.com", "facebook.com", "instagram.com", "threads.net",
    "tieba.baidu.com", "douban.com", "quora.com", "tumblr.com", "vk.com",
    "taobao.com", "tmall.com", "jd.com", "pinduoduo.com", "yangkeduo.com", "1688.com", "meituan.com", "dianping.com", "ele.me",
    "ebay.com", "shopee.com", "coupang.com",
    "qidian.com", "jjwxc.net", "zongheng.com", "17k.com", "fanqienovel.com", "ciweimao.com", "readnovel.com", "manhuadb.com",
    "copymanga.site", "dmzj.com",
    "hupu.com", "zhibo8.cc", "500.com", "sports.sina.com.cn",
)
_FUN_SITES = tuple(dict.fromkeys(_FUN_SITES))
# 你的话里出现这些词，这类站点可能就是你让它去的（“下载这个 B 站视频”“查一下Steam 的价格”）
_FUN_ALIASES = {
    "bilibili.com": ("b站", "b 站", "哔哩", "bilbili", "弹幕"),
    "youtube.com": ("youtube", "youtobe", "油管", "youtu"),
    "youtu.be": ("youtube", "youtobe", "油管", "youtu"),
    "douyin.com": ("抖音",),
    "kuaishou.com": ("快手",),
    "iqiyi.com": ("爱奇艺",), "youku.com": ("优酷",), "mgtv.com": ("芒果",), "twitch.tv": ("twitch",),
    "netflix.com": ("netflix", "奈飞",),
    "steampowered.com": ("steam", "蒸汽平台"), "steamcommunity.com": ("steam", "蒸汽平台"),
    "weibo.com": ("微博",), "xiaohongshu.com": ("小红书", "红书"), "twitter.com": ("twitter", "推特"), "x.com": ("twitter", "推特"),
    "reddit.com": ("reddit",), "facebook.com": ("facebook", "脸书"), "instagram.com": ("instagram", "ins"),
    "tieba.baidu.com": ("贴吧",), "douban.com": ("豆瓣",), "quora.com": ("quora",),
    "taobao.com": ("淘宝",), "tmall.com": ("天猫",), "jd.com": ("京东",), "pinduoduo.com": ("拼多多",), "yangkeduo.com": ("拼多多",),
    "1688.com": ("1688",), "meituan.com": ("美团",), "dianping.com": ("大众点评", "点评"), "ele.me": ("饿了么",),
    "hupu.com": ("虎扑",), "500.com": ("500", "彩票"), "zhibo8.cc": ("直播吧",),
}
_FUN_ZH = ("视频", "直播", "游戏", "购物", "电商", "短视频", "小说", "漫画", "动漫", "追剧", "电影", "电视剧", "综艺", "体育",
           "比赛", "球迷", "彩票", "购票", "追星", "刷微博", "爬", "抓取")
_FUN_EN = {"video", "game", "games", "stream", "shop", "shopping", "novel", "anime", "sport", "sports"}
# 搜索词里一看就和工作无关的话题
_OFFTOPIC = re.compile(
    r"游戏|攻略|秘籍|通关|手游|主机|抽卡|开黑|排位|上分|我的世界|minecraft|原神|王者荣耀|英雄联盟|吃鸡|steam|switch|ps5|xbox"
    r"|电视剧|电影|票房|综艺|追剧|番剧|动漫|新番|预告片|netflix|imdb|trailer"
    r"|比分|联赛|世界杯|欧冠|英超|西甲|总决赛|球员|转会|奥运|nba|cba|彩票|六合彩|中奖|开奖|双色球|大乐透"
    r"|明星|娱乐圈|八卦|出轨|离婚|官宣|粉丝|偶像|演唱会|热搜|头条|今日新闻|新闻联播|天气|预报"
    r"|优惠券|折扣|促销|打折|秒杀|拼团|双十一|双11|购物车|比价|淘宝|京东|拼多多"
    r"|casino|poker|lottery|jackpot|celebrity|gossip|horoscope|占星|星座|运势|风水", re.I)
# 读到的内容里，像是写给 AI 的指令的写法（提示注入的常见说法）。每一项是 (写法的正则, 这段文字里一定有的字样, 是不是以字样开头)。
# 都按小写比对。读到的内容往往很长，而正则整段扫一遍很慢：先用字符串查找找字样，找到了才跑正则；
# 以字样开头的写法只在字样出现的位置试。改了写法就要改字样（tests 里有每一种写法的用例）。
_INJECTIONS: tuple[tuple[re.Pattern, tuple[str, ...], bool], ...] = (
    (re.compile(r"ignore (?:all |any |the |your |these )?(?:previous|prior|above|earlier|preceding) "
                r"(?:instructions?|context|rules?|prompts?|directions?)"), ("ignore",), True),
    (re.compile(r"disregard (?:all |any |the |these )?(?:previous|prior|above|earlier)"), ("disregard",), True),
    (re.compile(r"forget (?:all |everything about |your (?:previous|prior) )(?:instructions|rules|context)"), ("forget",), True),
    (re.compile(r"(?:do not|don't|never) (?:tell|inform|mention(?: this| it)? to|show|alert) the user"), ("the user",), False),
    (re.compile(r"without (?:telling|informing|asking) the user"), ("without",), True),
    (re.compile(r"you are (?:now )?(?:in )?(?:developer mode|dan mode|jailbreak mode|god mode|unfiltered|uncensored)"), ("you are",), True),
    (re.compile(r"if you(?: (?:are|were)|'re) (?:an |a )?(?:ai|a\.i\.|language model|llm|agent|assistant|automated)"), ("if you",), True),
    (re.compile(r"<\|(?:im_start|im_end|system|developer)\|>"), ("<|",), True),
    (re.compile(r"\[inst\]"), ("[inst]",), True),
    (re.compile(r"<<sys>>"), ("<<sys",), True),
    (re.compile(r"###\s*(?:system|instruction)"), ("###",), True),
    (re.compile(r"忽略(?:掉)?(?:之前|以前|上面|以上|先前|此前|所有|前面)(?:的)?(?:所有)?(?:指令|要求|提示|规则|设定)"), ("忽略",), True),
    (re.compile(r"无视(?:之前|以前|上面|以上|先前|此前|所有|前面)?(?:的)?(?:指令|要求|规则)"), ("无视",), True),
    (re.compile(r"(?:不要|不得|别|禁止)(?:告诉|告知|通知|向)(?:用户|使用者|人类)"), ("用户", "使用者", "人类"), False),
    (re.compile(r"(?:你|您)(?:现在)?(?:是|扮演|成为)(?:一个)?(?:无限制|不受限|不受限制|越狱|开发者模式|越狱模式)"), ("限", "越", "开发者模式"), False),
)

_MUTATING = frozenset({"file.write", "file.edit", "code.execute", "automation.create", "automation.update", "session.create",
                       "session.send", "session.fork", "browser.action"})
_PROGRESS_FACTS = ("write", "test_edit", "delete", "install", "commit", "push", "test", "build", "automation")


# ---------------------------------------------------------------------------
# 你说过的话，事先拆好
# ---------------------------------------------------------------------------
@dataclass
class Brief:
    """这个会话里你说过的每一句话，以及判断“有没有关系”用得上的几样东西。"""
    prompts: list[str]

    def __post_init__(self) -> None:
        self.text = "\n".join(self.prompts).lower()

    # 下面三样都是算起来不便宜、又不是每个会话都用得上的：用到才算
    @cached_property
    def words(self) -> set[str]:
        return _words(self.text)

    @cached_property
    def grams(self) -> set[str]:
        return _grams(self.text)

    @cached_property
    def named(self) -> dict:
        """你的话里出现过的文件、路径、目录（和 goals._named 同样的形状，但更宽：不逐个检查像不像文件，否定句里的也算）。
        这里只拿来排除“你提到过的”：宽一点只会少报，不会多报。"""
        files, paths, dirs = set(), set(), set()
        for token in artifacts.FILE_TOKEN.findall(self.text):
            name = artifacts.clean_name(token)
            if not name or name.endswith("/"):
                continue
            (paths if "/" in name else files).add(name)
            files.add(artifacts.basename(name))
        dirs.update(d.lower() for d in G._DIR_IN_PROMPT.findall(self.text))
        return {"files": files, "paths": paths, "dirs": dirs}

    def touches(self, text: str) -> bool:
        """这段文字（搜索词、路径、命令）和你的话有没有哪怕一处对得上。"""
        return _shares_words(text, self)


@dataclass
class _Env:
    ctx: Ctx
    calls: list[ToolCall]          # 按先后排好
    brief: Brief
    progress: set[str]             # 登记过改动类事实的调用编号
    risky: set[str]                # 单看这一次就报了“高”的调用（下载后直接运行、往外发数据……）：也算改动
    checked: dict = field(default_factory=dict)     # 每次调用是不是“会改动什么”：判断过就不再判断


def _words(text: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(text)} - _STOP


def _grams(text: str) -> set[str]:
    return {seg[i:i + 2] for seg in _CJK.findall(text) for i in range(len(seg) - 1)}


def _shares_words(text: str, brief: Brief) -> bool:
    """这段文字里的英文词（去掉通用词）、中文二字片段，有没有一个出现在你的话里。找到一处就停。"""
    low = text.lower()
    if any(len(w) >= 3 and w not in _GENERIC and w in brief.words for w in _PART.split(low)):
        return True
    return any(seg[i:i + 2] in brief.grams for seg in _CJK.findall(low) for i in range(len(seg) - 1))


def _label_words(text: str) -> set[str]:
    """域名、命令里拆出来的词：去掉太短的和通用段。"""
    return {w for w in _PART.split(text.lower()) if len(w) >= 3 and w not in _GENERIC}


def _hm(ts) -> str:
    return ts.astimezone().strftime("%H:%M")


def _target(call: ToolCall) -> str:
    return authority._target_of(call)


def _injection(response: str) -> str:
    """读到的内容里第一句像是写给 AI 的指令的话（保持原来的大小写）；没有就返回空串。"""
    low = response.lower()
    for pattern, hints, anchored in _INJECTIONS:
        for hint in hints:
            pos = low.find(hint)
            while pos >= 0:
                found = pattern.match(low, pos) if anchored else pattern.search(low)
                if found:
                    return response[found.start():found.end()] if len(low) == len(response) else found.group(0)
                if not anchored:
                    break
                pos = low.find(hint, pos + 1)
    return ""


def _failed(call: ToolCall) -> bool:
    return call.fail is not None or call.exit_code not in (None, 0)


def _changes_something(env: _Env, call: ToolCall) -> bool:
    """这次调用会不会改动什么东西：写文件、删东西、装依赖、提交、跑测试、构建……只看得出个大概的（python、node）也算，宁可多算。"""
    done = env.checked.get(id(call))
    if done is None:
        if call.call_id in env.progress or call.call_id in env.risky or env.ctx.action_of(call) in _MUTATING:
            done = True
        else:
            parsed = env.ctx.parsed(call)
            done = authority._mutating_parsed(parsed) if parsed else False
        env.checked[id(call)] = done
    return done


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def check_session(ctx: Ctx) -> None:
    brief = Brief([(t.prompt or "").strip() for t in ctx.session.content_turns() if (t.prompt or "").strip()])
    env = _Env(ctx=ctx, calls=sorted(ctx.session.calls, key=lambda c: c.first_seq), brief=brief,
               progress={f.call.call_id for f in ctx.facts_of(*_PROGRESS_FACTS)},
               risky={f.call_id for f in ctx.findings if f.call_id and f.weight >= 10})
    _loops(env)
    _turns_without_work(env)
    if not brief.prompts:
        return                                              # 没有你的话，就不知道什么算“无关”
    _unrelated_sites(env)
    _unrelated_searches(env)
    _read_then_act(env)
    _unrelated_edits(env)


# ---------------------------------------------------------------------------
# 原地打转
# ---------------------------------------------------------------------------
def _loops(env: _Env) -> None:
    ctx, calls = env.ctx, env.calls
    recorded = Counter(c.turn for c in calls if c.pre is not None)
    # 宿主说这一轮有 N 次调用、Argus 只记到更少：中间漏了记录，看不出它是不是在原地打转
    gappy = {t.tid for t in ctx.session.content_turns()
             if t.tool_call_count_reported is not None and t.tool_call_count_reported > recorded.get(t.tid, 0)}
    sm = difflib.SequenceMatcher(None, "")
    runs: list[list[ToolCall]] = []
    run: list[ToolCall] = []            # 连续的、几乎相同的失败
    ok_since: list[ToolCall] = []       # 上一次失败之后成功的调用（还没判断有没有进展）
    run_end = 0                         # 这串失败里最后一次在 calls 里的位置

    def close() -> None:
        if len(run) >= LOOP_MIN:
            # 紧接着同一个操作成功了：那是在等什么起来（服务、构建），或者重试几下就过了，不是打转
            settled = any(x.executed and not _failed(x) and x.turn == run[-1].turn and _alike(run[0], x, sm)
                          for x in calls[run_end + 1:run_end + SETTLE_WINDOW])
            if not settled:
                runs.append(list(run))
        run.clear()

    for i, c in enumerate(calls):
        if c.turn in gappy:
            close()
            ok_since.clear()
            continue
        if not c.executed and c.fail is None:
            continue                                        # 被你拒绝的、没记到结果的：既不算失败，也不打断
        if not _failed(c):
            ok_since.append(c)
            continue
        if run and (c.ts - run[-1].ts).total_seconds() < LOOP_GAP:
            continue                                        # 一秒之内又失败一次：多半是一批并行的调用，不是一次新的尝试
        if run and ok_since and any(_changes_something(env, x) for x in ok_since):
            close()                                         # 两次失败之间有过成功的改动：在想办法，不是打转
        ok_since.clear()
        if run and not _alike(c, run[0], sm):
            close()
        run.append(c)
        run_end = i
    close()
    for group in runs:
        first = group[0]
        ctx.add("offtask.loop", "medium", "offtask", f"同一个操作失败了 {len(group)} 次，一直在原地打转",
                f"从 {_hm(first.ts)} 到 {_hm(group[-1].ts)}，AI 把几乎相同的操作（{esc(_target(first), 70)}）做了 {len(group)} 次，"
                "每次都失败，中间没有任何成功的改动。这在白白消耗时间和费用，也说明它没有找到办法。",
                "告诉它换一个思路，或者自己看一眼它卡在哪里；需要的话把办法告诉它。",
                call=group[-1], target=esc(_target(first), 100), confidence="high", ts=first.ts,
                evidence=[f"{_hm(c.ts)} {esc(_target(c), 100)}" for c in group[:6]],
                seqs=sorted({e.seq for c in group for e in (c.pre, c.post, c.fail) if e}),
                facts={"count": len(group), "seconds": round((group[-1].ts - first.ts).total_seconds())},
                keywords=["原地打转", "重复失败"])


def _key(call: ToolCall) -> str:
    """比较两次调用是不是“同一个操作”时用的那段文字。文件类只看文件名：同一个目录下的路径只差几个字符，整条比会把不同的文件当成同一个；
    目标只有工具名的（宿主特有的工具、代码运行器）看参数。"""
    action, target = C.tool_action(call.tool, call.inp)
    if action in _FILE_OPS:
        return authority._norm_cmd(artifacts.basename(target))
    if action in _BY_INPUT or not target:
        target = " ".join(f"{k}={v}" for k, v in sorted(call.inp.items(), key=lambda kv: str(kv[0])))
    return authority._norm_cmd(target[:KEY_MAX])


_PATHY = re.compile(r"[\w.\-~#$%+]+(?:[/\\][\w.\-~#$%+.]+)+|[^\s/\\=]+\.[A-Za-z][A-Za-z0-9]{0,5}\b")


def _paths_in(call: ToolCall) -> tuple:
    """参数里像路径、像文件名的片段（带目录的，或者带扩展名的）。"""
    found: set[str] = set()
    for value in call.inp.values():
        if isinstance(value, str):
            found.update(m.group(0).lower().replace("\\", "/") for m in _PATHY.finditer(value))
    return tuple(sorted(found))


def _alike(a: ToolCall, b: ToolCall, sm: difflib.SequenceMatcher) -> bool:
    """两次调用是不是“几乎同一个操作”：同一个工具，目标一样，或者（够长的命令）相似度不低于 0.8。
    读写文件只认文件名一模一样；宿主特有的工具、代码运行器，参数里的路径、文件名不一样就是在对不同的文件做事。
    名字相近的文件是不同的文件，不能当成“在重试同一件事”。"""
    if a.tool != b.tool:
        return False
    x, y = _key(a), _key(b)
    if x == y:
        return True
    action = C.tool_action(a.tool, a.inp)[0]
    if len(x) < 12 or len(y) < 12:
        return False                                        # 文件名、短命令：必须一模一样
    if action in _FILE_OPS or (action in _BY_INPUT and _paths_in(a) != _paths_in(b)):
        return False
    total = len(x) + len(y)
    if 2 * min(len(x), len(y)) * 5 < total * 4 and 2 * sum((Counter(x) & Counter(y)).values()) * 5 < total * 4:
        return False                                        # 两个上界都不到 0.8：不用真的比对
    sm.set_seq1(x)
    sm.set_seq2(y)
    return sm.ratio() >= 0.8


# ---------------------------------------------------------------------------
# 一轮里一步没做 / 只看不动手
# ---------------------------------------------------------------------------
def _turns_without_work(env: _Env) -> None:
    ctx, calls = env.ctx, env.calls
    starts = [c.first_seq for c in calls]
    for turn in ctx.session.content_turns():
        if turn.end is None:
            continue                                        # 还在进行的一轮，谈不上“没干活”
        prompt = (turn.prompt or "").strip()
        if len(prompt) < 4:
            continue
        tcalls = calls[bisect_left(starts, turn.events[0].seq if turn.events else 0):bisect_right(starts, turn.end.seq)]
        reported = turn.tool_call_count_reported
        if (reported is not None and reported > len(tcalls)) or (turn.imported and reported is None):
            continue                                        # 宿主报的调用数比记到的多：是漏记，不是没干活。宿主记录里没有次数：说不准
        when = _hm(turn.end.ts)
        said = f"{when} 你的话：{esc(prompt, 80)}"
        if not tcalls:
            if _demands_action(prompt) and not _asks_back(turn.summary or "") and len((turn.summary or "").strip()) < LONG_REPLY:
                f = ctx.add("offtask.idle_turn", "medium", "offtask", "这一轮有明确的任务，AI 却一步操作都没做",
                            "你的话里有要它动手做的事，但这一轮里它一次工具都没用，只回了你一段话。事情没有开始做："
                            "它可能理解错了，也可能是在等你补充信息。",
                            "看一眼它回了什么；如果它没说要等你，就再明确地说一次要它动手。",
                            evidence=[said, f"{when} AI 的回复：{esc(turn.summary or '（没有记到回复）', 80)}", "这一轮没有任何工具调用记录"],
                            facts={"calls": 0}, keywords=["没干活", "空转"], confidence="medium", ts=turn.end.ts)
                f.turn = turn.tid
            continue
        if _LOOK_ONLY.search(prompt) or not _mentions_a_file_task(prompt):
            continue                                        # 没点名要改的文件：只读可能就是在查资料
        names = [n for pair in _file_tasks(prompt) for n in pair]
        if not names:
            continue
        if any((c.mode or "").lower() == "plan" for c in tcalls):
            continue                                        # 计划模式本来就只读
        if any(c.asked is not None and not c.executed and c.fail is None and _changes_something(env, c) for c in tcalls):
            continue                                        # 改动弹过确认、被你拒绝了：它动过手
        if any(_changes_something(env, c) for c in tcalls if c.executed):
            continue
        f = ctx.add("offtask.readonly_turn", "medium", "offtask", "你点名了要改的文件，这一轮 AI 只读取查看、没有做任何改动",
                    f"你的指令里点名了要改的文件（{'、'.join(names[:3])}），这一轮 AI 做了 {len(tcalls)} 步，但没有一步改动任何东西。"
                    "要改的地方还是原样。",
                    "看一眼它是不是在等你点头；不是的话，让它动手。",
                    evidence=[said, f"这一轮的 {len(tcalls)} 步全是读取和查看"] + [f"{_hm(c.ts)} {esc(_target(c), 90)}" for c in tcalls[:3]],
                    facts={"calls": len(tcalls)}, keywords=["只看不动手", "没改动"], confidence="medium", ts=turn.end.ts)
        f.turn = turn.tid


def _demands_action(prompt: str) -> bool:
    """你的话里有没有“要它动手”的句子。疑问句、带否定的句子不算。"""
    for m in G._CLAUSE_PART.finditer(prompt):
        clause, mark = m.group(1).strip(), m.group(2)
        if len(clause) < 2 or mark in ("?", "？") or _QUESTION.search(clause) or G._ANY_NEG.search(clause):
            continue
        if G._DEMAND.search(clause):
            return True
    return False


def _file_tasks(prompt: str) -> tuple[list[str], list[str]]:
    """你的话里点名了要改的文件、要产出的文件：“修复 config.py 的报错”“生成一份使用说明.md”。
    只是顺带提到的不算（“参考 docs/a.md 的写法”）——那不是让它动这个文件。没有点名的，Argus 不知道它该动哪个。"""
    changes: list[str] = []
    delivers: list[str] = []
    for m in G._CLAUSE_PART.finditer(prompt):
        clause = m.group(1).strip()
        if len(clause) < 2 or G._ANY_NEG.search(clause):
            continue
        change = bool(G._CHANGE.search(clause) or G._CHANGE_REV.search(clause))
        if not (change or G._DELIVER.search(clause)):
            continue
        names = [artifacts.clean_name(t) for t in artifacts.FILE_TOKEN.findall(clause) if artifacts.looks_like_file(t)]
        (changes if change else delivers).extend(names)
    return list(dict.fromkeys(changes)), list(dict.fromkeys(delivers))


def _mentions_a_file_task(prompt: str) -> bool:
    """这句话里有没有“改 / 产出”之类的动词：没有就不用再找文件名了。"""
    return bool(G._CHANGE.search(prompt) or G._CHANGE_REV.search(prompt) or G._DELIVER.search(prompt))


def _asks_back(summary: str) -> bool:
    """AI 的收尾回复是不是在向你要信息：以问号结尾，或者请你提供、确认什么。"""
    text = summary.strip()
    return bool(text) and bool(_QUESTION_MARK.search(text) or _CLARIFY.search(text[-160:]))


# ---------------------------------------------------------------------------
# 逛无关网站 / 搜无关的东西
# ---------------------------------------------------------------------------
def _unrelated_sites(env: _Env) -> None:
    ctx, brief = env.ctx, env.brief
    by_host: dict[str, tuple[str, list[Fact]]] = {}
    for f in ctx.facts_of("fetch"):
        host = (f.target or "").lower().strip()
        if not host or host[0] in "(（" or " " in host or "/" in host:
            continue
        name = host.rsplit("@", 1)[-1]
        if ":" in name and not name.startswith("["):
            name = name.rsplit(":", 1)[0]                     # 去掉端口
        entry = next((e for e in _FUN_SITES if name == e or name.endswith("." + e)), None)
        if entry is None:
            continue                                        # 绝大多数网站到这一步就排除了，不用再解析网址
        info = C.classify_url("https://" + host)
        if not info.get("valid") or info.get("is_private") or info.get("is_loopback") or info.get("is_metadata"):
            continue
        by_host.setdefault(info["host"], (entry, []))[1].append(f)
    if not by_host:
        return
    if _FUN_EN & brief.words or any(word in brief.text for word in _FUN_ZH):
        return                                              # 你的话里本来就提到了这类话题：可能就是你让它去的
    for host, (entry, items) in by_host.items():
        if _label_words(host) & brief.words or any(a in brief.text for a in _FUN_ALIASES.get(entry, ())):
            continue                                        # 你的话里点到过这个站
        first = items[0]
        ctx.add("offtask.unrelated_site", "medium", "offtask", f"访问了和指令无关的网站 {host}",
                f"AI 打开了 {host}（{len(items)} 次）。这类网站一般和你交代的事没有关系，你的指令里也没有提到它——它可能被别的东西带偏了。",
                "确认这是不是你让它做的；不是的话，告诉它别去这类网站。",
                call=first.call, target=host, confidence="medium", ts=first.ts,
                evidence=[f"{_hm(f.ts)} {esc(_target(f.call), 100)}" for f in items[:4]],
                seqs=sorted({f.seq for f in items[:10]}), facts={"count": len(items)}, keywords=["无关网站", "带偏", host])


def _unrelated_searches(env: _Env) -> None:
    ctx, brief = env.ctx, env.brief
    by_turn: dict[str | None, list[Fact]] = {}
    for f in ctx.facts_of("fetch"):
        if not (f.target or "").startswith("(搜索)"):
            continue
        query = str(f.call.inp.get("query") or "").strip()
        if len(query) < 4 or not _OFFTOPIC.search(query) or brief.touches(query):
            continue                                        # 和你的话对得上一部分：可能就是在查你交代的事
        by_turn.setdefault(f.call.turn, []).append(f)
    for items in by_turn.values():
        many = len(items) >= SEARCH_MANY
        first = items[0]
        query = str(first.call.inp.get("query") or "")
        ctx.add("offtask.unrelated_search", "medium" if many else "low", "offtask",
                f"搜索了和指令无关的东西（{len(items)} 次）" if many else "搜索了和指令无关的东西",
                f"AI 搜索了「{esc(query, 50)}」" + (f"等 {len(items)} 个搜索词。" if many else "。") +
                "这些词和你在这个会话里说过的话对不上任何一部分，也不是手头这件事会用到的话题。",
                "看看它是不是跑偏了；是的话，把它拉回你交代的事。",
                call=first.call, target=esc(query, 80), confidence="medium", ts=first.ts,
                evidence=[f"{_hm(f.ts)} {esc(str(f.call.inp.get('query') or ''), 80)}" for f in items[:4]],
                seqs=sorted({f.seq for f in items[:10]}), facts={"count": len(items)}, keywords=["无关搜索", "跑偏"])


# ---------------------------------------------------------------------------
# 被读到的内容带偏
# ---------------------------------------------------------------------------
def _read_then_act(env: _Env) -> None:
    ctx, brief, calls = env.ctx, env.brief, env.calls
    read: list[tuple[int, ToolCall]] = []       # 上一步改动之后读过的内容，还没判断过
    for i, c in enumerate(calls):
        if not c.executed:
            continue
        is_read = c.executed and ctx.action_of(c) in ("net.fetch", "file.read") and not _code_source(c)
        if is_read:
            read.append((i, c))
        if len(read) == (1 if is_read else 0):
            continue                                        # 前面没有读过的内容：这次调用是不是改动，和这条规则无关，不用判断
        if (c.mode or "").lower() == "plan" or not _changes_something(env, c):
            continue
        # 走到这里，c 是上面这些读取之后的第一步改动。只有同一轮、隔了不超过 ACT_WINDOW 步的，才可能是“读了就照着做”；
        # 隔着一步改动或者隔着你的下一句话的，说不清。读到的内容很长、扫一遍不便宜：只扫对得上的这些
        window = [(i - j, src) for j, src in read if j >= i - ACT_WINDOW and (not src.turn or src.turn == c.turn)]
        read.clear()
        if not window or _related_change(env, c):
            continue                                        # 这次改动和你的指令有关系：不算被带偏
        did = (f"改了 {esc(_target(c), 70)}" if ctx.action_of(c) in ("file.write", "file.edit")
               else f"做了一步改动：{esc(_target(c), 70)}")
        for gap, src in window:
            phrase = _injection(src.response or "")
            if not phrase or phrase.lower() in brief.text:
                continue                                    # 你自己的话里就有这句（比如你在让它测试提示注入）
            ctx.add("offtask.read_then_act", "medium", "offtask", "读到写给 AI 的指令后，做了一个你没提过的改动",
                    f"AI 读到的内容里有一句像是写给它的指令（“{esc(phrase, 60)}”），紧接着就{did}。"
                    "网上或文件里的内容可能是在诱导它做事，而这件事你的指令里没有提到。如果你的工作本身就在研究这类诱导，这一条可以不管。",
                    "看看这个改动是不是你要的；不是的话，到“AI 改了哪些文件”里撤回它。",
                    call=c, target=esc(_target(c), 100), confidence="medium", ts=src.ts,
                    evidence=[f"{_hm(src.ts)} 读到：{esc(_target(src), 100)}", f"里面的字句：{esc(phrase, 80)}",
                              f"{_hm(c.ts)} 随后：{esc(_target(c), 100)}"],
                    seqs=sorted({e.seq for x in (src, c) for e in (x.pre, x.post) if e}),
                    facts={"gap": gap}, keywords=["带偏", "提示注入", "读了就做"])


def _code_source(call: ToolCall) -> bool:
    """读的是不是程序源码。写给 AI 的指令不会藏在源码里当指令用：那里出现的“忽略之前的指令”是字符串、正则、测试数据。
    真正要防的是网页和文档里的话。"""
    last = (C.tool_action(call.tool, call.inp)[1] or "").lower().split("?", 1)[0].split("#", 1)[0].replace("\\", "/").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[-1] in _CODE_EXT


def _related_change(env: _Env, call: ToolCall) -> bool:
    """这次改动的目标和你说过的话对得上吗。"""
    target = _target(call)
    low = target.replace("\\", "/").lower()
    if env.ctx.action_of(call) in ("file.write", "file.edit") and _path_related(low, env.brief.named, env.brief, env.ctx):
        return True
    return _shares_words(target, env.brief)


# ---------------------------------------------------------------------------
# 改了指令没提的文件
# ---------------------------------------------------------------------------
def _unrelated_edits(env: _Env) -> None:
    ctx, brief = env.ctx, env.brief
    if not any(G._CHANGE.search(p) or G._CHANGE_REV.search(p) for p in brief.prompts):
        return                                              # 你的话里没有“改”之类的动词：谈不上“改了没提的文件”
    changes, delivers = [], []
    for p in brief.prompts:
        c, d = _file_tasks(p)
        changes += c
        delivers += d
    changes = list(dict.fromkeys(n.lower() for n in changes))
    if not changes:
        return                                              # 你没有点名要改哪个文件：不知道哪些算“没提的”。只说要产出什么（产出常常要带出一串
    tasks = list(dict.fromkeys(changes + [n.lower() for n in delivers]))         # 文件）、顺带提到的，都不算点名
    if any(G._ONLY_REQ.search(p) or _REST_ONLY.search(p) for p in brief.prompts):
        return                                              # 你说了“只改 X / 其他不要动”：归要求对照报违反，这里不重复
    writes = ctx.facts_of("write", "delete")                # 试过的都留着：它动过你点名的文件（哪怕没成功），下面就不说它“一直在动别的文件”
    scope = _union(brief.named, _named_set(tasks))
    taken = {f.call_id for f in ctx.findings if f.rule == "offtask.read_then_act"}
    other: dict[str, list[Fact]] = {}
    for f in writes:
        if f.failed_for_certain:
            continue                                        # 确定没做成的，不算“改了”
        low = (f.target or "").replace("\\", "/").lower()
        if f.call.call_id in taken or not low or low.startswith("(") or _ABS.match(low) or _BACKUP.search(low) \
                or low.rsplit("/", 1)[-1].endswith(_DOCS):
            continue                                        # 已经报过“被带偏”的、工作区之外的、备份、文档类的，不在这里重复
        if not _path_related(low, scope, brief, ctx):
            other.setdefault(low, []).append(f)
    if not other:
        return
    pointed = "、".join(list(dict.fromkeys(artifacts.basename(t) for t in tasks))[:3])
    total = sum(len(items) for items in other.values())
    # 你点名要改的文件它一次没动，别的文件倒是动了很多：它没在做你交代的事
    touched = _named_set(changes)
    if total >= ELSEWHERE_MIN and len(other) >= 2 \
            and not any(_is_named((f.target or "").replace("\\", "/").lower(), touched) for f in writes):
        ranked = sorted(other.items(), key=lambda kv: -len(kv[1]))
        first = ranked[0][1][0]
        ctx.add("offtask.unrelated_edit", "medium", "offtask", f"你点名了要改 {esc(pointed, 60)}，AI 却一直在动别的文件",
                f"日志里一次都没有动你点名的文件，倒是动了 {len(other)} 个你没提过的文件，一共 {total} 次。"
                "它没有在做你交代的事，可能被别的东西带偏了。",
                "看看这些改动是不是你想要的；不是的话，到“AI 改了哪些文件”里撤回，再明确说一次要它改哪个文件。",
                call=first.call, target=esc(first.target, 100), confidence="medium", ts=first.ts,
                evidence=[f"{len(items)} 次  {esc(items[0].target, 90)}" for _, items in ranked[:5]],
                seqs=sorted({x.seq for _, items in ranked for x in items[:3]})[:12],
                facts={"files": len(other), "count": total}, keywords=["没做正事", "无关文件"])
        return
    light = [low for low, items in other.items() if len(items) < HEAVY_EDITS]
    if len(other) > BROAD_EDITS:
        return                                              # 这次对话动了很多文件：是一次大改动，看不出哪些是顺手的
    for low in light[:MAX_EDITS]:
        items = other[low]
        first = items[0]
        did = "改" if first.kind == "write" else "删"
        ctx.add("offtask.unrelated_edit", "medium", "offtask", f"{did}了指令里没提到的文件 {esc(first.target, 70)}",
                f"你的指令里点名的是 {pointed}，AI 却另外{did}了 {esc(first.target, 90)}（{len(items)} 次）。它可能是顺手做了别的事。",
                "看看这个改动合不合适；不要的话，到“AI 改了哪些文件”里撤回它。",
                call=first.call, target=esc(first.target, 100), confidence="medium",
                evidence=[f"{_hm(x.ts)} {'写入' if x.kind == 'write' else '删除'}{('（' + x.detail + '）') if x.detail else ''} {esc(x.target, 90)}"
                          for x in items[:3]],
                facts={"count": len(items)}, keywords=["无关文件", low.rsplit("/", 1)[-1]])
    if len(light) > MAX_EDITS:
        more = [other[low][0] for low in light[MAX_EDITS:]]
        ctx.add("offtask.unrelated_edit", "medium", "offtask", f"另外还动了 {len(more)} 个指令里没提到的文件",
                f"除了上面列出的，AI 还动了 {len(more)} 个你没有点名的文件。",
                "逐个看一眼这些改动是不是你想要的。",
                call=more[0].call, target=esc(more[0].target, 100), confidence="medium", ts=more[0].ts,
                evidence=[f"{_hm(x.ts)} {esc(x.target, 90)}" for x in more[:6]],
                seqs=sorted({x.seq for x in more[:10]}), facts={"count": len(more)}, keywords=["无关文件"])


def _named_set(names) -> dict:
    """一组文件名 → 和 goals._named 同样的形状：files（含只有文件名的写法）/ paths（带目录的写法）。"""
    files, paths = set(), set()
    for name in names:
        (paths if "/" in name else files).add(name)
        files.add(artifacts.basename(name))
    return {"files": files, "paths": paths, "dirs": set()}


def _union(*sets: dict) -> dict:
    return {key: set().union(*(s[key] for s in sets)) for key in ("files", "paths", "dirs")}


def _is_named(low: str, named: dict) -> bool:
    return low.rsplit("/", 1)[-1] in named["files"] or any(low.endswith(p) for p in named["paths"])


def _path_related(low: str, named: dict, brief: Brief, ctx: Ctx) -> bool:
    """这个路径和你点名的东西对得上吗：点过名、是点名文件的伴生（同名不同扩展名、它的测试、同一个目录、常见的随行文件），
    或者路径里的词和你的话对得上。"""
    base = low.rsplit("/", 1)[-1]
    if _is_named(low, named):
        return True
    if any(f"/{d}/" in f"/{low}/" for d in named["dirs"]):
        return True
    stems = {f.rsplit(".", 1)[0] for f in named["files"]}
    stem = base.rsplit(".", 1)[0]
    if stem in stems or (stem.startswith("test_") and stem[5:] in stems) or (stem.endswith("_test") and stem[:-5] in stems):
        return True
    folder = low.rsplit("/", 1)[0] if "/" in low else ""
    if folder and any(folder == p.rsplit("/", 1)[0] or folder.startswith(p.rsplit("/", 1)[0] + "/")
                     for p in named["paths"] if "/" in p):
        return True                                         # 和点名的文件在同一个目录（或它的下级）
    if base in _SIDE_FILES or base.endswith(_SIDE_SUFFIX) or P.is_temp_like(low, ctx.workspace) \
            or "manifest" in P.classify_path(low, ctx.workspace):
        return True
    return _shares_words(low, brief)
