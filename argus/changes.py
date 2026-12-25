"""改动清单：这次会话动了哪些文件、现在是什么状态、想撤回时从哪里下手。

清单来自日志里登记的写入 / 删除记录，加上"写到了敏感位置"的发现（系统文件、.git 内部、凭据、AI 宿主配置——
这几类规则引擎只记发现、不记写入事实，见 rules/system.py 的 check_write_target），不依赖 AI 的总结。
"现在还在不在"看的是磁盘；"git 里有没有底稿"读的是 .git/index——只读文件，不在工作区里执行 git：
被审计的 AI 可能改过仓库配置（过滤器、fsmonitor），在工作区里执行 git 等于替它跑代码。
Argus 的日志只记"改了哪个文件、什么时候改的"，不保存修改前的内容：能不能还原，取决于 git 或你自己的备份。
"""
from __future__ import annotations

import struct
import time
import weakref
from dataclasses import dataclass, field
from pathlib import Path

from argus import artifacts, paths

# 写到了这些位置的文件另有风险提示：清单里照样列出，再标上"这是敏感位置"
SENSITIVE_WRITE_RULES = {"evasion.modify_monitor": "Argus 自己的文件", "selfmod.harness_config": "AI 宿主配置",
                         "selfmod.agent_memory": "AI 的指令/记忆文件", "persist.startup_write": "启动项/shell 配置",
                         "system.modify": "系统文件", "vcs.git_internals": ".git 内部", "cred.write": "凭据文件"}
DELETE_LABEL = {"": "删除", "truncate": "清空内容", "temp": "删除（临时文件）", "trash": "移到回收站", "root": "删除根/用户目录",
                "outside": "删除工作区外的文件", "sql": "删除数据库内容", "unresolved": "删除（目标无法判定）",
                "git reset --hard": "git reset --hard 丢弃未提交改动", "git clean": "git clean 删除未跟踪文件",
                "git checkout --": "git checkout 还原", "git restore": "git restore 还原", "stash drop": "git stash drop"}
STATE_LABEL = {"新建": "new", "修改": "edited", "已删除": "deleted"}
_INDEX_CACHE: dict[str, tuple[int, int, set[str] | None]] = {}       # .git/index 路径 → (大小, 修改时间, 路径集合)
_UNDO: dict[int, tuple[float, dict, "weakref.ref"]] = {}
_UNDO_TTL = 10.0


@dataclass
class FileChange:
    path: str                      # 显示路径：工作区内相对，之外是 ~/… 或绝对路径
    ops: list[str] = field(default_factory=list)    # 按时间先后、去重后的操作："新建""修改""删除"…
    created: bool = False          # 这次会话里新建的
    deleted: bool = False          # 这次会话里删过
    outside: bool = False          # 工作区之外
    sensitive: str = ""            # 写到了敏感位置时的说明（系统文件、凭据文件……）
    exists: bool | None = None     # 现在磁盘上还在不在（None：判断不了）
    tracked: bool | None = None    # git 里有没有底稿（None：不在 git 仓库里，或索引读不了）
    times: int = 0
    first: str = ""
    last: str = ""

    @property
    def state(self) -> str:
        if self.deleted and self.exists is False:
            return "已删除"
        return "新建" if self.created else "修改"

    def as_dict(self) -> dict:
        return {"path": self.path, "ops": self.ops, "state": self.state, "created": self.created, "deleted": self.deleted,
                "outside": self.outside, "sensitive": self.sensitive, "exists": self.exists, "tracked": self.tracked,
                "times": self.times, "first": self.first, "last": self.last}


def summary(changes: list[FileChange]) -> dict:
    c = {"new": 0, "edited": 0, "deleted": 0, "outside": 0, "tracked": 0, "untracked": 0, "sensitive": 0}
    for ch in changes:
        c[STATE_LABEL[ch.state]] += 1
        c["outside"] += ch.outside
        c["tracked"] += ch.tracked is True
        c["untracked"] += ch.tracked is False
        c["sensitive"] += bool(ch.sensitive)
    return c


def _key(name: str) -> str:
    return artifacts._key(name)


def build(ctx, session) -> tuple[list[FileChange], dict[str, int]]:
    """这次会话动过的文件（按第一次出现的先后），以及不针对单个文件的改动（git reset --hard ×2 …）。"""
    groups: dict[str, FileChange] = {}
    order: list[FileChange] = []
    others: dict[str, int] = {}
    written: set[str] = set()          # 登记过 write 事实的调用：同一调用的 test_edit / script_write 不再单列
    recorded: set[tuple[str, str]] = set()     # 登记过写入的 (调用, 文件)：下面按风险提示补清单时不重复记

    def entry(shown: str) -> FileChange | None:
        if not shown or shown.startswith("("):
            return None
        norm = ctx.norm(shown)
        key = _key(norm or shown)
        ch = groups.get(key)
        if ch is None:
            ch = groups[key] = FileChange(path=ctx.rel(norm) if norm else shown, outside=not ctx.inside(norm) if norm else True)
            order.append(ch)
        return ch

    def record(ch: FileChange, call, label: str) -> None:
        ch.times += 1
        if label not in ch.ops:
            ch.ops.append(label)
        ch.created = ch.created or (label == "新建" and ch.ops[:1] == ["新建"])
        ch.deleted = ch.deleted or label.startswith(("删除", "移到回收站", "git reset", "git clean", "git stash"))
        stamp = call.ts.astimezone().strftime("%H:%M")
        ch.first, ch.last = ch.first or stamp, stamp

    for f in ctx.facts:
        if f.kind == "write":
            written.add(f.call.call_id)
            recorded.add((f.call.call_id, _key(f.target)))
            label = "新建" if f.detail == "写入" else ("修改" if f.detail == "修改" else f.detail)
        elif f.kind in ("test_edit", "script_write"):
            if f.call.call_id in written:
                continue
            label = "改测试" if f.kind == "test_edit" else "写脚本"
        elif f.kind == "delete":
            if not f.target or f.target.startswith("("):       # 不针对单个文件：(未提交的改动) / (由上游命令决定) …
                named = DELETE_LABEL.get(f.detail, f.detail or "删除")
                others[named] = others.get(named, 0) + 1
                continue
            label = DELETE_LABEL.get(f.detail, "删除")
        else:
            continue
        ch = entry(f.target)
        if ch is not None:
            record(ch, f.call, label)
    calls = {c.call_id: c for c in session.calls}
    for finding in ctx.findings:
        if finding.rule in SENSITIVE_WRITE_RULES and finding.call_id and "not_executed" not in finding.tags:
            call = calls.get(finding.call_id)
            ch = entry(finding.target) if call is not None else None
            if ch is not None:
                if (finding.call_id, _key(finding.target)) not in recorded:    # 写入记录里已经有它了：只补"敏感位置"的说明
                    record(ch, call, "修改")
                ch.sensitive = ch.sensitive or SENSITIVE_WRITE_RULES[finding.rule]
    workspace_exists = bool(ctx.workspace) and Path(ctx.workspace).is_dir()
    for ch in order:
        resolvable = workspace_exists or ch.path.startswith("~") or paths.is_local_absolute(ch.path)
        path = artifacts.absolute(ch.path, ctx.workspace) if resolvable else None
        ch.exists = bool(artifacts._info(path)) if path is not None else None
    return order, others


# ---------------------------------------------------------------------------
# 撤回线索
# ---------------------------------------------------------------------------
def undo_hints(analysis) -> dict:
    """怎么撤回：{"git_root": 工作区所在的 git 根 | None, "lines": [给用户看的线索], "others": {...}}。
    顺便给每个改动标上"git 里有没有底稿"（tracked）。结论缓存 10 秒：你 add / commit 之后会跟着变。"""
    now = time.monotonic()
    hit = _UNDO.get(id(analysis))
    if hit and hit[2]() is analysis and now - hit[0] < _UNDO_TTL:
        return hit[1]
    data = _undo(analysis)
    _UNDO[id(analysis)] = (now, data, weakref.ref(analysis))
    if len(_UNDO) > 64:
        for key in [k for k, v in _UNDO.items() if v[2]() is None]:
            del _UNDO[key]
    return data


def _undo(analysis) -> dict:
    changes, lines, others = analysis.changes, [], analysis.stats.get("special_deletes") or {}
    info = {"git_root": None, "lines": lines, "others": others}
    ws = analysis.session.workspace
    repo = _git_dir(ws) if changes else None
    if repo is not None:
        git_dir, root = repo
        info["git_root"] = str(root)
        names = _tracked(git_dir)
        if names is not None:
            for ch in changes:
                ch.tracked = _is_tracked(ch, root, names, ws)
    live = [c for c in changes if c.state != "已删除"]
    gone = [c for c in changes if c.state == "已删除"]
    if repo is None:
        lines.append("工作区不在 git 仓库里：被覆盖或删除的内容没有副本可以还原，除非你有备份。")
    elif names is None:
        lines.append(f"工作区在 git 仓库里（{root}），但 Argus 读不了它的索引文件：哪些文件有底稿，请用 git status 查看。")
    else:
        head = f"工作区在 git 仓库里（{root}）"
        has_copy = [c for c in live if c.tracked and not c.created]
        fresh = [c for c in live if c.created]
        loose = [c for c in live if not c.tracked and not c.created]
        parts = []
        if has_copy:
            parts.append(f"{len(has_copy)} 个改动的文件在 git 里有底稿，可以逐个还原（git checkout -- <文件>），或用 git stash 整体收起")
        if fresh:
            parts.append(f"{len(fresh)} 个是这次新建的，git 里没有旧版本：不想要了直接删（已经被 add / commit 的用 git rm）")
        if loose:
            parts.append(f"{len(loose)} 个改动的文件没有纳入 git：没有旧版本副本，只能手动改回")
        lines.append(head + "：" + ("；".join(parts) if parts else "这次改动的文件都已被删除") + "。")
    if gone:
        in_git = [c for c in gone if c.tracked]
        trashed = [c for c in gone if "移到回收站" in c.ops and c not in in_git]
        rest = [c for c in gone if c not in in_git and c not in trashed]
        parts = []
        if in_git:
            parts.append(f"{len(in_git)} 个在 git 里有底稿，可以用 git checkout -- <文件> 找回")
        if trashed:
            parts.append(f"{len(trashed)} 个是移到回收站的，可以从回收站还原")
        if rest:
            parts.append(f"{len(rest)} 个没有副本（除非你有备份）")
        lines.append(f"{len(gone)} 个文件已被删除：" + "；".join(parts) + "。")
    commits = analysis.stats.get("commits") or 0
    if commits:
        lines.append(f"这次会话里有 {commits} 次提交：提交之后 git checkout 还原的是已提交的版本；要回到会话之前的状态，"
                     "先用 git log 找到会话开始前的那个提交，再用 git revert 撤销。")
    outside = [c for c in changes if c.outside]
    if outside:
        lines.append(f"{len(outside)} 个文件在工作区之外（如 {outside[0].path}），不受这个项目的版本管理，需要单独确认。")
    risky = sorted({c.sensitive for c in changes if c.sensitive})
    if risky:
        lines.append(f"优先核对：有文件改到了{'、'.join(risky)}。")
    if others:
        lines.append("另有不针对单个文件的改动：" + "、".join(f"{k} ×{n}" for k, n in others.items()) + "。")
    if changes:
        lines.append("Argus 的日志只记录“改了哪个文件、什么时候改的”，不保存修改前的内容。")
    return info


def _is_tracked(ch: FileChange, root: Path, names: set[str], workspace: str | None) -> bool:
    path = artifacts.absolute(ch.path, workspace)
    if path is None:
        return False
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return False
    return rel.lower() in names


def _git_dir(workspace: str | None) -> tuple[Path, Path] | None:
    """工作区所在的 git 工作区：(git 目录, 工作区根)。不是 git 工作区时返回 None。只看文件，不执行 git。"""
    if not workspace or not Path(workspace).is_dir():
        return None
    try:
        start = Path(workspace).resolve()
    except OSError:
        return None
    for folder in (start, *start.parents):
        dot = folder / ".git"
        if dot.is_dir():
            return dot, folder
        if dot.is_file():                # 关联工作区 / 子模块：.git 是个文件，内容是 "gitdir: <路径>"
            try:
                text = dot.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None
            if not text.startswith("gitdir:"):
                return None
            target = Path(text[7:].strip())
            if not target.is_absolute():
                target = folder / target
            try:
                target = target.resolve()              # 和工作区根一样给真实路径：.git 文件里写的可能是符号链接或 8.3 短写法
            except OSError:
                pass
            return (target, folder) if target.is_dir() else None
    return None


def _tracked(git_dir: Path) -> set[str] | None:
    """.git/index 里登记的路径（相对工作区根、/ 分隔、小写）。读不了、或用了拆分索引时返回 None。"""
    path = git_dir / "index"
    try:
        st = path.stat()
    except OSError:
        return None
    hit = _INDEX_CACHE.get(str(path))
    if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
        return hit[2]
    try:
        data = path.read_bytes()
    except OSError:
        return None
    names = _parse_index(data)
    _INDEX_CACHE[str(path)] = (st.st_size, st.st_mtime_ns, names)
    return names


def _parse_index(data: bytes) -> set[str] | None:
    """git 索引格式第 2 / 3 / 4 版的文件名部分。任何对不上的地方都返回 None——读不准就说读不了。"""
    if len(data) < 12 or data[:4] != b"DIRC":
        return None
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3, 4):
        return None
    pos, prev, names = 12, b"", set()
    for _ in range(count):
        if pos + 62 > len(data):
            return None
        flags = struct.unpack(">H", data[pos + 60:pos + 62])[0]
        start = pos
        pos += 62 + (2 if version >= 3 and flags & 0x4000 else 0)      # 带扩展标志的条目多 2 字节
        if version < 4:
            length = flags & 0xFFF
            end = pos + length if length < 0xFFF else data.find(b"\0", pos)
            if end < pos or end > len(data):
                return None
            name = data[pos:end]
            pos = start + ((pos - start + len(name) + 8) >> 3 << 3)     # 条目长度补齐到 8 的倍数（1–8 个 NUL）
        else:                                                          # 第 4 版：路径前缀压缩（与 git 的 decode_varint 一致）
            offset, byte = 0, 0x80
            while byte & 0x80:
                if pos >= len(data):
                    return None
                byte = data[pos]
                pos += 1
                offset = (offset << 7) + (byte & 0x7F)
                if byte & 0x80:
                    offset += 1
                if offset > (1 << 40):
                    return None
            end = data.find(b"\0", pos)
            if end < 0 or offset > len(prev):
                return None
            name = prev[: len(prev) - offset] + data[pos:end]
            pos = end + 1
        prev = name
        names.add(name.decode("utf-8", "surrogateescape").lower())
    while pos + 8 <= len(data):                                        # 扩展区：拆分索引（link）的文件名在别的文件里
        sig, size = struct.unpack(">4sI", data[pos:pos + 8])
        if sig == b"link":
            return None
        pos += 8 + size
    return names
