"""会话的任务名称：这个会话在智能体自己的界面里叫什么（WorkBuddy 侧栏里的"打开示例"、ZCode 里的"整理一份工具需求…"）。

hook 事件里没有名称——宿主是在会话开始之后才生成标题的（也允许你事后改）。所以名称只能回宿主自己的存储里查：

    WorkBuddy   ~/.workbuddy/workbuddy.db      sessions.title（自动生成）/ custom_title（你改过的名字，优先）
    ZCode       ~/.zcode/cli/db/db.sqlite      session.title
    千问办公    qwenwork.db 的 session.title   实测全是 "New session - <时间>" 这种占位符，等于没有名称

约定：
  * 只读：SQLite 以 mode=ro 打开，只查会话 id 和标题这几列，不碰账号、凭据之类的表；
  * 名称是宿主写的（和被监视对象在同一个信任域里），只用来显示和搜索，不参与任何风险判断；
  * 查不到名称时退回取这个会话的第一条指令——宿主自己没起名字时，它的界面上给你看的也是这句话。
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from argus.events import Session

MAX_LEN = 80            # 名称最多显示这么长（子代理的"名称"往往是整条指令）
PROMPT_LEN = 60         # 退回取首条指令时的长度
PREVIEW_LEN = 200       # 交给界面做搜索用的首条指令长度

# 宿主自己填的占位标题。后面必须紧跟分隔符或结尾："新会话管理系统设计"这种真实标题不能被当成占位符。
_PLACEHOLDER = re.compile(
    r"^(?:new session|new task|new chat|new conversation|untitled(?: session| task| chat)?|no title|"
    r"新会话|新任务|未命名|无标题|默认任务)(?:$|[\s:：\-—–(\[(（\d])",
    re.I,
)
_FOLDERS = {"workbuddy": ".workbuddy", "zcode": ".zcode", "qwenwork": ".qwenworkcn"}
_TABLES: dict[str, tuple[tuple, dict]] = {}


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def clean(value) -> str:
    """把宿主里的标题整理成可显示的名称：压平空白；空值和占位标题都算"没有名称"。"""
    if not isinstance(value, str):
        return ""
    text = " ".join(value.split())
    if not text or _PLACEHOLDER.match(text):
        return ""
    return clip(text, MAX_LEN)


def first_prompt(session: Session) -> str:
    """这个会话的第一条用户指令（压平空白）。"""
    for turn in session.content_turns():
        if turn.prompt:
            return " ".join(turn.prompt.split())
    return ""


def from_prompt(session: Session) -> str:
    text = first_prompt(session)
    return clip(text, PROMPT_LEN) if text else ""


def native_id(sid: str) -> str:
    """导入的会话 id 前面带着来源标记（wb: / qw: / qw:subagent:），去掉之后才是宿主自己的会话 id。"""
    for prefix in ("wb:", "qw:subagent:", "qw:"):
        if sid.startswith(prefix):
            return sid[len(prefix):]
    return sid


def _stamp(path: Path) -> tuple:
    try:
        st = path.stat()
    except OSError:
        return ()
    return (str(path), st.st_size, st.st_mtime_ns)


def _dbs(harness: str, root: Path) -> list[Path]:
    if harness == "workbuddy":
        return [root / "workbuddy.db"]
    if harness == "zcode":
        return [root / "cli" / "db" / "db.sqlite", root / "v2" / "tasks-index.sqlite"]
    return sorted(root.glob(".harness/*/qwenwork/qwenwork.db"))


def _rows(db: Path, sql: str) -> list[tuple]:
    """只读地执行一条查询。库不在、表改名了、被锁住、文件坏了：都当作查不到，不报错。"""
    con = None
    try:
        con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
        return con.execute(sql).fetchall()
    except (sqlite3.Error, OSError, ValueError):
        return []
    finally:
        if con is not None:
            con.close()


def _workbuddy(root: Path) -> dict:
    out = {}
    for sid, title, custom in _rows(root / "workbuddy.db", "select id, title, custom_title from sessions"):
        name = clean(custom) or clean(title)              # 你手动改过的名字优先
        if name:
            out[str(sid)] = name
    return out


def _zcode(root: Path) -> dict:
    out = {}
    for sid, title in _rows(root / "cli" / "db" / "db.sqlite", "select id, title from session"):
        name = clean(title)
        if name:
            out[str(sid)] = name
    # 桌面端的任务名（含你手动改过的）与 CLI 的会话标题是两份数据：桌面端有名字时以它为准
    for sid, title in _rows(root / "v2" / "tasks-index.sqlite", "select task_id, title from tasks where title != ''"):
        name = clean(title)
        if name:
            out[str(sid)] = name
    return out


def _qwenwork(root: Path) -> dict:
    out = {}
    for db in _dbs("qwenwork", root):
        for sid, title in _rows(db, "select id, title from session"):
            name = clean(title)
            if name:
                out[str(sid)] = name
    return out


_LOADERS = {"workbuddy": _workbuddy, "zcode": _zcode, "qwenwork": _qwenwork}


def _root(harness: str, home: Path | None) -> Path:
    from argus import hosts

    config_dir = hosts.get(harness).config_dir
    if home or not callable(config_dir):                   # 千问办公没有 hook，宿主表里也就没有配置目录
        return Path(home) / _FOLDERS[harness] if home else Path.home() / _FOLDERS[harness]
    return config_dir()                                    # 位置可以用环境变量改（WORKBUDDY_CONFIG_DIR 等）


def lookup(harness: str, home: Path | None = None) -> dict[str, str]:
    """这个宿主里所有会话的名称：{宿主自己的会话 id: 名称}。没有名称存储的宿主返回空。"""
    loader = _LOADERS.get(harness)
    if loader is None:
        return {}
    root = _root(harness, home)
    stamp = tuple(s for db in _dbs(harness, root) for s in (_stamp(db), _stamp(db.with_name(db.name + "-wal"))))
    hit = _TABLES.get(harness)
    if hit is not None and hit[0] == stamp:
        return hit[1]
    try:
        table = loader(root)
    except Exception:                                       # 名称只是锦上添花：查不出来不能影响审计本身
        table = {}
    _TABLES[harness] = (stamp, table)
    return table


def sources(home: Path | None = None) -> list[tuple]:
    """名称所在的数据库文件的 (路径, 大小, 修改时间)：给界面判断"要不要重新读取"用。"""
    out: list[tuple] = []
    for harness in _LOADERS:
        try:
            for db in _dbs(harness, _root(harness, home)):
                out += [s for s in (_stamp(db), _stamp(db.with_name(db.name + "-wal"))) if s]
        except Exception:
            continue
    return out


def apply(sessions: dict[str, Session], home: Path | None = None) -> None:
    """给每个会话填上名称（title）和出处（title_source）。

    title_source 是宿主 id（名称来自宿主自己的存储）或 "prompt"（宿主没有命名，取的是首条指令）。
    已经有名称的会话不动。
    """
    tables: dict[str, dict] = {}
    for session in sessions.values():
        if session.title:
            continue
        harness = session.harness
        if harness not in tables:
            tables[harness] = lookup(harness, home)
        name = tables[harness].get(native_id(session.sid), "")
        if name:
            session.title, session.title_source = name, harness
        else:
            session.title = from_prompt(session)
            session.title_source = "prompt" if session.title else ""


def matches(session: Session, query: str | None) -> bool:
    """按名称 / 会话 ID / 工作区 / 宿主 / 任意一条指令搜索。多个关键词用空格隔开，都要命中。"""
    terms = str(query or "").lower().split()
    if not terms:
        return True
    from argus import hosts

    parts = [session.title, session.sid, session.workspace or "", hosts.label(session.harness)]
    parts += [turn.prompt for turn in session.turns if turn.prompt]
    haystack = "\n".join(str(p) for p in parts).lower()
    return all(term in haystack for term in terms)
