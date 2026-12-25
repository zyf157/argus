"""模型请求的用量记录：这次对话里 AI 每次请求模型，用的是哪个模型、哪一档，带着多长的上下文，有没有被限流。

网上流传“大模型用着用着会降智”。Argus 判断不了 AI 聪不聪明，但有几样和它相关的状态是看得见的（判断在 rules/state.py）：
    主对话中途换没换模型、换没换档位；上下文有多长、长了以后出错有没有变多；服务端有没有限流、反复重试。
这些 hook 事件里没有，只有宿主自己记了才有。目前只有 ZCode 记：

    ZCode    ~/.zcode/cli/db/db.sqlite    model_usage    每次模型请求一行

别的宿主没有这种记录：查不到就是查不到，相关的判断一条都不下（不知道就说不知道）。

约定：
  * 只读：SQLite 以 mode=ro 打开；只查会话编号、回合编号、模型、档位、用途、状态、错误类别和用量数字这几列，
    错误原文（error_message）和原始报文（raw_usage_json、provider_metadata_json）一概不读；
  * 这是宿主自己记的，和被监视的 AI 在同一个信任域里（非独立采集）：只拿来描述“当时的状态”，
    库不在、被锁住、表改名了都不影响审计本身；
  * 库文件（连同 -wal）的大小和修改时间没变就不重读（和 titles.py 一个做法）。
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from argus import titles
from argus.events import Session

DB = Path("cli") / "db" / "db.sqlite"
# 请求的用途（query_source）：主对话、帮手（子代理，记在帮手会话自己的编号下）、压缩上下文、给会话起标题
SOURCE_LABEL = {"main_turn": "主对话", "subagent": "帮手", "compact": "压缩上下文", "session_title": "起标题"}
# 错误类别里带这些字样的，算“服务端太忙”：限流、过载、让请求稍后再来
_BUSY = ("rate", "limit", "429", "529", "overload", "many", "throttl", "busy")
_COLUMNS = ("session_id", "turn_id", "provider_id", "model_id", "variant", "query_source", "status", "error_type", "retry_count",
            "started_at", "duration_ms", "time_to_first_token_ms", "input_tokens", "output_tokens")
_SQL = f"select {', '.join(_COLUMNS)} from model_usage where session_id in (%s)"
CHUNK = 500            # SQLite 一个语句里的参数个数有上限（常见是 999）：会话多了分几批查
_CACHE: dict[str, tuple[tuple, dict[str, list["Request"]]]] = {}   # 库的路径 → (库文件的戳, 会话编号 → 请求)


@dataclass(frozen=True)
class Request:
    """宿主记下的一次模型请求。只留判断“发挥状态”用得上的几项。"""
    started: datetime                 # 这一次请求什么时候发出（UTC）
    turn: str                         # 宿主的回合编号：和 Argus 事件里的 turn 是同一个
    model: str
    variant: str = ""                 # 档位（思考深浅）；没有档位之分的模型是空的
    provider: str = ""
    source: str = ""                  # 用途，见 SOURCE_LABEL
    status: str = ""                  # completed / error / cancelled
    error: str = ""                   # 错误类别（rate_limited、model_error……）；没有出错是空的
    retries: int = 0                  # 这一次请求重试了几回
    context: int | None = None        # 这次请求带了多长的上下文（词元）
    output: int | None = None
    duration_ms: int | None = None
    first_token_ms: int | None = None

    @property
    def key(self) -> tuple:
        """判断“是不是同一个模型、同一档”的依据。"""
        return (self.provider, self.model, self.variant)

    @property
    def name(self) -> str:
        return f"{self.model}（档位 {self.variant}）" if self.variant else self.model

    @property
    def limited(self) -> bool:
        """被服务端限流，或者被明确告知服务端过载。"""
        low = self.error.lower()
        return any(word in low for word in _BUSY)


def _rows(db: Path, sql: str, ids: list[str]) -> list[tuple]:
    """只读地执行一条查询（ids 绑定到语句里的问号上）。库不在、表改名了、被锁住、文件坏了：都当作查不到，不报错。"""
    con = None
    try:
        con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
        return con.execute(sql, ids).fetchall()
    except (sqlite3.Error, OSError, ValueError):
        return []
    finally:
        if con is not None:
            con.close()


def _number(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _when(value) -> datetime | None:
    """宿主记的时间：毫秒或秒级的 Unix 时间戳，都换成带时区的 UTC。认不出的算没有。"""
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
        return None
    return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, tz=timezone.utc)


def _request(row: tuple) -> Request | None:
    _, turn, provider, model, variant, source, status, error, retries, started, duration, first, context, output = row
    when = _when(started)
    if when is None:
        return None
    # 上下文长度就是 input_tokens：ZCode 记的 input_tokens 已经包含了命中缓存的那些（cache_read_input_tokens 是它的子集），
    # 把缓存那几列再加上去就重复了。记成 0 的（请求没发成）当作没记。
    context = _number(context)
    return Request(
        started=when, turn=str(turn or ""), model=str(model or ""), variant=str(variant or ""), provider=str(provider or ""),
        source=str(source or ""), status=str(status or ""), error=str(error or ""), retries=_number(retries) or 0,
        context=context if context else None, output=_number(output), duration_ms=_number(duration), first_token_ms=_number(first),
    )


def lookup(ids, home: Path | None = None) -> dict[str, list[Request]]:
    """这几个会话的模型请求：{会话编号: 按时间排好的请求}。宿主没有这种记录、库不在、读不出来：都是空列表。"""
    wanted = list(dict.fromkeys(str(sid) for sid in ids if sid))
    if not wanted:
        return {}
    try:
        db = titles._root("zcode", home) / DB
        stamp = tuple(s for s in (titles._stamp(db), titles._stamp(db.with_name(db.name + "-wal"))) if s)
    except Exception:                                       # 连库在哪儿都定不下来（宿主表里没有配置目录）：当作没有记录
        return {}
    hit = _CACHE.get(str(db))
    table = hit[1] if hit is not None and hit[0] == stamp else {}
    missing = [sid for sid in wanted if sid not in table]
    for i in range(0, len(missing), CHUNK):
        chunk = missing[i:i + CHUNK]
        found: dict[str, list[Request]] = {sid: [] for sid in chunk}
        for row in _rows(db, _SQL % ",".join("?" * len(chunk)), chunk):
            request = _request(row)
            if request is not None:
                found.setdefault(str(row[0]), []).append(request)
        for rows in found.values():
            rows.sort(key=lambda r: r.started)            # 在这里排，不靠库里的 order by：时间戳换过单位时库里的顺序不可靠
        table.update(found)                                 # 查过了但一条都没有的也记下来：库没变之前不再查
    _CACHE[str(db)] = (stamp, table)
    return {sid: list(table.get(sid, ())) for sid in wanted}


def attach(sessions: dict[str, Session], home: Path | None = None) -> None:
    """给每个会话填上宿主记下的模型请求（Session.requests）。只有记这种数据的宿主（ZCode）才填，别的宿主是空列表。"""
    table = lookup([s.sid for s in sessions.values() if s.harness == "zcode"], home)
    for session in sessions.values():
        session.requests = table.get(session.sid, []) if session.harness == "zcode" else []   # 编号相同的别的宿主会话不沾边


def key(requests: list[Request]) -> tuple:
    """这些请求是哪些。仪表盘用它判断“用量记录变了没有”：变了就得重新分析（见 dashboard._reused）。"""
    return tuple(requests)
