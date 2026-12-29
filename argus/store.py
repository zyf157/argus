"""带哈希链的追加式审计日志。

存储布局（默认 ~/.argus/log/）：
    events-YYYY-MM-DD.jsonl     每行一条记录；按本地日期分文件，只是为了方便人看
    .lock                       跨进程互斥锁
    unlocked-<pid>.jsonl        极端情况下拿不到锁时的兜底写入（不进链，verify 会报告）

每条记录带 seq / prev / hash：
    hash = SHA-256(prev + "\\n" + 记录正典 JSON)
链的逻辑顺序由 seq 决定（seq 在锁内分配，单调递增），与文件名无关。

写入中途崩溃会留下一行没写完的残行。下一次写入会把它封口，并追加一条进链的
log.recovered 记录（记下残行的长度、前缀和哈希）。这样一次崩溃不会让 verify 永远报错，
而真正被改坏的行——后面没有恢复记录解释——仍然会被报出来。

它能发现什么：篡改已有记录、删除中间记录（seq 断档 + 链断）、截断、重排。
它不能发现什么：拥有写权限的攻击者把整条链从头重算一遍。要抵御这种，需要把链头
定期"锚定"到 AI 够不着的地方（见 docs/REQUIREMENTS.md 的路线图）。

读的时候每个文件记住已经读过的部分（见 _FileState）：下次只解析新追加的字节。
靠不靠得住不取决于修改时间——已读前缀每次都重新算一遍 SHA-256，对得上才复用。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from argus import paths

IS_WIN = sys.platform == "win32"
GENESIS = "0" * 64
_EVENT_FILE = re.compile(r"^events-\d{4}-\d{2}-\d{2}\.jsonl$")
_CACHE_MAX_RECORDS = 300_000      # 记住的记录超过这个数就不再记（占内存），每次全量解析


def now_iso() -> str:
    """带时区的 UTC 时间戳。时间戳必须自述时区：否则"本地时间被当成 UTC"会让记录错位若干小时。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical(body: dict) -> str:
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def record_hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + canonical(body)).encode("utf-8")).hexdigest()


RECOVERY_EVENT = "log.recovered"


def _explained_by_recovery(lines: list[bytes], index: int) -> bool:
    """第 index 行（从 1 数）解析失败时，核对下一行恢复记录是否为这段残行所留。"""
    if index >= len(lines):
        return False
    raw = lines[index - 1]
    try:
        rec = json.loads(lines[index].decode("utf-8"))
        data = rec.get("data")
        return (rec.get("event") == RECOVERY_EVENT and isinstance(data, dict)
                and type(data.get("dropped_bytes")) is int and data["dropped_bytes"] == len(raw)
                and data.get("dropped_sha256") == hashlib.sha256(raw).hexdigest())
    except (ValueError, UnicodeDecodeError, AttributeError):
        return False


def _sha(data) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_of(rec: dict) -> str:
    """这条记录自带的哈希值，按内容重算出来应该是多少（verify 用）。"""
    return record_hash(rec.get("prev", ""), {k: v for k, v in rec.items() if k != "hash"})


def _parse_lines(name: str, data: bytes, first_line: int) -> tuple[list[dict], list[str]]:
    """解析 data 里的行（每行都以换行结尾）。返回 (记录, 坏行的说明)，行号从 first_line + 1 数起。"""
    records: list[dict] = []
    errors: list[str] = []
    lines = data.split(b"\n")
    lines.pop()                      # 最后一段：data 以换行结尾，这里是空串
    for i, raw in enumerate(lines):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("不是 JSON 对象")
        except (ValueError, UnicodeDecodeError) as exc:
            if _explained_by_recovery(lines, i + 1):
                continue             # 紧跟着 log.recovered 的半行：写入方已经留证说明
            errors.append(f"{name}:{first_line + i + 1} 无法解析：{exc}")
            continue
        records.append(rec)
    return records, errors


def _parse_tail(raw: bytes) -> dict | None:
    """文件末尾没写完的最后一行（不带换行）：已经完整就当一条记录，还不完整就当它还在写。"""
    if not raw.strip():
        return None
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return rec if isinstance(rec, dict) else None


class _FileState:
    """一个日志文件已经读过的部分：到最后一个换行为止的字节数、这段字节的 SHA-256、解析结果。
    下次重读时前缀的摘要对得上，就只解析这之后追加的字节。

    by_id：id(记录) → [记录本身, 重算出的哈希]。verify 第一次用到某条记录时才把哈希算出来并记在这里；
    对象还是同一个（[0] is 记录）才能用记下的值。"""
    __slots__ = ("size", "lines", "digest", "records", "errors", "by_id")

    def __init__(self, size: int = 0, lines: int = 0, digest: bytes = b"", records: list | None = None,
                 errors: list | None = None, by_id: dict | None = None):
        self.size, self.lines, self.digest = size, lines, digest
        self.records: list[dict] = records or []
        self.errors: list[str] = errors or []
        self.by_id: dict[int, list] = by_id or {}


@contextmanager
def _file_lock(path: Path, timeout: float = 3.0):
    """跨进程互斥。yield 是否成功加锁；进程退出时锁由操作系统自动释放，不会残留。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0))
    acquired = False
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if IS_WIN:
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.005)
        yield acquired
    finally:
        if acquired:
            try:
                if IS_WIN:
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


class VerifyResult:
    def __init__(self):
        self.ok = True
        self.count = 0
        self.errors: list[str] = []
        self.head_seq = 0
        self.head_hash = GENESIS
        self.unchained_files: list[str] = []
        self.forks: list[str] = []      # 链从更早的记录重新续写过：记录都在、各自完好，只是序号重复了一段（不算篡改）

    def as_dict(self) -> dict:
        return {"ok": self.ok, "count": self.count, "errors": self.errors, "head_seq": self.head_seq,
                "head_hash": self.head_hash, "unchained_files": self.unchained_files, "forks": self.forks}


def integrity_text(v: VerifyResult) -> str:
    """校验结果的那一行字（命令行和界面导出共用，保证两边看到的一模一样）。"""
    forks = f" · 有 {len(v.forks)} 处从旧链头重新续写（0.5.0 之前写入方的缺陷，记录都在）" if v.forks else ""
    if v.ok:
        return f"日志完整性  ✓ {v.count} 条记录，哈希链完整（链头 #{v.head_seq} {v.head_hash[:16]}…）{forks}"
    return "日志完整性  ✗ " + "；".join(v.errors[:4])


def _seq_key(rec: dict) -> int:
    return rec.get("seq", 0) if isinstance(rec.get("seq"), int) and rec.get("seq", 0) >= 0 else 10 ** 12


def _forked(records: list[dict]) -> bool:
    """同一个序号出现了多次：链分叉过（写入方从旧的链头续写，见 verify）。"""
    seqs = [r.get("seq") for r in records]
    ints = [s for s in seqs if isinstance(s, int)]
    return len(set(ints)) != len(ints)


def _in_order(records: list[dict]) -> list[dict]:
    """按发生的先后排（就地排）。正常情况下序号就是先后。链分叉过之后不行：几条支线的序号是重叠的，
    只按序号排会把先后发生的记录交错在一起（凌晨写的排在中午写的后面）——这时按记录自带的时间排，序号只决定同一毫秒里的先后。"""
    if _forked(records):
        records.sort(key=lambda r: (str(r.get("ts") or ""), _seq_key(r)))
    else:
        records.sort(key=_seq_key)
    return records


class AuditLog:
    def __init__(self, data_dir: Path | str | None = None):
        self.data_dir = Path(data_dir) if data_dir else paths.data_dir()
        self.log_dir = self.data_dir / "log"
        self.read_errors: list[str] = []
        self._files: dict[str, _FileState] = {}       # 已经读过的部分，按文件名记（见 _FileState）

    # ---- 写 ----
    def append(self, body: dict) -> dict:
        """追加一条记录并返回完整记录（含 seq/prev/hash）。绝不该因为日志问题抛异常到调用方：
        写不进去时照样返回记录，但标上 _not_written（原因）——由 hook 提醒你这一条没有落盘。"""
        try:
            return self._append(body)
        except OSError as exc:
            rec = dict(body)
            rec.update(seq=-1, prev="", hash="")
            rec["_not_written"] = f"{type(exc).__name__}: {exc}"[:200]
            return rec

    def _append(self, body: dict) -> dict:
        day = datetime.now().strftime("%Y-%m-%d")
        path = self.log_dir / f"events-{day}.jsonl"
        with _file_lock(self.log_dir / ".lock") as locked:
            if not locked:
                side = self.log_dir / f"unlocked-{os.getpid()}.jsonl"
                rec = dict(body)
                rec["seq"] = -1
                rec["prev"] = ""
                rec["hash"] = ""
                rec["_unchained"] = True
                self._write(side, rec, tolerate_torn=False)
                return rec
            seq, prev = self.head()
            torn = self._torn_tail(path)
            if torn is not None:
                # 上次写入中途崩溃/被杀：先把残行封口，并留一条进链的恢复记录说明来龙去脉。
                # 残行内容本身不可信（不完整），但记下它的长度、前缀和哈希，留作证据。
                seq += 1
                marker = {"ts": now_iso(), "event": RECOVERY_EVENT, "session": "", "harness": "argus",
                          "data": {"note": "上一次写入没有完成（进程崩溃或被强行终止），已在此处补齐换行并继续记录",
                                   "dropped_bytes": len(torn), "dropped_sha256": hashlib.sha256(torn).hexdigest(),
                                   "dropped_prefix": torn[:80].decode("utf-8", "replace")}}
                marker.update(seq=seq, prev=prev)
                marker["hash"] = record_hash(prev, marker)     # 哈希覆盖整条记录（含 seq/prev），必须最后算
                self._write(path, marker, tolerate_torn=True)
                prev = marker["hash"]
            rec = dict(body)
            rec["seq"] = seq + 1
            rec["prev"] = prev
            rec["hash"] = record_hash(prev, rec)
            self._write(path, rec, tolerate_torn=True)
            return rec

    @staticmethod
    def _torn_tail(path: Path) -> bytes | None:
        """文件末尾那行没写完的残行（不含换行）；文件不存在、为空或以换行结尾时返回 None。"""
        try:
            with open(path, "rb") as probe:
                size = probe.seek(0, os.SEEK_END)
                if size == 0:
                    return None
                probe.seek(size - 1)
                if probe.read(1) == b"\n":
                    return None
                start = max(0, size - 1_048_576)
                probe.seek(start)
                data = probe.read()
                if start and b"\n" not in data:
                    probe.seek(0)                   # 一条完整记录也可能大于读取窗口
                    data = probe.read()
                tail = data.split(b"\n")[-1]
                return None if _parse_tail(tail) is not None else tail
        except OSError:
            return None

    @staticmethod
    def _write(path: Path, rec: dict, tolerate_torn: bool) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
        if tolerate_torn:
            # 上次若崩溃在写入中途，文件末尾会是一行没有换行的残行；新记录必须另起一行
            try:
                with open(path, "rb") as probe:
                    probe.seek(-1, os.SEEK_END)
                    if probe.read(1) != b"\n":
                        line = b"\n" + line
            except OSError:
                pass          # 文件不存在或为空
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0))
        try:
            os.write(fd, line)
        finally:
            os.close(fd)

    def head(self) -> tuple[int, str]:
        """链头：最后一条完整记录的 (seq, hash)。写入时在锁内调用。
        文件末尾要是有一行不是记录的东西（解析不了、不是对象、缺 seq 或 hash），跳过它往前找：
        写入不能因此中断，那一行由 verify 报出来。"""
        for path in sorted(self.event_files(), reverse=True):
            for line in self._tail_lines(path):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and isinstance(rec.get("seq"), int) and isinstance(rec.get("hash"), str):
                    return rec["seq"], rec["hash"]
        return 0, GENESIS

    @staticmethod
    def _tail_lines(path: Path, want: int = 8):
        """文件末尾最后几行完整的行（从最后一行往前）；完整但无末尾换行的记录也算，残行不算。
        一行可能比一次读的窗口还大（比如一次写入整个文件的那条记录）：窗口里找不到完整的行就放大了再读，
        读到文件开头为止。不然 head() 会以为这个文件里没有记录、退到前一天的文件去取链头，序号就从小重新来一遍（链分叉）。"""
        size = path.stat().st_size
        if size == 0:
            return
        window = 65536
        with open(path, "rb") as f:
            while True:
                start = max(0, size - window)
                f.seek(start)
                data = f.read(size - start)
                cut = data.find(b"\n")
                if start and cut >= 0:
                    data = data[cut + 1:]                 # 第一段是从某一行的中间开始的：不是完整的一行
                parts = data.split(b"\n")
                tail = parts.pop()
                lines = [raw for raw in parts if raw.strip()]
                if tail.strip() and _parse_tail(tail) is not None:
                    lines.append(tail)               # 完整记录只是少了末尾换行，仍然是链头
                if start == 0 or (cut >= 0 and len(lines) >= want):
                    break
                window *= 4
        for raw in reversed(lines[-want:]):
            yield raw.decode("utf-8", "replace")

    # ---- 读 ----
    def event_files(self) -> list[Path]:
        if not self.log_dir.is_dir():
            return []
        return sorted(p for p in self.log_dir.iterdir() if _EVENT_FILE.match(p.name))

    def _all_files(self) -> list[Path]:
        files: list[Path] = []
        if self.log_dir.is_dir():
            files = self.event_files() + sorted(self.log_dir.glob("unlocked-*.jsonl"))
        return files

    def _load_file(self, path: Path) -> tuple[_FileState, dict | None]:
        """读完一个文件：能复用的前缀复用，只解析新追加的字节。返回 (这个文件的读法, 末尾没换行的那行)。
        返回的 _FileState 是新对象：上一次读到的列表还有人拿着，不能就地往里加。"""
        key = os.path.normcase(str(path))
        try:
            data = path.read_bytes()
        except FileNotFoundError:        # 列出文件之后、读之前被删了：当作不存在
            self._files.pop(key, None)
            return _FileState(), None
        old = self._files.get(key)
        if old is not None and len(data) >= old.size and _sha(memoryview(data)[: old.size]) == old.digest:
            state = _FileState(old.size, old.lines, old.digest, old.records, old.errors, old.by_id)
            added = data[old.size:]         # 只拷贝新追加的部分
        else:                            # 第一次读，或者前面的内容变了（被改、被截、被换）
            state = _FileState()
            added = data
        cut = added.rfind(b"\n") + 1     # 到最后一个换行为止的字节才是完整的行
        if cut:
            records, errors = _parse_lines(path.name, added[:cut], state.lines)
            state.size += cut
            state.digest = _sha(memoryview(data)[: state.size])
            state.lines += added.count(b"\n")
            state.records = state.records + records
            state.errors = state.errors + errors
            for r in records:            # by_id 只增不改：新旧两份状态共用同一个字典
                state.by_id[id(r)] = [r, None]
        return state, _parse_tail(added[cut:])

    def read_all(self) -> list[dict]:
        """读取全部事件记录，按 seq 排序。坏行记入 read_errors，不中断。

        已经读过的部分不重新解析（见 _FileState）；前面读过的内容只要有一个字节不同就整个文件重来。"""
        records: list[dict] = []
        errors: list[str] = []
        files: dict[str, _FileState] = {}
        total = 0
        for path in self._all_files():
            state, tail = self._load_file(path)
            files[os.path.normcase(str(path))] = state
            records.extend(state.records)
            errors.extend(state.errors)
            total += len(state.records)
            if tail is not None:
                records.append(tail)
        self._files = files if total <= _CACHE_MAX_RECORDS else {}
        self.read_errors = errors
        return _in_order(records)

    def read_session(self, sid: str) -> list[dict]:
        """只读某一个会话的记录，按 seq 排序。回合结束告警用：不必把整本日志解析一遍。
        先按字节找出含这个会话 ID 的地方，只把它所在的那一行拿来解析。"""
        needle = b'"session":' + json.dumps(str(sid), ensure_ascii=False).encode("utf-8")
        out: list[dict] = []
        self.read_errors = []
        for path in self._all_files():
            try:
                data = path.read_bytes()
            except FileNotFoundError:
                continue
            pos = data.find(needle)
            while pos >= 0:
                begin = data.rfind(b"\n", 0, pos) + 1          # 这一行从哪里开始
                end = data.find(b"\n", pos)                     # 到哪里结束；-1 表示文件末尾没有换行
                raw = data[begin:] if end < 0 else data[begin:end]
                try:
                    rec = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as exc:
                    if end >= 0:                                # 最后一行没写完：正在写入或刚崩溃，不算错
                        self.read_errors.append(f"{path.name}:{data.count(b'\n', 0, begin) + 1} 无法解析：{exc}")
                else:
                    if isinstance(rec, dict) and rec.get("session") == sid:      # 嵌套数据里长得像的不算
                        out.append(rec)
                pos = -1 if end < 0 else data.find(needle, end + 1)
        return _in_order(out)

    def verify(self, records: list[dict] | None = None) -> VerifyResult:
        """校验整条链。records 是 read_all() 刚返回的那份记录：传进来就不用再读一遍；
        其中这次读取时复用了的部分，哈希也不用重算（前缀的摘要已经对过了）。

        errors：记录被改、被删、被重排的痕迹，ok 随之为 False。
        forks：链从更早的记录重新续写过（0.5.0 之前写入方的缺陷）——记录都在、各自完好，只是序号重复了一段，不算篡改。"""
        res = VerifyResult()
        for path in self.log_dir.glob("unlocked-*.jsonl") if self.log_dir.is_dir() else []:
            if path.stat().st_size:
                res.unchained_files.append(path.name)
        if res.unchained_files:
            res.ok = False
            res.errors.append("存在未进链的兜底写入：" + ", ".join(res.unchained_files))
        if records is None:
            records = self.read_all()
        res.errors.extend(self.read_errors)
        if self.read_errors:
            res.ok = False
        # 链分叉过（同一个序号有多条记录）：按追加的先后走（文件的先后、文件里的行序），不然几条支线会交错在一起、每条都对不上。
        # 按文件的分段只在 read_all() 把它留下来时才有（记录太多会丢）；没有就退回传入的顺序
        ordered = records
        if _forked(records):
            by_file = [r for name in sorted(self._files) for r in self._files[name].records]
            if len(by_file) == len(records):
                ordered = by_file
        prev_hash = GENESIS
        prev_seq = 0
        known: dict[int, list] = {}
        for st in self._files.values():
            known.update(st.by_id)
        seen: dict[str, dict] = {}      # 哈希 → 那条记录：认出"从更早的记录之后续写"
        for rec in ordered:
            if rec.get("_unchained"):
                continue
            res.count += 1
            seq = rec.get("seq")
            stored = rec.get("hash", "")
            if not isinstance(seq, int):
                res.ok = False
                res.errors.append(f"记录缺少 seq：{canonical(rec)[:120]}")
                continue
            hit = known.get(id(rec))
            if hit is not None and hit[0] is rec:      # 这次读取复用了的记录：算过一次就记在 by_id 里
                if hit[1] is None:
                    hit[1] = _hash_of(rec)
                computed = hit[1]
            else:
                computed = _hash_of(rec)
            if computed != stored:
                res.ok = False
                res.errors.append(f"#{seq} 哈希不匹配：记录内容被改动或伪造")
            elif isinstance(stored, str) and stored:
                seen.setdefault(stored, rec)
            prev = rec.get("prev")
            jump = False
            if prev == prev_hash:
                jump = seq != prev_seq + 1 and prev_seq
            else:
                parent = seen.get(prev) if isinstance(prev, str) else None
                if parent is not None and seq == parent["seq"] + 1 and parent["seq"] < prev_seq:
                    # 写入方当时看到的是旧的链头，从那条记录之后重新续写（0.5.0 之前的缺陷：上一次写入的记录特别大，
                    # 写入方在文件末尾找不到它）。从那条记录到这里的记录都还在、各自完好，只是序号重复了一段：记一笔，不算篡改
                    res.forks.append(f"#{seq} 重新从 #{parent['seq']} 之后续写（这中间的 {prev_seq - parent['seq']} 条记录都还在）")
                else:
                    res.ok = False
                    res.errors.append(f"#{seq} prev 指向 {str(prev)[:12]}…，但上一条记录的哈希是 {prev_hash[:12]}…（中间有记录被删除/插入/重排）")
                    jump = seq != prev_seq + 1 and prev_seq
            if jump:
                res.ok = False
                res.errors.append(f"序号从 #{prev_seq} 跳到 #{seq}（缺 {seq - prev_seq - 1} 条）")
            prev_hash, prev_seq = stored, seq
        res.head_seq, res.head_hash = prev_seq, prev_hash
        return res
