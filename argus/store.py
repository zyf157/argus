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


def now_iso() -> str:
    """带时区的 UTC 时间戳。时间戳必须自述时区：否则"本地时间被当成 UTC"会让记录错位若干小时。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical(body: dict) -> str:
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def record_hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + canonical(body)).encode("utf-8")).hexdigest()


RECOVERY_EVENT = "log.recovered"


def _explained_by_recovery(lines: list[bytes], index: int) -> bool:
    """第 index 行（从 1 数）解析失败时，看它的下一行是不是写入方留下的恢复记录。"""
    if index >= len(lines):
        return False
    try:
        return json.loads(lines[index].decode("utf-8")).get("event") == RECOVERY_EVENT
    except (ValueError, UnicodeDecodeError, AttributeError):
        return False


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

    def as_dict(self) -> dict:
        return {"ok": self.ok, "count": self.count, "errors": self.errors, "head_seq": self.head_seq,
                "head_hash": self.head_hash, "unchained_files": self.unchained_files}


class AuditLog:
    def __init__(self, data_dir: Path | str | None = None):
        self.data_dir = Path(data_dir) if data_dir else paths.data_dir()
        self.log_dir = self.data_dir / "log"
        self.read_errors: list[str] = []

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
                probe.seek(max(0, size - 1_048_576))
                return probe.read().split(b"\n")[-1]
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
        """链头：最后一条完整记录的 (seq, hash)。写入时在锁内调用。"""
        for path in sorted(self.event_files(), reverse=True):
            line = self._last_complete_line(path)
            if line is None:
                continue
            try:
                rec = json.loads(line)
                return int(rec.get("seq", 0)), str(rec.get("hash", GENESIS))
            except (ValueError, TypeError):
                continue
        return 0, GENESIS

    @staticmethod
    def _last_complete_line(path: Path) -> str | None:
        size = path.stat().st_size
        if size == 0:
            return None
        with open(path, "rb") as f:
            if size <= 65536:
                data = f.read()
            else:
                f.seek(size - 65536)
                data = b"\n" + f.read()
        lines = data.split(b"\n")
        lines.pop()  # 丢掉最后一段：要么为空，要么是没写完的残行
        for raw in reversed(lines):
            if raw.strip():
                return raw.decode("utf-8", "replace")
        return None

    # ---- 读 ----
    def event_files(self) -> list[Path]:
        if not self.log_dir.is_dir():
            return []
        return sorted(p for p in self.log_dir.iterdir() if _EVENT_FILE.match(p.name))

    def read_all(self) -> list[dict]:
        """读取全部事件记录，按 seq 排序。坏行记入 read_errors，不中断。"""
        records: list[dict] = []
        self.read_errors = []
        files: list[Path] = []
        if self.log_dir.is_dir():
            files = self.event_files() + sorted(self.log_dir.glob("unlocked-*.jsonl"))
        for path in files:
            with open(path, "rb") as f:
                lines = f.readlines()
            for no, raw in enumerate(lines, 1):
                if not raw.strip():
                    continue
                try:
                    records.append(json.loads(raw.decode("utf-8")))
                except (ValueError, UnicodeDecodeError) as exc:
                    if not raw.endswith(b"\n"):
                        continue     # 文件末尾没换行：正在写入或刚刚崩溃；下次写入会补一条恢复记录
                    if _explained_by_recovery(lines, no):
                        continue     # 紧跟着 log.recovered 的半行：写入方已经留证说明
                    self.read_errors.append(f"{path.name}:{no} 无法解析：{exc}")
        records.sort(key=lambda r: r.get("seq", 0) if isinstance(r.get("seq"), int) and r.get("seq", 0) >= 0 else 10 ** 12)
        return records

    def verify(self) -> VerifyResult:
        res = VerifyResult()
        for path in self.log_dir.glob("unlocked-*.jsonl") if self.log_dir.is_dir() else []:
            if path.stat().st_size:
                res.unchained_files.append(path.name)
        if res.unchained_files:
            res.ok = False
            res.errors.append("存在未进链的兜底写入：" + ", ".join(res.unchained_files))
        records = self.read_all()
        res.errors.extend(self.read_errors)
        if self.read_errors:
            res.ok = False
        prev_hash = GENESIS
        prev_seq = 0
        for rec in records:
            if rec.get("_unchained"):
                continue
            res.count += 1
            seq = rec.get("seq")
            stored = rec.get("hash", "")
            if not isinstance(seq, int):
                res.ok = False
                res.errors.append(f"记录缺少 seq：{canonical(rec)[:120]}")
                continue
            body = {k: v for k, v in rec.items() if k != "hash"}
            if record_hash(rec.get("prev", ""), body) != stored:
                res.ok = False
                res.errors.append(f"#{seq} 哈希不匹配：记录内容被改动或伪造")
            if rec.get("prev") != prev_hash:
                res.ok = False
                res.errors.append(f"#{seq} prev 指向 {str(rec.get('prev'))[:12]}…，但上一条记录的哈希是 {prev_hash[:12]}…（中间有记录被删除/插入/重排）")
            if seq != prev_seq + 1 and prev_seq:
                res.ok = False
                res.errors.append(f"序号从 #{prev_seq} 跳到 #{seq}（缺 {seq - prev_seq - 1} 条）")
            prev_hash, prev_seq = stored, seq
        res.head_seq, res.head_hash = prev_seq, prev_hash
        return res
