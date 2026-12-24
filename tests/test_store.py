"""审计日志：哈希链、篡改检测、并发写入、断尾容忍。"""
from __future__ import annotations

import json
import sys
import threading
import unittest
from support import TempHome  # noqa: E402  (unittest 的 start 目录就是 tests/)

from argus.store import AuditLog, canonical, now_iso  # noqa: E402


def body(n: int, **extra) -> dict:
    rec = {"ts": now_iso(), "event": "PreToolUse", "session": "sess_a", "data": {"n": n}}
    rec.update(extra)
    return rec


class StoreChainTests(TempHome):
    def test_chain_verifies_and_links_prev(self):
        log = AuditLog(self.home)
        recs = [log.append(body(i)) for i in range(5)]
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 4, 5])
        for prev, cur in zip(recs, recs[1:]):
            self.assertEqual(cur["prev"], prev["hash"])
        v = log.verify()
        self.assertTrue(v.ok, v.errors)
        self.assertEqual((v.count, v.head_seq), (5, 5))
        self.assertEqual(v.head_hash, recs[-1]["hash"])
        # 哈希覆盖整条记录的内容（规范化后），且与 prev 绑定
        import hashlib
        expect = hashlib.sha256((recs[0]["hash"] + "\n" + canonical({k: v for k, v in recs[1].items() if k != "hash"})).encode()).hexdigest()
        self.assertEqual(recs[1]["hash"], expect)

    def test_modified_record_is_detected(self):
        log = AuditLog(self.home)
        for i in range(4):
            log.append(body(i))
        path = log.event_files()[0]
        lines = path.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[1])
        rec["data"]["n"] = 999
        lines[1] = json.dumps(rec, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        v = log.verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("2" in e for e in v.errors), v.errors)

    def test_removed_middle_record_is_detected(self):
        log = AuditLog(self.home)
        for i in range(5):
            log.append(body(i))
        path = log.event_files()[0]
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")
        self.assertFalse(log.verify().ok)

    def test_torn_tail_is_sealed_by_a_chained_recovery_record(self):
        """崩溃留下的半行：下一次写入先封口并补一条 log.recovered，链保持完整、verify 通过。"""
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write('{"seq": 2, "event": "PreToolUse", "data": {"tool_name": "Bash", "tool_in'.encode("utf-8"))
        self.assertEqual(len(log.read_all()), 1)       # 没写完的半行先不计入
        self.assertTrue(log.verify().ok)
        rec = log.append(body(2))
        self.assertEqual(rec["seq"], 3)                 # #2 是恢复记录
        recs = log.read_all()
        self.assertEqual([r["event"] for r in recs], ["PreToolUse", "log.recovered", "PreToolUse"])
        marker = recs[1]
        self.assertIn("dropped_sha256", marker["data"])
        self.assertIn("tool_name", marker["data"]["dropped_prefix"])   # 残行内容留了前缀作证据
        v = log.verify()
        self.assertTrue(v.ok, v.errors)
        self.assertEqual((v.count, v.head_seq, v.head_hash), (3, 3, rec["hash"]))

    def test_recovery_record_is_not_a_host_event(self):
        from argus.events import build_sessions, from_records
        log = AuditLog(self.home)
        log.append(body(1, session="sess_real"))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"seq": 2, "event": "Stop", "data": {')
        log.append(body(2, session="sess_real"))
        events = from_records(log.read_all())
        self.assertEqual([e.kind for e in events], ["tool.pre", "tool.pre"])
        self.assertEqual(list(build_sessions(events)), ["sess_real"])   # 不会凭空多出一个"unknown"会话

    def test_unexplained_broken_line_is_still_reported(self):
        """有人删掉恢复记录（或直接改坏一行）：半行后面没有解释，verify 必须报错。"""
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"seq": 2, "broken')
        log.append(body(2))
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[2].count('"log.recovered"'), 1)
        path.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")   # 抹掉恢复记录
        v = log.verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("无法解析" in e for e in v.errors), v.errors)

    def test_concurrent_writers_produce_one_valid_chain(self):
        log = AuditLog(self.home)
        errors: list[str] = []

        def worker(tag: str):
            try:
                for i in range(15):
                    log.append(body(i, session=f"sess_{tag}"))
            except Exception as exc:   # pragma: no cover
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(str(t)),) for t in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        recs = log.read_all()
        self.assertEqual(len(recs), 90)
        self.assertEqual([r["seq"] for r in recs], list(range(1, 91)))   # 序号连续、无重复
        v = log.verify()
        self.assertTrue(v.ok, v.errors)
        self.assertEqual(v.unchained_files, [])

    def test_record_cannot_be_forged_without_breaking_the_chain(self):
        """追加一条"没经过 append()"的记录：序号会重复，哈希对不上。"""
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        forged = {"seq": 2, "prev": "0" * 64, "hash": "f" * 64, "event": "Stop", "ts": now_iso()}
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(forged) + "\n")
        self.assertFalse(log.verify().ok)


class StoreTimestampTests(TempHome):
    def test_timestamps_carry_timezone_and_render_as_local_time(self):
        """回归：曾把不带时区的本地时间当成 UTC，非 UTC 时区下所有记录都错 8 小时。"""
        from datetime import datetime
        from argus.events import parse_ts
        before = datetime.now().astimezone()
        ts = now_iso()
        after = datetime.now().astimezone()
        self.assertTrue(ts.endswith("Z"), ts)
        parsed = parse_ts(ts).astimezone()
        self.assertTrue(before <= parsed <= after or (before - parsed).total_seconds() < 1, (before, parsed, after))

    def test_legacy_naive_timestamp_is_read_as_local(self):
        from argus.events import parse_ts
        naive = parse_ts("2026-12-23T14:03:32.031")
        self.assertEqual(naive.strftime("%H:%M:%S"), "14:03:32")


class CanonicalTests(unittest.TestCase):
    def test_canonical_is_stable_regardless_of_key_order(self):
        self.assertEqual(canonical({"b": 1, "a": [1, {"z": "中", "y": None}]}), canonical({"a": [1, {"y": None, "z": "中"}], "b": 1}))


if __name__ == "__main__":
    sys.exit(unittest.main())
