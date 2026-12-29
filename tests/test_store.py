"""审计日志：哈希链、篡改检测、并发写入、断尾容忍。"""
from __future__ import annotations

import json
import os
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

    def test_complete_record_without_final_newline_is_the_head_not_a_recovery(self):
        """完整 JSON 记录只是少了末尾换行：它是链头，不应被当成崩溃残行。"""
        log = AuditLog(self.home)
        log.append(body(1))
        second = log.append(body(2))
        path = log.event_files()[0]
        raw = path.read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        path.write_bytes(raw[:-1])
        self.assertEqual([r["seq"] for r in log.read_all()], [1, 2])
        self.assertEqual(log.head(), (2, second["hash"]))
        third = log.append(body(3))
        self.assertEqual((third["seq"], third["prev"]), (3, second["hash"]))
        records = log.read_all()
        self.assertEqual([r["seq"] for r in records], [1, 2, 3])
        self.assertNotIn("log.recovered", [r["event"] for r in records])
        v = log.verify(records)
        self.assertTrue(v.ok, v.errors)
        self.assertEqual((v.count, v.head_seq, v.head_hash), (3, 3, third["hash"]))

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

    def test_recovery_rejects_a_torn_line_with_changed_content(self):
        """恢复记录只解释它实际核对过的残行；等长篡改也不能借恢复记录逃过校验。"""
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"seq": 2, "event": "PreToolUse", "data": {"tool_na')
        log.append(body(2))
        self.assertTrue(log.verify().ok)
        lines = path.read_bytes().splitlines()
        lines[1] = lines[1].replace(b'"tool_na', b'"tool_nb')
        path.write_bytes(b"\n".join(lines) + b"\n")
        v = AuditLog(self.home).verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("无法解析" in e for e in v.errors), v.errors)

    def test_recovery_rejects_a_torn_line_with_changed_length(self):
        """dropped_bytes 也属于恢复证据，残行增加内容后不得再通过。"""
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"seq": 2, "broken')
        log.append(body(2))
        lines = path.read_bytes().splitlines()
        lines[1] += b"X"
        path.write_bytes(b"\n".join(lines) + b"\n")
        v = AuditLog(self.home).verify()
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


class IncrementalReadTests(TempHome):
    """重读时复用已经读过的部分：结果必须和整个文件重来一遍完全一样，前面的内容被动过也必须发现。"""

    def test_rereading_only_parses_what_was_appended(self):
        log = AuditLog(self.home)
        for i in range(3):
            log.append(body(i))
        first = log.read_all()
        for i in range(3, 5):
            log.append(body(i))
        second = log.read_all()
        self.assertEqual([r["seq"] for r in second], [1, 2, 3, 4, 5])
        self.assertTrue(all(a is b for a, b in zip(first, second)))     # 前三条是上次解析好的那几个对象
        self.assertEqual(log.read_errors, [])

    def test_editing_an_earlier_line_is_noticed_even_when_size_and_mtime_match(self):
        log = AuditLog(self.home)
        for i in range(4):
            log.append(body(i))
        self.assertTrue(log.verify(log.read_all()).ok)
        path = log.event_files()[0]
        st = path.stat()
        raw = path.read_bytes()
        self.assertEqual(raw.count(b'"data":{"n":1}'), 1)
        path.write_bytes(raw.replace(b'"data":{"n":1}', b'"data":{"n":7}'))   # 长度不变
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))             # 修改时间也还原
        records = log.read_all()
        self.assertEqual(records[1]["data"]["n"], 7)                    # 读到的是改动后的内容，不是缓存里的旧记录
        v = log.verify(records)
        self.assertFalse(v.ok)
        self.assertTrue(any(e.startswith("#2 哈希不匹配") for e in v.errors), v.errors)
        self.assertEqual(v.as_dict(), AuditLog(self.home).verify().as_dict())   # 和冷读一遍的结论相同

    def test_truncating_and_deleting_a_file(self):
        log = AuditLog(self.home)
        for i in range(4):
            log.append(body(i))
        self.assertEqual(len(log.read_all()), 4)
        path = log.event_files()[0]
        lines = path.read_bytes().split(b"\n")
        path.write_bytes(b"\n".join(lines[:2]) + b"\n")                 # 截掉后两条
        self.assertEqual([r["seq"] for r in log.read_all()], [1, 2])
        self.assertTrue(log.verify(log.read_all()).ok)
        path.unlink()
        self.assertEqual(log.read_all(), [])
        self.assertTrue(log.verify().ok)
        self.assertEqual(len(log.append(body(9))["hash"]), 64)          # 文件删了照样能继续写
        self.assertEqual([r["seq"] for r in log.read_all()], [1])

    def test_verify_result_is_the_same_as_a_cold_read(self):
        log = AuditLog(self.home)
        for i in range(6):
            log.append(body(i, session=f"s{i % 2}"))
            records = log.read_all()
        warm = log.verify(records).as_dict()
        cold = AuditLog(self.home).verify().as_dict()
        self.assertEqual(warm, cold)
        log.append(body(99, session="s1"))
        self.assertEqual(log.verify(log.read_all()).as_dict(), AuditLog(self.home).verify().as_dict())

    def test_verify_with_records_does_not_read_the_log_again(self):
        log = AuditLog(self.home)
        log.append(body(1))
        records = log.read_all()
        original = log.read_all

        def nope():                                                       # pragma: no cover
            raise AssertionError("已经把记录传进来了，不该再读一遍")

        log.read_all = nope
        try:
            self.assertTrue(log.verify(records).ok)
        finally:
            log.read_all = original

    def test_torn_tail_is_remembered_until_the_next_write_seals_it(self):
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"seq": 2, "event": "PreToolUse", "data": {"tool_na')
        self.assertEqual([r["seq"] for r in log.read_all()], [1])        # 没写完的半行先不计入，也不报错
        log.append(body(2))                                               # 下一次写入：封口 + 恢复记录
        records = log.read_all()
        self.assertEqual([r["event"] for r in records], ["PreToolUse", "log.recovered", "PreToolUse"])
        self.assertEqual(log.read_errors, [])
        self.assertTrue(log.verify(records).ok)

    def test_bad_lines_keep_their_line_numbers(self):
        log = AuditLog(self.home)
        log.append(body(1))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"broken": \n[1, 2]\n')                            # 一行解析不了、一行不是记录：都拦不住后面的写入
        self.assertEqual(log.append(body(2))["seq"], 2)                 # 链头跳过这两行，接着上一条真记录
        records = log.read_all()
        self.assertEqual([r["seq"] for r in records], [1, 2])           # 坏行不算记录，也不拖垮后面的
        self.assertEqual([e.split(" ")[0] for e in log.read_errors], [f"{path.name}:2", f"{path.name}:3"])
        again = log.read_all()
        self.assertEqual([e.split(" ")[0] for e in log.read_errors], [f"{path.name}:2", f"{path.name}:3"])
        self.assertFalse(log.verify(again).ok)

    def test_read_session_matches_filtering_the_whole_log(self):
        log = AuditLog(self.home)
        weird = 'sess_"引号"\\y'
        for i in range(4):
            log.append(body(i, session="sess_a" if i % 2 == 0 else weird))
        log.append(body(9, session="sess_b", data={"note": 'nested "session":"sess_a" looks alike'}))
        whole = log.read_all()
        for sid in ("sess_a", weird, "sess_b", "sess_missing"):
            with self.subTest(sid=sid):
                self.assertEqual(log.read_session(sid), [r for r in whole if r.get("session") == sid])
        self.assertEqual(log.read_errors, [])

    def test_read_session_reports_a_broken_line_of_that_session(self):
        log = AuditLog(self.home)
        log.append(body(1, session="sess_a"))
        path = log.event_files()[0]
        with open(path, "ab") as f:
            f.write(b'{"session":"sess_a", "broken\n')
            f.write(b'{"session":"sess_a", "al')
        self.assertEqual([r["seq"] for r in log.read_session("sess_a")], [1])
        self.assertEqual([e.split(" ")[0] for e in log.read_errors], [f"{path.name}:2"])   # 最后一行没写完的不算错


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


def fork_from(log: AuditLog, parent: dict, n: int) -> list[dict]:
    """像看到旧链头的写入方那样续写：序号取 parent 的下一条，prev 指向 parent（0.5.0 之前，上一条记录特别大时会发生）。"""
    from argus.store import record_hash
    path = log.event_files()[-1]
    prev, seq = parent["hash"], parent["seq"]
    out = []
    for i in range(n):
        rec = body(1000 + i, ts="2026-01-01T00:%02d:%02dZ" % divmod(5 + i, 60))
        rec.update(seq=seq + 1, prev=prev)
        rec["hash"] = record_hash(prev, rec)
        with open(path, "ab") as f:
            f.write((json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        prev, seq = rec["hash"], rec["seq"]
        out.append(rec)
    return out


class BigRecordAndForkTests(TempHome):
    """一次写入整个文件的那条记录可以很大；0.5.0 之前 head() 只看文件末尾 64 KB，找不到完整的行就退到前一天的文件去取链头，
    序号从旧链头重新开始（链分叉）。真实日志里出现过两次。"""

    def test_the_chain_continues_after_a_record_larger_than_the_read_window(self):
        log = AuditLog(self.home)
        first = log.append(body(1))
        big = log.append(body(2, data={"n": 2, "content": "x" * 200_000}))
        self.assertGreater(len(canonical(big)), 65536)
        third = log.append(body(3))
        self.assertEqual([first["seq"], big["seq"], third["seq"]], [1, 2, 3])
        self.assertEqual(third["prev"], big["hash"])
        v = log.verify()
        self.assertTrue(v.ok, v.errors)
        self.assertEqual(v.forks, [])

    def test_head_reads_back_far_enough_when_the_last_lines_are_all_large(self):
        log = AuditLog(self.home)
        log.append(body(0))
        last = None
        for i in range(1, 11):
            last = log.append(body(i, data={"c": "y" * 20_000}))      # 最后 8 行合计约 170 KB
        self.assertEqual(log.head(), (11, last["hash"]))
        self.assertEqual(log.append(body(99))["seq"], 12)
        self.assertTrue(log.verify().ok)

    def test_a_fork_is_reported_once_and_is_not_tampering(self):
        log = AuditLog(self.home)
        base = [log.append(body(i, ts=f"2026-01-01T00:00:0{i}Z")) for i in range(3)]   # #1–#3
        forked = fork_from(log, base[0], 2)                  # 写入方以为链头还是 #1：#2、#3 又写了一遍
        v = log.verify()
        self.assertTrue(v.ok, v.errors)
        self.assertEqual(len(v.forks), 1, v.forks)
        self.assertIn("#2", v.forks[0])
        self.assertEqual((v.count, v.head_seq, v.head_hash), (5, 3, forked[-1]["hash"]))   # 链头是最后写的那条
        self.assertEqual(v.as_dict()["forks"], v.forks)
        # 读出来的顺序按时间：先写的在前，不会因为序号重叠而交错
        recs = log.read_all()
        self.assertEqual([r["data"]["n"] for r in recs], [0, 1, 2, 1000, 1001])
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 2, 3])
        self.assertEqual(log.read_session("sess_a")[-1]["hash"], forked[-1]["hash"])
        # 分叉之后再写：接着真正的链尾往下走，不会再分叉
        nxt = log.append(body(7))
        self.assertEqual((nxt["seq"], nxt["prev"]), (4, forked[-1]["hash"]))
        self.assertEqual(len(log.verify().forks), 1)

    def test_tampering_is_still_detected_in_a_forked_log(self):
        log = AuditLog(self.home)
        base = [log.append(body(i, ts=f"2026-01-01T00:00:0{i}Z")) for i in range(3)]
        fork_from(log, base[0], 2)
        path = log.event_files()[-1]
        lines = path.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[1])                      # 第一条支线里的 #2
        rec["data"]["n"] = 999
        lines[1] = json.dumps(rec, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        v = AuditLog(self.home).verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("哈希不匹配" in e for e in v.errors), v.errors)

    def test_removing_a_record_inside_a_branch_is_still_detected(self):
        log = AuditLog(self.home)
        base = [log.append(body(i, ts=f"2026-01-01T00:00:0{i}Z")) for i in range(3)]
        fork_from(log, base[0], 3)
        path = log.event_files()[-1]
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:4] + lines[5:]) + "\n", encoding="utf-8")   # 删掉支线中间那条
        v = AuditLog(self.home).verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("prev 指向" in e for e in v.errors), v.errors)

    def test_pointing_at_an_earlier_record_with_the_wrong_seq_is_an_error(self):
        """prev 对得上更早的一条记录，但序号不是它的下一条：这是改写，不是从旧链头续写。"""
        from argus.store import record_hash
        log = AuditLog(self.home)
        base = [log.append(body(i, ts=f"2026-01-01T00:00:0{i}Z")) for i in range(3)]
        rec = body(1000, ts="2026-01-01T00:00:05Z")
        rec.update(seq=5, prev=base[0]["hash"])        # 哈希按改过的内容重算过：单看这一条是完好的
        rec["hash"] = record_hash(base[0]["hash"], rec)
        with open(log.event_files()[-1], "ab") as f:
            f.write((json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        v = log.verify()
        self.assertFalse(v.ok)
        self.assertTrue(any("prev 指向" in e for e in v.errors), v.errors)
        self.assertEqual(v.forks, [])


class CanonicalTests(unittest.TestCase):
    def test_canonical_is_stable_regardless_of_key_order(self):
        self.assertEqual(canonical({"b": 1, "a": [1, {"z": "中", "y": None}]}), canonical({"a": [1, {"y": None, "z": "中"}], "b": 1}))


if __name__ == "__main__":
    sys.exit(unittest.main())
