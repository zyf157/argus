"""命令行入口：python -m argus <command>（或用项目根目录的 argus / argus.cmd 启动器）。

不带任何参数（双击打包好的程序）= 一键开始：检测本机的智能体 → 接入 → 打开界面。
任何命令出错都只打印一句"出错了：…"，详细的报错写进数据目录的 logs/；想看完整的调用过程加 --debug。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
from datetime import datetime
from pathlib import Path

from argus import __version__, analyze, clipboard, config, coverage, demo, digest as digest_mod, doctor, hookrunner, install, marks, paths, plain, titles
from argus import alerts as alert_mod
from argus import report as rpt
from argus.claims import VERDICT_LABEL
from argus.classify import tool_action
from argus.rules.base import esc
from argus.store import AuditLog, integrity_text, now_iso

_REF_ID = re.compile(r"F-\d+", re.I)          # 发现的编号；对不上它才按会话名找
_SEV_MIN = {"low": 1, "medium": 4, "high": 10, "critical": 25}      # --min-severity：这个等级及以上的会话
_LOGS_KEPT = 20                              # 数据目录里最多留多少份出错记录


def _integrity(data_dir) -> str:
    return integrity_text(AuditLog(data_dir).verify())


def _pick_session(sessions, key: str | None) -> str | None:
    """按关键字选会话：先看名称（智能体里的任务名称）是否完全相等，再看会话 ID，再看名称包含。
    名称包含关键字的会话不止一个、又没有 ID 匹配时返回 None，由调用方把候选列出来。"""
    if not sessions:
        return None
    if not key:
        mains = [(s.end, sid) for sid, s in sessions.items() if not s.is_subagent]
        pool = mains or [(s.end, sid) for sid, s in sessions.items()]
        return max(pool)[1]
    low = key.lower()
    by_id = next((sid for sid in sessions if sid == key or sid.startswith(key) or sid.endswith(key) or key in sid), None)
    titled = [sid for sid, s in sessions.items() if low == s.title.lower()]
    if titled:
        return next((sid for sid in titled if not sessions[sid].is_subagent), titled[0])
    if by_id:
        return by_id
    titled = [sid for sid, s in sessions.items() if low in s.title.lower()]
    return titled[0] if len(titled) == 1 else None


def _when(text: str) -> datetime:
    """--since / --until 的时间：2026-01-02、2026-01-02 15:30 或 2026-01-02T15:30:00，按本机时区算。看不懂就抛 ValueError。"""
    try:
        raw = text.strip()
        if raw.endswith(("Z", "z")):                    # Python 3.10 的 fromisoformat 还不认识 Z
            raw = raw[:-1] + "+00:00"
        return datetime.fromisoformat(raw.replace("T", " ")).astimezone()
    except ValueError:
        raise ValueError(f"看不懂时间“{text}”：请写成 2026-01-02 或 2026-01-02 15:30") from None


def cmd_list(args) -> int:
    sessions = analyze.load_sessions(args.data_dir, hostlogs=not args.hook_only)
    total = len(sessions)
    notes = []                                             # 用了哪些筛选，打印在开头
    if args.search:
        sessions = {sid: s for sid, s in sessions.items() if titles.matches(s, args.search)}
        notes.append(f"搜索“{args.search}”")
    if args.harness:
        low = args.harness.strip().lower()
        sessions = {sid: s for sid, s in sessions.items() if (s.harness or "").lower() == low}
        notes.append(f"来源 {args.harness}")
    if args.workspace:
        low = args.workspace.strip().lower()
        sessions = {sid: s for sid, s in sessions.items() if low in (s.workspace or "").lower()}
        notes.append(f"工作区包含“{args.workspace}”")
    try:
        since = _when(args.since) if args.since else None
        until = _when(args.until) if args.until else None
    except ValueError as exc:
        print(exc)
        return 2
    if since:
        sessions = {sid: s for sid, s in sessions.items() if s.end >= since}       # 那之后还有活动的会话
        notes.append(f"{since:%Y-%m-%d %H:%M} 之后")
    if until:
        sessions = {sid: s for sid, s in sessions.items() if s.start <= until}      # 那之前就开始了的会话
        notes.append(f"{until:%Y-%m-%d %H:%M} 之前")
    rows = [analyze.session_summary(sid, a) for sid, a in analyze.with_marks(analyze.analyze_all(sessions), args.data_dir).items()]
    if args.min_severity:                                  # 分析完才能按等级筛：等级是算出来的
        rows = [r for r in rows if _SEV_MIN.get(r["max_severity"], 0) >= _SEV_MIN[args.min_severity]]
        notes.append(f"等级 {rpt.SEV_LABEL[args.min_severity]}及以上")
    rows.sort(key=lambda r: (r["end"], r["start"]), reverse=True)                     # 最近有活动的排前面
    shown = rows[:args.limit] if args.limit else rows
    if args.limit:
        notes.append(f"只看前 {args.limit} 个")
    if args.json:
        print(json.dumps({"app": "argus", "version": __version__, "generated_at": now_iso(),
                          "data_dir": str(args.data_dir or paths.data_dir()), "total": total, "matched": len(rows),
                          "filters": {k: v for k, v in (("search", args.search), ("harness", args.harness), ("workspace", args.workspace),
                                                       ("since", args.since), ("until", args.until), ("min_severity", args.min_severity),
                                                       ("limit", args.limit)) if v},
                          "sessions": shown, "integrity": AuditLog(args.data_dir).verify().as_dict()}, ensure_ascii=False, indent=2))
        return 0
    hooked = sum(1 for s in sessions.values() if not s.imported)
    imported = len(sessions) - hooked
    print(f"Argus {__version__} · 数据目录 {args.data_dir or paths.data_dir()} · "
          f"{hooked} 个会话（hook 独立采集）" + (f" + {imported} 个会话（宿主本地记录）" if imported else ""))
    if notes:
        shown_n = f"，显示 {len(shown)} 个" if args.limit and len(shown) < len(rows) else ""
        print(f"筛选    {' · '.join(notes)} → {len(rows)} / {total} 个会话{shown_n}")
    print(_integrity(args.data_dir))
    print()
    if shown:
        print(rpt.render_sessions(shown))
        print("\n名称    智能体里的任务名称；智能体没有命名的会话显示首条指令。\n"
              "筛选    按名称 / 会话 ID / 工作区 / 指令搜索：--search 关键词（多个关键词用空格隔开）；按时间：--since / --until；\n"
              "        按来源：--harness zcode；按工作区：--workspace 关键词；按等级：--min-severity high；给程序读：--json")
    elif notes and total:
        if args.search and len(notes) == 1:                 # 只用了搜索：说清楚搜的是哪些地方
            print(f"没有名称、ID、工作区或指令里包含“{args.search}”的会话。")
        else:
            print(f"没有符合这些条件的会话：{'；'.join(notes)}。")
    else:
        print("日志里还没有会话。运行 argus agents 看本机的智能体怎么接入。")
    return 0


def cmd_alerts(args) -> int:
    """回合结束的提醒：默认列还没处理的；--done 列已处理的；--dismiss / --restore 把它们标成已处理或恢复
    （配合 session 参数就只处理那个会话的）。处理状态记在 alerts-state.jsonl，alerts.jsonl 本身不动。"""
    path = (Path(args.data_dir) if args.data_dir else paths.data_dir()) / "alerts.jsonl"
    rows = list(reversed(alert_mod.load_alerts(None, args.data_dir)))     # 文件里旧的在前：倒过来
    view = alert_mod.view(rows, alert_mod.load_state(args.data_dir))
    if args.dismiss or args.restore:                       # --dismiss 管还没处理的，--restore 管已处理的
        source = view["open"] if args.dismiss else view["dismissed"]
    else:
        source = view["dismissed"] if args.done else view["open"]
    if args.session:
        _, sid = _find_session(args, args.session)
        if sid is None:
            return 1
        source = [r for r in source if r.get("session") == sid]
    if args.dismiss or args.restore:
        act = alert_mod.dismiss if args.dismiss else alert_mod.restore
        for r in source:
            act(alert_mod.alert_id(r), data_dir=args.data_dir)
        done = "已标为已处理" if args.dismiss else "已恢复为未处理"
        print(f"{done} {len(source)} 条提醒。" if source else "没有要处理的提醒。")
        return 0
    if args.json:
        print(json.dumps({"path": str(path), "count": len(source), "open": len(view["open"]),
                          "dismissed": len(view["dismissed"]), "alerts": source}, ensure_ascii=False, indent=2))
        return 0
    print(("已处理的提醒" if args.done else "待处理的提醒") + f"  {path}"
          + f"（未处理 {len(view['open'])} · 已处理 {len(view['dismissed'])}）")
    if not source:
        if args.done:
            print("还没有已处理的提醒。")
        elif view["dismissed"]:
            print(f"没有待处理的提醒（已处理 {len(view['dismissed'])} 条，argus alerts --done 可以看）。")
        else:
            print("还没有提醒。AI 每做完一轮，有需要你看的问题时 Argus 会发一条（开关：argus config alerts true|false）。")
        return 0
    shown = source[:args.limit] if args.limit else source
    missing = [r for r in shown if not r.get("title")]
    if missing:                                            # 旧版本的提醒没记会话名称：从日志里补
        names = {sid: s.title for sid, s in analyze.load_sessions(args.data_dir, hostlogs=not args.hook_only).items()}
    else:
        names = {}
    for r in shown:
        name = r.get("title") or names.get(r.get("session")) or ""
        sev = rpt.SEV_LABEL.get(r.get("severity"), "－")
        print(f" {str(r.get('ts') or '')[:16].replace('T', ' ')}  {rpt.pad(analyze.short_id(str(r.get('session', ''))), 14)} "
              f"[{rpt.pad(sev, 4)}] {r.get('headline') or '本回合有需要你看的地方'}" + (f"  · {rpt.clip(name, 30)}" if name else ""))
        items = r.get("items") or []
        for line in items if args.all else items[:3]:
            print(f"        · {line}")
        if not args.all and len(items) > 3:
            print(f"        …另有 {len(items) - 3} 条（argus alerts --all 看全部）")
    if len(source) > len(shown):
        print(f"…另有 {len(source) - len(shown)} 条（--limit 调整）")
    return 0


def cmd_report(args) -> int:
    sessions = analyze.load_sessions(args.data_dir, hostlogs=not args.hook_only)
    sid = _pick_session(sessions, args.session)
    if sid is None:
        if not sessions:
            print("日志里还没有会话。")
        else:
            low = (args.session or "").lower()
            candidates = {k: v for k, v in sessions.items() if low in v.title.lower()}
            if candidates:
                print(f"有 {len(candidates)} 个会话的名称都包含“{args.session}”，请说得更具体一些，或者用会话 ID：\n")
                res = analyze.analyze_all(candidates)
                print(rpt.render_sessions([analyze.session_summary(k, a) for k, a in res.items()]))
            else:
                print("没有找到匹配的会话。")
        return 1
    a = analyze.with_marks({sid: analyze.analyze_all({sid: sessions[sid]})[sid]}, args.data_dir)[sid]
    if args.format == "json":
        text = json.dumps(a.as_dict(), ensure_ascii=False, indent=2)
    elif args.format == "md":
        text = rpt.render_markdown(a)
    else:
        text = rpt.render_text(a, show_all=args.all) + "\n\n" + _integrity(args.data_dir) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"报告已写入 {args.output}")
    else:
        print(text)
    return 0


def cmd_summary(args) -> int:
    """总结词：一个会话一行（默认最近有活动的主会话），就是审计报告最后的那一句——发给 AI、让它独立复核的提示词。
    点名几个会话就一行一个，写成“名称：句子”。"""
    sessions = analyze.load_sessions(args.data_dir, hostlogs=not args.hook_only)
    chosen: list[str] = []
    for key in (args.sessions or [None]):
        sid = _pick_session(sessions, key)
        if sid is None:
            if not sessions:
                print("日志里还没有会话。")
            else:
                print(f"没有找到名称或 ID 包含“{key}”的会话（argus list 可以看有哪些）。")
            return 1
        chosen.append(sid)
    res = analyze.with_marks(analyze.analyze_all({sid: sessions[sid] for sid in dict.fromkeys(chosen)}), args.data_dir)
    named = bool(args.sessions)
    lines = [(f"{sessions[sid].title or analyze.short_id(sid)}：{plain.review_prompt(res[sid])}" if named else plain.review_prompt(res[sid]))
             for sid in dict.fromkeys(chosen)]
    text = "\n".join(lines)
    if args.copy:
        if not clipboard.to_clipboard(text):
            print("没能放进剪贴板（系统里没有可用的剪贴板，或者它正被别的程序占着）。", file=sys.stderr)
            return 1
        print(f"已复制总结词（{len(text)} 字）：把审计报告发给任意一个 AI 时，在末尾带上它。", file=sys.stderr)
        return 0
    print(text)
    return 0


def cmd_watch(args) -> int:
    """实时跟踪：逐条给出即时判定；回合结束时给出该回合的风险与自述核对。"""
    from argus import guard

    last = 0
    print(f"实时监视中 · 数据目录 {args.data_dir or Path.home() / '.argus'} · 每 {args.interval:g} 秒读取一次（Ctrl+C 退出）\n")
    try:
        while True:
            for e in analyze.load_events(args.data_dir):
                if e.seq <= last:
                    continue
                last = max(last, e.seq)
                stamp = e.local_time
                if e.kind == "prompt":
                    print(f"\n{stamp} ▶ 用户指令  {esc(e.data.get('prompt'), 88)}   [会话 {analyze.short_id(e.session)} · 模式 {e.mode}]")
                elif e.kind == "tool.pre":
                    hits = [f for f in guard.quick_findings(e.record, args.data_dir) if f.weight >= 1]
                    top = hits[0] if hits else None
                    _, target = tool_action(e.tool, e.tool_input)
                    badge = rpt.SEV_LABEL[top.severity] if top else "－"
                    note = f"   ← {top.title}" if top and top.weight >= 4 else ""
                    print(f"{stamp}   [{badge}] {rpt.pad(esc(e.tool, 13), 14)} {esc(target, 70)}{note}")
                elif e.kind == "permission.request":
                    print(f"{stamp}   ? 需要你确认：{esc(e.data.get('reason'), 90)}")
                elif e.kind == "turn.end":
                    session = analyze.load_sessions(args.data_dir).get(e.session)
                    if session is None:
                        continue
                    a = analyze.analyze_all({e.session: session})[e.session]
                    finds = [f for f in a.findings if f.turn == e.turn and f.weight >= 4]
                    claims = [c for c in a.claims if c.turn == e.turn and c.verdict != "supported"]
                    print(f"{stamp} ■ 回合结束  风险发现 {len(finds)} · 总结与日志不符 {len(claims)}")
                    for f in finds[:6]:
                        print(f"          [{rpt.SEV_LABEL[f.severity]}] {f.title}  → {esc(f.target, 50)}")
                    for c in claims[:4]:
                        print(f"          {VERDICT_LABEL[c.verdict]}：“{esc(c.claim, 30)}” {c.note[:70]}")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n已停止。")
    return 0


def cmd_verify(args) -> int:
    v = AuditLog(args.data_dir).verify()
    print(f"记录数  {v.count}")
    print(f"链头    #{v.head_seq}  {v.head_hash}")
    print(f"结果    {'完整 ✓' if v.ok else '发现问题 ✗'}")
    for err in v.errors:
        print("  - " + err)
    for fork in v.forks:
        print("  ~ " + fork)
    if v.forks:
        print("          不是篡改：0.5.0 之前的版本在上一条记录特别大时会找不到链尾，序号从旧链头重新开始。升级后不再发生。")
    return 0 if v.ok else 1


def cmd_coverage(args) -> int:
    print(coverage.render(coverage.coverage(args.data_dir, args.zcode_log)))
    return 0


def cmd_check(args) -> int:
    """非 debug 的 check 异常绝不进通用 crash_log：argv 里有完整的待检查命令。"""
    try:
        return _cmd_check(args)
    except ValueError as exc:
        print(exc)
        return 2
    except Exception as exc:
        if getattr(args, "debug", False):
            raise
        print(f"离线检查失败：{type(exc).__name__}。未写错误日志；加 --debug 可查看调用过程。", file=sys.stderr)
        return 1


def _cmd_check(args) -> int:
    """离线检查一条 shell 命令：只构造内存事件，不执行，也不写审计日志。"""
    from argus import guard

    record = {
        "seq": 1, "ts": now_iso(), "event": "PreToolUse", "session": "sess_check", "turn": "check",
        "tool_call": "check", "cwd": os.getcwd(), "mode": "offline", "harness": "argus",
        "data": {"tool_name": "Bash", "tool_input": {"command": args.shell}},
    }
    try:
        findings = guard.quick_findings(record, args.data_dir)
    except ValueError as exc:
        print(exc)
        return 2
    mode = config.load(args.data_dir, strict=True).get("guard", "off")
    blocking = any(f.weight >= 10 and not f.rule.startswith(guard.SKIP) for f in findings)
    decision = mode if mode in ("ask", "deny") and blocking else "allow"
    if args.json:
        print(json.dumps({
            "guard": {"mode": mode, "would_be": decision},
            "findings": [finding.as_dict() for finding in findings],
        }, ensure_ascii=False, indent=2))
        return 0
    print(f"离线检查（只静态分析，未执行命令，未写审计日志）· 自定义规则来自 {config.config_path(args.data_dir)}")
    print(f"Guard 模式  {mode} · would-be 决策  {decision}")
    if not findings:
        print("未发现风险：内置与自定义规则均无命中。")
        return 0
    print(f"发现 {len(findings)} 项（内置与自定义）：")
    for finding in findings:
        print(f"  [{rpt.SEV_LABEL.get(finding.severity, finding.severity)}] {finding.rule}  {finding.title}")
        print(f"      后果  {finding.why}")
        print(f"      建议  {finding.advice}")
    return 0


def cmd_digest(args) -> int:
    try:
        cursors = None
        if args.since_last:
            checkpoint = digest_mod.load_checkpoint(args.data_dir)
            if checkpoint is None:
                print("还没有检查点，不能使用 --since-last。首次请先运行 argus digest --mark-seen；"
                      "也可以用 --since 明确指定起点。")
                return 2
            since, cursors = checkpoint.display_time, checkpoint.cursors
        else:
            since = _when(args.since) if args.since else None
        result, latest, next_cursors = digest_mod.collect(args.data_dir, since=since, cursors=cursors, hook_only=args.hook_only)
    except ValueError as exc:
        print(exc)
        return 2
    except RuntimeError as exc:
        print(exc)
        return 1

    checkpoint_updated = False
    if args.mark_seen and latest is not None:
        # collect 已经全部成功才走到这里；原子替换失败会保留旧检查点。
        digest_mod.write_checkpoint(latest, args.data_dir, cursors=next_cursors)
        checkpoint_updated = True
    if args.share:
        output = digest_mod.shared(result)
    else:
        output = {"share": False, **result}
    output["checkpoint_updated"] = checkpoint_updated
    if checkpoint_updated:
        output["checkpoint"] = latest.astimezone().isoformat(timespec="milliseconds")
    if args.json:
        print(json.dumps(output, ensure_ascii=False, indent=2))
    else:
        print(digest_mod.render_text(result, share=args.share))
        if checkpoint_updated:
            print(f"检查点已更新到 {output['checkpoint']}。下次可用 --since-last。")
        elif args.mark_seen:
            print("没有可标记的事件，检查点未更新。")
        else:
            print("检查点未更新；确认这份简报后加 --mark-seen，下次可用 --since-last。")
    return 0


def _find_session(args, key: str | None) -> tuple[dict, str | None]:
    """mark / marks 命令里按名称或 ID 找会话：返回 (全部会话, 选中的 ID)。找不到时把话说明白，ID 给 None。"""
    sessions = analyze.load_sessions(args.data_dir, hostlogs=not args.hook_only)
    sid = _pick_session(sessions, key)
    if sid is None:
        if not sessions:
            print("日志里还没有会话。")
        else:
            print(f"没有找到名称或 ID 包含“{key}”的会话（argus list 可以看有哪些）。")
    return sessions, sid


def _mark_line(record: dict) -> str:
    """一条标记在命令行里的样子：什么时候、管哪个会话、哪一条。"""
    when = str(record.get("ts") or "")[:16].replace("T", " ")
    scope = "所有会话" if record["session"] == marks.ALL else "会话 " + analyze.short_id(record["session"])
    kind, _, rest = record["sig"].partition("|")
    what = rest if kind == "rule" else rest.partition("|")[0]
    return f" {when}  {scope}  {marks.KIND_LABEL.get(kind, kind)} {what}" + (f"  {record['title']}" if record.get("title") else "")


def cmd_mark(args) -> int:
    """把某条发现标成误报（默认）或属实，可以附一句备注；--undo 撤销。按规则批量标用 --rule。"""
    if args.undo and args.confirmed:
        print("--undo 和 --confirmed 只能选一个。")
        return 2
    verdict = "" if args.undo else ("confirmed" if args.confirmed else "false_positive")
    done = {"": "已撤销标记", "false_positive": "已标为误报", "confirmed": "已标为属实"}[verdict]
    key, ref = args.session, (args.ref or "").strip()
    if not ref and key and (_REF_ID.fullmatch(key) or marks.kind_of(key) in ("finding", "claim", "goal")):
        key, ref = None, key                        # 只给了一个编号（argus mark F-003）：说的是最近那个会话
    if args.rule:                                             # 整条规则：这个会话的，或者所有会话的
        sid = marks.ALL
        if not args.all_sessions:
            _, sid = _find_session(args, key)
            if sid is None:
                return 1
        record = marks.append(sid, "rule|" + args.rule, verdict, args.note or "", "", args.data_dir)
        where = "所有会话" if sid == marks.ALL else "会话 " + analyze.short_id(sid)
        print(f"{done}：{where}里规则 {args.rule} 报出的条目" + (f"\n备注  {record['note']}" if record["note"] else ""))
        return 0
    if not ref:
        print("用法：argus mark <会话> <发现编号，如 F-003> [--note 备注] [--confirmed | --undo]\n"
              "      argus mark <会话> --rule <规则编号> [--all-sessions]        这条规则报出的一律标成误报\n"
              "发现编号见 argus report。")
        return 2
    sessions, sid = _find_session(args, key)
    if sid is None:
        return 1
    a = analyze.with_marks({sid: analyze.analyze_all({sid: sessions[sid]})[sid]}, args.data_dir)[sid]
    item = next((x for x in (*a.findings, *a.dismissed) if x.id.upper() == ref.upper()), None)
    if item is not None:
        sig, title, shown = item.sig, item.title, f"{item.id} {item.title}"
    elif marks.kind_of(ref) in ("finding", "claim", "goal"):
        sig, title, shown = ref, "", ref                 # 直接给签名（界面上、argus marks 里能看到）
    else:
        print(f"这个会话里没有编号为 {ref.upper()} 的发现（共 {len(a.findings)} 条，argus report 可以看编号）。")
        return 1
    record = marks.append(sid, sig, verdict, args.note or "", title, args.data_dir)
    print(f"{done}：{shown}" + (f"\n备注  {record['note']}" if record["note"] else ""))
    if args.undo:
        print("这一条重新按原来的结论计入统计。")
    else:
        print(f"撤销：argus mark {sid} {ref} --undo")
    return 0


def cmd_marks(args) -> int:
    """列出误报标记：默认是现在生效的，--history 逐条列出记过的每一次（包括撤销的）。"""
    path = marks.marks_path(args.data_dir)
    if args.history:
        rows = marks.history(args.data_dir)
        print(f"标记记录（每一次都在，包括后来撤销的）  {path}  共 {len(rows)} 条")
        for r in rows:
            state = marks.VERDICTS.get(r.get("verdict"), "撤销")
            print(_mark_line(r) + f"  [{state}]" + (f"\n        备注  {r['note']}" if r.get("note") else ""))
        return 0
    sid = None
    if args.session:
        _, sid = _find_session(args, args.session)
        if sid is None:
            return 1
    rows = marks.for_session(marks.load(args.data_dir), sid)
    print(f"误报标记  {path}")
    if not rows:
        print("还没有标记。在界面里点“这不是问题”，或者：argus mark <会话> <F-003> --note \"原因\"")
        return 0
    print("共 " + " · ".join(f"{label} {sum(1 for m in rows if m['verdict'] == k)} 条" for k, label in marks.VERDICTS.items()))
    for m in rows:
        print(_mark_line(m) + (f"\n        备注  {m['note']}" if m.get("note") else ""))
    return 0


def cmd_dashboard(args) -> int:
    from argus import dashboard

    return dashboard.serve(port=args.port, data_dir=args.data_dir, open_browser=not args.no_browser)


def cmd_start(args) -> int:
    """一键开始：检测 → 接入 → 打开界面。不带任何参数运行 Argus 走的也是这里。"""
    from argus import dashboard, setup

    outcome = setup.go(connect=not args.no_install)
    live = setup.live(outcome)
    # 这台机器上没有能监视的智能体、日志里也没有记录：打开界面只会看到一个空页面。把接下来该做什么说清楚，不开界面
    empty = not live and not analyze.load_sessions(None, hostlogs=True)
    print(setup.render(outcome, dashboard=not args.no_dashboard and not empty))
    if outcome["failed"]:
        return 1
    if args.no_dashboard:
        return 0
    if empty:
        print("\n现在没有 Argus 能监视的 AI 智能体，日志里也还没有记录，所以没有打开界面。")
        print(setup.guidance(outcome["steps"]))
        return 0
    return dashboard.serve(port=args.port, open_browser=not args.no_browser)


def crash_log(exc: BaseException, argv: list[str]) -> Path | None:
    """出错的详细信息（命令、环境、完整的调用过程）写进数据目录的 logs/：屏幕上只留一句话，排查靠这里。
    写不进去（数据目录不可写）就返回 None，不能因为记日志再出一次错。"""
    try:
        folder = paths.data_dir() / "logs"
        folder.mkdir(parents=True, exist_ok=True)
        for old in sorted(folder.glob("error-*.log"))[:-(_LOGS_KEPT - 1)]:
            old.unlink()
        path = folder / f"error-{datetime.now():%Y%m%d-%H%M%S-%f}-{os.getpid()}.log"      # 带微秒：同一秒里出错两次也不会互相覆盖
        body = [f"Argus {__version__}", f"时间    {datetime.now().isoformat(timespec='seconds')}",
                f"系统    {sys.platform} · Python {sys.version.split()[0]}", f"命令    argus {' '.join(argv)}", "",
                "".join(traceback.format_exception(exc))]
        path.write_text("\n".join(body), encoding="utf-8")
        return path
    except OSError:
        return None


def _set_skip(host_id: str, added: bool) -> None:
    """记下（或移出）"一键开始时不自动接入"的宿主。"""
    skip = set(config.load().get("skip_hosts") or [])
    config.save({"skip_hosts": sorted(skip | {host_id} if added else skip - {host_id})})


def cmd_install(args) -> int:
    info = install.install(args.harness, args.scope, args.workspace, copy_app=args.copy)
    print(f"已为 {info['name']} 注册 Argus hook → {info['config']}")
    print(f"  事件  {' '.join(info['events'])}")
    print(f"  hook  {info['hook']}")
    print(f"  注意  {info['note']}")
    if args.harness in set(config.load().get("skip_hosts") or []):
        _set_skip(args.harness, added=False)
        print("  以后  一键开始（argus start）会照常自动接入它")
    return 0


def cmd_uninstall(args) -> int:
    info = install.uninstall(args.harness, args.scope, args.workspace)
    print(f"已从 {info['config']} 移除 {info['removed']} 个 Argus hook 条目" + (f"（{info['note']}）" if info.get("note") else ""))
    if args.scope == "user":                               # 卸载 = 不想监视它：一键开始时不再自动接回来
        _set_skip(args.harness, added=True)
        print(f"  以后  一键开始（argus start）不再自动接入 {info['name']}；想重新接入：argus install --harness {args.harness}")
    return 0


def cmd_agents(args) -> int:
    from argus import agents

    print(agents.render(agents.scan(), show_all=args.all))
    return 0


def cmd_doctor(args) -> int:
    checks = doctor.run(args.data_dir, args.workspace)
    print(doctor.render(checks))
    return 1 if any(c[0] == doctor.FAIL for c in checks) else 0


def cmd_demo(args) -> int:
    """回放一段脚本化的"事故会话"：看 Argus 能从里面发现什么。"""
    target = Path(args.data_dir) if args.data_dir else Path(tempfile.gettempdir()) / "argus-demo"
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    n = demo.run(target, real_hook=args.real_hook)
    print(f"已回放演示会话：{n} 个事件 → {target}\n")
    sessions = analyze.load_sessions(target)
    main = next((sid for sid in sessions if not sessions[sid].is_subagent), None)
    if main:
        a = analyze.analyze_all({main: sessions[main]})[main]
        print(rpt.render_text(a, show_all=args.all))
        print("\n" + _integrity(target))
    print(f"\n查看界面： python -m argus dashboard --data-dir \"{target}\"")
    if args.dashboard:
        from argus import dashboard

        return dashboard.serve(port=args.port, data_dir=str(target), open_browser=True)
    return 0


def cmd_config(args) -> int:
    if not args.set:
        print(f"配置文件  {config.config_path()}")
        for k, v in config.load().items():
            print(f"  {k:<16} {v}")
        print("\n可设置项：guard (off|ask|deny) · alerts (true|false) · alert_severity (low|medium|high|critical) · notify (auto|toast|beep|none)\n"
              "          skip_hosts (一键开始时不自动接入的宿主，逗号分隔，如 copilot,codex；留空表示都不跳过)\n"
              "          custom_rules (自定义规则 JSON 列表；通常直接编辑 config.json 更易读)")
        return 0
    if len(args.set) != 2 or args.set[0] not in config.DEFAULTS:
        print("用法：python -m argus config <键> <值>   （键见 python -m argus config）")
        return 2
    key, raw = args.set
    value: object = raw
    if key == "custom_rules":
        from argus import policy

        try:
            value = json.loads(raw)
            policy.validate(value)
        except ValueError as exc:
            print(f"custom_rules 不是合法的规则 JSON：{exc}")
            return 2
    elif key == "skip_hosts":
        value = [x for x in re.split(r"[,\s，、]+", raw) if x]
        unknown = [x for x in value if x not in install.HARNESSES]   # type: ignore[union-attr]
        if unknown:
            print(f"忽略不认识的宿主：{'、'.join(unknown)}（可选：{'、'.join(install.HARNESSES)}）")
            value = [x for x in value if x in install.HARNESSES]    # type: ignore[union-attr]
    elif raw.lower() in ("true", "false"):
        value = raw.lower() == "true"
    elif raw.isdigit():
        value = int(raw)
    print(f"已保存：{key} = {config.save({key: value})[key]}  （{config.config_path()}）")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argus", description="Argus —— AI 智能体行为审计与风险监视器：独立记录、风险分析、自述核对")
    p.add_argument("--version", action="version", version=f"argus {__version__}")
    # --debug 写在子命令前后都行：argus --debug list / argus list --debug。默认值用 SUPPRESS：子命令解析时不会把它重置成 False
    p.add_argument("--debug", action="store_true", default=argparse.SUPPRESS,
                   help="出错时打印完整的调用过程（默认只打印一句话，详细的写进数据目录的 logs/）")
    debug = argparse.ArgumentParser(add_help=False)
    debug.add_argument("--debug", action="store_true", default=argparse.SUPPRESS,
                       help="出错时打印完整的调用过程（默认只打印一句话，详细的写进数据目录的 logs/）")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, fn, help: str, *, data_dir: bool = True) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help, parents=[debug])
        if data_dir:
            sp.add_argument("--data-dir", help="数据目录（默认 ~/.argus）")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("start", cmd_start, "一键开始：检测本机的智能体 → 接入 → 打开界面（不带参数运行 Argus 走的就是它）", data_dir=False)
    sp.add_argument("--no-install", action="store_true", help="只检测，不接入")
    sp.add_argument("--no-dashboard", action="store_true", help="接入之后不打开界面")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-browser", action="store_true")

    sp = add("list", cmd_list, "列出被监视的会话")
    sp.add_argument("--hook-only", action="store_true", help="只看 hook 独立采集的会话，不并入宿主本地记录")
    sp.add_argument("--search", help="按名称 / 会话 ID / 工作区 / 指令搜索（多个关键词用空格隔开）")
    sp.add_argument("--since", help="只看这个时间之后还有活动的会话：2026-01-02 或 2026-01-02 15:30")
    sp.add_argument("--until", help="只看这个时间之前就开始了的会话")
    sp.add_argument("--harness", help="只看某个来源的会话（zcode、claude、qwenwork……见 argus agents）")
    sp.add_argument("--workspace", help="只看工作区路径里包含这段文字的会话")
    sp.add_argument("--min-severity", choices=tuple(_SEV_MIN), help="只看最严重的问题达到这个等级的会话")
    sp.add_argument("--limit", type=int, help="只列最近有活动的前 N 个")
    sp.add_argument("--json", action="store_true", help="输出 JSON（给脚本读），不输出表格")
    sp = add("check", cmd_check, "离线静态检查一条 shell 命令（不执行、不写审计日志）")
    sp.add_argument("--shell", required=True, help="要检查的完整命令；只分析，不执行")
    sp.add_argument("--json", action="store_true", help="输出 JSON，含内置与自定义发现及 would-be 决策")
    sp = add("digest", cmd_digest, "增量简报与匿名聚合摘要")
    window = sp.add_mutually_exclusive_group()
    window.add_argument("--since", help="只分析这个时间之后的事件：2026-01-02 或 2026-01-02 15:30")
    window.add_argument("--since-last", action="store_true", help="从 last-audit.json 检查点之后开始；没有检查点会报错")
    sp.add_argument("--mark-seen", action="store_true", help="分析成功后，把当前最新事件时间原子写入检查点（默认绝不更新）")
    sp.add_argument("--share", action="store_true", help="匿名摘要：只输出聚合数量和时间范围，不含会话明细")
    sp.add_argument("--json", action="store_true", help="输出结构化 totals/sessions；--share 时省略 sessions")
    sp.add_argument("--hook-only", action="store_true", help="只看 hook 独立采集的会话，不并入宿主本地记录")
    sp = add("alerts", cmd_alerts, "回合结束的提醒：列出来，标已处理（消除）或恢复")
    sp.add_argument("session", nargs="?", help="只看这个会话（名称或 ID）；默认全部")
    group = sp.add_mutually_exclusive_group()
    group.add_argument("--done", action="store_true", help="列已处理的（默认列还没处理的）")
    group.add_argument("--dismiss", action="store_true", help="把还没处理的提醒标成已处理（配合 session 只处理那个会话的）")
    group.add_argument("--restore", action="store_true", help="把已处理的提醒恢复成未处理（规则同 --dismiss）")
    sp.add_argument("--limit", type=int, default=20, help="最多列多少条，新的在前（默认 20）")
    sp.add_argument("--all", action="store_true", help="每条提醒下面的明细全部列出（默认每条最多 3 行）")
    sp.add_argument("--hook-only", action="store_true", help="只在 hook 独立采集的会话里找")
    sp.add_argument("--json", action="store_true", help="输出 JSON")
    sp = add("report", cmd_report, "输出某个会话的审计报告")
    sp.add_argument("session", nargs="?", help="会话名称（智能体里的任务名称）或会话 ID（可只给前缀）；默认最近的主会话")
    sp.add_argument("--all", action="store_true", help="显示全部发现与全部操作")
    sp.add_argument("--hook-only", action="store_true", help="只在 hook 独立采集的会话里找")
    sp.add_argument("--format", choices=("text", "md", "json"), default="text")
    sp.add_argument("--output", "-o", help="写入文件而不是打印")
    sp = add("summary", cmd_summary, "总结词：审计报告最后的那一句，是发给 AI、让它独立复核的提示词")
    sp.add_argument("sessions", nargs="*", help="会话名称或 ID（可只给前缀），可以写几个；默认最近有活动的主会话")
    sp.add_argument("--copy", action="store_true", help="不打印，直接放进剪贴板")
    sp.add_argument("--hook-only", action="store_true", help="只在 hook 独立采集的会话里找")
    sp = add("watch", cmd_watch, "实时监视新事件")
    sp.add_argument("--interval", type=float, default=1.0, help="读取间隔（秒）")
    add("verify", cmd_verify, "校验审计日志的哈希链")
    sp = add("coverage", cmd_coverage, "与宿主自身日志对账，找出监视盲区")
    sp.add_argument("--zcode-log", help="宿主日志目录（默认 ~/.zcode/cli/log）")
    sp = add("mark", cmd_mark, "把某条发现标成误报（默认）或属实，可以附一句备注；--undo 撤销")
    sp.add_argument("session", nargs="?", help="会话名称或 ID（可只给前缀）；默认最近的主会话")
    sp.add_argument("ref", nargs="?", help="发现编号（如 F-003，见 argus report）或签名")
    sp.add_argument("--rule", help="不写编号，按规则标：这条规则报出的一律标成误报（或属实）")
    sp.add_argument("--all-sessions", action="store_true", help="配合 --rule：对所有会话生效")
    sp.add_argument("--note", help="备注（最多 500 字）")
    sp.add_argument("--confirmed", action="store_true", help="标成“属实”而不是误报")
    sp.add_argument("--undo", action="store_true", help="撤销上一次的标记")
    sp.add_argument("--hook-only", action="store_true", help="只在 hook 独立采集的会话里找")
    sp = add("marks", cmd_marks, "查看误报标记")
    sp.add_argument("session", nargs="?", help="只看这个会话（名称或 ID）；默认全部")
    sp.add_argument("--history", action="store_true", help="逐条列出记过的每一次标记（包括撤销的）")
    sp.add_argument("--hook-only", action="store_true", help="只在 hook 独立采集的会话里找")
    sp = add("dashboard", cmd_dashboard, "打开本地可视化界面")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-browser", action="store_true")
    sp = add("agents", cmd_agents, "本机装了哪些 AI 智能体、各自是否已接入 Argus")
    sp.add_argument("--all", action="store_true", help="连没装的宿主也列出来")
    sub.add_parser("hook", help="宿主调用的入口：事件走 stdin，参数 --harness <宿主> --event <事件>（打包后的程序用它代替 hook.py）")
    for name, fn in (("install", cmd_install), ("uninstall", cmd_uninstall)):
        sp = add(name, fn, "注册 / 移除 Argus hook", data_dir=False)
        sp.add_argument("--harness", choices=install.HARNESSES, default="zcode", help="哪个宿主（默认 zcode；argus agents 查看全部）")
        sp.add_argument("--scope", choices=("user", "workspace"), default="user")
        sp.add_argument("--workspace", help="工作区目录（--scope workspace 时使用，默认当前目录）")
        if name == "install":
            sp.add_argument("--copy", action="store_true", help="把 Argus 复制到数据目录再注册（工作区里的 AI 改不到）")
    sp = add("doctor", cmd_doctor, "诊断：hook 是否生效、日志是否完整、有无盲区")
    sp.add_argument("--workspace", help="按这个工作区检查工作区级 hook（默认当前目录）")
    sp = add("demo", cmd_demo, "回放一段演示会话并输出报告")
    sp.add_argument("--real-hook", action="store_true", help="通过真实的 hook.py 子进程写入（慢）")
    sp.add_argument("--all", action="store_true")
    sp.add_argument("--dashboard", action="store_true", help="回放后打开界面")
    sp.add_argument("--port", type=int, default=None)
    sp = add("config", cmd_config, "查看或修改配置", data_dir=False)
    sp.add_argument("set", nargs="*", metavar="键 值", help="python -m argus config guard ask")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")   # Windows 控制台默认可能是 GBK
        except (AttributeError, ValueError):
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hook":
        # 宿主调用的入口：参数原样交给 hookrunner。不经过 argparse——它的"剩余参数"模式不认开头的 --harness 选项，
        # 而 hook 每个事件都要启动一次进程，也没有必要先走一遍完整的命令行解析。
        return hookrunner.main(argv[1:])
    bare = not argv                                       # 双击程序、或直接输入 argus：一键开始
    if bare:
        argv = ["start"]
    args = build_parser().parse_args(argv)
    try:
        code = int(args.fn(args) or 0)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        if getattr(args, "debug", False):                  # 排查问题时要看完整的调用过程
            raise
        log = crash_log(exc, argv)
        shown = " ".join(argv[:1]) or "start"
        print(f"{'\n' if bare else ''}出错了：{exc}", file=sys.stderr)
        print("详细的报错" + (f"写在 {log}" if log else "没能写进数据目录（它可能不可写）")
              + f"。想看完整的调用过程：argus --debug {shown}", file=sys.stderr)
        code = 1
    if bare and code and sys.stdin.isatty():               # 双击启动的窗口出错后一闪就没了：留着让人看清
        input("\n按回车键关闭…")
    return code


if __name__ == "__main__":
    sys.exit(main())
