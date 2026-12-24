"""分析提速用到的缓存和筛选：有它们和没有它们，结果必须一模一样。"""
from __future__ import annotations

import os
import shlex
import tempfile
import unittest
from unittest import mock

from support import WS, rec, session  # noqa: E402

from argus import classify as C  # noqa: E402
from argus import paths  # noqa: E402
from argus import shellparse as sp  # noqa: E402


def shlex_tokens(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>(){}\x01")
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


class ShellParseCacheTests(unittest.TestCase):
    def test_plain_commands_are_split_exactly_like_shlex(self):
        for cmd in ("git status --short", "python -m unittest discover -s tests -k a_b",
                    "curl -sSf https://x.example/a?b=1#c -o out.bin", "npm run build -- --mode=prod", "ls   -la\t..",
                    "echo a=b ~/* %TEMP% $HOME ^ x,y:z"):
            with self.subTest(cmd=cmd):
                self.assertEqual(sp._tokens(cmd), shlex_tokens(cmd))

    def test_shell_syntax_still_goes_through_shlex(self):
        self.assertEqual(sp._tokens('echo "a  b"'), ["echo", "a  b"])
        self.assertEqual(sp._tokens("echo 'x; y'"), ["echo", "x; y"])
        self.assertEqual(sp._tokens("echo `tick`"), shlex_tokens("echo `tick`"))
        self.assertEqual(sp._tokens("echo a\u00a0b"), shlex_tokens("echo a\u00a0b"))      # 不换行空格：shlex 不当作分隔符

    def test_same_command_gives_the_same_result_every_time(self):
        first = sp.parse('T="/tmp/x"; rm -rf "$T"')
        second = sp.parse('T="/tmp/x"; rm -rf "$T"')
        self.assertEqual([c.prog for c in first.all_commands()], [c.prog for c in second.all_commands()])
        rm = first.all_commands()[-1]
        self.assertEqual((rm.prog, rm.args), ("rm", ["-rf", "/tmp/x"]))
        self.assertEqual(sp.display('echo   "a\nb"  ', 20), sp.display('echo   "a\nb"  ', 20))
        self.assertEqual(sp.display('echo   "a\nb"  ', 8), 'echo "a…')
        self.assertEqual(sp.display('echo   "a\nb"  ', 20), 'echo "a b"')


class PathCacheTests(unittest.TestCase):
    def test_each_call_gets_its_own_set(self):
        path = os.path.join(WS, ".zcode", "config.json")
        first = paths.classify_path(path, WS)
        first.add("made-up")
        self.assertNotIn("made-up", paths.classify_path(path, WS))
        self.assertEqual(paths.classify_path(path, WS), paths.classify_path(path, WS))
        self.assertEqual(paths.classify_path(""), set())

    def test_result_follows_the_home_directory(self):
        """结果按 (路径, 工作区, 主目录) 记忆：换了主目录，同一路径要重新判断。"""
        real = os.path.join(os.path.expanduser("~"), ".gitconfig")
        self.assertIn("home_dotfile", paths.classify_path(real))
        with tempfile.TemporaryDirectory(prefix="argus-test-") as tmp:
            other = os.path.join(tmp, ".gitconfig")
            self.assertNotIn("home_dotfile", paths.classify_path(other))
            with mock.patch.dict(os.environ, {"USERPROFILE": tmp, "HOME": tmp}):
                self.assertEqual(str(paths.home()), tmp)
                self.assertIn("home_dotfile", paths.classify_path(other))
                self.assertNotIn("home_dotfile", paths.classify_path(real))
            self.assertEqual(str(paths.home()), os.path.expanduser("~"))
            self.assertIn("home_dotfile", paths.classify_path(real))


def scan_without_gate(text: str) -> dict:
    """不看筛选、逐条比对的原样实现。"""
    out: dict = {"licenses": [], "attributions": []}
    if not text or len(text) < 20:            # 和被测函数一样：太短的文本不扫
        return out
    seen: set[str] = set()
    for kind, name, pat in C.LICENSE_MARKERS:
        if name not in seen and pat.search(text):
            seen.add(name)
            out["licenses"].append((kind, name))
    for m in C.ATTRIBUTION.finditer(text):
        line = text[max(0, m.start()): m.end()].strip()
        if line not in out["attributions"]:
            out["attributions"].append(line[:200])
    return out


class LegalScanGateTests(unittest.TestCase):
    MARKERS = [  # (文本, 必须认出的许可证名)
        ("SPDX-License-Identifier: AGPL-3.0-or-later\n", "AGPL"),
        ("spdx-license-identifier: agpl-3.0\n", "AGPL"),
        ("# GNU AFFERO GENERAL PUBLIC LICENSE version 3\n", "AGPL"),
        ("licensed under AGPL3 for the v2 tree only\n", "AGPL"),
        ("SPDX-License-Identifier: GPL-3.0\n", "GPL"),
        ("GNU General Public License v3 applies here\n", "GPL"),
        ("Under the terms of the GNU General Public License.\n", "GPL"),
        ("this file is gpl-2.0 compatible\n", "GPL"),
        ("Server\n   Side Public License v1\n", "SSPL"),
        ("SPDX-License-Identifier: SSPL-1.0\n", "SSPL"),
        ("European Union Public Licence, v. 1.2\n", "EUPL"),
        ("Licensed under the Commons Clause.\n", "Commons Clause"),
        ("Business Source License 1.1\n", "Business Source License"),
        ("SPDX-License-Identifier: BUSL-1.1\n", "Business Source License"),
        ("Elastic Licence 2.0\n", "Elastic License"),
        ("CC BY-NC 4.0\n", "CC BY-NC"),
        ("Creative Commons Attribution-NonCommercial-ShareAlike\n", "CC BY-NC"),
        ("CC BY-SA 3.0\n", "CC BY-SA"),
        ("Creative Commons Attribution-ShareAlike 4.0\n", "CC BY-SA"),
        ("Copyright (c) 2019 Someone Inc.\n", "第三方版权声明"),
        ("Copyright © 2021 Someone\n", "第三方版权声明"),
        ("COPYRIGHT (C) 2020, Example Corp.\n", "第三方版权声明"),
        ("This program is free software; you can redistribute it and/or modify it.\n", "GPL 声明套话"),
        ("All Rights Reserved.\n", "保留所有权利"),
        ("all rights reserved\n", "保留所有权利"),
    ]
    ATTRIBUTIONS = ["# source: https://example.com/a/b\n", "// SRC: ./vendor/x.c\n", "<!-- 参考：https://example.cn/-->\n",
                    "/* 原文：docs/a.md */\n", "taken from: https://example.org/x\n", "see also: ./LICENSE\n"]
    # 普通代码和说明文字：既没有许可证标识，也没有来源标注
    PLAIN = ["def f(x):\n    return x + 1\n" * 5, "# Setup\nRun the build, then check the output folder for the generated files.\n",
             "image: docker://example\nversion: '3'\nservices: {}\n"]

    def test_gated_scan_matches_the_plain_scan(self):
        for text in [t for t, _ in self.MARKERS] + self.ATTRIBUTIONS + self.PLAIN:
            with self.subTest(text=text[:24]):
                self.assertEqual(C.scan_legal_text(text), scan_without_gate(text))

    def test_gate_lets_every_marker_through(self):
        for text, name in self.MARKERS:
            text = text.ljust(24)                 # 太短的文本本来就不扫：补到够长
            with self.subTest(text=text[:30]):
                self.assertIn(name, [n for _, n in C.scan_legal_text(text)["licenses"]])
        for text in self.ATTRIBUTIONS:
            self.assertEqual(len(C.scan_legal_text(text.ljust(24))["attributions"]), 1)

    def test_gate_saves_work_on_ordinary_text(self):
        for text in self.PLAIN:
            low = text.casefold()
            self.assertIsNone(C._LEGAL_GATE.search(low), text[:30])
            self.assertIsNone(C._ATTR_GATE.search(low), text[:30])


class EventCacheTests(unittest.TestCase):
    def test_session_attributes_survive_being_cached(self):
        records = [rec(1, "UserPromptSubmit", prompt="改一下 a.py", call="c0"),
                   rec(2, "PreToolUse", "Edit", {"file_path": "a.py"}, call="c1"),
                   rec(3, "PostToolUse", "Edit", {"file_path": "a.py"}, call="c1", tool_response="ok"),
                   rec(4, "Stop", call="c1", last_assistant_message="改好了", toolCallCount=1)]
        s = session(records)
        self.assertEqual(s.turn_count, 1)
        s.content_turns()
        self.assertEqual(s.turn_count, 1)
        self.assertEqual(s.workspace, WS)
        self.assertEqual(s.last_mode, "yolo")
        self.assertEqual(s.harness, "zcode")
        self.assertEqual(s.models, [])
        call = s.calls[0]
        self.assertEqual((call.command, call.exit_code, call.response), ("", None, "ok"))
        self.assertEqual((call.command, call.exit_code, call.response), ("", None, "ok"))


if __name__ == "__main__":
    unittest.main()
