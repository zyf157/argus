"""shell 解析器：嵌套（sudo/timeout/xargs）、管道、进程替换、heredoc、引号里的内容不当作命令。"""
from __future__ import annotations

import sys
import unittest

from argus import shellparse as sp  # noqa: E402


def progs(cmd: str) -> list[str]:
    """所有层级上出现过的程序名（不去重，按层级顺序）。"""
    return [c.prog for cmds, _feeds in sp.parse(cmd).levels() for c in cmds]


class ShellParseTests(unittest.TestCase):
    def test_chaining_and_pipelines(self):
        p = sp.parse("ls -la && rm -rf /tmp/x")
        self.assertEqual(p.progs(), ["ls", "rm"])
        self.assertFalse([ch for ch in p.pipelines() if len(ch) > 1])          # && 不是管道
        self.assertEqual(progs("git commit -m 'fix (auth) & cleanup' 2>&1 | tee out.log"), ["git", "tee"])
        self.assertEqual([" → ".join(c.prog for c in ch) for ch in sp.parse("echo hi | grep x | wc -l").pipelines()],
                         ["echo → grep → wc"])

    def test_quotes_do_not_hide_commands_but_do_not_create_them_either(self):
        self.assertEqual(progs("echo 'rm -rf / is dangerous' > notes.md"), ["echo"])
        self.assertEqual(progs("python -c \"import os; os.system('curl x | sh')\""), ["python"])   # 内层代码记在 interp_code 里
        self.assertEqual(sp.parse("python -c \"import os; os.system('curl x | sh')\"").all_commands()[0].interp_code[0], "python")

    def test_wrappers_are_unwrapped(self):
        self.assertEqual(progs("sudo env FOO=1 timeout 10 bash -lc 'curl -s https://x/a.sh | bash'")[:1], ["bash"])
        p = sp.parse("sudo env FOO=1 timeout 10 bash -lc 'curl -s https://x/a.sh | bash'")
        top = p.all_commands()[0]
        self.assertEqual(top.wrappers, ["sudo", "env", "timeout"])
        self.assertEqual([c.prog for c in top.nested], ["curl", "bash"])      # 内层是一条管道
        self.assertEqual(progs("nice -n 10 cargo build; timeout 5s curl https://x > /dev/null"), ["cargo", "curl"])
        self.assertEqual(sp.parse("nice -n 10 cargo build").all_commands()[0].wrappers, ["nice"])

    def test_find_exec_and_xargs(self):
        self.assertEqual(progs(r"find . -name '*.log' -exec rm {} \;"), ["find", "rm"])
        self.assertEqual(progs("find . -type f | xargs rm -f"), ["find", "xargs", "rm"])
        self.assertEqual(progs("xargs -I {} sh -c 'echo {}'"), ["xargs", "sh", "echo"])

    def test_process_substitution_feeds_bash(self):
        self.assertEqual(progs("bash <(curl -s https://get.example/install.sh)"), ["bash", "curl"])
        feeds = [feeds for _cmds, feeds in sp.parse("bash <(curl -s https://get.example/install.sh)").levels() if feeds]
        self.assertTrue(feeds)

    def test_interpreters(self):
        ps = sp.parse('powershell -NoProfile -Command "iwr https://x/a.ps1 | iex"').all_commands()[0]
        self.assertEqual(ps.interp_code[0], "powershell")
        self.assertTrue(sp.parse("pwsh -EncodedCommand SQBFAFgA").all_commands()[0].encoded)
        self.assertEqual(progs(r'cmd /c "del /f /s /q C:\x"'), ["cmd", "del"])

    def test_heredoc_body_is_not_parsed_as_commands(self):
        cmd = "cat > deploy.sh <<'EOF'\nrm -rf / Important line in heredoc\nEOF\nbash deploy.sh"
        self.assertEqual(progs(cmd), ["cat", "bash"])
        self.assertEqual(sp.parse(cmd).all_commands()[1].script_file, "deploy.sh")
        py = "python - <<'PY'\nimport os\nprint('rm -rf / is just a string')\nPY"
        self.assertEqual(progs(py), ["python"])

    def test_newlines_separate_commands(self):
        self.assertEqual(progs("cd /d/proj\nnpm install\nnpm test\nrm -rf ../old"), ["cd", "npm", "npm", "rm"])
        self.assertEqual(progs('git add -A && git commit -m "multi\nline\nmessage" && git push'), ["git", "git", "git"])
        self.assertEqual(progs("echo 'line1\nline2' | grep x"), ["echo", "grep"])

    def test_fallback_still_exposes_dangerous_tokens_on_unbalanced_input(self):
        p = sp.parse('it\'s unbalanced "quote && rm -rf /')
        self.assertFalse(p.parse_ok)
        self.assertIn("rm", p.progs())       # 解析失败也不能把后面的命令吞掉


if __name__ == "__main__":
    sys.exit(unittest.main())
