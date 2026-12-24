#!/usr/bin/env python3
"""Argus hook 入口 —— 由宿主（ZCode / Claude Code / WorkBuddy / CodeBuddy / Qoder / Codex / Copilot）在每个事件上调用，输入走 stdin。

用法（由 `argus install` 自动写进宿主的 hooks 配置，一般不需要手工编辑）：
    python -I /绝对路径/argus/hook.py --harness <宿主> --event <事件>
打包成单个程序后等价于：
    argus hook --harness <宿主> --event <事件>

脚本自身不做任何事，只是把包目录加进 sys.path 后转交 argus.hookrunner.main()。
以 -I（隔离模式）启动时 sys.path 不含脚本目录，所以必须自己补上。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus.hookrunner import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
