"""程序入口共用的分流：`argus hook` 不经过命令行解析，也不导入分析引擎。

宿主在每个事件上都新起一个进程调用 hook。要是在这之前先把整个分析引擎（规则、命令解析、报告……）
导入一遍，每次工具调用都要多等一小截。所以入口先看第一个参数：是 hook 就直接转给 hookrunner。
"""
from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hook":
        from argus.hookrunner import main as hook_main

        return hook_main(argv[1:])
    from argus.cli import main as cli_main

    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
