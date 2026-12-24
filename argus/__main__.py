"""python -m argus —— 命令行入口。`argus hook` 直接转给 hookrunner，不导入分析引擎（见 argus/entry.py）。"""
import sys

from argus.entry import main

sys.exit(main())
