"""打包入口：PyInstaller 把它和 argus 包一起打成单个程序目录（argus.exe / argus）。

用法与 `python -m argus` 完全相同；宿主的 hook 调用的是 `argus hook`（事件走 stdin）。
"""
import sys

from argus.entry import main

if __name__ == "__main__":
    sys.exit(main())
