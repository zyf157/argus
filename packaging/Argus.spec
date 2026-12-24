# -*- mode: python ; coding: utf-8 -*-
# Argus 的打包配置（PyInstaller）。
#
#   pyinstaller packaging/Argus.spec --noconfirm --clean --distpath dist --workpath build
#
# 产物是 dist/argus/（Windows: argus.exe；macOS / Linux: argus）——一个目录，拷到哪都能跑，不需要装 Python。
# 用"单目录"而不是"单文件"：单文件每次启动都要先解压，hook 每个事件都要启动一次进程，慢一两秒会拖累宿主。
# Argus 只依赖标准库，所以这个目录很小（十来 MB），也没有第三方代码需要审读。

import os

root = os.path.abspath(os.path.join(SPECPATH, ".."))

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[root],
    binaries=[],
    datas=[(os.path.join(root, "argus", "web"), "argus/web")],     # 界面的静态文件：dashboard.py 按 __file__/web 找它们
    hiddenimports=[],
    hookspath=[],
    excludes=["tkinter", "unittest", "test", "pydoc", "doctest", "xmlrpc"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="argus",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                        # 不压缩：杀毒软件对加壳的可执行文件更敏感
    console=True,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="argus")
