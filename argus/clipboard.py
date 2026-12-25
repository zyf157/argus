"""剪贴板（尽力而为）：把一句话放进系统剪贴板。做不到就返回 False，由调用方另想办法。"""
from __future__ import annotations

import shutil
import subprocess
import sys


def to_clipboard(text: str, platform: str | None = None) -> bool:
    """把文字放进系统剪贴板，成功返回 True。做不到（系统里没有剪贴板工具、别的程序正占着它）就返回 False。"""
    platform = platform or sys.platform
    try:
        if platform == "win32":
            return _clipboard_windows(text)
        if platform == "darwin":
            subprocess.run(["pbcopy"], input=text.encode("utf-8"), check=True, timeout=5, capture_output=True)
            return True
        for argv in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(argv[0]):
                subprocess.run(argv, input=text.encode("utf-8"), check=True, timeout=5, capture_output=True)
                return True
        return False
    except (OSError, subprocess.SubprocessError):
        return False


def _clipboard_windows(text: str) -> bool:
    """Windows：直接调系统的剪贴板接口，放进去的是 UTF-16 文本（CF_UNICODETEXT）。不走控制台的代码页——
    `argus summary | clip` 在中文 Windows 上会把 UTF-8 当成 GBK，粘出来是乱码。"""
    import ctypes
    from ctypes import wintypes

    data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16-le") + b"\x00\x00"
    kernel32, user32 = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("user32", use_last_error=True)
    kernel32.GlobalAlloc.argtypes, kernel32.GlobalAlloc.restype = [wintypes.UINT, ctypes.c_size_t], wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes, kernel32.GlobalLock.restype = [wintypes.HGLOBAL], wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes, kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL], [wintypes.HGLOBAL]
    user32.SetClipboardData.argtypes, user32.SetClipboardData.restype = [wintypes.UINT, wintypes.HANDLE], wintypes.HANDLE
    handle = kernel32.GlobalAlloc(0x0002, len(data))          # GMEM_MOVEABLE：系统要求剪贴板用的内存是可移动的
    if not handle:
        return False
    handed_over = False
    try:
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            return False
        ctypes.memmove(pointer, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.OpenClipboard(None):                    # 别的程序正占着剪贴板
            return False
        try:
            user32.EmptyClipboard()
            handed_over = bool(user32.SetClipboardData(13, handle))     # CF_UNICODETEXT；交出去之后这块内存归系统管
        finally:
            user32.CloseClipboard()
        return handed_over
    finally:
        if not handed_over:
            kernel32.GlobalFree(handle)
