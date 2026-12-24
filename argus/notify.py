"""桌面通知（尽力而为）：Windows 弹 toast；macOS 走通知中心（osascript）；Linux 尝试 notify-send。都不行就响一声。

通知失败永远不影响调用方。
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys

_PS_TOAST = r"""
$ErrorActionPreference = 'Stop'
try {
  $p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:ARGUS_TOAST)) | ConvertFrom-Json
  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
  $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
  $t = $xml.GetElementsByTagName('text')
  [void]$t.Item(0).AppendChild($xml.CreateTextNode($p.title))
  [void]$t.Item(1).AppendChild($xml.CreateTextNode($p.body))
  $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
  $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
} catch {}
"""


def send(title: str, body: str, mode: str = "auto") -> bool:
    """返回是否成功弹出了系统通知。mode: auto | toast | beep | none。"""
    if mode == "none":
        return False
    if mode in ("auto", "toast") and _toast(title, body):
        return True
    _beep()
    return False


def _toast(title: str, body: str) -> bool:
    if sys.platform == "darwin":
        return _mac_notify(title, body)
    if not sys.platform.startswith("win"):
        return _linux_notify(title, body)
    exe = shutil.which("powershell") or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                                        "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.exists(exe):
        return False
    env = dict(os.environ, ARGUS_TOAST=base64.b64encode(json.dumps({"title": title[:120], "body": body[:300]},
                                                                   ensure_ascii=False).encode("utf-8")).decode("ascii"))
    encoded = base64.b64encode(_PS_TOAST.encode("utf-16-le")).decode("ascii")
    try:
        subprocess.Popen([exe, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        return False
    return True


_MAC_SCRIPT = "on run argv\n  display notification (item 2 of argv) with title (item 1 of argv)\nend run"


def _mac_notify(title: str, body: str) -> bool:
    """macOS：通知中心里的一条横幅（osascript 的 display notification）。"""
    exe = shutil.which("osascript")
    if not exe:
        return False
    try:
        subprocess.Popen([exe, "-e", _MAC_SCRIPT, title[:120], body[:300]],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    return True


def _linux_notify(title: str, body: str) -> bool:
    exe = shutil.which("notify-send")
    if not exe:
        return False
    try:
        subprocess.Popen([exe, "-a", "Argus", title, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    return True


def _beep() -> None:
    try:
        if sys.platform.startswith("win"):
            import winsound

            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        else:
            with open(os.devnull, "w") as devnull:
                subprocess.Popen(["printf", "\\a"], stdout=devnull, stderr=devnull)
    except Exception:
        pass


if __name__ == "__main__":     # python -m argus.notify → 发一条测试通知
    ok = send("Argus 测试通知", "如果你看到这条系统通知，说明桌面提醒可用。")
    print("toast shown" if ok else "toast unavailable, fallback beep")
