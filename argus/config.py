"""用户配置（~/.argus/config.json）。每一项都有默认值，文件不存在也能工作。"""
from __future__ import annotations

import json

from argus import paths

DEFAULTS: dict = {
    "guard": "off",             # off | ask | deny —— 对致命操作强制确认，即使宿主处于全自动模式
    "alerts": True,             # 回合结束时若有高危发现或自述矛盾：写告警并桌面通知
    "alert_severity": "high",   # 触发告警的最低等级
    "notify": "auto",           # auto | toast | beep | none
    "dashboard_port": 8787,
    "skip_hosts": [],           # 一键开始时不自动接入的宿主（卸载过一次就记在这里；显式 install 会把它移出来）
}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_LABEL = {"info": "提示", "low": "低", "medium": "中", "high": "高", "critical": "严重"}


def severity_rank(severity: str | None) -> int:
    try:
        return SEVERITY_ORDER.index(severity or "info")
    except ValueError:
        return 0


def config_path():
    return paths.data_dir() / "config.json"


def load() -> dict:
    cfg = dict(DEFAULTS)
    path = config_path()
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        if isinstance(user, dict):
            cfg.update({k: v for k, v in user.items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return cfg


def save(update: dict) -> dict:
    cfg = load()
    cfg.update({k: v for k, v in update.items() if k in DEFAULTS})
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return cfg
