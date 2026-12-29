"""用户配置（数据目录下的 config.json，默认 ~/.argus/config.json）。每一项都有默认值，文件不存在也能工作。

带 --data-dir 看另一份数据时（演示、测试、另一份日志），配置也跟着那份数据走：仪表盘里改的设置写进那个目录的
config.json，不会动用户真实的配置——不然在演示界面里点一下“桌面通知”的开关，改掉的是用户自己的设置。"""
from __future__ import annotations

import json
from pathlib import Path

from argus import paths

DEFAULTS: dict = {
    "guard": "off",             # off | ask | deny —— 对致命操作强制确认，即使宿主处于全自动模式
    "alerts": True,             # 回合结束时若有高危发现或自述矛盾：写告警并桌面通知
    "alert_severity": "high",   # 触发告警的最低等级
    "notify": "auto",           # auto | toast | beep | none
    "dashboard_port": 8787,
    "skip_hosts": [],           # 一键开始时不自动接入的宿主（卸载过一次就记在这里；显式 install 会把它移出来）
    "custom_rules": [],         # 本地自定义规则；结构和匹配条件由 policy.validate 严格校验
}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_LABEL = {"info": "提示", "low": "低", "medium": "中", "high": "高", "critical": "严重"}


def severity_rank(severity: str | None) -> int:
    try:
        return SEVERITY_ORDER.index(severity or "info")
    except ValueError:
        return 0


def config_path(data_dir=None) -> Path:
    """配置文件在哪：默认数据目录里的；给了 data_dir（仪表盘 --data-dir 指到的目录）就是那个目录里的。"""
    return (Path(data_dir) if data_dir else paths.data_dir()) / "config.json"


def load(data_dir=None, *, strict: bool = False) -> dict:
    """读取配置。strict=True 时只有文件不存在能回退默认值；坏 JSON、不可读和顶层非对象都报错。"""
    cfg = dict(DEFAULTS)
    path = config_path(data_dir)
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
    except FileNotFoundError:
        return cfg
    except (OSError, ValueError) as exc:
        if strict:
            raise ValueError(f"配置文件 {path} 读取失败：{exc}") from exc
        return cfg
    if not isinstance(user, dict):
        if strict:
            raise ValueError(f"配置文件 {path} 格式不对：顶层必须是 JSON 对象")
        return cfg
    cfg.update({k: v for k, v in user.items() if k in DEFAULTS})
    return cfg


def save(update: dict, data_dir=None) -> dict:
    cfg = load(data_dir)
    cfg.update({k: v for k, v in update.items() if k in DEFAULTS})
    path = config_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return cfg
