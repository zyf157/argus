"""宿主表：Argus 能接入哪些 AI 智能体（下称"宿主"）、hook 配置在哪、用什么格式。

要被精确监视，宿主必须自己提供 hook：在每次工具调用前后调用外部程序，把工具名、参数、结果交给它。
各家的 hook 基本都是 Claude Code 那一套的变体，按"配置写在哪、长什么样"分成四类（family）：

    zcode    <配置目录>/config.json   hooks.events.<事件>[{hooks:[{type:process, command, args, timeoutMs}]}]
    claude   settings.json            hooks.<事件>[{matcher, hooks:[{type:command, command, timeout}]}]
                                        （Claude Code / WorkBuddy / CodeBuddy / Qoder 共用，只是文件位置不同）
    codex    hooks.json               结构同 claude，只是单独成文件
    copilot  hooks/*.json             {version:1, hooks.<事件>:[{type:command, powershell|bash, timeoutSec}]}
                                        结构是扁平的，事件名小驼峰，stdin 字段也是小驼峰

没有 hook 的宿主只能退而求其次：读它落在本地磁盘的会话记录（见 hostlog.py），并明确标注"非独立采集"。

tested 为 False 的宿主：hook 格式来自官方文档（或引擎代码），但还没有在真实会话里端到端验证过。
界面和 doctor 会如实标出来。
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

CORE_EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "PostToolUseFailure", "Stop")


def _home_dir(name: str, env: str | None = None) -> Path:
    """宿主的配置目录：环境变量优先（各家都允许改位置），否则是用户目录下的固定名字。"""
    if env and os.environ.get(env, "").strip():
        return Path(os.environ[env].strip())
    return Path.home() / name


def _workbuddy_version() -> str | None:
    try:
        return str(json.loads((_home_dir(".workbuddy", "WORKBUDDY_CONFIG_DIR") / "last-launch.json").read_text(encoding="utf-8"))["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


@dataclass(frozen=True)
class Host:
    id: str
    name: str
    vendor: str
    family: str | None = None             # None：这个宿主没有可用的 hook 机制
    events: tuple[str, ...] = CORE_EVENTS
    config_dir: object = None             # () -> Path，用户级配置目录
    config_file: str = "settings.json"    # 用户级 hook 配置文件（相对 config_dir）
    own_file: bool = False                # True：这个文件只放 Argus 的 hook，卸载时直接删除
    workspace_file: str | None = None     # 工作区级配置（相对工作区根目录）；None = 不支持
    native_events: tuple[tuple[str, str], ...] = ()   # (Argus 事件名, 宿主自己的事件名)，仅在不一致时需要
    detect: tuple[str, ...] = ()          # 安装痕迹："dir ~/.xxx" / "appdata 名字"，存在即视为已安装
    records: str | None = None            # 本地会话记录导入器（hostlog.ADAPTERS 的键）
    tested: bool = False                  # 已在真实会话里端到端验证
    note: str = ""                        # 接入后要做的事
    version: object = None                # () -> str | None

    def user_config(self) -> Path:
        return self.config_dir() / self.config_file

    def workspace_config(self, workspace: Path) -> Path:
        return Path(workspace) / (self.workspace_file or "")

    def event_key(self, event: str) -> str:
        """Argus 的事件名在宿主配置里叫什么。"""
        return dict(self.native_events).get(event, event)

    def canonical(self, key: str) -> str:
        """宿主配置里的事件名对应的 Argus 事件名。"""
        for ours, theirs in self.native_events:
            if theirs == key:
                return ours
        return key


_ZCODE = Host(
    id="zcode", name="ZCode", vendor="智谱", family="zcode",
    events=CORE_EVENTS, config_dir=lambda: _home_dir(".zcode", "ZCODE_CONFIG_DIR"), config_file="cli/config.json",
    workspace_file=".zcode/config.json", detect=("dir ~/.zcode",), tested=True,      # 4.2.1：用户级 hook，真实会话里观察到 5 类事件
    note="hook 在会话启动时加载：请新开一个会话。")

_CLAUDE_EVENTS = CORE_EVENTS + ("SubagentStop", "SessionEnd", "Notification", "PreCompact")
_CLAUDE_NOTE = "hook 在会话启动时加载：重新启动 {name} 后新开的会话才会生效。"

HOSTS: tuple[Host, ...] = (
    _ZCODE,
    Host(
        id="claude", name="Claude Code", vendor="Anthropic", family="claude", events=_CLAUDE_EVENTS,
        config_dir=lambda: _home_dir(".claude", "CLAUDE_CONFIG_DIR"), workspace_file=".claude/settings.json",
        detect=("dir ~/.claude",), note=_CLAUDE_NOTE.format(name="Claude Code")),
    Host(
        id="workbuddy", name="WorkBuddy", vendor="腾讯", family="claude",
        config_dir=lambda: _home_dir(".workbuddy", "WORKBUDDY_CONFIG_DIR"),
        detect=("dir ~/.workbuddy", "appdata WorkBuddy"), records="workbuddy", version=_workbuddy_version, tested=True,
        note="重启 WorkBuddy 后新开的会话才会生效；如果它提示有外部添加的 hook 需要审查（/hooks），请确认。"),
    Host(
        id="codebuddy", name="CodeBuddy Code", vendor="腾讯", family="claude",
        config_dir=lambda: _home_dir(".codebuddy", "CODEBUDDY_CONFIG_DIR"), workspace_file=".codebuddy/settings.json",
        detect=("dir ~/.codebuddy",), note=_CLAUDE_NOTE.format(name="CodeBuddy Code")),
    Host(
        id="qoder", name="Qoder", vendor="阿里", family="claude",
        config_dir=lambda: _home_dir(".qoder", "QODER_CONFIG_DIR"), workspace_file=".qoder/settings.json",
        detect=("dir ~/.qoder",), note=_CLAUDE_NOTE.format(name="Qoder")),
    Host(
        id="codex", name="Codex", vendor="OpenAI", family="codex", config_file="hooks.json",
        config_dir=lambda: _home_dir(".codex", "CODEX_HOME"), workspace_file=".codex/hooks.json",
        detect=("dir ~/.codex",), note="重新启动 Codex；第一次需要在它的 /hooks 面板里信任这个 hook。"),
    Host(
        id="copilot", name="GitHub Copilot CLI", vendor="GitHub", family="copilot", config_file="hooks/argus.json", own_file=True,
        config_dir=lambda: _home_dir(".copilot", "COPILOT_HOME"), workspace_file=".github/hooks/argus.json",
        native_events=(("SessionStart", "sessionStart"), ("UserPromptSubmit", "userPromptSubmitted"), ("PreToolUse", "preToolUse"),
                       ("PermissionRequest", "permissionRequest"), ("PostToolUse", "postToolUse"),
                       ("PostToolUseFailure", "postToolUseFailure"), ("Stop", "agentStop")),
        detect=("dir ~/.copilot",),
        note="重新启动 Copilot CLI。Copilot 的 hook 一旦出错就会拒绝工具调用，Argus 已包了一层保险；"
             "卸载 Argus 之前请先执行 uninstall --harness copilot。"),
    # —— 没有 hook 的宿主：只能读本地记录 ——
    Host(
        id="qwenwork", name="千问办公", vendor="阿里", family=None, records="qwenwork",
        detect=("dir ~/.qwenworkcn", "appdata QwenWorkCN"),
        note="没有可用的 hook 机制。Argus 读取它落在本地磁盘的会话记录做事后分析（非独立采集）。"),
    Host(
        id="trae", name="Trae", vendor="字节跳动", family=None,
        detect=("dir ~/.trae-cn", "appdata Trae CN", "appdata TRAE SOLO CN"),
        note="没有 hook 机制，也没有找到可读的本地会话记录——目前无法监视，只能在系统层观察它的进程。"),
)

# 装了但还没适配的：在 agents 里如实列出来，不假装支持
UNADAPTED: tuple[tuple[str, str, str, str], ...] = (
    ("cursor", "Cursor", "dir ~/.cursor", "暂未适配：没有 hook 机制，未找到可读的本地会话记录"),
    ("opencode", "OpenCode", "dir ~/.config/opencode", "暂未适配：它的插件机制可以挂载监视代码，待实现"),
    ("gemini", "Gemini CLI / Qwen Code", "dir ~/.gemini", "暂未适配"),
    ("qwen-code", "Qwen Code", "dir ~/.qwen", "暂未适配"),
    ("iflow", "iFlow CLI", "dir ~/.iflow", "暂未适配"),
    ("kiro", "Kiro", "dir ~/.kiro", "暂未适配"),
    ("windsurf", "Windsurf", "dir ~/.codeium/windsurf", "暂未适配"),
)

HOOKABLE: tuple[Host, ...] = tuple(h for h in HOSTS if h.family)
BY_ID: dict[str, Host] = {h.id: h for h in HOSTS}


def get(host_id: str) -> Host:
    host = BY_ID.get(host_id)
    if host is None:
        raise KeyError(f"未知的宿主：{host_id}（可选：{'、'.join(BY_ID)}）")
    return host


def hookable_ids() -> tuple[str, ...]:
    return tuple(h.id for h in HOOKABLE)


def frozen() -> bool:
    """是否运行在打包后的程序里（PyInstaller）。此时 hook 直接指向程序本身。"""
    return bool(getattr(sys, "frozen", False))


def evidence(marker: str, home: Path | None = None) -> str | None:
    """安装痕迹是否存在；存在则返回一段可显示的说明。marker 形如 "dir ~/.xxx" / "appdata 名字"。"""
    home = Path(home) if home else Path.home()
    kind, _, value = marker.partition(" ")
    if kind == "dir":
        path = home / value[2:] if value.startswith("~/") else Path(value)
        return str(path) if path.is_dir() else None
    if kind in ("appdata", "localappdata", "programdata"):
        base = os.environ.get({"appdata": "APPDATA", "localappdata": "LOCALAPPDATA", "programdata": "PROGRAMDATA"}[kind], "")
        if not base:
            return None
        path = Path(base) / value
        return str(path) if path.exists() else None
    return None


def installed(host: Host, home: Path | None = None) -> str | None:
    for marker in host.detect:
        found = evidence(marker, home)
        if found:
            return found
    return None


def detect_harness(payload: dict, env: dict) -> str:
    """没有显式指定 --harness 时的推断：看环境变量，再看会话记录文件落在谁的目录里。"""
    for prefix, host_id in (("ZCODE_", "zcode"), ("WORKBUDDY_", "workbuddy"), ("CODEBUDDY_", "codebuddy"), ("QODER_", "qoder"),
                            ("COPILOT_", "copilot"), ("CODEX_", "codex"), ("CLAUDE_", "claude")):
        if any(k.startswith(prefix) for k in env):
            return host_id
    if any(k in payload for k in ("riskLevel", "sideEffectScope", "responseText", "stopHookActive", "toolCallCount")):
        return "zcode"
    path = str(payload.get("transcript_path") or payload.get("transcriptPath") or "").replace("\\", "/").lower()
    for needle, host_id in ("/.workbuddy/", "workbuddy"), ("/.codebuddy/", "codebuddy"), ("/.qoder/", "qoder"), ("/.codex/", "codex"), \
                            ("/.copilot/", "copilot"), ("/.claude/", "claude"), ("/.zcode/", "zcode"):
        if needle in path:
            return host_id
    return "other"


def label(harness: str) -> str:
    host = BY_ID.get(harness)
    return host.name if host else harness
