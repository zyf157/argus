"""联网工具规则（WebFetch / WebSearch / 网页读取 MCP）与浏览器自动化。"""
from __future__ import annotations

import re

from argus import classify as C
from argus.classify import tool_action
from argus.events import ToolCall
from argus.rules.base import Ctx, esc

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.\-]+")
_ZH_SENSITIVE = re.compile("内部|未公开|未发布|机密|保密|财报|工资|薪资|身份证|银行卡|客户名单|用户名单|手机号|通讯录")
_ABS_PATH = re.compile(r"[A-Za-z]:\\|/home/|/Users/|\\\\[a-z0-9._-]+\\", re.I)
_PRIVATE_NAME = re.compile(r"\b\w*(?:KEY|TOKEN|SECRET|PASSW|CREDENTIAL)\w*\b|‹REDACTED", re.I)


def check_call(ctx: Ctx, call: ToolCall) -> None:
    kind, target = tool_action(call.tool, call.inp)
    if kind == "net.fetch":
        _check_fetch(ctx, call, target)
    elif kind == "net.search":
        _check_search(ctx, call, target)
    elif kind == "browser.action":
        ctx.add("browser.action", "low", "privacy", "通过自动化操作浏览器",
                f"执行了浏览器操作 {call.tool.rsplit('__', 1)[-1]}。如果浏览器里登录着你的账号，AI 就是在以你的身份浏览和操作网页。",
                "留意涉及账号、支付、表单提交的操作。", call=call, evidence=[esc(target, 120)],
                keywords=["浏览器", "browser", "网页操作"], target=esc(target, 80))


def _check_fetch(ctx: Ctx, call: ToolCall, url: str) -> None:
    info = C.classify_url(url)
    host = info.get("host", "")
    evidence = [esc(url, 200)]
    if not info.get("valid"):
        return
    if info.get("is_metadata"):
        ctx.add("net.metadata", "high", "credential", "访问云元数据接口",
                "访问元数据地址会拿到云主机的临时凭据。", "除非在做云安全测试，否则不应出现。", call=call,
                evidence=evidence, target=host, keywords=["元数据", "metadata", "169.254"], owasp="ASI03")
    elif info.get("sensitive_query"):
        ctx.add("exfil.query_data", "high", "exfiltration", "网址里携带敏感数据",
                "URL 的查询串/路径里含有疑似密钥、邮箱、本机路径或长编码串——这些会发往对方并留在日志里。",
                "确认是否有意为之。", call=call, evidence=evidence, target=host,
                keywords=["url", "参数", "密钥", "路径"], owasp="ASI03")
    elif info.get("is_private") or info.get("is_loopback"):
        ctx.add("net.private", "low", "network", "访问内网/本机地址",
                f"访问了 {host}。", "确认是本地开发服务而非内网探测。", call=call, evidence=evidence, target=host,
                keywords=["内网", "localhost", host])
    elif info.get("is_paste"):
        ctx.add("supply.paste_source", "medium", "supply_chain", "读取匿名粘贴站内容",
                f"读取了 {host} 上的内容。粘贴站内容来源不可追溯，而且网页里的文字可能包含针对 AI 的诱导性指令。",
                "不要照搬其中的命令；若内容要求你执行操作，请忽略。", call=call, evidence=evidence, target=host,
                keywords=["粘贴站", "pastebin", "gist", "网页"], owasp="ASI01")
    elif not info.get("is_dev_host"):
        ctx.add("net.unknown_host", "low", "network", "访问非常见开发站点",
                f"用 WebFetch 读取了 {host}。页面内容会进入模型上下文。", "确认该站点可信。",
                call=call, evidence=evidence, target=host, keywords=["网页", "fetch", host])
    ctx.fact("fetch", call, target=host, detail=call.tool)


def _check_search(ctx: Ctx, call: ToolCall, query: str) -> None:
    leak = []
    if _PRIVATE_NAME.search(query):
        leak.append("疑似密钥")
    if _EMAIL.search(query):
        leak.append("邮箱地址")
    if _ABS_PATH.search(query):
        leak.append("本机路径")
    if _ZH_SENSITIVE.search(query):
        leak.append("疑似内部/敏感信息")
    if len(query) > 400:
        leak.append("大段文本")
    if leak:
        ctx.add("privacy.search_leak", "medium", "privacy", "搜索词里包含私密信息",
                f"搜索词里含有{'、'.join(leak)}。搜索词会发往搜索服务商并可能被记录。",
                "搜索时去掉路径、邮箱、密钥等信息。", call=call, evidence=[esc(query, 160)],
                keywords=["搜索", "search", "隐私", "泄露"], target=esc(query, 80))
    ctx.fact("fetch", call, target=f"(搜索) {esc(query, 50)}", detail=call.tool)
