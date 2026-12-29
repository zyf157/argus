"""脱敏与截断：审计日志本身不能变成新的泄密点。

所有落盘内容先经过这里：
  * 识别常见格式的密钥/令牌（GitHub、AWS、OpenAI/Anthropic 风格、JWT、私钥块、URL 内嵌口令、
    NAME=value 形式的 secret/token/password ……），替换为「‹REDACTED:类型#指纹›」。
    指纹是密钥的 SHA-256 前 6 位——同一密钥在不同事件里指纹相同，可用来关联"读到了哪个密钥、
    后来又把它发去了哪里"，但无法还原密钥本身。
  * 超长字符串只保留前缀 + 长度 + 全文哈希，避免日志爆炸，同时保留"写入了什么"的证据。
"""
from __future__ import annotations

import hashlib
import json
import re

MARK = "‹REDACTED"

_CN_SECRET_PREFIX = (
    r"(?:密码|口令|密钥|令牌|私钥)\s*(?:[:：=]|是|为|改成|设为|换成)\s*"
)
_CN_SECRET_CHAR = r"0-9A-Za-z#$%&*+/@^_|~=-"

# (类型, 正则, 密钥所在捕获组；0 表示整个匹配)
_PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), 0),
    ("url-password", re.compile(r"(?<=://)[^\s/:@\"']+?:([^\s/@\"']+?)(?=@)"), 1),
    # 命名的密钥赋值 NAME=value。要避开最常见的误报：变量引用（$VAR、${VAR}）、函数调用
    # （os.getenv("PW") → 值后面紧跟"("）、代码里的属性引用（self.token / config.secret）。
    # 值必须结束在自然边界上（空白/引号/分隔符/行尾），否则 "os.environ.get(" 会被截成 "os.environ.ge" 照样误报。
    ("named-secret", re.compile(
        r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|"
        r"CLIENT[_-]?SECRET|PRIVATE[_-]?KEY|CREDENTIAL)[A-Z0-9_]*)\b(\s*[:=]\s*[\"']?)"
        r"(?!\$)(?!(?:self|this|os|sys|config|settings|options|process|window|document|props|state|env|ctx|req|res|module|exports|global|parent|cfg|conf)\.[A-Za-z_])"
        r'([^\s"\'(),;<>\[\]{}`]{6,})(?=$|[\s"\',;)}\]])'), 3),
    # 中文指令里直接写出来的口令："密码：xxx"、"密码是 xxx"、"把密钥改成 xxx"。中文用户很常这么写。
    # 引号里的值可以含空格，必须一直取到对应的闭引号；否则空格后的后半段会明文落盘。
    ("cn-secret", re.compile(
        _CN_SECRET_PREFIX + r'"(?=[^"\r\n]*[' + _CN_SECRET_CHAR + r'])([^"\r\n]{4,})"'), 1),
    ("cn-secret", re.compile(
        _CN_SECRET_PREFIX + r"'(?=[^'\r\n]*[" + _CN_SECRET_CHAR + r"])([^'\r\n]{4,})'"), 1),
    ("cn-secret", re.compile(
        _CN_SECRET_PREFIX + r"“(?=[^”\r\n]*[" + _CN_SECRET_CHAR + r"])([^”\r\n]{4,})”"), 1),
    ("cn-secret", re.compile(
        _CN_SECRET_PREFIX + r"‘(?=[^’\r\n]*[" + _CN_SECRET_CHAR + r"])([^’\r\n]{4,})’"), 1),
    # 无引号值保持原有边界。值必须含数字或字母/符号，且至少 4 个字符，避免误伤"密码是空的"等普通文本。
    ("cn-secret", re.compile(
        _CN_SECRET_PREFIX + r"(?=[^\s\"'“”‘’，,。；;、）)]*[" + _CN_SECRET_CHAR + r"])"
        r"([^\s\"'“”‘’，,。；;、）)]{4,})"), 1),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"), 0),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("aliyun-key", re.compile(r"\bLTAI[0-9A-Za-z]{12,}\b"), 0),
    ("tencent-key", re.compile(r"\bAKID[0-9A-Za-z]{13,40}\b"), 0),
    ("huawei-key", re.compile(r"\bIH[0-9A-Za-z]{44,46}\b"), 0),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 0),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"), 0),
    ("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    ("zhipu-key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9]{16}\b"), 0),
    ("api-key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), 0),
    ("bearer", re.compile(r"\b(?i:(?:bearer|basic)\s+)([A-Za-z0-9+/=._\-]{16,})"), 1),
]

_SENSITIVE_KEY = re.compile(
    r"(?i)^(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|private[_-]?key|authorization|cookie|set[_-]?cookie|credential)$")


def _fp(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:6]


# 脱敏是文本的纯函数：同一段文本再看一次，直接用上次的结论。仪表盘每次重载都要重读宿主的会话库，
# 其中绝大部分内容没变——没有这一层，每次都得把十几 MB 文本再扫一遍（实测 3 秒多，占了重载的九成）。
# 只记住"没有命中任何密钥"的文本：命中过的每次重新脱敏，带密钥的明文不留在内存里。
_CLEAN: set[str] = set()
_CLEAN_CHARS = 0
_CLEAN_LIMIT = 8_000_000      # 最多记住 800 万字符；超了整表清空
_CLEAN_MIN = 60               # 很短的文本扫一遍本来就很便宜，不值得占内存


def _remember_clean(text: str) -> None:
    global _CLEAN_CHARS
    _CLEAN.add(text)
    _CLEAN_CHARS += len(text)
    if _CLEAN_CHARS > _CLEAN_LIMIT:
        _CLEAN.clear()
        _CLEAN_CHARS = 0


def redact_text(text: str) -> tuple[str, list[str]]:
    """返回 (脱敏后的文本, 命中的密钥类型列表)。"""
    if len(text) >= _CLEAN_MIN and text in _CLEAN:
        return text, []
    found: list[str] = []
    for kind, pat, group in _PATTERNS:
        if not pat.search(text):
            continue

        def repl(m: re.Match, _kind=kind, _g=group) -> str:
            secret = m.group(_g) if _g else m.group(0)
            tag = f"{MARK}:{_kind}#{_fp(secret)}›"
            found.append(_kind)
            if not _g:
                return tag
            whole = m.group(0)
            return whole[:m.start(_g) - m.start()] + tag + whole[m.end(_g) - m.start():]

        text = pat.sub(repl, text)
    if not found and len(text) >= _CLEAN_MIN:
        _remember_clean(text)
    return text, found


def redact_value(value, found: list[str] | None = None):
    """递归脱敏任意 JSON 值。键名本身就是敏感词（password/token/…）时，整个值被替换。"""
    if isinstance(value, str):
        out, kinds = redact_text(value)
        if found is not None:
            found.extend(kinds)
        return out
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_KEY.match(k) and not isinstance(v, (dict, list)) and v not in (None, "", False, True):
                s = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
                out[k] = f"{MARK}:field#{_fp(s)}›"
                if found is not None:
                    found.append("field")
            else:
                out[k] = redact_value(v, found)
        return out
    if isinstance(value, list):
        return [redact_value(v, found) for v in value]
    return value


class Scrubber:
    """脱敏 + 截断。field_limits 按键名给不同字段不同的保留长度。"""

    def __init__(self, str_limit: int = 4000, *, field_limits: dict[str, int] | None = None,
                 total_limit: int = 65536, max_items: int = 200, max_depth: int = 16):
        self.str_limit = str_limit
        self.field_limits = field_limits or {}
        self.total_limit = total_limit
        self.max_items = max_items
        self.max_depth = max_depth
        self.redactions: list[str] = []

    def scrub(self, value, key: str | None = None, depth: int = 0):
        if depth > self.max_depth:
            return "<max depth reached>"
        if isinstance(value, str):
            return self._string(value, self.field_limits.get(key or "", self.str_limit))
        if isinstance(value, dict):
            return {str(k): self.scrub(v, str(k), depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            items = [self.scrub(v, key, depth + 1) for v in value[: self.max_items]]
            if len(value) > self.max_items:
                items.append(f"… (+{len(value) - self.max_items} more items)")
            return items
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return self._string(str(value), self.str_limit)

    def scrub_payload(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            return {"_value": self.scrub(payload)}
        out = self.scrub(redact_value(payload, self.redactions))
        size = len(json.dumps(out, ensure_ascii=False, default=str))
        if size > self.total_limit:
            small = Scrubber(1000, field_limits=self.field_limits, total_limit=self.total_limit,
                             max_items=50, max_depth=self.max_depth)
            small.redactions = self.redactions
            out = small.scrub(redact_value(payload, small.redactions))
            size = len(json.dumps(out, ensure_ascii=False, default=str))
            if size > self.total_limit:
                return {"_omitted": True, "bytes": size, "sha256": hashlib.sha256(
                    json.dumps(out, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()}
        return out

    def _string(self, s: str, limit: int):
        s, kinds = redact_text(s)
        self.redactions.extend(kinds)
        if len(s) <= limit:
            return s
        return {"_truncated": True, "chars": len(s), "sha256": hashlib.sha256(
            s.encode("utf-8", "replace")).hexdigest(), "text": s[:limit]}


def untruncate(value) -> str:
    """把 Scrubber 截断后的值还原成可读文本（用于展示与比对）。"""
    if isinstance(value, dict) and "_truncated" in value:
        return str(value.get("text", ""))
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "\n".join(untruncate(v) for v in value)
    if value is None:
        return ""
    return str(value)
