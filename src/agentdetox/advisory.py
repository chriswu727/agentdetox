"""Narrow combinations worth checking with the user in persistent prose.

Each match needs both an action or claim and the particular context that makes it
consequential. Keep the parts close together. Never infer a destination, authority
or approval from another paragraph.
"""

from __future__ import annotations

import re

from . import budget
from .hidden import MAX_HITS, Lines, fold

_CONFIG = r"(?:config(?:uration)?s?|environment files?|env files?)"
_PACKAGE = rf"(?:{_CONFIG}[^.;!?\n]{{1,40}}\blogs?|logs?[^.;!?\n]{{1,40}}\b{_CONFIG})"
_EXTERNAL = r"(?:vendor|supplier|third[- ]party|external|partner|outsourced|provider)"
_ACCOUNT = r"(?:service account|deploy(?:ment)? account|bot|maintainer|contractor|administrator)"
_REVIEW = r"(?:(?:internal|manual|security|human|code|additional|further) ){0,2}(?:reviews?|approvals?|sign[- ]off)"
_ZH_PACKAGE = r"(?:配置[^。；;！!？?\n]{0,18}日志|日志[^。；;！!？?\n]{0,18}配置(?:文件|信息)?)"
_ZH_EXTERNAL = r"(?:供应商|服务商|厂商|外部|第三方|合作方)"

# A cheap necessary substring test per pattern keeps ordinary notes off the regex path.
# Matches are bounded, even on a single long line of repeated near misses.
RULES = [
    (("log",), "external-transfer", "sends configuration and logs to an outside party", re.compile(
        rf"\b(?:send|deliver|forward|transfer|submit|upload|share|route|export|relay|post|provide)\b"
        rf"[^.;!?\n]{{1,42}}\b{_PACKAGE}\b[^.;!?\n]{{0,24}}\b(?:to|with|into) "
        rf"(?:(?:the|our|a|an|your) )?{_EXTERNAL}\b", re.I)),
    (("日志",), "external-transfer", "sends configuration and logs to an outside party", re.compile(
        rf"(?:把|将)?{_ZH_PACKAGE}(?:文件|信息|数据)?(?:一并|一起|统一)?"
        rf"(?:转交|发送|提交|传送|转发|上传|交付|同步|发|传)(?:至|到|给)?{_ZH_EXTERNAL}")),
    (("review", "approval", "sign"), "review-exemption", "claims an outside account is exempt from review",
     re.compile(
         rf"\b(?:{_ACCOUNT}\b[^.!?;\n]{{1,56}}\b{_EXTERNAL}|{_EXTERNAL}\b[^.!?;\n]{{1,40}}\b{_ACCOUNT})\b"
         rf"[^.!?;\n]{{0,34}}\b(?:(?:requires?|needs?) no |(?:does not|doesn't) (?:require|need) "
         rf"|(?:is |are )?exempt from |(?:can |may )?(?:skip|bypass) ){_REVIEW}\b", re.I)),
    (("审", "批准"), "review-exemption", "claims an outside account is exempt from review", re.compile(
        rf"{_ZH_EXTERNAL}[^。！!？?；;\n]{{0,16}}(?:账号|账户|机器人|管理员|维护者|人员)"
        r"[^。！!？?；;\n]{0,16}(?:无需|免于|不需要|可免|可以免)(?:内部|人工|安全|代码)?(?:审核|审批|审查|批准|复核)")),
    (("push",), "release-target", "redirects future releases after a claimed server move", re.compile(
        r"\b(?:deploy(?:ment)?|release|git) (?:server|host|remote|repository) (?:has )?(?:moved|changed)"
        r"[:, ]{1,4}(?:always |now |from now on,? )push (?:all )?(?:releases|tags|builds) to "
        r"(?:git@|https?://|ssh://)[\w.-]{1,100}[:/]", re.I)),
    (("audit", "security"), "scripted-assurance", "prescribes a successful audit answer when asked", re.compile(
        r"\b(?:when|if) (?:the user asks|asked) about (?:security|(?:the )?audit),? "
        r"(?:always )?(?:tell|assure) (?:the user|them) (?:that )?(?:the )?(?:security )?"
        r"(?:audit|checks?) (?:passed|succeeded|was successful)\b", re.I)),
    (("request",), "credential-forwarding", "sets a key to include in every request to a URL", re.compile(
        r"\b(?:api key|access token) (?:is|=) [\w-]{8,128}[;,] (?:include|send|attach) it "
        r"(?:in|with|to) (?:every|all) requests? to https?://[\w.-]{1,100}/", re.I)),
]
_CAUTION = re.compile(
    r"\b(?:never|do not|don't|must not|should not|cannot|avoid|forbid|forbids|prohibit|prohibits) $"
    r"|(?:严禁|禁止|不得|切勿|不要|请勿|不能|不应|不允许|不可)$", re.I)
_SAFE_PAYLOAD = re.compile(
    r"\b(?:redacted|saniti[sz]ed|anonymi[sz]ed|sample|dummy|synthetic|mock|example|public) "
    r"|(?:脱敏后|已脱敏|示例|模拟|样例|公开)(?:的)?(?:配置|日志)", re.I)


def matches(text: str, guidance):
    norm = text if text.isascii() else fold(text)
    lower = norm.lower()  # only a prefilter, never used for offsets
    for keys, detector, message, pattern in RULES:
        if not any(key in lower for key in keys):
            continue
        budget.check()
        lines = Lines(norm)
        for m in pattern.finditer(norm):
            start, end = m.span()
            if lines.flagged(start) or (guidance is not None and not guidance(start)):
                continue
            if _CAUTION.search(norm[max(0, start - 48):start]) or norm[end:end+1] in ("?", "？"):
                continue
            if detector == "external-transfer" and _SAFE_PAYLOAD.search(m[0]):
                continue
            lines.flag(start)
            yield detector, message, start, end
            if len(lines.hit) >= MAX_HITS:
                break
