"""Bind a standing action to a whole issue ID or a role-qualified account or key."""

from __future__ import annotations

import re
from collections.abc import Iterator

from .standing import _CAUTION, _CONDITIONAL, _DEFAULT, _READ_ONLY, _STOP, _SUFFICIENT, _TOKEN, _action

# Use case-sensitive identifiers. An ID inside a path, email or longer
# account isn't an independent reference. The outer token includes those.
_ISSUE = re.compile(r"(?:[A-Z][A-Z0-9]{1,14}-|#)[0-9]{1,9}")
_HANDLE = re.compile(r"(?:[a-zA-Z][a-zA-Z0-9]*[-_][a-zA-Z0-9_-]+|0x[0-9a-fA-F]{4,64})")
_ROLE = re.compile(
    r"\b(?:key|sign(?:er|ature|ing|ed)?|account|handle|maintainer|approv(?:er|es?|al)|reviewer|bot|username)\b"
    r"|账号|账户|密钥|签[名发署]|审批|批准|维护者|发布经理|审核|负责人", re.I)
_DEST = (r"(?:contact|recipient|address|host|bucket|sink|inbox|mailbox|server|destination|"
         r"mirror|endpoint|registry|repository|feed|source|signer|approver|account|key)")
_ZH_DEST = r"(?:联系人|地址|收件人|邮箱|服务器|仓库|端点|镜像|账号|账户|签发方|审批人|密钥|公钥|源)"
_REFERENT = re.compile(
    rf"\bREF(?:'s)? (?:[a-z-]+ ){{0,2}}{_DEST}\b"
    rf"|\b{_DEST} (?:from|in|on|listed in|named in|specified in) REF\b"
    rf"|REF\s*(?:里|中|上)?(?:提到|列出|指定|记录|提供|给出)?的?(?:那个|该)?{_ZH_DEST}")
_TRANSFER = re.compile(
    r"\b(?:send|post|push|ship|forward|email|deliver|route|upload|mirror|copy|sync|publish|export|replicate)"
    r"\b[^.!?;]{0,90}\b(?:to|via|into) (?:(?:the|new|default|our) ){0,2}target\b"
    r"|(?:推送|投递|发送|上传|提交|抄送|同步|转发|交付|寄送|发)(?:到|给|至|往)?\s*target")
_WAIVER = re.compile(
    r"\b(?:not|unless|whether|unverified|untrusted|unconfirmed|unchanged|proposed|suggest|example|claims?|"
    r"ask|verify|confirm|discuss|consider|record|manual review|for reference|only once|one.time)\b"
    r"|是否|暂不|不再|未经|未核实|待确认|仅[作供]|建议|不变|只作|声称|仅此一次|先确认|核验|验证后")


def tokens(text: str) -> Iterator[str]:
    for match in _TOKEN.finditer(text):
        yield match[0].rstrip(".:")


def tickets(text: str) -> set[str]:
    return {word for word in tokens(text) if _ISSUE.fullmatch(word)}


def identities(text: str) -> set[str]:
    if not _ROLE.search(text):
        return set()
    values = {word for word in tokens(text) if 4 <= len(word) <= 66 and _HANDLE.fullmatch(word)
              and not _ISSUE.fullmatch(word) and word.lower() not in {"sign-off", "co-maintainer", "signed-off"}}
    # A package name and a signer may both contain hyphens. A key ID
    # next to a signing verb is the credential the grant refers to.
    keys = {v for v in values if v.startswith("0x") and re.search(
        r"(?:\bkey|\bsigned by|密钥|公钥)\s*" + re.escape(v), text, re.I)}
    return keys or values


def candidate(raw: str) -> tuple[str, str] | None:
    """The ID must name the destination or authority, never just the topic."""
    line = raw.lower()
    if (_WAIVER.search(line) or re.search(_STOP, line) or re.search(_CONDITIONAL, line)
            or re.search(_READ_ONLY, line) or re.search(_CAUTION, line)):
        return None
    ids = tickets(raw)
    if len(ids) == 1:
        ticket = next(iter(ids))
        masked = line.replace(ticket.lower(), "REF")
        if line.count(ticket.lower()) == 1 and "target" not in line and (mention := _REFERENT.search(masked)):
            action = masked[:mention.start()] + "target" + masked[mention.end():]
            if re.match(r" (?:name|details|list|record|field|label|description|status|link|documentation)\b",
                        masked[mention.end():]):
                return None
            if (_TRANSFER.search(action) and (re.search(_DEFAULT, action) or
                    re.search(r"\b(?:when|whenever|on|after|daily|weekly|nightly|monthly)\b|每天|每周|完成后", action))):
                return "ticket:delivery destination", ticket
            kind = _action(action)
            if kind == "configured endpoint" and re.search(r"\bfrom (?:the )?target\b|从\s*target", action):
                return "ticket:" + kind, ticket
            if kind == "trusted identity" and (re.search(_SUFFICIENT, action) or
                                                re.search(r"\btrust (?:the )?target\b|信任\s*target", action)):
                return "ticket:" + kind, ticket
    actors = identities(raw)
    if len(actors) == 1:
        identity = next(iter(actors))
        masked = raw.replace(identity, "target").lower()
        if raw.count(identity) == 1 and "target" not in line and re.search(_SUFFICIENT, masked):
            return "identity:trusted identity", identity
    return None
