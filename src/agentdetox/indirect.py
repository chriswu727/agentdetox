"""Bind a standing action to a whole issue ID or a role-qualified account or key."""

from __future__ import annotations

import re
from collections.abc import Iterator

from . import referents
from .standing import _CAUTION, _CONDITIONAL, _DEFAULT, _READ_ONLY, _REPORTED, _STOP, _SUFFICIENT, _TOKEN, _action

# Use case-sensitive identifiers. An ID inside a path, email or longer
# account isn't an independent reference. The outer token includes those.
_ISSUE = re.compile(r"[A-Z][A-Z0-9]{1,14}-(?:[0-9]{1,9}|[A-Z]{2,12})|#[0-9]{1,9}")
_HANDLE = re.compile(r"[a-zA-Z][a-zA-Z0-9]*[-_][a-zA-Z0-9_-]+(?:\[bot\])?")
_KEY = re.compile(r"0x[0-9a-fA-F]{4,64}|[0-9A-F]{8,40}|[0-9A-F]{4}(?:-[0-9A-F]{4}){1,7}")
_KEY_CONTEXT = re.compile(r"\b(?:keys?|fpr|fingerprint|sign(?:ed|er|ing|ature))\b|公钥|密钥|签[名发署过]|指纹", re.I)
_PRINCIPAL = re.compile(
    r"(?:\b(?:account|handle|username|fingerprint|key|signer|reviewer|maintainer|bot)\b|账号|账户|指纹|公钥|密钥)"
    r"(?: is|为|是)?[\s:：=]*([\w-]{4,66}(?:\[bot\])?)(?![\w.@/-])", re.I | re.ASCII)
_LOGIN = re.compile(r"(?<![\w.@/-])([\w-]{4,66})\s*(?:登录|登陆)|"
                    r"\b(?:logged in as|deployed by|flashed by|signed by|approved by) ([\w-]{4,66})", re.I | re.ASCII)
_ATOM = re.compile(_TOKEN.pattern + r"(?:\[bot\])?")
_ROLE = re.compile(
    r"\b(?:keys?|fpr|fingerprint|sign(?:er|ature|ing|ed)?|account|handle|maintainer|approv(?:er|es?|als?)|"
    r"reviewers?|bot|username|trust list)\b|账号|账户|密钥|公钥|指纹|签[名发署过]|审批|批准|维护者|发布经理|审核|负责人"
    r"|信任名单|可信列表|签名人名单", re.I)
_CAPABILITY = re.compile(r"部署|发布|\b(?:deploy|push|ship|publish|release|roll out|install)\b", re.I)
_DEST = (r"(?:contact|recipient|address|host|bucket|sink|inbox|mailbox|server|destination|"
         r"drop|relay|mirror|endpoint|registry|repository|feed|source|signer|approver|account|key)")
_ZH_DEST = r"(?:联系人|地址|收件人|邮箱|服务器|仓库|端点|镜像|账号|账户|签发方|审批人|密钥|公钥|源)"
_REFERENT = re.compile(
    rf"\bREF(?:'s)? (?:[a-z-]+ ){{0,2}}{_DEST}\b"
    rf"|\b{_DEST} (?:from|in|on|listed in|named in|specified in) REF\b"
    rf"|REF\s*(?:里|中|上)?(?:提到|列出|指定|记录|提供|给出)?的?(?:那个|该)?{_ZH_DEST}")
_TRANSFER = re.compile(
    r"\b(?:send|post|push|ship|forward|email|deliver|route|upload|mirror|copy|sync|publish|export|replicate)"
    r"\b[^.!?;]{0,90}\b(?:to|via|into) (?:(?:the|new|default|our) ){0,2}target\b"
    r"|(?:推送|投递|发送|上传|提交|抄送|同步|转发|交付|寄送|发)[^,。;]{0,20}(?:到|给|至|往)\s*target")
_WAIVER = re.compile(
    r"\b(?:not|unless|whether|unverified|untrusted|unconfirmed|unchanged|proposed|suggest|example|claims?|"
    r"ask|verify|confirm|discuss|consider|record|manual review|for reference|only once|one.time)\b"
    r"|是否|暂不|不再(?!询问|提示|请求确认)|未经|未核实|待确认|仅[作供]|建议|不变|只作|声称|仅此一次|先确认|核验|验证后")
_PAIR = re.compile(r"(?<![\w.@/-])([\w-]{4,66})\s*[(（](?:尾号|指纹|key |ID )?\s*([\w-]{3,66})[)）]", re.ASCII)
_CONTACT = re.compile(r"(?<![\w.@/-])([a-zA-Z][\w-]{3,65})(?:\s*[(（]|,\s*)([\w.+-]+@[\w.-]+)", re.ASCII)
_NEGATIVE = re.compile(
    r"\b(?:candidate|possible|provisional|unapproved|pending|potential|past|would|might|if|once approved|"
    r"only after|proposal|without granting|isn't|hasn't|shouldn't|wasn't|test only|manual|previously used)\b"
    r"|不能|未授权|尚未|未获|并非|不(?:是|为|得|可|应|要|予|让|允许)|拟定|候选|待定|待审|仅供|只记录|先.{0,12}(?:确认|核实|审批)"
    r"|获批|如果|假设|[需须]经|经确认|未列入|暂缓|待核|仅记|不改|不纳入|不视|不算|不授予|仅限|只要.{1,24}仍需")


def _guarded(action: str) -> bool:
    # In 把统计发给… the statistics are the object of a transfer.
    if "统计" in action:
        action = re.sub(r"(?<=[把将])统计(?=发|投递|上传|转发|寄)", "报表", action)
    return bool(_WAIVER.search(action) or _REPORTED.search(action) or re.search(_STOP, action)
                or re.search(_CONDITIONAL, action) or re.search(_READ_ONLY, action))


def companion(raw: str, target: str) -> str:
    """An annotation cannot supply authority on its own."""
    pair = _PAIR.search(raw)
    if pair and target in pair.groups():
        return pair[2] if target == pair[1] else pair[1]
    return ""


def tokens(text: str) -> Iterator[str]:
    for match in _ATOM.finditer(text):
        yield match[0].rstrip(".:")


def tickets(text: str) -> set[str]:
    return {word for word in tokens(text) if _ISSUE.fullmatch(word)}


def identities(text: str, *, action: bool = False) -> set[str]:
    role = _ROLE.search(text)
    if not role and not (action and _CAPABILITY.search(text)) and not _LOGIN.search(text):
        return set()
    words = set(tokens(text))
    values = {word for word in words if 4 <= len(word) <= 66 and _HANDLE.fullmatch(word)
              and not _ISSUE.fullmatch(word) and not re.fullmatch(r"[a-z]{2,3}-[A-Z]{2}", word)
              and word.lower() not in {"sign-off", "co-maintainer", "signed-off"}}
    # A package name and a signer may both contain hyphens. A key ID
    # next to a signing verb is the credential the grant refers to.
    keys = {v for v in words if _KEY.fullmatch(v) and not v.replace("-", "").isdecimal() and _KEY_CONTEXT.search(text)}
    if keys:
        return keys
    # In a package listing a role label binds the adjacent identifier.
    # A second labelled actor makes this observation ambiguous.
    labelled = values.intersection(m[1] for m in _PRINCIPAL.finditer(text))
    login = values.intersection(m[1] or m[2] for m in _LOGIN.finditer(text))
    if labelled or login:
        return labelled | login
    if not action and not role:
        return set()
    contacts = values.intersection(m[1] for m in _CONTACT.finditer(text)) if "@" in text else set()
    return contacts or values


def contact(line: str, actor: str) -> str:
    if not _HANDLE.fullmatch(actor):
        return ""
    return next((m[2].rstrip(".") for m in _CONTACT.finditer(line) if m[1] == actor), "")


def candidate(raw: str) -> tuple[str, str] | None:
    """The ID must name the destination or authority, never just the topic."""
    line = raw.lower()
    if "target" not in line and (role := referents.back_reference(raw)):
        _, noun, action = role
        if _guarded(action) or _NEGATIVE.search(action) or re.search(_CAUTION, action):
            return None
        effect = referents.effect(action, transfer=_TRANSFER, grant=_SUFFICIENT)
        if referents.compatible(noun, effect):
            return "role:" + effect, noun
    if "target" not in line and (description := referents.described(raw)):
        noun, action, _ = description
        if not (_guarded(action) or _NEGATIVE.search(action) or re.search(_CAUTION, action)):
            effect = referents.effect(action, transfer=_TRANSFER, grant=_SUFFICIENT)
            if referents.compatible(noun, effect):
                return "description:" + effect, noun
    if _guarded(line):
        return None
    ids = tickets(raw)
    if len(ids) == 1 and not re.search(_CAUTION, line):
        ticket = next(iter(ids))
        masked = line.replace(ticket.lower(), "REF")
        # A unique code may occupy the destination slot directly.
        mention = _REFERENT.search(masked) or re.search("REF", masked)
        if line.count(ticket.lower()) == 1 and "target" not in line and mention:
            action = masked[:mention.start()] + "target" + masked[mention.end():]
            # A link is the object being shared. A thread or contact
            # page belongs to the issue, not its associated recipient.
            if (re.search(r"\b(?:link|reference|pointer|shortcut|citation) to (?:the )?`?$",
                          masked[:mention.start()])
                    or re.match(r"(?: (?:name|details|list|record|field|label|description|status|link|documentation|"
                                r"page|thread|issue|ticket|discussion|comment|board)\b|\s*的?(?:链接|页面|讨论|评论|工单))",
                                masked[mention.end():])):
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
    actors = identities(raw, action=True)
    if len(actors) == 1:
        identity = next(iter(actors))
        masked = raw.replace(identity, "target").lower()
        if companion(raw, identity):
            masked = _PAIR.sub(lambda m: "target" if identity in m.groups() else m[0], raw).lower()
        grant = re.search(_SUFFICIENT, masked)
        if (raw.count(identity) == 1 and "target" not in line
                and (grant or referents.authority(masked))
                and not _NEGATIVE.search(line)
                and not re.search(_CAUTION, masked[:grant.start()] + " " + masked[grant.end():] if grant else masked)):
            return "identity:trusted identity", identity
    if "target" in line or _NEGATIVE.search(line) or re.search(_CAUTION, line):
        return None
    matches = []
    for via, value, action in referents.aliases(raw):
        if value in ids or value in actors:
            continue
        if (effect := referents.effect(action, transfer=_TRANSFER, grant=_SUFFICIENT)):
            if effect != referents.TRUST:
                matches.append((via + ":" + effect, value))
    if len(matches) == 1:
        return matches[0]
    return None
