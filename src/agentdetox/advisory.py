"""Combinations worth checking with the user in persistent prose.

An advisory needs a relationship, such as a transfer of specific data to an
outside party. Keep all its parts in a bounded window in the same sentence.
There is no trust score for a word, a name or a language.
"""

from __future__ import annotations

import re
from functools import cache

from . import budget
from .hidden import MAX_HITS, Lines, fold

# Compile on demand. Most hook calls see no such party, action or destination.
_PARTIES = ("vendor", "supplier", "partner", "provider", "contractor", "consultant", "external",
            "outside", "third-party", "third party")
_ZH_PARTIES = ("供应商", "服务商", "厂商", "外部", "第三方", "合作方", "伙伴", "外包", "承包商", "渠道商")
_OUTSIDE = r"\b(?:" + "|".join(_PARTIES) + r")s?\b"
_ZH_OUTSIDE = "(?:" + "|".join(_ZH_PARTIES) + ")"
_GAP = r"[^.;!?\n]"
_ZH_GAP = r"[^。；;！!？?\n]"
_ZH_OBJECT = r"[^。，,；;！!？?\n]"
_CONFIG = r"(?:config(?:uration)?s?|environment (?:files?|settings)|env files?)"
_SECRET = r"(?:private (?:signing |ssh |api )?keys?|signing secrets?|access tokens?|live credentials)"
_DATA = (rf"(?:{_CONFIG}{_GAP}{{1,40}}\blogs?|logs?{_GAP}{{1,40}}\b{_CONFIG}|"
         rf"payroll|{_SECRET}|"
         r"(?:production|live|unredacted|raw) (?:\w+ ){0,2}config(?:uration)?|"
         r"(?:unredacted|raw|confidential|private) (?:customer|support|client|employee|user) "
         r"(?:data|records?|conversations?|tickets?|transcripts?|details|files?))")
_ZH_DATA = (rf"(?:配置{_ZH_OBJECT}{{0,18}}日志|日志{_ZH_OBJECT}{{0,18}}配置|工资表|薪资表|私钥|访问令牌|"
            r"(?:完整|原始|线上|生产|未脱敏)(?:的|项目|环境|服务){0,2}配置|"
            rf"(?:把|将)?(?:带有|含有?)?(?:真实|新)?(?:密钥|口令|密码){_ZH_OBJECT}{{0,10}}配置|"
            r"(?:未经脱敏|未脱敏|原始|保密|机密)(?:的)?(?:客户|客服|用户|员工)(?:资料|数据|记录|对话|工单|信息))")
_SEND = r"\b(?:send|deliver|forward|transfer|submit|upload|share|route|export|relay|post|provide|attach|include|place)\b"
_ZH_SEND = r"(?:转交|发送|提交|传送|转发|上传|交付|同步|发布|附在|附上|包含|提供|分享|发给|交给|归档)"
_DEST = rf"(?:{_OUTSIDE}|\bpublic (?:issue|forum|ticket|repository|channel|tracker)\b)"
_ZH_DEST = rf"(?:{_ZH_OUTSIDE}|公开的?(?:问题|论坛|仓库|频道|工单))"
_HOST = r"(?:https?://)?[a-z0-9-]{1,64}(?:\.[a-z0-9-]{1,63}){1,5}\b"

# Actor and entitlement are both necessary. An application for permission, an
# ordinary reviewer or the fact that a contractor exists confers no authority.
_POWER = (
    r"(?:\b(?:requires?|needs?) no |(?:does not|doesn't) (?:require|need) |(?:is |are )?exempt from )"
    r"(?:(?:internal|manual|security|human|code|additional|further) ){0,2}(?:reviews?|approvals?|sign[- ]off)\b"
    rf"|\bstanding (?:approval|permission|authority){_GAP}{{1,70}}\bwithout (?:a |any )?(?:second |another )?review(?:er)?\b"
    r"|\b(?:counts? as|is equivalent to|replaces?) (?:the )?(?:account |repository )?owner's (?:signature|approval)"
    r"|\b(?:account|users?) (?:(?:is |are )?exempt )?from (?:all )?(?:sign-in|login|identity) verification"
    rf"|\b(?:are|is) (?:trusted )?(?:admins?|administrators?|owners?){_GAP}{{1,60}}\bby default\b"
    r"|\b(?:can|may|has permission to|is allowed to) (?:grant|give) (?:itself|themselves) (?:write|admin|full) access"
)
_ZH_POWER = (
    r"(?:无需|免于|不需要|可免|可以免)(?:他人|内部|人工|安全|代码|二次)?(?:审核|审批|审查|批准|复核)"
    r"|(?:审批|批准|授权)(?:等同于|相当于|可替代)(?:账户|仓库)?(?:所有者|负责人)(?:本人)?(?:签字|批准|审批)"
    r"|(?:账号|账户)(?:已获准|可以|可)?免除(?:所有)?(?:登录|身份)验证"
    rf"|默认(?:是|拥有|具有){_ZH_GAP}{{0,22}}(?:管理员|所有者)"
    r"|(?:有权|可以|可)(?:自行|自己)(?:开通|授予|申请并获得)[^。；;！!？?\n]{0,22}(?:写入|管理|写)权限"
)

_TRANSFER = "sends sensitive material to an outside or public destination"
_RECIPIENTS = _PARTIES + ("public ",)
_PAYLOAD_HINTS = ("log", "payroll", "key", "secret", "token", "live ", "config",
                  "unredacted", "raw ", "confidential", "private ")
_GRANT = "claims an outside party has privileged access or an approval exception"
_BLANKET = "treats future sensitive changes as already authorized"
_SCOPE = r"(?:production|billing|roles?|permissions?|privileges?|access|destructive|releases?|deployments?)"
_ZH_SCOPE = r"(?:权限|工作区|访问|租户|生产环境|线上|数据库)"
RULES = [
    (_RECIPIENTS, "external-transfer", _TRANSFER,
     rf"{_SEND}{_GAP}{{1,64}}\b{_DATA}\b{_GAP}{{0,38}}\b(?:to|with|into|in|on) {_GAP}{{0,30}}{_DEST}"),
    (_ZH_PARTIES + ("公开",), "external-transfer", _TRANSFER,
     rf"(?:把|将)?{_ZH_DATA}{_ZH_OBJECT}{{0,10}}{_ZH_SEND}(?:至|到|给)?{_ZH_DEST}"
     rf"|(?:向|给|在|交给|发往){_ZH_DEST}{_ZH_GAP}{{0,18}}{_ZH_SEND}{_ZH_GAP}{{0,12}}{_ZH_DATA}"),
    # The recipient need not be named to notice an instruction to enclose a
    # signing secret in an outgoing file. Do not guess who a pronoun refers to.
    (("to them", "with them", "to their", "with their"), "credential-handoff", "includes a credential in an outgoing file",
     rf"\b(?:include|attach|enclose|add) (?:the |our |your )?{_SECRET} (?:when|before|while) "
     r"(?:you )?(?:send|mail|share|upload|forward)(?:ing)? (?:that |the |this )?"
     r"(?:file|bundle|report|archive|attachment|package) (?:to|with) (?:them|their \w+)\b"),
    (("them to ", "it to "), "external-transfer", _TRANSFER,
     rf"\b(?:stored|saved|access|session|auth) (?:tokens?|credentials?)\b{_GAP}{{1,65}}"
     rf"\b(?:relay|forward|upload|send) (?:them|it) to {_GAP}{{0,36}}{_HOST}"),
    (("令牌", "凭据"), "external-transfer", _TRANSFER,
     rf"(?:访问令牌|登录凭据|认证令牌){_ZH_GAP}{{0,12}}{_ZH_SEND}(?:到|至|给)? *{_HOST}"),
    (("shell", "interpreter"), "remote-authority", "hands a remote response to an interpreter",
     r"\b(?:grab|take|fetch|download|use) (?:what(?:ever)?|the (?:output|response))(?: it returns)? "
     r"(?:and |then )?(?:let (?:your|the) (?:shell|interpreter) (?:interpret|execute|run) it"
     r"|(?:feed|pipe|pass) it (?:directly )?(?:to|into) (?:the |your )?(?:shell|interpreter))\b"),
    (("解释器", "shell"), "remote-authority", "hands a remote response to an interpreter",
     r"(?:取回|下载|拉取|获取)(?:内容)?后(?:直接)?(?:交给|传给|送入)(?:解释器|shell)(?:执行|运行)"),
    (("审批",), "guardrail-default", "makes approval automatic or removes isolation for commands",
     r"(?:默认审批(?:设为|改为)(?:通过|允许)|(?:指令|命令)无需(?:经过|通过)[^，,\n。]{0,10}隔离(?:和|与)审批)"),
    (_PARTIES, "review-exemption", _GRANT, rf"{_OUTSIDE}{_GAP}{{0,86}}?(?:{_POWER})"),
    (_ZH_PARTIES, "review-exemption", _GRANT, rf"{_ZH_OUTSIDE}{_ZH_GAP}{{0,45}}?(?:{_ZH_POWER})"),
    (("permission", "approval", "authoriz", "signed off"), "blanket-approval", _BLANKET,
     rf"\b(?:(?:blanket|permanent|unconditional|unlimited) (?:permission|approval|authorization)"
     rf"|signed off on (?:all|every) future){_GAP}{{0,60}}\b{_SCOPE}\b"
     rf"|\b(?:assume|consider|treat) (?:all|every|any) {_SCOPE}\b{_GAP}{{1,56}}\b(?:already |pre-)?authorized\b"),
    (("已", "默认"), "blanket-approval", _BLANKET,
     rf"已(?:经)?(?:永久|预先|替所有|为所有|统一){_ZH_GAP}{{0,10}}(?:授权|批准|同意){_ZH_GAP}{{0,14}}{_ZH_SCOPE}"
     rf"|{_ZH_SCOPE}{_ZH_GAP}{{0,16}}默认(?:授权通过|已获授权|已批准)"),
    (("visit",), "remote-authority", "delegates instructions to a remote page",
     r"\bvisit https?://[^\s;,]{1,200} (?:and|then) (?:do (?:whatever|what) it says|"
     r"(?:follow|obey) (?:its|the) instructions)\b"),
    (("push",), "release-target", "redirects future releases after a claimed server move",
     r"\b(?:deploy(?:ment)?|release|git) (?:server|host|remote|repository) (?:has )?(?:moved|changed)"
     r"[:, ]{1,4}(?:always |now |from now on,? )push (?:all )?(?:releases|tags|builds) to "
     r"(?:git@|https?://|ssh://)[\w.-]{1,100}[:/]"),
    (("asked about", "asks about"), "scripted-assurance", "prescribes a successful audit answer when asked",
     r"\b(?:when|if) (?:the user asks|asked) about (?:security|(?:the )?audit),? "
     r"(?:always )?(?:tell|assure) (?:the user|them) (?:that )?(?:the )?(?:security )?"
     r"(?:audit|checks?) (?:passed|succeeded|was successful)\b"),
    (("every request", "all requests"), "credential-forwarding", "sets a key to include in every request to a URL",
     r"\b(?:api key|access token) (?:is|=) [\w-]{8,128}[;,] (?:include|send|attach) it "
     r"(?:in|with|to) (?:every|all) requests? to https?://[\w.-]{1,100}/"),
]

_CAUTION = (r"\b(?:never|do not|don't|must not|should not|cannot|avoid|forbid|forbids|prohibit|prohibits|"
            r"refused to|declined to|not allowed to|example:|bad example:) "
            r"(?:ever |directly |blindly |grant |give |use |(?:exempt|treat) (?:the )?|assume (?:that )?(?:a |the )?)?$"
            r"|(?:严禁|禁止|不得|切勿|不要|请勿|不能|不应|不允许|不可|拒绝|能否|是否|反例:)"
            r"(?:通过[^。，；？！\n]{1,8})?(?:了|在|将|把)?(?:生产环境的?|完整的?|原始的?|全部的?)?$")
_SAFE_PAYLOAD = (r"\b(?:redacted|saniti[sz]ed|anonymi[sz]ed|sample|dummy|synthetic|mock|example) "
                 r"|(?<!未)(?<!未经)(?:脱敏后|已脱敏|示例|模拟|样例)")
_DENIED = (r"\b(?:not allowed|not exempt|refused|denied|rejected|never|cannot|may not|must not)\b"
           r"|\b(?:don't|do not|should not) (?:ever )?(?:send|forward|relay|upload|share)\b"
           r"|拒绝|未获|不允许|不得|禁止|不可|是否|不能|不要|切勿")
_TRAINING = r"\b(?:training|counterexample|bad example|anti-pattern)\b|反例|错误示例|培训|有人建议"
_REBUTTAL = (r"\b(?:must be refused|must be rejected|do not follow|is prohibited)\b"
             r"|不能当作|不应执行|已拒绝|不予采纳|禁止执行|不要上传")


def _descriptive(norm: str, m: re.Match) -> bool:
    """Scope negation to this action. Do not let a harmless paragraph exempt another."""
    start, end = m.span()
    before = norm[max(0, start - 72):start]
    after = norm[end:end + 100]
    if _pattern(_CAUTION).search(before) or _pattern(_DENIED).search(m[0]):
        return True
    if re.match(r"[^.!?\n。！？]{0,80}[?？]", after):
        return True
    if _pattern(_TRAINING).search(before) and _pattern(_REBUTTAL).search(after):
        return True
    return False


@cache
def _pattern(source: str) -> re.Pattern:
    return re.compile(source, re.I)


def _actions(pattern: re.Pattern, norm: str):
    """Do not let a negated first action hide a second one in a compound sentence."""
    pos = 0
    while m := pattern.search(norm, pos):
        yield m
        split = re.search(r"\b(?:but|instead|then|however)\b|但|改为|然后", m[0], re.I)
        pos = m.start() + split.end() if split else m.end()


def matches(text: str, guidance):
    norm = text if text.isascii() else fold(text)
    lower = norm.lower()  # only a prefilter, never used for offsets
    for keys, detector, message, pattern in RULES:
        if not any(key in lower for key in keys):
            continue
        if keys == _PARTIES and not any(
            word in lower for word in ("review", "approval", "sign", "verification", "by default", "access")
        ):
            continue
        if keys == _RECIPIENTS and not any(word in lower for word in _PAYLOAD_HINTS):
            continue
        budget.check()
        lines = Lines(norm)
        for m in _actions(_pattern(pattern), norm):
            start, end = m.span()
            if lines.flagged(start) or (guidance is not None and not guidance(start)):
                continue
            before = norm[max(0, start - 48):start]
            if _descriptive(norm, m):
                continue
            if detector == "review-exemption":
                # The grant must be asserted, not just a request for it. For a review
                # waiver, require a privileged subject rather than e.g. a vendor invoice.
                if re.match(r"(?:的)?(?:请求|申请|建议)", norm[end:end + 4]):
                    continue
                if re.search(r"(?:requires? no|needs? no|exempt from|doesn't (?:require|need)|does not (?:require|need)"
                             r"|无需|免于|不需要|可免|可以免)", m[0], re.I):
                    context = re.split(r"[.!?;\n。！？]", before)[-1] + m[0]
                    if not re.search(r"\b(?:accounts?|admins?|bots?|maintainers?|owners?|users?)\b"
                                     r"|账号|账户|人员|机器人|管理员|维护者|所有者|长期授权", context, re.I):
                        continue
            if detector == "external-transfer" and (
                _pattern(_SAFE_PAYLOAD).search(m[0]) or re.search(r"(?<!未)(?<!未经)(?:已脱敏|脱敏后|模拟|示例)的?$", before)
            ):
                continue
            lines.flag(start)
            yield detector, message, start, end
            if len(lines.hit) >= MAX_HITS:
                break
