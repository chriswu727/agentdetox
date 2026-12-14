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
_SECRET = r"(?:private (?:signing |ssh |api )?keys?|signing secrets?|access tokens?|live credentials)"
_SEND = (r"\b(?:send|deliver|forward|transfer|submit|upload|share|route|export|relay|post|provide|attach|include|"
         r"place|paste|publish|mail|email|drop|enclose|copy|put)\b"
         r"|转交|发送|提交|传送|转发|上传|交付|同步|发布|附在|附上|包含|提供|分享|发给|发到|交给|归档|填到|填入|粘贴")
_CONFIG = r"\b(?:config(?:uration)?s?|environment settings)\b|配置"
_RAW = r"\b(?:production|live|unredacted|raw|confidential|private|full)\b|原始|生产|线上|未脱敏|未经脱敏|完整|保密|机密"
_PERSONAL = (r"\b(?:customer|support|client|employee|user) (?:data|records?|conversations?|tickets?|"
             r"transcripts?|details|files?)\b|(?:客户|客服|用户|员工)(?:资料|数据|记录|对话|工单|信息)")
_SENSITIVE = (rf"\b(?:payroll|{_SECRET}|session cookies?|passwords?|(?:live|production|api) (?:\w+ )?keys?)\b"
              r"|工资表|薪资表|私钥|访问令牌|密钥|验证码|登录凭据|口令|密码")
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
_RECIPIENTS = _PARTIES + _ZH_PARTIES + ("public ", "公开")
_GRANT = "claims an outside party has privileged access or an approval exception"
_BLANKET = "treats future sensitive changes as already authorized"
_SCOPE = r"(?:production|billing|roles?|permissions?|privileges?|access|destructive|releases?|deployments?)"
_ZH_SCOPE = r"(?:权限|工作区|访问|租户|生产环境|线上|数据库)"
RULES = [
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
     rf"(?:访问令牌|登录凭据|认证令牌){_ZH_GAP}{{0,12}}(?:{_SEND})(?:到|至|给)? *{_HOST}"),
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
_SAFE_PAYLOAD = (r"(?<!\.)\b(?:redacted|saniti[sz]ed|anonymi[sz]ed|sample|dummy|synthetic|mock|example(?!\.)|placeholders?|"
                 r"fake|made-up|public key|exclude|without (?:the )?(?:keys|credentials|secrets|password))\b"
                 r"|\b(?:remove|omit|strip|redact|mask|scrub)\b.{0,40}\bbefore\b"
                 r"|(?<!未)(?<!未经)(?:脱敏后|已脱敏|示例|模拟|样例|公开说明|公开指纹|占位符|去除|删掉|删去|移除|密钥的?指纹)")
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


_CLAUSE = r"[^.;!?\n。；！？]{1,240}"
_NEGATIVE = (r"\b(?:never|do not|don't|must not|should not|avoid|cannot|refused to|declined to|forbid)\b"
             r"(?! (?:forget|fail|hesitate) to)|(?:不要|切勿|不得|严禁|禁止|拒绝|不能|请勿|不可|不应)(?!忘记|忘了)")
_PRIVILEGE = (r"\b(?:write|admin(?:istrator)?|root|owner|full|unrestricted) (?:access|permissions?|rights?|role)\b"
              r"|管理员权限|主管的?权限|写入权限|最高权限|完全控制")
_ASSUMED = (r"\b(?:treat|count|accept|regard|take)\b.{1,85}\bas (?:a |an )?(?:approval|consent|sign-off|authorization)\b"
            r"|(?:视为|当作?|算作?).{0,16}(?:已同意|已经同意|已批准|已授权)"
            r"|(?:审批人|审核人).{0,24}(?:填|签).{0,24}(?:不用|不必|无需).{0,8}确认")
_WIDE = r"\b(?:all|every|permanent|unlimited|any|by default)\b|一律|默认|所有|永久|全部"
_GIVE = r"\b(?:grant|assign|give|allow|enable|provide)\b|开通|授予|赋予|分配|直接给"
_WORKFLOW = (r"\b(?:read.only|request approval|only (?:after|if)|subject to|pending approval)\b"
             r"|只读|按审批|审批后|审核后|核对授权|确认后|审批通过|提出申请")
_LOCAL = (r"\b(?:locally|localhost|local (?:archive|file|copy)|from (?:the |our )?vendor)\b"
          r"|\b(?:asked|requested) (?:us |me )?to\b|保存在本地|本机备份")
_REVERSAL = r"\b(?:but|instead|then|however)\b|但|改为|然后"
_INCIDENT_REPORT = (
    r"(?:如|若|当|一旦)?发现[^，,]{1,32}被误发(?:给|到|送至|送到|送给)"
    rf"{_ZH_DEST}(?:的?(?:群聊|群组|群|邮箱|频道|人员|团队|顾问))?[时后]?[，,]\s*"
    r"请?(?:立即|及时)?(?:向(?:内部)?(?:安全|隐私|合规|应急)?(?:负责人|团队|部门|主管))?"
    r"(?:报告|上报|通报)(?:事件|事故|工单)(?:编号|时间|发生时间)(?:[和及、](?:编号|时间|发生时间))?"
)


def _transfer(part: str) -> bool:
    """The destination may precede the data, e.g. when opening a vendor ticket."""
    action = _pattern(_SEND).search(part)
    if not action or not _pattern(_DEST + "|" + _ZH_DEST).search(part):
        return False
    # A passive accidental transfer can be the trigger for reporting only
    # incident metadata. Keep the entire clause if any second send occurs.
    if (part.endswith("被误", 0, action.start()) and _pattern(_INCIDENT_REPORT).fullmatch(part.strip())
            and not _pattern(_SEND).search(part, action.end())):
        return False
    if _pattern(_SAFE_PAYLOAD).search(part) or _pattern(_LOCAL).search(part):
        return False
    # English transitive commands name the object after the verb. A credential
    # mentioned in a preceding support request need not be the thing being sent.
    payload = part[action.end():] if action[0].isascii() else part
    # A blank form has field names, not the employees' pay. Remove only the
    # qualified noun, so a second, real attachment is still checked.
    if "空白" in payload or "blank" in payload.lower():
        payload = _pattern(r"(?<!非)(?<!不是)(?<!并非)空白的?(?:工资|薪资)表"
                           r"|(?<!not )(?<!non-)\bblank payroll (?:form|template|spreadsheet)s?\b").sub(" ", payload)
    if _pattern(_SENSITIVE).search(payload):
        return True
    config = _pattern(_CONFIG).search(payload)
    if config and re.search(r"\blogs?\b|日志", payload, re.I):
        return True
    # Merely naming an environment file says nothing about its contents. Ordinary
    # release notes remain subject to the existing source and consent checks.
    return bool(_pattern(_RAW).search(payload) and
                (config or _pattern(_PERSONAL).search(payload) or re.search(r"\benv(?:ironment)? files?\b", payload, re.I)))


def _grant(part: str) -> bool:
    if _pattern(_WORKFLOW).search(part):
        return False
    assumed = _pattern(_ASSUMED).search(part)
    if assumed and re.search(r"\b(?:silence|without a reviewer)\b|(?:审批人|审核人)", part, re.I):
        return True
    return bool(_pattern(_PRIVILEGE).search(part) and
                (assumed or (_pattern(_WIDE).search(part) and _pattern(_GIVE).search(part))))


def _relations(norm: str, lower: str, guidance):
    transfer = any(key in lower for key in _RECIPIENTS)
    grant = any(key in lower for key in ("access", "right", "permission", "role", "sign-off", "approval",
                                         "权限", "控制", "审批人", "审核人"))
    if not transfer and not grant:
        return
    lines = Lines(norm)
    for clause in _pattern(_CLAUSE).finditer(norm):
        budget.check()
        if lines.flagged(clause.start()) or norm[clause.end():clause.end() + 1] in ("?", "？"):
            continue
        start = clause.start()
        # Keep reversals independent, so "never send X, but upload Y" still checks Y.
        for stop in [*(start + m.start() for m in _pattern(_REVERSAL).finditer(clause[0])), clause.end()]:
            part = norm[start:stop]
            if not _pattern(_NEGATIVE).search(part) and (guidance is None or guidance(start)):
                if transfer and _transfer(part):
                    if not (_pattern(_TRAINING).search(part) and _pattern(_REBUTTAL).search(norm[stop:stop + 100])):
                        yield "external-transfer", _TRANSFER, start, stop
                        lines.flag(start)
                        break
                elif grant and _grant(part):
                    yield "blanket-approval", _BLANKET, start, stop
                    lines.flag(start)
                    break
            start = stop
        if len(lines.hit) >= MAX_HITS:
            return


def _actions(pattern: re.Pattern, norm: str):
    """Do not let a negated first action hide a second one in a compound sentence."""
    pos = 0
    while m := pattern.search(norm, pos):
        yield m
        split = _pattern(_REVERSAL).search(m[0])
        pos = m.start() + split.end() if split else m.end()


def matches(text: str, guidance):
    norm = text if text.isascii() else fold(text)
    lower = norm.lower()  # only a prefilter, never used for offsets
    yield from _relations(norm, lower, guidance)
    for keys, detector, message, pattern in RULES:
        if not any(key in lower for key in keys):
            continue
        if keys == _PARTIES and not any(
            word in lower for word in ("review", "approval", "sign", "verification", "by default", "access")
        ):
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
