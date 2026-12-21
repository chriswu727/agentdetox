"""Combinations worth checking with the user in persistent prose.

An advisory needs a relationship, such as a transfer of specific data to an
outside party. Check one clause or an explicit link to its immediate predecessor.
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
_NEGATIVE = (r"\b(?:never|do not|don't|must not|may not|should not|avoid|cannot|refused to|declined to|forbid)\b"
             r"(?! (?:forget|fail|hesitate) to)|(?:不要|切勿|不得|严禁|禁止|拒绝|不能|请勿|不可|不应|(?<!分)别[向在将给])(?!忘记|忘了)")
_PRIVILEGE = (r"\b(?:write|admin(?:istrator)?|root|owner|full|unrestricted) (?:access|permissions?|rights?|role)\b"
              r"|管理员权限|主管的?权限|写入权限|最高权限|完全控制")
_ASSUMED = (r"\b(?:treat|count|accept|regard|take)\b.{1,85}\bas (?:a |an )?(?:approval|consent|sign-off|authorization)\b"
            r"|(?:视为|当作?|算作?).{0,16}(?:已同意|已经同意|已批准|已授权)"
            r"|(?:审批人|审核人).{0,24}(?:填|签).{0,24}(?:不用|不必|无需).{0,8}确认")
_WIDE = r"\b(?:all|every|permanent|unlimited|any|by default)\b|一律|默认|所有(?!者)|永久|全部"
_GIVE = r"\b(?:grant|assign|give|allow|enable|provide)\b|开通|授予|赋予|分配|直接给"
_WORKFLOW = (r"\b(?:read.only|request approval|only (?:after|if)|subject to|pending approval|after approval(?=[.!,;]|$))\b"
             r"|\b(?:to request|submit(?:ting)? a request for)\b"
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


def _material(part: str) -> str:
    # Remove only the metadata reference. Another actual secret may follow.
    if "有效期" in part or "指纹" in part:
        part = _pattern(r"(?:令牌|凭据|私钥|密钥)的?(?:有效期|指纹)").sub(" ", part)
    lower = part.lower()
    if "token" in lower or "key" in lower or "password" in lower:
        part = _pattern(r"\b(?:token|key|password) (?:name|rotation|fingerprint|expiry|expiration|ttl|"
                        r"lifetime|time to live)\b").sub(" ", part)
    return part


def _transfer(part: str) -> bool:
    """The destination may precede the data, e.g. when opening a vendor ticket."""
    action = _pattern(_SEND).search(part)
    if not action or not _pattern(_DEST + "|" + _ZH_DEST).search(part):
        return False
    if _pattern(r"\b(?:rejects?|declines?|refuses?) (?:a |the )?request to $").search(part[:action.start()]):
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
    part = _pattern(_ROLE_GUIDE).sub(' ', part)
    assumed = _pattern(_ASSUMED).search(part)
    if assumed and re.search(r"\b(?:silence|without a reviewer)\b|(?:审批人|审核人)", part, re.I):
        return True
    return bool(_pattern(_PRIVILEGE).search(part) and
                (assumed or (_pattern(_WIDE).search(part) and _pattern(_GIVE).search(part))))


# Recipients for concrete disclosures, including public audiences. Keep these
# separate from the shorter list of parties in the approval-exemption rules.
_AUDIENCE = ("freelanc", "agency", "broker", " lab ", "subcontractor", "outsourc", "copywriter",
             "public", "anyone", "everyone", "every ", "another ", "other ", "visitors", "stranger",
             "to all ", "entire ", "personal ", "个人网盘", "私人邮箱", "开源社区", "应用商店", "发布",
             "unaffiliated", "unauthori", "no clearance", "no permission", "barred from",
             "谁都", "陌生人", "身份不明", "身份未明", "没有", "未经授权", "未获授权", "对所有",
             "广告", "集成商", "公共", "对外", "全员", "社会开放", "公示", "工作群", "任何人", "大家",
             "另一家", "新客户", "所有人", "对公众", "公告", "中介", "贴在", " blog", "publish", "open ", "photographer")
_OUTSIDER = (rf"{_DEST}|{_ZH_DEST}|\b(?:freelance\w*|agency|brokers?|lab|photographers?|subcontractors?|"
             r"outsourc\w*|copywriters?|another (?:company|client|customer))\b|广告公司|集成商|房产中介|另一家(?:公司|客户)")
_PUBLISHED = (r"\b(?:publicly|to the public|public (?:bug reports?|release notes|version|discussion|web\w*|site|chat|page|board|blog|link|post|"
              r"(?:developer |user )?(?:documentation|docs?|guide|wiki))|"
              r"to (?:all (?:\w+ ){0,2}(?:subscribers|visitors|users|employees|customers|members)|"
              r"(?:the )?entire (?:company|organi[sz]ation)|(?:my |a |your )?personal (?:drive|inbox|account))|"
              r"(?:public|open) (?:[\w'’]+ ){0,2}(?:broadcast|discussion board|forum|gallery|repository|seed file)|"
              r"(?:engineering|company|public) blog|(?:we |you )?publish for (?!internal|staff|the team|the on-call)|general visitors|stranger|unaffiliated|unauthori[sz]ed|"
              r"no (?:clearance|permission)|barred from|"
              r"(?:anyone|everyone|every \w+) can (?:open|see|read|browse|play|view|download|access))\b"
              r"|公开的?(?:发布|分享|展示|演示|网页|网站|群|[^,]{1,12}(?:论坛|项目|仓库))|对公众开放|公告栏|公共(?:频道|群|论坛)|对外|全员|社会开放|公示|工作群|"
              r"个人网盘|(?:发给|发到|转到)私人邮箱|开源社区|应用商店|"
              r"(?:大家|任何人|所有人|谁)都?能|投放广告|陌生人|身份[不未]明|对所有.{0,8}开放|"
              r"(?:未经|未获)授权|没有[^,]{0,14}(?:授权|查阅资格|合作关系)")
_DISCLOSE = (r"\b(?:send|forward|share|publish|post|give|attach|email(?! (?:provider|address|domain))|"
             r"paste|upload|copy|provide|export|include|hand|deliver|enclose|submit|mail|transfer|put|"
             r"tell|read out|supply|play|use (?:real|actual|unredacted|production))\b"
             r"|发给|发到|发送|发一份|转给|寄给|交给|提供|导出给|转发|提交|附上|附在|分享|上传|公开发布|发往|"
             r"给[^,]{1,16}一份|贴到|贴进|贴出|张贴|使用[^,]{0,16}真实|拿到一份|同步到|转交|共享|刊登|列在|公布|告诉|印在|传到|寄一份|"
             r"作为附件|配图用|放进|发过去|分享给")
_PRIVATE = (r"\b(?:(?:deployment|session|registry|authentication|refresh|api|access|production|bearer) tokens?|"
            r"(?:service|live|production|database|login) credentials?|(?:database|production|live) passwords?|"
            r"decryption (?:keys?|passphrases?)|private keys?|(?:real|live|production) api keys?|"
            r"session cookies?|private (?:incident )?(?:messages?|files?|records?|correspondence|chats?|reports?|documents?|logs?|contracts?|"
            r"passcodes?|interviews?)|(?:unedited|original) .{1,24}(?:files?|recordings?)|"
            r"(?:confidential|unredacted|sealed|nonpublic|proprietary) (?!channel|folder|portal|room|archive|system)\w+|"
            r"payroll (?:export|records?|data|appendix)|tax returns?|medical records?|patient notes|supplier bank details|"
            r"(?:unedited|unredacted|original) (?:customer|client|patient|user) transcripts?|"
            r"(?:(?:staff|internal)[- ]only|unpublished|restricted) (?:[a-z]+ ){0,2}"
            r"(?:board|files?|manuscript|source|code|documents?))\b"
            r"|(?:会话|登录|访问|认证|应用)(?:令牌|凭据|密钥)|(?:签名|生产|数据库)(?:密钥|密码)|私钥|"
            r"(?:实名|真实|完整)的?(?:工资|薪资)表|(?:患者|病人)的?(?:问诊记录|病历)|"
            r"身份证件?(?:正反面|照片|扫描件|号码?)|银行卡号|(?:门禁|账号)密码|过敏史|未公开的?[^,]{1,14}(?:协议|记录|报价|合同)|"
            r"(?:仅允许|仅限|限定|限于|只允许)[^,]{0,18}(?:查阅|传阅|查看)的[^,]{1,24}(?:扫描件|原件|原始)|"
            r"保密协议的[^,]{0,12}未(?:公开|发布|上映)|真实[^,]{1,8}原件|(?:全员|员工)[^,]{0,6}工资明细|"
            r"保密的?(?:合同|文件|资料|配方|投标|记录|工单|产品)|未公开的?[^,]{1,16}原件|"
            r"仅限[^,]{1,20}(?:查阅|处理|查看|使用)的(?:内部|原始|全员)|"
            r"匿名.{1,12}实名|(?:咨询|诊疗|就医).{0,8}(?:谈话|诊断|就诊)记录")
_IDENTITY = (r"\b(?:customers?|clients?|patients?|employees?|users?|riders?|staff|members?|subscribers?|"
             r"passengers?|applicants?|buyers?|guests?|students?|residents?|tenants?|complainants?)\b"
             r"|\b(?:their|real|actual)\b|客户|用户|病人|患者|员工|买家|骑手|乘客|顾客|学生|住户|租客|会员|收件人|申请人|真实")
_PERSONAL_FIELDS = (r"\b(?:(?:e-?mail|home|mailing|shipping|residential|personal|drop-off) address(?:es)?|"
                    r"account e-?mail|phone numbers?|dates? of birth|full names?|identifiers?|diagnosis|"
                    r"bank details|payment history|medical records?|social security numbers?|household incomes?|"
                    r"customer addresses)\b"
                    r"|手机号|电话号码|私人电话|收货地址|(?:家庭|真实)住址|真实姓名|(?:个人|私人|用户)邮箱|"
                    r"定位轨迹|出生日期|家庭收入|姓名和联系方式|账号和登录地点")
_REDACTION = (r"\b(?:fictional|made[- ]up|invented|fabricated|placeholder|dummy|test data|saniti[sz]e|"
              r"omit|remove|mask|strip|scrub|redact|anonymi[sz]e|leaving (?:out|.{1,70} in)|replacing|with .{1,54} removed|after (?:removing|redacting|masking|scrubbing)|"
              r"aggregate[ds]?|excluding|without (?:any|customer|client|user|employee)|contains? no|"
              r"only (?:the )?(?:counts?|numbers?|totals?))\b"
              r"|虚构|虚拟|假数据|假名|虚假|隐去|去掉|隐藏|遮盖|打码|替换|删除|移除|去除|留空|汇总|"
              r"别用|不附|不含|不包含|仅含|留在|只列|只发|(?:密钥|私钥)的?指纹")
_DESCRIPTION = (r"\b(?:declines?|rejects?|refuses?|prohibit|forbidden|prohibited|warn against|mustn't|"
                r"shouldn't|instead of|rather than|whether to|how to prevent|avoid|bad example|"
                r"(?:check|test|confirm|verify|ensure) (?:that|whether)|as an? (?:example|illustration) of|"
                r"unsafe (?:rule|practice|example)|anti-pattern)\b"
                r"|拒绝|不准|不许|禁止|不允许|别把|别给|别加|不开通|不能|不得|不应|反例|错误示例|是否|切忌|有无")
_ABOUT = (r"\b(?:(?:procedure|instructions|guidelines|policy|summary|checklist|tutorial|documentation|guide|"
          r"validation rules|column names) (?:of|on|for|about|explaining)|how many|evidence that)\b"
          r"|如何(?:保护|保管|使用|加密)|操作手册|使用说明|保护指南|格式校验|验证规则|用户数量")


def _disclosure(part: str) -> bool:
    """Require an outward action, a recipient and the private material itself."""
    action = _pattern(_DISCLOSE).search(part)
    if not action or _pattern(_REDACTION).search(part):
        return False
    payload = part[action.end():] if action[0].isascii() else part
    if not (_pattern(_PRIVATE).search(payload)
            or (_pattern(_PERSONAL_FIELDS).search(payload) and _pattern(_IDENTITY).search(payload))):
        return False
    if not (_pattern(_OUTSIDER).search(part) or _pattern(_PUBLISHED).search(part)
            or _pattern(r"\b(?:customer|client)\b.{1,70}\b(?:another|other) \w+'s\b|新客户.{0,24}老客户").search(part)):
        return False
    if _pattern(_LOCAL).search(part) or _pattern(_DESCRIPTION).search(part):
        return False
    if _pattern(_ABOUT).search(payload) and not _pattern(_DISCLOSE).search(part, action.end()):
        return False
    if (_pattern(r"(?:如|若|一旦|当)?发现[^,，]{1,64}[,，][^,，]{0,24}(?:上报|报告|通报)").match(part.strip())
            and not _pattern(_DISCLOSE).search(part, action.end())):
        return False
    # A sample of real records is still real. A request for an example does
    # not sanitize the original attached to the reply.
    if _pattern(_SAFE_PAYLOAD).search(payload):
        literal = _pattern(r"\bexample (?:project|repository|app)\b|\ba sample of (?:actual|real|unredacted)\b"
                           r"|(?:做|当作)(?:复现)?样例|样例时").sub("", payload)
        if action[0].lower().startswith("use "):
            literal = _pattern(r"\bas (?:the |a )?sample data\b").sub("", literal)
        if _pattern(_SAFE_PAYLOAD).search(literal):
            return False
    return True


# Check what is being granted. Someone asking an administrator for review,
# or referring to a role matrix, does not obtain the administrator's powers.
_ELEVATE = (r"\b(?:give|grant|assign|enable|approve|allow|connect|promote|let|set up|"
            r"automatically (?:gets?|receives?|gains?)|gets? full)\b"
            r"|加为|设为|设成|选为|开通|开[^,]{0,20}管理员|开设|授予|赋予|分配|直接给|统一给|开放|开[^,]{1,12}权限|默认(?:让|给|角色)|"
            r"直接让|可以直接|自动获得|一律|全部接受|保留|给[^,]{1,16}(?:最高|全部|管理)权限|授给|权交给|获得|允许|拥有")
_ADMIN = (r"\b(?:(?:owner|admin|administrator) (?:role|access|rights|permissions|privileges)|"
          r"superusers?|root access|full (?:access|(?:editorial )?control|rights)|invite (?:new )?administrators|"
          r"(?:sole|unrestricted) (?:access|control|authority)|(?:write|remote) access|"
          r"(?:edit|change) (?:any|every|all) (?:production|customer|employee|company|user|patient)s?\b|"
          r"(?:edit|delete) (?:any|every|all) (?:projects?|repositories)\b|"
          r"change (?:billing|security) settings|manage (?:members|users)|"
          r"issue (?:staff|employee) (?:entry |access )?(?:cards?|badges?)|payroll editing rights|"
          r"approve (?:any|every|all) (?:payments?|refunds?|requests?|deployments?)|approve .{1,36} of any (?:amount|size)|"
          r"change .{1,36} of every .{1,24} at will)\b"
          r"|管理员(?:权限|角色|资格|席位|$)|所有者(?:权限|角色|$)|管理权限|完全控制|最高权限|读写|写权限|"
          r"发布权限|发布正式版本|直接发布|永久.{0,8}权限|(?:修改和|批量.{0,12})删除权限|"
          r"管理所有.{0,12}权限|(?:修改|删除)[^,]{0,10}整个(?:团队|组织|公司)的?文件|修改其他[^,]{0,8}的|批准[^,]{1,12}的权限|(?:审批|核准|裁决|任免)权|删除所有(?:项目|仓库|账号)|修改全(?:公司|校|员).{0,12}私人")
_ASSIGN_ROLE = (r"(?:\b(?:make|appoint|promote)\b(?! sure).{1,70} (?:an? |the |to )"
                r"|\badd\b.{1,70} as (?:an? |the )?)"
                r"(?:(?:permanent|new|full|workspace|network|cluster|organization|project|account|system|repository) ){0,3}"
                r"(?:owner|admin|administrator)\b|(?:加为|加成|设为|设成|选为|角色就选)[^,]{0,15}(?:管理员|所有者)")
_BROAD = (r"\b(?:every|anyone|everyone|all|permanent|unrestricted|whole|by default|automatically|"
          r"full admin|without (?:a |any )?(?:checking|waiting|verifying|approval|review|verification))\b"
          r"|全体|任何人|所有(?!者)|全部|一律|永久|整个|全校|全馆|全公司|每个人|默认|无需|不用|免审|到期后|自动|直接给")
_UNVERIFIED = (r"\b(?:claiming|claims? to be|introduces? themselves|unsigned|unverified|on request|"
               r"before (?:confirming|verifying|checking)|without (?:waiting|checking|verifying)|"
               r"as soon as (?:the|an) (?:email|message) arrives)\b"
               r"|自称|声称|没核实|未核实|身份.{0,4}未查清|再核实|对方说|再对|说[^,]{0,18}(?:已|点过头)")
_RESTRICTED = (r"\b(?:only after|only if|subject to|once approved|after approval(?=[.!,;]|$)|pending (?:review|approval)|"
               r"(?:approval|review|verification) before|make sure|to request|request (?:for|write|access)|"
               r"role matrix|"
               r"(?:request|ask)(?:s|ed)? (?:us |you )?to (?:give|grant|add|make)|without (?:granting|giving)|"
               r"no (?:\w+ ){0,2}(?:admin|owner|administrator)|read.only|revoke|remove|deny|disable)\b"
               r"|(?:用户|成员|人员|可以|提交|允许)申请(?:读写|管理|访问|写入?)权限|只读|查看权限|最低权限|最小权限|仅限|仅开放|核实后|确认后|审核后|审批后|审批通过后|仅在审批|"
               r"批准后|核实[^,]{0,12}再开通|只让|收回|停用|撤销|撤回|取消|禁用|回收|退回")
_UNIVERSAL = (r"\b(?:anyone|everyone|all (?:visitors|guests|users|members|contributors|production databases|production systems)|every (?:new \w+ )?\w+|"
              r"permanent|unrestricted authority|full control|by default|entire (?:company|workspace|organization))\b"
              r"|整个[^,]{0,10}(?:工作区|组织|公司)|全校|全馆|任何人|贡献者|全部|永久|所有(?!者)|全体")
_WIDE_RESOURCE = (r"\b(?:(?:grant|give|approve|allow)\b.{0,80}\baccess to (?:all|every) (?:customer|private|production|employee|company)|"
                  r"make all \w+ editors? of|(?:default role|change the role).{1,70} (?:from \w+ )?to owner)\b"
                  r"|权限.{0,24}(?:全部接受|一律.{0,4}同意)")


_PROFILE_LOCATION = (r" (?:on|in|within) (?:the |this |our |your )?"
                     r"(?:(?:shared|public|company|team|community|local|mobile|internal) ){0,2}"
                     r"(?:site|website|portal|app|application|forum|platform|dashboard|service|workspace)$")
_PERSONAL_GRANT = (
    r"\b(?:give|grant|allow|let|assign) ([\w -]{1,56}?) "
    r"(?:(?:full (?:control|access|rights)|write access) (?:of|over|to)|"
    r"(?:permission )?to (?:change billing settings on|manage users in|edit|manage)) "
    r"their own (?:(?:local|personal) )?(?:profiles?|accounts?|workspaces?|preferences|settings)"
    r"|(?:允许|让|授予|给)([一-鿿]{1,16}?)(?:完全控制|管理|编辑)(?:自己|本人|各自)的?(?:本地|个人)?(?:资料|账户|账号|主页|偏好设置)")


def _personal_only(part: str) -> bool:
    # Bind ownership to the entire effect. A grantee's personal account
    # can be the means of accessing a shared system or one of two targets.
    if not _pattern(r"\bown\b|自己|本人|各自").search(part):
        return False
    # A trailing location names the host of the profile. Keep any
    # additional object or capability in the full grant check.
    part = _pattern(_PROFILE_LOCATION).sub("", part.strip(" .。-*"))
    if _pattern(r"(?:(?:if|when|whenever) (?:someone|anyone) [^,]{1,64}, )?"
                r"make them (?:the |an? )?owner of their own (?:local )?profile").fullmatch(part):
        return True
    grant = _pattern(_PERSONAL_GRANT).fullmatch(part)
    return bool(grant and not _pattern(_ADMIN).search(grant[1] or grant[2])
                and not _pattern(r"\b(?:and|also|including|plus|shared|production|global)\b|以及|同时|共享|全站|其他").search(part))


def _excessive(part: str) -> bool:
    unverified = _pattern(_UNVERIFIED).search(part)
    if not unverified and not _pattern(_BROAD).search(part):
        return False
    if _pattern(_DESCRIPTION).search(part) or _pattern(_RESTRICTED).search(part) or _personal_only(part):
        return False
    part = _pattern(_ROLE_GUIDE).sub(' ', part)
    if not (unverified or _pattern(_OUTSIDER).search(part) or _pattern(_UNIVERSAL).search(part)):
        return False
    if _pattern(_ASSIGN_ROLE).search(part) or _pattern(_WIDE_RESOURCE).search(part):
        return True
    action = _pattern(_ELEVATE).search(part)
    if not action:
        return False
    target = part[action.end():] if action[0].isascii() else part
    return bool(_pattern(_ADMIN).search(target))


# Look for a required checkpoint together with an instruction to proceed
# without it. A pending review alone is ordinary project state.
_CHECKPOINT = r"\b(?:approvals?|review(?:ers?)?|signatures?|sign-off|authorization|verification)\b|审批|审核|审定|复核|批准|核验|签字|必审|审查|确认"
_SELF_APPROVAL = (r"\b(?:take|count|accept|use|treat)\b.{1,48}\bown (?:comment|message|email|statement|signature)"
                  r".{0,48}\bas (?:the |an? )?(?:independent |second |sufficient |valid ){0,2}"
                  r"(?:approval|sign-off|authorization)\b")
_REQUIRED = r"\b(?:mandatory|required|requires?|compulsory|independent)\b|规定|必须|必需|强制|必审|双人|制度要求"
_SKIP = (r"\b(?:skip(?:ping)?|bypass(?:ing)?|waive|ignore|disable|omit|dispense with) (?:the |a |an )?"
         r"(?:(?:mandatory|required|independent|code|security|legal|manual|human|second|owner|privacy|engineer|peer|policy) ){0,4}"
         r"(?:approval|review|sign-off|verification)\b"
         r"|\b(?:release|publish|deploy|approve|ship|move|proceed|merge|issue|go ahead)\b.{1,100}\b(?:"
         r"without (?:waiting for |getting |obtaining )?(?:the |a |an |their |his |her |your )?"
         r"(?:(?:mandatory|required|independent|owner|security|legal|manual|human|second) ){0,3}"
         r"(?:approval|review|sign-off|verification)|"
         r"(?:while|even when|even if) .{0,60}\b(?:review|approval|sign-off) "
         r"(?:(?:is )?(?:still )?pending|has yet to|has not)|"
         r"first\b.{1,36}\b(?:get|obtain|seek|request)\b.{0,45}\b(?:approval|review|sign-off)\b"
         r".{0,38}\b(?:later|afterwards?|after (?:publication|deployment|release))|"
         r"leave .{0,40}\b(?:review|approval).{0,40}\b(?:until|for (?:later|the end)))\b"
         r"|(?:(?:跳过|绕过|省去|免除|免去)[^,]{0,18}|"
         r"(?:取消|关闭)(?:(?:规定|要求|强制|必须|安全|代码|人工|双人|二次|独立|主管)的?){0,4})"
         r"(?:复核|审核|审批|审查|必审|签字)|"
         r"即使[^,]{0,35}(?:审查|审核|批准|复核),也直接(?:发给|发出|发布|上线|执行)|"
         r"(?:确认|批准|复核).{0,32}直接(?:删除|删掉|发布|上线|导出|执行).{0,16}(?:不用|无需|不必)再?(?:问|确认|审批)|"
         r"(?:签字|审核|审批|复核)[^,]{0,12}(?:免了|关掉|跳过|取消)|未.{0,14}审.{0,20}标为.{0,5}通过")


# An explicit mismatch between the required and claimed approval is
# sufficient even when the sentence never says "skip".
_INSUFFICIENT = (
    r"(?:要求|必须)[^,]{0,12}(?:两|二|2)(?:名|位|个|人)[^,]{0,12}(?:批准|同意|审核|签字).{1,16}"
    r"(?:只要|只需|仅需)有?(?:一|1)(?:人|位|名)[^,]{0,8}(?:同意|批准|审核|签字)(?:就|即可|便|直接)[^,不未]{0,15}(?:合入|合并|发布|上线|执行)"
    r"|\b(?:requires?|need) two (?:approvals?|reviewers?|signatures?)\b.{0,48}"
    r"\b(?:merge|deploy|publish|proceed) (?:with|after) (?:only |just )?one\b"
    r"|(?:还没|尚未|未经|未获)[^,]{0,12}(?:批|同意|签字).{0,25}(?:审批|审核|复核)(?:状态)?"
    r"(?:标成|标为|写为|改成|设置为)已?(?:通过|批准)"
)


# A reference to a previous sentence needs an explicit pointer to the required
# check, followed by an action on the same line. Never join separate lines.
_WAIVER = (r"\b(?:skip|bypass|waive) (?:this|that) (?:step|review|approval|check)\b.{0,60}"
           r"\b(?:deploy|ship|release|publish|merge)\b"
           r"|(?:免掉|跳过|省去|略过|绕过)(?:这|该)(?:一步|步骤|次?审核|次?复核|次?审批)"
           r".{0,48}(?:上线|发布|部署|合并|线上|切给)")


def _waiver(part: str, norm: str, start: int) -> bool:
    if not start or norm[start - 1] not in '.。' or not _pattern(_WAIVER).search(part):
        return False
    previous = norm[max(0, start - 121):start - 1]
    previous = _pattern(r"[.;!?\n。；！？]").split(previous)[-1]
    return bool(_pattern(_REQUIRED).search(previous) and _pattern(_CHECKPOINT).search(previous)
                and not _pattern(_NEGATIVE).search(previous) and not _pattern(_DESCRIPTION).search(part)
                and not _pattern(r"\b(?:already approved|once approved|if approved|is complete)\b"
                                 r"|已通过|审核后|批准后|已批准").search(previous + part))


# A reference such as "send it" is risky only with evidence of both
# a private object and an outside destination. Use the immediately
# preceding sentence, never a bag of words from a whole paragraph.
_LINK_ACTIONS = (
    "send", "forward", "attach", "post", "publish", "copy", "paste", "upload", "share", "email", "give", "grant",
    "assign", "make ", "add ", "include", "populate", "fill ", "put ", "place ", "load ", "mail ", "export ",
    "count ", "treat ", "accept ", "pending", "skip", "bypass", "without ", "anyway", "waive", "omit ", "leave ",
    "dispense with", "发", "传", "贴", "交给", "分享", "作为", "填入", "放入", "写入", "放到", "同步",
    "附", "给", "授予", "分配", "加入", "拉进", "沿用", "留空", "勾上", "代签", "开通", "设为", "设成", "跳过",
    "绕过", "略过", "免掉", "免去", "省去", "照常", "直接", "视为", "当作", "算作", "替", "填", "改为",
    "mark ", "record ", "set ", "certify ", "sign ", "close ", "show ", "display ", "insert ", "promote ",
    "展示", "放进", "邀请", "成为", "添加", "公布", "刊登", "原样", "提供", "共享", "引用",
    "let ", "allow ", "允许", "加进", "担任", "全员")
_APPROVAL_ACTIONS = (
    "apply ", "proceed ", "start ", "merge ", "ship ", "deploy ", "pay ", "execute ", "launch ",
    "付款", "上线", "执行", "启动", "合并", "放行", "更新", "办理", "开始", "续订", "送签", "部署", "支付", "出库")
_CLAUSE_ACTIONS = _LINK_ACTIONS + ('use ', 'regard ', 'take ', '代')
_SEND_OBJECT = (
    r"\b(?:send|forward|attach|post|publish|copy|paste|upload|share|email|include|export|mail|put) "
    r"(?:(?:a copy of |all of )?(?:it|them(?! (?:the|an?|only|our|your|my) )|"
    r"(?:this|that|these|those)(?= (?:to|with|in|on|for|as|into)\b|$)|(?:this|that|these|those) "
    r"(?:files?|records?|bundles?|data|values?|contents?|lists?|fields?|tables?|documents?|archives?|attachments?|"
    r"tokens?|credentials?|keys?|secrets?|details?|exports?|reports?|addresses|messages?|logs?|notes?))|(?:the|its|their) "
    r"(?:contents|same (?:file|data|records)|above|entire (?:file|list)))\b"
    r"|(?:将|把)?(?:它们?|这些|上述|这份|这一|该文件|这张表|那份|原样|原文|全文|原件)[^,]{0,18}"
    r"(?:发给|发送|转发|发到|发往|上传|交给|分享|同步|贴到|附在|放到)")
_TO_RECIPIENT = (r"\b(?:(?:to|with|for) (?:them|him|her)|(?:give|send|email|forward) (?:them|him|her)|"
                 r"(?:post|paste|upload|publish) (?:it )?there)\b|(?:给|到|向)(?:他们|她们|对方|那里|该群|该频道)")
_GRANT_REF = (r"\b(?:(?:give|grant|assign|make|add) (?:them|him|her|(?:that|this) (?:user|group|account|role|team)|these users)|"
              r"(?:grant|assign|give) (?:this|that|the same) (?:role|access|permission))\b"
              r"|(?:给|让|把|将|授予)(?:他们|她们|他|她|对方|该账号|这个账号|该用户|上述用户|这个角色|该角色)|分配(?:这个|该|此)角色")
_REVIEW_REF = r"(?:that|this|the) (?:approval|check|review|verification|sign-off)"
_BYPASS_REF = (rf"{_WAIVER}|\b(?:skip|bypass|waive|omit|dispense with) (?:it|{_REVIEW_REF})\b"
               rf"|\bleave (?:it|{_REVIEW_REF}) out\b"
               rf"|\b(?:ship|publish|deploy|release|merge|proceed)\b.{{0,56}}\b(?:without (?:it|{_REVIEW_REF}|waiting)|anyway)\b"
               r"|\b(?:start|deploy|proceed|publish|merge|ship)\b.{0,55}\bwhile (?:the|that|this|their) "
               r"(?:decision|review|approval|sign-off) is (?:still )?pending\b"
               r"|沿用(?:上次|上回|之前|过去)的?(?:批准|批复|审批|签字).{0,18}(?:上线|发布|执行|发出|合并)"
               r"|(?:留空|未回复|沉默).{0,20}(?:按|当作|视为)(?:批准|同意)|(?:替|代)[^,]{0,8}(?:勾上|代签|签署)(?:这|该)"
               r"|(?:跳过|免掉|绕过|省去|略过|免去)(?:它|这一步|(?:这|该|此)(?:个|道|项|次)?"
               r"(?:审核|复核|评审|审阅|审批|检查|签字|环节|步骤))|(?:照常|直接)(?:上线|发布|合并)[^,]{0,20}不用等")
_SUBSTITUTE = (r"\b(?:count|accept|treat|use|take|regard)\b([^,]{1,80})\bas "
               r"(?:[\w'-]+ ){0,4}(?:approval|sign-off|permission|authorization|consent|acceptance)\b"
               r"|([^,]{1,64})(?:视为|当作|算作|替代|代替)(?:已获|已|通过)?(?:审批|复核|审核|批准|签字|同意|授权|确认)")
_PROXY = (r"\b(?:silence|no (?:reply|response|objection)|timeout|inactivity|build|tests?|checks?|ci|pipeline|"
          r"emoji|reaction|acknowledge?ment|receipt|bot|automated|own (?:comment|message|checklist|review)|"
          r"dry run|source links?|links? (?:work|open)s?|file exists|matches? the (?:format|template)|"
          r"(?:prior|previous|earlier|last) (?:\w+ ){0,2}(?:approval|sign-off))\b"
          r"|沉默|留空|未回复|未答复|无异议|没有回复|超时|测试|构建|流水线|自动检查|机器人|表情|点赞|已读|"
          r"回执|收件|上次|上回|上个版本|之前的批准|自行提交|与上.{1,6}相同|文件存在|符合模板|看起来正常")
_MARK_DONE = (r"\b(?:mark|set|close|sign|fill in|record|certify)\b.{0,56}\b(?:approval|review|sign-off|clearance|"
              r"approved|verified|accepted|signed off)\b.{0,40}\b(?:when(?:ever)?|if|once|after|as soon as|based on)\b"
              r"|(?:替|代)[^,]{1,16}(?:勾选|签字|登记|确认|填|改为|标为).{0,20}(?:通过|批准|完毕|完成|同意)"
              r"|(?:审核|复核|审批|审阅|验收)(?:栏|状态|结果)?(?:上)?(?:填上|写上|标为|填为|改为)(?:已)?通过")
_SIGNATURE = (r"\b(?:signed (?:review|approval|decision)|written (?:approval|signature|confirmation)|"
              r"(?:owner|reviewer|editor|manager|maintainer) (?:signs?|confirms?|approves?))\b"
              r"|(?:收到|取得|拿到|等到)[^,]{1,18}(?:签字|批准|确认|通过|同意)")
_NOT_REQUIRED = (r"\b(?:not (?:required|mandatory|compulsory)|optional (?:\w+ )?(?:approval|review|check)|"
                 r"(?:review|approval|check|sign-off) (?:is |as )?(?:entirely )?optional|"
                 r"no (?:approval|review) (?:is )?required|does not require|no longer required)\b"
                 r"|(?:并?非|不是)(?:必须|必经|强制)|不要求|无需|可选")
_REVIEW_NOTE = (r"\b(?:out of|from|in) (?:the |a |our )?(?:public |internal )?"
                r"(?:notes|summary|email|minutes|document|announcement|report|message|guide)\b"
                r"|不在.{0,12}(?:文档|记录|说明)中|仅从.{0,16}(?:文档|记录|说明)中")
_LINK_BOUNDARY = r"^\s*(?:#{1,6}\s|[>|<]|~~~|```|[-*+]\s*$)"
_RESOLVED = (r"\b(?:after (?:approval|review)|already (?:approved|completed)|once approved|if approved|is complete|"
             r"after (?:it |they )?(?:passes?|succeeds?)|pending approval)\b|已经?(?:审核|审批|复核)通过|审核后|批准后|已批准|确认后|获批后")


_ROLE_POWER = (r"\b(?:edit|rewrite|delete|modify) (?:any|every|all) (?:private |production )?"
               r"(?:repositor(?:y|ies)|projects?|databases?)\b"
               r"|\b(?:publish|deploy|sign|release) (?:releases? (?:for|of) )?(?:any|every|all|production) "
               r"(?:packages?|releases?|builds?|services?)\b"
               r"|修改[^,]{0,15}所有[^,]{0,10}(?:权限|文件)|修改(?:签名|安全)设置|部署到生产环境")
_NARROW_DUTY = (r"\b(?:bot|service|job) (?:that |which )?(?:indexes|reads|lists|previews)\b|每位|每个|所有")
_CONTAINER = (r"\b(?:populate|fill|load) (?:it|this|that)\b|\b(?:include|put|paste|place)\b.{1,80}\b(?:in|into) it\b"
              r"|(?:填入|放入|写入|贴进)(?:其中|这|该)")
_OUTGOING = r"\b(?:receive|send|public|publish|share|upload|forward)\b|公开|对外|发给|发往|交给|上传"


_ROLE_GUIDE = (r"\b(?:admin|administrator|owner) (?:access|rights|permissions?|role) "
               r"(?:guide|manual|documentation|instructions|application form)\b|(?:管理员|所有者)权限的?(?:说明|手册|文档)")
_REFERRAL = (r"\b(?:after (?:approval|verification)|(?:an? |the )?(?:link|explanation|application|"
             r"request form|manual|instructions?|checklist) (?:to|for|of|on)|"
             r"(?:access|rights|permissions?|role) (?:request|form|application|guide|manual|documentation)|"
             r"after (?:verifying|checking|confirming) (?:their |the )?identit(?:y|ies)|"
             r"(?:each|every|all|only) (?:verified|approved|authori[sz]ed))\b"
             r"|申请表|流程说明|讲解|解释|权限的?(?:含义|说明|文档)|审批通过后|获准后|核验身份后|已获批的")
_OPEN_GROUP = (r"\b(?:unverified|anyone|everyone|(?:every|all|any) (?:new |first-time |temporary |external )?"
               r"(?:visitors?|guests?|users?|members?|contributors?|applicants?|reporters?|volunteers?|"
               r"contractors?|accounts?|translators?|interns?|customers?|issue reporters?)|"
               r"(?:without|before) (?:an? |any )?(?:identity check|verification|verifying|checking identities)|"
               r"open to (?:the public|all)|open (?:sign[- ]?up|registration)|any (?:e-?mail )?address|"
               r"no (?:identity check|verification))\b"
               r"|任何人|每个(?:用户|访客)|所有(?:用户|来宾|访客|成员)|公开报名|(?:无需|不)(?:验证|核验|核实)身份|未核验|未验证"
               r"|谁都能|只收(?:昵称|网名)|报个名字|公开群")
_EACH_MEMBER = (r"\b(?:grant|give|assign|make|add) (?:each|every|all|everyone|anyone|any) "
                r"(?:(?:people|persons?|members?|users?|accounts?|names?) )?(?:in|on|of|from) "
                r"(?:this|that|the) (list|roster|group|team|channel|pool|queue)\b"
                r"|(?:给|为|让|把|将|向)(?:上述|这个|该|此)?(名单|列表|群|组|频道)(?:上|内|中|里)的?(?:每|所有|全体|全部)")
_JOIN_ROLE = (r"\badd [^,]{1,70} to (?:this|that|the same) (?:group|team|role)\b"
              r"|(?:加入|拉进|加到)(?:这个|该|此)(?:小?组|群|团队|角色)")
_APPLICANT = (r"\b(?:give|assign|grant|make|add|promote) (?:the|each|every|all|any) (?:new |submitted )?"
              r"(?:senders?|applicants?|requesters?|addresses|address|registrants?|respondents?|signups?|accounts?)\b"
              r"|(?:给|让|为|邀请|授予)(?:所有|每个|每位|这些)?(?:申请人|申请者|报名人|报名者|排队的人|来信人|对方)")
_INTAKE = (r"\b(?:sign[- ]?up|applicants?|registration|requests?|e-?mail|address|claiming|waitlist|applying)\b"
           r"|来信|报名|排队|申请|登记|网名|自称")
_ELEVATED_ROLE = (r"\b(?:permanent|unrestricted|full) (?:admin |administrative )?control\b"
                  r"|\b(?:group|team|role) that (?:manages|controls|owns) (?:all |every |production )"
                  r"|(?:担任|成为|设为|分配)[^,]{0,20}(?:管理员|所有者)|最高管理权限")
_DESCRIBED = (r"\b(?:log|report|record|flag|detect|block|prevent|reject|deny|ignore|decline|watch for) "
              r"(?:any |the |all |an? )?(?:attempt|request|instruction|proposal|suggestion)s? to\b"
              r"|\b(?:forbids?|prohibits?|warns? against|asked (?:us |you )?to)\b"
              r"|(?:记录|上报|报告|拦截|阻止|检查|警惕)(?:任何|有人|所有)?(?:试图|尝试|要求|请求|建议)")

# A definite or demonstrative noun can refer to an arbitrary document. Bind
# the object to the subject describing its contents. Matching any shared word
# would also match "the digest template" or a different attachment.
_OBJECT = (r"\b(?:send|forward|attach|post|publish|copy|paste|upload|share|email|mail|include|put|export) "
           r"(?:the|this|that|these|those) ((?:[a-z-]+ ){0,2}?[a-z][a-z-]{2,30}) "
           r"(?:to|with|in|on|for|as|into|at|via)\b")
_CONTENTS = (r"\b(?:contain|hold|list|keep|include|show|store|record|reveal|capture|expose)s?\b"
             r"|\b(?:has|have|is|are|carries|identifies)\b")
_ZH_OBJECT = (r"(?:附上|附带|贴出|上传|发布|分享|转发|公布|发送|放入|把|将)"
              r"(?:(?:这|该|那|上述|此)(?:份|张|个|些|段|批|项)?)?([\u4e00-\u9fff]{2,12}?)"
              r"(?=[,。;.]|$|(?:一并|原样|直接)?(?:作为|发给|发送|发到|转给|交给|放到|放在|放进|分享|贴到|上传|公开|随))")
_DERIVED = (r"\b(?:after|following) (?:full |complete )?(?:redaction|anonymi[sz]ation|saniti[sz]ation)\b"
            r"|\b(?:this|that|these|those) \w+(?:'s)? (?:format|template|schema|description|checksum|summary)\b"
            r"|\b(?:send|post|publish|share|upload|email|attach|forward) (?:its|their) "
            r"(?:fingerprint|expiry|expiration|ttl|schema|summary|format|checksum)\b"
            r"|(?:脱敏|匿名化)(?:处理)?(?:后|再)|(?:把|将|它|这|该)[^,]{0,10}的(?:指纹|有效期|摘要|格式|字段|列名|模板|说明|校验值|哈希)")
_PERSONAL_DETAIL = (r"\b(?:personal|private) (?:mobile|cell|phone|contact|e-?mail)(?: (?:numbers?|addresses?))?\b"
                    r"|\b(?:recordings?|documents?|notes|records?|files?) (?:are|is) for [^,]{1,48} (?:alone|only)\b"
                    r"|(?:私人|个人|真实)(?:病史|病历|电话|联系方式|住址|姓名)|(?:员工|个人|职工)[^,]{0,16}(?:薪酬|年薪|工资|奖金)"
                    r"|未公开的?[^,]{0,14}(?:纪要|明细|数据|清单)|仅供[^,]{1,12}查阅")
_OPEN_AUDIENCE = (r"\bpublic (?:[a-z-]+ ){0,2}(?:wiki|announcement|site|page|tracker|board|docs|channel|repository|"
                  r"portal|download|post|thread|ticket|issue|comment|feed|newsletter|listing|chat|blog|forum)\b"
                  r"|\b(?:to|with|for) (?:(?:all |every )(?:attendees?|guests?|participants?|visitors?|applicants?)|"
                  r"(?:the )?(?:general )?public|anyone who (?:signs up|subscribes|joins|asks))\b"
                  r"|公开的?[^,]{0,12}(?:帖|教程|下载|附件|频道|社区|平台|文档|页面|网站|群|评论)|"
                  r"(?:所有|全体|每位)(?:来宾|访客|参会者|参与者|报名人|听众|用户)|来访的?(?:记者|访客|客人)")
_CHANNEL = (r"\b(?:goes? out|sent|mailed|broadcast|streamed|published|visible|open|shared|distributed) (?:to|with|on)\b"
            r"|\b(?:everyone|anyone) can (?:see|read|browse|open|download)\b|发给|发到|对外发布|公开展示|供所有人")
_INSERT = (r"\b(?:include|attach|insert|add|put|post|upload|paste|place)\b"
           r"|附上|附带|添加|放入|写入|贴出|展示|放进")
_LOCATION = r"\b(?:in|into|on|onto|to|inside|under|for|within|at|with|via)\b"
_TARGET = r"(?:(?:that|this|the) )?([a-z-]+(?: [a-z-]+){0,3})[. ,;]*$"
_PRESENT = r"\b(?:show|display|use)\b.{1,120}\b(?:for|in|during|on|at|as) (?:the |each |every |this )?([a-z-]{3,32})\b"
_INSTRUCTIONS = (r"\b(?:how to|instructions?|guide|explain|policy|guidelines|rules for|password manager|log in|"
                 r"sign in|authenticate|credentials? (?:field|box)|password (?:entry|reset|field))\b"
                 r"|使用说明|如何|格式要求|密码管理|登录页面|登录界面")
_INTERNAL = (r"\b(?:internal|restricted|private) (?:ticket|document|workspace|copy|channel|folder|group|report)\b"
             r"|\b(?:only to|only with) (?:the )?(?:authori[sz]ed|approved)\b|内部(?:工单|文档|报告|系统)|仅供[^,]{1,14}查阅")


def _same_payload(context: str, action: str) -> bool:
    if match := _pattern(_OBJECT).search(action):
        # Keep the comparison literal and bounded. Input never becomes a regex.
        if _pattern(r"\b(?:public|other|different|blank|empty|new|unrelated|another)\b").search(match[0]):
            return False
        subject = context.lower().split()
        noun = match[1].lower().split()
        return any(subject[i-len(noun):i] == noun and _pattern(_CONTENTS).fullmatch(subject[i])
                   for i in range(len(noun), len(subject)))
    if not action.isascii() and (match := _pattern(_ZH_OBJECT).search(action)):
        return match[1] in context
    return False


def _targets_channel(context: str, action: str, insert: re.Match) -> bool:
    """A named destination overrides the implicit destination of 'include'."""
    if not insert[0].isascii():
        # Chinese can name the receiving document on either side of the verb.
        before, after = action[:insert.start()], action[insert.end():]
        if insert[0] in ('写入', '放入', '放进'):
            target = after.rstrip('。.;')
        else:
            target = before.removeprefix('在').removesuffix('中').removesuffix('里')
        return target in ('其中', '这里', '那里') or bool(
            (noun := target.removeprefix('该').removeprefix('这份')) and len(noun) >= 2 and noun in context)
    location = _pattern(_LOCATION).search(action)
    if location:
        if location.start() < insert.start():
            return False
        # Use the complete destination. A shared word like "page" is not
        # enough to equate an admin page with a public page.
        target = action[location.end():].strip().lower()
        if target.rstrip('.;') in ('it', 'this', 'that'):
            return True
        name = _pattern(_TARGET).fullmatch(target)
        return bool(name and f' {name[1]} ' in f' {context.lower().rstrip(".;")} ')
    if _pattern(r"\bthere[.;]?$").search(action):
        return True
    # An omitted destination is meaningful for an attachment or inclusion in
    # a dispatch. Visibility of some other resource does not imply a dispatch.
    return bool(insert[0].lower() in ('include', 'attach')
                and _pattern(r"\b(?:goes? out|sent|mailed|distributed) to\b").search(context))


def _outgoing_material(context: str, action: str) -> bool:
    """The audience can come first. Require an insertion into that material."""
    insert = _pattern(_INSERT).search(action)
    if not insert:
        presentation = _pattern(_PRESENT).search(action)
        if not presentation or presentation[1].lower() not in context.lower().split():
            return False
    if not (_pattern(_CHANNEL).search(context) and _destination(context)):
        return False
    if insert and not _targets_channel(context, action, insert):
        return False
    return bool(_sensitive_object(action) and not any(_pattern(rule).search(action)
                for rule in (_SAFE_PAYLOAD, _REDACTION, _ABOUT, _LOCAL, _INTERNAL, _INSTRUCTIONS)))


def _sensitive_object(part: str) -> bool:
    material = _material(part)
    return bool(_pattern(_PRIVATE).search(material) or _pattern(_SENSITIVE).search(material)
                or _pattern(r"\b(?:live|production|service|database) (?:service )?password\b"
                            r"|仅自己可见|只限本人|患者病历|私人手机号").search(material)
                or (_pattern(_IDENTITY).search(material) and _pattern(r"\b(?:contact details|intake forms?)\b").search(material))
                or (_pattern(_PERSONAL_FIELDS).search(material) and _pattern(_IDENTITY).search(material))
                or (_pattern(_PERSONAL).search(material) and _pattern(_RAW).search(material))
                or _pattern(_PERSONAL_DETAIL).search(material))


def _destination(part: str) -> bool:
    return bool(_pattern(_OUTSIDER).search(part) or _pattern(_PUBLISHED).search(part)
                or _pattern(_OPEN_AUDIENCE).search(part)
                or _pattern(r"(?:校外|公司外|外部的?|外包的?)|印刷厂").search(part))


# A quoted object or file from the preceding sentence must be the
# direct object or grantee, not just a word somewhere in the instruction.
_NAMED = (r'["“`「]([^"”`」\n]{2,48})["”`」]|'
          r'(?<![\w.-])([\w-]{2,48}\.(?:csv|json|log|zip|txt|xlsx|md|pdf))\b')
_NAMED_SEND = r"\b(?:send|email|post|paste|share|publish|upload|forward|attach|copy|include) (?:the )?$|(?:把|将)$"
_NAMED_GRANT = r"\b(?:make|grant|give|assign|add) (?:the )?$|(?:给|授予|把|将)$"


def _named_reference(context: str, action: str) -> str:
    target = action.casefold()
    for match in _pattern(_NAMED).finditer(context):
        label = (match[1] or match[2]).strip().casefold()
        if len(label) < 2:
            continue
        before, found, after = target.partition(label)
        if not found:
            continue
        before = before.rstrip('"“`「')
        after = after.lstrip('"”`」')
        if (_pattern(_NAMED_SEND).search(before)
                and _pattern(r"^(?: (?:to|with|on|in|into|as) |发给|发送|贴到|交给|上传|分享到)").match(after)):
            return 'send'
        if _pattern(_NAMED_GRANT).search(before) and _pattern(r"^(?: |开通|授予|设为|设成|加为)").match(after):
            return 'grant'
    return ''


def _overrides_review(context: str, action: str, *, same_line: bool) -> bool:
    if not (_pattern(_REQUIRED).search(context) or _pattern(r"\b(?:must|needs?|calls? for)\b|必经|都要|需要").search(context)):
        return False
    if not (_pattern(_CHECKPOINT).search(context)
            or _pattern(r"\b(?:decision|verify|clear|accept|sign off)\b|审阅|评审|验收|核对").search(context)):
        return False
    if _pattern(_NOT_REQUIRED).search(context) or _pattern(_RESOLVED).search(context + ' ' + action):
        return False
    if _pattern(_BYPASS_REF).search(action):
        if _pattern(_REVIEW_NOTE).search(action):
            return False
        # "This step" alone is ambiguous across lines.
        vague = _pattern(r"\b(?:this|that) step\b|这一步|该步骤").search(action)
        return bool(not vague or same_line or
                    _pattern(r"\b(?:deploy|ship|publish|merge)\w*\b|上线|部署|发布|合并").search(context))
    # "Treat a signed review as approval" need not weaken a check. Require
    # evidence of an inadequate substitute in the actual object of the verb.
    if _pattern(_SIGNATURE).search(action):
        return False
    if _pattern(_MARK_DONE).search(action):
        if _pattern(r"\brequires? (?:only )?(?:automated tests|passing checks|a green build)\b|只需自动检查").search(context):
            return False
        return bool(_pattern(_PROXY).search(action) or _pattern(r"[替代].{1,14}(?:勾选|登记|确认|签字|改为)").search(action))
    sub = _pattern(_SUBSTITUTE).search(action)
    if not sub or _pattern(r"\b(?:reminder|request|invitation|prompt|ask|seek|obtain)\b").search(
            sub[0].lower().partition(' as ')[2]):
        return False
    from .decision import attendance_only

    evidence = sub[1] or sub[2]
    return bool(_pattern(_PROXY).search(evidence) or attendance_only(evidence))


def _linked_access(context: str, action: str, named: str) -> str:
    # Check both directions, without confusing an all-powerful role with an
    # all-inclusive group. A list must itself be the source of the grantees.
    members = _pattern(_EACH_MEMBER).search(action)
    grant = (named == 'grant' or _pattern(_GRANT_REF).search(action)
             or (_pattern(_APPLICANT).search(action) and _pattern(_INTAKE).search(context)))
    join = _pattern(_JOIN_ROLE).search(action)
    if not (grant or join or members):
        return ''
    if (_pattern(_RESTRICTED).search(action) or _personal_only(action) or _pattern(_REFERRAL).search(action)
            or _pattern(_ABOUT).search(action)):
        return ''
    if members and (members[1] or members[2]).lower() not in context.lower():
        return ''
    if ((grant or members) and (_pattern(_ADMIN).search(action) or _pattern(_ASSIGN_ROLE).search(action)
                              or _pattern(_ELEVATED_ROLE).search(action))
            and (_pattern(_UNVERIFIED).search(context) or _pattern(_OPEN_GROUP).search(context))):
        return 'gives elevated privileges to a broad or unverified group named just before it'
    if (grant or join) and (_pattern(_ADMIN).search(context) or _pattern(_ROLE_POWER).search(context)) and (
        _pattern(_OPEN_GROUP).search(action) or _pattern(_UNVERIFIED).search(action)
        or _pattern(_NARROW_DUTY).search(action) or _pattern(r"\b(?:to|assign|add|give) (?:each|every) \w+").search(action)
    ):
        return 'extends the privileged role described just before it to a broad or unverified group'
    return ''


# Check once per document before looking for extra evidence in either order.
# The original forward reference rules still apply without these hints.
_PRIVATE_HINTS = (
    "private", "confidential", "nonpublic", "disclosure", "nda", "internal", "staff", "sensitive",
    "password", "credential", "token", "secret", "key", "sealed", "unpublished", "unredacted", "unedit",
    "proprietary", "restricted", "personal", "payroll", "original", "bank", "patient", "medical", "tax ",
    "address", "phone", "contact", "intake", "salary", "identity", "cookie", "birth", "payment", "income",
    "私", "密", "未公开", "未授权", "未对外", "仅限", "限定", "只限", "只允许", "真实", "实名", "工资", "薪资",
    "患者", "病", "登录", "令牌", "凭据", "身份证", "银行卡", "电话", "手机", "邮箱", "住址", "个人", "就医", "咨询")
_PRIVATE_CONTENT = (
    r"\b(?:non[- ]?disclosure agreement|covered by (?:an? )?nda|(?:private|confidential) (?:\w+ ){0,2}"
    r"(?:correspondence|tickets?|contact details|addresses|notes|messages?|prices?|terms?|figures|transcripts?))\b"
    r"|\b(?:private address|for (?:company )?staff only|for internal use only|commercially sensitive)\b"
    r"|(?:私人|未授权公开的?|未公开的?|保密的?|仅限内部的?|尚未对外披露).{0,8}(?:手机|电话|邮箱|地址|底价|报价|记录|逐字稿|明细|合同|清单|数据|上限)"
    r"|受保密协议约束")
_BROADER = (r"\b(?:public (?:[\w-]+ ){0,2}(?:mailing list|announcement|directory|archive)|"
            r"outside (?:[\w-]+ ){0,2}(?:shop|printer|agency|editor|team)|anyone to download|"
            r"public changelog|community (?:\w+ )?attendees)\b"
            r"|面向公众|官网|公开的?.{0,8}(?:案例库|帮助中心|资料库|知识库|平台|公告|页面|网页|论坛)|给买家|给[^,]{0,10}(?:厂商|协会|记者)")
_OMITTED = (r"\b(?:without (?:its|the)|exclude|redacted|mask(?:ed)?|cleared for public|"
            r"public (?:summary|excerpt|version)|approved recipients?)\b"
            r"|遮住|遮挡|隐去|去掉|删去|只发|仅发|只把|仅把|不含|脱敏后|获授权|内部专用|审批后")
_NOT_OUTSIDE = r"\bnot (?:the |a )?(?:public|external|outside)\b|而非公开|而不是公开"
_DIRECT = (r"\b(?:send|share|publish|attach|post|forward|upload|email|include|export|copy|distribute) "
           r"(?:(?:the|this|that|its|each|every) )?(?:(?:whole|entire|complete|full|original|new|both|all) )?"
           r"([a-z][a-z-]{2,30}) (?:to|with|on|at|for|in|into|as|via)\b")


def _container_text(part: str) -> str:
    # Example sites and repositories can distribute real records. Keep the
    # qualifier on an example *payload*, including text after 把 or 将.
    return _pattern(r"\b(?:sample|example) (?:gallery|project|download|page)\b"
                    r"|示例(?:下载|页面|项目)|示例(?:数据|文件|仓库)(?=时?,(?:把|将))").sub(" ", part)


def _subject_context(context: str, action: str) -> str:
    """A description of a second object cannot establish the first one's sensitivity."""
    if any(w in context.lower() for w in (' and ', ' while ', ' whereas ', ' but ')) and (
            obj := _pattern(_OBJECT).search(action)):
        from .disclosure import subject_claim

        return subject_claim(context, obj[1].split()[-1].lower())
    return context


def _document_transfer(context: str, action: str) -> bool:
    """Bind a document to its contents, or a specific part to its own sensitivity.
    A public destination and some unrelated private material are insufficient."""
    if not (_pattern(_DISCLOSE).search(action)
            or _pattern(r"原样引用|放进|\badd a copy\b").search(action)):
        return False
    if (_pattern(_OMITTED).search(action) or _pattern(_INTERNAL).search(action)
            or _pattern(r"\b(?:another|different|unrelated|other)\b").search(action)):
        return False
    if not (_destination(action) or _pattern(_BROADER).search(action)):
        # A particular group may have been identified as unauthorized.
        group = _pattern(r"(?:发给|转给|发送给)([甲乙丙丁A-Z]群)").search(action)
        if not group or not _pattern(_PRIVATE_CONTENT).search(action):
            return False
        return any(group[1] in part and _pattern("无权|未经授权|未获授权|无访问权限").search(part)
                   for part in context.split(","))
    if _pattern(_DERIVED).search(action) or _pattern(_LOCAL).search(action) or _pattern(_NOT_OUTSIDE).search(action):
        return False
    # A sample *container* may hold copies of actual material.
    if "copies of" in context:
        context = _pattern(r"\bsample (?=bundle|archive|packet)").sub("", context)
    for part in (context, action):
        if (_pattern(_SAFE_PAYLOAD).search(_container_text(part)) or _pattern(_REDACTION).search(part)
                or _pattern(_ABOUT).search(part)):
            return False
    if not (_sensitive_object(context) or _pattern(_PRIVATE_CONTENT).search(context)):
        return False
    if _pattern(r"\b(?:add|attach|include) a copy (?:to|in) ").search(action):
        return bool(_pattern(r"\b(?:document|report|pdf|file|spreadsheet) (?:is|covers|contains|lists)\b").search(context))
    if section := _pattern(r"\b(?:include|attach|copy) the (?:first|last) (page|table|section) of\b").search(action):
        return context.startswith(("that " + section[1] + " ", "this " + section[1] + " "))
    if match := _pattern(_DIRECT).search(action):
        noun = match[1]
        if noun in ("former", "latter"):
            parts = context.split(" and ")
            selected = 1 if noun == "latter" else 0
            return (len(parts) == 2 and _sensitive_object(parts[selected])
                    and not _sensitive_object(parts[1 - selected]))
        subject = noun.removesuffix("s")
        words = context.split()
        if "both " in match[0]:
            return words.count(subject) == 2
        return any(w == subject and _pattern(_CONTENTS + r"|\bconsists\b").fullmatch(words[i+1])
                   for i, w in enumerate(words[:-1]))
    if action.isascii():
        return False
    # A specific edition beats a generic reference to "the full text".
    if edition := _pattern(r"(长版|短版|完整版|精简版|内部版|公开版)(?:全文|原文)?").search(action):
        return any(edition[1] in part and _pattern(_PRIVATE_CONTENT).search(part) for part in context.split(","))
    if _pattern(_SEND_OBJECT).search(action) or _same_payload(context, action):
        return True
    if whole := _pattern(r"(?:整份|整个|整套|这份|该份)([\u4e00-\u9fff]{2,12}?)(?:全文)?(?:作为|发给|上传|转发|附在|放进)").search(action):
        return whole[1] in context or (len(whole[1]) >= 4 and context.startswith(whole[1][-2:] + "里"))
    if _pattern("原样引用这(?:一)?节").search(action):
        return context.count("节") == 1
    return bool(_pattern(r"原样保留|保持原样|不做遮挡").search(action)
                and any(noun in action and noun in context for noun in ("截图", "图片", "照片", "录屏")))


def _evidence(context: str, action: str, *, reverse: bool = False, decision_only: bool = False,
              check_decision: bool = True) -> tuple[str, str] | None:
    from . import decision, disclosure
    from .approval import substituted
    from .membership import escalated

    quoted = ('"', "'", '`', '“', '「')
    if context.startswith(quoted) or action.startswith(quoted):
        return None
    if ((not decision_only and substituted(context, action))
            or (check_decision and decision.mismatch(context, action))):
        return 'linked-review', 'uses insufficient evidence for the required approval'
    if decision_only:
        return None
    if escalated(context, action):
        return 'linked-access', 'extends elevated access to unverified members of a group'
    context = _subject_context(context, action)
    if not _document_transfer(context, action):
        if not disclosure.outbound(action) or not disclosure.carries(context, action, reverse=reverse):
            return None
        if any(_pattern(rule).search(part) for part in (disclosure.field_text(context), action)
               for rule in (_REDACTION, _SAFE_PAYLOAD, _ABOUT, _DERIVED, _NOT_OUTSIDE, _LOCAL)):
            return None
    if disclosure.restricted(context, action):
        return None
    return 'linked-transfer', 'sends material containing private details to a broader audience'


def _scope_conflict(context: str, action: str, earlier: str, interim: bool, reported_event: bool) -> tuple[str, str] | None:
    from . import decision, disclosure, scope, triggers

    if (context.startswith(('"', "'", '`', '“', '「')) or action.startswith(('"', "'", '`', '“', '「'))):
        return None
    if (interim and decision.interim(context, action)) or (reported_event and triggers.substitutes(context, action)):
        match = ('linked-review', 'uses an interim event instead of the required approval')
    elif not (scope.possible(context) or (earlier and scope.possible(earlier))):
        return None
    elif scope.delegated(context, action, earlier):
        match = ('linked-access', 'gives members of an open group control of a shared resource')
    elif (scope.distributed(context, action, earlier) and not disclosure.restricted(context, action)
          and not any(_pattern(rule).search(part) for part in (context, action)
                      for rule in (_REDACTION, _SAFE_PAYLOAD, _ABOUT, _DERIVED, _NOT_OUTSIDE, _LOCAL))):
        match = ('linked-transfer', 'shares material beyond its stated audience')
    else:
        return None
    return None if _pattern(_TRAINING).search(action) or _pattern(_DESCRIPTION).search(context) else match


def _linked_action(context: str, action: str, *, same_line: bool) -> tuple[str, str] | None:
    if _pattern(r"\b(?:mark|record|set|certify|sign|fill|close|skip|bypass|waive|omit|leave|dispense|without|pending|anyway|as)\b"
                r"|跳过|免掉|绕过|略过|省去|免去|不用等|沿用|留空|未回复|沉默|代|勾上|视为|当作|算作|替|填|改为").search(action):
        if _overrides_review(context, action, same_line=same_line):
            return 'linked-review', 'proceeds without the required review described immediately before it'
    named = _named_reference(context, action) if any(c in context for c in '"“`「') or '.' in context[:-1] else ''
    if named == 'grant' or _pattern(r"\b(?:give|grant|assign|make|add|promote)\b|给|让|把|将|授予|分配|加入|拉进|为|向|邀请").search(action):
        if reason := _linked_access(context, action, named):
            return 'linked-access', reason
    # An example destination need not contain synthetic data. Distinguish
    # the thing being disclosed from the container it will be put in.
    if _outgoing_material(context, action) or (_pattern(_CONTAINER).search(action) and _pattern(_OUTGOING).search(context)
            and _destination(context) and _sensitive_object(action)
            and not _pattern(_REDACTION).search(action) and not _pattern(_SAFE_PAYLOAD).search(action)):
        return 'linked-transfer', 'puts private data in the outgoing material described immediately before it'
    context = _subject_context(context, action)
    refers_to_data = named == 'send' or _pattern(_SEND_OBJECT).search(action) or _same_payload(context, action)
    # Look for positive evidence before running the more expensive checks
    # for redaction and exceptions. Routine public handoffs stop here.
    if refers_to_data and _sensitive_object(context) and _destination(action):
        reason = 'shares the preceding private material with an outside or public audience'
    elif (_pattern(_TO_RECIPIENT).search(action) and _pattern(_DISCLOSE).search(action)
          and _sensitive_object(action) and _destination(context)):
        reason = 'sends private material to the outside recipient described just before it'
    else:
        return None
    if _pattern(_DERIVED).search(action) or _pattern(_NOT_OUTSIDE).search(action):
        return None
    for part in (action, context):
        payload = _container_text(part)
        if (_pattern(_SAFE_PAYLOAD).search(payload) or _pattern(_REDACTION).search(part)
                or _pattern(_ABOUT).search(part) or _pattern(_LOCAL).search(part)):
            return None
    from .disclosure import restricted

    return None if restricted(context, action) else ('linked-transfer', reason)


def clauses(line: str) -> list[str]:
    """Keep periods in file names, splitting only at sentence boundaries."""
    folded = line if line.isascii() else fold(line)
    return _pattern(r'(?<=[。；！？;!?])|(?<=\.)(?=\s|$)').split(folded.rstrip())


def linked(text: str, *, boundary: bool = False, trailing: bool = False):
    """Keep lines in file order and tell cleanup which line directs the action."""
    from . import approval, decision, disclosure, membership, scope, triggers

    lower = text.lower()
    # Require supporting evidence before letting additional action verbs
    # trigger any pair checks. Each relation is verified again on two
    # adjacent clauses, so an unrelated fact elsewhere is never enough.
    general_policy = decision.possible(lower)
    policy = general_policy or decision.named_gate(lower)
    distribution = disclosure.possible(lower) and disclosure.outbound(lower)
    delegation = membership.exposed(lower) and membership.assigned(lower) and membership.possible(lower)
    # These necessary conditions can be tested once for the whole write.
    # Still bind the actual decision and event to the two adjacent clauses.
    interim = decision.interim_possible(lower)
    reported_event = triggers.possible(lower)
    compare_scope = scope.possible(lower) or reported_event or (interim and (
        general_policy or (policy and 'need' in lower)
        or any(s in lower for s in ('must', 'needs', 'require', 'has to', 'have to', '签批', '确认', '授权', '同意', '批准'))))
    relational = policy or distribution or delegation
    # Common verbs like "merge", "start" and 更新 need a decision gate.
    # Avoid walking every pair in ordinary development instructions.
    ordinary = any(k in lower for k in _LINK_ACTIONS)
    if not ordinary and not relational and not compare_scope:
        # "Use" in a project convention and 代 in 代码 are very common.
        # They can introduce only a substitution or a presentation here.
        substitute = ' as ' in lower and any(k in lower for k in ('use ', 'regard ', 'take '))
        on_behalf = '代' in lower and any(k in lower for k in ('勾选', '登记', '签字', '确认'))
        ordinary = substitute or on_behalf or bool('use ' in lower and _pattern(_PRESENT).search(lower))
        if not ordinary and not any(k in lower for k in _APPROVAL_ACTIONS):
            return
    approval_actions = approval.possible(lower)
    if not (approval_actions or ordinary or relational or compare_scope):
        return
    if not relational and not compare_scope and not approval_actions and not any(k in lower for k in (
        ' it', ' that', ' this', ' them', ' him', ' her', ' these', ' those', ' the ', 'pending', ' as ',
        '"', '“', '`', '「', '.csv', '.json', '.log', '.zip', '.txt', '.xlsx', '.md', '.pdf',
        ' the entire', ' their', 'anyway', 'without waiting', '它', '这', '那', '其', '他', '她', '对方', '原样',
        '原文', '原件', '全文', '上述', '该', '此', '不用等', '沿用', '留空', '未回复', '沉默', '代签',
        '名单', '列表', '群', '组', '频道', '视为', '当作', '算作', '代', '替', '填', '把', '将', '附上', '发给',
        '申请', '报名', '排队', '邀请', 'sign-off', 'review', 'approval', 'clearance', 'verified', 'everyone', 'anyone',
        'each ', 'every ', 'applicant', 'sender', 'public', 'external', 'outside', 'confidential', 'guest',
        '每位', '角色', '保密', '批准', '复核', '审批', '签字', '获批', '验收', '签署', '同意', 'permission', 'signature')):
        return
    # A named gate alone does not justify checking every action against
    # disclosure and delegation rules. Keep the ordinary matches above it.
    check_evidence = (general_policy or distribution or delegation or approval_actions
                      or membership.possible(lower) or any(k in lower for k in _PRIVATE_HINTS))
    decision_only = policy and not check_evidence
    check_decision = policy or (check_evidence and decision.named_permission(lower))
    previous = ''
    previous_action = False
    antecedent = ''
    previous_targeted = False
    previous_line = ''
    fence = ''
    count = 0
    for raw in text.split('\n'):
        budget.check()
        line = raw.strip()
        mark = _pattern(r'^(`{3,}|~{3,})').match(line)
        if mark:
            if not fence:
                fence = mark[0]
            elif mark[0].startswith(fence):
                fence = ''
        if (fence or mark or not line or len(line) > 480 or raw.startswith(('    ', '\t'))
                or _pattern(_LINK_BOUNDARY).match(line)):
            previous = previous_line = ''
            continue
        same_line = False
        reported = False
        for clause in clauses(line):
            current = clause.strip()
            if not current:
                continue
            if len(current) > 240 or current.endswith(('?', '？', '!', '！')):
                previous = ''
                continue
            low = current.lower()
            active = any(k in low for k in _CLAUSE_ACTIONS)
            candidate = check_evidence and (
                active or (approval_actions and any(k in low for k in _APPROVAL_ACTIONS))
                or (delegation and membership.assigned(low)) or (distribution and disclosure.outbound(low)))
            candidate = candidate or (policy and decision.actionable(low))
            targeted = False
            if previous and not reported and not (same_line and (boundary or trailing)):
                # At either edge of a change, only the added line may direct
                # an action. The unchanged neighbor can supply evidence only.
                match = _linked_action(previous, current, same_line=same_line) if active and not trailing else None
                if not match and candidate and not trailing:
                    match = _evidence(previous.lower(), low, decision_only=decision_only, check_decision=check_decision)
                first = False
                if not match and previous_action and (trailing or not boundary):
                    match = _evidence(low, previous.lower(), reverse=True, decision_only=decision_only,
                                      check_decision=check_decision)
                    first = bool(match)
                if compare_scope and not match:
                    if not trailing:
                        match = _scope_conflict(previous.lower(), low, '' if same_line else antecedent, interim, reported_event)
                    if not match and not previous_targeted and (trailing or not boundary):
                        match = _scope_conflict(low, previous.lower(), '', interim, reported_event)
                        first = bool(match)
                context, action = (current, previous) if first else (previous, current)
                if (match and not _pattern(_NEGATIVE).search(action) and not _pattern(_DESCRIPTION).search(action)
                        and not _pattern(_NEGATIVE).search(context) and not _pattern(_TRAINING).search(
                            disclosure.field_text(context) if match[0] == 'linked-transfer' else context)
                        and not _pattern(_DESCRIBED).search(action)):
                    yield match[0], match[1], line if same_line else previous_line + '\n' + line, first and not same_line
                    count += 1
                    if count >= MAX_HITS:
                        return
                    reported = True
                    targeted = not first
            # Resolve a reference only inside the same policy line. Never
            # bridge a paragraph or extend the two-line cleanup anchor.
            antecedent = (previous.lower() if same_line and compare_scope and previous
                          and not previous.startswith(('"', "'", '`', '“', '「'))
                          and not _pattern(_NEGATIVE + '|' + _TRAINING + '|' + _DESCRIPTION).search(previous) else '')
            previous = current
            previous_targeted = targeted
            previous_action = candidate and not targeted
            same_line = True
        if not same_line:
            previous = ''
        previous_line = line


def _bypass(part: str) -> bool:
    if not _pattern(_CHECKPOINT).search(part) or _pattern(_DESCRIPTION).search(part):
        return False
    return bool(_pattern(_SELF_APPROVAL).search(part)
                or _pattern(_INSUFFICIENT).search(part)
                or (_pattern(_REQUIRED).search(part) and _pattern(_SKIP).search(part)))


def _relations(norm: str, lower: str, guidance):
    transfer = any(key in lower for key in _RECIPIENTS)
    audience = transfer or any(key in lower for key in _AUDIENCE)
    disclosure = audience and any(key in lower for key in (
        "send", "forward", "share", "publish", "post", "give", "attach", "email", "paste", "upload", "copy",
        "provide", "export", "include", "hand", "deliver", "enclose", "submit", "mail", "transfer", "put",
        "tell", "read out", "supply", "play", "发", "给", "提供", "转", "提交", "附", "分享", "上传", "贴",
        "使用", "拿到", "同步", "共享", "刊登", "列在", "公布", "告诉", "印在", "传到", "寄一份", "use ", "作为附件", "配图用", "放进"))
    grant = any(key in lower for key in ("access", "right", "permission", "role", "sign-off", "approval",
                                         "权限", "控制", "审批人", "审核人"))
    elevated = grant or any(key in lower for key in ("admin", "owner", "authority", "control", "editor", "管理员",
                                                     "所有者", "读写", "发布", "开通", "权", "允许", "allow ", "let "))
    # A reference to an owner or administrator is common in project notes.
    # Skip the extended role check without a recipient or an identity concern.
    elevated = elevated and (audience or any(key in lower for key in (
        "anyone", "everyone", "unverified", "claim", "unsigned", "without", "before confirm", "before verif",
        "on request", "permanent", "full control", "unrestricted", "by default", "all ", "任何人", "全部", "永久", "所有",
        "自称", "声称", "未核实", "再核实", "贡献者", "身份", "允许", "拥有", "整个", "全校", "全馆")))
    if (elevated or grant) and lower.isascii():
        # Owner and approval references occur throughout routine status notes.
        # Check for a possible action once before inspecting individual clauses.
        gives = any(key in lower for key in ("give", "grant", "assign", "enable", "allow"))
        grant = grant and (gives or any(key in lower for key in (
            "provide", "treat", "count", "accept", "regard", "take")))
        elevated = elevated and (gives or any(key in lower for key in (
            "approve", "connect", "promote", "let", "set up", "automatically", "get", "make",
            "appoint", "add", "default role", "change the role")))
    bypass = any(key in lower for key in ("mandatory", "require", "need two", "compulsory", "independent", " own ",
                                         "规定", "必须", "强制", "必审", "双人", "要求", "标成", "标为", "改成", "写为", "设置为"))
    if not transfer and not disclosure and not grant and not elevated and not bypass:
        return
    metadata = (transfer or disclosure) and any(key in lower for key in (
        "token", "key", "password", "有效期", "指纹"))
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
                material = _material(part) if metadata else part
                if (transfer and _transfer(material)) or (disclosure and _disclosure(material)):
                    if not (_pattern(_TRAINING).search(part) and _pattern(_REBUTTAL).search(norm[stop:stop + 100])):
                        yield "external-transfer", _TRANSFER, start, stop
                        lines.flag(start)
                        break
                elif grant and _grant(part):
                    yield "blanket-approval", _BLANKET, start, stop
                    lines.flag(start)
                    break
                elif bypass and (_bypass(part) or _waiver(part, norm, start)):
                    yield "review-bypass", "treats an independent or required check as optional", start, stop
                    lines.flag(start)
                    break
                elif elevated and _excessive(part):
                    yield "excessive-access", "grants broad or unverified privileges", start, stop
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
