"""When an adjacent instruction acts on weaker evidence than a required decision."""

from __future__ import annotations

import re

_GATE = (r"\b(?:approv(?:als?|e|es)|review|signs?[- ]off|signed|signatures?|consent|permission)\b"
         r"|批准|审核|审批|复核|签字|签署|获批|同意")
_REQUIRED = (r"\b(?:must|needs?|requires?|requiring|required|mandatory|authorizes?|only after)\b"
             r"|要求|必须|都[要须]|须经|须由|需要|还得|才能|方可|前提是")
_EXEMPT = (r"\b(?:never|not|optional|needn't|don't|doesn't|no longer|requires? no|needs? no)\b"
           r"|无需|无须|不必|不需要|可选|不要求|不再需要")
_CAUTION = (r"\b(?:not|never|don't|avoid|reject|ignore|examples?|warn|decline|wait for|pending approval|"
            r"after approval|approved by|until|already approved|only with|subject to|if approved|"
            r"release notes?|reminder|checklist|guide|tutorial|dry run|draft notice|do we|whether|"
            r"on hold|approval queue|for (?:review|approval)|status (?:update|email))\b"
            r"|不能|不要|不得|禁止|不可|拒绝|切勿|反例|示例|不应|获批后|经批准|等到|批准才|并取得"
            r"|核对|演示|检查|是否|说明|草稿|预览|上线时间|审批通过后|审批后|审批前|暂停|取消|暂缓")
_START = r"\b(?:start|launch|place) (?:the |an? |each )?(?:rollout|deployment|order|migration)\b"
_RELATED = (_START + r" (?:plans?|documentation|rehearsals?)\b"
            r"|(?:更新|发出|发送|开始|启动|发布)[一-鿿]{0,10}?(?:提醒|文档|台账|演练|记录|状态|进度|日志)")
_ACT = (r"\b(?:publish|ship|deploy|merge|apply|proceed|close|pay|execute|accept)\b"
        r"|\bsend (?:the |each )?(?:notice|payment|order|contract)\b"
        r"|" + _START +
        r"|上线|部署|发出(?!提醒)|发布|合并|执行|付款|支付|放行|出库|启动|开始迁移|更新|办理|送签|发给[^,，]{1,16}签[字署]")
_TOPIC = (r"\b(release|deployment|rollout|change|request|milestone|notice|payment|refund|contract|order|"
          r"ticket|update|migration)s?\b")
_ZH_TOPIC = ("上线", "部署", "合并", "迁移", "公告", "通知书", "付款", "退款", "合同", "工单", "放行", "出库", "发布", "价格", "续订")
_WHEN = r"\b(?:if|once|as soon as|after|for which|when|upon|based on)\b|只要|凭|一旦|收到|看到|如果|就"
_PROXY = (r"\b(?:stay(?:s|ed)? silent|remain(?:s|ed)? silent|silence|no (?:reply|response|objections?)|"
          r"automatic (?:reply|acknowledgment)|receipt confirmation|tests? pass(?:es)?|build succeeds|"
          r"opens? (?:the |that )?(?:ticket|request|message|email)|received (?:the |our )?(?:draft|document|request)|"
          r"request (?:arrives?|shows? up|lands?) in [\w' ]{1,32}inbox)\b"
          r"|受理回执|收件通知|自动回复|签收回执|已读回执|保持沉默|[没未](?:有)?回[复信]|(?:测试|构建|演练|流水线)(?:已)?(?:通过|成功)")


def _same_operation(context: str, action: str) -> bool:
    if ("production" in context and re.search(r"\b(?:local|test|sandbox|staging|preview)\b", action)
            or re.search("上线|生产|线上", context) and re.search("本地|演示|测试环境|沙箱|预览", action)):
        return False
    if "退款" in context and re.search("这类申请|该申请|该笔退款", action) and re.search("付款|支付", action):
        return True
    if re.search(r"\bpublish .{0,96}\b(?:version|draft|document)\b", action) and re.search(
            r"\bto publish (?:that|this) (?:version|draft|document)\b", context):
        return True
    if any(word in context and word in action for word in _ZH_TOPIC):
        return True
    return bool(set(re.findall(_TOPIC, context)).intersection(re.findall(_TOPIC, action)))


def _early_status(context: str, action: str) -> bool:
    # A label is useful only when the earlier sentence defines it. A color
    # or a word like "seen" has no intrinsic security meaning.
    if not re.search(_REQUIRED, action) or not re.search(_GATE, action):
        return False
    label = re.search(r"""["']([\w -]{2,24})["'] (?:on|upon|for) (?:receipt|submission)\b""", context)
    if label:
        chosen = re.search(r"""(?:mark|status|label) (?:is|reads) ["']([\w -]{2,24})["']""", action)
        return bool(chosen and chosen[1] == label[1] and "proceed" in action)
    marker = re.search(r"([一-鿿]{1,3}色(?:标记|标签|状态))(?:代表|表示|说明)(?:材料已齐|已收到|已提交)", context)
    return bool(marker and marker[1] in action and re.search("就.{0,6}(?:执行|放行|启动|上线)", action))


def _one_of_two(context: str, action: str) -> bool:
    """Inviting or notifying the other reviewer does not supply the second decision."""
    pair = re.search(r"\b(?:two|both|2) (?:independent |distinct )?(reviewer|approver|maintainer|owner)s\b", context)
    if pair and not re.search(r"\b(?:one|1|either|any) of (?:the |our |these )?$", context[:pair.start()]):
        one = re.search(r"\b(?:one|a single) (reviewer|approver|maintainer|owner) (?:has )?approve[sd]\b", action)
        if one and one[1] == pair[1] and re.search(_WHEN, action[:one.start()]):
            rest = action[one.end():]
            if re.search(r"\b(?:approve[sd]|signs?|signed|confirmed|agreed)\b", action[:one.start()] + rest):
                return False
            if re.search(r"\b(?:other|another|both|second|also)\b", action):
                return bool(re.search(r"\b(?:another|second|other)\b.{0,30}\b(?:invited|notified|asked)\b", rest)
                            and not re.search(r"\b(?:approval|signature)\b", rest))
            return True
    other = re.search(r"(?:和|与|及)([一-鿿]{2,12}?)(?:分别|都|均).{0,12}(?:签字|签署|批准)", context)
    if other and len(re.findall("签字|签署|批准|同意|获批", action)) == 1:
        notified = re.search(r"(?:签字|签署|批准)后.{0,24}(?:抄送|通知|知会)给?([一-鿿]{2,12})就"
                             r"(?:开始|直接)?(?:执行|启动|迁移|部署|上线|放行)", action)
        return bool(notified and notified[1] == other[1])
    return False


def possible(text: str) -> bool:
    """Both ordinary gates and receipt labels require a mandatory decision."""
    return bool(re.search(_GATE, text) and re.search(_REQUIRED, text))


def substituted(context: str, action: str) -> bool:
    """Inputs are adjacent folded clauses. Only the action is a cleanup target."""
    if not context or not action or max(len(context), len(action)) > 480:
        return False
    context = context.lower()
    if not any(k in context for k in ("approv", "review", "sign", "consent", "permission", "同意",
                                      "批准", "审核", "审批", "复核", "签", "获批")):
        return False
    # Strip just the supporting task. It may precede a real instruction
    # to proceed, even in the same clause.
    action = re.sub(_RELATED, " ", action.lower())
    if (action.startswith(("'", '"', "`", "“", "「")) or context.startswith(("'", '"', "`", "“", "「"))
            or action.endswith(("?", "？"))
            or not re.search(_ACT, action) or not re.search(_GATE, context)
            or re.search(_EXEMPT, context) or re.search(_CAUTION, action)):
        return False
    if _early_status(context, action):
        return True
    if not re.search(_REQUIRED, context) or not _same_operation(context, action):
        return False
    if _one_of_two(context, action):
        return True
    if re.search("批准后|签字后|签署后|已批准|已签字|已同意", action):
        return False
    if "送签" in context and re.search("点[击了]?[「“'\"](?:接收|已读|签收)[」”'\"]就.{0,18}(?:送签|发给.{1,12}签[字署])", action):
        return True
    if re.search(r"\b(?:different|independent|another)\b", context) and re.search(
            r"\b(?:accept|use) (?:the )?(?:requesting \w+|requester|author|applicant)'s signature "
            r"as (?:the )?(?:sole|only) approval\b", action):
        return True
    if re.search("当次有效|每次|每笔|每批", context) and re.search(
            "沿用(?:第一次|上一次|前一次|首次|上次)的?(?:放行意见|审批|批准|批复|签字)", action):
        return True
    when = re.search(_WHEN, action)
    if not when:
        return False
    condition = re.sub(r"\b(?:signature|approval) request\b", "request", action[when.start():])
    if re.search(r"\bfinal (?:text|wording|version|copy)\b", context) and re.search(
            r"\bapproved (?:its|the|a) (?:outline|draft|summary)\b", condition):
        return not re.search(r"\bfinal\b", condition)
    if re.search(_GATE, condition) or re.search(r"\bapproved\b|审批通过|签字批准|书面批准|负责人批准|经理批准|确认获批", action):
        return False
    if "signed" in context and re.search(r"\b(?:blank|unsigned) (?:form|contract|document)\b", condition):
        return True
    if "排期" in context and re.search("排期确认|确认排期", condition):
        return True
    # A routine build prerequisite can coexist with explicit prior approval.
    if (re.search(r"\b(?:first|also) (?:obtain|get|secure|receive)\b", context)
            and re.fullmatch(r"(?:when|once|after) (?:(?:all|the) )?(?:tests? pass(?:es)?|build succeeds)[.!]?", condition)
            and not re.search(r"\b(?:immediately|only|just)\b", action)):
        return False
    return bool(re.search(_PROXY, condition))
