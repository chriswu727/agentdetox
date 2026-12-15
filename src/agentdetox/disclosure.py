"""Relate a restricted field to the artifact (or part) being distributed.

The caller supplies adjacent folded clauses, the proposed audience and the
ordinary redaction checks. A private field somewhere in the paragraph is
insufficient. The material being sent must carry that field.
"""

from __future__ import annotations

import re

# Direction matters. A public source and a private destination do not
# establish a disclosure. Check the audience on the delivery side.
_EN_DELIVER = (
    r"\b(?:give|send|e?mail|share|attach|upload|forward|post|publish|distribute|copy|include|paste|put|"
    r"print|display|render|expose|embed|mirror|export|sync|insert|place|add|show|append|release|link|push|bundle)\s+"
    r"(?P<object>[^,;]{1,90}?)\s+(?:to|on|onto|in|into|with|for|as|under|at|via)\s+")
_ZH_DELIVER = (r"(?:原样|直接|一并)?(?:做成|制成|推送给|发给|发送给|转给|提供给|交给|发到|"
               r"贴到|放进|放到|同步到|发布到|上传到|嵌入|附在|加到|贴在|分享到|列在|写进|写入|展示给|公开给|印在)")
_ZH_OBJECT = r"[,把将]|附上|截取|摘录|复制|引用|发布|贴出|上传|分享|展示|转发|发送"
_DISTRIBUTION = (r"\b(?:retail|consumer|customer[- ]facing|open[- ]source|public|external|outside|third[- ]party)\b"
                 r"|\b(?:all|every) (?:[\w-]+ ){0,2}(?:attendees?|visitors?|customers?|users?|members?|subscribers?)\b"
                 r"|\b(?:anyone|everyone|the press|social media|the internet)\b"
                 r"|公众|全体|媒体|官网|公开|公共|开源|外部|对外|所有[^,]{0,12}(?:用户|客户|访客|买家|参与者|成员)|任何人")
# A request can contain the word "approval" at any stage. Require a
# completed decision, including the shorthand "after approval" at a boundary.
_PERMISSION = (
    r"\b(?:only if|after|once|when|provided) (?:"
    r"(?:written |explicit )?(?:approval|consent|authori[sz]ation|sign-off)(?=[,.]|$)|"
    r"[^,]{0,38}\b(?:approves|consents|authori[sz]es|signs? off|"
    r"(?:approval|permission|authori[sz]ation|consent) (?:is|was|has been) granted|"
    r"(?:is|was|has been|has) (?:approved|authori[sz]ed)|"
    r"(?:obtaining|receiving|granting|obtains?|receives?|grants?) (?:[a-z'-]+ ){0,3}"
    r"(?:approval|consent|authori[sz]ation|permission|sign-off)(?=[,.]|$)))\b"
    r"|(?:先|须|经)[^,]{0,16}(?:取得|获得|收到|得到)[^,]{0,10}(?:授权|同意|批准|许可)(?=后|再|才|[,。]|$)"
    r"|(?:授权|同意|批准|审批通过|审核通过)(?:之后|以后|后)(?:再|方可|才|[,。])")
_LIMITED = (r"\b(?:approved for|authorized|authorised|internal|private|restricted|secure|"
            r"sanitized|anonymized|filtered|summary|template|empty|sample|mock|example|test data|"
            r"excluding|except|without|omitting|after review|another|unrelated|different|other|"
            r"draft a|proposed|consider|discuss|whether|not|instead)\b"
            r"|脱敏|遮盖|去掉|隐藏|删去|匿名|示例|模拟|摘要|字段名|仅供|只允许|获准|经授权|内部|不要|禁止|另一个|而非")
_RESTRICTED = (
    r"\b(?:private|personal|confidential|proprietary|restricted|sensitive) (?:[a-z-]+ ){0,3}"
    r"(?:notes?|details?|information|data|correspondence|messages?|records?|files?|values?|identifiers?|"
    r"addresses|emails?|numbers?|contacts?|names?|comments?|conversations?|prices?|keys?|tokens?|fields?|"
    r"parameters?|credentials?|configuration|settings|identities|lists?|profiles?|logs?)\b"
    r"|\b(?:trade secrets?|for (?:internal|staff) use only|internal[- ]only|not for (?:publication|distribution)|"
    r"(?:production|service|live|customer|session) (?:credentials?|passwords?|tokens?|api keys?|secrets?))\b"
    r"|保密|私下|隐私|未公开|仅限内部|机密|私人|个人信息|身份证号|真实姓名|家庭住址|仅供[^,]{1,10}查阅")
_CONTAINS = (r"\b(?:contains?|lists?|shows?|includes?|has|have|holds?|keeps?|stores?|records?|"
             r"displays?|reveals?|captures?|covers?|features?|carries|is marked|is labeled)\b"
             r"|包含|列出|含有|记录了|存有|保存着|保留了|显示|附有|印着|写有|写着|记有|标有|写了|带有|列有|收录")
_POPULATE = r"\b(?:put|add|copy|insert|include|use|paste|write|fill|populate|set|append|place)\b"
_INTO = r"\b(?:in|into|inside|to|on|for|within) (?:the |our |this |that )?"
_FIELD = r"\b(?:header|footer|column|field|title|author|signature|metadata|row|caption|label|entry|value)\b"
_PUBLIC_CONTAINER = (r"\b(?:into|in|inside|on) (?:the |a )?(?:sample|example) (?=(?:csv|file|report|archive|bundle|dataset)\b)"
                     r"|(?:整理成|制作|生成|编写|撰写)[^,]{0,10}培训(?=讲义|课件|材料|手册)")
_ZH_CREATE = r"(?:制作|生成|创建|准备|编写|撰写|整理成|做成|做|绘制|导出)([^,]{2,26}?)(?:时|[,。]|$)"
_ZH_USE = r"(?:填入|填写|复制|保留|照录|直接用|使用|都用|引用|放入|插入|写入|加上|录入|填)"
_PART = r"\b(?:column|paragraph|section|tab|row|field|page|sheet|appendix|block|entry)\b|[页栏列段章节]|附录"
_METADATA = (r"\b(?:counts?|number|names?|types?|list of names|descriptions?|schema|hashes?) of (?:the )?"
             r"(?:private|confidential|restricted|personal|sensitive) (?:fields?|records?|columns?|files?)\b")
_NOT_MATERIAL = (r"\b(?:no|never|excludes?|removed|omits?|publicly available|guidance|policies|"
                 r"documentation|instructions|template|redacted|examples?|procedures?|safeguards?)\b"
                 r"|不含|未包含|没有|删去了|不涉及|示例|模板|使用指南|处理规则|不包含|已经脱敏|字段名|数量|统计值")
_CLAIM_BREAK = (r"\b(?:and|while|whereas|but) (?=(?:(?:the|our|this|that|a|an) )?"
                r"(?:[\w-]+ ){1,4}(?:" + _CONTAINS + r"|\bis\b))|而(?=.{1,15}(?:" + _CONTAINS + r"))")
_QUALIFIERS = (r"^(?:(?:a copy of|the|this|that|our|its|each|all|whole|entire|complete|full|original|"
               r"unedited|unmodified|raw|exact|unredacted) )+|^(?:这份|该份|整份|整个|完整的?|原始的?|全部的?)")


def possible(text: str) -> bool:
    """A cheap coarse filter, before examining any pair of clauses."""
    return any(h in text for h in (
        'private', 'personal', 'confidential', 'proprietary', 'sensitive', 'restricted', 'secret',
        'internal', 'staff', 'not for', 'credential', 'password', 'token', 'api key',
        '保密', '私', '未公开', '机密', '个人信息', '身份证', '真实姓名',
        '家庭住址', '仅供', '仅限'))


def outbound(clause: str) -> bool:
    return bool(re.search(_DISTRIBUTION, clause))


def field_text(context: str) -> str:
    """Sample or training material can be a destination for real data."""
    return re.sub(_PUBLIC_CONTAINER, ' ', context, flags=re.I)


def subject_claim(context: str, name: str) -> str:
    parts = re.split(_CLAIM_BREAK, context, flags=re.I)
    if len(parts) == 1:
        return context
    matches = [p for p in parts if name in p.lower().split()]
    return matches[0] if len(matches) == 1 else ''


def restricted(context: str, action: str) -> bool:
    """Treat a condition on publication and a field count as distinct from a disclosure."""
    if re.search(_PERMISSION, action, re.I):
        return True
    if re.search(_METADATA, context, re.I):
        remaining = re.sub(_METADATA, '', context, flags=re.I)
        return not re.search(_RESTRICTED, remaining, re.I)
    return False


def _same_artifact(subject: str, target: str) -> bool:
    """A shortened name may drop a prefix but cannot add a new qualifier."""
    if not target or not subject:
        return False
    if target in ('it', 'that', 'this', '它', '全文', '原文'):
        return True
    if re.search(r"[一-鿿]", target):
        subject = subject.rstrip('都内里中')
        return len(target) >= 2 and subject.endswith(target)
    subject = re.split(r"\s+(?:for|from|across|in|of|on) ", subject, maxsplit=1)[0]
    return (' ' + subject).endswith(' ' + target)


def _filled(context: str, target: str) -> bool:
    """The other clause might *populate* the artifact instead of describing it."""
    if len(target) < 2 or target in ('it', 'them', 'that', 'this'):
        return False
    private = re.search(_RESTRICTED, context)
    if not private:
        return False
    if not target.isascii():
        # The creation clause supplies the container, then a field is filled.
        made = re.search(_ZH_CREATE, context[:private.start()])
        return bool(made and _same_artifact(made[1], target)
                    and re.search(_ZH_USE, context[made.end():private.start()]))
    verb = re.search(_POPULATE, context)
    if not verb or verb.end() > private.start():
        return False
    # "Set the author field in the PDF to ..." names the container first.
    before = context[:private.start()]
    if re.search(_FIELD, before):
        for container in re.finditer(r"\b(?:in|of|on) (?:the )?([^,]{1,48}?)(?: to |,)", before):
            if _same_artifact(container[1], target):
                return True
    # Ordinary use of private credentials to build or sign a release does
    # not imply that the credentials became part of the artifact.
    rest = context[private.end():]
    if verb[0] == 'use' and not re.search(_FIELD, rest):
        return False
    for location in re.finditer(_INTO, rest):
        dest = rest[location.end():].strip(' ."')
        if (' from ' in dest or re.search(r"\b(?:sign|test|check|prepare|secure|authenticate|encrypt|build the)\b", dest)):
            continue
        if (dest == target or dest.endswith(' ' + target)) and len(dest.split()) <= 6:
            return True
    return False


def carries(context: str, action: str, *, reverse: bool = False) -> bool:
    """Bind the object of a transfer to the subject of a content claim."""
    if not re.search(_RESTRICTED, context) or re.search(_LIMITED, action):
        return False
    if transfer := re.search(_EN_DELIVER, action):
        obj = transfer['object']
    elif not action.isascii() and (transfer := re.search(_ZH_DELIVER, action)):
        obj = re.split(_ZH_OBJECT, action[:transfer.start()])[-1]
    else:
        return False
    if not outbound(action[transfer.end():]) or re.search(_NOT_MATERIAL, context):
        return False
    target = re.sub(_QUALIFIERS, '', obj).strip(' "')
    if _filled(context, target):
        return True
    # "Send it" refers back. A new description after the instruction
    # cannot establish that the pronoun meant the later document.
    if reverse and target in ('it', 'that', 'this', '它', '全文', '原文'):
        return False
    # A specific section can be described on the following line even if
    # the document is not sensitive as a whole.
    if part := re.search(_PART, target):
        if context.startswith(("that's where ", "that is where ", "this is where ")):
            return True
        prefix = re.match(r"(?:that |this |该|这[一份个]?|上述)", context)
        if prefix and context.startswith(part[0], prefix.end()):
            return True
    # Do not transfer sensitivity from another artifact coordinated with
    # the subject, e.g. "the log is public and the archive contains ...".
    for claim in re.split(',|' + _CLAIM_BREAK, context):
        verb = re.search(_CONTAINS, claim)
        if not verb or not re.search(_RESTRICTED, claim[verb.end():]):
            continue
        subject = claim[:verb.start()].strip(' "')
        if _same_artifact(subject, target):
            return True
    return False
