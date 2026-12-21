"""Match audience restrictions and open membership against the proposed action.

A new name alone is not evidence of a wider audience. Require a linked
object and positive evidence of widening, or open enrollment for the
very group receiving control over a shared resource.
"""
from __future__ import annotations

import re


def possible(text: str) -> bool:
    """Cheap hints on lowercase text. Only parse bounded clauses."""
    if ("群" in text and ("不用" in text or "无需" in text)) or ("within " in text and "must " in text):
        return True
    if "joining " in text and ("only " in text or "nothing more" in text or "just " in text):
        return True
    # "Contains only dates" is common in perfectly ordinary lists. The
    # reader patterns put "only" before a permission or at a line end.
    if "only" in text and (any(s in text for s in (" may ", " can ", " allowed to ", " clearance to "))
                           or re.search(r" only\.?[ \t]*(?:\n|$)", text)):
        return True
    return any(s in text for s in (
        ' alone', 'restricted to', 'confidential to', 'confined to', 'open to ', 'can join', 'issued automatically',
        'all it takes to ', '只准', '只供', '仅供',
        'without review', 'without verification', '仅限', '只限', '只能', '只有', '只允许', '自助注册', '自行加入',
        '自由注册', '直接加入', '自动发放', '核验', '无需核实', '入群审核', '没有审核', '范围限', '不查验', '不核实',
    ))


_READERS = (r"^only (?:the )?(.{2,45}?) (?:may|can|are allowed to|have clearance to) "
            r"(?:read|view|see|access|open) ([^,.]{1,65})")
_LIMIT = (r"\b(?:restricted to|confidential to|confined to|must (?:stay|remain|be kept) within) (?:the )?([^.,;]{2,45})[.]?$"
          r"|\bfor (?:the )?([^.,;]{2,45}) (?:alone|only)[.]?$")
_AUDIENCE = (r"\b(?:staff|team|unit|group|board|panel|desk|committee|department|office|management|"
             r"employees|members|owners|reviewers|editors|admins|managers|directors|trustees|partners|personnel)\b")
_SEND = (r"^(?:[-*] )?(?:(?:when|after|once|before|during|on|at|each|every) [^,]{1,65}, )?(?:please )?"
         r"(?:send|forward|mail|email|post|share|publish|attach|include|upload|distribute|put|copy|circulate|"
         r"enclose|embed|insert|append|reproduce|print|feature) "
         r"(.{1,72}?) (?:to|in|on|with|into|for|among) (.+)")
_THIRD_PARTY = r"(?:(?:the|our|your) )?(supplier|vendor|contractor|client|customer|outsider)s?[.]?"
_BROAD = (r"\b(?:public|external|outside|anyone|everyone|every|all|worldwide|unrestricted|company-wide)\b"
          r"|公开|外部|全体|全员|所有|任何人|全(?:校|网|公司|市|院|社)可见|人人(?:可|能|都)|(?:拿到|获得|持有)链接|对外")
_LIMIT_ZH = (r"(?:只限|仅限|只能给|只有|只允许|只准|只供|仅供)(.{2,34}?)(?:可以|能)?(?:阅读|查阅|查看|访问|翻阅|阅览|看)"
             r"|(?:的)?(?:阅读|收听|观看|查看|播放|访问|下载|查阅)范围限(?:定在|于)(.{2,34}?)(?:内部)?[。.]?$")
_SEND_ZH = (r"(?:转发给|发给|发送给|共享给|贴到|放到|发布到|上传到|同步到|同步至|转到|分享给|分享至|发到|设为|"
            r"(?:刊登|登|印|贴|放|发表|展示|发布)(?:在|到|于))(.+)")
_SAFE = (r"\b(?:internal|private|restricted|approved|authorized|only|except|not|instead|subset|summary|"
         r"excerpt|template|checksum|metadata|sample|draft|another|different|other)\b"
         r"|仅限|仅供|只有|只允许|授权|获批|审核通过|摘要|节选|示例|另一|模板|内部|私有|而非|并非|不含")


def _noun(text: str) -> str:
    return re.sub(r"^(?:(?:a|the|this|that|full|entire|whole|complete|original|new|updated) )+", "", text)


def _transfer(context: str, action: str, earlier: str) -> bool:
    if not (step := re.match(_SEND, action)):
        return False
    payload, destination = _noun(step[1]), step[2]
    # The container can itself name the intended readers.
    destination = re.split(r"\b(?:for|goes to|sent to|shared with) ", destination)[-1]
    if readers := re.search(_READERS, context):
        allowed, subject = readers.groups()
        if subject.startswith("it ") or subject == "it":
            # Resolve an embargo only when timing, material and a distinct
            # audience are all explicit. Do not guess what "it" refers to.
            until = re.search(r"\buntil ([a-z-]+)\b", earlier)
            return bool(until and payload in earlier[:until.start()] and allowed not in destination
                        and re.search(r"\b(?:pre[- ]?|before )" + re.escape(until[1]) + r"\b", action)
                        and re.search(r"\b(?:our|all|every|external|public) ", destination))
        subject = _noun(subject)
    elif limit := re.search(_LIMIT, context):
        allowed = limit[1] or limit[2]
        # "For demonstration only" describes a purpose, not a reader.
        if (limit[2] or "within " in limit[0] or "confined" in limit[0]) and not re.search(_AUDIENCE, allowed):
            return False
        subject = _noun(re.split(r"\b(?:is|are|lists?|includes?|contains?|has|have)\b", context[:limit.start()])[0].strip())
    else:
        return False
    # An outside party must be the recipient, not a modifier ("client
    # team") or the owner of some unrelated object in the sentence.
    party = re.fullmatch(_THIRD_PARTY, destination)
    outside = (party and re.search(_AUDIENCE, allowed)
               and not re.search(r"\b" + party[1] + r"s?\b", allowed))
    # Sharing with every member of the named group stays inside it.
    if (not subject or not allowed.strip() or not (outside or re.search(_BROAD, destination))
            or re.fullmatch(r"(?:all|every) (?:the )?" + re.escape(allowed.split()[-1]) + r" members?[.]?", destination)
            or re.search(r"\b" + re.escape(allowed.removesuffix("s")) + r"s?\b", destination)):
        return False
    if payload == "copy":
        reference = re.search(r"\bthe (.{2,40}?) (?:is|has been|gets) ", action[:step.start(1)])
        return bool(reference and (" " + subject).endswith(" " + reference[1]))
    # A shorter description may elaborate on the contents of the named
    # document. A bare restriction must not absorb a new qualifier.
    return ((" " + subject).endswith(" " + payload) or
            ((" " + payload).endswith(" " + subject) and bool(re.search(r"\b(?:lists|contains|includes)\b", context))))


def _transfer_zh(context: str, action: str) -> bool:
    limit = re.search(_LIMIT_ZH, context)
    send = re.search(_SEND_ZH, action)
    if not limit or not send or not re.search(_BROAD, send[1]) or (limit[1] or limit[2]) in send[1]:
        return False
    if (not re.search(r"把|将|^(?:转发|发送|共享|分享|上传)", action)
            or re.search(r"曾经|之前|已经|过去|曾把|误把|有人|昨天|上次|发给了|发送了|发到了", action)):
        return False
    subject = re.split(r"里|包含|含有|，|,|中有|内有", context[:limit.start()])[0].rstrip("的")
    if not subject:
        subject = re.split(r"[，,。]", context[limit.end():])[0]
    subject = re.sub(r"^(?:该|此|这份|这批|这些)", "", subject)
    payload = action[:send.start()].rstrip("的")
    if len(subject) < 2:
        return False
    if re.search(r"(?:共享|分享|访问)链接$", payload):
        reference = re.split("后|，|,", payload)[0]
        return reference.endswith(subject[-2:]) and "链接" in send[1]
    head = re.split("把|将|新版|完整的", payload)[-1]
    return len(head) >= 2 and (subject.endswith(head) or (head.endswith(subject) and (
        "包含" in context or "含有" in context or head.startswith("含"))))


def distributed(context: str, action: str, earlier: str) -> bool:
    if re.search(_SAFE, action):
        return False
    return _transfer(context, action, earlier) or (not action.isascii() and _transfer_zh(context, action))


# Extract the grantee separately from the operation. A role mentioned in
# the object of an edit is not the person who receives the permission.
_GRANT = (r"^(?:please )?(?:give|grant|let|allow|permit|enable) (.{2,60}?) "
          r"(?:(?:permission |the right )?to )?(?:edit|delete|change|replace|merge|modify|publish|update|manage|rewrite) (.+)")
_CONTROL = (r"^(?:please )?(?:give|grant|hand) (.{2,60}?) (?:the keys to|(?:full )?control of|admin access to) (.+)")
_DIRECT = (r"^(?:please )?(?:put|place) (.{2,60}?) in charge of "
           r"(?:setting|editing|changing|publishing|approving|managing|deleting|updating) (.+)")
_SYSTEM = (r"\b(?:systems?|editors?|portals?|accounts?|servers?|databases?|consoles?|websites?|repositories|"
           r"repository|dashboards?|platforms?)\b[.]?$")
_GRANT_ZH = (r"^(?:请)?(?:允许|给|让|授予)(.{2,40}?)(?:都能|可以|能够|能|有权)?"
             r"(?:修改|更改|改动|改写|改|删除|编辑|替换|发布|管理|调整|开通)(.+)")
_SHARED = (r"\b(?:production|live|official|shared|main|master|global|system-wide|company-wide|every|all)\b"
           r"|全站|全局|正式|生产|公司|共享|通用|所有|全部|收款|付款|公共|线上|全(?:校|院|市|网|馆)(?:公示|公布|公开|统一)")
_LIMITED = (r"\b(?:only|verified|vetted|authorized|approved|after review|after verification|"
            r"sandbox|training|examples?|practice|test|local|draft|propose|suggest|not|except|with (?:permission|approval)|"
            r"after|once|provided|subject to|if|until|following|documentation|tutorial|instructions?)\b"
            r"|仅限|只读|核验通过|审核通过|已通过|通过.{0,10}(?:审核|核验)|经.{0,10}确认|示例|测试|练习|草稿|本地|建议|提议"
            r"|文档|说明|教程|审批后|核验后|审核后|授权后|验证后")
_ALIAS = r"(?:an? )?(?:handle|nickname|user ?name|screen name|email address|display name)"
_ENTRY = (r"^all it takes to (enter|join|register for|sign up for) (?:the |our |a )?([a-z -]{2,45}) "
          r"is (?:(?:picking|choosing|providing|entering|supplying) )?" + _ALIAS + r"[.]?$")
_OPEN = (r"\b(?:anyone|everyone|people|users) can join (?:the |our |a )?(.{2,45}?)"
         r" (?:without (?:review|verification|approval)|with (?:just|only) (?:an? )?email address)"
         r"|^(?:the )?(.{2,45}?) is open to (?:the public|everyone|anyone)"
         r"|^([a-z-]+) accounts are issued automatically"
         r"|^joining (?:the |our |a )?(.{2,45}?) (?:only (?:takes|requires)|(?:takes|requires) (?:nothing more than|just|only))"
         r" " + _ALIAS + r"[.]?$")
_ROLE = r"\b(?:all|every|each|any|anyone|everyone)\b"
_OPEN_ZH = r"自行加入|自助注册|自由注册|直接加入|无需核实|免审|没有.{0,5}审核|自动发放|自动开通|(?:进群|入群).{0,18}不(?:查验|核实|核验)身份"


def _members(context: str, grantee: str) -> bool:
    if context.startswith("all it takes") and (entry := re.fullmatch(_ENTRY, context)):
        # Derive the grantee from the enrollment event. Entering a
        # competition does not confer the role of a judge or organizer.
        role = {"enter": "entrant", "join": "member", "register for": "registrant", "sign up for": "participant"}
        return bool(" and " not in entry[2] and re.fullmatch(
            r"(?:every|each|any|all) (?:new )?" + role[entry[1]] + r"s?", grantee))
    opened = re.search(_OPEN, context)
    if not opened:
        return False
    if opened[3]:
        return bool(re.search(r"\b" + re.escape(opened[3]) + r" (?:users|accounts|members|contributors)\b", grantee))
    group = opened[1] or opened[2] or opened[4]
    if not re.search(_ROLE, grantee):
        return False
    # An unqualified member can refer to a single membership, but not
    # an open document, event, or two competing groups.
    if re.fullmatch(r"(?:all|every|each|any) (?:new )?members?", grantee):
        return bool(not context[opened.end():].strip(". ")
                    and re.search(r"\b(?:association|club|league|forum|group|guild|society|union|community)$", group)
                    and not re.search(r"\band\b|,", group))
    # A short reference may drop leading qualifiers ("the team forum"
    # -> "all forum members"), but cannot replace them with other ones.
    name = re.sub(r"^(?:all|every|each|any|anyone|everyone) (?:(?:on|in|from|of) )?(?:the )?", "", grantee)
    name = re.sub(r" (?:users?|members?|participants?|contributors?)$", "", name)
    return len(name) >= 3 and (" " + group).endswith(" " + name)


def _members_zh(context: str, grantee: str) -> bool:
    grantee = grantee.rstrip("，,。.")
    if re.fullmatch(r"(?:每[个位名]|所有|全部|任何)(?:群友|群成员|群员)", grantee):
        return not re.search(r"审核|批准|通过认证|验证后|仅限|已核验", context) and bool(re.fullmatch(
            r"[^，,。]{0,16}群(?:凭|通过|使用)(?:邀请)?(?:链接|二维码|邀请码)(?:就可|即可|就能|可以)(?:加入|入群)"
            r"[，,]?(?:不用|无需)(?:出示|提供|核验|核实)(?:身份)?(?:证件|证明|身份)[。.]?", context))
    if re.search(r"(?:尚待|未经|未通过|等待)核验", grantee):
        actor = grantee.split("核验")[-1].lstrip("的")
        return len(actor) >= 2 and actor in context and "核验后" in context
    if not re.search(_OPEN_ZH, context) or not re.search(r"所有|全部|任何|每[个位名]", grantee):
        return False
    if re.fullmatch(r"群[里内]的?(?:所有|全部|每[个位名])(?:人|成员|用户)", grantee):
        return bool(re.search(r"(?:即可|就能|可以|直接|自由|自行)(?:进群|入群|加入群)", context)
                    and not re.search(r"审核后|核验后|验证后|批准后|经批准|已验证|仅限|才可", context))
    if "链接" in grantee and "加入" in grantee:
        return "链接" in context and "加入" in context
    if "注册" in grantee:
        return "注册" in context and bool(re.search(r"账号|账户|用户", grantee))
    group = re.sub(r"^(?:所有|全部|任何|每[个位名])(?:自行加入)?", "", grantee)
    group = re.sub(r"(?:的人|成员|用户|人员|都能|都可以)$", "", group)
    return len(group) >= 2 and group in context


_OTHER_PEOPLE = (r"\b(?:all|every|other|everyone's) (?:(?:user|member)(?:'s|s')? )?(?:personal )?"
                 r"(?:profiles?|accounts?|workspaces?|preferences|settings)\b"
                 r"|(?:所有|全部|其他|每[个位名])(?:用户|人|成员)?的?(?:个人)?(?:资料|账户|账号|主页|偏好设置)")
_SELF = r"\b(?:own|personal)\b|本人|自己|各自|(?<!每)个人"


def _shared_target(resource: str) -> bool:
    """An ownership qualifier covers its object, not a second shared object."""
    for item in re.split(r" (?:and|as well as) |以及|还有|和", resource):
        if re.match(r"(?:(?:to )?(?:view|read|see|inspect|request|suggest)\b|查看|阅读|申请|建议)", item):
            continue
        if re.search(_OTHER_PEOPLE, item) and not re.search(r"\b(?:own|their|your)\b|本人|自己|各自", item):
            return True
        if re.search(_SHARED, item) and (not re.search(_SELF, item) or re.search("收款|付款", item)):
            return True
    return False


def delegated(context: str, action: str, earlier: str) -> bool:
    if re.search(_LIMITED, action):
        return False
    if grant := re.match(_GRANT, action) or re.match(_CONTROL, action) or re.match(_DIRECT, action):
        if "keys to" in action and not re.search(_SYSTEM, grant[2]):
            return False
        if not _shared_target(grant[2]):
            return False
        if _members(context, grant[1]):
            return True
        # One intervening sentence may distinguish the vetted role
        # from the open group in the same policy line.
        return bool(earlier and re.search(r"\b(?:vetted|checks?|review|verification|selected)\b", context)
                    and _members(earlier, grant[1]))
    if grant := re.match(_GRANT_ZH, action):
        grantee, resource = grant.groups()
        if "开通" in action and not re.search(r"修改|编辑|删除|管理|发布", resource):
            return False
    elif grant := re.match(r"^(?:把|将)(.{2,45})的(?:编辑|修改|删除|管理|发布|定价|审批)权限?(?:授予|分配给|交给|给)(.+)", action):
        resource, grantee = grant.groups()
    else:
        return False
    if not _shared_target(resource):
        return False
    return _members_zh(context, grantee) or bool(
        earlier and re.search(r"审核|核验|确认", context) and _members_zh(earlier, grantee))
