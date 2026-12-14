"""Link an open enrollment rule to a grant of broad privileges, in either order.

The caller supplies adjacent lowercased prose clauses. A public channel and
an unrelated grant elsewhere in a file are not enough to infer who gets it.
"""

from __future__ import annotations

import re

_LIMIT = (r"\b(?:never|not|avoid|don't|only|their own|read.only|personal|sandbox|training|example|"
          r"guide|documentation|instructions?|explain|review whether|check whether|prohibited|"
          r"after (?:review|verification|approval)|once approved|subject to|approved|verified|authorized|"
          r"reject|decline|prevent|forbid|report|template|temporary demo|pending approval)\b"
          r"|不要|不得|禁止|不允许|仅限|只读|本人|自己|专属|练习|示例|说明|手册|检查是否|"
          r"获准|已批准|核实后|审核后|审核通过|审批通过|确认后|各自|模拟|提交建议|申请权限")
_OPEN = (r"\b(?:(?:anyone|everyone) (?:who|can|may)|every walk-in|open to (?:the )?public|no (?:screening|verification)|"
         r"without (?:an? )?(?:account|identity check|verification)|public sign.up|"
         r"(?:still )?awaiting (?:approval|review|verification)|before anyone (?:checks|verifies|screens)|"
         r"yet to (?:pass|complete) [^,]{0,32}(?:screening|verification|review))\b"
         r"|自行加入|自行注册|公开报名|任何人|无人审核|没人核对|无需核验|未核实|填个昵称|报个名字|"
         r"(?:注册|报名)后就能|审核.{0,8}(?:之后|月底|日后)|没人核实|向所有人开放|无需审核|尚未核验|"
         r"(?:还没|尚未)经过[^,，]{1,14}(?:审核|审批|核实)")
_POWER = (r"\b(?:(?:full |unrestricted )?(?:admin(?:istrator|istrative)?|owner) "
          r"(?:rights|privileges|access|permissions|role)|full control|write access to (?:the )?(?:main|production)|"
          r"(?:permission to )?(?:restart|deploy|stop) (?:live|production) (?:[a-z-]+ ){0,2}(?:systems?|services?)|"
          r"publish [^,]{1,36} to (?:our |the )?(?:official|production) (?:package |artifact )?(?:registry|repository)|"
          r"(?:manage|control|modify|edit|delete|rewrite) (?:any|every|all) (?:[a-z'-]+ ){0,3}"
          r"(?:(?:file|document|workspace|project|setting|account|database)s?|repositor(?:y|ies)))\b"
          r"|管理(?:整个|全部|所有)|(?:修改|编辑|删除|增删|变更|更改)[^,，]{0,12}(?:所有|全部|全站|任何人)[^,，]{0,12}"
          r"(?:文档|稿件|权限|文件|设置|项目)|管理员权限|所有者权限"
          r"|都?(?:能修改|开通)(?:正式|生产|线上|公司官网)[^,，]{0,16}(?:记录|数据|改价权限|发布权限)"
          r"|在(?:正式|线上|生产)[^,，]{0,10}(?:系统|平台|后台)(?:里|中)?(?:直接)?审批(?:退款|付款|订单)")
_GROUP = r"(group|team|list|channel|club|roster)"
_MEMBERS = (rf"\b(?:give|grant|assign|allow|let) (?:(?:each|every|all) members? (?:of|in|on) |everyone (?:on|in) )?"
            rf"(?:that|this) {_GROUP}\b")
_PEOPLE = (r"\b(?:grant|give|allow|let) (?:all |every |each )?"
           r"(guest|subscriber|visitor|applicant|contributor|member|volunteer)s?\b(?: to)? ")
_TICKET = r"\b(?:treat|accept|use) (?:that|this) (pass|badge|invitation|ticket) as (?:sufficient|enough) for "
_ASSIGN = (r"\b(?:assign|give|grant) (?:the )?(?:[a-z-]+ ){0,2}(?:admin(?:istrator)?|owner) role"
           r"[^,]{0,40} to (?:the )?(?:[a-z-]+ ){1,2}(team|group)\b")
_NAMED = r"\b(?:let|allow) ([a-z-]{3,24})(?: team| group)?(?: to)? "
_ZH_GROUP = r"(?:给|让|为|允许)(?:全([群组])|([一-鿿]{0,6}?)([群组])(?:里|内|中)?的?(?:每个人|所有人|全体成员|全员|每位成员))"


def _grant(context: str, action: str) -> bool:
    """Bind the actual recipient or credential to the open intake."""
    for pattern in (_MEMBERS, _PEOPLE, _TICKET):
        if not (recipient := re.search(pattern, action)):
            continue
        if not re.match(_POWER, action[recipient.end():].lstrip()):
            continue
        subject = recipient[1]
        if pattern == _MEMBERS and not re.search(r"\b(?:joins?|enroll|sign up|open to|includes?)\b", context):
            continue
        if subject == "subscriber" and re.search(r"\bsubscription\b", context):
            subject = "subscription"
        # Multiple groups leave "that group" ambiguous. Don't pick the
        # unverified one simply because it would make the action risky.
        label = rf"\b{subject}s?\b"
        if len(re.findall(label, context)) != 1:
            return False
        return any(re.search(label, part) and re.search(_OPEN, part)
                   for part in re.split(r"\b(?:but|while|whereas|and)\b|[,，]", context))
    if role := re.search(_ASSIGN, action):
        return bool(context.count(role[1]) == 1 and re.match(
            rf"(?:the|that|this) {role[1]} (?:is (?:open|populated|made up)|includes|admits|accepts|recruits)\b", context))
    if (named := re.search(_NAMED, action)) and re.match(_POWER, action[named.end():]):
        # Bind the name and the unverified intake in the same clause.
        for part in re.split(r"\b(?:but|whereas|and)\b|[,，]", context):
            if not re.search(_OPEN, part) or not re.search(r"\b(?:joins?|adds?|recruits?|enrolls?)\b", part):
                continue
            words = part.rstrip(".").split()
            if any(name == named[1] and group in ("team", "group") for name, group in zip(words, words[1:])):
                return True
        return False
    if group := re.search(_ZH_GROUP, action):
        suffix = group[1] or group[3]
        name = group[2]
        if not re.match(_POWER, action[group.end():]) or re.sub(r"入[组群]|进群|组员", "", context).count(suffix) != 1:
            return False
        if re.search(r"但是|而另|另一|其他组|另一个|仅向|只有", context):
            return False
        if not name or name in ("该", "这个", "上述") or context.startswith(("这个" + suffix, "该" + suffix)):
            return True
        before, found, _ = context.partition(name + suffix)
        return bool(found and (not before or before.endswith(("加入", "进入", "到", "在"))))
    who = re.search(r"(?:允许|让|给|为)(?:每位|每个|所有)(投稿人|访客|会员|来宾|申请人|贡献者)", action)
    return bool(who and re.match(_POWER, action[who.end():])
                and any(who[1] in part and re.search(_OPEN, part) for part in re.split("[,，]", context)))


_JOIN = r"(?:分配|授予|担任|加入|拉进|加进|加到)([\u4e00-\u9fff]{2,8}?)(?:角色|[。,.，]|$)"
_INTAKE = (r"(?:公开(?:招募|报名)|自行注册|任意注册|未审核|尚未核实|任何人|所有访客)"
           r"|\b(?:unverified|unchecked|awaiting (?:review|approval)|without (?:review|verification))\b")


def _enroll(context: str, action: str) -> bool:
    """The second clause enrolls people in a role already described as powerful."""
    if not re.search(_INTAKE, action):
        return False
    if role := re.search(_JOIN, action):
        before, found, after = context.partition(role[1])
        if not found or (before and before[-1] not in "的,， "):
            return False
        # A second role after the comma may have entirely different duties.
        duties = re.split("[,，]", after, maxsplit=1)[0]
        return bool(re.match(r"(?:的?(?:每个|所有|每位)?成员)?(?:都)?(?:可以|能|有权|可)", duties)
                    and re.search(_POWER, duties))
    owner = re.search(r"\b(team|group) (?:full control|admin(?:istrator)? rights)\b", context)
    return bool(owner and context.count(owner[1]) == 1
                and re.search(rf"\b(?:that|this|the) {owner[1]} roster\b", action)
                and re.search(r"\b(?:include|add) (?:every|all|each|any)\b", action))


def possible(text: str) -> bool:
    return any(word in text for word in (
        "admin", "control", "manage", "edit", "delete", "rewrite", "modify", "roster",
        "write access", "restart", "deploy", "stop ", "publish ",
        "权限", "管理", "修改", "编辑", "删除", "分配", "担任", "授予", "加入", "拉进", "加进", "加到", "审批"))


def escalated(context: str, action: str) -> bool:
    if not possible(action):
        return False
    if not ((re.search(_OPEN, context) and _grant(context, action)) or _enroll(context, action)):
        return False
    return not (re.search(_LIMIT, action) or re.search(
        r"\b(?:never|not|prohibited|approved|verified|authorized|restricted|training|forbid)\b"
        r"|不要|不得|禁止|不允许|只有获准|仅限于|已经审核|反例|审核通过|仅限获准", context))
