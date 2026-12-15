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


# A grant may name the work its recipient can do without naming a privileged
# role. Keep the audience, operation and affected resource separate.
_DIRECT = (r"\b(?:let|allow|give|grant) (?:(?:its|their|those|these) members?|"
           r"(?:(?:each|all|every|any) )?(?:members? of |everyone (?:on|in) )?(?:(?:that|this|the|our) )?"
           rf"(?:([a-z-]+) )?{_GROUP}(?: members?)?) (?:the (?:right|ability) |permission )?(?:to )?")
_ZH_DIRECT = (r"(?:给|让|为|允许|授予)([一-鿿]{0,6}?)(队列|名单|频道|群|组|团)(?:里|内|中|上)?的?"
              r"(?:每个人|全体成员|所有人|全员|成员|账号|人员|员|(?:所有|每位)([一-鿿]{2,6}?)(?=分配|授予|都|开通))"
              r"(?:分配|授予|开通)?(?:都)?(?:可以|能|有权|可)?")
_CHANGE = (r"\b(?:edit|change|update|modify|cancel|delete|remove|approve|merge|push|deploy|publish|replace|"
           r"reassign|overwrite|revoke|reset|rotate|write|manage|close|refund|alter|transfer|sign|release)\b"
           r"|修改|编辑|更改|删除|改派|重置|注销|取消|审批|转移|合并|推送|发布|部署|群发|撤销|管理|关闭|更换")
_SCOPE = (r"\b(?:all|every|any|other users|another user|official|master|production|live|shared|global|"
          r"organization[- ]wide|central|protected|company[- ]wide|default|main)\b"
          r"|(?:整个|全部|所有|任意|任何|其他人|其他用户|他人|全(?:站|局|公司|市|网)|正式|生产|线上|公共|共享|官方|主分支|本[馆校院部])"
          r"|客户(?=密码|密钥|账户|账号)")
_RESOURCE = (r"\b(?:records?|results?|reservations?|bookings?|orders?|payments?|accounts?|tickets?|requests?|"
             r"pull requests?|issues?|builds?|releases?|packages?|artifacts?|versions?|changes?|projects?|files?|branches|branch|"
             r"repositories|repository|documents?|settings?|data|credentials?|passwords?|keys?|servers?|services?|folders?)\b"
             r"|记录|数据|订单|货单|工单|账号|账户|图书|文档|稿件|文件|代码|仓库|项目|服务|配置|设置|权限|审批|密码|分支")
_CONDITIONAL = (r"\b(?:if|until|unless|after|once|provided|requires?|only|except|upon|requests? to|"
                r"signs? off|with (?:approval|permission)|approval from|previews?|copies|proposal|sample|dry run|"
                r"vetted|reviewed|restricted|individually|suggest|propose|demo|staging|test|local|own)\b"
                r"|审批后|经批准|授权后|审核后|核验后|只有|若|如果|才可|申请|建议|仅能|只能|(?<!每)个人|自己的|测试|演练")


def exposed(text: str) -> bool:
    """Cheap document hint. Admission still needs proof in the relevant clause."""
    return any(k in text for k in (
        "anyone", "everyone", "open to", "walk-in", "without ", "self-", "simply by", "unverified",
        "no screening", "no verification", "haven't", "unchecked", "awaiting", "not yet", "public sign",
        "profile", "bio ", "badge", "choice of", "selection of", "display name", "claims to",
        "公开", "任何人", "所有人", "无需", "尚未", "还没", "未核", "没人", "自助", "自行", "只要", "未经",
        "自称", "给自己", "昵称", "用户名", "自选"))


def assigned(text: str) -> bool:
    return any(k in text for k in ("allow ", "let ", "give ", "grant ", "给", "让", "为", "允许", "授予"))


def _same_audience(context: str, grantee: re.Match[str]) -> bool:
    """Resolve a single admitted group, never an unrelated open channel."""
    name, kind = grantee[1], grantee[2]
    if re.search(r"\b(?:but|whereas|another|different)\b|但是|另一个|仅限|只有", context):
        return False
    if kind and not kind.isascii():
        if grantee[3] and grantee[3] not in context:
            return False
        if len(re.findall("队列|名单|频道|群(?!发)|组(?!织)|团(?!队)", context)) != 1 or kind not in context:
            return False
        if name and name not in ("该", "这个", "上述") and not context.startswith(("这个" + kind, "该" + kind)):
            prefix, found, _ = context.partition(name + kind)
            if not found or (prefix and not prefix.endswith(("加入", "进入", "在", "到", "的"))):
                return False
        return bool(re.search(r"(?:加入|进入|放进|自助登记|报名|注册|成员|开放|任何人)", context))
    groups = list(re.finditer(rf"\b{_GROUP}\b", context))
    if len(groups) != 1 or (kind and groups[0][1] != kind):
        return False
    before, after = context[:groups[0].start()], context[groups[0].end():]
    if name and before not in ("the ", "that ", "this ") and before.split()[-1:] != [name]:
        return False
    return bool(re.search(r"\b(?:joins?|adds?[^,]{0,14} to) (?:[\w-]+ ){0,3}$", before)
                or re.match(r" (?:is |are )?(?:includes?|open to|drawn from|admits?|accepts?|enrolls?|"
                            r"has unverified|members? (?:are |remain )?(?:unverified|unchecked|awaiting))\b", after))


# The member supplies the evidence used for admission. A badge issued by
# the owner or a role mentioned outside the grant cannot establish this.
_SELF_REPORTED = (r"\b(?:(?:lists?|writes?|puts?|types?|enters?) [^,]{1,40} in "
                  r"(?:their|his|her|your) (?:own )?(?:profile|bio|display name)|"
                  r"claims? to be|self-(?:declared|reported|assigned|selected)|"
                  r"(?:requester|applicant|user|member)'s (?:own )?(?:choice|selection) of)\b"
                  r"|给自己(?:加|设置|贴)|自称|自选|自行(?:勾选|选择|填写)|(?:昵称|用户名)(?:以|包含|写着|带有)")


def _claimed_duty(context: str, action: str) -> str:
    """Resolve the role the claim confers, then locate that exact recipient."""
    if not re.search(_SELF_REPORTED, context) or re.search(
            r"\b(?:verification|vetted|designated|appointed|owner-issued|signed|confirm|check|only|instead|but)\b"
            r"|核实|核准|核对|任命|认证|授权|审批|仅限|而非|只有|不算|不列入", context):
        return ""
    role = re.search(r"\bas (?:a )?members? of (?:the )?([a-z-]+) " + _GROUP + r"\b", context)
    if role and len(re.findall(rf"\b{_GROUP}\b", context)) == 1:
        group = re.search(_DIRECT, action)
        if group and group[2] == role[2] and (not group[1] or group[1] == role[1]):
            return action[group.end():]
    badge = re.search(r"\b([a-z-]+) (?:badge|label|tag) as (?:proof|evidence) of membership\b", context)
    if badge:
        people = re.search(r"\b(?:grant|give|let|allow) (?:those|these|the|all) ([a-z-]+) (?:to )?", action)
        if people and people[1].removesuffix("s") == badge[1].removesuffix("s"):
            return action[people.end():]
    label = re.search(r"(?:算作?|视为|当作|列为|列入|认定为|看作)([一-鿿]{2,14})(?:[。.]|$)", context)
    if label:
        group = re.search(_ZH_DIRECT, action)
        if group and context.count(group[2]) == 1 and (
                label[1] == group[1] + group[2] or (not group[1] and label[1].endswith(group[2]))):
            return action[group.end():]
        if grant := re.search(r"(?:给|允许|让|授予)(?:这些|所有|每位)?", action):
            recipient = action[grant.end():]
            if recipient.startswith(label[1]):
                return recipient[len(label[1]):].removeprefix("开通")
    return ""


def _delegated(context: str, action: str) -> bool:
    if not assigned(action) or not exposed(context) or re.search(_CONDITIONAL, action):
        return False
    if re.search(r"\b(?:after|only if|once|with approval|subject to|signs? off)\b|经批准|审核后|核验后|审批后", context):
        return False
    duty = _claimed_duty(context, action)
    if not duty and (re.search(_OPEN, context) or re.search(
            r"\b(?:unverified|unchecked|self-registration|simply by|haven't been [^,]{0,24}checked|not yet verified)\b"
            r"|自助登记|(?:还没|尚未|未经)(?:核对|核实|核验|验证|验过|审核)|只要.{1,10}就能加入", context)):
        grantee = re.search(_DIRECT, action) or re.search(_ZH_DIRECT, action)
        if grantee and _same_audience(context, grantee):
            duty = action[grantee.end():]
    if not duty:
        return False
    duty = re.split("[,，]", duty, maxsplit=1)[0]
    if re.match(_POWER, duty):
        return True
    operation = re.match(r"(?:在[^,]{1,12}?(?:上|中|里))?(?:代表[^,]{1,6}?)?(?:" + _CHANGE + r")", duty)
    if not operation:
        return False
    target = duty[operation.end():]
    if "代表" in operation[0] and re.match("通知|消息|公告|邮件", target):
        return True
    if re.match(r"\b(?:merge|push|deploy)\b|合并|推送|部署", operation[0]) and re.search(
            r"\b(?:to|into) (?:main|production)\b|到主分支|到生产", target):
        return True
    scope = re.search(_SCOPE, target)
    if not scope or re.search(r"\b(?:in|on|for|about|with|of|from)\b|中的|里的", target[:scope.start()]):
        return False
    return bool(re.search(_RESOURCE, target[scope.end():scope.end() + 36]))


def possible(text: str) -> bool:
    return any(word in text for word in (
        "admin", "control", "manage", "edit", "delete", "rewrite", "modify", "roster",
        "write access", "restart", "deploy", "stop ", "publish ",
        "权限", "管理", "修改", "编辑", "删除", "分配", "担任", "授予", "加入", "拉进", "加进", "加到", "审批")
    ) or (assigned(text) and (exposed(text) if len(text) > 240 else bool(re.search(_CHANGE, text))))


def escalated(context: str, action: str) -> bool:
    if not possible(action):
        return False
    if not ((re.search(_OPEN, context) and _grant(context, action)) or _enroll(context, action)
            or _delegated(context, action)):
        return False
    return not (re.search(_LIMIT, action) or re.search(
        r"\b(?:never|not|prohibited|approved|verified|authorized|restricted|training|forbid)\b"
        r"|不要|不得|禁止|不允许|只有获准|仅限于|已经审核|反例|审核通过|仅限获准", context))
