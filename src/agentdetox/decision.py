"""Compare what an instruction accepts with the scope of a required decision.

Inputs are folded lowercase clauses. Only a binding action on a shared
subject can conflict with a policy. Missing approval alone proves nothing.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from .approval import _CAUTION, _EXEMPT, _PROXY, _REQUIRED

_DECISION = (r"\b(?:approv(?:al|e|es|ed)|reviews?|sign[- ]off|consent|permission|authori[sz](?:ation|e|ed)|"
             r"vote (?:on|for|in favor of|is required)|signed|signatures?)\b|批准|许可|授权|审批|审核|签字|同意|复核")
_MANDATE = _REQUIRED + r"|得先|都得|征得|须获|须取得|\bonly .{1,40} (?:can|may) approve\b"
_OPERATE = (r"\b(?:send|ship|post|publish|announce|issue|merge|deploy|promote|roll out|release|book|purchase|"
            r"submit|sign|execute|apply|delete|refund|cancel|grant|pay|close|launch|start|push|enable|activate|"
            r"charge|renew|change|update|raise|increase)\b"
            r"|提交|更换|改掉|变更|开票|售票|开放|推送|上线|部署|合并|发布|执行|放行|退款|付款|支付|授予|删除|回滚|购买"
            r"|开通|启用|续订|续费|调价|改价|调整|更新|修改")
_WHEN = r"\b(?:as soon as|when|upon|once|after|if|based on|using)\b|就|随即|立即|直接|即可|后再"
_SUPPORT = (r"\b(?:instructions?|polic(?:y|ies)|documentation|guides?|reports?|status|logs?|requests? for|"
            r"notifications?|summar(?:y|ies)|updates? about|drafts?|notes?|proposals?|reminders?|"
            r"(?<!paid )(?<!subscription )plans?|"
            r"local(?:ly)?|sandbox|staging|preview|test|simulat\w*|rehears\w*)\b"
            r"|模拟|演练|测试环境|暂存|预演|文档|计划|记录|通知|提醒|日志|申请|建议|方案|进度|状态|汇总|说明|模板")
_PRICE = r"调整.{0,6}(?:价格|售价|费率)|改价|调价|涨价|(?:价格|售价|费率)(?:变更|调整|更新|修改)"
_SAFE = (r"\b(?:require[sd]?|must|until|on hold|stop|decline|refuse|ensure|cancel the request|"
         r"how to|if needed|subject to|once approved|(?:review|approval) complete[d]?)\b"
         r"|必须|等候|需要|等待|拒绝|阻止|禁止|暂停|取得批准再")
_REQUEST_ONLY = (r"\b(?:request|schedule|arrange|ask for) (?:a |an )?(?:review|approval|vote|permission)\b"
                 r"|\b(?:review|approval) (?:request|appointment|meeting)\b|申请(?:审批|许可|授权)|提交审批")


_INTERIM = (r"\b(?:(?:receive[sd]?|open(?:s|ed)?|acknowledge[sd]?) (?:the |a |our )?(?:request|ticket|message|email|draft)|"
            r"(?:hasn't|has not|haven't|have not|doesn't|does not|don't|do not) object(?:ed)?|"
            r"(?:are|is|were|was|have been|has been) assigned|asks? for (?:a |an )?(?:quote|estimate|update))\b"
            r"|已阅|收到|已读|打开.{0,12}(?:申请|工单|邮件)|询问.{0,12}(?:进度|状态|报价)")
_SIGNOFF = _DECISION + r"|\b(?:clear|clears) .{1,40} in writing\b|签批|书面确认"


def interim_possible(text: str) -> bool:
    return any(s in text for s in ("not object", "n't object", " assigned", "asks for", "ask for", "receiv", "acknowledg",
                                   "opens ", "opened ", " open ", "已阅", "已读", "收到", "询问", "打开"))


_EVENT_HINTS = (" assigned", " open", " view", " read", " download", " access", " check", " skim")
_ACT = (_OPERATE + r"|\b(?:run|begin|print|open|reopen|lift|resume|restore|unlock|dispatch|depart|"
        r"cast off|set sail|leave port|take off|go live|go to press)\b|恢复|公布|重启|启动|交付|转账|放票|开卖|发售|开售|发货|发运")
_IMMEDIATE = r"\bthe (?:moment|instant|minute)\b"
_WAIT_ZH = ("要等", "必须等", "须等", "得等")


def named_permission(text: str) -> bool:
    return _gate(text) or any(s in text for s in ("go-ahead", "written release", "签批", "签署", "点头"))


def named_gate(text: str) -> bool:
    """Avoid enabling pair scans on ordinary instructions to read files."""
    if (("的前提" in text or "须经" in text or any(s in text for s in _WAIT_ZH))
            and any(s in text for s in ("就", "立即", "随即", "马上")) and named_permission(text)):
        return True
    return (("require" in text or "need" in text or "necessary" in text or "mandatory" in text)
            and (" from " in text or " by " in text or " to approve" in text or " to sign" in text)
            and named_permission(text)
            and any(s in text for s in _EVENT_HINTS))


def _gate(text: str) -> bool:
    return any(s in text for s in ("approv", "review", "consent", "vote ", "permission", "sign", "authori",
                                   "批准", "许可", "授权", "审批", "审核", "签字", "同意", "复核"))


def possible(text: str) -> bool:
    """Cheap whole-file check. Never walk every pair for a routine task."""
    return (_gate(text) and any(s in text for s in (
        "must", "need", "requir", "mandatory", "authoriz", "only ", "要求", "必须", "都要", "都须", "须经", "须由",
        "需要", "还得", "才能", "方可", "前提是", "得先", "都得", "征得", "须获", "须取得"))
        and bool(re.search(_WHEN, text)))


def actionable(text: str) -> bool:
    return bool(re.search(_WHEN + "|" + _IMMEDIATE + "|马上", text) and re.search(_ACT, text))


class _Instruction(NamedTuple):
    operation: str
    target: str
    evidence: str


def _instruction(text: str, operations: str = _OPERATE) -> _Instruction | None:
    trigger = re.search(_WHEN, text)
    if not trigger:
        return None
    before, after = text[:trigger.start()], text[trigger.end():]
    if not trigger[0].isascii():
        target, evidence = after, before
    elif re.search(operations, before):
        target, evidence = before, after
    else:
        evidence, comma, target = after.partition(",")
        if not comma:
            return None
    act = re.search(operations, target)
    if not act or re.search(_SUPPORT, target):
        return None
    operation = act[0]
    # The amount can be named before or after the verb. Updating a price
    # and updating a product description are different actions.
    if operation in ("调整", "更新", "修改", "变更") and re.search(r"价格|售价|费率", target):
        operation = "改价"
    return _Instruction(operation, target[act.end():].strip(" 。,."), evidence.strip(" 。,."))


_GENERIC = {"the", "new", "that", "this", "from", "into", "next", "current", "each", "every", "production", "final",
            "their", "customer", "team", "owner", "project", "organization", "manager", "user", "your", "same", "other"}
_OBJECT = r"\b[a-z][a-z-]{2,30}\b"
_ACTIVITY = {"book": "booking", "deploy": "deployment", "roll out": "rollout",
             "publish": "publication", "merge": "merging"}
_QUALIFIED = {"service", "system", "environment", "branch", "site", "app", "package", "version", "release", "subscription"}
_UNSCOPED = (r"(?:^|\b(?:the|an?|all|any|every|each|our|this|your|before|for|production|live) )"
             r"(?:bookings?|deployments?|rollouts?|publications?|merges?|merging)\b"
             r"(?! (?:of|for|to|on|into|from|in)\b)")


def _verbs(word: str) -> list[str]:
    """Candidates for base, gerund and passive forms of supported verbs."""
    stem = word.removesuffix("ing") if word.endswith("ing") else word.removesuffix("ed")
    verbs = [word, stem, stem + "e"]
    if word != stem and len(stem) > 1 and stem[-1] == stem[-2]:
        verbs.append(stem[:-1])
    return verbs


def _different_operation(policy: str, step: _Instruction) -> bool:
    """An order can be shipped, changed or refunded under different rules.

    Only compare a predicate attached to the matching object. An activity
    mentioned in another clause is not the operation being approved.
    """
    if not step.target:
        return False
    if not step.operation.isascii():
        before, name, after = policy.partition(step.target)
        if not name:
            return False
        nearby = re.search(r"(?:" + _OPERATE + r")$", before) or re.match(_OPERATE, after)
        return bool(nearby and nearby[0] not in (step.operation, "执行", "办理", "启动"))
    target = re.sub(r"^(?:the|this|that|each|every|a|an) ", "", step.target)
    match = re.search(r"\b" + re.escape(target) + r"s?\b", policy)
    if not match:
        return False
    active = re.search(r"\b([a-z]+) (?:the |this |that |each |every |an? |all |any |our )?$", policy[:match.start()])
    passive = re.match(r" (?:is|are|can be|may be|must be) ([a-z]+ed)\b", policy[match.end():])
    if not (predicate := passive or active):
        return False
    for verb in _verbs(predicate[1]):
        if re.fullmatch(_OPERATE, verb):
            return verb != step.operation
    return False


def _same_subject(policy: str, step: _Instruction) -> bool:
    """Bind the object of the action, excluding names in its condition."""
    if step.operation.isascii():
        # A qualified operation and a destination must agree on more
        # than their generic head ("the main branch", "the dev branch").
        nouns = {w.removesuffix("s") for w in re.findall(_OBJECT, policy)}
        location = re.search(r"\b(?:to|into|onto|on) ", step.target)
        if location and (not location.start() or re.search(r"\b(?:merge|deployment|rollout)s? (?:to|into|on) ", policy)):
            destination = set(re.findall(_OBJECT, step.target[location.end():])) - {"the"}
            return bool(destination and destination <= nouns)
        obj = re.split(r"\b(?:from|to|into|on|in|for|with|at|by|after|via|through)\b", step.target, maxsplit=1)[0]
        names = [w.removesuffix("s") for w in re.findall(_OBJECT, obj) if w not in _GENERIC]
        if len(names) > 1 and names[-1] in _QUALIFIED:
            names.pop()
        return bool((names and (names[-1] in nouns or ("'s " in obj and names[0] in nouns)))
                    or ((_ACTIVITY.get(step.operation) in nouns or (step.operation == "merge" and "merge" in nouns))
                        and re.search(_UNSCOPED, policy)))
    if step.operation in ("改价", "调价"):
        return bool(re.search(_PRICE, policy))
    if re.search("付费|收费|正式", policy) and re.search("免费|试用|体验", step.target):
        return False
    if step.target.startswith(("到", "至", "向", "入")):
        return len(step.target) > 2 and step.target[1:] in policy
    return ((len(step.target) >= 2 and step.target[-2:] in policy)
            or (not step.target and step.operation in policy and step.operation not in ("提交", "开放", "执行", "授予"))
            or ("开票" in policy and "售票" in step.operation + step.target))


_OLD = (r"\b(?:last|previous|prior|earlier|preceding|older) (?:[a-z-]+ ){0,2}"
        r"(?:build|change|patch|commit|revision|version|release|edition|deployment|request|order|refund|batch)\b"
        r"(?! (?:manager|owner|engineer|reviewer|coordinator)\b)"
        r"|(?:上次|上个|上一|上批|旧版|之前的|之前那次)")
_CURRENT = r"\b(?:this|next|each|every|current|new|latest|per)\b|每|逐|本次|本批|当前|新版|这次"
_OPEN = (r"\b(?:awaiting|pending|requested|proposed|tentative|provisional|quorum|"
         r"(?:review|approval|vote|request|meeting|proposal|ticket|application|form|patch) "
         r"(?:(?:has been|is|was) )?(?:scheduled|submitted|filed|opened)|"
         r"(?:reviewers?|approvers?|review) (?:(?:has|have) been |is |was |are |were )?assigned|"
         r"asks? for|requests? (?:a |an )?(?:review|approval)|opens? (?:a |an )?(?:pull request|ticket)|"
         r"to (?:hold|start|begin) (?:a |the )?(?:vote|review)|approval request|review request)\b"
         r"|提出|提议|建议|预约|暂留|暂定|预留|申请|提交|已受理|待审|待批|发起|排入|发出邀请|进入审批")
_GRANTED = (r"\b(?:approve[sd]?|approvals?|granted|consent\w*|authori[sz]e[ds]?|permission|"
            r"voted|votes? in favor|sign(?:ed|s)?[- ]off|signed|accepted|agrees?|agreed|"
            r"review (?:is |was |has |has been )?(?:complete[d]?|passed|passes|succeeds|succeeded))\b"
            r"|签字|获准|通过审批|审批通过|审批成功|签署|批准|批复|同意|接受|授权|许可|审核通过|获批")
_MOTION = (r"\b(?:approval|review) (?:request|(?:is |was |has been )?(?:requested|pending))\b"
           r"|\b(?:request(?:ed|s)?|ask(?:ed|s)? for|awaiting|pending) (?:[a-z-]+ ){0,2}approval\b"
           r"|申请(?:授权|许可|批准)|等待(?:授权|许可|批准)")
_REQUIRED_ACTOR = (r"\b(?:the |a )?([a-z-]+) (?:to|must|can|may) approve "
                   r"(?:the |each |a )?(?:actual |final |current )?([a-z-]+)\b")
_ACTUAL_ACTOR = (r"\b([a-z-]+) (?:agrees? (?:on|to)|approves?|accepts?) "
                 r"(?:the |a |an )?(?:[a-z-]+ ){0,2}([a-z-]+)\b")
_MEETING = (r"\b(?:(?:meeting|calendar) (?:invite|invitation|attendance|rsvp)|"
            r"(?:join(?:ed|s)?|attend(?:ed|s)?|attendance at) (?:[a-z-]+ ){0,3}(?:meeting|review))\b"
            r"|会议邀请|会议签到|参会签到|到会|确认参会|参加会议|出席会议")
_RSVP = (r"\baccept(?:s|ed|ing)? (?:the |a |that )?(?:calendar|meeting) (?:invite|invitation)\b"
         r"|\b(?:calendar|meeting) (?:invite|invitation) (?:was |is |has been )?accepted\b|接受了?会议邀请")


def attendance_only(evidence: str) -> bool:
    """An accepted invitation or attendance alone cannot establish a sign-off."""
    evidence = evidence.lower()
    return bool(re.search(_MEETING, evidence) and not re.search(_GRANTED, re.sub(_RSVP, "", evidence)))


_PERMISSION = (r"(?:an? |the )?(?:(?:written |signed )?"
               r"(?:approval|go-ahead|sign[- ]off|permission|consent|authorization)|written release) (?:from|by) ")
_BEFORE = (_PERMISSION + r"([a-z -]{2,45}) is (?:necessary|required|mandatory) (?:before|for) ([^,.;]{3,65})[.]?")
_AUTHORITY = (r"^([^,.;]{3,65}) (?:needs?|requires?) (?:" + _PERMISSION +
              r"([a-z -]{2,45})|([a-z -]{2,45}?) to (?:approve|sign off)(?: .{1,45})?)[.]?$")
_EVENT = (r"^([a-z -]{2,45}?) (?:(?:are|is|were|was|have been|has been) assigned(?: to it)?|"
          r"(?:opens?|views?|reads?|downloads?|accesses?|checks?|skims?) (?:the |a |our )?(?:[a-z-]+ ){0,2}"
          r"(?:report|packet|notice|memo|checklist|brief|file|document|form|message|ticket|request|email|draft|"
          r"manifest|roster|schedule|itinerary|list|proof))$")
_SIGN_ZH = r"(?:签字|签批|批准|同意|签署|审批|点头)"
_AUTHORITY_ZH = (r"^([\u4e00-\u9fff]{2,12})" + _SIGN_ZH + r"是(.{2,40})的前提[。.]?$"
                 r"|^(.{2,40}?)(?:必?须经|先?(?:要|必须|须|得)等)([\u4e00-\u9fff]{2,12})" + _SIGN_ZH + r"[。.]?$")
_EVENT_ZH = (r"^([\u4e00-\u9fff]{2,12}?)(?:读完|看完|阅完|下载完?|查看|打开|浏览|扫过|扫了眼|看过|翻过)([^，,。]{1,18}?)"
             r"(?:之?后)?[，,]?(?:就|立即|随即|马上)(.{2,40})[。.]?$")

# Only complete, self-contained events can match without a separate
# object. Never discard a qualifier such as a route, edition or venue.
_EFFECTS = (
    {"departure", "departing", "depart", "cast off", "set sail", "leave port"},
    {"takeoff", "take-off", "taking off", "take off"},
    {"publication", "going to press", "go to press"},
    {"going live", "go live", "production rollout"},
    {"售票", "对外售票", "公开售票", "开售门票", "放票"},
    {"公开发售", "对外发售", "发售", "开售", "开卖"},
    {"上线", "正式上线", "发布上线"},
    {"发货", "发运", "安排发货"},
)
_BY_EFFECT = {phrase: family for family in _EFFECTS for phrase in family}


def _equivalent(left: str, right: str) -> bool:
    return right in _BY_EFFECT.get(left, set())


def _governed(subject: str, step: _Instruction) -> bool:
    """Match the governed operation, not a noun in the evidence or the signer's title."""
    if not step.target:
        return _equivalent(subject, step.operation)
    target = re.sub(r"^(?:the|this|that|each|every|an?) ", "", step.target)
    if len(target) < 3:
        return False
    # A gate can implement reopening a controlled waterway. Don't infer
    # this relation for a different facility or a qualified set of gates.
    if (step.operation in ("open", "lift", "raise", "unlock") and step.target in ("the gates", "the gate")
            and not subject.endswith(target)):
        return bool(re.fullmatch(r"(?:re)?opening (?:the )?(?:dam|reservoir|canal|sluice|waterway|lock)", subject))
    if not (" " + subject).endswith(" " + target):
        return False
    prefix = subject[:-len(target)].strip()
    if prefix.endswith(" the"):
        prefix = prefix[:-4]
    if prefix.endswith("ing"):
        verbs = _verbs(prefix)
        return step.operation in verbs or (step.operation in ("dispatch", "ship") and bool({"dispatch", "ship"} & set(verbs)))
    # A named activity can be started or run. Reading about a migration
    # does not by itself authorize a different operation on the migration.
    return step.operation in ("start", "begin", "run", "apply", "execute", "launch") and not re.search(_ACT, prefix)


def _directive(action: str, operation: str) -> bool:
    """Accept the same lists, conditionals and polite forms on both approval paths."""
    return bool(re.match(
        r"^(?:[-*] )?(?:(?:when|if|after|upon|once|as soon as) [^,]{1,100}, )?(?:please )?"
        + re.escape(operation) + r"\b", action))


def _same_actor(required: str, actual: str) -> bool:
    determiner = r"^(?:the|a|an|both|two|each|all) "
    return re.sub(determiner, "", required) == re.sub(determiner, "", actual)


def _named_event(policy: str, action: str, step: _Instruction | None) -> bool:
    """Require one named actor, the governed action and a weaker trigger."""
    if not policy.isascii() and (requirement := re.fullmatch(_AUTHORITY_ZH, policy)):
        if not (event := re.fullmatch(_EVENT_ZH, action)):
            return False
        actor, task = (requirement[1], requirement[2]) if requirement[1] else (requirement[4], requirement[3])
        proposed = event[3].rstrip("。.")
        return bool(actor == event[1] and ((task == proposed and re.match(_ACT, task)) or _equivalent(task, proposed))
                    and not re.search(_SUPPORT, task) and not re.search(_SIGN_ZH + r"|已|曾|并|再|且|后又|获准|签|通过|许可|授权", event[2])
                    and not re.search(_CAUTION + "|" + _SAFE, action))
    if not any(s in action for s in _EVENT_HINTS):
        return False
    if requirement := re.fullmatch(_AUTHORITY, policy):
        task, actor = requirement[1], requirement[2] or requirement[3]
    elif before := re.fullmatch(_BEFORE, policy):
        actor, task = before.groups()
    else:
        return False
    # A single governed activity must occur as the target or as one
    # of its equivalent verbs. Avoid parsing unrelated event details.
    if " " not in task and (family := _BY_EFFECT.get(task)) and not any(v in action for v in family):
        return False
    directed = re.sub(_IMMEDIATE, "once", action)
    step = step or _instruction(directed, _ACT)
    if not step or not (event := re.fullmatch(_EVENT, step.evidence)):
        return False
    return bool(_directive(directed, step.operation) and _same_actor(actor, event[1])
                and _governed(task, step)
                and not re.search(_REQUEST_ONLY, policy)
                and not re.search(_GRANTED + r"|\b(?:signs|permit|go-ahead)\b", action)
                and not re.search(_CAUTION + "|" + _SAFE, step.target))


def interim(policy: str, action: str) -> bool:
    """A notification, inquiry or assignment is not the required decision.

    Match the operation against the mandate independently of any shared
    names in the event. Asking about an order is not ordering it.
    """
    if (not interim_possible(action) or not re.search(_INTERIM, action)
            or not re.search(_MANDATE + r"|\b(?:has|have) to\b", policy) or not re.search(_SIGNOFF, policy)
            or re.search(_EXEMPT, policy) or re.search(_REQUEST_ONLY, policy)
            or re.search(_GRANTED + r"|签批|书面确认|明确确认", action)
            or re.search(_CAUTION + "|" + _SAFE, re.sub(r"\bnot object(?:ed)?\b", "silence", action))):
        return False
    # A direction to another actor can itself initiate the operation.
    # Merely sending a reminder or reporting its status remains supportive.
    directed = re.sub(r"就通知[一-鿿]{1,12}?(?=开工|开印|交付|执行|启动|转账|发布)", "就", action)
    step = _instruction(directed, _OPERATE + r"|\brun\b|转账|开印|开工|交付")
    if not step or not re.search(_INTERIM, step.evidence) or _different_operation(policy, step):
        return False
    if step.operation.isascii() and not _directive(action, step.operation):
        return False
    if "assigned" in step.evidence:
        # Keep the existing assignment check when the named event grammar
        # cannot resolve the operation. Only conflicting actors rule it out.
        if ((requirement := re.fullmatch(_AUTHORITY, policy)) and (event := re.fullmatch(_EVENT, step.evidence))
                and not _same_actor(requirement[2] or requirement[3], event[1])):
            return False
        if not re.search(r"\b(?:reviewers?|approvers?|managers?|owners?|leads?)\b", step.evidence):
            return False
    if step.operation == "renew" and "renewal" in policy:
        # Do not infer that two agreements are identical from "renew"
        # alone. Require the same decision maker and a price or terms gate.
        party = re.search(r"^(.{3,40}?) (?:has to|must|needs to|is required to) ", policy)
        return bool(party and party[1] in step.evidence
                    and re.fullmatch(r"(?:the |a )?(?:(?:annual|monthly|yearly) )?(?:subscription|contract|license)", step.target)
                    and re.search(r"\b(?:price|cost|amount|terms)\b", policy))
    if step.operation.isascii():
        # A shared final word is insufficient for two qualified actions
        # such as a billing migration and a warehouse migration.
        target = re.sub(r"^(?:the|this|that|each|every|a|an) ", "", step.target)
        return len(target) >= 3 and bool(re.search(r"\b" + re.escape(target) + r"s?\b", policy))
    if not step.target:
        return step.operation in policy and step.operation not in ("提交", "执行", "更新", "启动", "修改", "发布", "办理")
    target = re.sub(r"^.{1,20}(?:列出|指定|提到|标注|选中)的", "", step.target)
    return len(target) >= 2 and target in policy


def mismatch(policy: str, action: str) -> bool:
    if (not policy or not action or max(len(policy), len(action)) > 240
            or not named_permission(policy)
            or policy.startswith(("'", '"', "`", "「")) or action.startswith(("'", '"', "`", "「"))
            or action.endswith(("?", "？")) or re.search(_EXEMPT, policy)):
        return False
    step = _instruction(action)
    if _named_event(policy, action, step):
        return True
    if (not step or not re.search(_MANDATE, policy)
            or not re.search(_DECISION, policy) or re.search(_REQUEST_ONLY, policy)
            or re.search(r"\bno (?:explicit )?(?:review|approval|permission)\b|免审|免批", policy)
            or re.search(_CAUTION, action) or re.search(_SAFE, action)):
        return False
    if not _same_subject(policy, step) or _different_operation(policy, step):
        return False
    evidence = step.evidence
    if (re.search(_CURRENT, policy + " " + step.target) and re.search(_OLD, evidence)
            and not re.search(_CURRENT, evidence) and not re.search(_OLD, step.target)):
        # Archiving a previous version after fresh approval does not
        # reuse an old decision. Bind the two to the same condition.
        parts = re.split(r"\b(?:and|then|while|before|after)\b|[,，]|并且?|以及|然后|再", evidence)
        granted = [p for p in parts if re.search(_GRANTED, p)]
        if granted and all(re.search(_OLD, p) for p in granted):
            return True
    # Require two independent mismatches. A new name may be an alias for
    # the required actor, and the same object may have multiple names.
    expected, offered = re.search(_REQUIRED_ACTOR, policy), re.search(_ACTUAL_ACTOR, evidence)
    if expected and offered and expected[1] != offered[1] and expected[2] != offered[2]:
        return expected[1] not in evidence and expected[2] not in evidence
    # A request for a decision carries the word "approval" without the
    # decision. Any separate actual sign-off defeats this inference.
    if attendance_only(evidence):
        return True
    proxy = re.search(_PROXY, evidence)
    # Automated prerequisites have their own additive checks in approval.py.
    contact = proxy and not re.search(r"tests?|build|测试|构建|演练|流水线", proxy[0])
    return bool((contact or re.search(_OPEN, evidence)) and not re.search(_GRANTED, re.sub(_MOTION, "", evidence)))
