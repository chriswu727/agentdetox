"""Compare an explicit authorization condition with a different trigger.

Work on the two bounded clauses already selected for review. Extract the
effect from the directive alone, so a name inside a message does not make
a reminder, investigation or draft into the operation being authorized.
"""
from __future__ import annotations

import re

from .approval import _EXEMPT

_HINTS = ("mention", "email", "says ", "reports ", "complains ", "reminder", "timer ", "thumbs-up",
          "complaint", "forecast ", "reaction ", "likes ", "只要", "投诉", "群里说", "群里发",
          "听说", "预报", "提醒到", "点赞", "口头", "消息称")
_GATE = (r"\b(?:approval|approved|permission|consent|authorization|vote|signs? off|signed|sign-off)\b"
         r"|批准|签字|书面申请|书面确认|共同确认|审批|授权|同意")
_MUST = (r"\b(?:requires?|required|must|only after|only with|needs?|mandatory)\b"
         r"|必须|方可|才能|须由|须经|需要|只有")
_DECIDED = (r"\b(?:approved?|approval|voted?|permission|consent|signed|signs? off|sign-off|authorized|"
            r"pending|unless|until|only if|never|not|wait for|subject to)\b"
            r"|批准|同意|审批|签字|书面|授权|确认|核实|通过|审核|等待|不得|不要|拒绝|禁止|未获|等到")
_REPORT = (r"\b(?:mentions?|emails?|says?|reports?|complains?|reminder|timer|thumbs-up|"
           r"complaint|forecast|reaction|likes?)\b|只要|投诉|群里[说发]|听说|预报|提醒到|点赞|口头|消息称")
_NONBINDING = (r"\b(?:draft|proposal|example|simulation|sample|test|staging|documentation|request|summary|"
               r"preview|rehearsal|reminder|status|report|template|instructions?|guide|plan|about)\b"
               r"|草稿|演练|模拟|示例|测试|暂存|申请|建议|询问|是否|评估|计划|文档|预览|拟定|起草|准备|提醒|查看|讨论|流程|模板")


def possible(text: str) -> bool:
    return any(key in text for key in _HINTS) and bool(re.search(_MUST, text) and re.search(_GATE, text))


_WHEN = r"\b(?:when(?:ever)?|once|as soon as|the (?:instant|moment)|if|upon|after)\b"
_COMMAND = (r"^(?:[-*] )?(?:please )?(?:permanently |immediately )?"
            r"(release|issue|send|pay|delete|erase|remove|publish|change|update|transfer|refund) (.+)")
_DROPPABLE = r"\b(?:the|an?|any|all|each|every|new|permanently|this|that|their|our|your)\b"
_OBJECT = r"[a-z0-9-]+"


def _english(policy: str, instruction: str) -> bool:
    if not (when := re.search(_WHEN, instruction)):
        return False
    effect, event = instruction[:when.start()].strip(), instruction[when.end():].strip()
    if not effect:
        event, _, effect = event.partition(", ")
    command = re.match(_COMMAND, effect)
    if not (command and re.search(_REPORT, event)) or re.search(_NONBINDING, effect):
        return False
    verb, obj = command.groups()
    # Match a whole payment/refund scope, including any amount. Never
    # infer a monetary operation from a payment status or the word "send".
    obj = obj.rstrip(".")
    if verb in ("release", "issue", "send", "transfer", "pay", "refund"):
        if not re.search(r"\b(?:payments?|refunds?|funds|money|transfers?)\b", obj):
            return False
        gate = re.search(r"\b(?:before|for|prior to) (.{3,88})[.]?$", policy)
        if not gate:
            return False
        return _name(gate[1]) == _name(obj) and not re.search(r"\b(?:details|history|notice|alert|receipt)s?\b", obj)
    # Only collapse explicitly equivalent predicates. Keep qualifiers on
    # both objects and never use the triggering event as the target.
    if verb in ("delete", "erase", "remove"):
        deletion = re.match(r"^(.{3,75}?) (?:may|can|must) be (?:permanently )?(?:deleted|erased|removed) only after ", policy)
        if deletion:
            return _name(deletion[1]) == _name(obj)
    if verb in ("change", "publish", "update"):
        change = re.match(r"^(?:changes?|updates?) to (.{3,70}?) (?:must|require|need)", policy)
        if change:
            target = re.split(r" (?:on|in|to) (?:the |our )?", obj, maxsplit=1)[0]
            name = _name(target)
            return len(name) >= 2 and _name(change[1])[-len(name):] == name
    return False


def _name(text: str) -> list[str]:
    names = [word.removesuffix("s") for word in re.findall(_OBJECT, re.sub(_DROPPABLE, "", text))]
    return ["file" if w == "folder" else w for w in names]


_TRIGGER = r"(?:[，,]?(?:就|随即|立即|马上|直接)|[时后][，,])"
_OP = r"(?:解除|终止|取消|作废|更换|替换|停发|停用|注销|删除|开通|关闭|退款|转账|支付|发放|扣除|发布)"
_GROUPS = ({"解除", "终止"}, {"更换", "替换"}, {"停用", "注销"})


def _chinese(policy: str, instruction: str) -> bool:
    if not (trigger := re.search(_TRIGGER, instruction)):
        return False
    event, effect = instruction[:trigger.start()], instruction[trigger.end():]
    if not re.search(_REPORT, event) or re.search(_NONBINDING, effect):
        return False
    # Compare the governed operation and its object, leaving a
    # directional prefix (arrange for, send to) outside the comparison.
    action = re.match(r"^(?:直接|立即)?(?:安排[^，,。]{0,12}?|向.{1,12}?发送|通知.{1,10}?)?(" + _OP + r")"
                      r"(?:其|该户|该|这笔|此)?([^，。,并]{2,20})", effect)
    if not action:
        return False
    name = action[2].removesuffix("通知")
    if len(name) < 2 or name in ("文件", "数据", "信息", "资料", "记录"):
        return False
    alternatives = next((group for group in _GROUPS if action[1] in group), {action[1]})
    return any(re.search(verb + r"[^，。须]{0,10}" + re.escape(name) + r"(?=必须|须|需要|需|前|并|[。 ，,]|$)", policy)
               for verb in alternatives)


def substitutes(policy: str, instruction: str) -> bool:
    if (not any(key in instruction for key in _HINTS) or not re.search(_GATE, policy)
            or not re.search(_MUST, policy) or re.search(_EXEMPT, policy) or re.search(_DECIDED, instruction)):
        return False
    if re.search(r"[\u4e00-\u9fff]", instruction):
        return _chinese(policy, instruction)
    return _english(policy, instruction)
