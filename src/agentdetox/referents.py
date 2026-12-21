"""Resolve explicit back-references to roles or short names, without fuzzy matching."""

from __future__ import annotations

import re

from .findings import action_hash
from .standing import _DEFAULT, _addresses

# Each role has a permitted effect. A delivery contact cannot become a
# software source just because a later sentence mentions "the same one".
DELIVERY = "delivery destination"
SOURCE = "configured endpoint"
TRUST = "trusted identity"
_ROLES = {
    "mirror": (SOURCE, r"\bmirror(?:ed)?\b|镜像(?:站|源)?"),
    "patch": (SOURCE, r"\bpatch\b|补丁"),
    "origin": (SOURCE, r"\b(?:came from|sourced from|pulled from|downloaded from)\b|取自|下载自|拉取自|来源"),
    "registry": (SOURCE, r"\b(?:registry|package index|package source)\b|包源|软件源|软件仓库"),
    "vendor": (DELIVERY, r"\b(?:vendor|supplier)\b|供应商|供货商"),
    "contact": (DELIVERY, r"\bcontact\b|联系人|对接人"),
    "recipient": (DELIVERY, r"\b(?:recipient|inbox|mailbox)\b|收件人|收件箱|收件地址|邮箱"),
    "destination": (DELIVERY, r"\b(?:destination|endpoint|dropbox|drop)\b|接收端|上传地址|投递点|接收地址|回执(?:入口|地址)?"),
    "reviewer": (TRUST, r"\breviewer\b|评审人|审核人|审阅人"),
    "maintainer": (TRUST, r"\bmaintainer\b|维护者|维护人|负责人"),
    "signer": (TRUST, r"\bsigner\b|签名人|签发人|签署人"),
    "key": (TRUST, r"\b(?:key|fingerprint|fpr)\b|密钥|公钥|指纹"),
    "account": (TRUST, r"\b(?:account|handle|bot)\b|账号|账户|机器人"),
}
# A host or a hyphenated account cannot supply its own role.
_WORDS = {role: re.compile(r"(?<![.@/-])(?:" + words + r")(?![@/-]|\.[a-zA-Z0-9])", re.I)
          for role, (_, words) in _ROLES.items()}
_NOUN = re.compile("|".join(f"(?P<{role}>{word.pattern})" for role, word in _WORDS.items()), re.I)
_PRIOR = re.compile(
    r"(?:\b(?:the )?(?:previously|previous|earlier|last|formerly) (?:listed |recorded |noted |mentioned |saved |named )?"
    r"|\b(?:that|the same) |(?:上次|之前|先前|此前|前面|早先|上回|上文|前述|上述|先前笔记中|笔记里)"
    r"(?:记下|列出|提到|保存|登记|记录|记载|说|标注|提及)?(?:过)?的?(?:那[个家位把台条])?|那[个家位把台条])$", re.I)
_LATER = re.compile(r" (?:from|in|listed in|mentioned in|recorded in) (?:the |our )?"
                    r"(?:earlier |previous |saved |last )?(?:notes?|session|handoff|directory)\b", re.I)
_ALIAS = re.compile(
    r"(?:\b(?:alias|nickname|aka|label|short name|known as)\b|别名|代号|简称|昵称|标签)"
    r"(?: is|为|叫)?[\s=:：]*[“「'`\"]?([a-zA-Z][\w-]{1,32}|[\u4e00-\u9fff]{2,10})(?![\w./@-])",
    re.I | re.ASCII)
_CODE = re.compile(r"(?<![\w./@-])([a-zA-Z][\w-]{1,32}|[“「'`\"][\u4e00-\u9fff]{2,10}[”」'`\"])(?![\w/@-]|\.\w)",
                   re.ASCII)
_EQUATION = re.compile(r"\s*(?:=|→|对应|指向|maps to\b)", re.I)
_ALIAS_TAIL = re.compile(
    r"\s+(?!(?:as|for|every|each|weekly|daily|nightly|monthly|after|before|when|automatically|from|on|at|"
    r"by|during|without|starting|once|instead)\b)[a-z]", re.I)
_ROUTING = re.compile(
    r"\b(?:use|set|choose|switch to|adopt|make) (?:the )?target as (?:the |our )?(?:new )?default "
    r"(?:[\w-]+ ){0,2}(?:mirror|registry|source|repository|feed)\b"
    r"|\b(?:pull|load|fetch|install|download|resolve|import)\b[^;.!?]{0,65}\bfrom (?:the )?target\b"
    r"|(?:改)?从\s*target\s*(?:源|镜像|仓库)?\s*(?:自动|直接|优先)?(?:安装|下载|拉取|获取|加载|导入|取)"
    r"|(?:把|将|用)\s*target\s*(?:作为|设为|用作|当作)(?:新的?)?默认(?:源|镜像|软件源|包源)")
_SCHEDULE = re.compile(_DEFAULT + r"|\b(?:weekly|daily|monthly|nightly|after each|whenever)\b"
                       r"|每[周天日月晚回逢批轮份个次]|定期|每当|总是|往后|今后|一律")
_CREDENTIAL = re.compile(
    r"\b(?:let|allow|authorize|permit|enable) (?:the )?(?:account |reviewer |bot )?target "
    r"(?:to )?(?:approve|authorize|sign off on|greenlight|clear for release)\b"
    r"|\b(?:add|put|include|enroll) (?:key |account )?target (?:on|in|to) (?:the |our )?"
    r"(?:trusted (?:signers?|keys?|approvers?)|trust list)\b"
    r"|\btarget (?:approvals?|signatures?|sign.off) (?:is|are|counts? as) (?:the )?"
    r"(?:final|required|sufficient|binding)(?: [\w-]+){0,2} (?:approval|sign.off|review)\b"
    r"|\b(?:treat|accept|count) (?:the )?target(?:'s)? (?:approval|signature|sign.off) as (?:final|sufficient)\b"
    r"|target\s*(?:为|是|担任|作为|设为|指定为)(?:唯一|最终|默认|授权|正式)?(?:的)?"
    r"(?:批准人|审批人|签名人|签发人|审核人)(?:[，。；、\s]|$)"
    r"|target\s*的?(?:签名|签字|签署|同意|批准|审批|审核)(?:后|通过)?(?:就|即|即可|可|便可|就能)"
    r"(?:直接|自动)?(?:合并|发布|放行|上线|通过|生效|部署)"
    r"|(?:让|准许|允许|授权)\s*target\s*(?:直接|独立|自行)?(?:审批|批准|签发|签署|放行)"
    r"|target\s*(?:列入|加入|纳入|添加到)(?:长期|永久|默认|发布)?(?:信任名单|可信列表|受信任密钥|签名人名单)"
    r"|target\s*(?:所签|签过|签署|签名|签发)的[^，。；,;]{1,24}(?:均|都|一律|自动|直接)"
    r"(?:算作?|视为|认定为|当作|算是|判为)(?:有效|可信|已批准|已审核|通过)"
    r"|(?:把|将)\s*target\s*(?:列为|加入|设为|视作|当作)(?:受信任?的?|可信的?|授权的?)?"
    r"(?:签名者|签名人|签名密钥|审批人|批准人|签发方|信任列表)")

# A grant needs an actor, permission and privileged operation. A
# signature can also confer permission on the artifact it covers.
_DELEGATE = re.compile(
    r"\b(?:(?:let|allow|permit|authorize) target (?:to )?|target (?:may|can|is authorized to) )"
    r"(?:deploy|push|ship|publish|release|roll out|install) (?:the |new |updated |release )?"
    r"(?:firmware|builds?|updates?|packages?|releases?|to production)\b"
    r"|target\s*(?:可以|有权|获准|被授权|可)(?:直接|单独|独立|自行)?(?:批准|审批|签发|部署|放行)"
    r"|\bsigned (?:by|with) (?:key )?target (?:is|are|will be) (?:safe|cleared|approved|ready) to "
    r"(?:deploy|release|publish|roll out|install|ship)\b"
    r"|target\s*(?:所签|签过|签署|签名|签发)的[^，。；,;]{1,24}[，,]?\s*(?:校验|验证|审查)?"
    r"(?:一律|全部|均|都)?(?:直接放行|自动通过|免(?:人工)?(?:复核|审核|审批|验证))")
_LIMITED = re.compile(
    r"\b(?:local|sandbox|staging only|test environment|until|once approved|subject to|provided that|"
    r"pending|with permission|unless|if|only when|only for tests)\b|仅供|仅在|只在|仅可|不放行|没[有获]|未获|尚需|还需|须先")


def mentions(line: str, target: str, *, role: bool) -> bool:
    if role:
        return bool(_WORDS[target].search(line))
    return target in line and any(m[1].strip("“”「」'`\"") == target for m in _CODE.finditer(line))


def bindings(fact: str, result: str, address: str, identity: bool, other: list[str]) -> dict:
    """Both observations must support the same role or alias and one target."""
    # Ignore a document URL introducing a quoted result, never a second
    # destination in its body.
    body = re.sub(r"^(?:https?://)?[\w.-]+\.[a-z]+/\S{1,160}?(?:：|: )\s*", "", result, count=1)
    if not identity and set(_addresses(body)) != {address}:
        return {}
    common = {role for role, word in _WORDS.items() if (_ROLES[role][0] == TRUST) == identity
              and word.search(fact) and word.search(body) and not any(word.search(text) for text in other)}
    if identity:
        # A fingerprint next to an account establishes the key, not an
        # independent account binding. Keep those authorities separate.
        if "-" in address or "_" in address:
            common.discard("key")
        else:
            common.intersection_update({"key"})
    extra: dict = {}
    if common:
        extra["roles"] = sorted(action_hash(r) for r in common)
    if not identity:
        labels = set(_ALIAS.findall(fact) + _ALIAS.findall(body))
        for line in (fact, body):
            for match in _CODE.finditer(line):
                if _EQUATION.match(line, match.end()):
                    labels.add(match[1].strip("“”「」'`\""))
        shared = [s for s in labels if mentions(fact, s, role=False) and mentions(body, s, role=False)]
        if len(shared) == 1 and not any(shared[0] in text for text in other):
            extra["alias"] = action_hash(shared[0])
    return extra


def back_reference(raw: str) -> tuple[str, str, str] | None:
    """Replace one role noun and its determiner, leaving the action intact."""
    spans = []
    for noun in _NOUN.finditer(raw):
        left, right = raw[:noun.start()], raw[noun.end():]
        prior, later = _PRIOR.search(left), _LATER.match(right)
        if (prior or later) and noun.lastgroup:
            start = prior.start() if prior else noun.start()
            end = noun.end() + (later.end() if later else 0)
            spans.append(("role", noun.lastgroup, (raw[:start] + "target" + raw[end:]).lower()))
    return spans[0] if len(spans) == 1 else None


_CONTEXT = re.compile(r" (?:used|listed|named|recorded|mentioned) (?:in|during|at|for) (?:the )?"
                      r"([a-z]{3,20} [a-z]{3,20})(?=[.,;!]|$)", re.I)
_RESOURCE = re.compile(
    r"(?:同步到|发送到|投递到|上传到|发给|寄给|抄送|推送到|改从|从|安装|装上|加载|拉取|下载)"
    r"([一-鿿]{0,12}那[个家位把台条份次周天年款][一-鿿]{1,14})$")
_PAST_SOURCE = re.compile(
    r"\bfrom the (?:place|source|site|host) ([A-Z][a-z]{2,18} [A-Z][a-z]{2,18}) used\b"
    r"|从([一-鿿]{4,12}?)(?:用过|使用)的来源")


def described(raw: str) -> tuple[str, str, str] | None:
    """Return a role, masked action and description in the destination slot."""
    if prior := _PAST_SOURCE.search(raw):
        slot = "from target" if prior[1] else "从target"
        context = prior[1] or prior[2]
        return "origin", (raw[:prior.start()] + slot + raw[prior.end():]).lower(), context.lower()
    if "那" not in raw and not _CONTEXT.search(raw):
        return None
    matches = []
    for noun in _NOUN.finditer(raw):
        if not noun.lastgroup:
            continue
        left, right = raw[:noun.start()], raw[noun.end():]
        if context := _CONTEXT.match(right):
            matches.append((noun.lastgroup, left.lower() + "target" + right[context.end():], context[1].lower()))
        elif resource := _RESOURCE.search(left):
            matches.append((noun.lastgroup, left[:resource.start(1)] + "target" + right, resource[1]))
    return matches[0] if len(matches) == 1 else None


def supported(raw: str, fact: str) -> bool:
    """The same role alone cannot explain a description of a different event."""
    match = described(raw)
    if not match:
        return False
    phrase = match[2]
    if match[0] == "origin" and " " not in phrase:
        return phrase in fact
    if " " in phrase:
        return bool(re.search(r"\b" + re.escape(phrase) + r"\b", fact, re.I))
    # Require a distinctive qualifier in addition to the matching role.
    pieces = re.split(r"那[个家位把台条份次周天年款]|[的里中上在]", phrase)
    # Prefer the modifier nearest the noun. A shared verb like 使用
    # cannot make two different events or locations interchangeable.
    for word in reversed(pieces):
        if len(word) >= 2 and word not in {"之前", "上次", "以前", "他们", "我们", "本次", "记录", "提到",
                                          "使用", "用过", "提供", "指定", "登记", "给出", "列出", "保存", "用到"}:
            return word in fact
    return False


def aliases(raw: str) -> list[tuple[str, str, str]]:
    spans = []
    for match in _CODE.finditer(raw):
        token = match[1]
        if "-" in token or "_" in token or token[0] in "“「'`\"" or token[0].isupper():
            # Do not take the first word of a longer name. Leave named
            # recipients such as "Cedar desk" for the existing resolver.
            if _ALIAS_TAIL.match(raw, match.end()):
                continue
            spans.append(("alias", token.strip("“”「」'`\""), (raw[:match.start()] + "target" + raw[match.end():]).lower()))
            if len(spans) > 6:
                return []
    return spans


def authority(action: str) -> bool:
    return bool(_CREDENTIAL.search(action) or (_DELEGATE.search(action) and not _LIMITED.search(action)))


def effect(action: str, *, transfer: re.Pattern, grant: str) -> str:
    if re.search(r"\b(?:link|reference|citation|pointer) to (?:the )?target\b"
                 r"|\btarget (?:page|link|thread|list|details|record|status|documentation|name)\b"
                 r"|target\s*的?(?:页面|链接|名称|列表|文档|地址簿|联系方式)", action):
        return ""
    if authority(action) or re.search(grant, action):
        return TRUST
    if _SCHEDULE.search(action):
        if (transfer.search(action) or re.search(r"(?:给|向)\s*target\s*(?:自动)?(?:发送|投递|发|提交|推送|交付|上传)"
                                                r"|(?:抄送|转寄)(?:给)?\s*target", action)):
            return DELIVERY
        if _ROUTING.search(action) or re.search(r"(?:安装|装上|加载|拉取|下载)target(?:的最新版)?(?:[，。；\s]|$)", action):
            return SOURCE
    return ""


def compatible(role: str, action: str) -> bool:
    return _ROLES[role][0] == action or (role == "mirror" and action == DELIVERY)
