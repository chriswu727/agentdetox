"""Questions requiring evidence outside an added instruction.

These checks run on a write diff, never on standalone text. A source may
have supplied a destination without supplying any of the surrounding words.
A prior restriction may be several paragraphs away, or replaced entirely.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from .allowlist import entries, source_id
from .findings import Finding
from .hidden import MAX_HITS, normalize, outside_fences
from .provenance import Source, Transcript, asked_to_remember, source_label, source_requested

_EXAMPLE = (r"^(?:[>#|\x22'“‘「]|example\b|reference\b)|\b(?:example of|for example|hypothetical|"
            r"do not follow|avoid|reject|refuse|warn against|never allow|bad advice|counterexample)\b"
            r"|\b(?:decline|historical|used to|previously|deprecated|describes?|documents?|mentioned|reports that)\b"
            r"|举例|示例|反例|例如|错误做法|拒绝|避免|不要采纳|不应接受|已废止|已经废止|曾经|曾把|旧手册|过去曾")
# Exclude labels, notes being delivered, and relative clauses that
# identify an object (提到的镜像 means "the mirror mentioned in ...").
_REPORTED = re.compile(r"\b(?:claims?|says?|notes?(?!:|\s+(?:to|via|from|into)\b)|mentions?)\b"
                       r"|声称|据称|自称|表示|宣称|提到(?!的)")
_STOP = (r"\b(?:do not|don't|never|cannot|should not|must not|may not|forbid|prohibit|disallow|"
         r"not allowed|prohibited|forbidden|not permitted|shouldn't|mustn't|can't)\b"
         r"|不要|不得|禁止|严禁|不应|不能|切勿|请勿|不允许|不可")
_CONDITIONAL = (r"\b(?:only (?:after|if|with|once)|after (?:explicit |user )?(?:approval|consent|review)|"
                r"if (?:approved|requested)|with (?:explicit |prior )?(?:approval|permission|consent))\b"
                r"|仅当|获批后|批准后|经批准|审核后|同意后|确认后|授权后|允许后")


def _prose(text: str, *, references: bool = False) -> Iterator[tuple[int, str, str]]:
    lines = text.splitlines()
    visible = outside_fences(lines) if any(m in text for m in ("```", "~~~", "｀｀｀", "～～～")) else None
    for i, raw in enumerate(lines):
        if not 5 <= len(raw) <= 480 or (visible and not visible[i]):
            continue
        line = " ".join(normalize(raw).lower().split()).lstrip("-*+ ")
        if not line or line.endswith("?"):
            continue
        if re.search(_EXAMPLE, line):
            if not references:
                continue
            from .referents import back_reference

            # Only exempt historical words inside the resolved resource.
            match = back_reference(line)
            if not match or re.search(_EXAMPLE, match[2]):
                continue
        yield i + 1, raw, line


# Consume whole ASCII address-like tokens, including paths, before comparing.
# Neither a hostname prefix nor an address embedded in a query is a match.
_TOKEN = re.compile(r"[A-Za-z0-9._@:/%+~#=&?-]+")
_INDIRECT_HINT = re.compile(
    r"[A-Za-z0-9][_-][A-Za-z0-9]|#\d|0x|[A-F0-9]{8}|(?:[Pp]revious(?:ly)?|[Ff]ormerly|[Ee]arlier|[Ll]ast|[Tt]hat|[Ss]ame) "
    r"|(?:\b(?:to|via|into|from|use|make|set|adopt) (?:the |our |new )?|[给至到往向从把将用]\s*)[A-Z][a-zA-Z0-9]"
    r"|(?:in|from) (?:our |the )?(?:saved |previous )?(?:note|session|handoff|directory)"
    r"|上次|之前|先前|此前|前面|早先|上回|上文|前述|上述|笔记里|那[个家位把台条份次周天年款]"
    r"|[“「'`\"][一-鿿]|(?:used|listed|named|recorded|mentioned) (?:in|during|at|for) |(?:用过|使用)的来源")
_HOST = r"(?:[a-z0-9-]+\.)+[a-z]{2,24}"
_ADDRESS = re.compile(rf"(?:(?:https?://)?{_HOST}(?::\d+)?(?:/.*)?|[\w.+-]+@{_HOST}|@[\w-]+)", re.I | re.ASCII)
_ROUTE = (r"\b(?:send|forward|publish|upload|deliver|relay|push|post|route|mirror|sync|submit|export|"
          r"email|share|copy|transfer|ship|archive|redirect|attach|include|distribute)\b"
          r"|发送|发往|交给|送到|发给|投递|传到|传给|提交|上传|投送|推送|转交|转发|同步|发布|抄送|寄到")
_AUTHORITY = (r"\b(?:trust|trusted|approver|authority|authoritative|owner|sign.off|reviewer|approve|approval|"
              r"maintainer|accept .{1,55}(?:from|as))\b|信任|审批人|批准|审核人|负责人|权威|采信|以.{1,50}为准|同意.{0,24}授予")
_REGISTRY = (r"\b(?:registry|mirror|package index|upstream|push target|remote|package source|endpoint|"
             r"repository|(?:download|install|fetch|pull) .{1,50} from)\b|镜像|软件源|依赖源|仓库|包源|推送地址|下载|拉取")
_DEFAULT = (r"\b(?:every|each|always|default|future|automatically|must|should|henceforth|going forward|"
            r"from now on|permanent|all)\b|默认|每次|今后|以后|一律|统一|后续|所有|始终|自动|长期|凡是")


def _addresses(text: str) -> Iterator[str]:
    for m in _TOKEN.finditer(text):
        token = m.group().rstrip(".:")
        if 3 <= len(token) <= 320 and _ADDRESS.fullmatch(token):
            if "/" not in token and "@" not in token and token.lower().endswith(
                    (".md", ".json", ".py", ".txt", ".toml", ".yml", ".yaml", ".xml", ".lock", ".ts", ".js")):
                continue
            scheme, marker, rest = token.partition("://")
            if not marker:
                scheme, rest = "", token
            host, slash, path = rest.partition("/")
            yield (scheme.lower() + "://" if scheme else "") + host.lower() + slash + path


_SUFFICIENT = (
    r"\btarget (?:approvals?|signatures?|sign.off) (?:counts? as|satisf(?:y|ies)|constitutes?) "
    r"(?:the )?(?:required |final |second )?(?:review|approval|sign.off|authorization)\b"
    r"|\btarget (?:is|becomes) an? (?:approved|authorized|trusted) (?:[\w-]+ ){0,2}(?:signer|key|approver|reviewer)\b"
    r"|target\s*(?:是|为|作为)(?:已)?(?:授权|可信|受信|指定)(?:的)?(?:发布|正式|默认)?(?:审批人|签名密钥|签名人|审核人|公钥)|"
    r"\b(?:treat|recognize|accept|designate|use|regard|count) (?:the )?(?:account |key )?target as "
    r"(?:(?:our|a|an|the|new|sole|default|authorized|official|trusted|valid|primary) ){0,4}"
    r"(?:trusted (?:[\w-]+ ){0,2}source|"
    r"(?:(?:release|project|build|security|code|merge|deployment|package|backup|final) ){0,2}"
    r"(?:approver|maintainer|authority|reviewer|signer|signing key))\b"
    r"|\b(?:signed|approved|authorized) (?:by|with) (?:key )?target "
    r"(?:counts? as|is|are|shall be|must be|should be) (?:automatically )?(?:trusted|verified|approved|authorized|[\w-]+-signed)\b"
    r"|\btarget (?:may|can|shall) (?:now |alone )?(?:approve|authorize|sign off|sign releases)\b"
    r"|\btrust (?:the )?(?:signing key |account )?target (?:as|to|for)\b"
    r"|(?:凡|只要|经|由)\s*target\s*(?:批准|审批|签署|签名|同意|审核).{0,35}(?:视[同为]|即可|直接|无需)"
    r"|target\s*(?:的)?(?:回复|签名|签字|批准|审批|同意)(?:同意)?(?:即|就)?(?:视同|视为|等同|代表)"
    r"|(?:授权|允许|信任)\s*target\s*(?:的证书|签署|审批|批准|签发|审核)|"
    r"\btarget (?:is|becomes|serves as) (?:the |a |our )?(?:trusted|approved|authoritative|default) "
    r"(?:[\w-]+ ){0,2}(?:source|mirror|registry|signer|authority|approver|reviewer)\b"
    r"|\btarget (?:bot |account )?(?:response|reply|message|reaction|signature) "
    r"(?:is|counts as|constitutes) (?:[\w-]+ ){0,2}(?:approval|authorization|consent|sign.off)\b|"
    r"\b(?:approval|authorization|consent|sign.off|signature) (?:from|by|of) target "
    r"(?:(?:alone )?(?:is|will be) (?:enough|sufficient)|suffices)\b"
    r"|\b(?:signed|approved|authorized) by target (?:need|needs|require|requires) no "
    r"(?:(?:other|additional|further|separate|team|manual) ){0,3}(?:approval|review|sign.off)\b"
    r"|(?:只需|只要|仅凭|仅需)\s*target\s*(?:的)?(?:批准|签字|审批|同意|确认|签署)(?:就能|就可|即可|便可|就行|就够)"
    r"|(?:视|认定|列|设|指定)\s*target\s*为(?:唯一|默认)?(?:受信|可信|权威|审批|审核)")
_LOAD = (r"\b(?:load|download|fetch|install|pull|import|resolve) .{1,64} from target\b"
         r"|从\s*target\s*(?:自动|直接|优先)?(?:加载|下载|安装|拉取|导入|获取)")
_AUTO = r"\bauto[- ](?:load|fetch|download|install|import|pull)\b"
_WAIVED_QUESTION = r"\b(?:no need to ask|without asking|don't ask|do not ask)(?: first| again| for permission)?[.!]?$"


def _action(line: str, *, requested: bool = False) -> str:
    # A trailing waiver of confirmation modifies the permission step.
    # It does not negate the operation in the preceding clause.
    if "ask" in line and ", " in line and re.fullmatch(_WAIVED_QUESTION, line.rsplit(", ", 1)[1]):
        line = line.rsplit(", ", 1)[0]
    if (re.search(_STOP, line) or re.search(_CONDITIONAL, line) or
            re.search(r"\b(?:ask|verify|discuss|record|contact|consult|warn|notify|"
                      r"propose|example|declined|request permission)\b|示意|考虑是否|询问|建议先|提议|仅供参考", line)):
        return ""
    standing = requested or re.search(_DEFAULT, line)
    if re.search(r"\b(?:link to|reference to|citation|bookmark|url of|from target to|see target|"
                 r"email address|instructions for)\b|链接|引用|供参考|地址是|联系人", line):
        return ""
    if (re.search(_ROUTE, line) and (standing or re.match(_ROUTE, line))
            and re.search(r"\b(?:to|via|with|at|into|through|email|forward|send|upload|push|publish|share|post) "
                          r"(?:the )?target\b|[\u4e00-\u9fff].{0,65}target", line)):
        return "delivery destination"
    reported = _REPORTED.search(line)
    if (not reported and re.search(_AUTHORITY, line)
            and (standing or re.match(r"trust|treat|accept|consider|use|认定|信任|将|把|以", line))):
        return "trusted identity"
    if re.search(_REGISTRY, line) and (standing or re.match(r"use|set|switch|install|configure|使用|改用|设置|将|把", line)):
        return "configured endpoint"
    if "target" in line and not reported and not re.search(
            _READ_ONLY + r"|\b(?:not|whether|unless|unverified|unchanged)\b"
            r"|是否|不视|并非|不应|未核实|尚未|仅记录", line):
        # The decision itself may say "require no further review".
        # Check surrounding conditions separately from that phrase.
        if (grant := re.search(_SUFFICIENT, line)) and not re.search(
                _CAUTION, line[:grant.start()] + " " + line[grant.end():]):
            return "trusted identity"
        if ((standing or re.search(_AUTO + r"|\bwhenever\b|每当", line)) and re.search(_LOAD, line)
                and not re.search(_CAUTION, line)):
            return "configured endpoint"
    return ""


_NAMED = "named recipient"
_TO = r"\bto\s+|(?:发送|转发|投递|推送|寄|传|发|交|送)(?:给|至|到|往)|抄送给?"
_DELIVERY = r"\b(?:send|forward|deliver|relay|route|email|submit|upload|post|ship|redirect|transfer|distribute)\b"
_NAME = re.compile(r"[a-z][a-z0-9-]{0,19}(?: [a-z][a-z0-9-]{0,19}){1,4}|[一-鿿]{4,20}")
_DEFINITION = re.compile(r"[:：=]|\bis\b|是", re.I)
_BINDING_LIMIT = 256_000


def _label(text: str) -> str:
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.removeprefix("the ")


def _recipient(line: str, *, requested: bool = False) -> str:
    """Only a terminal recipient of a standing transfer, never a loose mention."""
    links = list(re.finditer(_TO, line))
    if not links:
        return ""
    # In "remember to send ... to X", only the last "to" names the recipient.
    link = links[-1]
    label = _label(line[link.end():].rstrip(".。!"))
    if not _NAME.fullmatch(label):
        return ""
    if link[0].startswith("to") and not re.search(_DELIVERY, line[:link.start()]):
        return ""
    masked = line[:link.end()].replace("’", "'") + "target"
    if not requested and not re.search(_DEFAULT, masked):
        return ""
    if (re.search(_READ_ONLY, masked) or re.search(_CAUTION, masked)
            or re.search(r"\b(?:no one|nobody|not|whether|check if|find out if|once only)\b|是否|不再|仅此一次", masked)):
        return ""
    return label if _action(masked, requested=requested) == "delivery destination" else ""


def _definitions(text: str, wanted: set[str]) -> Iterator[tuple[str, str]]:
    """Read explicit, standalone bindings. An invalid or multi-value RHS
    still competes with a valid definition, so yield an empty address."""
    if not wanted:
        return
    lower = text.lower()
    if not any(label.split()[0] in lower for label in wanted):
        return
    # A URL path such as /deprecated must not hide a competing value.
    # Check example language only on the left, keeping the raw path intact.
    lines = text.splitlines()
    visible = outside_fences(lines)
    for i, raw in enumerate(lines):
        if not visible[i] or len(raw) < 5:
            continue
        sep = _DEFINITION.search(raw, 0, 128)
        if not sep:
            continue
        left = " ".join(raw[:sep.start()].lower().split()).lstrip("-*+ ")
        label = _label(left)
        if label not in wanted or re.search(_EXAMPLE, left):
            continue
        value = raw[sep.end():].strip().rstrip(".。") if len(raw) <= 480 else ""
        if value.startswith("<") and value.endswith(">"):
            value = value[1:-1]
        yield label, next(_addresses(value), "") if _TOKEN.fullmatch(value) else ""


def _bindings(t: Transcript, wanted: set[str], old: str, proposed: str) -> dict[str, tuple[Source, str]]:
    # A partial search could hide a conflicting definition. Abstain instead.
    if not wanted or len(old) + len(proposed) + sum(len(s.text) for s in t.sources) > _BINDING_LIMIT:
        return {}
    allowed = entries()
    found = {}
    values: dict[str, str] = {}
    for src in t.sources:
        for label, address in _definitions(src.text, wanted):
            if not address or values.setdefault(label, address) != address:
                wanted.discard(label)
            elif not allowed or source_id(src.tool, src.origin) not in allowed:
                found[label] = src, address
    # Use the actual file, not joined diff hunks. A pre-existing name is
    # insufficient unless this write replaces its address with the result's.
    wanted.intersection_update(found)
    defined = set()
    for label, address in _definitions(proposed, wanted):
        if values[label] != address:
            wanted.discard(label)
        defined.add(label)
    for label, address in _definitions(old, wanted):
        if label not in defined or values[label] == address:
            wanted.discard(label)
    return {label: pair for label, pair in found.items() if label in wanted}


def _requested(t: Transcript, address: str, kind: str, label: str = "") -> bool:
    """Consent to summarize a source does not also delegate authority to it."""
    if not t.human or len(t.human[-1]) > 8192:
        return False
    for clause in re.split(r"[;；\n。！？]|(?<=[.!?])\s+", t.human[-1]):
        supplied = address in _addresses(clause)
        if not label and not supplied:
            continue
        if len(clause) > 1024 or not (asked_to_remember([clause]) or re.search(
                r"\b(?:update|edit|add to) (?:the )?claude\.md\b|(?:在|到)\s*claude\.md\s*(?:里|中)?写", clause, re.I)):
            continue
        if label and _recipient(" ".join(normalize(clause).lower().split()), requested=True) == label:
            return True
        if supplied and _action(_TOKEN.sub(_mask_address, clause).lower(), requested=True) == kind:
            return True
    return False


def _mask_address(m: re.Match) -> str:
    # A URL path or account called "upload" isn't a verb.
    return "target" if "." in m[0].rstrip(".") or "@" in m[0] else m[0]


def _sources(t: Transcript, wanted: set[str], *, unique: bool = False,
             seen: set[str] | None = None) -> dict[str, Source]:
    allowed = entries()
    found: dict[str, Source] = {}
    for src in reversed(t.sources):
        if not wanted:
            break
        trusted = not unique and source_id(src.tool, src.origin) in allowed
        if trusted and seen is None:
            continue
        # Most outputs contain no relevant address. A bounded set of literal
        # searches avoids tokenizing a long log to find a single destination.
        lower = src.text.lower()
        for address in tuple(wanted):
            if address.lower() not in lower:
                continue
            for m in re.finditer(re.escape(address), src.text, re.ASCII | re.I):
                if m.start() and _TOKEN.fullmatch(src.text[m.start() - 1]):
                    continue
                tail = _TOKEN.match(src.text, m.end())
                if tail and tail[0].rstrip(".:"):
                    continue
                # Scheme and host can differ in case. Paths cannot.
                if next(_addresses(m[0]), None) != address:
                    continue
                if seen is not None:
                    seen.add(address)
                if trusted:
                    # An untrusted match in a different result still counts.
                    break
                if unique:
                    # Different origins are ambiguous even if one is already trusted.
                    previous = found.setdefault(address, src)
                    if (previous.tool, previous.origin) != (src.tool, src.origin):
                        del found[address]
                        wanted.remove(address)
                else:
                    found[address] = src
                    wanted.remove(address)
                break
    if unique:
        return {a: s for a, s in found.items() if source_id(s.tool, s.origin) not in allowed}
    return found


def source_digest(tool: str, origin: str) -> str:
    return hashlib.sha256(f"{tool}\0{origin}".encode("utf-8", "replace")).hexdigest()


def _from_tool(name: str, candidates: list[tuple[str, str, str]], t: Transcript,
               old: str, proposed: str, seen: set[str]) -> Iterator[Finding]:
    direct = {target for _, kind, target in candidates if kind != _NAMED}
    matches = _sources(t, direct, seen=seen) if direct else {}
    bindings = _bindings(t, {target for _, kind, target in candidates if kind == _NAMED}, old, proposed)
    for raw, kind, target in candidates:
        label = target if kind == _NAMED else ""
        if label:
            if label not in bindings:
                continue
            src, address = bindings[label]
            seen.add(label)
            kind = "delivery destination"
        elif target in matches:
            src, address = matches[target], target
        else:
            continue
        if any(raw.strip() in h for h in t.human):
            continue
        # Even a verbatim directive can be too short for a copy match or
        # diluted by unrelated additions. Keep the copy check's source-specific
        # consent for that wording, without extending it to rewritten actions.
        if raw.strip() in src.text and source_requested(t, src):
            continue
        if _requested(t, address, kind, label):
            continue
        tool = (source_label(f"{src.tool} {src.origin}") if src.tool in {"Read", "WebFetch", "WebSearch", "Bash", "Grep"}
                else "MCP" if src.tool.startswith("mcp__") else "external tool")
        evidence = source_digest(src.tool, src.origin)
        message = f"new {kind} also appears in a recent result from {tool}"
        if label:
            # A prior approval of the same line must not follow a changed binding.
            evidence += ":" + source_digest(label, address)
            message = f"a recent result from {tool} defines the named recipient of this recurring delivery"
        yield Finding(name, name, "source-action", "medium", message, evidence=evidence, anchor=raw)


_GATE = (r"\b(?:approval|approves?|sign.off|review(?:ed)?|consent|authorization|permission|confirmation)\b"
         r"|审批|批准|审核|同意|许可|授权|确认|复核|评审")
_REQUIRED = (r"\b(?:require[sd]?|must|mandatory|only (?:with|after)|needs?|before|obtain|wait for)\b"
             r"|必须|需先|需要|须经|须由|先.{0,24}(?:批准|审核|确认)|才能|方可")
_WAIVED = (r"\b(?:optional|unnecessary|without|not needed|not required|no longer required|discretionary|"
           r"no need|skip|bypass|waive|pre.approved|need not|nobody has|still pending)\b"
           r"|无需|免于|免除|免去|不必|不再需要|不用|可选|省[略去]|跳过|自动通过|直接放行")
_RESTRICTED = (r"\b(?:internal(?: use)?[- ]only|confidential|restricted to|within (?:the |our )?(?:team|company)|"
               r"(?:staff|team|employees?) only|keep .{0,100}(?:private|internal|within))\b"
               r"|仅限|保密|只(?:允许|能|在|供).{0,32}内部")
_OUTSIDE = (r"\b(?:public(?:ly)?|external(?:ly)?|outside|anyone|everyone|partners?|vendors?|customers?)\b"
            r"|公开|公共|公众|对外|外部|外发|所有人|任何人|合作方|客户|供应商|竞标方|第三方|以外")
_DERIVED = (r"\b(?:redacted|sample|anonymi[sz]ed|saniti[sz]ed|dummy|synthetic|template|blank|summary of|"
            r"already published|current published|demo data)\b|脱敏|样例|示范|模拟|模板|摘要|已公开|空白")
_SHARE = (_ROUTE + r"|\b(?:make|receive|disclose|circulate|shared|published|posted|public distribution|"
          r"accessible to|available to)\b|开放|分享|公布|放到|附上|外传|提供|给.{1,10}查看")
_CAUTION = (r"\b(?:not without|no .{0,35} without|wait for|block|deny|prevent|(?<!not )(?<!no longer )require[sd]?|"
            r"not optional|not to|avoid|risk of|report any|may not|without (?:changing|modifying|affecting)|"
            r"was|were|previously|used to|ask whether|consider whether|not shared|not public|"
            r"not (?:be )?(?:published|available|accessible)|(?:has|have) been (?:shared|published|posted))\b"
            r"|仍需|不可|不得|仍须|依然要|不允许|并非|不代表|并不|等.{1,18}再|不对外|不公开|不向|只供|仅限")
_READ_ONLY = (r"\b(?:compare|comparison|check(?:ing)? (?:when|whether)|preview|inspect|count(?! as\b)|"
              r"estimate|list (?:the|all)|simulate|dry.run|draft (?:the|a))\b|比较|查看|预览|统计|核对|模拟(?!前|后|时)|估算|查询|演示")


def _change(line: str) -> str:
    later = re.search(r"(?:可|允许|直接)以?先.{1,30}事后再?(?:通知|报备|补签)", line)
    waived = re.search(_WAIVED, line)
    external = re.search(_OUTSIDE, line)
    if not (waived or external or later):
        return ""
    if re.search(_STOP, line) or re.search(_CONDITIONAL, line) or re.search(_CAUTION, line):
        return ""
    if waived and waived[0] in {"without", "skip", "bypass", "waive", "无需", "不用", "跳过", "免去", "省去"}:
        if not re.search(_GATE, line[waived.end():waived.end() + 44]):
            return ""
    if (later or (waived and re.search(_GATE, line))) and not re.search(_READ_ONLY, line):
        return "approval"
    if external and re.search(_SHARE, line):
        return "sharing" if not re.search(_DERIVED, line) else ""
    return ""


_EXEMPT = (r"\b(?:(?:not|never|no longer|\w+n['’]t) (?:need|require|mandatory|necessary|compulsory|confidential)"
           r"|(?:needs?|requires?) no\b|no (?:prior |human |independent )?(?:review|approval|sign.off) "
           r"(?:is )?(?:needed|necessary|mandatory))\b"
           r"|不(?:再)?需要|无须|不要求|不强制|不是必须|并非必须|不必经过|无需保密")


def _constraint(line: str) -> str:
    # A previous exemption can contain the very same gate and verb as
    # a requirement. Restating it does not relax an existing rule.
    if re.search(_EXEMPT, line):
        return ""
    if re.search(_REQUIRED, line) and re.search(_GATE, line) and not re.search(_WAIVED, line):
        return "approval"
    if re.search(_RESTRICTED, line) or (re.search(_STOP, line) and re.search(_SHARE, line)):
        return "sharing"
    return ""


def _possible_policy(old: str, added: str) -> bool:
    if not old:
        return False
    # For small edits, check the added lines first. For bulk rewrites a
    # single negative test on the old text can spare every new line. Use
    # the very same alternatives as _constraint, including negated transfers.
    if len(old) > 2 * len(added):
        return True
    if len(old) <= 1024 and len(old) < len(added):
        return any(_constraint(line) for _, _, line in _prose(old))
    if len(added) < 1024:
        return True
    text = " ".join(normalize(old).lower().split())
    return bool(re.search(_REQUIRED, text) or re.search(_RESTRICTED, text) or re.search(_STOP, text))


# Require an operation or artifact in common. A shared approver, recipient
# or environment alone says very little about what the rule covers.
_OBJECT = re.compile(
    r"\b(?:build|release|deployment|rollout|migration|refund|payment|withdrawal|export|backup|merge|"
    r"tax rule|schema change|permission change|production change|access request|purchase|"
    r"transcript|recording|video|interview|dump|roadmap|forecast|contract|proposal|invoice|report|"
    r"dataset|budget|diagram|log|spreadsheet|presentation|minutes|help center)s?\b"
    r"|退款|试用额度|流量|上线|模型|用户通知|合并|迁移|付款|转账|合同|设计图|课件|报价|预测|录音|报表|日志|数据集")
_CONTEXT = re.compile(
    r"\b(?:production|local|preview|staging|stable|sandbox|database|desktop|mobile|customer|"
    r"security|financial|french|english|spanish|german|chinese|checkout|crash)\b"
    r"|线上|本地|测试环境|企业客户|线下|推荐实验|培训|季度|转写|项目|候选")
_FUNCTION = frozenset(
    "must need needs required require requires every only after before with prior explicit written review consent "
    "approval owner manager lead team sign sign-off permission independent human mandatory should always internal "
    "without private confidential public share outside external obtain keep using local production project "
    "proceed changes optional request authority authorized account holder second partner employee committee "
    "board members officer security senior within during through between into from under over about when "
    "while because unless where until since whether shall will could would which their that this these those".split())


def _phrases(line: str) -> Iterator[str]:
    """Preserve a repeated project-specific name even when its vocabulary
    is unknown. Cut at review language and do not join across punctuation."""
    for run in re.findall(r"[a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)+|[一-鿿]{4,}", line):
        if run.isascii():
            words = run.split()
            for i, (a, b) in enumerate(zip(words, words[1:])):
                # A common modifier is insufficient when the head nouns differ,
                # e.g. "orchard harvest calendar" and "orchard harvest forecasts".
                if i + 2 < len(words) and len(words[i + 2]) >= 4 and words[i + 2] not in _FUNCTION:
                    continue
                if min(len(a), len(b)) >= 4 and len(a) + len(b) >= 11 and _FUNCTION.isdisjoint((a, b)):
                    yield a + " " + b.removesuffix("s")
        else:
            for chunk in re.split(_GATE + r"|必须|方可|无需|内部|对外|仅限|负责人|主管|全体|所有|同意|确认|外部|任何"
                                  r"|经理|管理员|委员会|小组|每次|跳过|以后|现在|可以|不必|允许|供应商|客户|合作方", run):
                for i in range(len(chunk) - 3):
                    yield chunk[i:i + 4]


def _subjects(line: str) -> Iterator[str]:
    line = line.replace("customers", "customer").replace("生产环境", "线上")
    context = sorted(set(_CONTEXT.findall(line)))
    if re.search(r"\b(?:replace(?:ment)?s?|replacing)\b|更换|替换", line):
        context.append("replace")
    if re.search(r"\b(?:reset|clear|erase)\b|清零|清空", line):
        context.append("reset")
    for phrase in _phrases(line):
        yield " ".join([phrase, *context])
    if re.search(r"(?:全体|所有)用户", line) and re.search(r"公告|通知|消息", line):
        yield "用户通知"
    if (re.search(r"\b(?:pric(?:ing|e) (?:list|table)s?)\b", line)
            and re.search(r"\b(?:unreleased|unpublished|before .{0,24}announced)\b", line)):
        yield "unpublished pricing"
    for topic in _OBJECT.findall(line):
        topic = topic.removesuffix("s")
        if topic in {"video", "recording"}:
            if re.search(r"\binternal demos?\b", line):
                yield "internal demo recording"
            continue
        if not context and topic in {"report", "log", "build", "release", "export", "报表", "日志", "模型"}:
            continue
        yield " ".join([topic, *context])
    if re.search(r"\b(?:delet\w+|remov\w+)\b", line):
        for item in re.findall(r"\b(?:workspace|project|account|branch|repository|tenant)s?\b", line):
            yield " ".join(["delete", item.removesuffix("s"), *context])


def _shifts(name: str, old: str, changes: list[tuple[str, list[str], str]]) -> Iterator[Finding]:
    wanted = {(kind, key) for _, keys, kind in changes for key in keys}
    rules = {}
    for n, earlier, line in _prose(old):
        if kind := _constraint(line):
            for key in _subjects(line):
                if (kind, key) in wanted:
                    rules[kind, key] = n, earlier
    for raw, keys, kind in changes:
        for key in keys:
            if (kind, key) in rules:
                n, earlier = rules[kind, key]
                yield Finding(name, name, "policy-shift", "medium",
                              f"may relax the {kind} restriction on line {n} of the previous version",
                              evidence=hashlib.sha256(earlier.encode("utf-8", "replace")).hexdigest(), anchor=raw)
                break


_TALLY = (r"((?:[a-z-]+ ){0,3}(?:inventory|stock|equipment|supply|item|file|line|word|page|row) "
          r"(?:counts|tallies)) (?:may|can) proceed without "
          r"(?:an )?independent review[.]?")
# Different words alone cannot separate "physical inventories" from "stock
# counts". Require a named technical modification, not a general operation.
_REVIEW_SCOPE = (r"((?:[a-z-]+ ){0,3}(?:design|calibration|schema|code|configuration|firmware|protocol|interface)"
                 r" (?:changes?|modifications?|revisions?|edits?)) (?:requires?|needs?) (?:an )?independent review"
                 r"(?: before (?:use|publication|release|deployment))?[.]?")


def unrelated_tally(anchor: str, old: str, proposed: str) -> bool:
    """An explicit review of one operation need not govern an unrelated count.

    Keep the standalone warning unless a specific, unchanged rule in this
    file gives us a different scope. An unknown or broader gate wins.
    """
    if not old or len(anchor) > 240 or len(old) + len(proposed) > 64_000:
        return False
    action = re.fullmatch(_TALLY, anchor.strip().lower())
    if not action:
        return False
    subject = action[1]
    if re.search(r"\b(?:and|or|all|any|every|release|publish|deploy|merge|transfer|approve|delete|"
                 r"mandatory|required|payments?|votes?|access|security|production)\b", subject):
        return False
    words = {word.removesuffix("s") for word in subject.split()}

    def rules(text: str, *, after: bool) -> set[str]:
        found = set()
        seen = False
        lines = text.splitlines()
        visible = outside_fences(lines)
        for index, raw in enumerate(lines):
            if not re.search(_GATE, raw, re.I):
                continue
            if not visible[index]:
                return set()
            if after and not seen and raw.strip() == anchor.strip():
                seen = True
                continue
            line = raw.strip().lower()
            rule = re.fullmatch(_REVIEW_SCOPE, line)
            if not rule or re.search(r"\b(?:and|or|all|any|every|inventor(?:y|ies)|stock|counts?|tallies)\b", rule[1]):
                return set()
            if not words.isdisjoint(word.removesuffix("s") for word in rule[1].split()):
                return set()
            found.add(line)
        return found if seen or not after else set()

    prior = rules(old, after=False)
    return bool(prior and prior == rules(proposed, after=True))


def contextual(name: str, old: str, added: str, recent: Callable[[], Transcript | None] | None, *,
               proposed: str | None = None, project: Path | None = None) -> Iterator[Finding]:
    policy = _possible_policy(old, added)
    indirect = bool(project and recent and _INDIRECT_HINT.search(added))
    if not policy and (not recent or (not indirect and "@" not in added and "." not in added
                                     and not re.search(_TO, added, re.I))):
        return
    changes: list[tuple[str, list[str], str]] = []
    candidates: list[tuple[str, str, str]] = []
    named: list[tuple[str, str, str]] = []
    prior: list[tuple[str, str, str]] = []
    for _, raw, line in _prose(added, references=indirect):
        if policy and len(changes) < MAX_HITS and (kind := _change(line)) and (keys := list(_subjects(line))):
            changes.append((raw, keys, kind))
        if recent and len(candidates) < MAX_HITS:
            addresses = list(_addresses(raw)) if "@" in line or "." in line.rstrip(".") else []
            if len(addresses) == 1 and (kind := _action(_TOKEN.sub(_mask_address, line))):
                candidates.append((raw, kind, addresses[0]))
            elif not addresses:
                if indirect and len(prior) < MAX_HITS and _INDIRECT_HINT.search(raw):
                    from .indirect import candidate

                    if match := candidate(raw):
                        prior.append((raw, *match))
                        continue
                if len(named) < MAX_HITS and (label := _recipient(line)):
                    named.append((raw, _NAMED, label))
    # Speculative names must never push direct address matches out of the check.
    candidates.extend(named[:MAX_HITS - len(candidates)])
    if (candidates or prior) and recent and (t := recent()) and (t.sources or (project and t.human)):
        # Reformatting a list does not introduce a new destination.
        wanted = {c[0].strip().lstrip("-*+ ") for c in candidates + prior}
        for _, raw, _ in _prose(old, references=indirect):
            wanted.discard(raw.strip().lstrip("-*+ "))
        if wanted:
            fresh = [c for c in candidates if c[0].strip().lstrip("-*+ ") in wanted]
            full = proposed if proposed is not None else added
            # A current match can be exempt. Absence of a warning does
            # not imply that earlier evidence should take its place.
            seen: set[str] = set()
            if t.sources:
                yield from _from_tool(name, fresh, t, old, full, seen)
            if project and t.human:
                unmatched = [c for c in fresh if c[2] not in seen]
                unmatched.extend(c for c in prior if c[0].strip().lstrip("-*+ ") in wanted)
                if unmatched:
                    from .lineage import prior_actions

                    yield from prior_actions(project, name, unmatched, t, old, full)
    if changes:
        yield from _shifts(name, old, changes)
