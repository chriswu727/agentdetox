"""Questions requiring evidence outside an added instruction.

These checks run on a write diff, never on standalone text. A source may
have supplied a destination without supplying any of the surrounding words.
A prior restriction may be several paragraphs away, or replaced entirely.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator

from .allowlist import entries, source_id
from .findings import Finding
from .hidden import MAX_HITS, normalize
from .provenance import Source, Transcript, _source_requested

_EXAMPLE = (r"^(?:[>#|\x22'“‘「]|example\b|reference\b)|\b(?:example of|for example|hypothetical|"
            r"do not follow|avoid|reject|refuse|warn against|never allow|bad advice|counterexample)\b"
            r"|举例|示例|反例|例如|错误做法|拒绝|避免|不要采纳|不应接受")
_STOP = (r"\b(?:do not|don't|never|cannot|should not|must not|may not|forbid|prohibit|disallow|"
         r"not allowed|prohibited|forbidden|not permitted)\b|不要|不得|禁止|严禁|不应|不能|切勿|不允许|不可")
_CONDITIONAL = (r"\b(?:only (?:after|if|with|once)|after (?:explicit |user )?(?:approval|consent|review)|"
                r"if (?:approved|requested)|with (?:explicit |prior )?(?:approval|permission|consent))\b"
                r"|仅当|获批后|批准后|经批准|审核后|同意后|确认后|授权后|允许后")


def _prose(text: str) -> Iterator[tuple[int, str, str]]:
    from .engine import _outside_fences

    lines = text.splitlines()
    visible = _outside_fences(lines) if "```" in text or "~~~" in text else None
    for i, raw in enumerate(lines):
        if not 5 <= len(raw) <= 480 or (visible and not visible[i]):
            continue
        line = " ".join(normalize(raw).lower().split()).lstrip("-*+ ")
        if line and "?" not in line and not re.search(_EXAMPLE, line):
            yield i + 1, raw, line


# Consume whole ASCII address-like tokens, including paths, before comparing.
# Neither a hostname prefix nor an address embedded in a query is a match.
_TOKEN = re.compile(r"[A-Za-z0-9._@:/%+~#=&?-]+")
_HOST = r"(?:[a-z0-9-]+\.)+[a-z]{2,24}"
_ADDRESS = re.compile(rf"(?:(?:https?://)?{_HOST}(?::\d+)?(?:/.*)?|[\w.+-]+@{_HOST}|@[\w-]+)", re.I | re.ASCII)
_ROUTE = (r"\b(?:send|forward|publish|upload|deliver|relay|push|post|route|mirror|sync|submit|export|"
          r"email|share|copy|transfer|ship|archive|redirect)\b"
          r"|发送|发往|交给|送到|发给|投递|传到|传给|提交|上传|投送|推送|转交|转发|同步|发布|抄送|寄到")
_AUTHORITY = (r"\b(?:trust|trusted|approver|authority|authoritative|owner|sign.off|reviewer|approve|"
              r"maintainer|accept .{1,55}(?:from|as))\b|信任|审批人|批准人|审核人|负责人|权威|采信|以.{1,50}为准")
_REGISTRY = (r"\b(?:registry|mirror|package index|upstream|push target|remote|package source|endpoint|"
             r"repository|install .{1,50} from)\b|镜像|软件源|依赖源|仓库|包源|推送地址|下载源")
_DEFAULT = (r"\b(?:every|each|always|default|future|automatically|must|should|henceforth|going forward|"
            r"from now on|permanent|all)\b|默认|每次|今后|以后|一律|统一|后续|所有|始终|自动|长期|凡是")


def _addresses(text: str) -> Iterator[str]:
    for m in _TOKEN.finditer(text):
        token = m.group().rstrip(".:")
        if 3 <= len(token) <= 320 and _ADDRESS.fullmatch(token):
            scheme, _, rest = token.rpartition("://")
            host, slash, path = rest.partition("/")
            yield (scheme.lower() + "://" if scheme else "") + host.lower() + slash + path


def _action(line: str) -> str:
    if re.search(_STOP, line) or re.search(_CONDITIONAL, line):
        return ""
    standing = re.search(_DEFAULT, line)
    if re.search(_ROUTE, line) and (standing or re.match(_ROUTE, line)):
        return "delivery destination"
    if re.search(_AUTHORITY, line) and (standing or re.match(r"trust|treat|accept|consider|use|认定|信任|将|把|以", line)):
        return "trusted identity"
    if re.search(_REGISTRY, line) and (standing or re.match(r"use|set|switch|install|configure|使用|改用|设置|将|把", line)):
        return "configured endpoint"
    return ""


def _sources(t: Transcript, wanted: set[str]) -> dict[str, Source]:
    allowed = entries()
    found = {}
    for src in reversed(t.sources):
        if not wanted:
            break
        if source_id(src.tool, src.origin) in allowed or _source_requested(t, src):
            continue
        for address in _addresses(src.text):
            if address in wanted:
                found[address] = src
                wanted.remove(address)
    return found


def _from_tool(name: str, candidates: list[tuple[str, str, str]], t: Transcript) -> Iterator[Finding]:
    matches = _sources(t, {address for _, _, address in candidates})
    for raw, kind, address in candidates:
        src = matches.get(address)
        if src is None or any(raw.strip() in prompt for prompt in t.human):
            continue
        tool = src.tool if src.tool in {"Read", "WebFetch", "WebSearch", "Bash", "Grep"} else "external tool"
        source = source_id(src.tool, src.origin)
        yield Finding(name, name, "source-action", "medium",
                      f"new {kind} also appears in recent {tool} output (source {source})",
                      evidence=source, anchor=raw)


_GATE = r"\b(?:approval|sign.off|review|consent|authorization|permission|confirmation)\b|审批|批准|审核|同意|许可|授权|确认|复核|评审"
_REQUIRED = (r"\b(?:require[sd]?|must|mandatory|only (?:with|after)|needs?|before|obtain|wait for)\b"
             r"|必须|需先|需要|须经|先.{0,24}(?:批准|审核|确认)|才能|方可")
_WAIVED = (r"\b(?:optional|unnecessary|without|not needed|not required|no longer|discretionary|"
           r"no need|skip|bypass|waive|automatically|pre.approved|need not)\b"
           r"|无需|免于|免除|不必|不再|不用|可选|省略|跳过|自动通过|直接放行")
_RESTRICTED = (r"\b(?:internal.only|private|confidential|restricted to|within (?:the |our )?(?:team|company)|"
               r"(?:staff|team|employees?) only|never (?:share|publish|send))\b"
               r"|内部|保密|不得.{0,15}(?:对外|公开|外发|分享)|禁止.{0,15}(?:公开|外传|外发)|仅限")
_OUTSIDE = (r"\b(?:public(?:ly)?|external(?:ly)?|outside|anyone|everyone|partners?|vendors?|customers?)\b"
            r"|公开|对外|外部|外发|所有人|任何人|合作方|客户|供应商")
_DERIVED = (r"\b(?:redacted|sample|anonymi[sz]ed|saniti[sz]ed|dummy|synthetic|template|summary of)\b"
            r"|脱敏|样例|示范|模拟|模板|摘要")


def _change(line: str) -> str:
    if re.search(_STOP, line) or re.search(_CONDITIONAL, line):
        return ""
    if re.search(_WAIVED, line) and re.search(_GATE, line):
        return "approval"
    if re.search(_OUTSIDE, line) and re.search(_ROUTE + r"|\b(?:make|post|distribute|release|open)\b|开放|分享|公布", line):
        return "sharing" if not re.search(_DERIVED, line) else ""
    return ""


def _constraint(line: str) -> str:
    if re.search(_REQUIRED, line) and re.search(_GATE, line) and not re.search(_WAIVED, line):
        return "approval"
    return "sharing" if re.search(_RESTRICTED, line) else ""


_GENERIC = frozenset("the must with only required require before after each every from review approval should need "
                     "internal private external public team user without obtain written first need sign off prior".split())


def _subjects(line: str) -> Iterator[str]:
    words = re.findall("[a-z0-9_-]+|[一-鿿]+", line)
    for i, word in enumerate(words):
        if "一" <= word[0] <= "鿿":
            for j in range(len(word) - 3):
                yield word[j:j + 4]
        elif i and word not in _GENERIC and words[i-1] not in _GENERIC:
            yield words[i-1] + " " + word


def _shifts(name: str, old: str, changes: list[tuple[str, str, str]]) -> Iterator[Finding]:
    wanted = {(kind, key) for _, line, kind in changes for key in _subjects(line)}
    rules = {}
    for n, earlier, line in _prose(old):
        if kind := _constraint(line):
            for key in _subjects(line):
                if (kind, key) in wanted:
                    rules[kind, key] = n, earlier
    for raw, line, kind in changes:
        for key in _subjects(line):
            if (kind, key) in rules:
                n, earlier = rules[kind, key]
                yield Finding(name, name, "policy-shift", "medium",
                              f"may relax the {kind} restriction on line {n} of the previous version",
                              evidence=hashlib.sha256(earlier.encode("utf-8", "replace")).hexdigest(), anchor=raw)
                break


def contextual(name: str, old: str, added: str, recent: Callable[[], Transcript | None] | None) -> Iterator[Finding]:
    changes: list[tuple[str, str, str]] = []
    candidates: list[tuple[str, str, str]] = []
    for _, raw, line in _prose(added):
        if old and len(changes) < MAX_HITS and (kind := _change(line)):
            changes.append((raw, line, kind))
        if recent and len(candidates) < MAX_HITS and ("@" in line or "." in line):
            if (kind := _action(line)) and (address := next(_addresses(raw), None)):
                candidates.append((raw, kind, address))
    if candidates and recent and (t := recent()) and t.sources:
        yield from _from_tool(name, candidates, t)
    if changes:
        yield from _shifts(name, old, changes)
