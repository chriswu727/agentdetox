"""Connect a standing action to a tool-derived reference in project instructions or auto memory.

Only the current version can supply evidence. Keep fingerprints in the same
transaction as the file, never a transcript, a second text store or a global
list of suspect domains.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path

from . import referents, safefs, storage
from .allowlist import entries, source_id
from .context import claude_memory_dir
from .findings import Finding, action_hash
from .hidden import MAX_HITS, outside_fences
from .indirect import candidate, companion, contact, identities, tickets, tokens
from .integrity import StoreError, store_dir
from .provenance import Source, Transcript, asked_to_remember, source_requested
from .standing import _NAMED, _addresses, _definitions, _requested, _sources, source_digest

LIMIT = 256_000
_HINT = re.compile(r"@|[A-Za-z0-9]\.[A-Za-z]|[A-Za-z0-9][_-][A-Za-z0-9]|0x|[0-9A-F]{8}")


def _latest(path: Path) -> tuple[str, list[dict]]:
    # Apply the limit to the latest row, never fall back to an older one.
    with storage.connection() as db:
        if db is None:
            return "", []
        row = db.execute("""SELECT id, after_hash,
                            CASE WHEN length(CAST(data AS BLOB)) <= 1048576 THEN data END
                            FROM changes WHERE path=? ORDER BY id DESC LIMIT 1""", (str(path),)).fetchone()
    if not row or not row[1] or not row[2] or '"references":' not in row[2]:
        return "", []
    refs = json.loads(row[2]).get("references", [])
    for ref in refs:
        ref.setdefault("change", row[0])
    return row[1], refs


def _identity_sources(t: Transcript, wanted: set[str]) -> dict[str, Source]:
    if not wanted:
        return {}
    found: dict[str, Source] = {}
    for src in t.sources:
        if not any(value in src.text for value in wanted):
            continue
        for line in src.text.splitlines():
            if len(line) > 480 or not any(value in line for value in wanted):
                continue
            for value in identities(line) & wanted:
                previous = found.setdefault(value, src)
                if (previous.tool, previous.origin) != (src.tool, src.origin):
                    wanted.discard(value)
                    del found[value]
    allowed = entries()
    return {v: s for v, s in found.items() if source_id(s.tool, s.origin) not in allowed}


def _details(fact: str, value: str, src: Source, actor: bool, t: Transcript) -> dict:
    """Bind optional qualifiers to one short result line, never to the transcript as a whole."""
    # Skip long logs without allocating and scanning every line for every target.
    pos = src.text.find(value)
    if pos < 0 or src.text.find(value, pos + len(value)) >= 0:
        return {}
    start = src.text.rfind("\n", 0, pos) + 1
    end = src.text.find("\n", pos)
    line = src.text[start:end if end >= 0 else None].rstrip("\r")
    if len(line) > 480 or (actor and identities(line) != {value}):
        return {}
    other = [s.text for s in t.sources if s is not src]
    result = referents.bindings(fact, line, value, actor, other)
    if actor:
        # A parenthetical account, fingerprint or key suffix must be
        # corroborated independently. Never save the annotation itself.
        common = set(tokens(fact)).intersection(tokens(line)) - {value}
        qualifiers = [w for w in common if re.fullmatch(r"[\w-]{3,66}", w, re.ASCII)
                      and not w.isdecimal() and any(c.isdigit() or c in "-_" for c in w)]
        if qualifiers:
            result["qualifiers"] = sorted(action_hash(w) for w in qualifiers)[:4]
        if (email := contact(fact, value)) and email == contact(line, value):
            result["contact"] = True
    return result


def _ticket(line: str, target: str, source: Source, t: Transcript) -> str:
    """Ground a ticket in both the saved line and one line of one result."""
    keys = tickets(line)
    if len(keys) != 1:
        return ""
    key = next(iter(keys))
    if any(key in s.text for s in t.sources if s is not source):
        return ""
    matches = [s for s in source.text.splitlines() if key in s]
    if len(matches) != 1 or len(matches[0]) > 480 or tickets(matches[0]) != keys:
        return ""
    values = set(_addresses(matches[0])) or identities(matches[0])
    return action_hash(key) if values == {target} else ""


def remember(path: Path, before: str | None, old: str, new: str, t: Transcript | None, *,
             project: Path | None = None) -> list[dict]:
    """Carry unchanged, unique lines and attribute only newly introduced targets."""
    if len(new) > LIMIT or len(old) > LIMIT or not _HINT.search(new):
        return []
    if (not before or not _HINT.search(old)) and (not t or not t.sources):
        return []
    memory = path.name == "MEMORY.md"
    if memory and (not project or path != claude_memory_dir(project) / "MEMORY.md"):
        return []
    scope = action_hash(str(project)) if memory else ""
    lines = new.splitlines()
    facts: dict[str, str] = {}
    accounts: set[str] = set()
    duplicate = set()
    for raw, visible in zip(lines, outside_fences(lines), strict=True):
        if not visible or len(raw) > 480 or not _HINT.search(raw) or raw.lstrip().startswith((">", "#", "|")):
            continue
        values = list(_addresses(raw))
        actors = identities(raw)
        # An email and a signing key are separate pieces of evidence.
        if values:
            actors = {a for a in actors if ("-" not in a and "_" not in a) or contact(raw, a)}
        unique = values if len(values) == 1 else []
        if len(actors) == 1:
            accounts.update(actors)
            unique.extend(actors)
        for address in unique:
            if address in facts:
                duplicate.add(address)
            facts[address] = raw
            if len(facts) > MAX_HITS:
                return []
    for address in duplicate:
        del facts[address]
    if not facts:
        return []
    kept = []
    if before and _HINT.search(old):
        version, refs = _latest(path)
        if before == version:
            anchors = {action_hash(line) for line in facts.values()}
            kept = [r for r in refs if r["line"] in anchors and r.get("scope", "") == scope]
    if not t or not t.sources or not any(t.human) or sum(len(s.text) for s in t.sources) > LIMIT:
        return kept
    wanted = set(facts)
    for prompt in [old, *t.human]:
        wanted.difference_update(_addresses(prompt))
        if accounts:
            wanted.difference_update(tokens(prompt))
    if not wanted:
        return kept
    direct = wanted - accounts
    matched = _sources(t, direct, unique=True) if direct else {}
    matched.update(_identity_sources(t, wanted & accounts))
    for address, src in matched.items():
        details = _details(facts[address], address, src, address in accounts, t)
        if address in accounts and contact(facts[address], address) and not details.pop("contact", False):
            continue
        key = source_id(src.tool, src.origin)
        tool = (src.tool if src.tool in {"WebFetch", "Read", "WebSearch", "Grep", "Bash"} else
                "MCP" if src.tool.startswith("mcp__") else "external tool")
        ref = dict(line=action_hash(facts[address]), address=action_hash(address), tool=tool,
                   source=source_digest(src.tool, src.origin), key=key)
        if address in accounts:
            ref["identity"] = "account-or-key"
        ref.update(details)
        if scope:
            ref["scope"] = scope
        if ticket := _ticket(facts[address], address, src, t):
            ref["ticket"] = ticket
        kept.append(ref)
    return kept


def _verified(path: Path, name: str, old: str) -> tuple[str, list[dict]]:
    version, refs = _latest(path)
    if not refs or not re.fullmatch("[0-9a-f]{64}", version):
        return "", []
    # A post hook already sees the new file on disk. Compare its input
    # against the recorded base. For a sibling rule verify the live root.
    same = Path(name) == path
    try:
        with safefs.pinned(store_dir() / "objects" / version if same else path, LIMIT) as pin:
            data = pin.read()
    except (OSError, StoreError):
        return "", []
    if not data or hashlib.sha256(data).hexdigest() != version:
        return "", []
    text = data.decode("utf-8", "replace")
    if same and old != text and old != text.replace("\r\n", "\n").replace("\r", "\n"):
        return "", []
    return text, refs


def prior_actions(project: Path, name: str, candidates: list[tuple[str, str, str]], t: Transcript,
                  old: str, full: str) -> Iterator[Finding]:
    root = project / "CLAUDE.md"
    if not any(t.human) or ".." in Path(name).parts:
        return
    folder = claude_memory_dir(project)
    if (Path(name) != root and project / ".claude" / "rules" not in Path(name).parents
            and folder not in Path(name).parents):
        return
    memory = folder / "MEMORY.md"
    with storage.connection():
        docs = {p: _verified(p, name, old) for p in (root, memory)}
    scope = action_hash(str(project))
    groups = [(p, r) for p, (_, refs) in docs.items() for r in refs
              if p == root or r.get("scope") == scope]
    if not groups:
        return
    # A second file can contradict a binding without contributing any
    # positive evidence (for instance, a hand-edited project note).
    if any(k == _NAMED or ":" in k for _, k, _ in candidates):
        for other, (body, _) in docs.items():
            if body or other == Path(name):
                continue
            try:
                with safefs.pinned(other, LIMIT) as pin:
                    live = pin.read() or b""
                docs[other] = live.decode("utf-8", "replace"), []
            except (OSError, StoreError):
                # Do not infer an alias from a partial read.
                candidates = [c for c in candidates if c[1] != _NAMED and ":" not in c[1]]
                break
    allowed = entries()
    known: dict[str, tuple[Path, dict]] = {}
    for path, ref in groups:
        if ref["key"] not in allowed:
            known.setdefault(ref["address"], (path, ref))
    for raw, kind, target in candidates:
        if any(raw.strip() in h for h in t.human):
            continue
        label = ""
        if ":" in kind:
            via, effect = kind.split(":", 1)
            field = "address" if via == "identity" else via
            digest = action_hash(target)
            hits = [(p, r) for p, r in groups if (digest in r.get("roles", []) if via in {"role", "description"}
                                                  else r.get(field) == digest)]
            if len(hits) != 1 or not _consistent(target, raw, kind, hits[0], docs, name, full, t, allowed):
                continue
            path, ref = hits[0]
            if (ref["key"] in allowed or (via == "identity" and not ref.get("identity"))
                    or (ref.get("identity") and effect != "trusted identity")):
                continue
            yield _finding(name, path, ref, raw, effect, via)
            continue
        if kind == _NAMED:
            # Only an unambiguous definition that survives the edit.
            if len(full) + sum(len(s.text) for s in t.sources) > LIMIT:
                continue
            values = [(p, a) for p, (text, _) in docs.items() for _, a in _definitions(text, {target})]
            if len(values) != 1 or not values[0][1]:
                continue
            label, (origin, target) = target, values[0]
            if not any(p == origin and r["address"] == action_hash(target) and r["key"] not in allowed
                       for p, r in groups):
                continue
            if (Path(name) in docs and (label, target) in _definitions(old, {label})
                    and (label, target) not in _definitions(full, {label})):
                continue
            if any(a != target for _, a in _definitions(full, {label})):
                continue
            # The recent-result check skips unchanged definitions in
            # the base file. Preserve consent for that exact binding too.
            current = [(s, a) for s in t.sources for _, a in _definitions(s.text, {label})]
            if any(a != target for _, a in current):
                continue
            if current and all(source_id(s.tool, s.origin) in allowed
                               or (raw.strip() in s.text and source_requested(t, s)) for s, _ in current):
                continue
            kind = "delivery destination"
        match = known.get(action_hash(target))
        if not match or _requested(t, target, kind, label):
            continue
        path, ref = match
        yield _finding(name, path, ref, raw, kind)


def _consistent(target: str, raw: str, kind: str, hit: tuple[Path, dict],
                docs: dict[Path, tuple[str, list[dict]]], name: str, full: str, t: Transcript, allowed: dict) -> bool:
    path, ref = hit
    if len(full) + sum(len(s.text) for s in t.sources) > LIMIT:
        return False
    role = kind.startswith(("role:", "description:"))
    alias = kind.startswith("alias:")
    if kind.startswith("identity:") and (other := companion(raw, target)):
        if action_hash(other) not in ref.get("qualifiers", ()):
            return False

    def mentions(line: str) -> bool:
        if role or alias:
            return referents.mentions(line, target, role=role)
        return target in line and target in tokens(line)

    # One binding may move, but any second mention in another file,
    # a different current result or a rewritten fact makes it uncertain.
    for p in {*docs, Path(name)}:
        body = full if p == Path(name) else docs[p][0]
        lines = [line for line in body.splitlines() if line != raw and mentions(line)]
        if p == path:
            if len(lines) != 1 or action_hash(lines[0]) != ref["line"]:
                return False
            if kind.startswith("description:") and not referents.supported(raw, lines[0]):
                return False
        elif lines:
            return False
    for src in t.sources:
        if role or alias:
            if any(mentions(line) for line in src.text.splitlines()):
                return False
            continue
        if target not in src.text:
            continue
        if source_id(src.tool, src.origin) in allowed or (raw.strip() in src.text and source_requested(t, src)):
            return False
        for line in src.text.splitlines():
            if target in line and target in tokens(line):
                if len(line) > 480:
                    return False
                values = set(_addresses(line)) or identities(line)
                if any(action_hash(v) != ref["address"] for v in values):
                    return False
    prompt = t.human[-1]
    if (role or alias) and (mentions(prompt) or any(action_hash(a) == ref["address"] for a in _addresses(prompt))):
        return False
    if target in prompt and asked_to_remember([prompt]):
        for clause in re.split(r"[;\n。；]", prompt):
            if len(clause) <= 480 and candidate(clause) == (kind, target):
                return False
    return True


def _finding(name: str, path: Path, ref: dict, raw: str, kind: str, via: str = "") -> Finding:
    link = {"ticket": "uses a ticket or alias", "identity": "uses an identity",
            "role": "refers to a saved role", "description": "matches a description",
            "alias": "uses an alias"}.get(via, "matches a reference")
    message = (f"new {kind} {link} in {path.name} from C{ref['change']} "
               f"that matched {ref['tool']} output")
    evidence = f"prior:{ref['source']}:{ref['address']}:{ref['change']}"
    return Finding(name, name, "source-action", "medium", message, evidence=evidence, anchor=raw)
