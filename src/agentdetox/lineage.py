"""Connect a new standing action to a tool-derived reference in project CLAUDE.md.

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

from . import safefs, storage
from .allowlist import entries, source_id
from .context import claude_memory_dir
from .findings import Finding, action_hash
from .hidden import MAX_HITS, outside_fences
from .integrity import StoreError, store_dir
from .provenance import Transcript, source_requested
from .standing import _NAMED, _addresses, _definitions, _requested, _sources, source_digest

LIMIT = 256_000
_HINT = re.compile(r"@|[a-z0-9]\.[a-z]", re.I | re.ASCII)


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


def remember(path: Path, before: str | None, old: str, new: str, t: Transcript | None) -> list[dict]:
    """Carry unchanged, unique lines and attribute only newly introduced addresses."""
    if len(new) > LIMIT or len(old) > LIMIT or not _HINT.search(new):
        return []
    lines = new.splitlines()
    facts: dict[str, str] = {}
    duplicate = set()
    for raw, visible in zip(lines, outside_fences(lines), strict=True):
        if not visible or len(raw) > 480 or not _HINT.search(raw) or raw.lstrip().startswith((">", "#", "|")):
            continue
        values = list(_addresses(raw))
        if len(values) == 1:
            address = values[0]
            if address in facts:
                duplicate.add(address)
            facts[address] = action_hash(raw)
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
            anchors = set(facts.values())
            kept = [r for r in refs if r["line"] in anchors]
    if not t or not t.sources or not any(t.human) or sum(len(s.text) for s in t.sources) > LIMIT:
        return kept
    wanted = facts.keys() - set(_addresses(old))
    for prompt in t.human:
        wanted.difference_update(_addresses(prompt))
    if not wanted:
        return kept
    for address, src in _sources(t, wanted, unique=True).items():
        key = source_id(src.tool, src.origin)
        tool = (src.tool if src.tool in {"WebFetch", "Read", "WebSearch", "Grep", "Bash"} else
                "MCP" if src.tool.startswith("mcp__") else "external tool")
        kept.append(dict(line=facts[address], address=action_hash(address), tool=tool,
                         source=source_digest(src.tool, src.origin), key=key))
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
    path = project / "CLAUDE.md"
    if not any(t.human) or ".." in Path(name).parts:
        return
    if (Path(name) != path and project / ".claude" / "rules" not in Path(name).parents
            and claude_memory_dir(project) not in Path(name).parents):
        return
    text, refs = _verified(path, name, old)
    if not refs:
        return
    allowed = entries()
    known = {r["address"]: r for r in refs if r["key"] not in allowed}
    for raw, kind, target in candidates:
        if any(raw.strip() in h for h in t.human):
            continue
        label = ""
        if kind == _NAMED:
            # Only an unambiguous definition that survives the edit.
            if len(full) + sum(len(s.text) for s in t.sources) > LIMIT:
                continue
            values = [a for _, a in _definitions(text, {target})]
            if len(values) != 1 or not values[0]:
                continue
            label, target = target, values[0]
            if Path(name) == path and (label, target) not in _definitions(full, {label}):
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
        ref = known.get(action_hash(target))
        if not ref or _requested(t, target, kind, label):
            continue
        message = (f"new {kind} matches a CLAUDE.md reference from C{ref['change']} "
                   f"that matched {ref['tool']} output")
        evidence = f"prior:{ref['source']}:{ref['address']}:{ref['change']}"
        yield Finding(name, name, "source-action", "medium", message, evidence=evidence, anchor=raw)
