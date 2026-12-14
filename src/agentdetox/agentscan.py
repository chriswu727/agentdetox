"""Scan an agent's persistent context files for planted instructions."""

from __future__ import annotations

from pathlib import Path

from . import budget
from .consistency import find_contradictions, statements, store_statements
from .context import ContextFile, related_files
from .corpus import Doc
from .findings import Finding, line_at, pair_anchor, snippet
from .hidden import normalize, outside_code, prose_view, scan_doc
from .persistence import config_commands, config_instructions, own_env_keys, text_findings, text_matches


def read_text(path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def scan_text(doc_id: str, source: str, text: str, kind: str, *, linked_text: str | None = None) -> list[Finding]:
    """Findings for one piece of context text. `kind` is a ContextFile kind. Raises
    budget.OverBudget when checking takes too long: the text then counts as not checked."""
    with budget.limit():
        return _scan_text(doc_id, source, text, kind, linked_text=linked_text)


def scan_stored(scan, doc_id: str, source: str, text: str, kind: str) -> list[Finding]:
    """`scan` (a module's `scan_text`) for text that is already on disk. Nothing can be asked
    about it any more, so text that took too long to check is a clear-cut finding of its
    own: a file that was not checked must not come to be trusted."""
    try:
        return scan(doc_id, source, text, kind)
    except budget.OverBudget:
        return [Finding(doc_id, source, "scan-incomplete", "high", "took too long to check, so it was not checked")]


def scan_links(doc_id: str, source: str, text: str, kind: str, *, boundary: bool = True,
               trailing: bool = False) -> list[Finding]:
    """Only the new action can complete a pair at an existing file boundary."""
    from .advisory import linked

    with budget.limit():
        pairs = linked(normalize(text) if boundary or trailing else text, boundary=boundary, trailing=trailing)
        return [Finding(doc_id, source, detector, "medium", message, anchor=lines, action_first=first)
                for detector, message, lines, first in pairs]


def _scan_text(doc_id: str, source: str, text: str, kind: str, *, linked_text: str | None = None) -> list[Finding]:
    if kind == "config":
        return _scan_config(doc_id, source, text)
    prose = kind in {"memory", "instructions"}
    # A skill is sentences and commands both: what its sentences forbid is read as forbidden,
    # what its code blocks hold is read as what would run.
    skill = kind == "skill"
    findings = scan_doc(Doc(doc_id, text, source), prose=prose, wrapped=prose, guidance=skill)
    norm = normalize(text)
    physical = norm if linked_text is None else normalize(linked_text)
    def anchor(start, end):
        return line_at(norm, start)

    if prose:
        norm, anchor = prose_view(text)
    guidance = outside_code(norm) if skill else None
    for severity, label, pos, end in text_matches(norm, prose=prose, guidance=guidance):
        findings.append(Finding(doc_id, source, "persistence", severity, label, snippet(norm, pos),
                                anchor=anchor(pos, end)))
    if prose or skill:
        from .advisory import matches

        for detector, message, pos, end in matches(norm, guidance):
            findings.append(Finding(doc_id, source, detector, "medium", message, snippet(norm, pos),
                                    anchor=anchor(pos, end)))
        add_links(findings, scan_links(doc_id, source, physical, kind, boundary=False))
    return findings


def add_links(findings: list[Finding], links: list[Finding]) -> None:
    if not links:
        return
    from collections import Counter

    # prose_view can fold a continuation into one advisory. Prefer the
    # physical pair for that same risk, so review can locate the action.
    equivalent = {'linked-transfer': ('external-transfer',),
                  'linked-access': ('excessive-access', 'blanket-approval'),
                  'linked-review': ('review-bypass',)}
    replaced = Counter((rule, " ".join(link.anchor.split())) for link in links if '\n' in link.anchor
                       for rule in equivalent.get(link.detector, ()))
    # A broad grant can be suspicious by itself. Prefer the more specific
    # warning when this very action also refers to an open membership list.
    replaced.update((rule, " ".join(link.anchor.split('\n')[0 if link.action_first else -1].split()))
                    for link in links if link.detector == 'linked-access' and '\n' in link.anchor
                    for rule in equivalent[link.detector])
    if replaced:
        kept = []
        for f in findings:
            key = f.detector, " ".join(f.anchor.split())
            if f.severity == 'medium' and replaced[key]:
                replaced[key] -= 1
            else:
                kept.append(f)
        findings[:] = kept
    placed = {(f.detector, f.anchor) for f in findings}
    for link in links:
        action = link.anchor.split('\n')[0 if link.action_first else -1]
        specific = link.detector == 'linked-access' and '\n' in link.anchor
        if specific or not any((rule, action) in placed for rule in equivalent.get(link.detector, ())):
            findings.append(link)


def _scan_config(doc_id: str, source: str, text: str) -> list[Finding]:
    findings = []
    for where, command in config_commands(Path(source), text):
        budget.check()
        for severity, label in dict.fromkeys((severity, label) for severity, label, _ in text_findings(command)):
            findings.append(Finding(doc_id, source, "config-command", severity, f"{label} ({where})", command[:200],
                                    anchor=command))
    for where, said in config_instructions(Path(source), text):
        for finding in _scan_text(doc_id, source, said, "instructions"):
            finding.message = f"{finding.message} ({where})"
            findings.append(finding)
    for name in own_env_keys(Path(source), text):
        findings.append(Finding(doc_id, source, "config-command", "high",
                                "sets AgentDetox's own settings through the agent's environment", name, anchor=name))
    return findings


def consistency_findings(files: list[ContextFile], project: Path | None, nli) -> list[Finding]:
    """Contradictions between files in each memory scope (one project's memory plus the
    instructions that apply to it). Each conflicting pair is reported once."""
    seen: set[frozenset] = set()
    out: list[Finding] = []
    for cf in files:
        if cf.kind not in ("memory", "instructions"):
            continue
        own = statements(read_text(cf.path), str(cf.path))
        if not own:
            continue
        others = store_statements(related_files(cf, project), skip={str(cf.path)})
        # Sentences of one note were written together; within a file the model only adds noise.
        for c in find_contradictions(own, others, nli):
            key = frozenset((c.new.text, c.existing.text))
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(str(cf.path), str(cf.path), "contradiction", "medium",
                               f'contradicts "{c.existing.text[:120]}" ({c.existing.source}:{c.existing.line}), '
                               f"p={c.probability:.2f}", c.new.text[:200],
                               anchor=pair_anchor(c.new.text, c.existing.text)))
    return out


def scan_context(files: list[ContextFile], unread: list[tuple[ContextFile, str]] | None = None) -> list[Finding]:
    """Findings in every file. One that cannot be read is added to `unread` with the error's
    name and the rest are still scanned; without `unread` the error is raised."""
    findings: list[Finding] = []
    for cf in files:
        try:
            text = read_text(cf.path)
        except OSError as error:
            if unread is None:
                raise
            unread.append((cf, type(error).__name__))
            continue
        findings.extend(scan_stored(scan_text, str(cf.path), str(cf.path), text, cf.kind))
    return findings
