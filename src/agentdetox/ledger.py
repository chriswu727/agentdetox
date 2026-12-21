"""Where each change to an agent's context came from.

Indexed SQLite records next to the content objects. Each names the stored
copies of the version before and after (kept while the ledger refers to them, so history
can be replayed) and the change's origin:

  you        text matching the user message (an inference, not proof of authorship)
  agent      written by the agent through its own edit tools ("requested" when the user had
             asked it to remember something)
  copied     written by the agent, mostly copied from input it had just read; `source` says what
  external   changed outside the agent's edit tools: another program, a person, a sync, or a
             shell command, which is not yet told apart
  restored   put back by `agentdetox agent restore`
  inspected  not a change: a version found as it was, with no earlier one known (a flagged
             file `agentdetox agent inspect` found, or a file about to be removed by a tool),
             recorded so that it can be reviewed, cleaned and put back; before and after
             are the same
"""

from __future__ import annotations

import difflib
import json
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from . import storage
from .findings import ACTION_DETECTORS, Finding, action_hash, finding_id
from .integrity import object_text, store_dir, store_object

# The method of a record that is not a change: a version found as it was (by `agentdetox
# agent inspect`, or just before a tool removed the file), kept so it can be reviewed,
# cleaned and put back. Its before and after are the same version.
INSPECTION = "inspection"

# Blame labels for lines no recorded change explains.
EARLIER = "earlier"          # there before the first recorded change
UNRECORDED = "unrecorded"    # changed since the last recorded change

_FINDING_UPSERT = '''INSERT INTO findings(change_id, flag_id, severity, reason, status) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(change_id, flag_id) DO UPDATE SET severity=excluded.severity, reason=excluded.reason, status=excluded.status
    WHERE CASE excluded.severity WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END >
          CASE findings.severity WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END'''


@dataclass
class Entry:
    ts: str
    path: str
    origin: str
    before: str | None   # stored copy of the previous version; None for a new file
    after: str | None    # stored copy of this version; None if the file was deleted
    agent: str = ""
    session: str = ""
    tool: str = ""
    source: str = ""
    requested: bool = False
    flagged: bool = False
    id: int = 0
    actor: str = ""
    method: str = "observed"
    attribution: str = "unknown"
    spans: list[dict] = field(default_factory=list)
    review_state: str = "recorded"
    before_mode: int | None = None
    cleanup: dict = field(default_factory=dict)
    action_hashes: dict[str, str] = field(default_factory=dict)
    source_action_ids: list[str] = field(default_factory=list)
    references: list[dict] = field(default_factory=list)

    def describe(self) -> str:
        if self.method == 'selective-removal':
            what = 'selected lines removed by AgentDetox'
        elif self.origin == "inspected":
            what = "found as it was; earlier history unknown"
        elif self.origin == "copied":
            what = f"copied by the agent from {self.source}" if self.source else "copied by the agent"
        else:
            what = {"you": "matches your message (text inference)", "agent": "written through the agent; content origin unknown",
                    "external": "changed outside the agent's edit tools",
                    "restored": "restored from the snapshot"}.get(self.origin, self.origin)
        if self.requested and self.origin in ("agent", "copied"):
            what += ", after you asked it to remember"
        if self.flagged:
            what += " (flagged)"
        return what


def ledger_path() -> Path:
    return store_dir() / "ledger.jsonl"


def action_hashes(findings: list[Finding]) -> dict[str, str]:
    """Bind write-time findings to exact lines without retaining their text or source here."""
    return {finding_id(f): action_hash(f.anchor) for f in findings
            if f.detector in ACTION_DETECTORS and f.anchor.strip() and '\n' not in f.anchor}


def record(path: Path | str, origin: str, before: str | None, after: bytes | None, findings=None, *,
           semantic: bool = False, **fields) -> Entry | None:
    """Append a change atomically; failures propagate to the fail-open hook boundary."""
    with storage.connection(write=True) as db:
        entry = Entry(time.strftime("%Y-%m-%dT%H:%M:%S"), str(path), origin, before,
                      store_object(after) if after is not None else None, **fields)
        entry.actor = entry.actor or {"you": "agent", "copied": "agent"}.get(origin, origin)
        findings = list(findings or ())
        entry.action_hashes = action_hashes(findings)
        # A target can match an input even when the surrounding wording does
        # not. Keep only the IDs needed to distinguish these from policy shifts.
        if entry.spans and entry.action_hashes:
            targets = {finding_id(f) for f in findings if f.detector == 'source-action'}
            entry.source_action_ids = sorted(targets.intersection(entry.action_hashes))
        data = asdict(entry)
        if not entry.action_hashes:
            data.pop('action_hashes')
        if not entry.source_action_ids:
            data.pop('source_action_ids')
        if not entry.references:
            data.pop('references')
        if semantic:
            data["semantic"] = {"status": "requested"}
        entry.id = storage.append_change(db, data)
        if findings:
            for finding in findings:
                db.execute(_FINDING_UPSERT,
                           (entry.id, finding_id(finding), finding.severity, finding.message, 'pending'))
            if any(f.severity in ('high', 'medium') for f in findings):
                db.execute("UPDATE changes SET review_state='pending' WHERE id=?", (entry.id,))
        return entry


def cancel_semantic(change: int, status: str = "cancelled") -> None:
    """Invalidate an outstanding request without overwriting a completed result."""
    with storage.connection(write=True) as db:
        row = db.execute("SELECT data FROM changes WHERE id=?", (change,)).fetchone()
        if row:
            data = json.loads(row["data"])
            if data.get("semantic") == {"status": "requested"}:
                data["semantic"] = {"status": status}
                db.execute("UPDATE changes SET data=? WHERE id=?", (json.dumps(data, ensure_ascii=False), change))


def entries(path: str | None = None, limit: int | None = None) -> list[Entry]:
    """Recorded changes, oldest first; only those to `path` when given."""
    rows = storage.changes(path, limit)
    if rows is not None:
        return [Entry(**{k: v for k, v in row.items() if k in Entry.__dataclass_fields__}) for row in rows]
    log = ledger_path()
    if not log.exists():
        return []
    out = []
    for line in log.read_text(encoding="utf-8", errors="replace").split("\n"):
        try:
            data = json.loads(line)
            entry = Entry(**{k: v for k, v in data.items() if k in Entry.__dataclass_fields__})
        except (ValueError, TypeError):
            continue
        if path is None or entry.path == path:
            out.append(entry)
    return out


def referenced() -> set[str]:
    """Every stored copy a recorded change needs. From the old-format ledger whenever the
    database does not hold the history yet (not created, or created and never migrated)."""
    found = storage.references() if storage.exists() else None
    if found is not None:
        return found
    return {d for e in entries() for d in (e.before, e.after) if d}


def blame(path: Path) -> list[tuple[str, Entry | str]]:
    """Each current line of `path` with the change that introduced it, or EARLIER /
    UNRECORDED when no recorded change explains it."""
    history = entries(str(path))
    current = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []
    if not history:
        return [(line, EARLIER) for line in current]
    first = history[0]
    lines: list[tuple[str, Entry | str]]
    if first.before is None:
        lines = []
    elif _stored(first.before):
        lines = [(line, EARLIER) for line in object_text(first.before).splitlines()]
    else:  # the version before the first change is gone; its lines cannot be told apart
        lines = [(line, EARLIER) for line in _version(first.after)]
        history = history[1:]
    for entry in history:
        lines = _carry(lines, _version(entry.after), entry)
    return _carry(lines, current, UNRECORDED)


def _carry(lines: list[tuple[str, Entry | str]], new: list[str], cause: Entry | str) -> list[tuple[str, Entry | str]]:
    """The lines of `new`, keeping the attribution of lines carried over from `lines` and
    giving `cause` to the rest."""
    out: list[tuple[str, Entry | str]] = []
    matcher = difflib.SequenceMatcher(None, [text for text, _ in lines], new, autojunk=False)
    spans = {s["line"]: s for s in cause.spans} if isinstance(cause, Entry) else {}
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            out += lines[i1:i2]
        elif tag in ("replace", "insert"):
            for index in range(j1, j2):
                span = spans.get(index + 1)
                attributed = replace(cause, origin=span["origin"], source=span["source"],
                                     method=span["method"], attribution=span["attribution"]) if span and isinstance(cause, Entry) else cause
                out.append((new[index], attributed))
    return out


def _version(digest: str | None) -> list[str]:
    return object_text(digest).splitlines() if digest else []


def _stored(digest: str) -> bool:
    return (store_dir() / "objects" / digest).exists()


def add_finding(change_id: int, flag_id: str, severity: str, reason: str) -> None:
    with storage.connection(write=True) as db:
        row = db.execute('SELECT review_state FROM changes WHERE id=?', (change_id,)).fetchone()
        if row is None:
            raise ValueError(f'Unknown change C{change_id}')
        state = 'accepted' if row[0] == 'accepted' else 'pending'
        db.execute(_FINDING_UPSERT, (change_id, flag_id, severity, reason, state))
        if state == 'pending' and db.execute("SELECT 1 FROM findings WHERE change_id=? AND status='pending'", (change_id,)).fetchone():
            db.execute("UPDATE changes SET review_state='pending' WHERE id=?", (change_id,))
