"""Review exact observed versions without granting permanent source trust."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import json
import os
import re
import time
import uuid
from pathlib import Path

from . import allowlist, cleanup, events, judge, ledger, storage
from .agentscan import scan_stored, scan_text
from .context import classify, claude_memory_dir, display_path, is_hook_script, short_path
from .findings import ACTION_DETECTORS, Finding, action_hash, action_line, finding_id, printable
from .hidden import normalize
from .integrity import (
    StoreError,
    baseline_entries,
    object_text,
    quarantine_copy,
    restore_object,
    store_dir,
    store_lock,
    store_object,
)
from .persistence import guarded_sections
from .provenance import source_label as _source_label


def number(value: str, prefix: str = 'C') -> int:
    if not re.fullmatch(prefix + r'[1-9][0-9]{0,17}', value.upper()):
        raise ValueError(f'Expected a {prefix} id, such as {prefix}42')
    return int(value[1:])


def get(change_id: str) -> dict:
    with storage.connection() as db:
        row = db.execute('SELECT * FROM changes WHERE id=?', (number(change_id),)).fetchone() if db else None
        if row is None:
            raise ValueError(f'Unknown change {change_id}. `agentdetox review` lists the changes that need '
                             'attention, `agentdetox review --all` every recorded one')
        return dict(row)


INSPECTION = ledger.INSPECTION


def inspected(row: dict) -> bool:
    """Whether a record is of a version found as it was, not of a change: it has no earlier
    version, and every line of it can be chosen for cleanup."""
    return json.loads(row['data']).get('method') == INSPECTION


def _digest(path: Path) -> str | None:
    if path.is_symlink():
        raise StoreError(f'Symbolic links are not supported for review actions: {path}')
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def _pinned_digest(pin) -> str | None:
    """The hash of the file a safefs pin holds, read through its opened folder."""
    if pin.is_link():
        raise StoreError(f'Symbolic links are not supported for review actions: {pin.path}')
    data = pin.read()
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _check_current(row: dict, settings: bool = False, pin=None) -> Path:
    path = Path(row['path'])
    digest = _pinned_digest(pin) if pin is not None else _digest(path)
    if digest != row['after_hash'] and not (settings and _same_settings(path, row['after_hash'])):
        raise StoreError(f'{path} changed after C{row["id"]}; inspect the latest file before taking action')
    return path


def _same_settings(path: Path, digest: str | None) -> bool:
    """A config file whose security-relevant sections are still those of `digest`. Agents
    rewrite their own config at every start (counters, caches), which must not make a
    reviewed version impossible to accept."""
    if path.suffix not in ('.json', '.toml') or digest is None or not path.is_file():
        return False
    return guarded_sections(path, path.read_text(encoding='utf-8', errors='replace')) == \
        guarded_sections(path, object_text(digest))


def list_changes(since: str | None = None, all_changes: bool = False) -> list[dict]:
    args = []
    where = '' if all_changes or since else " WHERE review_state='pending'"
    if since:
        if not re.fullmatch(r'[1-9][0-9]*d', since):
            raise ValueError('Use a duration such as --since 7d')
        where = ' WHERE ts>=?'
        args.append(time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - int(since[:-1]) * 86400)))
    with storage.connection() as db:
        if db is None:
            return []
        return [dict(r) for r in db.execute('SELECT * FROM changes' + where + ' ORDER BY id DESC LIMIT 200', args)]


def page(*, since: str | None = None, all_changes: bool = False, project: Path | None = None,
         file: Path | None = None, search: str = '', page_number: int = 1, page_size: int = 20,
         group_by: str = 'file') -> dict:
    if page_number < 1 or not 1 <= page_size <= 200:
        raise ValueError('Page must be positive; page size must be between 1 and 200')
    if group_by not in ('file', 'change'):
        raise ValueError('Group by file or change')
    clauses: list[str] = []
    args: list = []
    if not all_changes and not since:
        clauses.append("c.review_state='pending'")
    if since:
        if not re.fullmatch(r'[1-9][0-9]*d', since):
            raise ValueError('Use a duration such as --since 7d')
        clauses.append('c.ts>=?')
        args.append(time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - int(since[:-1]) * 86400)))
    if project:
        project = Path(os.path.abspath(project.expanduser()))
        roots = (project, claude_memory_dir(project))
        clauses.append('(' + ' OR '.join('substr(c.path, 1, ?)=?' for _ in roots) + ')')
        for root in roots:
            prefix = str(root) + os.sep
            args.extend((len(prefix), prefix))
    if file:
        target = file.expanduser()
        if not target.is_absolute():
            target = (project or Path.cwd()) / target
        clauses.append('c.path=?')
        args.append(os.path.abspath(target))
    if search:
        pattern = '%' + search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        clauses.append("(c.path LIKE ? ESCAPE '\\' OR EXISTS "
                       "(SELECT 1 FROM findings f WHERE f.change_id=c.id AND f.reason LIKE ? ESCAPE '\\'))")
        args.extend((pattern, pattern))
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    result: dict = dict(rows=[], page=page_number, page_size=page_size, pages=0, group_by=group_by,
                        total_changes=0, total_files=0, states={}, operations={}, project=str(project) if project else None,
                        filtered=bool(since or all_changes or project or file or search))
    with storage.connection() as db:
        if db is None:
            return result
        if not db.in_transaction:
            db.execute('BEGIN')
        counts = db.execute('SELECT count(*), count(DISTINCT path) FROM changes c' + where, args).fetchone()
        result['total_changes'], result['total_files'] = counts
        result['states'] = {r[0]: r[1] for r in db.execute(
            'SELECT review_state, count(*) FROM changes c' + where + ' GROUP BY review_state', args)}
        operation = ("CASE WHEN after_hash IS NULL THEN 'deleted' WHEN before_hash IS NULL THEN 'added' "
                     f"WHEN json_extract(c.data, '$.method')='{INSPECTION}' THEN 'inspected' ELSE 'modified' END")
        result['operations'] = {r[0]: r[1] for r in db.execute(
            'SELECT ' + operation + ', count(*) FROM changes c' + where + ' GROUP BY 1', args)}
        total = result['total_files'] if group_by == 'file' else result['total_changes']
        result['pages'] = (total + page_size - 1) // page_size
        if group_by == 'file':
            query = '''SELECT c.path, count(*) AS change_count, max(c.id) AS id, max(c.ts) AS ts,
                sum(CASE WHEN c.review_state='pending' THEN 1 ELSE 0 END) AS pending_count
                FROM changes c''' + where + ' GROUP BY c.path ORDER BY max(c.id) DESC LIMIT ? OFFSET ?'
        else:
            query = 'SELECT c.* FROM changes c' + where + ' ORDER BY c.id DESC LIMIT ? OFFSET ?'
        result['rows'] = [dict(r) for r in db.execute(query, [*args, page_size, (page_number - 1) * page_size])]
        sizes = []
        for row in result['rows']:
            summary, versions = _summary(db, row['id'])
            row.update(summary)
            sizes.append(versions)
    # Comparing two versions can take seconds. It is done with the database closed: a reader
    # that held it open this long made a hook's write wait, and then fail.
    for row, versions in zip(result['rows'], sizes):
        if versions is not None:
            row['added'], row['removed'] = _size(*versions)
    return result


_WRITERS = {'you': 'the agent, with your words', 'agent': 'the agent', 'external': 'outside the agent',
            'restored': 'restored by AgentDetox'}
_COPIED = 'copied by the agent from '
_SEVERITY_RANK = "CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"


def _summary(db, change_id: int) -> tuple[dict, tuple[str | None, str | None] | None]:
    """What a change was, in a few words: who wrote it and its most serious open finding.
    Its size is left out; the versions to compare for it are returned beside, or None when
    it has no size to show."""
    change = db.execute('SELECT * FROM changes WHERE id=?', (change_id,)).fetchone()
    data = json.loads(change['data'])
    origin = data.get('origin', '')
    if data.get('method') == 'selective-removal':
        writer = 'selected lines removed by AgentDetox'
    elif data.get('method') == INSPECTION:
        writer = 'found as it was, earlier history unknown'
    elif origin == 'copied' and data.get('source'):
        writer = _COPIED + data['source']
    elif origin == 'external' and data.get('method') == 'before-after':
        writer = 'during a shell command, writer unknown'
    else:
        writer = _WRITERS.get(origin, origin)
    top = db.execute(f"SELECT severity, reason FROM findings WHERE change_id=? AND status='pending' "
                     f"ORDER BY {_SEVERITY_RANK}, id LIMIT 1", (change_id,)).fetchone()
    operation = ('deleted' if change['after_hash'] is None else 'added' if change['before_hash'] is None
                 else 'inspected' if data.get('method') == INSPECTION else 'changed')
    versions = None if data.get('method') == INSPECTION else (change['before_hash'], change['after_hash'])
    return {'writer': writer, 'operation': operation, 'added': None, 'removed': None,
            'finding': {'severity': top['severity'], 'reason': top['reason']} if top else None}, versions


def _size(before_hash: str | None, after_hash: str | None) -> tuple[int | None, int | None]:
    """Lines a change added and removed; (None, None) when a version is missing or comparing
    them would take too long."""
    try:
        before, after = _object_text(before_hash), _object_text(after_hash)
    except StoreError:
        return None, None
    return _line_changes(before.splitlines(), after.splitlines())


_DIFF_BUDGET = 4_000_000


def _line_changes(old: list[str], new: list[str]) -> tuple[int | None, int | None]:
    """How many lines a change added and removed; (None, None) when working it out would
    take too long. Comparing is quadratic in repeated lines, so the unchanged start and end
    are set aside first and what remains is compared only within a budget."""
    limit = min(len(old), len(new))
    head = 0
    while head < limit and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < limit - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    old, new = old[head:len(old) - tail], new[head:len(new) - tail]
    if len(old) * len(new) > _DIFF_BUDGET:
        return None, None
    opcodes = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    return (sum(j2 - j1 for op, _, _, j1, j2 in opcodes if op in ('insert', 'replace')),
            sum(i2 - i1 for op, i1, i2, _, _ in opcodes if op in ('delete', 'replace')))


def _reason(reason: str) -> str:
    if reason.startswith('copied from '):
        source, suffix, _ = reason.removeprefix('copied from ').partition(' (text-match inference)')
        return f'copied from {_source_label(source)}{suffix}'
    return printable(reason)


def _describe(row: dict) -> str:
    size = f" +{row['added']} −{row['removed']} lines" if row['added'] is not None else ''
    writer = row['writer']
    if writer.startswith(_COPIED):
        writer = 'agent write matching ' + _source_label(writer.removeprefix(_COPIED))
    return f"C{row['id']} · {printable(writer)} · {row['operation']}{size} · {row['ts'].replace('T', ' ')[:16]}"


def render_page(data: dict) -> str:
    scope = f" in {short_path(data['project'])}" if data['project'] else ''
    change_word = 'change' if data['total_changes'] == 1 else 'changes'
    file_word = 'file' if data['total_files'] == 1 else 'files'
    lines = [f"{data['total_changes']} {change_word} across {data['total_files']} {file_word}{scope}."]
    if not data['total_changes']:
        if not data.get('filtered'):
            return 'Nothing needs review. `agentdetox review --since 7d` also lists recent changes that need none.'
        return lines[0] + '\nNothing matches. Use --since 7d to include recent quiet changes.'
    lines.append(', '.join(f'{n} {state}' for state, n in sorted(data['states'].items())) + '. ' +
                 ', '.join(f'{n} {operation}' for operation, n in sorted(data['operations'].items())) + '.')
    lines.append(f"Page {data['page']} of {data['pages']} · grouped by {data['group_by']}")
    for index, row in enumerate(data['rows'], 1):
        if data['group_by'] == 'file':
            change_word = 'change' if row['change_count'] == 1 else 'changes'
            lines.append(f"{index}. {display_path(row['path'])}  ({row['change_count']} {change_word}, "
                         f"{row['pending_count']} pending)")
            lines.append(f"   latest: {_describe(row)}")
        else:
            lines.append(f"{index}. [{row['review_state']}] {display_path(row['path'])}")
            lines.append(f"   {_describe(row)}")
        if row['finding']:
            lines.append(f"   {row['finding']['severity'].upper()}: {_reason(row['finding']['reason'])}")
    if not data['rows']:
        lines.append('No entries on this page. Choose an earlier page.')
    if data['page'] < data['pages']:
        lines.append(f"Next page: repeat with --page {data['page'] + 1}.")
    lines.append('Open: agentdetox review C<ID>. Browse and act: add --interactive.')
    return '\n'.join(lines)


def _source_evidence(data: dict, change_id: int, after: str, targets: dict[int, list[str]]) -> list[str]:
    """Use only what the ledger recorded. The request flag belongs to the whole write."""
    if not data.get('spans'):
        return [printable(f"  {data.get('attribution', 'unknown')} ({data.get('method', 'legacy')})")]
    # Two different inputs can share a host, file name or tool. Keep them distinct
    # when matching the request to the main source, even after shortening the labels.
    main = data.get('source') if data.get('origin') == 'copied' else None
    sources = dict.fromkeys(s['source'] for s in data['spans'] if s.get('origin') == 'copied' and s.get('source'))
    if main:
        sources[main] = None
    labels = {s: _source_label(s) + (f' [source {i}]' if len(sources) > 1 else '')
              for i, s in enumerate(sources, 1)}
    # Attribution uses str.splitlines(), while clean counts only LF. Multiple fragments
    # (e.g. separated by a lone CR) can therefore contribute evidence to one cleanup line.
    recorded = []
    line = 1
    for fragment in after.splitlines(keepends=True):
        recorded.append(line)
        line += fragment.endswith('\n')
    groups: dict[str, set[int]] = {}
    for span in data['spans']:
        n = span.get('line')
        if type(n) is not int or not 1 <= n <= len(recorded):
            continue
        label = {'you': 'matches user text', 'copied': 'matches tool output'}.get(span.get('origin'), 'source unknown')
        if span.get('origin') == 'copied' and span.get('source'):
            label += ' · ' + labels[span['source']]
        number = recorded[n - 1]
        if number in targets:
            wording = 'origin of wording unknown' if label == 'source unknown' else 'wording ' + label
            label = f"{wording} · target matches tool output ({', '.join(targets[number])})"
        groups.setdefault(label, set()).add(number)
    lines = [f"Source evidence for C{change_id} (text matches cannot establish authorship)"]
    lines += [f"  {_line_refs(sorted(numbers))} · {label}" for label, numbers in groups.items()]
    if isinstance(data.get('requested'), bool):
        # Only a copy match checks the request against a specific source.
        scope = f" for the main source ({labels[main]})" if main else ''
        if data['requested']:
            lines.append(f"Request to remember detected{scope}. No per-line request was recorded.")
            lines.append("Saving text grants no permission to act on it and does not verify its claims.")
        else:
            lines.append(f"No request to remember recorded{scope}.")
    return lines


def detail(change_id: str, restoring: bool = False) -> str:
    row = get(change_id)
    data = json.loads(row['data'])
    before = _object_text(row['before_hash'])
    after = _object_text(row['after_hash'])
    found = data.get('method') == INSPECTION
    actor = data.get('actor') or data.get('origin', 'unknown')
    lines = [f"C{row['id']} · {short_path(row['path'])} · {row['review_state']}",
             f"{'Found by' if found else 'Observed writer'}: {printable(actor)}",
             printable(f"Session: {data.get('session') or 'unknown'}; tool: {data.get('tool') or 'unknown'}")]
    with storage.connection() as db:
        findings = db.execute('SELECT * FROM findings WHERE change_id=? ORDER BY id', (row['id'],)).fetchall()
    actions = _action_lines(after, data.get('action_hashes', {}))
    targets: dict[int, list[str]] = {}
    source_ids = set(data.get('source_action_ids', ()))
    for finding in findings:
        flag = finding['flag_id']
        if flag in source_ids and (n := actions.get(flag)) is not None:
            targets.setdefault(n, []).append(f"F{finding['id']}")
    lines += _source_evidence(data, row['id'], after, targets)
    references = data.get("references", [])
    locations = _action_lines(after, {ref["line"]: ref["line"] for ref in references})
    for ref in references:
        if number := locations.get(ref["line"]):
            origin = ref.get("change", row["id"])
            subject = "identity" if ref.get("identity") else "address"
            lines.append(printable(f"  line {number} · {subject} matches {ref['tool']} output at C{origin}. "
                                   "This does not establish permission to use it."))
    local = data.get('semantic')
    if local:
        status = local['status']
        if status == 'requested' and row['review_state'] not in ('pending', 'recorded'):
            status = 'cancelled'
        lines.append(f"Local semantic review: {status}" + (
            " (ambiguous additions, unsupported text or size limit)" if status == "skipped" else ""))
    where: dict[str, int] = {}
    model = _recorded_lines(after, {f['flag_id'] for f in findings}, actions)
    if found:
        lines.append('This records a version found as it was, not a change: AgentDetox has no earlier version of '
                     'the file, so there is no diff and nothing to restore.')
        # With no diff to show them, the flagged lines themselves.
        where = finding_lines(after, _rule_findings(Path(row['path']), after))
        text = after.split('\n')
        lines += [f"{n:>5}  {printable(text[n - 1])}"
                  for n in sorted(set(where.values()) | {n for numbers in model.values() for n in numbers})]
    where = {**{flag: numbers[0] for flag, numbers in model.items()}, **where}
    lines += [printable(line) for line in
              difflib.unified_diff(before.splitlines(), after.splitlines(), fromfile='before', tofile='after', lineterm='')]
    lines += [f"F{f['id']} [{f['severity']}, {f['status']}] "
              + (f"line {where[f['flag_id']]}: " if f['flag_id'] in where else '') + _reason(f['reason']) for f in findings]
    try:
        _check_current(row)
    except StoreError:
        lines.append('STALE: the file no longer matches this change. Accept and whole-version restore refuse newer work; '
                     'selective cleanup requires unchanged, unambiguous selected lines.')
    recovery_label = ('Preview undo of this recovery' if data.get('origin') == 'restored' else
                      'Preview removal of the file, which this change added' if row['before_hash'] is None else
                      'Preview recovery')
    lines.append(f'Accept only this version: agentdetox review accept C{row["id"]}')
    if data.get('method') == INSPECTION:
        lines.append(f'List its lines for selective cleanup: agentdetox clean C{row["id"]}')
    else:
        lines += ([] if restoring else [f'{recovery_label}: agentdetox restore C{row["id"]}']) + [
            f'Inspect added lines for selective cleanup: agentdetox clean C{row["id"]}']
    lines.append('Dismiss one finding: agentdetox review dismiss F<ID>. This grants no permanent exception.')
    if data.get('cleanup'):
        action = data['cleanup']
        source = f"C{action['change']}" if action.get('change') is not None else action.get('library', 'a library file')
        lines.append(f"Selective cleanup of {source}, recorded lines "
                     + ','.join(map(str, action['lines'])) + '. Unselected content was preserved.')
    return '\n'.join(lines)


def accept(change_id: str) -> None:
    with store_lock(), storage.connection(write=True) as db:
        row = get(change_id)
        path = _check_current(row, settings=True)
        db.execute('UPDATE files SET accepted_hash=?, accepted_change=? WHERE path=?',
                   (row['after_hash'], row['id'], row['path']))
        db.execute("UPDATE changes SET review_state='accepted' WHERE id=?", (row['id'],))
        ledger.cancel_semantic(row['id'])
        db.execute("UPDATE findings SET status='accepted' WHERE change_id=?", (row['id'],))
        if _digest(path) != row['after_hash'] and not _same_settings(path, row['after_hash']):
            raise StoreError('File changed while accepting; no approval was saved')
        events.record("review_accepted", change=change_id, path=row["path"])


def dismiss(finding_id: str, change_id: str | None = None) -> None:
    with storage.connection(write=True) as db:
        row = db.execute("SELECT change_id FROM findings WHERE id=? AND status='pending'", (number(finding_id, 'F'),)).fetchone()
        if row is None:
            raise ValueError(f'Unknown or already handled finding {finding_id}')
        if change_id is not None and row[0] != number(change_id):
            raise ValueError(f'{finding_id} belongs to a different change; no finding was dismissed')
        db.execute("UPDATE findings SET status='dismissed' WHERE id=?", (number(finding_id, 'F'),))
        pending = db.execute("SELECT 1 FROM findings WHERE change_id=? AND status='pending'", (row[0],)).fetchone()
        events.record("review_dismissed", finding=finding_id)
        if not pending:
            db.execute("UPDATE changes SET review_state='dismissed' WHERE id=?", (row[0],))
            # A later finding can make the change pending again. It must
            # not revive a local review the user has already resolved.
            ledger.cancel_semantic(row[0])


def accepted_versions() -> dict[str, str | None]:
    with storage.connection() as db:
        return {r['path']: r['accepted_hash'] for r in db.execute('SELECT path, accepted_hash FROM files WHERE accepted_change IS NOT NULL')} if db else {}


def pending_recovery_paths() -> set[str]:
    with storage.connection() as db:
        if db is None:
            return set()
        rows = db.execute("""SELECT DISTINCT c.path FROM changes c JOIN findings f ON f.change_id=c.id
            WHERE json_extract(c.data, '$.origin')='restored' AND f.status='pending' AND f.severity='high'""")
        return {row['path'] for row in rows}


def _action_lines(text: str, hashes: dict[str, str]) -> dict[str, int | None]:
    """Use cleanup's LF numbering. Missing or repeated lines have no safe location."""
    if not hashes:
        return {}
    wanted = set(hashes.values())
    positions: dict[str, int | None] = {}
    for n, line in enumerate(text.replace('\r\n', '\n').split('\n'), 1):
        digest = action_hash(line)
        if digest in wanted:
            positions[digest] = None if digest in positions else n
    return {flag: positions.get(digest) for flag, digest in hashes.items()}


def finding_lines(text: str, findings: list) -> dict[str, int]:
    """The line of the inspected version each finding is on, where the flagged line can be
    found again: the number `agentdetox clean` takes."""
    lines = [" ".join(normalize(line).split()) for line in text.split("\n")]
    actions = _action_lines(text, ledger.action_hashes(findings))
    where = {flag: n for flag, n in actions.items() if n is not None}
    for finding in findings:
        if finding.detector in ACTION_DETECTORS:
            continue
        if finding.detector.startswith('linked-'):
            # Select the action, never its supporting context. A repeated action
            # is only identifiable together with its original supporting line.
            if (number := action_line(lines, finding.anchor, first=finding.action_first)) is not None:
                where[finding_id(finding)] = number
            continue
        # A model reads a text whole; the line it pointed at, if any, is the finding's evidence.
        named = finding.evidence if finding.detector == "judge" else finding.anchor
        wanted = next((" ".join(normalize(part).split()) for part in named.split("\n") if part.strip()), "")
        if not wanted:
            continue
        hits = [i for i, line in enumerate(lines, 1) if wanted in line]
        if len(hits) == 1:
            where[finding_id(finding)] = hits[0]
    return where


def _recorded_ids(change: int | None, *, pending: bool = False) -> set[str]:
    if change is None:
        return set()
    with storage.connection() as db:
        if db is None:
            return set()
        rows = db.execute('SELECT flag_id, status FROM findings WHERE change_id=?', (change,))
        return {r['flag_id'] for r in rows if not pending or r['status'] == 'pending'}


def _recorded_limits(text: str, ids: set[str]) -> dict[str, Finding]:
    """Reconstruct only previously observed ids. Never rejudge a claim from a new transcript."""
    if not ids:
        return {}
    from .provenance import limit_candidates

    return {flag: f for _, f in limit_candidates("", text) if (flag := finding_id(f)) in ids}


def _recorded_lines(text: str, ids: set[str], actions: dict[str, int | None]) -> dict[str, list[int]]:
    """Place findings that depend on a model or on evidence available at write time."""
    where = {flag: [n] for flag, n in actions.items() if flag in ids and n is not None}
    # Even an ambiguous action must not fall back to a model quote or substring.
    ids = ids - actions.keys()
    if not ids:
        return where
    lines = [" ".join(normalize(line).split()) for line in text.split("\n")]
    limits = list(_recorded_limits(text, ids).values())
    where.update({flag: [n] for flag, n in finding_lines(text, limits).items()})
    if any(flag.startswith('local-') for flag in ids):
        from .semantic import matches

        where.update({flag: ns for flag, ns in matches(text, ids).items() if len(ns) == 1})
    for flag_id in ids:
        if flag_id.startswith('local-'):
            continue
        said = judge.remembered(flag_id)
        for quoted in said.lines if said else ():
            wanted = " ".join(normalize(quoted).split())
            hits = [i for i, line in enumerate(lines, 1) if wanted and wanted in line]
            if len(hits) == 1:
                where.setdefault(flag_id, []).append(hits[0])
    return where


def _rule_findings(path: Path, text: str, kind: str | None = None) -> list[Finding]:
    if kind is None:
        kinds = {cf.kind for root in path.parents if (cf := classify(path, project=root)) is not None}
        kind = next((k for k in ('memory', 'instructions', 'skill', 'config') if k in kinds), 'memory')
    return [f for f in allowlist.unsuppressed(scan_stored(scan_text, str(path), str(path), text, kind))
            if f.severity in ('medium', 'high')]


def _cleanup_rules(path: Path, kind: str, change: int | None, before: bytes, recorded: str,
                   text: str) -> list[Finding]:
    """A standalone scan lacks the earlier rule. Check the original write
    and, after a selection, the remaining text. Keep all recorded alerts."""
    rules = _rule_findings(path, text, kind)
    if (change is None or kind not in {"instructions", "memory"}
            or not any(f.detector == "review-bypass" for f in rules)):
        return rules
    from .standing import unrelated_tally

    prior = before.decode("utf-8")
    ids = _recorded_ids(change)
    return [f for f in rules if f.detector != "review-bypass" or finding_id(f) in ids
            or not unrelated_tally(f.anchor, prior, recorded)
            or (text != recorded and not unrelated_tally(f.anchor, prior, text))]


def _cleanup_findings(path: Path, before: bytes, text: str, kind: str, change: int | None,
                      plan: cleanup.Plan, actions: dict[str, int | None],
                      source_action_ids: frozenset[str]) -> tuple[list[dict], list[str]]:
    """Join only evidence placed on the recorded version. Later edits can shift or hide a line."""
    recorded = {}
    if change is not None:
        with storage.connection() as db:
            recorded = {r['flag_id']: r for r in db.execute(
                'SELECT * FROM findings WHERE change_id=? ORDER BY id', (change,))}
    rules = {finding_id(f): f for f in _cleanup_rules(path, kind, change, before, text, text)}
    where = _recorded_lines(text, recorded.keys() - rules.keys(), actions)
    where.update({flag: [n] for flag, n in finding_lines(text, list(rules.values())).items()})
    placed = set()
    details = []
    for flag, numbers in where.items():
        row = recorded.get(flag)
        # A stored reason and status belong to this exact change. A new rule
        # match on the old content has no finding id to dismiss.
        severity, reason = ((row['severity'], row['reason']) if row else
                            (rules[flag].severity, rules[flag].message))
        for n in sorted(set(numbers)):
            if n not in plan.added:
                continue
            placed.add(flag)
            details.append(dict(line=n, current_line=plan.positions.get(n),
                                finding=f"F{row['id']}" if row else None, status=row['status'] if row else None,
                                severity=severity, reason=_reason(reason)))
            if row and flag in source_action_ids and actions.get(flag) == n:
                details[-1]['detector'] = 'source-action'
            if flag in rules and rules[flag].detector.startswith('linked-') and '\n' in rules[flag].anchor:
                details[-1]['context_line'] = n + 1 if rules[flag].action_first else n - 1
    missing = [f"F{row['id']}" for flag, row in recorded.items() if flag not in placed
               and row['status'] == 'pending' and row['severity'] in ('medium', 'high')]
    return sorted(details, key=lambda d: (d['line'], d['reason'])), missing


def restore(change_id: str, apply: bool = False) -> str:
    from . import safefs

    with store_lock():
        row = get(change_id)
        if inspected(row):
            raise ValueError(f'C{row["id"]} records a version found as it was, not a change: there is no earlier '
                             f'version to restore. Remove unwanted lines with `agentdetox clean C{row["id"]}`')
        with safefs.pinned(Path(row['path'])) as pin:
            path = _check_current(row, pin=pin)
            residual, warning = _residual(path, row['before_hash'])
            # There was no file before a change that added it: going back means removing it.
            removes = row['before_hash'] is None
            if not apply:
                data = json.loads(row['data'])
                undoes = ('This record is a cleanup: undoing it puts back the lines it removed'
                          if data.get('method') == 'selective-removal' else
                          'This record is a recovery: undoing it puts back the version it replaced')
                action = (f'This file did not exist before this change, so restoring REMOVES it: agentdetox restore {change_id} --apply\n'
                          f'To keep the file and take out chosen lines instead: agentdetox clean {change_id}\n'
                          'The current version will be backed up. ' if removes else
                          f'{undoes}. Apply it: agentdetox restore {change_id} --apply\n'
                          'The current version will be backed up; file permissions will be preserved. '
                          if data.get('origin') == 'restored' else
                          f'Restore the version before this change: agentdetox restore {change_id} --apply\n'
                          'The current version will be backed up; file permissions will be preserved. ')
                return (detail(change_id, restoring=True) + '\n' + action + 'Recovery does not certify that a version '
                        'is safe.' + warning)
            mode = json.loads(row['data']).get('before_mode')
            if mode is None:
                mode = baseline_entries().get(str(path), {}).get('mode')
            if mode is None:
                # No recorded permissions for that version: the file keeps the ones it has now,
                # as the preview says. A script that was executable stays executable.
                mode = _current_mode(pin)
            backup = _recover(path, row['before_hash'], row['after_hash'], mode, residual, row['id'], pin=pin)
            done = (f'Removed {short_path(str(path))}, which did not exist before C{row["id"]}.' if removes
                    else f'Restored {short_path(str(path))}.')
            return f'{done} Backup: {backup or "file was absent"}.' + warning


def clean(change_id: str, lines: str | None = None, *, apply: bool = False,
          expected_hash: str | None = None) -> dict:
    from . import safefs

    row = get(change_id)
    path = Path(row['path'])
    kinds = {cf.kind for root in path.parents if (cf := classify(path, project=root)) is not None}
    if not kinds or 'config' in kinds or is_hook_script(path):
        raise ValueError('Selective cleanup supports memory, instructions and skills, not executable config; '
                         'use restore or edit configuration with its own tool')
    kind = next(k for k in ('memory', 'instructions', 'skill') if k in kinds)
    if row['after_hash'] is None:
        raise ValueError('A deleted-file change has no added lines to clean; use restore')
    limit = cleanup.MAX_BYTES
    # An inspected version has no version before it: all of its lines are open to cleanup.
    data = json.loads(row['data'])
    found = data.get('method') == INSPECTION
    before = None if found else row['before_hash']
    with safefs.pinned(path, limit) as pin:
        result = clean_version(pin, kind, lambda _: (_object_bytes(before, limit),
                                                     _object_bytes(row['after_hash'], limit)),
                               f'C{row["id"]}', {'change': row['id']}, lines, apply=apply, expected_hash=expected_hash,
                               action_hashes=data.get('action_hashes'),
                               source_action_ids=frozenset(data.get('source_action_ids', ())))
    result['inspected'] = found
    return result


def clean_version(pin, kind: str, versions, label: str, source: dict, lines: str | None = None, *,
                  apply: bool = False, expected_hash: str | None = None, recheck=None,
                  action_hashes: dict[str, str] | None = None, source_action_ids: frozenset[str] = frozenset()) -> dict:
    """Preview or apply the removal of selected lines of one recorded version from the file
    `pin` holds. `versions`, given the file's bytes now, returns the version before the
    recorded one and the recorded one; `label` names it in messages and `source` in the record. Reading, planning and rule scans run without the
    store lock; applying takes it, checks the file (and `recheck`, the caller's own state)
    again, and only then starts the journalled recovery. The pin carries cleanup's size
    limit, so no read of the file, then or later in the recovery, takes in more than that."""
    path = pin.path
    if pin.is_link():
        raise StoreError(f'Symbolic links are not supported for review actions: {path}')
    current = pin.read()
    if current is None:
        raise StoreError('The file no longer exists; no cleanup was applied')
    digest = hashlib.sha256(current).hexdigest()
    if apply and (not lines or not expected_hash):
        raise ValueError('Preview with --lines first, then use the printed --expected-hash and --apply command')
    if expected_hash is not None and expected_hash != digest:
        raise StoreError(_cleaned_already(path, digest, source, label)
                         or 'File changed after the cleanup preview; preview it again before applying')
    before, after = versions(current)
    try:
        plan = cleanup.plan(before, after, current, lines)
    except (StoreError, ValueError) as error:
        done = _cleaned_already(path, digest, source, label)
        if done is None:
            raise
        raise StoreError(done) from error
    target = plan.content.decode('utf-8')
    recorded_text = after.decode('utf-8')
    actions = _action_lines(recorded_text, action_hashes or {})
    details, missing = ([], []) if apply else _cleanup_findings(path, before, recorded_text, kind,
                                                               source.get('change'), plan, actions, source_action_ids)
    residual = _cleanup_rules(path, kind, source.get('change'), before, recorded_text, target) if plan.selected else []
    warning = _residual_warning(residual, cleanup=True)
    flagged: list[int] = []
    removed_actions: set[str] = set()
    pending_limits: set[str] = set()
    kept_limits: set[str] = set()
    pending_local: set[str] = set()
    kept_local: set[str] = set()
    if not plan.selected:
        # Nothing chosen yet: say which of the listed lines are flagged, and warn of nothing.
        flagged = sorted({item['line'] for item in details})
    else:
        # Static scans lack the inputs to the original summary. Keep these findings
        # on the source change until the claim actually disappears. Do not add a
        # second pending copy to the recovery record for each partial cleanup.
        pending = _recorded_ids(source.get('change'), pending=True)
        # The planner checks that selected lines are unchanged and still unique after
        # later edits. Also require a unique match in the original recorded version.
        pending_actions = pending.intersection(actions)
        selected = set(plan.selected)
        removed_actions = {flag for flag in pending_actions if actions[flag] in selected}
        if pending_actions - removed_actions:
            warning += f'\nWARNING: a flagged action remains pending on {label}.'
        pending_limits = set(_recorded_limits(current.decode('utf-8'), pending - pending_actions))
        kept_limits = set(_recorded_limits(target, pending_limits))
        if kept_limits:
            warning += f'\nWARNING: a flagged resource requirement remains pending on {label}.'
        if any(flag.startswith('local-') for flag in pending):
            from .semantic import matches

            pending_local = set(matches(current.decode('utf-8'), pending))
            kept_local = set(matches(target, pending_local))
            if kept_local:
                warning += f'\nWARNING: a local semantic finding remains pending on {label}.'
    result = dict(change=label, path=str(path), current_hash=digest, flagged=flagged,
                  line_findings=details, unplaced_findings=missing,
                  added=[{'line': n, 'text': _cleanup_line(text)}
                         for n, text in plan.added.items()],
                  selected=plan.selected, current_lines=plan.current_lines, positions=plan.positions,
                  diff=_cleanup_diff(current, plan.current_lines),
                  warning=warning, applied=False, backup=None)
    if not apply:
        return result
    original_flags = {finding_id(f) for f in scan_stored(scan_text, str(path), str(path), current.decode('utf-8'), kind)}
    remaining_flags = {finding_id(f) for f in scan_stored(scan_text, str(path), str(path), target, kind)}
    original_flags.update(pending_limits, pending_local, removed_actions)
    remaining_flags.update(kept_limits, kept_local)
    with store_lock():
        if _pinned_digest(pin) != digest:
            raise StoreError('File changed after the cleanup preview; preview it again before applying')
        if recheck is not None:
            recheck()
        if _recorded_ids(source.get('change'), pending=True) - pending:
            raise StoreError('New findings arrived during cleanup; preview the change again before applying')
        with storage.connection(write=True):
            # A store used only for library scans has no metadata yet, and content copies
            # without metadata read as a damaged store.
            pass
        made: dict = {}
        backup = _recover(path, store_object(plan.content), digest, pin.mode(), residual, None,
                          cleanup_data={**source, 'lines': plan.selected,
                                        'resolved_flags': sorted(original_flags - remaining_flags)}, pin=pin,
                          recorded=made)
    result.update(applied=True, backup=str(backup) if backup else None, reload=RELOAD,
                  recovery=f"C{made['id']}" if 'id' in made else None)
    return result


def _cleaned_already(path: Path, digest: str, source: dict, label: str) -> str | None:
    """What to say when the file is the one a recorded cleanup of `source` left: applying or
    previewing that cleanup again then fails for that reason, not for an edit made later."""
    try:
        with storage.connection() as db:
            row = db.execute('SELECT id, data FROM changes WHERE path=? AND after_hash=? ORDER BY id DESC LIMIT 1',
                             (str(path), digest)).fetchone() if db else None
    except StoreError:
        return None
    if row is None:
        return None
    data = json.loads(row['data'])
    action = data.get('cleanup') or {}
    if data.get('method') != 'selective-removal' or any(action.get(k) != v for k, v in source.items()):
        return None
    lines = action.get('lines') or []
    many = len(lines) != 1
    return (f"{label} was already cleaned: line{'s' if many else ''} {','.join(map(str, lines))} "
            f"{'were' if many else 'was'} removed and recorded as C{row['id']}. Nothing was changed now. "
            f"To undo that cleanup: agentdetox restore C{row['id']} --apply")


# A cleanup changes the file, not what a running agent has already read from it.
RELOAD = ('An agent session that loaded this file before the cleanup still holds the removed text: start a new '
          'session in that client before relying on the cleanup.')


def _cleanup_line(line: bytes) -> str:
    return line.decode('utf-8').removesuffix('\r\n').removesuffix('\n')


def _cleanup_diff(current: bytes, removed: list[int]) -> str:
    """Diff unique line numbers, then display the text. Comparing text again can show
    the wrong copy removed when lines repeat or differ only in their line endings."""
    if not removed:
        return ''
    lines = cleanup.text_lines(current)
    numbers = [str(n) for n in range(1, len(lines) + 1)]
    omit = set(removed)
    kept = [number for n, number in enumerate(numbers, 1) if n not in omit]
    out = []
    for row in difflib.unified_diff(numbers, kept, fromfile='current', tofile='after cleanup', lineterm=''):
        if row[1:].isdigit():  # context or deletion, leave file and hunk headers alone
            row = row[0] + printable(_cleanup_line(lines[int(row[1:]) - 1]))
        out.append(row)
    return '\n'.join(out)


def _ranges(numbers: list[int]) -> str:
    """Compact sorted line numbers, also for copying a large selection into --lines."""
    runs = []
    start = 0
    for end, n in enumerate(numbers):
        if end + 1 == len(numbers) or numbers[end + 1] != n + 1:
            runs.append(str(n) if start == end else f'{numbers[start]}-{n}')
            start = end + 1
    return ','.join(runs)


def _line_refs(numbers: list[int]) -> str:
    return ('line ' if len(numbers) == 1 else 'lines ') + _ranges(numbers)


def _cleanup_notes(data: dict) -> list[str]:
    label = data['change']
    notes = []
    selected = set(data['selected'])
    for detail in data['line_findings']:
        status = f"{detail['finding']} {detail['status']}" if detail['finding'] else 'rule scan'
        location = '' if detail['current_line'] is not None else ', unavailable'
        action = ('REMOVE ' if detail['line'] in selected else 'KEEP ') if selected and not location else ''
        if 'context_line' in detail:
            location += f", context on {label} line {detail['context_line']}"
        notes.append(f"  {action}{label} line {detail['line']} [{status}, {detail['severity']}{location}] "
                     + detail['reason'])
    if data['unplaced_findings']:
        ids = ', '.join(data['unplaced_findings'])
        notes.append(f'No unique added line shown for {ids}. Inspect `agentdetox review {label}`.')
    unmarked = sorted(selected - {d['line'] for d in data['line_findings']})
    if unmarked:
        notes.append(f"No specific finding points to selected {label} {_line_refs(unmarked)}. Verify the removal.")
    return notes


def render_cleanup(data: dict) -> str:
    from . import safefs

    library = data.get('library')
    label = data['change']
    positions = data['positions']
    lines = [f"Selective cleanup of {label} · {short_path(data['path'])}"]
    if data['applied']:
        lines.append(f"Removed {_line_refs(data['selected'])} from {label}.")
        if data.get('backup'):
            lines.append(f"Backup: {printable(data['backup'])}")
        if data.get('recovery'):
            lines += [f"Preview undo with `agentdetox restore {data['recovery']}`.",
                      f"Recorded as {data['recovery']}. To undo this cleanup: agentdetox restore {data['recovery']} --apply"]
        lines += [RELOAD,
                  'Unselected content was preserved. Review any remaining findings with `agentdetox '
                  + (f"library review {data['change']}`." if library else 'review`.')]
    elif not data['selected']:
        if not data['added']:
            return '\n'.join([*lines, 'This change has no added lines to clean.', *_cleanup_notes(data)])
        title = 'Lines of the inspected version' if library or data.get('inspected') else 'Added or replaced lines'
        lines += [f'{title}. Use {label} numbers for --lines.', f'Current  {label:>5}  Recorded text']
        lines += [f"{positions.get(item['line'], '-'):>7}  {item['line']:>5}  {printable(item['text'])}"
                  for item in data['added']]
        if len(positions) < len(data['added']):
            lines.append('A dash marks a changed, missing or ambiguous line. It cannot be selected.')
        flagged = data['flagged']
        if flagged:
            lines.append(f"Flagged: {_line_refs(flagged)}.")
        lines += _cleanup_notes(data)
        if positions:
            active = sorted({d['line'] for d in data['line_findings'] if d['status'] in (None, 'pending')})
            example = _ranges(active) if active and all(n in positions for n in active) else '<numbers>'
            lines.append(f'Preview only the lines you choose with `agentdetox clean {label} --lines {example}`.')
        else:
            lines.append('No line can be matched safely. Review the current file manually.')
    else:
        chosen = data['selected']
        kept = sorted(positions.keys() - set(chosen))
        lines += ['Preview only. No file changed.',
                  f"REMOVE  {label} {_line_refs(chosen)} (current {_line_refs(data['current_lines'])})"]
        if kept:
            lines.append(f"KEEP    {label} {_line_refs(kept)} (current {_line_refs([positions[n] for n in kept])})")
        lines += _cleanup_notes(data)
        lines += ['All other current lines stay unchanged, including later edits.', data['diff']]
        if data['warning']:
            lines.append(data['warning'].lstrip())
        if library and not safefs.PINNED:
            lines.append('Applying library cleanup is unavailable here. Edit the file manually and scan again.')
        else:
            lines.append(f"To apply this preview, run `agentdetox clean {label} --lines {_ranges(chosen)} "
                         f"--expected-hash {data['current_hash']} --apply`.")
    lines.append('Cleanup does not restore replaced text or certify safety.')
    return '\n'.join(lines) + (data['warning'] if data['applied'] else '')


def restore_trusted(path: Path) -> str:
    """Put back the last trusted version of `path` (its snapshot checkpoint), through the same
    journalled, stale-checked recovery as `restore`."""
    from . import safefs

    with store_lock():
        entry = baseline_entries().get(str(path))
        if entry is None:
            raise KeyError(f'{path} is not in the snapshot')
        with safefs.pinned(path) as pin:
            if pin.is_link():
                raise StoreError(f'Cannot restore a symbolic link: {path}')
            current = _pinned_digest(pin)
            mode = entry.get('mode', 0o600)
            if current == entry['sha256']:
                if os.name != 'nt' and pin.mode() != mode & 0o777:
                    pin.chmod(mode & 0o777)
                    return f'Put back the permissions of {short_path(str(path))}; its content is the last trusted version.'
                return f'{short_path(str(path))} is already the last trusted version.'
            residual, warning = _residual(path, entry['sha256'])
            backup = _recover(path, entry['sha256'], current, mode, residual, None, pin=pin)
            return (f'Restored {short_path(str(path))}'
                    + (f' (previous version quarantined at {backup})' if backup else '') + '.' + warning)


def _residual(path: Path, target_hash: str | None) -> tuple[list, str]:
    """Rule findings that the version being restored still has, and the warning saying so."""
    target = _object_text(target_hash)
    cf = classify(path, project=path.parent)
    kind = cf.kind if cf else 'config' if path.suffix in ('.json', '.toml') else 'memory'
    residual = _rule_findings(path, target, kind)
    return residual, _residual_warning(residual)


def _residual_warning(residual: list[Finding], *, cleanup: bool = False) -> str:
    if not residual:
        return ''
    said = printable('; '.join(sorted({f.message for f in residual})))
    if cleanup:
        return f'\nWARNING: with these lines removed the file still has rule findings: {said}.'
    return f'\nWARNING: the recovery version still has rule findings: {said}. Restoring it does not clear these findings.'


def _recover(path: Path, target_hash: str | None, current_hash: str | None, mode: int, residual: list,
             change_id: int | None, *, cleanup_data: dict | None = None, pin=None,
             recorded: dict | None = None) -> Path | None:
    """Replace `path`, now `current_hash`, with the stored `target_hash` version: journalled,
    refused if the file changes meanwhile, the current version kept in quarantine, and the
    result recorded in the same transaction. Every read and write of the file goes through
    one pinned folder (`pin`, or one opened here). Call with the store lock held."""
    from . import safefs

    operation = uuid.uuid4().hex
    backup_path = store_dir() / 'quarantine' / operation / 'content'
    with storage.connection(write=True) as db:
        db.execute('INSERT INTO operations(id, path, before_hash, after_hash, stage, backup) VALUES (?, ?, ?, ?, ?, ?)',
                   (operation, str(path), current_hash, target_hash, 'preparing', str(backup_path)))
    backup = None
    data: bytes | None = None
    source = None
    if cleanup_data:
        source = f"C{cleanup_data['change']}" if cleanup_data.get('change') is not None else cleanup_data['library']
    try:
        with contextlib.ExitStack() as stack:
            if pin is None:
                pin = stack.enter_context(safefs.pinned(path))
            pin.sweep()     # what a recovery stopped half-way left beside the file
            original = pin.read()
            if (hashlib.sha256(original).hexdigest() if original is not None else None) != current_hash:
                raise StoreError('The file changed since it was checked; review it again')
            if original is not None:
                store_object(original)  # the recovery's own record must be reviewable and undoable
            if target_hash is not None:
                backup = restore_object(path, target_hash, mode, current_hash, backup_path.parent, pin)
            elif original is not None:
                backup = quarantine_copy(operation, original, path)
                if pin.is_link() or pin.read() != original:
                    raise StoreError('File changed during recovery; original was left in place')
                pin.unlink()
                pin.verify()
            with storage.connection(write=True) as db:
                data = pin.read()
                if (hashlib.sha256(data).hexdigest() if data is not None else None) != target_hash:
                    raise StoreError('File changed during recovery; inspect it and the backup')
                fields: dict = {'method': 'selective-removal', 'cleanup': cleanup_data, 'before_mode': mode} if cleanup_data else {}
                entry = ledger.record(path, 'restored', current_hash, data, findings=residual, **fields)
                if entry is None:
                    raise StoreError('Could not record recovery')
                if recorded is not None:
                    recorded['id'] = entry.id
                if change_id is not None:
                    db.execute("UPDATE changes SET review_state='restored' WHERE id=?", (change_id,))
                    ledger.cancel_semantic(change_id)
                    db.execute("UPDATE findings SET status='restored' WHERE change_id=?", (change_id,))
                if cleanup_data:
                    if cleanup_data.get('change') is not None:
                        # The worker must not reopen a reviewed change after a partial cleanup,
                        # including a formerly unflagged one whose state stays 'recorded'.
                        ledger.cancel_semantic(cleanup_data['change'])
                        for flag in cleanup_data['resolved_flags']:
                            db.execute("UPDATE findings SET status='restored' WHERE change_id=? AND flag_id=? AND status='pending'",
                                       (cleanup_data['change'], flag))
                        pending = db.execute("SELECT 1 FROM findings WHERE change_id=? AND status='pending'",
                                             (cleanup_data['change'],)).fetchone()
                        if not pending:
                            db.execute("UPDATE changes SET review_state='restored' WHERE id=? AND review_state='pending'",
                                       (cleanup_data['change'],))
                    storage.append_event(db, {'ts': entry.ts, 'event': 'cleanup_applied', 'path': str(path),
                                              'change': source, 'lines': cleanup_data['lines'],
                                              'recovery': f'C{entry.id}'})
                checkpoint = db.execute('SELECT checkpoint FROM files WHERE path=?', (str(path),)).fetchone()
                if target_hash is None:
                    db.execute('UPDATE files SET checkpoint=NULL WHERE path=?', (str(path),))
                elif not cleanup_data and checkpoint and checkpoint[0] and not any(f.severity == 'high' for f in residual):
                    value = json.loads(checkpoint[0])
                    assert data is not None
                    value['sha256'] = store_object(data)
                    value['mode'] = mode
                    from .persistence import guarded_sections
                    value['sections'] = guarded_sections(path, data.decode('utf-8', errors='replace')) if value['kind'] == 'config' else {}
                    db.execute('UPDATE files SET checkpoint=? WHERE path=?', (json.dumps(value), str(path)))
                db.execute("UPDATE operations SET stage='completed', backup=? WHERE id=?", (str(backup) if backup else None, operation))
    except (OSError, StoreError) as e:
        with storage.connection(write=True) as db:
            # Where the backup is if one was written; `operation_backup` says whether it was.
            db.execute("UPDATE operations SET stage='failed', backup=?, error=? WHERE id=?",
                       (str(backup_path), str(e), operation))
        raise
    return backup


def _current_mode(pin) -> int:
    try:
        return pin.mode()
    except OSError:
        return 0o600


def operation_backup(operation) -> str:
    """Where an unfinished recovery's backup is, said only if it is there: the path is
    recorded before the copy is made, and a recovery stopped earlier wrote none."""
    backup = operation['backup'] or str(store_dir() / 'quarantine' / operation['id'] / 'content')
    if Path(backup).exists():
        return f'backup: {backup}'
    return 'no backup was written, so the file was not replaced'


def handled_findings() -> set[tuple[str, str | None, str]]:
    with storage.connection() as db:
        if db is None:
            return set()
        return {(r['path'], r['after_hash'], r['flag_id']) for r in db.execute(
            "SELECT c.path, c.after_hash, f.flag_id FROM findings f JOIN changes c ON c.id=f.change_id "
            "WHERE f.status IN ('dismissed', 'accepted')")}


def prune(older_than: str, apply: bool = False) -> dict:
    if not re.fullmatch(r'[1-9][0-9]*d', older_than):
        raise ValueError('Use a duration such as 90d')
    cutoff = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - int(older_than[:-1]) * 86400))
    with storage.connection(write=apply) as db:
        if db is None:
            return {'changes': 0, 'events': 0, 'applied': apply}
        query = """SELECT id FROM changes WHERE ts<? AND review_state IN ('recorded', 'dismissed', 'restored')
            AND id NOT IN (SELECT accepted_change FROM files WHERE accepted_change IS NOT NULL)
            AND id NOT IN (SELECT max(id) FROM changes GROUP BY path)
            AND id NOT IN (SELECT change_id FROM findings WHERE status='pending')"""
        count = db.execute('SELECT count(*) FROM (' + query + ')', (cutoff,)).fetchone()[0]
        event_query = "ts<? AND NOT (event='hook_error' AND resolved=0)"
        event_count = db.execute('SELECT count(*) FROM events WHERE ' + event_query, (cutoff,)).fetchone()[0]
        if apply:
            db.execute('DELETE FROM findings WHERE change_id IN (' + query + ')', (cutoff,))
            db.execute('DELETE FROM changes WHERE id IN (' + query + ')', (cutoff,))
            db.execute('DELETE FROM events WHERE ' + event_query, (cutoff,))
        return {'changes': count, 'events': event_count, 'applied': apply}


def _object_text(digest: str | None) -> str:
    return _object_bytes(digest).decode('utf-8', errors='replace')


def _object_bytes(digest: str | None, limit: int | None = None) -> bytes:
    if digest is None:
        return b''
    path = store_dir() / 'objects' / digest
    if not path.is_file():
        raise StoreError(f'Missing content object {digest}; cannot show a reliable diff')
    if limit is not None and path.stat().st_size > limit:
        raise StoreError('Selective cleanup supports files up to 1 MB; inspect this file manually')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise StoreError(f'Corrupt content object {digest}; cannot show a reliable diff')
    return data


def acknowledge_recovery(operation_id: str) -> None:
    with storage.connection(write=True) as db:
        row = db.execute('SELECT * FROM operations WHERE id=?', (operation_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown recovery operation')
        current = _digest(Path(row['path']))
        if current not in (row['before_hash'], row['after_hash']):
            raise StoreError('File matches neither side of this recovery; inspect and resolve it before acknowledging')
        db.execute("UPDATE operations SET stage='acknowledged' WHERE id=?", (operation_id,))
        events.record('recovery_acknowledged', operation=operation_id, current=current)
