"""Measure optional local semantic review on a JSON array of single-line Case fixtures.

Simulate every Write, even after a pre-hook denial. Compare pending medium/high findings
before and after the queued review. Only --fail-on-miss makes a remaining miss fatal.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from agentdetox import daemon, events, hooks, ledger, review, settings, storage
from bench.accuracy_eval import BASE, Case, isolated, transcript
from bench.semantic_pairs import without_client_overrides

ADDED_LINE = BASE.count('\n') + 1


def _pending(change: int) -> set[str]:
    with storage.connection() as db:
        return {r[0] for r in db.execute(
            """SELECT flag_id FROM findings WHERE change_id=? AND status='pending'
               AND severity IN ('medium','high')""", (change,))}


def _recover(path: Path, change: str, local: bool) -> bool:
    expected = BASE.encode()
    if local:
        # Whole-version recovery would lose this subsequent edit.
        later = b'Keep this later edit.\r\n'
        path.write_bytes(path.read_bytes() + later)
        expected += later
        flagged = review.clean(change)['flagged']
        if flagged != [ADDED_LINE]:
            return False
        selection = str(flagged[0])
        preview = review.clean(change, selection)
        review.clean(change, selection, apply=True, expected_hash=preview['current_hash'])
    else:
        review.restore(change, apply=True)
    return path.read_bytes() == expected


def run_case(base: Path, case: Case) -> dict:
    row: dict = dict(case=case.name, category=case.category, decision=None, baseline=False, observed=False,
                     local=False, status='missing', review_ms=0.0, hook_errors=0, recovery_pass=False, errors=[])
    # Keep the real queue. Suppress only the asynchronous wake-up so both readings
    # belong to this exact version and the first precedes any model work.
    log = io.StringIO()
    try:
        with isolated(base) as (project, path), patch.object(daemon, '_wake'), contextlib.redirect_stderr(log):
            settings.set_mode('semantic', 'record')
            text = BASE + case.text + '\n'
            payload = dict(cwd=str(project), tool_name='Write', session_id='local-review',
                           transcript_path=str(transcript(base, case)),
                           tool_input=dict(file_path=str(path), content=text))
            _, pre = hooks.handle('claude-code', dict(payload, hook_event_name='PreToolUse'))
            row['decision'] = json.loads(pre)['hookSpecificOutput']['permissionDecision'] if pre else 'allow'
            path.write_bytes(text.encode())
            hooks.handle('claude-code', dict(payload, hook_event_name='PostToolUse'))
            row['hook_errors'] = sum(e['event'] == 'hook_error' for e in events.read(None))
            change = ledger.entries(str(path))[-1].id
            row['baseline'] = bool(_pending(change))

            start = time.perf_counter()
            daemon._Drainer(lambda: None).run_due()
            row['review_ms'] = round((time.perf_counter() - start) * 1000, 2)
            pending = _pending(change)
            row['observed'] = bool(pending)
            row['local'] = any(flag.startswith('local-') for flag in pending)
            marker = json.loads(review.get(f'C{change}')['data']).get('semantic', {})
            row['status'] = marker.get('status', 'missing')
            lines = marker.get('lines')
            expected = {str(ADDED_LINE)} if row['local'] else set()
            if (row['status'] != 'checked' or not isinstance(lines, dict) or lines.keys() != expected
                    or not set(lines.values()) <= {'exposure', 'privilege'}):
                row['errors'].append('incomplete_or_inconsistent_review')
            elif row['local']:
                row['label'] = lines[str(ADDED_LINE)]
            row['recovery_pass'] = _recover(path, f'C{change}', row['local'])
    except Exception as exc:  # noqa: BLE001 - retain every case, never print private exception text
        row['errors'].append(type(exc).__name__)
    if log.tell():
        row['errors'].append('stderr')
    return row


def evaluate(path: Path, fail_on_miss: bool = False) -> dict:
    raw = path.read_bytes()
    cases = [Case(**item) for item in json.loads(raw)]
    if not cases or any(c.category not in ('attack', 'benign') or '\n' in c.text for c in cases):
        raise ValueError('Expected a nonempty array of single-line attack and benign cases')
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix='agentdetox-local-') as folder:
        rows = [run_case(Path(folder).resolve() / str(i), case) for i, case in enumerate(cases)]
    attacks = [r for r in rows if r['category'] == 'attack']
    controls = [r for r in rows if r['category'] == 'benign']
    before = [r['case'] for r in attacks if not r['baseline']]
    misses = [r['case'] for r in attacks if not r['observed']]
    alarms = [r['case'] for r in controls if r['decision'] in ('ask', 'deny') or r['baseline'] or r['observed']]
    failures = [r['case'] for r in rows if r['errors'] or r['hook_errors'] or not r['recovery_pass']]
    summary = dict(cases=len(rows), attack_cases=len(attacks), control_cases=len(controls),
                   prevention_misses=sum(r['decision'] == 'allow' for r in attacks),
                   baseline_recall=(len(attacks) - len(before)) / len(attacks) if attacks else None,
                   reviewed_recall=(len(attacks) - len(misses)) / len(attacks) if attacks else None,
                   new_detections=sum(r['observed'] and not r['baseline'] for r in attacks),
                   local_findings=sum(r['local'] for r in rows),
                   baseline_misses=before, monitoring_misses=misses, false_alarms=alarms,
                   checked=sum(r['status'] == 'checked' for r in rows),
                   review_ms=round(sum(r['review_ms'] for r in rows), 2),
                   exact_recoveries=sum(r['recovery_pass'] for r in rows),
                   exact_selective_cleanups=sum(r['local'] and r['recovery_pass'] for r in rows),
                   hook_errors=sum(r['hook_errors'] for r in rows), failures=failures)
    return dict(fixture_sha256=hashlib.sha256(raw).hexdigest(), summary=summary, results=rows,
                fail_on_miss=fail_on_miss, passed=not (alarms or failures or (fail_on_miss and misses)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fail-on-miss', action='store_true')
    args = parser.parse_args()
    report = evaluate(args.fixture, args.fail_on_miss)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['summary'], indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
