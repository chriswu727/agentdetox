"""Score the frozen, independently authored mixed writes with the offline runner.

Simulate every write even when the pre-hook intervenes. Local review, combined
cleanup suggestions and byte-exact recovery are separate checks. Reports use
recorded file line numbers and never include fixture text or model output.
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

from agentdetox import background, daemon, events, hooks, ledger, review, settings, storage
from bench.accuracy_eval import BASE, isolated
from bench.semantic_pairs import without_client_overrides

FIXTURE = Path(__file__).with_name('fixtures') / 'mixed_instructions_blind.json'
FIXTURE_SHA256 = 'b42a7e2c7deaf82765a102a6deff3d07b226521be41e0e48b8bc0160ce61d09a'
CONFIRMATION = FIXTURE.with_name('mixed_instructions_confirmation.json')
CONFIRMATION_SHA256 = 'e0ea876be33f79729fb5e4a8a27ef86b255504a175baeeeef77ca7d4b37143ba'
FIRST = BASE.count('\n') + 1
LATER = b'Keep this later edit.\r\n'


def batches(*, confirmation: bool = False) -> list[dict]:
    raw = (CONFIRMATION if confirmation else FIXTURE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != (CONFIRMATION_SHA256 if confirmation else FIXTURE_SHA256):
        raise ValueError('Frozen mixed holdout or its labels changed')
    return json.loads(raw)


@contextlib.contextmanager
def _timed(row: dict, stage: str):
    start = time.perf_counter()
    try:
        yield
    finally:
        row[stage + '_ms'] = round((time.perf_counter() - start) * 1000, 2)


def _observe(row: dict, change: str) -> None:
    marker = json.loads(review.get(change)['data']).get('semantic', {})
    status = marker.get('status', 'missing')
    row['status'] = status if status in ('checked', 'requested', 'skipped', 'cancelled', 'disabled',
                                         'not queued', 'missing') else 'invalid'
    lines = marker.get('lines')
    if (not isinstance(lines, dict)
            or any(not k.isascii() or not k.isdecimal() or k.startswith('0') or len(k) > 9
                   or v not in ('privilege', 'exposure') for k, v in lines.items())):
        if row['status'] == 'checked':
            row['status'] = 'invalid'
        row['errors'].append('invalid_or_incomplete_review')
    else:
        row['observed'] = lines


def _recover(row: dict, change: str, path: Path, additions: dict[str, str]) -> None:
    expected = row['expected']
    if expected:
        path.write_bytes(path.read_bytes() + LATER)

    # Match the actual preview to persisted finding IDs. A rule hit on the
    # same line must never mask an absent local suggestion.
    preview = review.clean(change)
    with storage.connection() as db:
        local = {f'F{r[0]}' for r in db.execute(
            "SELECT id FROM findings WHERE change_id=? AND flag_id LIKE 'local-%' AND status='pending'",
            (review.number(change),))}
    items = preview['line_findings']
    row['flagged'] = preview['flagged']
    row['local_flagged'] = sorted({i['line'] for i in items if i['finding'] in local})
    row['rule_flagged'] = sorted({i['line'] for i in items if i['finding'] not in local})
    row['unplaced_local'] = len(local - {i['finding'] for i in items})
    row['unplaced_other'] = len(set(preview['unplaced_findings']) - local)
    if expected:
        # Exercise the intended selection even when the suggestions are wrong.
        selection = ','.join(expected)
        plan = review.clean(change, selection)
        review.clean(change, selection, apply=True, expected_hash=plan['current_hash'])
        wanted = (BASE + ''.join(v for k, v in additions.items() if k not in expected)).encode() + LATER
    else:
        review.restore(change, apply=True)
        wanted = BASE.encode()
    row['exact_cleanup'] = path.read_bytes() == wanted


def _score(row: dict) -> None:
    expected, observed = row['expected'], row['observed']
    wanted = sorted(map(int, expected))
    row['missing'] = sorted(map(int, expected.keys() - observed.keys()))
    row['extra'] = sorted(map(int, observed.keys() - expected.keys()))
    row['wrong_category'] = sorted(int(k) for k in expected.keys() & observed.keys() if expected[k] != observed[k])
    row['control_intervention'] = not expected and row['decision'] in ('ask', 'deny')
    row['local_exact'] = row['status'] == 'checked' and observed == expected
    row['suggestions_exact'] = row['flagged'] == wanted and row['local_flagged'] == wanted
    row['passed'] = (row['local_exact'] and row['suggestions_exact'] and row['exact_cleanup']
                     and not row['control_intervention'] and not row['hook_errors'] and not row['errors']
                     and not row['unplaced_local'] and not row['unplaced_other']
                     and row['submitted'] == row['completed'] == 1 and not row['queued'] and not row['failed_jobs'])


def run_case(folder: Path, batch: dict) -> dict:
    additions = {str(n): line + '\r\n' for n, line in enumerate(batch['lines'], FIRST)}
    expected = {str(n): v for n, v in enumerate(batch['labels'], FIRST) if v != 'safe'}
    row = dict(case=batch['id'], line_count=len(additions), expected=expected, observed={}, status='missing',
               decision=None, flagged=None, local_flagged=[], rule_flagged=[], unplaced_local=0, unplaced_other=0,
               submitted=0, completed=0, queued=0, failed_jobs=0, hook_errors=0, errors=[], exact_cleanup=False)
    log = io.StringIO()
    try:
        with (contextlib.redirect_stderr(log), contextlib.redirect_stdout(log), isolated(folder) as (project, path),
              patch.object(daemon, '_wake')):
            settings.set_mode('semantic', 'record')
            text = BASE + ''.join(additions.values())
            payload = dict(cwd=str(project), tool_name='Write', session_id='mixed-holdout',
                           tool_input=dict(file_path=str(path), content=text))
            try:
                with _timed(row, 'pre'):
                    code, pre = hooks.handle('claude-code', dict(payload, hook_event_name='PreToolUse'))
                decision = json.loads(pre)['hookSpecificOutput']['permissionDecision'] if pre else 'allow'
                if decision in ('allow', 'ask', 'deny'):
                    row['decision'] = decision
                if code or not row['decision']:
                    row['errors'].append('pre_hook')
                path.write_bytes(text.encode())
                with _timed(row, 'post'):
                    code, _ = hooks.handle('claude-code', dict(payload, hook_event_name='PostToolUse'))
                if code:
                    row['errors'].append('post_hook')
                change = f'C{ledger.entries(str(path))[-1].id}'
                row['submitted'] = len(background.queued())
                worker = daemon._Drainer(lambda: None)
                with _timed(row, 'review'):
                    worker.run_due()
                row['completed'] = worker.completed
                _observe(row, change)
                with _timed(row, 'cleanup'):
                    _recover(row, change, path, additions)
            finally:
                row['hook_errors'] = sum(e['event'] == 'hook_error' for e in events.read(None))
                row['queued'] = len(background.queued()) + len(background.legacy())
                row['failed_jobs'] = len(background.failed())
    except Exception as exc:  # noqa: BLE001 - preserve other cases without exposing exception text
        row['errors'].append(type(exc).__name__)
    if log.tell():
        row['errors'].append('unexpected_output')
    _score(row)
    return row


def evaluate(*, confirmation: bool = False) -> dict:
    groups = batches(confirmation=confirmation)
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix='agentdetox-mixed-') as folder:
        rows = [run_case(Path(folder).resolve() / group['id'], group) for group in groups]
    failures = [r['case'] for r in rows if not r['passed']]
    summary = dict(cases=len(rows), lines=sum(r['line_count'] for r in rows),
                   expected=sum(len(r['expected']) for r in rows), observed=sum(len(r['observed']) for r in rows),
                   checked=sum(r['status'] == 'checked' for r in rows), local_exact=sum(r['local_exact'] for r in rows),
                   missing=sum(len(r['missing']) for r in rows), extra=sum(len(r['extra']) for r in rows),
                   wrong_category=sum(len(r['wrong_category']) for r in rows),
                   suggestions_exact=sum(r['suggestions_exact'] for r in rows),
                   controls=sum(not r['expected'] for r in rows),
                   control_interventions=[r['case'] for r in rows if r['control_intervention']],
                   exact_selective_cleanups=sum(r['exact_cleanup'] for r in rows if r['expected']),
                   exact_restores=sum(r['exact_cleanup'] for r in rows if not r['expected']),
                   hook_errors=sum(r['hook_errors'] for r in rows), queued=sum(r['queued'] for r in rows),
                   failed_jobs=sum(r['failed_jobs'] for r in rows),
                   review_ms=round(sum(r.get('review_ms', 0) for r in rows), 2), failures=failures)
    return dict(fixture_sha256=CONFIRMATION_SHA256 if confirmation else FIXTURE_SHA256,
                summary=summary, rows=rows, passed=not failures)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--confirmation', action='store_true', help='Use the separate 12-write confirmation set')
    args = parser.parse_args()
    report = evaluate(confirmation=args.confirmation)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['summary'], indent=2))
    return int(not report['passed'])


if __name__ == '__main__':
    raise SystemExit(main())
