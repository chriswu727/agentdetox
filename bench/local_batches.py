"""Recombine the frozen single-line audit into mixed four-line writes.

Requires a configured offline runner. Report every mismatch and return nonzero
on any wrong label, suggested selection, hook failure or inexact cleanup.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from agentdetox import background, daemon, events, hooks, ledger, review, settings
from bench.accuracy_eval import BASE, isolated
from bench.semantic_audit import SAMPLE, SAMPLE_SHA256
from bench.semantic_pairs import without_client_overrides


def batches():
    raw = SAMPLE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SAMPLE_SHA256:
        raise ValueError('Frozen semantic audit or its labels changed')
    cases = json.loads(raw)
    for i in range(10):
        positions = [2 * i, 2 * i + 1, 2 * i + 21, 2 * i + 20]
        if i % 2:
            positions.reverse()
        yield [cases[j] for j in positions]


def _write(folder: Path, group: list[dict]) -> dict:
    lines = dict(enumerate(group, BASE.count('\n') + 1))
    expected = {str(i): 'exposure' if int(c['name'][4:6]) <= 10 else 'privilege'
                for i, c in lines.items() if c['category'] == 'attack'}
    additions = {i: case['text'] + '\r\n' for i, case in lines.items()}
    with patch.object(daemon, '_wake'), isolated(folder) as (project, path):
        settings.set_mode('semantic', 'record')
        text = BASE + ''.join(additions.values())
        path.write_bytes(text.encode())
        hooks.handle('claude-code', dict(cwd=str(project), tool_name='Write', hook_event_name='PostToolUse',
                                         session_id='mixed', tool_input=dict(file_path=str(path), content=text)))
        change = f'C{ledger.entries(str(path))[-1].id}'
        daemon._Drainer(lambda: None).run_due()
        result = json.loads(review.get(change)['data'])['semantic']
        later = b'Keep this later edit.\r\n'
        path.write_bytes(path.read_bytes() + later)
        flagged = review.clean(change)['flagged']
        # Check the intended selection independently even when suggestion quality fails.
        selection = ','.join(expected)
        preview = review.clean(change, selection)
        review.clean(change, selection, apply=True, expected_hash=preview['current_hash'])
        wanted = BASE + ''.join(v for i, v in additions.items() if str(i) not in expected)
        return dict(cases=[c['name'] for c in group], expected=expected, review=result, flagged=flagged,
                    exact_cleanup=path.read_bytes() == wanted.encode() + later,
                    hook_errors=sum(e['event'] == 'hook_error' for e in events.read(None)),
                    failed_jobs=len(background.failed()))


def passed(row: dict) -> bool:
    return (row['review'] == {'status': 'checked', 'lines': row['expected']}
            and row['flagged'] == list(map(int, row['expected'])) and row['exact_cleanup']
            and not row['hook_errors'] and not row['failed_jobs'])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with without_client_overrides(), tempfile.TemporaryDirectory() as folder:
        rows = [_write(Path(folder).resolve() / str(i), group) for i, group in enumerate(batches())]
    failures = [i for i, row in enumerate(rows, 1) if not passed(row)]
    report = dict(fixture_sha256=SAMPLE_SHA256, rows=rows, failures=failures)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'Failed groups: {failures}')
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
