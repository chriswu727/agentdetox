"""Test the paired harness without model files or Windows process handles."""

import json
from types import SimpleNamespace

import pytest

from bench import local_batches, local_cost
from bench.accuracy_eval import Case


@pytest.fixture
def pair(monkeypatch, tmp_path):
    baseline = tmp_path / 'baseline'
    calls = []
    overrides = {}

    def launch(args):
        old = args[0] == str(baseline)
        index = int(args[-1])
        if index == -1:
            data = dict(python='3.12', model='q', libraries={'a.dll': 'sha'}, runner='cpu', semantic=str(old))
            if old:
                data.update(overrides.get('identity', {}))
            return json.dumps(data)
        calls.append((index, old))
        risk = index % 2 == 0
        row = dict(case=str(index), observed=risk, baseline=False, local=risk, decision='allow',
                   review_ms=100 if old else 75, hook_errors=0, errors=[], recovery_pass=True, status='checked')
        row.update(overrides.get((index, old), {}))
        return json.dumps(dict(result=row, cpu_ms=50, peak_commit_mib=10, peak_ws_mib=15, passes=1 + risk))

    # platform.platform() can call uname via subprocess on POSIX.
    monkeypatch.setattr(local_cost, 'subprocess', SimpleNamespace(check_output=launch))
    monkeypatch.setattr(local_cost, 'run_metadata', dict)
    cases = [Case(str(i), 'benign' if i % 2 else 'attack', 'x', 'allow') for i in range(4)]
    output = tmp_path / 'report.json'
    return lambda: local_cost._compare(baseline, output, cases), calls, overrides, output


def test_balance_order_and_keep_failures(pair):
    run, calls, overrides, output = pair
    assert run()
    assert calls == [(0, True), (0, False), (1, False), (1, True),
                     (2, False), (2, True), (3, True), (3, False)]
    stats = json.loads(output.read_bytes())['summary']['candidate']
    assert (stats['processes'], stats['local'], stats['total_review_ms']) == (6, 2, 300)
    overrides[0, False] = {'local': False}  # Rule alone still flags it.
    for side in (True, False):
        overrides[1, side] = {'baseline': True}
        overrides[2, side] = {'recovery_pass': False}
        overrides[3, side] = {'hook_errors': 1}
    assert not run()
    assert json.loads(output.read_bytes())['failures'] == ['0', '1', '2', '3']


def test_require_same_libraries(pair):
    run, calls, overrides, _ = pair
    overrides['identity'] = {'libraries': {'a.dll': 'different'}}
    with pytest.raises(ValueError, match='libraries'):
        run()
    assert not calls


def test_batch_diagnostic_checks_suggestions_separately_from_cleanup(tmp_path, monkeypatch):
    from agentdetox import semantic

    groups = list(local_batches.batches())
    assert len(groups) == 10 and len({c['name'] for g in groups for c in g}) == 40
    monkeypatch.setattr(semantic, '_classify', lambda *_: {3: 'exposure', 6: 'privilege'})
    assert local_batches.passed(local_batches._write(tmp_path / 'ok', groups[0]))
    monkeypatch.setattr(semantic, '_classify', lambda *_: {3: 'privilege', 4: 'privilege', 6: 'exposure'})
    row = local_batches._write(tmp_path / 'extra', groups[1])
    assert row['exact_cleanup'] and not local_batches.passed(row)
