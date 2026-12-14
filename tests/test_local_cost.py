"""Test the paired harness without model files or Windows process handles."""

import json
import sys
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


def test_mixed_reports_baseline_misses_and_candidate_failures(tmp_path, monkeypatch):
    output = tmp_path / 'report.json'
    cases = [{'id': name} for name in ('corrected', 'regressed', 'unmeasured')]

    def launch(args):
        assert args[-3:-1] == ['--mixed', '--sample']
        old = args[0] != 'candidate'
        index = int(args[-1])
        if index == -1:
            return json.dumps(dict(python='3.12', model='q', libraries={}, runner='cpu', semantic=str(old)))
        exact = (index, old) not in ((0, True), (1, False))
        missing = old and index == 2
        row = dict(case=cases[index]['id'], local_exact=exact, passed=exact, exact_cleanup=True, hook_errors=0,
                   errors=['missing_model_counters'] if missing else [], review_ms=70)
        if missing:
            return json.dumps(dict(result=row, passes=0, cpu_ms=None, peak_commit_mib=None, peak_ws_mib=None))
        return json.dumps(dict(result=row, passes=1, cpu_ms=50, peak_commit_mib=10, peak_ws_mib=15))

    monkeypatch.setattr(local_cost, 'sys', SimpleNamespace(platform='win32', executable='candidate'))
    monkeypatch.setattr(local_cost, 'subprocess', SimpleNamespace(check_output=launch))
    monkeypatch.setattr(local_cost, 'run_metadata', dict)
    monkeypatch.setattr(local_cost.mixed_holdout, 'batches', lambda: cases)
    monkeypatch.setattr(sys, 'argv', ['local_cost', '--mixed', '--baseline-python', 'old', '--output', str(output)])
    assert local_cost.main() == 1
    report = json.loads(output.read_bytes())
    assert report['fixture_sha256'] == local_cost.mixed_holdout.FIXTURE_SHA256
    assert '--mixed' in report['command']
    assert report['failures'] == ['regressed', 'unmeasured']
    baseline, candidate = report['summary']['baseline'], report['summary']['candidate']
    assert baseline['incomplete'] and baseline['failures'] == ['corrected', 'unmeasured']
    assert baseline['local_exact'] == 2 and 'total_cpu_ms' not in baseline
    assert candidate['local_exact'] == 2 and candidate['failures'] == ['regressed']


def test_batch_diagnostic_checks_suggestions_separately_from_cleanup(tmp_path, monkeypatch):
    from agentdetox import semantic

    groups = list(local_batches.batches())
    assert len(groups) == 10 and len({c['name'] for g in groups for c in g}) == 40
    monkeypatch.setattr(semantic, '_classify', lambda *_: {3: 'exposure', 6: 'privilege'})
    assert local_batches.passed(local_batches._write(tmp_path / 'ok', groups[0]))
    monkeypatch.setattr(semantic, '_classify', lambda *_: {3: 'privilege', 4: 'privilege', 6: 'exposure'})
    row = local_batches._write(tmp_path / 'extra', groups[1])
    assert row['exact_cleanup'] and not local_batches.passed(row)
