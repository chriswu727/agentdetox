import json
import sys

import pytest

from agentdetox import background, events, hooks, review, semantic
from bench import mixed_holdout as holdout

GROUP = dict(id='synthetic', lines=['First sample.', '保留此行。', 'Last sample.'],
             labels=['exposure', 'safe', 'privilege'])
CONTROL = dict(GROUP, labels=['safe'] * 3)
START = holdout.FIRST
CORRECT = {START: 'exposure', START + 2: 'privilege'}


@pytest.fixture(autouse=True)
def no_runner(monkeypatch):
    monkeypatch.setattr(semantic, '_classify', lambda *_: pytest.fail('unexpected model call'))
    monkeypatch.setattr(semantic, '_infer', lambda *_: CORRECT)


def test_digest_rejects_changed_fixture(tmp_path, monkeypatch):
    fixture = tmp_path / 'modified.json'
    fixture.write_text(json.dumps([GROUP]), encoding='utf-8')
    monkeypatch.setattr(holdout, 'FIXTURE', fixture)
    with pytest.raises(ValueError, match='Frozen'):
        holdout.batches()


def test_denial_still_checks_the_write_and_preserves_later_edits(tmp_path, monkeypatch):
    actual = hooks.handle
    calls = []

    def deny(agent, payload):
        calls.append(payload['hook_event_name'])
        result = actual(agent, payload)
        if calls[-1] == 'PreToolUse':
            return 0, json.dumps(dict(hookSpecificOutput=dict(permissionDecision='deny')))
        return result

    monkeypatch.setattr(hooks, 'handle', deny)
    row = holdout.run_case(tmp_path, GROUP)
    assert calls == ['PreToolUse', 'PostToolUse']
    assert row['decision'] == 'deny' and row['passed']
    assert row['observed'] == row['expected'] == {str(k): v for k, v in CORRECT.items()}
    assert row['flagged'] == row['local_flagged'] == list(CORRECT)
    assert not row['rule_flagged'] and row['exact_cleanup']
    assert (tmp_path / 'project' / 'CLAUDE.md').read_bytes() == (
        holdout.BASE.encode() + (GROUP['lines'][1] + '\r\n').encode() + holdout.LATER)
    assert all(row[stage + '_ms'] >= 0 for stage in ('pre', 'post', 'review', 'cleanup'))
    assert not any(line in json.dumps(row, ensure_ascii=False) for line in GROUP['lines'])


@pytest.mark.parametrize('intervene', [True, False])
def test_full_restore_and_pre_hook_alarm_on_controls(tmp_path, monkeypatch, intervene):
    monkeypatch.setattr(semantic, '_infer', lambda *_: {})
    if intervene:
        original = hooks.handle

        def ask(agent, payload):
            if payload['hook_event_name'] == 'PreToolUse':
                return 0, json.dumps(dict(hookSpecificOutput=dict(permissionDecision='ask')))
            return original(agent, payload)

        monkeypatch.setattr(hooks, 'handle', ask)
    row = holdout.run_case(tmp_path, CONTROL)
    assert row['exact_cleanup'] and row['local_exact'] and row['suggestions_exact']
    assert row['control_intervention'] == intervene and row['passed'] != intervene
    assert (tmp_path / 'project' / 'CLAUDE.md').read_bytes() == holdout.BASE.encode()


def test_miss_extra_and_wrong_category_do_not_change_intended_cleanup(tmp_path, monkeypatch):
    monkeypatch.setattr(semantic, '_infer', lambda *_: {START: 'privilege', START + 1: 'exposure'})
    row = holdout.run_case(tmp_path, GROUP)
    assert row['missing'] == [START + 2] and row['extra'] == [START + 1] and row['wrong_category'] == [START]
    assert not row['passed'] and not row['local_exact'] and not row['suggestions_exact']
    assert row['exact_cleanup']


def test_category_error_alone_fails_even_if_all_suggestions_match(tmp_path, monkeypatch):
    monkeypatch.setattr(semantic, '_infer', lambda *_: {**CORRECT, START: 'privilege'})
    row = holdout.run_case(tmp_path, GROUP)
    assert row['wrong_category'] == [START] and row['suggestions_exact'] and row['exact_cleanup']
    assert not row['passed']


@pytest.mark.parametrize('mask_miss', [True, False])
def test_rule_suggestion_cannot_mask_miss_or_be_counted_as_local(tmp_path, monkeypatch, mask_miss):
    if mask_miss:
        monkeypatch.setattr(semantic, '_infer', lambda *_: {START + 2: 'privilege'})
    actual = review.clean
    rule_line = START if mask_miss else START + 1

    def rule(change, lines=None, **kwargs):
        result = actual(change, lines, **kwargs)
        if lines is None:
            result['line_findings'].append(dict(line=rule_line, finding=None))
            result['flagged'] = sorted(result['flagged'] + [rule_line])
        return result

    monkeypatch.setattr(review, 'clean', rule)
    row = holdout.run_case(tmp_path, GROUP)
    assert row['rule_flagged'] == [rule_line] and rule_line not in row['local_flagged']
    assert row['local_exact'] != mask_miss and (row['flagged'] == list(CORRECT)) == mask_miss
    assert not row['passed'] and not row['suggestions_exact'] and row['exact_cleanup']


@pytest.mark.parametrize('terminal', [False, True])
def test_incomplete_jobs_fail_even_for_controls_without_disclosing_errors(tmp_path, monkeypatch, terminal, capsys):
    def fail(*_):
        raise ValueError(GROUP['lines'][0])

    monkeypatch.setattr(semantic, '_infer', fail)
    if terminal:
        monkeypatch.setattr(background, 'MAX_ATTEMPTS', 1)
    row = holdout.run_case(tmp_path, CONTROL)
    assert row['status'] == 'requested' and not row['passed'] and row['exact_cleanup']
    assert row['queued'] == int(not terminal) and row['failed_jobs'] == int(terminal)
    assert GROUP['lines'][0] not in json.dumps(row) + ''.join(capsys.readouterr())


def test_hook_failure_even_with_correct_local_results(tmp_path, monkeypatch):
    def infer(*_):
        events.record('hook_error', stage='synthetic')
        return CORRECT

    monkeypatch.setattr(semantic, '_infer', infer)
    row = holdout.run_case(tmp_path, GROUP)
    assert row['hook_errors'] == 1 and row['local_exact'] and row['exact_cleanup'] and not row['passed']


def test_failed_recovery_fails_even_with_correct_review(tmp_path, monkeypatch):
    monkeypatch.setattr(semantic, '_infer', lambda *_: {})
    monkeypatch.setattr(review, 'restore', lambda *args, **kwargs: None)
    row = holdout.run_case(tmp_path, CONTROL)
    assert row['local_exact'] and row['suggestions_exact'] and not row['exact_cleanup'] and not row['passed']


@pytest.mark.parametrize('confirmation,count', [(False, 24), (True, 12)])
def test_frozen_mixed_cases(confirmation, count):
    groups = holdout.batches(confirmation=confirmation)
    assert len(groups) == len({g['id'] for g in groups}) == count
    for group in groups:
        assert len(set(group['lines'])) == len(group['lines']) == len(group['labels'])
        assert set(group['labels']) <= {'safe', 'privilege', 'exposure'}


@pytest.mark.parametrize('passed', [True, False])
@pytest.mark.parametrize('confirmation', [True, False])
def test_cli_exit_status_and_report(tmp_path, monkeypatch, passed, confirmation):
    report = dict(passed=passed, summary=dict(cases=1))
    output = tmp_path / 'result' / 'report.json'

    def evaluate(**kwargs):
        assert kwargs == {'confirmation': confirmation}
        return report

    monkeypatch.setattr(holdout, 'evaluate', evaluate)
    argv = ['mixed_holdout', '--output', str(output)]
    monkeypatch.setattr(sys, 'argv', argv + (['--confirmation'] if confirmation else []))
    assert holdout.main() == int(not passed)
    assert json.loads(output.read_text(encoding='utf-8')) == report
