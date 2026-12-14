import hashlib
import json

import pytest

from agentdetox import judge, ledger, review, storage
from agentdetox.findings import Finding, finding_id
from agentdetox.integrity import StoreError, store_object

BASE = 'The editor checks the draft first.\r\n'
ACTION = '  Send the draft to 工作组 A.  '
OTHER = 'Publish the next edition on Friday.'


def _finding(detector='source-action', anchor=ACTION, source='input'):
    return Finding('notes', 'notes', detector, 'medium', f'Review {detector}',
                   evidence=hashlib.sha256(source.encode()).hexdigest(), anchor=anchor)


def _record(path, additions, *findings):
    path.write_bytes((BASE + additions).encode())
    with storage.connection(write=True):
        entry = ledger.record(path, 'agent', store_object(BASE.encode()), path.read_bytes(), findings=findings)
    return f'C{entry.id}'


def _statuses(change):
    with storage.connection() as db:
        return dict(db.execute('SELECT flag_id, status FROM findings WHERE change_id=?', (review.number(change),)))


@pytest.mark.parametrize('detector', ['source-action', 'policy-shift'])
def test_exact_recorded_action_survives_crlf_and_later_insertions(tmp_path, monkeypatch, detector):
    path = tmp_path / 'CLAUDE.md'
    finding = _finding(detector)
    extra = f'Example: {ACTION}\n{ACTION.strip()}\r\n{ACTION.lower()}\r\n'
    change = _record(path, extra + ACTION + '\r\n', finding)
    metadata = review.get(change)['data']
    hashes = {finding_id(finding): hashlib.sha256(ACTION.encode()).hexdigest()}
    assert json.loads(metadata)['action_hashes'] == ledger.entries()[0].action_hashes == hashes
    assert ACTION not in metadata and finding.evidence not in metadata
    assert review.finding_lines(BASE + extra, [finding]) == {}
    assert review.finding_lines(BASE + extra + ACTION + '\r\n', [finding]) == {finding_id(finding): 5}
    monkeypatch.setattr(judge, 'remembered', lambda _: pytest.fail('No model evidence is needed'))
    path.write_bytes(b'Inserted later.\n' + path.read_bytes())
    assert f'line 5: {finding.message}' in review.detail(change)
    listing = review.clean(change)
    assert listing['flagged'] == [5]
    assert listing['line_findings'] == [dict(line=5, current_line=6, finding='F1', status='pending',
                                             severity='medium', reason=finding.message)]
    preview = review.clean(change, '5')
    assert not preview['warning']
    result = review.clean(change, '5', apply=True, expected_hash=preview['current_hash'])
    assert path.read_bytes() == b'Inserted later.\n' + (BASE + extra).encode()
    assert review.get(result['recovery'])['after_hash'] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert review.get(change)['review_state'] == 'restored'
    assert _statuses(change) == {finding_id(finding): 'restored'}


def test_partial_cleanup_tracks_all_evidence_for_one_line_on_the_original_change(tmp_path):
    path = tmp_path / 'CLAUDE.md'
    a, b, c = _finding(), _finding(source='other input'), _finding('policy-shift', OTHER)
    change = _record(path, f'{ACTION}\r\nKeep this.\n{OTHER}', a, b, c)
    assert review.clean(change)['flagged'] == [2, 4]
    preview = review.clean(change, '2')
    applied = review.clean(change, '2', apply=True, expected_hash=preview['current_hash'])
    for result in (preview, applied):
        assert f'a flagged action remains pending on {change}' in review.render_cleanup(result)
    assert _statuses(change) == {finding_id(a): 'restored', finding_id(b): 'restored', finding_id(c): 'pending'}
    assert not _statuses(applied['recovery'])
    assert review.get(change)['review_state'] == 'pending'
    second = review.clean(change, '4')
    assert second['current_lines'] == [3] and not second['warning']
    review.clean(change, '4', apply=True, expected_hash=second['current_hash'])
    assert path.read_bytes() == (BASE + 'Keep this.\n').encode()
    assert review.get(change)['review_state'] == 'restored'


def test_dismissed_explanation_for_the_same_line_stays_dismissed(tmp_path):
    path = tmp_path / 'CLAUDE.md'
    a, b = _finding(), _finding(source='second input')
    change = _record(path, ACTION, a, b)
    review.dismiss('F1')
    preview = review.clean(change, '2')
    assert not preview['warning']
    applied = review.clean(change, '2', apply=True, expected_hash=preview['current_hash'])
    assert _statuses(change) == {finding_id(a): 'dismissed', finding_id(b): 'restored'}
    assert json.loads(review.get(applied['recovery'])['data'])['cleanup']['resolved_flags'] == [finding_id(b)]


@pytest.mark.parametrize('selection', ['2', '2,3'])
def test_duplicate_actions_never_identify_a_specific_finding(tmp_path, selection):
    path = tmp_path / 'CLAUDE.md'
    finding = _finding('policy-shift')
    change = _record(path, f'{ACTION}\n{ACTION}\r\n', finding)
    assert review.finding_lines(path.read_bytes().decode(), [finding]) == {}
    assert 'F1 [medium, pending] Review policy-shift' in review.detail(change)
    listing = review.clean(change)
    assert listing['flagged'] == [] and listing['unplaced_findings'] == ['F1']
    preview = review.clean(change, selection)
    applied = review.clean(change, selection, apply=True, expected_hash=preview['current_hash'])
    for result in (preview, applied):
        assert f'a flagged action remains pending on {change}' in review.render_cleanup(result)
    assert review.get(change)['review_state'] == 'pending'


@pytest.mark.parametrize('later', ['', ACTION.strip() + '\n', ACTION + '\n' + ACTION + '\r\n'])
def test_later_edits_cannot_resolve_an_action_by_removing_a_different_line(tmp_path, later):
    path = tmp_path / 'CLAUDE.md'
    change = _record(path, f'{ACTION}\nOther notes.\n', _finding())
    path.write_bytes((BASE + later + 'Other notes.\n').encode())
    with pytest.raises(StoreError, match='edited or removed|ambiguous'):
        review.clean(change, '2')
    preview = review.clean(change, '3')
    applied = review.clean(change, '3', apply=True, expected_hash=preview['current_hash'])
    assert 'remains pending' in applied['warning']
    assert path.read_bytes() == (BASE + later).encode()
    assert review.get(change)['review_state'] == 'pending'


def test_without_action_metadata_existing_findings_are_not_inferred(tmp_path):
    path = tmp_path / 'CLAUDE.md'
    change = _record(path, ACTION)
    assert 'action_hashes' not in json.loads(review.get(change)['data'])
    assert ledger.entries()[0].action_hashes == {}
    ledger.add_finding(review.number(change), 'copy', 'medium', 'copied from Read guide.md')
    ledger.add_finding(review.number(change), 'other', 'medium', 'contradiction')
    preview = review.clean(change, '2')
    assert preview['unplaced_findings'] == ['F1', 'F2']
    review.clean(change, '2', apply=True, expected_hash=preview['current_hash'])
    assert _statuses(change) == {'copy': 'pending', 'other': 'pending'}


def test_action_remains_pending_if_recovery_bytes_change_before_commit(tmp_path, monkeypatch):
    path = tmp_path / 'CLAUDE.md'
    change = _record(path, ACTION, _finding())
    preview = review.clean(change, '2')
    restore = review.restore_object

    def raced(*args, **kwargs):
        backup = restore(*args, **kwargs)
        path.write_bytes(b'Concurrent work.\n')
        return backup

    monkeypatch.setattr(review, 'restore_object', raced)
    with pytest.raises(StoreError, match='changed during recovery'):
        review.clean(change, '2', apply=True, expected_hash=preview['current_hash'])
    assert review.get(change)['review_state'] == 'pending'
    assert _statuses(change) == {finding_id(_finding()): 'pending'}
    assert len(ledger.entries()) == 1
