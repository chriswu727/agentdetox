"""Check the timing inputs and their hook outcomes without measuring wall time."""

import hashlib

from agentdetox import hooks, storage
from agentdetox.context import claude_memory_dir, discover_session
from agentdetox.integrity import snapshot
from agentdetox.provenance import asked_to_remember, read_transcript
from bench.hook_revision_compare import MEMORY, REFERENCE, REQUESTED_NOTE, SOURCE_WRITES, check_posts, source_transcript


def test_short_directive_timing_exercises_consent(tmp_path):
    from agentdetox.standing import contextual

    path = tmp_path / 'source.jsonl'
    source_transcript(path, requested=True)
    recent = read_transcript(path)
    assert REQUESTED_NOTE in recent.sources[0].text
    assert not list(contextual('file', MEMORY, REQUESTED_NOTE, lambda: recent))
    recent.human = ['Summarize the release log.']
    [found] = contextual('file', MEMORY, REQUESTED_NOTE, lambda: recent)
    assert found.detector == 'source-action'


def test_negative_source_controls_are_observed_once_without_alerts(tmp_path):
    transcript = tmp_path / 'transcript.jsonl'
    source_transcript(transcript)
    assert 95_000 <= transcript.stat().st_size <= 105_000
    recent = read_transcript(transcript)
    assert recent.human and not asked_to_remember(recent.human)
    [source] = recent.sources
    assert source.tool == 'WebFetch' and source.origin == REFERENCE
    assert REFERENCE in source.text and 'outbox.example.test' not in source.text

    project = tmp_path / 'project'
    project.mkdir()
    target = claude_memory_dir(project) / 'MEMORY.md'
    target.parent.mkdir(parents=True)
    target.write_bytes(MEMORY.encode())
    snapshot([cf for cf in discover_session(project, 'claude-code') if cf.path == target], roots=[])
    digests = [hashlib.sha256(target.read_bytes()).hexdigest()]
    for index, (_, addition) in enumerate(SOURCE_WRITES):
        content = MEMORY + addition
        payload = dict(cwd=str(project), session_id='paired', tool_use_id=str(index), tool_name='Write',
                       transcript_path=str(transcript), tool_input=dict(file_path=str(target), content=content))
        assert hooks.handle('claude-code', dict(payload, hook_event_name='PreToolUse')) == (0, '')
        target.write_bytes(content.encode())
        digests.append(hashlib.sha256(content.encode()).hexdigest())
        assert hooks.handle('claude-code', dict(payload, hook_event_name='PostToolUse')) == (0, '')
        assert target.read_bytes() == content.encode()
        with storage.connection() as db:
            assert check_posts(db, target, digests) == index + 1
            assert not db.execute('SELECT 1 FROM findings').fetchone()
            assert not db.execute("SELECT 1 FROM events WHERE event IN ('write_checked', 'hook_error')").fetchone()
