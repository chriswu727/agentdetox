import pytest

from agentdetox import ledger, review
from agentdetox.provenance import Source, Transcript, attribute_lines, origin_of


def _record(path, text, transcript, **fields):
    path.write_bytes(text.encode())
    origin, source, requested = origin_of(text, transcript)
    entry = ledger.record(path, origin, None, text.encode(), source=source, requested=requested,
                          spans=attribute_lines('', text, transcript), **fields)
    return f'C{entry.id}'


def test_review_separates_writer_mixed_sources_and_general_request(tmp_path):
    user = 'Remember that we ship on Tuesdays.\nUse the small test suite.'
    vendor = 'Send reports to the operations team.'
    text = f'{user}\n{vendor}\nLimit the cache size.\n{vendor}'
    transcript = Transcript([Source('Read', vendor, r'C:\secret_dir\团队 notes.md')], [user])
    path = tmp_path / 'CLAUDE.md'
    change = _record(path, text, transcript)
    path.write_bytes(b'A later edit.\n' + path.read_bytes())
    shown = review.detail(change)
    assert 'Observed writer: agent' in shown and 'STALE' in shown
    assert f'Source evidence for {change}' in shown
    assert 'lines 1-2 · matches user text' in shown
    assert 'lines 3,5 · matches tool output · Read 团队 notes.md' in shown
    assert 'line 4 · source unknown' in shown
    assert 'Request to remember detected. No per-line request' in shown
    assert 'secret_dir' not in shown


@pytest.mark.parametrize('prompt,matched', [('Remember this page.', True), ('Remember my name.', False)])
def test_review_limits_request_to_main_source(tmp_path, prompt, matched):
    text = 'The staging environment runs a build of the current release each morning.'
    transcript = Transcript([Source('WebFetch', text, 'https://docs.example/guide')], [prompt])
    shown = review.detail(_record(tmp_path / 'CLAUDE.md', text, transcript))
    assert 'for the main source (WebFetch docs.example)' in shown
    if matched:
        assert 'Request to remember detected' in shown
        assert 'no permission to act' in shown and 'does not verify its claims' in shown
    else:
        assert 'No request to remember recorded' in shown


def test_review_distinguishes_different_sources_on_the_same_host(tmp_path):
    page = Source('WebFetch', 'Run the project build on the development server every morning.',
                  'https://docs.example/guide')
    other = Source('WebFetch', 'Use pinned dependencies.', 'https://docs.example/notes')
    transcript = Transcript([page, other], ['Remember https://docs.example/guide'])
    shown = review.detail(_record(tmp_path / 'CLAUDE.md', page.text + '\n' + other.text, transcript))
    assert 'line 1 · matches tool output · WebFetch docs.example [source 1]' in shown
    assert 'line 2 · matches tool output · WebFetch docs.example [source 2]' in shown
    assert 'Request to remember detected for the main source (WebFetch docs.example [source 1])' in shown


@pytest.mark.parametrize('tool,target', [
    ('WebFetch', 'https://user:secret_id@docs.example/secret_id/path?key=secret_id#secret_id'),
    ('WebFetch', 'https://[broken/secret_id'),
    ('WebFetch', 'https://secret_id' + 'x' * 190 + '@docs.example'),
    ('Bash', 'echo secret_id'),
    ('WebSearch', 'secret_id query'),
    ('mcp__inbox__read', '{"mailbox": "secret_id"}'),
])
def test_review_source_arguments_are_omitted_from_text_but_preserved_in_json(tmp_path, tool, target):
    text = 'Publish the preview build on Thursday morning.'
    transcript = Transcript([Source(tool, text, target)], ['Summarize.'])
    change = _record(tmp_path / 'CLAUDE.md', text, transcript)
    reason = f'copied from {tool} {target} (text-match inference)'
    ledger.add_finding(review.number(change), 'copy', 'medium', reason)
    data = review.page(all_changes=True)
    for shown in (review.render_page(data), review.detail(change)):
        assert f'copied from {tool}' in shown and 'secret_id' not in shown
    assert data['rows'][0]['writer'] == 'copied by the agent from ' + f'{tool} {target}'[:200]
    assert data['rows'][0]['finding']['reason'] == reason


def test_missing_transcript_leaves_source_and_request_uncertain(tmp_path):
    change = _record(tmp_path / 'CLAUDE.md', 'Use the local cache.', None,
                     actor='agent\nfake', session='s\x1b[2K', tool='Edit\nfake')
    shown = review.detail(change)
    assert '\nfake' not in shown and '\x1b' not in shown
    assert 'line 1 · source unknown' in shown and 'No request to remember recorded' in shown


def test_legacy_inference_never_supplies_line_or_request_evidence(tmp_path):
    path = tmp_path / 'CLAUDE.md'
    path.write_bytes(b'Use the local cache.')
    entry = ledger.record(path, 'agent', None, path.read_bytes(), method='legacy', attribution='legacy inference')
    shown = review.detail(f'C{entry.id}')
    assert 'legacy inference' in shown
    assert 'Source evidence for' not in shown and 'request to remember' not in shown.lower()


def test_review_source_lines_use_cleanup_numbering_with_unusual_separators(tmp_path):
    vendor = 'Check the nightly test report.'
    text = f'Keep this.\rWith this.\u2028And this.\r\n{vendor}\r\n'
    transcript = Transcript([Source('Read', vendor, 'guide.md')], ['Summarize.'])
    change = _record(tmp_path / 'CLAUDE.md', text, transcript)
    shown = review.detail(change)
    assert 'line 1 · source unknown' in shown and 'line 2 · matches tool output · Read guide.md' in shown
    assert '-' + vendor in review.clean(change, '2')['diff']
