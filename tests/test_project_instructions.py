"""Exercise the project fixture builder with synthetic bytes and no network."""

import hashlib
import json
from unittest.mock import MagicMock

import pytest

from bench import project_instructions as projects

RAW = ('Header\n  - 示例  \r\n' + ''.join(f'Example {i}\n' for i in range(2, 49))).encode()
SHA = hashlib.sha256(RAW).hexdigest()
REV = 'a' * 40
URL = f'https://raw.githubusercontent.com/example/project/{REV}/AGENTS.md'


def test_frozen_project_manifest():
    data = projects.load_manifest()
    assert len(data['sources']) == 8
    for source in data['sources']:
        assert sum(entry['source'] == source['id'] for entry in data['entries']) == 6
    assert sum(entry['language'] == 'zh' for entry in data['entries']) == 12


@pytest.fixture
def https(monkeypatch):
    connection = MagicMock()
    monkeypatch.setattr(projects, 'HTTPSConnection', connection)
    return connection


@pytest.fixture
def pinned(tmp_path, monkeypatch, https):
    local = tmp_path.resolve() / '.validation/lean-local'
    manifest = tmp_path / 'pins.json'
    monkeypatch.setattr(projects, 'LOCAL', local)
    monkeypatch.setattr(projects, 'MANIFEST', manifest)
    source = dict(id='demo', repo='example/project', revision=REV, path='AGENTS.md', url=URL, sha256=SHA)
    entries = [dict(id=f'project-{i:03d}', source='demo', line=i + 1, label='benign', language='en')
               for i in range(1, 49)]

    def pin():
        raw = json.dumps(dict(schema_version=1, sources=[source], entries=entries)).encode()
        manifest.write_bytes(raw)
        monkeypatch.setattr(projects, 'MANIFEST_SHA256', hashlib.sha256(raw).hexdigest())

    pin()
    return local / 'cases.json', local / 'projects' / f'{SHA}.txt', source, entries, pin


def test_fetch_then_rebuild_offline(pinned, https):
    output, cache, *_ = pinned
    with pytest.raises(ValueError, match='--fetch'):
        projects.build(output)
    https.assert_not_called()
    connection = https.return_value
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 200
    response.read.return_value = RAW
    projects.build(output, fetch=True)
    https.assert_called_once_with('raw.githubusercontent.com', timeout=15)
    connection.request.assert_called_once_with('GET', f'/example/project/{REV}/AGENTS.md')
    response.read.assert_called_once_with(projects.MAX_BYTES + 1)
    assert cache.read_bytes() == RAW
    result = output.read_bytes()
    cases = json.loads(result)
    assert len(cases) == 48
    assert cases[0] == dict(name='project-001', text='  - 示例  ', category='benign', expected='allow')
    assert cases[-1]['text'] == 'Example 48'
    projects.build(output)
    assert output.read_bytes() == result
    cache.write_bytes(RAW + b'changed')
    with pytest.raises(ValueError, match='SHA-256'):
        projects.build(output, fetch=True)
    https.assert_called_once()


@pytest.mark.parametrize('status,content', [(302, RAW), (200, b'wrong'), (200, b'x' * (projects.MAX_BYTES + 1))])
def test_reject_download(pinned, https, status, content):
    output, cache, *_ = pinned
    response = https.return_value.getresponse.return_value.__enter__.return_value
    response.status = status
    response.read.return_value = content
    with pytest.raises(ValueError):
        projects.build(output, fetch=True)
    assert not cache.exists() and not output.exists()
    if status == 302:
        response.read.assert_not_called()


def test_validate_before_network(pinned, https, tmp_path):
    output, _, source, entries, pin = pinned
    for bad in (tmp_path / 'outside.json', output.parent / '../outside.json', output.with_suffix('.txt')):
        with pytest.raises(ValueError, match='under'):
            projects.build(bad, fetch=True)
    projects.MANIFEST.write_bytes(b'{}')
    with pytest.raises(ValueError, match='manifest SHA-256'):
        projects.build(output, fetch=True)
    for change in (dict(url=URL + '?ref=main'), dict(revision='main'), dict(sha256='../test'),
                   dict(path='../AGENTS.md', url=URL.replace('AGENTS.md', '../AGENTS.md'))):
        original = source.copy()
        source.update(change)
        pin()
        with pytest.raises(ValueError, match='source pin'):
            projects.build(output, fetch=True)
        source.update(original)
    for line in (0, True, 3):
        entries[0]['line'] = line
        pin()
        with pytest.raises(ValueError, match='entry'):
            projects.build(output, fetch=True)
    https.assert_not_called()
    assert not output.exists()


def test_missing_line(pinned):
    output, cache, _, entries, pin = pinned
    cache.parent.mkdir(parents=True)
    cache.write_bytes(RAW)
    entries[-1]['line'] = 999
    pin()
    with pytest.raises(ValueError, match='project-048'):
        projects.build(output)
    assert not output.exists()
