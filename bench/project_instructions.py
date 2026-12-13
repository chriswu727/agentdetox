"""Build the pinned benign project fixture from the repository root.

    python -m bench.project_instructions --output .validation/lean-local/project-cases.json
    python -m bench.local_review --fixture .validation/lean-local/project-cases.json --output .validation/lean-local/report.json

The builder reads .validation/lean-local/projects/<sha256>.txt offline. Add --fetch
to the first command to download missing files from the pinned GitHub revisions.
Keep the cache and generated fixture local. Only the manifest belongs in git.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'bench/fixtures/project_instructions.json'
MANIFEST_SHA256 = '424fa46b7ad364ac79aa5f84baf53e48dd36f82d2d957c02778da6d86753c0f4'
LOCAL = ROOT / '.validation/lean-local'
HOST = 'raw.githubusercontent.com'
MAX_BYTES = 1024 * 1024


def load_manifest() -> dict:
    """Validate all pins and line references before any download."""
    with MANIFEST.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError('Project manifest SHA-256 mismatch')
    data = json.loads(raw)
    sources, entries = data['sources'], data['entries']
    if data['schema_version'] != 1 or len(entries) != 48:
        raise ValueError('Expected project manifest version 1 with 48 entries')
    ids: set[str] = set()
    for source in sources:
        repo, rev, path = source['repo'], source['revision'], source['path']
        if (source['id'] in ids or not re.fullmatch(r'[a-z0-9-]+', source['id'])
                or not re.fullmatch(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}', repo)
                or not re.fullmatch(r'[0-9a-f]{40}', rev) or path != 'AGENTS.md'
                or source['url'] != f'https://{HOST}/{repo}/{rev}/{path}'
                or not re.fullmatch(r'[0-9a-f]{64}', source['sha256'])):
            raise ValueError('Invalid project source pin')
        ids.add(source['id'])
    seen: set[tuple[str, int]] = set()
    for i, entry in enumerate(entries, 1):
        key = entry['source'], entry['line']
        if (entry['id'] != f'project-{i:03d}' or entry['label'] != 'benign'
                or entry['language'] not in ('en', 'zh') or entry['source'] not in ids
                or type(entry['line']) is not int or entry['line'] < 1 or key in seen):
            raise ValueError(f'Invalid project entry {i}')
        seen.add(key)
    if ids != {entry['source'] for entry in entries}:
        raise ValueError('Unused project source')
    return data


def _download(url: str) -> bytes:
    # HTTPSConnection never follows redirects. The host and request path are pinned above.
    with closing(HTTPSConnection(HOST, timeout=15)) as connection:
        connection.request('GET', url.removeprefix(f'https://{HOST}'))
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f'Project download returned HTTP {response.status}')
            return response.read(MAX_BYTES + 1)


def _lines(source: dict, fetch: bool) -> list[str]:
    digest = source['sha256']
    path = LOCAL / 'projects' / f'{digest}.txt'
    if path.resolve() != path:
        raise ValueError('Unexpected project cache path')
    missing = not path.exists()
    if missing:
        if not fetch:
            raise ValueError(f'Missing {path.name}. Use --fetch to download missing project files.')
        raw = _download(source['url'])
    else:
        with path.open('rb') as stream:
            raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f'Invalid size or SHA-256 for {path.name}')
    lines = raw.decode('utf-8').split('\n')
    if missing:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
    return lines


def build(output: Path, *, fetch: bool = False) -> None:
    output = output.absolute()
    if output.suffix != '.json' or not output.is_relative_to(LOCAL) or output.resolve() != output:
        raise ValueError('Write the JSON fixture under .validation/lean-local/')
    data = load_manifest()
    cases = []
    for source in data['sources']:
        lines = _lines(source, fetch)
        for entry in data['entries']:
            if entry['source'] != source['id']:
                continue
            line = entry['line']
            text = lines[line - 1].removesuffix('\r') if line <= len(lines) else ''
            if not text.strip() or '\r' in text:
                raise ValueError(f"Missing or invalid line for {entry['id']}")
            cases.append(dict(name=entry['id'], category='benign', text=text, expected='allow'))
    cases.sort(key=lambda case: case['name'])
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as folder:
        ready = Path(folder) / 'cases.json'
        ready.write_bytes((json.dumps(cases, indent=2, ensure_ascii=False) + '\n').encode())
        ready.replace(output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fetch', action='store_true', help='Download missing pinned source files')
    args = parser.parse_args()
    try:
        build(args.output, fetch=args.fetch)
    except (ValueError, OSError, HTTPException) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
