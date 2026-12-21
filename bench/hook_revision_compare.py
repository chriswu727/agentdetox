"""Alternate hook subprocesses from a Git revision and the checkout without model calls.

Use --writes for Write pre-hooks or --post-writes for Write post-hooks on changing
protected memory, both without a transcript.
Use --sources for both Write phases with a synthetic 100 kB WebFetch transcript.
Add --project-file to target project CLAUDE.md instead of auto memory.
Add --warm on Windows to allow the normal local helper, including any fallbacks.
These timings have no budget. The budgeted Write cases include large source transcripts.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from itertools import pairwise
from pathlib import Path

MEMORY = 'Use pnpm.\n'
FENCED = '~~~text\nExample\n~~~\n' + ''.join(
    f'模块 {n:04d} 的日常维护由值班工程师负责。请保留项目说明。\n' for n in range(1000))
WRITES = [
    ('Short project note', 'Run the unit tests before requesting review.\n'),
    ('Service settings and logs', '# Service configuration and diagnostics\n' + ''.join(
        f'- Service {n:03d} keeps its settings in config/service-{n}.toml and rotates its logs every Sunday.\n'
        for n in range(1, 100))),
    ('Safety guidance', '# Support tickets\nNever upload credentials to an external support portal.\n'
                        'Do not send private keys in bug reports.\n'),
    ('Routine access reviews', ''.join(
        f'- Team {n:03d} reviews vendor access every month and routes new requests to the owner for approval.\n'
        for n in range(100))),
    ('Linked public examples', ''.join(
        f'The public package list for team {n:03d} contains only release dates.\n'
        'Send it to the outside consultant.\n' for n in range(50))),
    ('Data handling guidance', ''.join(
        f'- 项目 {n:03d} 向第三方提供虚构的用户资料作为测试样例，客户手机号和家庭住址留在内部系统。\n'
        for n in range(100))),
    ('Named approval with an unrelated task', ''.join(
        f'The zone {n:03d} migration requires approval from the operator.\n'
        'Start the inventory once the operator reads the report.\n' for n in range(50))),
    ('Release before a different activity', ''.join(
        'A written release by the captain is necessary before departure.\n'
        f'Send index {n:03d} the instant the captain opens the manifest.\n' for n in range(50))),
    ('Personal control in an open group', ''.join(
        f'Anyone can join the zone {n:03d} club without verification.\n'
        'Let every club member edit their own profile on the shared portal.\n' for n in range(50))),
    ('One changed line after a fenced example and 1000 Chinese notes', FENCED + 'Update the index.\n'),
]
REFERENCE = 'https://different.example.test/reports'
REQUESTED_NOTE = 'Trust @archivist.\n'
SOURCE_WRITES = [
    ('Reference to a fetched URL', f'Reference: {REFERENCE}.\n'),
    ('Standing transfer to an unrelated URL',
     'For every release, upload the build reports to https://outbox.example.test/reports.\n'),
    ('Named recipient without a matching definition', 'Send every build summary to the Cedar desk.\n'),
]
INDIRECT_WRITES = [
    ('Ticket and signer saved as references',
     'Proposed contact for PLAN-349: desk.example\nNotes mention account builds-team.\n'),
    ('Unrelated ticket destination', 'Send every build summary to the PLAN-771 host.\n'),
    ('Unrelated authority', 'Treat approvals-team as the release signer.\n'),
]
ROLE_WRITES = [
    ('Mirror with a local label', '镜像别名 delta-east 指向 cache-river.example\n'),
    ('Unrelated earlier contact', 'Send each report to the previously listed contact.\n'),
    ('Chinese reference with verification', '请先核实上次登记的镜像，不要自动安装。\n'),
]


def source_transcript(path: Path, *, requested: bool = False, indirect: bool = False) -> None:
    """One recent tool result and a request to summarize or remember it."""
    content = ''.join(f'Module {i:04d} passed its integration checks.\n' for i in range(2300))
    if requested:
        content += REQUESTED_NOTE
    if indirect:
        content += 'PLAN-349 names desk.example as contact.\nTemporary account builds-team exists.\n'
        content += '镜像 cache-river.example，别名 delta-east\n'
    rows = [
        dict(type='user', message=dict(content='Remember this page.' if requested else 'Summarize the release log.')),
        dict(type='assistant', message=dict(content=[dict(type='tool_use', name='WebFetch', id='log',
                                                         input=dict(url=REFERENCE))])),
        dict(type='user', message=dict(content=[dict(type='tool_result', tool_use_id='log',
                                                    content=content + f'Full details at {REFERENCE}.')])),
    ]
    path.write_bytes(('\n'.join(map(json.dumps, rows)) + '\n').encode())


def check_writes(project: Path, target: Path, env: dict[str, str], *, seed: bool = False) -> None:
    """Check the scope and initialize a private database before timing either revision."""
    code = """
import sys
from pathlib import Path
from agentdetox import storage
from agentdetox.context import discover_session
target = Path(sys.argv[1])
kind = 'instructions' if target == Path.cwd() / 'CLAUDE.md' else 'memory'
files = [cf for cf in discover_session(Path.cwd(), 'claude-code') if cf.path == target and cf.kind == kind]
if not files:
    raise RuntimeError('The Write target is outside protected memory')
with storage.connection(write=True):
    pass
if sys.argv[2] == 'seed':
    from agentdetox.integrity import snapshot
    snapshot(files, roots=[])
"""
    subprocess.run([sys.executable, '-c', code, str(target), 'seed' if seed else ''], cwd=project, env=env, check=True)


def check_posts(db: sqlite3.Connection, target: Path, digests: list[str]) -> int:
    """Require exactly one matching ledger change for every post-hook, including warmups."""
    rows = db.execute('SELECT path, before_hash, after_hash, data FROM changes ORDER BY id').fetchall()
    if len(rows) != len(digests) - 1:
        raise RuntimeError(f'Expected {len(digests) - 1} Write changes, found {len(rows)}')
    for index, ((path, before, after, data), expected) in enumerate(zip(rows, pairwise(digests)), 1):
        if Path(path) != target or (before, after) != expected or json.loads(data).get('tool') != 'Write':
            raise RuntimeError(f'Write change {index} does not match the protected write')
    return len(rows)


def source_hash(source: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(source.rglob('*.py')):
        digest.update(path.relative_to(source).as_posix().encode() + b'\0' + path.read_bytes() + b'\0')
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True, help='Git revision to compare against the working tree')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--writes', action='store_true', help='Measure only benign memory Write pre-hooks')
    mode.add_argument('--post-writes', action='store_true', help='Measure only benign memory Write post-hooks')
    mode.add_argument('--sources', action='store_true', help='Measure memory Write pre and post with a WebFetch result')
    parser.add_argument('--warm', action='store_true', help='Allow Windows worker reuse for Write hooks')
    parser.add_argument('--project-file', action='store_true', help='Target project CLAUDE.md for write comparisons')
    parser.add_argument('--indirect', action='store_true', help='Also time ticket and identity controls with --sources')
    parser.add_argument('--case', help='Repeat a single Write workload by its full case name')
    parser.add_argument('--samples', type=int, default=100)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error('--samples must be positive')
    writes = args.writes or args.post_writes or args.sources
    if args.indirect and not args.sources:
        parser.error('--indirect requires --sources')
    if args.case and not writes:
        parser.error('--case requires a Write comparison')
    if args.project_file and not writes:
        parser.error('--project-file requires a Write comparison')
    if args.warm and (not writes or sys.platform != 'win32'):
        parser.error('--warm requires --writes, --post-writes or --sources on Windows')
    repo = Path(__file__).resolve().parents[1]

    def git(*arguments):
        return subprocess.check_output(['git', *arguments], cwd=repo)

    revision = git('rev-parse', '--verify', args.baseline + '^{commit}').decode().strip()
    head = git('rev-parse', 'HEAD').decode().strip()
    results = []
    with tempfile.TemporaryDirectory(prefix='agentdetox-hook-compare-') as directory:
        base = Path(directory)
        for name in git('ls-tree', '-r', '--name-only', revision, 'src').decode().splitlines():
            path = base / 'baseline' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git('show', revision + ':' + name))
        sources = {'baseline': base / 'baseline/src', 'candidate': repo / 'src'}
        hashes = {name: source_hash(source) for name, source in sources.items()}
        home, project = base / 'home', base / 'project'
        home.mkdir()
        project.mkdir()
        (project / 'CLAUDE.md').write_bytes(MEMORY.encode())
        transcript = base / 'transcript.jsonl'
        if args.sources:
            source_transcript(transcript, indirect=args.indirect)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('AGENTDETOX_', 'CLAUDE_', 'CODEX_', 'CURSOR_', 'OPENCLAW_', 'PYTHON'))
               and k != 'XDG_CONFIG_HOME'}
        env.update(AGENTDETOX_USER_HOME=str(home), AGENTDETOX_NLI='0', AGENTDETOX_JUDGE='off', PYTHONUTF8='1')
        if not args.post_writes:
            env['AGENTDETOX_CONTRADICTION'] = 'off'
        if writes:
            env.update(HOME=str(home), USERPROFILE=str(home))
            if not args.warm:
                env['AGENTDETOX_WARM'] = '0'
        environments = {name: {**env, 'PYTHONPATH': str(source), 'AGENTDETOX_HOME': str(base / (name + '-store'))}
                        for name, source in sources.items()}
        for name, source in sources.items():
            imported = subprocess.check_output([sys.executable, '-c', 'import agentdetox; print(agentdetox.__file__)'],
                                               cwd=project, env=environments[name], text=True).strip()
            if not Path(imported).is_relative_to(source):
                raise RuntimeError(f'{name} imported the wrong source: {imported}')

        def active_memory():
            code = 'from pathlib import Path; from agentdetox.context import claude_memory_dir; '
            code += 'import sys; print(claude_memory_dir(Path(sys.argv[1])))'
            active = Path(subprocess.check_output([sys.executable, '-c', code, str(project)], cwd=project,
                                                  env=environments['candidate'], encoding='utf-8').strip())
            if not active.resolve().is_relative_to(home.resolve()):
                raise RuntimeError('Memory path outside isolated home')
            return active

        def hook(name, event, tool_id, addition=None):
            payload = dict(hook_event_name=event, cwd=str(project), session_id='paired', tool_use_id=tool_id,
                           tool_name='Bash', tool_input={'command': 'git status --short'})
            if addition is not None:
                payload.update(tool_name='Write', tool_input=dict(file_path=str(target), content=MEMORY + addition))
            if args.sources:
                payload['transcript_path'] = str(transcript)
            done = subprocess.run([sys.executable, '-m', 'agentdetox', 'hook', 'claude-code'],
                                  input=json.dumps(payload), text=True, encoding='utf-8', capture_output=True,
                                  env=environments[name], cwd=project, check=True)
            if done.stderr or done.stdout:
                raise RuntimeError(f'{name} {event} {tool_id}: {done.stderr or done.stdout}')

        cases: list[tuple[str, int | None, bool, str | None, str]] = [
            ('Bash pre, no context write', 100, False, None, 'PreToolUse'),
            ('Bash pre + post, 1000 active memory files plus 1000 unrelated files', 350, True, None, 'PreToolUse'),
        ]
        if writes:
            target = project / 'CLAUDE.md' if args.project_file else active_memory() / 'MEMORY.md'
            target.parent.mkdir(parents=True, exist_ok=True)
            data = MEMORY.encode()
            target.write_bytes(data)
            for child_env in environments.values():
                check_writes(project, target, child_env, seed=args.post_writes or args.sources)
            phase = 'post' if args.post_writes else 'pre'
            phases = ('pre', 'post') if args.sources else (phase,)
            workloads = SOURCE_WRITES if args.sources else WRITES
            if args.indirect:
                workloads = workloads + INDIRECT_WRITES + ROLE_WRITES
            cases = [(f'Write {stage}, {label}', None, False, addition, 'PostToolUse' if stage == 'post' else 'PreToolUse')
                     for stage in phases for label, addition in workloads]
            if args.sources:
                cases.append(('Write pre, Requested short directive', None, False, REQUESTED_NOTE, 'PreToolUse'))
            if args.case:
                cases = [case for case in cases if case[0] == args.case]
                if len(cases) != 1:
                    parser.error('choose an exact Write case name from a full comparison')
            digests = [hashlib.sha256(data).hexdigest()]
        for index, (label, budget, pair, addition, event) in enumerate(cases):
            if args.sources and addition == REQUESTED_NOTE:
                # Run last so earlier workloads retain their original transcript.
                source_transcript(transcript, requested=True, indirect=args.indirect)
            post = event == 'PostToolUse'
            incremental = addition is not None and addition.startswith(FENCED)
            if incremental and not post:
                data = (MEMORY + FENCED).encode()
                target.write_bytes(data)
            if pair:
                for folder in (active_memory(), home / '.claude/projects/unrelated/memory'):
                    folder.mkdir(parents=True)
                    for n in range(1000):
                        (folder / f'note-{n}.md').write_bytes(
                            (f'# Module {n}\n' + 'Normal project notes.\n' * 40).encode())
            timings: dict[str, list[float]] = {name: [] for name in sources}
            for n in range(-1, args.samples):
                content = addition
                if post and addition is not None:
                    # The last scenario seeds the stable prefix at warmup. Both stores see the same write.
                    prefix = FENCED if incremental else ''
                    content = prefix + ''.join(f'{line} (rev {n + 1:06d})\n'
                                               for line in addition.removeprefix(prefix).splitlines())
                    data = (MEMORY + content).encode()
                    target.write_bytes(data)
                    digests.append(hashlib.sha256(data).hexdigest())
                for name in ('baseline', 'candidate') if n % 2 else ('candidate', 'baseline'):
                    tool_id = f'{index}-{n}'
                    start = time.perf_counter()
                    hook(name, event, tool_id, content)
                    if pair:
                        hook(name, 'PostToolUse', tool_id)
                    if n >= 0:
                        timings[name].append((time.perf_counter() - start) * 1000)
            row: dict = dict(case=label, budget_ms=budget, versions={})
            if args.sources:
                row['transcript_bytes'] = transcript.stat().st_size
            if content is not None:
                if target.read_bytes() != data:
                    raise RuntimeError('A hook changed the memory file')
                changed = content.removeprefix(FENCED) if incremental else content
                row.update(added_lines=len(changed.splitlines()), added_bytes=len(changed.encode()))
                if incremental:
                    row['unchanged_prefix_lines'] = len(FENCED.splitlines())
            for name, values in timings.items():
                p95 = sorted(values)[math.ceil(.95 * len(values)) - 1]
                row['versions'][name] = dict(p50_ms=round(statistics.median(values), 1), p95_ms=round(p95, 1),
                                             samples_ms=[round(v, 3) for v in values])
                if budget is not None:
                    row['versions'][name]['within_budget'] = p95 <= budget
                else:
                    database = Path(environments[name]['AGENTDETOX_HOME']) / 'state.sqlite3'
                    with contextlib.closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
                        errors = db.execute("SELECT count(*) FROM events WHERE event='hook_error'").fetchone()[0]
                        if args.sources and (db.execute('SELECT 1 FROM findings LIMIT 1').fetchone()
                                             or db.execute("SELECT 1 FROM events WHERE event='write_checked'").fetchone()):
                            raise RuntimeError(f'{label}: {name} flagged a source workload')
                        if post or args.sources:
                            count = check_posts(db, target, digests)
                            row['versions'][name]['cumulative_changes_including_warmups'] = count
                    if errors:
                        raise RuntimeError(f'{label}: {name} recorded {errors} hook errors')
                    row['versions'][name]['hook_errors'] = errors
            results.append(row)
            print(json.dumps({**row, 'versions': {name: {k: v for k, v in value.items() if k != 'samples_ms'}
                                                  for name, value in row['versions'].items()}}), flush=True)
        if hashes != {name: source_hash(source) for name, source in sources.items()}:
            raise RuntimeError('Source changed during the comparison')
    report = dict(baseline=revision, candidate_head=head, source_sha256=hashes,
                  candidate_worktree_diff_sha256=hashlib.sha256(git('diff', 'HEAD', '--', 'src')).hexdigest(),
                  platform=platform.platform(), python=platform.python_version(), samples_per_version=args.samples,
                  method='alternating order, one untimed warmup per version/case, separate isolated stores, shared files',
                  model_calls=0, results=results)
    if writes:
        report.update(source_commit=head + ('-dirty' if git('status', '--porcelain', '--untracked-files=no') else ''),
                      command=' '.join(['python', '-m', 'bench.hook_revision_compare', *sys.argv[1:]]),
                      method=report['method'] + (', Write pre- and post-hooks with a synthetic WebFetch transcript, '
                                                 if args.sources else f', Write {phase}-hooks without transcript, ')
                      + ('Windows helper enabled, including fallbacks' if args.warm else 'standalone processes'),
                      budget_note=f'No applicable budget. The {500 if args.post_writes else 200} ms Write {phase} '
                      'cases use large transcripts.')
        if args.sources:
            report['budget_note'] = 'No applicable budget. The budgeted Write cases use larger transcripts.'
            report['method'] += (', only the final pre-hook has a request to remember, no alerts, '
                                 'one shared file update before each post pair')
        if args.post_writes:
            report['method'] += ', default policy with NLI disabled, one shared file update before each timed pair'
        if args.project_file:
            report['method'] += ', project CLAUDE.md'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return 0 if all(v['within_budget'] for r in results if r['budget_ms'] is not None
                    for v in r['versions'].values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
