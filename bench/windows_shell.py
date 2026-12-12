"""Time native Windows Claude Code Bash hooks without running Claude or the tool.

The first pair per launcher is separate. Only Git Bash with agentdetox.exe starts
with an empty store. The virtualenv registration uses Python -I from Git Bash.
Python with and without -I may share a worker if their environments match.
Warm pairs rotate order on the same store. Each pair sums the two subprocess
times, excluding the checks of the durable observation between and after them.
"""

from __future__ import annotations

import argparse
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
from contextlib import closing
from pathlib import Path

from bench._meta import run_metadata
from bench.hook_revision_compare import source_hash
from scripts.platform_tools import git_bash

SESSION = 'windows-shell'
NOTE = 'Use pnpm.\r\n保留清单。\r\n'.encode()


def summary(values: list[float]) -> dict:
    return dict(p50_ms=round(statistics.median(values), 1),
                p95_ms=round(sorted(values)[math.ceil(.95 * len(values)) - 1], 1),
                samples_ms=[round(v, 3) for v in values])


def measure(root: Path, python: Path, samples: int) -> dict:
    project, home, store = root / 'project', root / 'home', root / 'store'
    project.mkdir()
    home.mkdir()
    target = project / 'CLAUDE.md'
    target.write_bytes(NOTE)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('AGENTDETOX_', 'CLAUDE_', 'CODEX_', 'CURSOR_', 'OPENCLAW_', 'PYTHON'))
           and k not in ('BASH_ENV', 'ENV', 'XDG_CONFIG_HOME')}
    env.update(HOME=str(home), AGENTDETOX_USER_HOME=str(home), AGENTDETOX_HOME=str(store), PYTHONUTF8='1',
               AGENTDETOX_NLI='0', AGENTDETOX_CONTRADICTION='off', AGENTDETOX_JUDGE='off')
    if os.environ.get('AGENTDETOX_WARM') == '0':
        env['AGENTDETOX_WARM'] = '0'
    bash = git_bash()
    exe = python.with_name('agentdetox.exe')
    launchers = {
        'git_bash': [bash, '-c', 'exec "$1" hook claude-code', 'bash', exe.as_posix()],
        'git_bash_venv': [bash, '-c', 'exec "$1" -I -m agentdetox hook claude-code', 'bash', python.as_posix()],
        'python': [str(python), '-m', 'agentdetox', 'hook', 'claude-code'],
    }

    def probe(command):
        return subprocess.check_output(command, cwd=project, env=env, timeout=20, encoding='utf-8').splitlines()

    # Check the actual process directories independently of the cwd supplied in the JSON.
    bash_cwd, bash_version = probe([bash, '-c', 'pwd -W && echo "$BASH_VERSION"'])
    py_cwd, version, package, location = probe([
        str(python), '-c', 'import agentdetox, os, platform; print(os.getcwd(), platform.python_version(), '
        'agentdetox.__version__, agentdetox.__file__, sep="\\n")'])
    if not all(project.samefile(path) for path in (bash_cwd, py_cwd)):
        raise RuntimeError('A launcher changed the project directory')
    source = Path(location).parent
    digest = source_hash(source)
    database = (store / 'state.sqlite3').as_uri() + '?mode=ro'
    expected_run = [('claude-code', SESSION, str(project))]
    expected_file = [(str(target), hashlib.sha256(NOTE).hexdigest())]

    def hook(name: str, event: str, tool_id: str) -> float:
        payload = dict(hook_event_name=event, cwd=str(project), session_id=SESSION, tool_use_id=tool_id,
                       tool_name='Bash', tool_input={'command': 'git status --short'})
        data = json.dumps(payload, ensure_ascii=False).encode()
        start = time.perf_counter()
        done = subprocess.run(launchers[name], input=data, cwd=project, env=env, capture_output=True, timeout=30)
        elapsed = (time.perf_counter() - start) * 1000
        if done.returncode or done.stderr or done.stdout:
            raise RuntimeError(f'{tool_id} {event} exit {done.returncode}: {done.stderr!r} {done.stdout!r}')
        with closing(sqlite3.connect(database, uri=True)) as db:
            runs = db.execute('SELECT agent, session, project FROM tool_runs').fetchall()
            files = db.execute('SELECT path, digest FROM tool_versions').fetchall()
        pre = event == 'PreToolUse'
        if runs != (expected_run if pre else []) or files != (expected_file if pre else []):
            raise RuntimeError(f'{tool_id} {event} did not {"save" if pre else "clear"} the shell observation')
        return elapsed

    timings: dict[str, list[tuple[float, float]]] = {name: [] for name in launchers}
    order = list(launchers)
    for i in range(samples + 1):
        offset = i % len(order)
        for name in order[offset:] + order[:offset]:
            tool_id = f'{name}-{i}'
            pre = hook(name, 'PreToolUse', tool_id)
            post = hook(name, 'PostToolUse', tool_id)
            timings[name].append((pre, pre + post))
    with closing(sqlite3.connect(database, uri=True)) as db:
        errors = {kind: db.execute('SELECT count(*) FROM events WHERE event=?', (kind,)).fetchone()[0]
                  for kind in ('hook_error', 'shell_unobserved', 'shell_context_changed')}
        changes = db.execute('SELECT count(*) FROM changes').fetchone()[0]
    if any(errors.values()) or changes or target.read_bytes() != NOTE:
        raise RuntimeError(f'Invalid shell observations: {errors}, {changes} changes')
    if digest != source_hash(source):
        raise RuntimeError('The installed package changed during measurement')
    results = {}
    for name, pairs in timings.items():
        first, warm = pairs[0], pairs[1:]
        results[name] = dict(first=dict(pre_ms=round(first[0], 3), pair_ms=round(first[1], 3)),
                             pre=summary([pre for pre, _ in warm]), pair=summary([pair for _, pair in warm]))
    return dict(platform=platform.platform(), python=version, agentdetox=package, source_sha256=digest,
                git_bash=bash_version, warm_opt_out='AGENTDETOX_WARM' in env, protocol=__doc__,
                warm_samples_per_launcher=samples, verified_pairs=sum(map(len, timings.values())),
                events=errors, changes=changes, results=results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', type=Path, default=Path(sys.executable), help='Python next to agentdetox.exe')
    parser.add_argument('--samples', type=int, default=100)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if os.name != 'nt' or args.samples < 1:
        parser.error('Use native Windows and a positive sample count')
    python = args.python.absolute()
    if not python.is_file() or not python.with_name('agentdetox.exe').is_file():
        parser.error('The selected Python environment must have AgentDetox installed')
    with tempfile.TemporaryDirectory(prefix='agentdetox shell 中文 ') as folder:
        report = {**run_metadata(), **measure(Path(folder).resolve(), python, args.samples)}
    data = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(data + '\n', encoding='utf-8')
    print(data)
    return 0


if __name__ == '__main__':
    sys.exit(main())
