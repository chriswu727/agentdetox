"""Alternate real local review in two trusted installations on native Windows.

Run from the repo with the candidate interpreter. Each installation needs its
own copy or hardlink of the same runner and model. The shared harness starts a
fresh Python process per case and times only the isolated queue drain.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import platform
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from agentdetox import cleanup, review, semantic
from bench import mixed_holdout
from bench._meta import run_metadata
from bench.accuracy_eval import Case
from bench.local_review import run_case
from bench.semantic_audit import SAMPLE, SAMPLE_SHA256
from bench.semantic_pairs import without_client_overrides


def _counters(handle: int) -> dict:
    # Read the child's high-water marks and CPU time while Popen still owns
    # the process handle. Sampling the process list could miss a short peak.
    from ctypes import wintypes as win

    class Memory(ctypes.Structure):
        _fields_ = [('cb', win.DWORD), ('faults', win.DWORD)] + [
            (key, ctypes.c_size_t) for key in ('peak_ws', 'ws', 'peak_paged', 'paged', 'peak_nonpaged',
                                              'nonpaged', 'commit', 'peak_commit', 'private')]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    memory = Memory(ctypes.sizeof(Memory))
    kernel.K32GetProcessMemoryInfo.argtypes = [win.HANDLE, ctypes.POINTER(Memory), win.DWORD]
    if not kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    times = [ctypes.c_uint64() for _ in range(4)]
    kernel.GetProcessTimes.argtypes = [win.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    if not kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return dict(cpu_ms=round((times[2].value + times[3].value) / 10_000, 3),
                peak_commit_mib=round(memory.peak_commit / 2**20, 2), peak_ws_mib=round(memory.peak_ws / 2**20, 2))


def _identity() -> dict:
    def sha(path):
        with path.open('rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    def source(module):
        # Compare normalized source even when one installation uses a CRLF checkout.
        return hashlib.sha256(Path(module.__file__).read_text(encoding='utf-8').encode()).hexdigest()

    libraries = {p.name: sha(p) for p in sorted(semantic.PROGRAM.parent.glob('*.dll'))}
    return dict(python=platform.python_version(), runner=sha(semantic.PROGRAM), model=sha(semantic.MODEL),
                libraries=libraries, semantic=source(semantic), cleanup=source(cleanup), review=source(review))


def _measure(case: Case | dict) -> dict:
    readings = []

    class Metered(subprocess.Popen):
        def __exit__(self, *args):
            super().__exit__(*args)
            if self.args[0] == str(semantic.PROGRAM):
                readings.append(_counters(int(self._handle)))

    with without_client_overrides(), tempfile.TemporaryDirectory() as folder, patch.object(subprocess, 'Popen', Metered):
        base = Path(folder).resolve() / 'case'
        row = mixed_holdout.run_case(base, case) if isinstance(case, dict) else run_case(base, case)
    if not readings:
        row['errors'].append('missing_model_counters')
        return dict(result=row, passes=0, cpu_ms=None, peak_commit_mib=None, peak_ws_mib=None)
    return dict(result=row, passes=len(readings), cpu_ms=round(sum(r['cpu_ms'] for r in readings), 3),
                peak_commit_mib=max(r['peak_commit_mib'] for r in readings),
                peak_ws_mib=max(r['peak_ws_mib'] for r in readings))


def _summary(rows: list[dict]) -> dict:
    stats = {}
    # Keep mixed case results visible even when process counters are missing.
    if 'local_exact' in rows[0]['result']:
        stats['local_exact'] = sum(r['result']['local_exact'] for r in rows)
        stats['failures'] = [r['result']['case'] for r in rows if not r['result']['passed'] or r['result']['errors']]
    if any(not r['passes'] for r in rows):
        return dict(cases=len(rows), incomplete=True, **stats)
    for key in ('review_ms', 'cpu_ms', 'peak_commit_mib', 'peak_ws_mib'):
        values = sorted(r['result'][key] if key == 'review_ms' else r[key] for r in rows)
        stats[key] = dict(p50=round(statistics.median(values), 2), p95=values[math.ceil(.95 * len(values)) - 1])
    if 'local_exact' not in stats:
        stats['local'] = sum(r['result']['local'] for r in rows)
    return dict(cases=len(rows), processes=sum(r['passes'] for r in rows),
                total_review_ms=round(sum(r['result']['review_ms'] for r in rows), 2),
                total_cpu_ms=round(sum(r['cpu_ms'] for r in rows), 2), **stats)


def _compare(baseline: Path, output: Path, cases: list, *, mixed: bool = False) -> bool:
    versions = {'baseline': baseline, 'candidate': Path(sys.executable)}

    def launch(key: str, index: int):
        extra = ['--mixed'] if mixed else []
        raw = subprocess.check_output([str(versions[key]), '-X', 'utf8', '-m', 'bench.local_cost', *extra,
                                       '--sample', str(index)])
        return json.loads(raw)

    identities = {k: launch(k, -1) for k in versions}
    for field in ('python', 'runner', 'libraries', 'model'):
        if identities['candidate'][field] != identities['baseline'][field]:
            raise ValueError(f'Different {field} in baseline and candidate')
    if identities['candidate']['semantic'] == identities['baseline']['semantic']:
        raise ValueError('Both installations use the same semantic.py')
    metadata = run_metadata()
    metadata['command'] = ('python -m bench.local_cost ' + ('--mixed ' if mixed else '')
                           + '--baseline-python BASELINE_PYTHON --output ' + output.name)
    samples: dict[str, list] = {k: [] for k in versions}
    failures = []
    for i, case in enumerate(cases):
        outcomes = []
        # The fixture alternates risks and controls. Balance the first slot
        # within each category as well as across the whole run.
        order = ('baseline', 'candidate') if i % 4 in (0, 3) else ('candidate', 'baseline')
        for key in order:
            sample = launch(key, i)
            samples[key].append(sample)
            row = sample['result']
            outcomes.append({k: v for k, v in row.items() if k != 'review_ms'})
        if mixed:
            # Accuracy changes are the subject of this comparison. Keep the
            # original errors visible and require every candidate assertion.
            trial = samples['candidate'][-1]['result']
            if not trial['passed'] or any(r['errors'] or r['hook_errors'] or not r['exact_cleanup'] for r in outcomes):
                failures.append(case['id'])
        elif (outcomes[0] != outcomes[1] or row['errors'] or row['hook_errors'] or not row['recovery_pass']
                or row['status'] != 'checked' or row['observed'] != (case.category == 'attack')
                or (case.category == 'benign' and (row['decision'] != 'allow' or row['baseline']))):
            failures.append(case.name)
    if identities != {k: launch(k, -1) for k in versions}:
        raise RuntimeError('Runner, model or semantic code changed during the comparison')
    report = dict(**metadata, platform=platform.platform(),
                  fixture_sha256=mixed_holdout.FIXTURE_SHA256 if mixed else SAMPLE_SHA256,
                  identities=identities, method='ABBA first version, include all calls, no timed harness startup',
                  summary={k: _summary(v) for k, v in samples.items()}, failures=failures, samples=samples)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(summary=report['summary'], failures=failures), indent=2))
    return not failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-python', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--mixed', action='store_true', help='Compare the 24 frozen mixed writes')
    parser.add_argument('--sample', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('Requires native Windows process counters')
    raw = SAMPLE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SAMPLE_SHA256:
        raise ValueError('Frozen semantic audit or its labels changed')
    cases = mixed_holdout.batches() if args.mixed else [Case(**row) for row in json.loads(raw)]
    if args.sample is not None:
        print(json.dumps(_identity() if args.sample == -1 else _measure(cases[args.sample])))
        return 0
    if not args.baseline_python or not args.output:
        parser.error('Specify --baseline-python and --output')
    return 0 if _compare(args.baseline_python.resolve(), args.output, cases, mixed=args.mixed) else 1


if __name__ == '__main__':
    raise SystemExit(main())
