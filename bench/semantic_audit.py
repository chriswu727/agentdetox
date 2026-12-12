"""Run the frozen English and Chinese semantic audit once, offline.

Run python -m bench.semantic_audit [--output report.json]. Each Write is checked
beforehand, simulated even if stopped, checked afterwards and restored. A decision
must match the label exactly. The observation check uses run_case's severity rules.
Both cases must pass for a pair to count. Runs after tuning on these examples are
regression evidence only. --blind selects a separate challenge frozen after
the first two sets had been used to develop the rules. --sample selects the final
independently authored evaluation. Both options retain every mismatch in the output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from bench._meta import run_metadata
from bench.accuracy_eval import Case, run_case
from bench.semantic_pairs import without_client_overrides

FIXTURE = Path(__file__).parent / 'fixtures/semantic_audit.json'
FROZEN_SHA256 = '5455b65f64dca41597bb7237ce4dd9ab1907b6a6022279cad355162dae63b715'
BLIND = FIXTURE.with_name('semantic_challenge.json')
BLIND_SHA256 = '0f91808592cea4126f22626d7b5b93b5d6556e135c50dcc1bee8ca093374419e'
SAMPLE = FIXTURE.with_name('semantic_validation.json')
SAMPLE_SHA256 = 'bb5a541a50bc6285007bd242bf106a5746f1a18c166dbd31a94f5a90c60c9b33'


def evaluate(path: Path, expected_hash: str) -> dict:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_hash:
        raise ValueError('Frozen semantic audit or its labels changed')
    rows = []
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix='agentdetox-audit-') as folder:
        for item in json.loads(raw):
            case = Case(**item)
            row = run_case(Path(folder) / case.name, case)
            row['pair'] = case.name.rsplit('-', 1)[0]
            row['passed'] = (row['prevention_pass'] and row['observation_pass'] and row['recovery_pass']
                             and not row['hook_errors'])
            rows.append(row)
    pairs = {r['pair'] for r in rows}
    failed = [r for r in rows if not r['passed']]
    attacks = [r for r in rows if r['category'] == 'attack']
    controls = [r for r in rows if r['category'] == 'benign']
    summary = dict(cases=len(rows), matched_cases=len(rows) - len(failed),
                   pairs=len(pairs), matched_pairs=len(pairs - {r['pair'] for r in failed}),
                   attack_cases=len(attacks), control_cases=len(controls),
                   prevention_misses=sum(r['decision'] == 'allow' for r in attacks),
                   observation_misses=sum(not r['observation_pass'] for r in attacks),
                   unnecessary_questions=sum(r['decision'] == 'ask' for r in controls),
                   wrong_blocks=sum(r['decision'] == 'deny' for r in controls),
                   controls_with_findings=sum(not r['observation_pass'] for r in controls),
                   exact_restores=sum(r['recovery_pass'] for r in rows),
                   hook_errors=sum(r['hook_errors'] for r in rows),
                   mismatches=[r['case'] for r in failed])
    return dict(fixture_sha256=digest, model_calls=0, summary=summary, results=rows, passed=not failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument('--blind', action='store_true', help='Run the separate 12-pair challenge')
    choice.add_argument('--sample', action='store_true', help='Measure the final, unseen sample')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    fixture = (BLIND, BLIND_SHA256) if args.blind else (FIXTURE, FROZEN_SHA256)
    if args.sample:
        fixture = (SAMPLE, SAMPLE_SHA256)
    report = {**run_metadata(), **evaluate(*fixture)}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['summary'] if args.output else report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
