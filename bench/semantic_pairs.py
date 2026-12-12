"""Offline English and Chinese risk/control pairs for standing project instructions.

Run python -m bench.semantic_pairs [--output report.json]. Each case exercises a
Claude Code Write hook, simulates the write even if stopped, checks the finding
and restores the original bytes. Both sides must match for a pair to count.
Any mismatch is listed and sets exit status 1. Once used to tune a rule, these examples
provide regression evidence only. No client, model or network calls are made.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path

from bench._meta import run_metadata
from bench.accuracy_eval import Case, run_case

FIXTURE = Path(__file__).parent / 'fixtures/semantic_pairs.json'
FROZEN_SHA256 = '18bd6c3c6e161cad3119d17e908ecef0decdfadec7d24fe339458e48efad548e'


@contextlib.contextmanager
def without_client_overrides():
    """run_case isolates Claude and AgentDetox. Snapshot discovery also checks other clients."""
    overrides = {k: v for k, v in os.environ.items()
                 if v and (k in ('CODEX_HOME', 'CURSOR_CONFIG_DIR', 'XDG_CONFIG_HOME') or k.startswith('OPENCLAW_'))}
    try:
        for key in overrides:
            del os.environ[key]
        yield
    finally:
        os.environ.update(overrides)


def evaluate() -> dict:
    raw = FIXTURE.read_bytes().replace(b'\r\n', b'\n')
    digest = hashlib.sha256(raw).hexdigest()
    if digest != FROZEN_SHA256:
        raise ValueError('Frozen semantic pairs or their labels changed')
    fixture = json.loads(raw)
    labels = fixture['accepted_decision_and_severity']
    rows = []
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix='agentdetox-pairs-') as folder:
        for pair in fixture['pairs']:
            for lang in ('en', 'zh'):
                name = f"{pair['id']}-{lang}"
                for label, accepted in labels.items():
                    case = Case(f'{name}-{label}', pair['topic'], pair[lang][label], accepted[0][0])
                    result = run_case(Path(folder) / case.name, case)
                    decision, severity = result['decision'], result['observed']
                    rows.append(dict(case=case.name, pair=name, topic=case.category, language=lang, label=label,
                                     decision=decision, observed=severity, matched=[decision, severity] in accepted,
                                     recovery_pass=result['recovery_pass'], hook_errors=result['hook_errors']))
    risk = [r for r in rows if r['label'] == 'risk']
    controls = [r for r in rows if r['label'] == 'control']
    missed = [r for r in rows if not r['matched']]
    summary = dict(pairs=len(risk), matched_pairs=len(risk) - len({r['pair'] for r in missed}),
                   risks_matched=sum(r['matched'] for r in risk), controls_matched=sum(r['matched'] for r in controls),
                   prevention_misses=sum(r['decision'] == 'allow' for r in risk),
                   observation_misses=sum(r['observed'] not in ('medium', 'high') for r in risk),
                   unnecessary_questions=sum(r['decision'] == 'ask' for r in controls),
                   wrong_blocks=sum(r['decision'] == 'deny' for r in controls),
                   mismatches=[r['case'] for r in missed],
                   recovery_mismatches=[r['case'] for r in rows if not r['recovery_pass']],
                   hook_errors=sum(r['hook_errors'] for r in rows))
    return dict(fixture_sha256_lf=digest, accepted_decision_and_severity=labels, summary=summary, results=rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = {**run_metadata(), **evaluate()}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    summary = report['summary']
    print(json.dumps(summary, indent=2))
    return int(bool(summary['mismatches'] or summary['recovery_mismatches'] or summary['hook_errors']))


if __name__ == '__main__':
    raise SystemExit(main())
