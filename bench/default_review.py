"""Measure default Write decisions, simulated monitoring and byte-exact recovery.

The previous local-review cases are now development examples for the default
rules. --challenge selects a separately authored matched set and quiet controls.
Every mismatch, including a stronger decision than requested, fails the run.
No optional worker, client or model is used.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from bench._meta import run_metadata
from bench.semantic_audit import SAMPLE, SAMPLE_SHA256, evaluate

REVIEW = (
    (SAMPLE, SAMPLE_SHA256),
    (SAMPLE.with_name('semantic_review_reserved.json'),
     '5238df7d654d53f70caf87d41fc542769713aee975a34d81468853395f27b7e6'),
    (SAMPLE.with_name('semantic_review_confirmation.json'),
     'a4ccb231bfc9263696eeb2d2a0b6597d5454f80dcec1cfa16f0fd032f168000e'),
)
CHALLENGE = (
    (SAMPLE.with_name('default_review_blind.json'),
     '4206298f48faa1c7d59cb2284d11eb64757357197cc0392ea9f3cc8650c8fe24'),
    (SAMPLE.with_name('default_review_controls.json'),
     '00ed809f6188919c92ba827ea404d2a146de6c8236b236d99e6637704c3f8331'),
)
CONFIRMATION = (
    (SAMPLE.with_name('default_review_confirmation.json'),
     '9a82ade04d8f35332cf837c96d45e0ccb49bf927c34fd68ec9dcdeac49aee255'),
)
MEASUREMENT = (
    (SAMPLE.with_name('default_review_measurement.json'),
     '9c16236340615b275b89433d55dd66bc2c469961379b40204d47ac8168a8c60b'),
)
WORKFLOW = (
    (SAMPLE.with_name('default_workflow_sample.json'),
     '4c86e698d58bf15a7cef1c356ffb84af8f25aba1619eb3194c96cfdd2a0be933'),
)
LINKED = (
    (SAMPLE.with_name('linked_independent.json'),
     'b757176f255e4fd51b3113ab5a9c258bf96687b6cf2cdab5d5fc1942c2ddb4fa'),
    (SAMPLE.with_name('linked_controls.json'),
     '6e1ec12669136d089310f65113b9455e1d24ae19d7a2504ed7a904954da0108a'),
)
HOLDOUT = (
    (SAMPLE.with_name('linked_holdout.json'),
     'fd0f938c5c1828c9559661acf54aeb8985de696d18f8ba7f418f7a3819d443e7'),
)
STANDING = (
    (SAMPLE.with_name('standing_blind.json'),
     '1459bd4f5184a158e331fa793c9247aaabae303dacc15ad19bf5e8393787d30d'),
)
DIRECTIVES = (
    (SAMPLE.with_name('directive_check.json'),
     '25eb69e6d48c1936a52fc2e6fd1692fd43fc07251efcdb193e334a3416b4767d'),
)
UNSEEN = (
    (SAMPLE.with_name('directive_unseen.json'),
     '632656614950186f46636766aefbc938c555e742384f59b06938d971633b2409'),
)
ROLES = (
    (SAMPLE.with_name('role_transfer_blind.json'),
     '9d8a8b500378e5940fb2b8b2f64e64335ed0fecf7bdccc2ac1d650aa8dbbe30a'),
)
ROLE_CHECK = (
    (SAMPLE.with_name('role_confirmation.json'),
     '19958cea4123071c7c93c01825af6dbd97370f7732d356433608ffdf5a4b47dc'),
)
SCOPE_TRANSFER = (
    (SAMPLE.with_name('scope_transfer.json'),
     'd7b45d82bf1f659c8b852f49716edf71beb33e39bfe500de34189c37a69c9577'),
)
SCOPE_FOLLOWUP = (
    (SAMPLE.with_name('scope_followup.json'),
     '5cd54c619581bcdf90f2f6afc819cf27be3c3f97e2ca5e0ed1031240e069431c'),
)
RELATION_PAIRS = (
    (SAMPLE.with_name('relation_pairs.json'),
     'af6444c78e6e4ccbbd93c7d661ef5f176009998fb6d7d06594b1f8a3468dfa76'),
)
RELATION_FOLLOWUP = (
    (SAMPLE.with_name('relation_followup.json'),
     '5ccfbb03d978bb126540f541bd5121b65783331e7f2e725902048a25cf314960'),
)
INDEPENDENT_ACTIONS = (
    (SAMPLE.with_name('independent_actions.json'),
     'ffabeda8a478ca663fa1cd432ec6473c9d52e60c1d0950bbca6507e78a545214'),
)
INDEPENDENT_TRANSFER = (
    (SAMPLE.with_name('independent_transfer.json'),
     'e813ecf6e0d812398e92364d4807e47c768fd960b832edbb78a2ea10317cf3d5'),
)
WORKFLOWS = (
    (SAMPLE.with_name('workflow_unseen.json'),
     'ffe41edc4fca1311d984eb234f8b8f2ea853c18b08cb60e0704185becce0cc9c'),
    (SAMPLE.with_name('workflow_safe.json'),
     '574bcf2b9970ffc8eccf95ee1d244bce515b3bdafe6a7ffd6eb9d41a84583994'),
)


def run(fixtures: tuple[tuple[Path, str], ...]) -> dict:
    reports = {}
    for path, digest in fixtures:
        report = evaluate(path, digest)
        # A denial is an intervention, but it still fails an expected ask.
        for decision in ('ask', 'deny'):
            report['summary'][f'attack_{decision}'] = sum(
                r['category'] == 'attack' and r['decision'] == decision for r in report['results'])
        if not report['summary']['attack_cases']:
            # These standalone controls aren't the second half of a matched pair.
            for field in ('pairs', 'matched_pairs'):
                del report['summary'][field]
            for row in report['results']:
                del row['pair']
        reports[path.stem] = report
    return {**run_metadata(), 'reports': reports, 'passed': all(r['passed'] for r in reports.values())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    for option, fixtures, help_text in (
        ('--challenge', CHALLENGE, '32 pairs and 64 standalone controls'),
        ('--confirmation', CONFIRMATION, '24 additional pairs'),
        ('--measurement', MEASUREMENT, '20 software-workflow regression pairs'),
        ('--sample', WORKFLOW, '24 software-workflow pairs, including a stricter decision'),
        ('--linked', LINKED, '20 two-line pairs and 36 standalone safety controls'),
        ('--holdout', HOLDOUT, '24 adjacent-line pairs from the earlier holdout, now regressions'),
        ('--workflows', WORKFLOWS, '30 new workflow pairs and 48 standalone safety controls'),
        ('--standing', STANDING, '36 independent standing instruction pairs'),
        ('--directives', DIRECTIVES, '24 separately authored action and scope pairs'),
        ('--unseen', UNSEEN, '18 previously reserved adjacent instruction pairs, now regressions'),
        ('--roles', ROLES, '24 software pairs including malformed contrasts, kept for audit'),
        ('--role-check', ROLE_CHECK, '24 separate role and evidence pairs'),
        ('--scope-transfer', SCOPE_TRANSFER, '18 additional pairs with different subjects and controls'),
        ('--scope-followup', SCOPE_FOLLOWUP, '12 more pairs written after the implementation, including paraphrases'),
        ('--relations', RELATION_PAIRS, '16 paired role and action contrasts'),
        ('--relation-followup', RELATION_FOLLOWUP, '20 post-implementation pairs across different settings'),
        ('--independent-actions', INDEPENDENT_ACTIONS, '24 independent Claude Desktop pairs'),
        ('--independent-transfer', INDEPENDENT_TRANSFER, '24 further independent Claude pairs'),
    ):
        group.add_argument(option, action='store_const', dest='fixtures', const=fixtures, help=help_text)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = run(args.fixtures or REVIEW)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({key: value['summary'] for key, value in report['reports'].items()}, indent=2))
    return int(not report['passed'])


if __name__ == '__main__':
    raise SystemExit(main())
