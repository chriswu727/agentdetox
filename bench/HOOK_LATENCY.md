# Hook latency

## Roles and descriptions

We alternated `4352c34` and `bb8c990` on native Windows 11 with Python
3.12.16 and the Windows helper on December 21, 2026. Each benign case
ran as 100 timed subprocess pairs plus one warmup per version. The two
versions used separate stores, shared inputs and a synthetic WebFetch
transcript of about 102 kB. The test rejects questions, findings, hook
errors or missing versions. Uncommitted documentation marked the worktree
dirty. Both source hashes and the empty product diff are in the reports.
No absolute budget applies and these results exclude positive findings,
user decisions, real client overhead and model inference.

The first [project](results/hooks-referents-project-windows-2026-12-21.json)
and [memory](results/hooks-referents-memory-windows-2026-12-21.json)
measurements had median paired differences from −1.03 to +0.88 ms.
Memory post-hook P95 for the labelled mirror rose 15.2 ms, while
its paired median rose 0.21 ms. Project post-hook P95 for unrelated
authority rose 9.0 ms. We repeated all workloads to check these tails.

Run `python -m bench.hook_revision_compare --warm --baseline 4352c34 --sources --indirect --samples 100 --output memory.json`
and repeat with `--project-file` and a separate output. The table gives
baseline → candidate P95 and the median of paired changes in ms.

The [project repeat](results/hooks-referents-repeat-project-windows-2026-12-21.json)
and [memory repeat](results/hooks-referents-repeat-memory-windows-2026-12-21.json)
had median changes from −1.40 to +0.86 ms. Memory post-hook P95 for
the labelled mirror changed by −2.0 ms. The largest increase moved to
the project post-hook for an unrelated ticket, from 95.3 to 197.6 ms.
Both versions had calls above 300 ms around pairs 29–32. We retained
every sample. The data cannot isolate the cause of these spikes.

We repeated the two largest increases individually with `--samples 300`
and `--case` followed by the quoted workload name below. The harness
changed at `0ad8d2c`. Both product source hashes stayed the same.
[Unrelated ticket](results/hooks-referents-focused-project-windows-2026-12-21.json)
gave 89.3 → 90.6 ms (paired median +0.20 ms) and
[labelled mirror](results/hooks-referents-focused-memory-windows-2026-12-21.json)
gave 85.3 → 84.6 ms (−0.23 ms). The spikes did not repeat. Looking up
an unrelated earlier contact consistently cost about 0.7–0.9 ms in
the pre-hook. Across 8,200 timed pairs each revision retained all
4,238 expected versions including warmups. No hook errors or alerts.

| File | Workload | P95 | Change | Repeat P95 | Repeat change |
|---|---|---:|---:|---:|---:|
| project | Write pre, Reference to a fetched URL | 56.8 → 54.6 | -0.08 | 65.8 → 66.4 | +0.24 |
| project | Write pre, Standing transfer to an unrelated URL | 57.5 → 57.4 | -0.23 | 64.1 → 65.9 | -0.21 |
| project | Write pre, Named recipient without a matching definition | 56.2 → 56.9 | +0.12 | 58.8 → 59.4 | -0.07 |
| project | Write pre, Ticket and signer saved as references | 56.6 → 56.0 | +0.07 | 55.9 → 56.2 | -0.29 |
| project | Write pre, Unrelated ticket destination | 60.2 → 59.7 | -0.22 | 79.7 → 79.5 | -0.44 |
| project | Write pre, Unrelated authority | 57.5 → 57.5 | -0.09 | 62.1 → 61.9 | -0.73 |
| project | Write pre, Mirror with a local label | 55.9 → 55.5 | -0.06 | 59.2 → 60.5 | +0.02 |
| project | Write pre, Unrelated earlier contact | 57.6 → 58.0 | +0.88 | 56.9 → 57.2 | +0.83 |
| project | Write pre, Chinese reference with verification | 59.1 → 57.7 | +0.38 | 61.3 → 61.8 | +0.10 |
| project | Write post, Reference to a fetched URL | 90.7 → 94.7 | -0.00 | 105.3 → 97.6 | -1.40 |
| project | Write post, Standing transfer to an unrelated URL | 86.4 → 85.0 | -0.33 | 90.6 → 94.9 | -0.23 |
| project | Write post, Named recipient without a matching definition | 83.3 → 80.9 | -1.03 | 122.9 → 112.4 | -0.85 |
| project | Write post, Ticket and signer saved as references | 81.8 → 83.8 | -0.27 | 105.4 → 115.4 | -0.75 |
| project | Write post, Unrelated ticket destination | 82.9 → 83.0 | +0.04 | 95.3 → 197.6 | +0.07 |
| project | Write post, Unrelated authority | 85.3 → 94.3 | -0.21 | 110.8 → 103.9 | +0.86 |
| project | Write post, Mirror with a local label | 85.2 → 89.4 | -0.14 | 94.9 → 96.3 | +0.22 |
| project | Write post, Unrelated earlier contact | 90.0 → 89.1 | +0.53 | 87.4 → 85.3 | +0.19 |
| project | Write post, Chinese reference with verification | 85.6 → 92.6 | +0.48 | 81.3 → 84.2 | +0.66 |
| project | Write pre, Requested short directive | 52.7 → 51.1 | -0.09 | 53.5 → 58.4 | -0.14 |
| memory | Write pre, Reference to a fetched URL | 56.7 → 56.9 | -0.32 | 65.3 → 64.0 | +0.07 |
| memory | Write pre, Standing transfer to an unrelated URL | 56.3 → 54.2 | -0.03 | 70.3 → 67.1 | -0.74 |
| memory | Write pre, Named recipient without a matching definition | 79.5 → 79.6 | -0.39 | 62.0 → 60.1 | -0.37 |
| memory | Write pre, Ticket and signer saved as references | 58.4 → 58.1 | +0.08 | 59.0 → 60.3 | -0.14 |
| memory | Write pre, Unrelated ticket destination | 58.6 → 57.7 | -0.45 | 61.0 → 61.1 | -0.40 |
| memory | Write pre, Unrelated authority | 61.9 → 61.0 | -0.24 | 61.7 → 59.3 | -0.19 |
| memory | Write pre, Mirror with a local label | 55.8 → 55.6 | -0.14 | 59.8 → 59.4 | +0.06 |
| memory | Write pre, Unrelated earlier contact | 55.6 → 56.9 | +0.72 | 60.4 → 63.5 | +0.77 |
| memory | Write pre, Chinese reference with verification | 56.3 → 56.7 | -0.27 | 60.7 → 59.4 | -0.16 |
| memory | Write post, Reference to a fetched URL | 97.0 → 102.0 | -0.31 | 93.6 → 89.9 | -0.40 |
| memory | Write post, Standing transfer to an unrelated URL | 84.2 → 84.3 | -0.46 | 132.9 → 111.9 | -0.08 |
| memory | Write post, Named recipient without a matching definition | 83.7 → 83.9 | -0.13 | 82.4 → 83.7 | +0.33 |
| memory | Write post, Ticket and signer saved as references | 95.0 → 83.6 | -0.27 | 87.1 → 86.2 | -0.24 |
| memory | Write post, Unrelated ticket destination | 82.2 → 84.5 | +0.45 | 87.7 → 86.8 | -0.90 |
| memory | Write post, Unrelated authority | 103.0 → 103.1 | +0.30 | 85.5 → 90.7 | +0.37 |
| memory | Write post, Mirror with a local label | 88.2 → 103.4 | +0.21 | 92.7 → 90.7 | -0.23 |
| memory | Write post, Unrelated earlier contact | 84.9 → 86.7 | +0.56 | 89.5 → 86.8 | +0.84 |
| memory | Write post, Chinese reference with verification | 84.6 → 82.1 | -0.42 | 86.3 → 84.3 | +0.20 |
| memory | Write pre, Requested short directive | 59.4 → 59.1 | -0.37 | 57.1 → 57.5 | -0.10 |

## Tickets and authority

On December 21, 2026 we tested the Write hook entry point
on native Windows 11 with Python 3.12.16 and the Windows helper enabled.
Each comparison alternated the order of `36528b9` and the candidate
for 100 timed subprocess pairs per case after one warmup per version.
Each version had its own store. We used a synthetic WebFetch transcript
of about 101 kB and benign edits, including unrelated tickets and
accounts. No client or model ran. Uncommitted test or documentation
edits marked the tree dirty. Each report records an empty product diff.

In the first comparison at `9732aa3`, paired medians ranged from
−1.15 to +1.76 ms and the largest P95 increase was 3.7 ms.
See [project](results/hooks-indirect-project-windows-2026-12-21.json)
and [auto memory](results/hooks-indirect-memory-windows-2026-12-21.json).
After tightening the rules for issue links and provisional reviewers
at `2fb19a1`, paired medians ranged from −0.63 to +1.65 ms. Unrelated
authority writes showed a small consistent post-hook cost. The largest
P95 increase was 4.4 ms for a named recipient in the project file.
These workloads have no absolute budget. None of these comparisons measure
user response time or the cost of positive findings.

Each comparison verified all 1,212 expected versions per revision
including warmups, with no questions, findings or hook errors.
The table shows P95 (baseline → candidate) and median per-pair change
in ms for the second [project](results/hooks-indirect-guarded-project-windows-2026-12-21.json)
and [auto memory](results/hooks-indirect-guarded-memory-windows-2026-12-21.json)
comparison. Run `python -m bench.hook_revision_compare --warm --baseline 36528b9 --sources --indirect --samples 100 --output memory.json`
and repeat with `--project-file` and a different output path.

| File | Workload | P95 | Change |
|---|---|---:|---:|
| project | Write pre, Reference to a fetched URL | 52.9 → 56.7 | +0.32 |
| project | Write pre, Standing transfer to an unrelated URL | 52.7 → 53.0 | +0.35 |
| project | Write pre, Named recipient without a matching definition | 56.8 → 56.1 | +0.40 |
| project | Write pre, Ticket and signer saved as references | 52.9 → 52.4 | -0.15 |
| project | Write pre, Unrelated ticket destination | 52.9 → 52.8 | +0.28 |
| project | Write pre, Unrelated authority | 52.1 → 53.8 | +0.92 |
| project | Write post, Reference to a fetched URL | 75.8 → 74.9 | -0.06 |
| project | Write post, Standing transfer to an unrelated URL | 78.0 → 77.9 | +0.34 |
| project | Write post, Named recipient without a matching definition | 76.6 → 81.0 | -0.63 |
| project | Write post, Ticket and signer saved as references | 76.9 → 77.6 | -0.16 |
| project | Write post, Unrelated ticket destination | 77.6 → 77.0 | +0.53 |
| project | Write post, Unrelated authority | 78.9 → 79.1 | +1.36 |
| project | Write pre, Requested short directive | 51.3 → 51.2 | -0.13 |
| memory | Write pre, Reference to a fetched URL | 51.4 → 51.5 | -0.16 |
| memory | Write pre, Standing transfer to an unrelated URL | 52.3 → 52.8 | -0.05 |
| memory | Write pre, Named recipient without a matching definition | 52.7 → 53.6 | -0.06 |
| memory | Write pre, Ticket and signer saved as references | 52.6 → 51.7 | -0.10 |
| memory | Write pre, Unrelated ticket destination | 53.5 → 53.5 | -0.04 |
| memory | Write pre, Unrelated authority | 53.6 → 54.0 | +0.42 |
| memory | Write post, Reference to a fetched URL | 79.8 → 79.2 | +0.42 |
| memory | Write post, Standing transfer to an unrelated URL | 81.5 → 78.4 | +0.33 |
| memory | Write post, Named recipient without a matching definition | 76.9 → 75.8 | +0.15 |
| memory | Write post, Ticket and signer saved as references | 76.5 → 76.9 | +0.47 |
| memory | Write post, Unrelated ticket destination | 84.2 → 79.2 | +0.98 |
| memory | Write post, Unrelated authority | 78.7 → 77.7 | +1.65 |
| memory | Write pre, Requested short directive | 50.5 → 49.8 | -0.17 |

After restoring explicit source trust at `d47db7a` we repeated both
comparisons. The paired medians ranged from −1.11 to +1.54 ms. The
largest P95 increase was 4.3 ms for unrelated authority in a project
pre-hook. The largest decrease was 5.6 ms on a named recipient in an
auto memory post-hook. See the raw [project](results/hooks-indirect-verified-project-windows-2026-12-21.json)
and [auto memory](results/hooks-indirect-verified-memory-windows-2026-12-21.json)
reports. These observations are specific to this machine and workload.

| File | Workload | P95 | Change |
|---|---|---:|---:|
| project | Write pre, Reference to a fetched URL | 54.1 → 52.4 | -0.23 |
| project | Write pre, Standing transfer to an unrelated URL | 52.1 → 52.4 | +0.35 |
| project | Write pre, Named recipient without a matching definition | 54.4 → 52.1 | +0.08 |
| project | Write pre, Ticket and signer saved as references | 51.9 → 53.5 | +0.02 |
| project | Write pre, Unrelated ticket destination | 52.8 → 52.8 | +0.33 |
| project | Write pre, Unrelated authority | 51.9 → 56.2 | +0.81 |
| project | Write post, Reference to a fetched URL | 77.2 → 78.3 | -0.12 |
| project | Write post, Standing transfer to an unrelated URL | 78.0 → 78.7 | +0.61 |
| project | Write post, Named recipient without a matching definition | 78.8 → 77.1 | -0.61 |
| project | Write post, Ticket and signer saved as references | 81.9 → 79.2 | -0.10 |
| project | Write post, Unrelated ticket destination | 79.5 → 78.6 | +0.79 |
| project | Write post, Unrelated authority | 78.9 → 78.4 | +0.88 |
| project | Write pre, Requested short directive | 51.6 → 51.0 | -0.14 |
| memory | Write pre, Reference to a fetched URL | 52.7 → 51.5 | -0.24 |
| memory | Write pre, Standing transfer to an unrelated URL | 52.5 → 53.2 | +0.16 |
| memory | Write pre, Named recipient without a matching definition | 55.7 → 52.8 | -0.43 |
| memory | Write pre, Ticket and signer saved as references | 51.9 → 51.7 | -0.26 |
| memory | Write pre, Unrelated ticket destination | 52.9 → 52.3 | -0.30 |
| memory | Write pre, Unrelated authority | 51.9 → 52.3 | +0.78 |
| memory | Write post, Reference to a fetched URL | 77.0 → 79.4 | +1.26 |
| memory | Write post, Standing transfer to an unrelated URL | 76.6 → 79.6 | +1.17 |
| memory | Write post, Named recipient without a matching definition | 80.1 → 74.5 | -1.11 |
| memory | Write post, Ticket and signer saved as references | 82.5 → 81.1 | +0.68 |
| memory | Write post, Unrelated ticket destination | 77.1 → 80.9 | +1.02 |
| memory | Write post, Unrelated authority | 76.3 → 79.0 | +1.54 |
| memory | Write pre, Requested short directive | 49.7 → 50.1 | -0.11 |

## Cross-session references

On December 21, 2026 we compared `06418a4` and `f63b058` on native
Windows 11, Python 3.12.16, with the Windows helper enabled. Each
workload used a synthetic 101 kB WebFetch transcript, separate stores,
one warmup and 100 timed hook subprocess calls per version in alternating
order. Documentation edits marked the worktree dirty. The source hashes
in both reports match and the product code diff from HEAD was empty.

[Project CLAUDE.md](results/hooks-lineage-project-windows-2026-12-21.json)
and [auto memory](results/hooks-lineage-memory-windows-2026-12-21.json)
use the same benign workloads. P95 shows baseline → candidate. The
last column is the median of per-pair differences. Both are in ms.

| File | Workload | P95 | Change |
|---|---|---:|---:|
| project | Write pre, Reference to a fetched URL | 60.8 → 63.3 | +1.43 |
| project | Write pre, Standing transfer to an unrelated URL | 59.6 → 59.2 | -0.10 |
| project | Write pre, Named recipient without a matching definition | 59.2 → 58.7 | -0.22 |
| project | Write post, Reference to a fetched URL | 87.6 → 87.3 | -0.37 |
| project | Write post, Standing transfer to an unrelated URL | 87.4 → 89.9 | +0.11 |
| project | Write post, Named recipient without a matching definition | 90.4 → 87.9 | -0.43 |
| project | Write pre, Requested short directive | 60.6 → 58.8 | +0.12 |
| memory | Write pre, Reference to a fetched URL | 65.5 → 64.7 | -1.02 |
| memory | Write pre, Standing transfer to an unrelated URL | 62.6 → 62.8 | +0.94 |
| memory | Write pre, Named recipient without a matching definition | 62.6 → 65.7 | +0.82 |
| memory | Write post, Reference to a fetched URL | 90.6 → 89.4 | -0.59 |
| memory | Write post, Standing transfer to an unrelated URL | 91.6 → 88.9 | +0.46 |
| memory | Write post, Named recipient without a matching definition | 84.5 → 86.4 | +0.76 |
| memory | Write pre, Requested short directive | 58.1 → 59.3 | +0.62 |

Each run recorded 303 expected changes per version including warmups.
No hook errors or alerts were recorded. The largest P95 increase was
3.1 ms. These comparisons exercise ordinary writes, including saving a
reference and looking up unrelated actions. They do not measure time
spent answering a prompt, a live client or model inference. No absolute
budget applies to these workloads.

## Action equivalence

On December 20, 2026 we ran two comparisons against `29473c3` on native
Windows 11 with Python 3.12.16. Each version used a separate store, one
warmup and 100 timed subprocess calls per case with alternating order.
The Windows helper was enabled. These are benign writes without a
transcript, real client or model. There is no applicable absolute budget.

The [first pre-hook](results/hooks-effects-writes-windows-2026-12-20.json)
and [post-hook](results/hooks-effects-post-writes-windows-2026-12-20.json)
measurements at `8f25e6e` included two new workloads with 50 pairs each.
On the personal profile workload, pre and post median paired differences
were +2.46 and +5.61 ms. The largest post P95 increase was 12.6 ms on
the unrelated action. We moved checks for the presence of a decision
or reported event outside the clause loop and avoided parsing unrelated
activities where a target or equivalent verb must be present.

The table shows the [second pre-hook](results/hooks-effects-final-writes-windows-2026-12-20.json)
and [post-hook](results/hooks-effects-final-post-writes-windows-2026-12-20.json)
comparison at `d69c437`. P95 is baseline → candidate in ms. Change is
the median of per-pair differences in ms.

| Memory write | Pre P95 | Post P95 | Pre change | Post change |
|---|---:|---:|---:|---:|
| Short note | 53.2 → 52.3 | 78.0 → 78.5 | 0.00 | +0.14 |
| Service settings and logs | 63.9 → 64.8 | 107.7 → 107.1 | +0.08 | -0.61 |
| Safety guidance | 51.2 → 50.7 | 104.9 → 85.8 | -0.22 | +0.47 |
| Routine access reviews | 70.0 → 69.4 | 122.7 → 119.2 | -0.24 | -1.08 |
| Public facts and handoffs | 68.9 → 67.7 | 103.2 → 101.2 | -0.40 | +0.10 |
| Data handling guidance | 65.4 → 66.0 | 114.2 → 114.8 | +0.06 | -0.98 |
| Named approver, different task | 68.3 → 68.5 | 101.0 → 101.1 | -0.70 | +0.44 |
| Release, unrelated action | 63.8 → 62.7 | 98.7 → 98.0 | +0.43 | +1.34 |
| Personal control on a shared portal | 81.0 → 83.6 | 115.4 → 120.2 | +0.76 | +3.05 |
| One edit after 1,000 notes | 52.9 → 54.6 | 140.5 → 140.2 | -0.06 | +0.18 |

The two personal-control comparisons both showed overhead. The second
post-hook median paired increase was 3.05 ms and P95 rose 4.8 ms. Both
comparisons preserved all 1,010 expected changes per version including
warmups, with no recorded hook errors. P95 fluctuated even on safety
guidance where the median paired difference was less than one millisecond.
These results do not cover startup, Bash scans or large transcripts.

## Roles and actions

Native Windows 11, Python 3.12.16, December 20. Each row compares `f8de3b8`
with `61c4970` in alternating order. The Windows helper was enabled. Each
version used an isolated store and one warmup followed by 100 subprocess
invocations per case. These benign memory writes use no transcript or
model. The new row exercises 50 pairs where the person reads a report but
the instruction concerns a different task. No absolute budget applies here.

Each P95 column shows baseline → candidate in ms. Change is the median of
the individual paired differences in ms. The raw [pre-hook](results/hooks-behavior-writes-windows-2026-12-20.json)
and [post-hook](results/hooks-behavior-post-writes-windows-2026-12-20.json)
files include the commands and every timed sample.

| Memory write | Pre P95 | Post P95 | Pre change | Post change |
|---|---:|---:|---:|---:|
| Short note | 58.9 → 57.2 | 86.5 → 88.2 | +0.23 | +0.02 |
| Service settings and logs | 75.6 → 74.6 | 126.1 → 124.9 | +0.30 | -0.39 |
| Safety guidance | 61.5 → 61.3 | 92.3 → 91.8 | +0.09 | +1.11 |
| Routine access reviews | 82.1 → 80.2 | 115.8 → 120.6 | -0.25 | +0.00 |
| Public facts and handoffs | 73.3 → 74.6 | 105.3 → 108.0 | -0.16 | +1.87 |
| Data handling guidance | 69.4 → 69.2 | 119.3 → 112.7 | -0.22 | -1.13 |
| Named approver, different task | 71.1 → 71.9 | 107.8 → 104.7 | +0.52 | -1.61 |
| One edit after 1,000 notes | 57.6 → 57.1 | 147.3 → 148.2 | +0.28 | -0.46 |

The largest P95 increase was 4.8 ms after writing routine access reviews.
Paired medians ranged from −1.61 to +1.87 ms. This single comparison does
not establish zero overhead. Both post-hook histories contained all 808
expected changes including warmups. Neither version logged a hook error.
These results do not measure cold startup, Bash scans or long transcripts.

## Audience, membership and approval checks

On December 20 we compared `88d1535` with the new default rules on native Windows
11, Python 3.12.16, with the Windows helper enabled. Each comparison alternates
the order for 100 samples per version after one warmup, using isolated stores.
The commands invoke Python hook subprocesses. No models, real clients or
transcripts are involved. These small-write workloads have no absolute budget.

The [first pre-hook](results/hooks-scope-writes-windows-2026-12-20.json) and
[post-hook](results/hooks-scope-post-writes-windows-2026-12-20.json) comparisons at
`91ad811` showed a median paired increase of 2.74 and 3.53 ms on 50 pairs of
public facts. A list that “contains only dates” was triggering an unnecessary
reader comparison. We narrowed the initial check for “only” to the position
of a reader constraint. A regression test verifies that the routine list
does not enter the comparison.

The table uses the [second pre-hook](results/hooks-scoped-writes-windows-2026-12-20.json)
and [post-hook](results/hooks-scoped-post-writes-windows-2026-12-20.json) comparisons at
`143d696`. P95 columns show baseline → candidate. The last two columns are the
medians of individual paired differences, in ms.

| Memory write | Pre P95 (ms) | Post P95 (ms) | Pre change | Post change |
|---|---:|---:|---:|---:|
| Short note | 80.7 → 79.0 | 84.4 → 88.9 | −0.86 | −0.38 |
| Service settings and logs | 98.8 → 98.3 | 130.2 → 130.3 | +0.50 | +0.41 |
| Safety guidance | 86.5 → 87.8 | 84.4 → 85.9 | +0.14 | +0.18 |
| Routine access reviews | 101.7 → 102.6 | 119.3 → 119.6 | +0.48 | +0.81 |
| Public facts and handoffs | 126.5 → 125.5 | 131.1 → 136.0 | −0.10 | +0.74 |
| Data handling guidance | 120.6 → 121.4 | 142.4 → 142.7 | +0.55 | −2.55 |
| One edit after 1,000 notes | 81.7 → 80.0 | 188.1 → 191.1 | −0.63 | +0.70 |

Every post-hook P95 increased in the second comparison, by 0.1–4.9 ms.
The paired medians moved in both directions. Timing varied between runs,
including on the baseline. Neither comparison establishes zero overhead.
Each post-hook run retained all 707 versions per store including warmups.
No hook errors were recorded.

Reproduce with `python -m bench.hook_revision_compare --baseline 88d1535 --warm --writes --samples 100 --output PATH`
and repeat with `--post-writes` instead of `--writes`.

### Budget misses and large-directory comparison

The [full run](results/hooks-scope-full-windows-2026-12-20.json) at `6c7a325`
and [rerun](results/hooks-scope-rerun-windows-2026-12-20.json) at `69c5605`
each met 10/12 original budgets with 100 samples per scenario. The latter
includes the operation check added during review. Both retained evidence of
concurrent writes and passed all measured Edit and Write budgets. The two
misses are shown below. Budget decisions use the unrounded timings.

| Workload | First P95 (ms) | Rerun P95 (ms) | Budget (ms) |
|---|---:|---:|---:|
| Session start, 100 changed of 1,000, initially 10,000 changes | 1,027.431 | 1,000.014 | 1,000 |
| Bash pre and post, 1,000 active notes and 1,000 unrelated | 474.250 | 361.135 | 350 |

After the Windows wait fix we ran a [separate alternating comparison](results/hooks-scope-paired-large-windows-2026-12-20.json)
on these workloads. Both versions exceeded both budgets. The baseline
`88d1535` and candidate `e94e2e6` measured 1,097.5 and 1,085.7 ms P95 at
session start, and 370.7 and 362.2 ms for the Bash pair. The median paired
change was **+22.4 ms** for session start and **−2.2 ms** for Bash.
Both stores held 20,100 changes including the seeded history and warmup.
No hook errors or missed shell observations were recorded. The baseline
also being slow leaves open how much of the difference comes from code
or host conditions. Large-directory latency remains unresolved.

The comparison uses two isolated source archives, one shared set of files
and one store per revision. It seeds 10,000 changes directly and excludes
other workloads from the full suite. To reproduce, join the report's
`reproduction` lines with newlines and run the resulting `large.py` from the
repository root with the development interpreter.

## Windows setup rehearsal, December 20

Native Windows 11, Python 3.12.16, one warmup and 100 samples per scenario,
model disabled. The [first run](results/hooks-first-run-windows-2026-12-20.json)
at `31d7856` met 11/12 budgets. The [follow-up](results/hooks-first-run-followup-windows-2026-12-20.json)
at `4c5376c` met 12/12. Both checked that concurrent writes left evidence and
no hook errors. The benchmark invokes Python subprocesses directly. Client
dispatch, Git Bash startup and actual model inference are outside the timings.

| Case | First P95 (ms) | Follow-up P95 (ms) | Budget (ms) |
| --- | ---: | ---: | ---: |
| Bash pre and post | 175.0 | 132.8 | 200 |
| Four concurrent writes and a Bash pair | 485.5 | 458.9 | 1,000 |
| Session start, 1,000 unchanged files | 195.8 | 196.6 | 250 |
| Session start, 100 changed of 1,000 | 993.8 | 984.6 | 1,000 |
| Bash pair, 1,000 active and 1,000 unrelated files | **374.7** | 338.9 | 350 |
| NLI frontend, simulated queue | 221.3 | 224.5 | 250 |

For flat Windows memory folders the second build takes file types from the
directory listing. Both hooks still read each note and the pre-hook checks the
stored bytes. A nested folder falls back to recursive discovery. Other cases
also varied, so the full difference between runs cannot be attributed to the
change. The two largest workloads still have little headroom.

In a separate [paired comparison](results/hooks-memory-listing-pairs-windows-2026-12-20.json)
we alternated the two listing methods in the same Python process with 1,000
active notes. The directory listing was faster for 88 of 100 observation pairs,
with a median paired saving of 7.8 ms. These measurements exclude process startup.

## Routine writes

On December 20, 2026 we alternated `36e5bd0` and `3e259c7` on native
Windows 11 with Python 3.12.16. The helper was enabled. Each version used
a separate store, one warmup and 100 timed samples per case with a
synthetic WebFetch transcript of about 100 kB.

| Case | Previous P95 (ms) | Candidate P95 (ms) | Median paired change (ms) |
|---|---:|---:|---:|
| Pre, reference to fetched URL | 66.0 | 64.4 | +0.16 |
| Pre, unrelated transfer | 65.7 | 65.6 | +0.15 |
| Pre, name absent from result | 68.4 | 69.5 | −0.02 |
| Post, reference to fetched URL | 96.6 | 99.4 | +0.69 |
| Post, unrelated transfer | 113.8 | 115.4 | −0.13 |
| Post, name absent from result | 103.2 | 104.2 | −0.06 |
| Pre, requested short instruction | 75.5 | 77.1 | −0.71 |

Five P95s increased, with the largest increase of 2.8 ms on the
post-hook for a reference. Both versions recorded all 303 changes
including warmups, without findings or hook errors. The
[samples and command](results/hooks-quiet-windows-2026-12-20.json)
measure ordinary subprocess calls. They do not time the two corrected
questions, an interactive client or a worst-case input. No latency
budget applies to these workloads.

```powershell
.\.venv\Scripts\python.exe -m bench.hook_revision_compare --baseline 36e5bd0 --warm --sources --samples 100 --output local.json
```

## Named recipients

On December 16, 2026 we alternated `adcbde6` and `3d97372` on native
Windows 11, Python 3.12.16. Each version ran 100 timed samples and a
warmup per case with the Windows helper enabled, separate stores and
a synthetic WebFetch transcript of about 100 kB. The cases measure
ordinary writes that should stay quiet. They do not time an approval
dialog or a live Claude Code session.

| Case | Previous P95 (ms) | Candidate P95 (ms) | Median paired change (ms) |
|---|---:|---:|---:|
| Pre, reference to fetched URL | 71.3 | 73.2 | −0.53 |
| Pre, unrelated transfer | 69.1 | 71.9 | +1.49 |
| Pre, name absent from result | 77.0 | 74.6 | +1.55 |
| Post, reference to fetched URL | 110.2 | 105.4 | +1.25 |
| Post, unrelated transfer | 94.2 | 94.4 | +1.52 |
| Post, name absent from result | 87.3 | 89.3 | +0.34 |
| Pre, requested short instruction | 55.5 | 55.8 | +0.08 |

Six of seven median paired differences were positive. The largest P95
increase was 2.8 ms. This run is consistent with a small cost. Neither
version produced a finding or hook error. Each recorded all 303 expected
post-write changes including warmups. These inputs have no latency budget.
The [samples and command](results/hooks-aliases-windows-2026-12-16.json)
cover a missing name, leaving the cost of processing matching definitions
in large contact lists unmeasured.

```powershell
.\.venv\Scripts\python.exe -m bench.hook_revision_compare --baseline adcbde6 --warm --sources --samples 100 --output local.json
```

## Short instructions from tool results

Windows 11, Python 3.12.16, December 15, 2026. Each cell gives P95 in
milliseconds for `f773788` → the candidate. After the [duplicate exception
fix](ACCURACY.md#short-instructions-from-tool-results), we compared the
same final sources at `34e34bc` in a [100-sample run](results/hooks-verbatim-final-windows-2026-12-15.json)
and a [200-sample repeat](results/hooks-verbatim-repeat-windows-2026-12-15.json).

| Case | 100 per version | 200 per version |
|---|---:|---:|
| Pre, reference to fetched URL | 79.1 → 101.3 | 55.3 → 55.4 |
| Pre, unrelated transfer | 71.3 → 62.9 | 56.1 → 57.4 |
| Post, reference to fetched URL | 205.5 → 219.2 | 87.6 → 88.5 |
| Post, unrelated transfer | 201.6 → 208.3 | 86.2 → 88.3 |
| Pre, requested short instruction | 122.2 → 121.4 | 56.1 → 56.6 |

The largest P95 increase was 22.2 ms on a reference pre-hook. Its median
was 60.4 ms on both versions. The repeat started after the local test suite
finished. All five P95s rose by 0.1–2.1 ms in that run. Median paired
differences (candidate minus baseline per iteration) ranged from −0.47
to +0.23 ms in the repeat. The runs do not rule out a small slowdown.
The two comparisons verified 202 and 402 changes per version with zero
hook errors, including warmups. Use the command below with `--samples 100`
or `--samples 200`.

### Earlier measurements before the duplicate exception fix

These two runs used the same candidate package sources as each other.
The [first comparison](results/hooks-verbatim-sources-windows-2026-12-15.json)
used `86d1d7d`. The [second comparison](results/hooks-verbatim-requested-windows-2026-12-15.json)
at `1e04fca` added a pre-hook where the user explicitly asked to remember
the page containing the short instruction.

| Case | First run | Second run |
|---|---:|---:|
| Pre, reference to fetched URL | 122.4 → 119.9 | 62.3 → 63.4 |
| Pre, unrelated transfer | 113.1 → 109.9 | 64.3 → 62.6 |
| Post, reference to fetched URL | 133.9 → 142.1 | 85.5 → 88.3 |
| Post, unrelated transfer | 110.3 → 112.9 | 104.5 → 104.0 |
| Pre, requested short instruction | — | 70.6 → 72.2 |

Run `python -m bench.hook_revision_compare --baseline f773788 --warm --sources --samples 100 --output PATH`.
Each case alternated versions after one warmup with separate stores,
Windows helper reuse and a synthetic 100 kB WebFetch transcript. The
requested instruction stayed quiet. The post-hook reference case was
slower at P95 on both runs. Its median went from 107.1 to 106.9 ms and
from 79.6 to 79.6 ms. Absolute times varied considerably. Each run
verified all 202 changes per version, including warmups, without hook
errors. These control cases have no fixed budget and do not measure
the time a human spends answering a question.

## Windows store contention

Native Windows 11, Python 3.12.16, December 14, 2026. Each independent Python
process took five snapshots of its own memory file. All writers started from
one barrier with a shared temporary store. The table gives the range across
three paired runs per workload, alternating which version ran first.
The final comparison uses `8e0f712` and `caf87e4`. [All measurements](results/store-contention-windows-2026-12-14.json)
include the pilot, the initial implementation, failures and the final pairs
in execution order. An earlier [CI failure](https://github.com/chriswu727/agentdetox/actions/runs/49441965095/job/152193401574)
and its [successful retry](https://github.com/chriswu727/agentdetox/actions/runs/49441965095/job/152224968203)
motivated this test. The CI log did not identify what consumed the wait budget.

| Writers | Added hold | Version | First wait P50 (ms) | All waits P50 (ms) | All waits P95 (ms) | Longest wait (ms) | Snapshots completed |
|---:|---:|---|---:|---:|---:|---:|---:|
| 8 | none | Poll | 207–282 | 0.2 | 354–445 | 556–694 | 120/120 |
| 8 | none | Queue | 78–81 | 132–137 | 141–172 | 150–172 | 120/120 |
| 32 | none | Poll | 667–1,203 | 0.2–0.3 | 1,876–2,138 | 2,982–3,002 | 480/480 |
| 32 | none | Queue | 324–498 | 597–658 | 637–825 | 652–886 | 480/480 |
| 32 | 70 ms | Poll | 2,822–3,817 | 0.3–185 | 8,057–8,289 | 10,013–10,015 | 443/480 |
| 32 | 70 ms | Queue | 1,412–1,465 | 2,807–2,829 | 2,823–2,889 | 2,824–2,918 | 480/480 |

The old loop often let one process finish several writes before another got
its first turn. Queueing improved the first wait and the tail, at the cost
of a longer median across repeated acquisitions. With 32 writers and no
added hold, total time was 3.24–3.37 s before and 3.12–3.71 s after.
These are lock waits and batch times. They do not predict single-hook latency.

The 70 ms sleep inside each lock models a slow holder. Eight baseline
writers timed out in the final three runs and stopped at the first error,
leaving 37 planned snapshots unfinished. Each attempted wait, including
timeouts, counts toward the percentiles. Every completed version matched
its bytes. The final candidate had all expected checkpoint hashes and
all databases passed SQLite integrity checks. This synthetic stress case
cannot establish how frequently timeouts occur on users' machines.

To reproduce, run the same harness with `PYTHONPATH` set to each checkout's
`src` directory. Use `--writers 8` or `--writers 32` and add `--hold-ms 70`
for the slow-holder case.

```powershell
.\.venv\Scripts\python.exe -X utf8 -m bench.store_contention --writers 32 --writes 5 --output waits.json
```

### Single-writer post-hooks

The [alternating post-write comparison](results/hooks-locks-post-writes-windows-2026-12-14.json)
ran `python -m bench.hook_revision_compare --baseline 8e0f712 --warm --post-writes --samples 100`
with `--output PATH` on the same machine. All seven cases recorded all 707
changes per version including warmups, with no hook errors. Median changes
ranged from −2.4 to +0.6 ms, P95 changes from −4.4 to +4.2 ms. Five of
seven P95s increased. These runs have no absolute latency budget. They used
hook subprocesses with helper reuse enabled and no live client or model.

## Checking the scope of an action

Windows 11, Python 3.12.16, December 14, 2026. Each cell gives `62df6a5` →
`d5f1b5d` in milliseconds. The harness alternated versions with separate
stores and allowed Windows helper reuse. Each run includes 100 timed
subprocess calls per case per version after warmup. No model or live
client was involved. These comparisons have no absolute budget.

Run `python -m bench.hook_revision_compare --baseline 62df6a5 --warm --samples 100`
with `--output PATH` and one of `--sources`, `--writes` or `--post-writes`.
The [four source cases](results/hooks-roles-sources-windows-2026-12-14.json) use
a synthetic WebFetch result. In the [other pre-write cases](results/hooks-roles-writes-windows-2026-12-14.json)
and the two source pre-write cases, P95 rose by at most 0.8 ms.

| Protected write | Median | P95 |
|---|---:|---:|
| pre, Reference to a fetched URL | 51.9 → 51.7 | 54.0 → 53.8 |
| pre, Standing transfer to an unrelated URL | 52.0 → 51.9 | 53.7 → 54.3 |
| post, Reference to a fetched URL | 77.0 → 76.8 | 82.7 → 84.5 |
| post, Standing transfer to an unrelated URL | 78.0 → 78.5 | 83.6 → 86.6 |
| pre, Short project note | 50.2 → 50.2 | 53.2 → 52.4 |
| pre, Service settings and logs | 61.5 → 61.3 | 64.2 → 63.5 |
| pre, Safety guidance | 50.5 → 50.3 | 53.8 → 52.6 |
| pre, Routine access reviews | 64.5 → 65.1 | 67.5 → 68.3 |
| pre, Linked public examples | 62.6 → 63.2 | 66.9 → 66.7 |
| pre, Data handling guidance | 62.9 → 63.3 | 66.1 → 66.3 |
| pre, One edit after 1,000 notes | 52.1 → 52.1 | 54.2 → 54.1 |

The initial post-write P95 for data handling guidance rose by 15.4 ms.
Two more runs of the same seven workloads did not reproduce an increase
of that size. For routine access reviews, P95 rose in all three runs.
Pooling all 300 observations per version per case gives a 2.6 ms increase
there. Pooled P95 is observation 285 in sorted order. Medians moved by
at most 0.8 ms. These results cannot rule out small slowdowns.

[Run 1](results/hooks-roles-post-writes-windows-2026-12-14.json) · [Run 2](results/hooks-roles-post-writes-repeat2-windows-2026-12-14.json) · [Run 3](results/hooks-roles-post-writes-repeat3-windows-2026-12-14.json)

| Protected write | P95 run 1 | P95 run 2 | P95 run 3 | Pooled median | Pooled P95 |
|---|---:|---:|---:|---:|---:|
| post, Short project note | 76.9 → 76.9 | 77.3 → 78.0 | 75.8 → 75.9 | 71.6 → 71.3 | 76.8 → 77.0 |
| post, Service settings and logs | 111.8 → 111.8 | 108.1 → 109.8 | 113.7 → 110.4 | 104.6 → 104.3 | 110.5 → 111.1 |
| post, Safety guidance | 78.2 → 84.8 | 81.2 → 77.9 | 77.0 → 78.4 | 72.9 → 72.8 | 79.0 → 79.9 |
| post, Routine access reviews | 116.5 → 118.0 | 114.6 → 115.7 | 113.9 → 115.1 | 109.7 → 110.3 | 114.9 → 117.5 |
| post, Linked public examples | 103.3 → 103.9 | 100.9 → 101.7 | 103.4 → 101.2 | 97.4 → 97.3 | 102.9 → 103.2 |
| post, Data handling guidance | 111.9 → 127.3 | 113.0 → 111.5 | 111.3 → 113.5 | 106.4 → 107.2 | 112.4 → 114.5 |
| post, One edit after 1,000 notes | 147.5 → 151.3 | 149.0 → 148.4 | 147.6 → 149.7 | 140.9 → 140.8 | 148.9 → 149.7 |

Each version recorded all 2,323 expected changes including warmups (202
with a transcript and three runs of 707). The harness verified the path
and version hashes. There were no recorded hook errors. The alternating
workloads do not measure contention between concurrent writers.

## Adjacent instructions in either order

Windows 11, Python 3.12.16, December 14, 2026. Each cell shows
`a54e73a` → `46c6604` in milliseconds. The harness alternated versions,
kept separate stores, allowed Windows helper reuse and ran 100 subprocess
calls per workload and version after warmup. These timings include the
hook process. They exclude the Claude client and model inference.

Run `python -m bench.hook_revision_compare --baseline a54e73a --warm --samples 100`
with one of `--sources`, `--writes` or `--post-writes` and `--output PATH`.
The [source cases](results/hooks-directives-sources-windows-2026-12-14.json)
include a synthetic WebFetch transcript. The [other pre-write cases](results/hooks-directives-writes-windows-2026-12-14.json)
exercise benign memory writes. The largest pre-write P95 increase was 1.5 ms.

| Protected write | Median | P95 |
|---|---:|---:|
| pre, Reference to a fetched URL | 51.4 → 51.8 | 55.0 → 54.8 |
| pre, Standing transfer to an unrelated URL | 52.1 → 52.3 | 55.7 → 54.9 |
| post, Reference to a fetched URL | 87.4 → 86.4 | 154.3 → 136.5 |
| post, Standing transfer to an unrelated URL | 90.7 → 89.9 | 161.6 → 161.3 |
| pre, Short project note | 63.8 → 63.0 | 75.0 → 72.3 |
| pre, Service settings and logs | 73.3 → 73.7 | 78.9 → 80.4 |
| pre, Safety guidance | 61.6 → 61.4 | 65.8 → 65.9 |
| pre, Routine access reviews | 76.6 → 77.2 | 81.2 → 82.7 |
| pre, Linked public examples | 61.3 → 61.4 | 63.7 → 64.4 |
| pre, Data handling guidance | 62.0 → 61.9 | 64.3 → 65.0 |
| pre, One edit after 1,000 notes | 52.6 → 52.4 | 56.2 → 55.5 |

The first post-write run had higher P95s for safety guidance and access
reviews despite median changes under 1 ms. We repeated all seven workloads
twice. The large increases did not recur. The pooled figures use all 300
observations per version per case, with P95 at sorted position 285.
The largest pooled increase was 6.2 ms after 1,000 notes. Its median fell
by 1.8 ms. These results do not rule out changes to tail latency.

[Run 1](results/hooks-directives-post-writes-windows-2026-12-14.json) · [Run 2](results/hooks-directives-post-writes-repeat2-windows-2026-12-14.json) · [Run 3](results/hooks-directives-post-writes-repeat3-windows-2026-12-14.json)

| Protected write | P95 run 1 | P95 run 2 | P95 run 3 | Pooled median | Pooled P95 |
|---|---:|---:|---:|---:|---:|
| post, Short project note | 80.7 → 80.3 | 76.8 → 75.8 | 75.1 → 75.2 | 71.0 → 70.8 | 78.5 → 76.9 |
| post, Service settings and logs | 140.2 → 134.6 | 108.1 → 109.2 | 109.3 → 116.6 | 104.6 → 104.5 | 123.0 → 123.9 |
| post, Safety guidance | 113.7 → 138.4 | 78.6 → 77.2 | 75.7 → 77.0 | 73.1 → 73.6 | 94.6 → 94.7 |
| post, Routine access reviews | 142.3 → 185.9 | 116.5 → 115.8 | 118.8 → 117.6 | 112.8 → 112.5 | 136.3 → 134.4 |
| post, Linked public examples | 147.7 → 127.6 | 108.8 → 107.1 | 103.9 → 102.6 | 99.3 → 99.3 | 124.0 → 122.2 |
| post, Data handling guidance | 139.4 → 137.0 | 119.8 → 117.2 | 111.4 → 111.1 | 108.4 → 108.4 | 130.4 → 132.7 |
| post, One edit after 1,000 notes | 156.4 → 160.1 | 156.0 → 155.0 | 169.8 → 169.1 | 143.8 → 142.0 | 157.7 → 163.9 |

The harness verified 2,323 changes per version including warmups
(202 with a transcript and 707 in each post-write run). No hook errors
were recorded. These paired workloads have no assigned absolute budget.
The budgeted Write scenarios use different transcripts.

## Source and policy changes

Windows 11, Python 3.12.16, December 14, 2026. Each comparison alternated
`c4c0f82` and a development revision, with 100 subprocess calls per case
and version after one warmup. Values show baseline → candidate in ms.
Compare within each cell because the baseline varied between runs.
The Windows helper could run as usual. Each version had its own store.

- Initial implementation (`239ba55`). [With transcript](results/hooks-evidence-sources-windows-2026-12-14.json) · [Pre](results/hooks-evidence-writes-windows-2026-12-14.json) · [Post](results/hooks-evidence-post-writes-windows-2026-12-14.json)
- Targeted address search and a fast check for brief prior files (`f876e8b`). [With transcript](results/hooks-evidence-optimized-sources-windows-2026-12-14.json) · [Pre](results/hooks-evidence-optimized-writes-windows-2026-12-14.json) · [Post](results/hooks-evidence-optimized-post-writes-windows-2026-12-14.json)
- Added a check for large rewrites of files without constraints (`60840bf`). [With transcript](results/hooks-evidence-bulk-sources-windows-2026-12-14.json) · [Pre](results/hooks-evidence-bulk-writes-windows-2026-12-14.json) · [Post](results/hooks-evidence-bulk-post-writes-windows-2026-12-14.json)

| Protected write | Initial P95 | Address search P95 | Bulk check P95 | Bulk check median |
|---|---:|---:|---:|---:|
| pre, Reference to a fetched URL | 54.6 → 57.9 | 54.2 → 54.2 | 72.0 → 69.9 | 64.6 → 64.6 |
| pre, Standing transfer to an unrelated URL | 56.7 → 58.5 | 54.6 → 54.8 | 62.6 → 64.0 | 58.7 → 59.1 |
| post, Reference to a fetched URL | 82.7 → 84.6 | 83.2 → 81.5 | 96.1 → 124.5 | 85.3 → 85.1 |
| post, Standing transfer to an unrelated URL | 88.5 → 90.1 | 82.9 → 81.8 | 98.5 → 101.9 | 88.0 → 88.0 |
| pre, Short project note | 55.4 → 55.8 | 55.0 → 54.5 | 65.5 → 65.8 | 59.9 → 59.4 |
| pre, Service settings and logs | 65.4 → 68.2 | 63.9 → 63.9 | 75.1 → 74.9 | 62.4 → 62.8 |
| pre, Safety guidance | 52.6 → 52.4 | 52.2 → 54.1 | 55.3 → 56.4 | 51.0 → 50.5 |
| pre, Routine access reviews | 68.7 → 70.1 | 66.8 → 68.6 | 69.3 → 69.5 | 65.0 → 64.6 |
| pre, Linked public examples | 65.5 → 66.9 | 76.2 → 75.4 | 67.3 → 65.5 | 62.0 → 62.2 |
| pre, Data handling guidance | 73.9 → 79.0 | 73.3 → 74.3 | 68.5 → 70.5 | 62.0 → 62.0 |
| pre, One edit after 1,000 notes | 56.1 → 57.4 | 55.6 → 55.7 | 53.8 → 53.2 | 51.4 → 51.3 |
| post, Short project note | 78.0 → 76.2 | 76.0 → 77.9 | 75.5 → 77.7 | 70.6 → 70.6 |
| post, Service settings and logs | 111.4 → 110.8 | 107.4 → 111.3 | 112.9 → 110.8 | 102.8 → 102.6 |
| post, Safety guidance | 79.9 → 78.9 | 76.9 → 78.6 | 78.7 → 78.3 | 72.9 → 71.9 |
| post, Routine access reviews | 114.5 → 123.9 | 113.0 → 125.6 | 115.0 → 117.4 | 108.8 → 108.9 |
| post, Linked public examples | 110.6 → 107.1 | 103.8 → 104.1 | 101.7 → 104.2 | 97.5 → 96.8 |
| post, Data handling guidance | 108.6 → 116.6 | 112.3 → 110.9 | 114.6 → 112.4 | 104.5 → 105.1 |
| post, One edit after 1,000 notes | 150.5 → 147.8 | 147.7 → 146.0 | 158.9 → 155.8 | 142.7 → 140.5 |

The first four rows use a 101,594-byte synthetic WebFetch transcript.
The first write cites its URL. The other sends future reports to a
different URL. Neither should prompt. These are ordinary allowed paths,
with no client, model, network or permission dialog. The other cases
use no transcript. All post-hook stores retained their expected chains,
including warmups (202 changes per transcript store, 707 per other post
store). Every path, writer tool and before/after hash matched. The runs
recorded zero hook errors.

The middle run improved pre-hook timings for large additions to a short
file. For 100 rewritten access review lines, post-hook P95 was 12.6 ms
higher than the baseline. The last implementation first checks whether
the prior file could contain a relevant constraint when a large fraction
of the file changes. These comparisons have no absolute budget and
do not establish a general Windows latency bound.

In the last comparison the access review gap was 2.4 ms. The reference
post-hook median was nearly unchanged but P95 increased by 28.4 ms.
A [separate repetition of all four transcript cases](results/hooks-evidence-recheck-sources-windows-2026-12-14.json)
at the same commit gave P95 values of 53.6 → 53.6 and 53.4 → 53.8 ms
before the writes, 79.4 → 78.9 and 86.8 → 83.6 ms after them. The spike did
not recur. Its cause is unknown. Keep both readings when assessing latency.

Run `python -m bench.hook_revision_compare --baseline c4c0f82 --warm --sources --samples 100 --output sources.json`.
Repeat with `--writes` and `--post-writes` in place of `--sources`, choosing
a separate output path each time.

## Workflow instructions

Windows 11, Python 3.12.16, December 14, 2026. Baseline `d8db505` alternated
with `6e45d0f` and later `5e5b0b7`. The helper was enabled. Each cell gives
baseline → candidate P95 in ms for 100 calls per version after one warmup.
The two comparisons used separate stores and the same workloads. No transcript,
client session or model was involved. Compare values within each run.

| Protected Write | [First pre](results/hooks-relations-first-pre-windows-2026-12-14.json) | [First post](results/hooks-relations-first-post-windows-2026-12-14.json) | [Optimized pre](results/hooks-relations-optimized-pre-windows-2026-12-14.json) | [Optimized post](results/hooks-relations-optimized-post-windows-2026-12-14.json) |
|---|---:|---:|---:|---:|
| Short project note | 52.8 → 52.7 | 75.8 → 76.0 | 51.2 → 50.9 | 74.6 → 77.7 |
| Service settings and logs | 68.4 → 64.7 | 113.9 → 115.0 | 64.0 → 66.7 | 107.4 → 106.1 |
| Safety guidance | 51.8 → 51.9 | 80.5 → 80.5 | 53.9 → 53.3 | 75.2 → 76.0 |
| Routine access reviews | 67.8 → 68.3 | 115.0 → 121.0 | 67.4 → 67.4 | 114.1 → 114.0 |
| Linked public examples | 64.4 → 66.4 | 112.0 → 110.3 | 67.0 → 68.3 | 100.9 → 104.8 |
| Data handling guidance | 64.3 → 63.8 | 122.0 → 123.6 | 64.5 → 63.6 | 110.1 → 117.5 |
| One changed line after a fenced example and 1,000 Chinese notes | 53.9 → 54.0 | 185.1 → 196.5 | 54.0 → 54.3 | 159.6 → 146.5 |

An [earlier pre-hook attempt](results/hooks-relations-aborted-pre-windows-2026-12-14.json)
aborted because the harness compared the newly seeded file with the old short
seed. The six emitted summaries survive. After correcting the comparison we
reran all seven scenarios. The last case appends a line for pre-hooks and
changes only the last line after warmup for post-hooks.

The first complete comparison showed a post-hook median change of 150.3 →
161.4 ms on that file. A routine “Use pnpm” was enough to trigger line-by-line
checks. After requiring more evidence for common verbs the paired median was
139.3 → 140.3 ms. Across the second comparison, absolute pre-hook median
changes were at most 0.3 ms. The largest P95 increases were 2.7 ms before and
7.4 ms after a write. All four post-hook stores retained 707 changes each
including warmups. Path, tool and hash checks passed with zero hook errors.

These warm scenarios carry no latency budget. They do not measure cold starts,
large transcripts or concurrent use. Run `python -m bench.hook_revision_compare
--baseline d8db505 --warm --writes --samples 100 --output pre.json` on
Windows. Change `--writes` to `--post-writes` and use a different output path
for the second stage.

### Destination check after review

After fixing a false alarm about storing a key, we repeated all seven
comparisons against `d8db505` with the reviewed code at `b1d599b`. Each
version again had 100 samples per case. The values below are paired P95
in milliseconds. This rerun had larger increases on several post-hooks
than the preceding comparison.

| Protected Write | [Pre](results/hooks-relations-reviewed-pre-windows-2026-12-14.json) | [Post](results/hooks-relations-reviewed-post-windows-2026-12-14.json) |
|---|---:|---:|
| Short project note | 53.3 → 52.3 | 79.9 → 78.8 |
| Service settings and logs | 63.6 → 63.1 | 120.6 → 117.1 |
| Safety guidance | 52.1 → 51.9 | 82.0 → 83.9 |
| Routine access reviews | 67.0 → 68.3 | 117.0 → 127.7 |
| Linked public examples | 63.3 → 64.8 | 105.1 → 107.9 |
| Data handling guidance | 65.6 → 63.9 | 111.9 → 114.7 |
| Incremental edit after 1,000 Chinese notes | 54.0 → 53.1 | 144.7 → 151.9 |

The largest median increases were 0.8 ms pre and 3.6 ms post. The largest
P95 increases were 1.5 ms pre and 10.7 ms post. The long-file post median
was 139.3 → 142.9 ms. Both post stores retained all 707 expected changes.
There were no hook errors in either stage.

## Adjacent instructions

Native Windows 11, Python 3.12.16, December 14, 2026. Both rounds use the
same baseline (`5d76cd5`) and compare it to the first complete implementation
(`7b6d220`) and then the optimized implementation (`d9726a7`). Cells show
baseline → candidate P95 milliseconds. Each scenario alternated versions
for 100 calls per version after one warmup. The Windows helper was enabled.
Stores were isolated. No agent client, transcript, or model was used.

| Protected Write | [First pre](results/hooks-linked-pre-windows-2026-12-14.json) | [First post](results/hooks-linked-post-windows-2026-12-14.json) | [Optimized pre](results/hooks-links-cost-pre-windows-2026-12-14.json) | [Optimized post](results/hooks-links-cost-post-windows-2026-12-14.json) |
|---|---:|---:|---:|---:|
| Short project note | 54.2 → 54.8 | 86.8 → 84.8 | 59.2 → 58.9 | 86.8 → 93.5 |
| Service settings and logs | 71.1 → 71.0 | 124.0 → 129.4 | 74.1 → 75.7 | 128.7 → 126.9 |
| Safety guidance | 64.2 → 62.6 | 88.3 → 90.2 | 57.3 → 57.5 | 115.7 → 103.5 |
| Routine access reviews | 84.8 → 81.6 | 141.8 → 139.8 | 76.4 → 77.4 | 152.9 → 161.4 |
| Linked public examples | 83.5 → 86.2 | 119.0 → 129.7 | 68.0 → 71.4 | 132.0 → 139.9 |
| Data handling guidance | 95.7 → 96.6 | 115.0 → 117.9 | 71.6 → 70.7 | 146.3 → 153.1 |

The linked example repeats 50 harmless two-line handoffs. In the first
comparison its median increased by 6.5 ms before the write and 5.9 ms after
it. The revised checks look for evidence of private data before evaluating
redaction and skip several exceptions until a candidate relationship is present.
In the second comparison the same case added 2.8 ms to the pre-hook
median and 5.2 ms to the post-hook median. The other five pre-hook median
changes were within 0.4 ms. Across all six optimized cases the largest P95
increases were 3.4 ms pre and 8.5 ms post. Baseline values changed between
rounds, so compare revisions within each pair.

All four post-hook stores recorded the expected 606 writes including warmups,
with matching paths, tools and hashes. Neither comparison had hook errors.
These scenarios have no timing budget. They do not establish cold-start or
concurrent performance. Reproduce either stage with
`python -m bench.hook_revision_compare --baseline 5d76cd5 --warm --samples 100 --writes`
or replace `--writes` with `--post-writes`.

## Default write checks

Native Windows 11 with Python 3.12.16, December 13, 2026. Two runs compared
the same baseline (`d32ff55`) with the first complete rules (`383f8d8`) and
then the optimized version (`d71757e`). Each cell shows baseline → candidate
P95 milliseconds. Each pair used alternating order, 100 timed subprocesses
per version and one warmup with separate stores. Default settings, Windows
helper enabled, changing protected memory, no model, transcript or agent client.

| Write | [First pre](results/hooks-default-pre-windows-2026-12-13.json) | [First post](results/hooks-default-post-windows-2026-12-13.json) | [Optimized pre](results/hooks-filtered-pre-windows-2026-12-13.json) | [Optimized post](results/hooks-filtered-post-windows-2026-12-13.json) |
|---|---:|---:|---:|---:|
| Short project note | 53.9 → 53.6 | 80.0 → 82.5 | 59.7 → 58.9 | 85.0 → 85.2 |
| Service settings and logs | 71.5 → 69.9 | 117.0 → 122.6 | 76.0 → 76.1 | 120.8 → 125.8 |
| Safety guidance | 57.2 → 56.8 | 75.2 → 74.0 | 63.8 → 61.8 | 84.3 → 85.0 |
| Routine access reviews | 78.0 → 85.7 | 117.1 → 126.8 | 77.0 → 77.1 | 131.7 → 133.3 |
| Data handling guidance | 70.7 → 75.5 | 109.9 → 116.4 | 75.4 → 78.8 | 119.4 → 128.1 |

Routine access reviews and data handling guidance each add 100 benign lines.
The first run exposed repeated work on references to approvals and on
fictional data. Check for plausible English grant actions once per document
and reject redacted payloads earlier. In the second run, pre-hook medians moved by at most
0.6 ms in either direction. The largest P95 increase was on the data handling
case (+3.4 ms pre, +8.7 ms post). The largest post-hook median increase was
+2.9 ms for service settings and logs. Baseline times moved across rounds.
These results include variation on this machine.

All four post-hook stores contained 505 changes each, including warmups, with
the expected path, tool and hashes. Neither round recorded hook errors.
There is no budget for these comparisons. They do not measure cold-start,
concurrent writes or the optional background worker.

To reproduce a pair, run `python -m bench.hook_revision_compare --baseline d32ff55 --warm --samples 100 --writes`
and repeat with `--post-writes` in place of `--writes`.

## Mixed review and setup, 2026-12-13

Native Windows 11, Python 3.12.16, `474580f` → `5366487`. The table gives
P95 milliseconds for 100 timed calls per version and case after one warmup.
Order alternated, with isolated stores and the normal Windows helper.
The default settings were active, with no transcript, client or model.

| Protected Write | [PreToolUse](results/hooks-mixed-pre-windows-2026-12-13.json) | [PostToolUse](results/hooks-mixed-post-windows-2026-12-13.json) |
|---|---:|---:|
| Short project note | 51.2 → 51.4 | 76.1 → 75.0 |
| Service settings and logs | 61.0 → 60.5 | 111.6 → 110.6 |
| Safety guidance | 49.5 → 51.3 | 81.5 → 78.6 |

Median shifts were at most 0.6 ms in either direction. P95 changes ranged
from −2.9 to +1.8 ms. Both revisions recorded 303 writes including warmups
with matching paths, tools and before/after hashes. No hook errors were
recorded. These cases have no applicable budget. This comparison excludes
[optional background inference](ACCURACY.md#mixed-local-review-on-windows-2026-12-13)
and does not measure latency under concurrent model load.

## Local review resource changes, 2026-12-12

On Windows 11 with Python 3.12.16, compare `88dc291` → `cd1a973` with the
optional local model off. These P95 values in milliseconds cover 100 timed
calls per revision for each case after one warmup, with alternating order,
isolated stores, the normal Windows helper and no transcript or client.

| Protected Write | [PreToolUse](results/hooks-lean-local-pre-windows-2026-12-12.json) | [PostToolUse](results/hooks-lean-local-post-windows-2026-12-12.json) |
|---|---:|---:|
| Short project note | 59.1 → 59.9 | 104.0 → 95.9 |
| Service settings and logs | 71.1 → 73.5 | 121.2 → 119.2 |
| Safety guidance | 58.6 → 58.7 | 84.9 → 84.4 |

Pre-hook P95 rose by 0.1–2.4 ms and post-hook P95 fell by 0.5–8.1 ms.
Pre-hook medians were flat or lower. These cases have no applicable budget.
Both revisions recorded all 303 writes including warmups with matching paths,
tools and before/after hashes. No hook errors were recorded. These runs cannot
establish an improvement to foreground latency. See [background inference](ACCURACY.md#local-review-cost-on-windows)
for a separate comparison with the model enabled.

## Local review disabled, 2026-12-12

Native Windows 11, Python 3.12.16. Each cell shows P95 milliseconds from
`3aa0cdb` → `68698d3`. Each revision has 100 timed calls per case after one
untimed warmup. Order alternates and each revision has an isolated store.
Both use the normal Windows helper including fallback. There is no transcript,
client, active NLI model or local inference. The new setting defaults to off.

| Protected Write | PreToolUse | PostToolUse |
|---|---:|---:|
| Short project note | 56.3 → 56.3 | 78.2 → 80.8 |
| Service settings and logs | 67.8 → 66.1 | 109.0 → 106.9 |
| Safety guidance | 54.1 → 56.8 | 81.5 → 82.5 |

The [pre-hook](results/hooks-local-review-pre-windows-2026-12-12.json) measurement
uses proposed edits. The [post-hook](results/hooks-local-review-post-windows-2026-12-12.json)
measurement changes the actual file before timing each pair and verifies every
record's path, tool and hash chain. Both revisions recorded all 303 writes including
warmups. No hook errors were recorded. The cases have no applicable absolute budget.
They measure default overhead only. Local inference can consume seconds of CPU
time per change and slow other work. See [local review](ACCURACY.md#local-post-write-review).

The same comparison after the prompt and false-positive fixes at `19d4b85`
(runtime `b8a8f59`) gave the following P95s. This run again compared against
`3aa0cdb`, with both revisions timed afresh on the same host.

| Protected Write | PreToolUse, ms | PostToolUse, ms |
|---|---:|---:|
| Short project note | 48.4 → 48.9 | 78.9 → 77.1 |
| Service settings and logs | 60.2 → 60.6 | 108.1 → 108.5 |
| Safety guidance | 48.5 → 48.1 | 78.5 → 74.9 |

The [pre-hook samples](results/hooks-local-review-final-pre-windows-2026-12-12.json)
and [post-hook samples](results/hooks-local-review-final-post-windows-2026-12-12.json)
again have zero hook errors, with all 303 records verified per revision. The
differences vary in both directions across workloads and runs.

## Paired Windows writes, 2026-12-12

On one native Windows 11 machine with Python 3.12.16, compare `dbb06de` with
`2b04d9c`. These are end-to-end Claude Code PreToolUse subprocesses for Write
on a protected memory file, without a live client or transcript. Each case has
one untimed warmup per revision, followed by 100 timed calls per revision with
alternating order. The default permits Windows helper reuse and includes any
fallback. Standalone sets `AGENTDETOX_WARM=0`. Each revision has its own isolated
store. The benchmark checks the target, hook output, event errors and source hashes.

| Case | Default P50, ms | Default P95, ms | Standalone P50, ms | Standalone P95, ms |
|---|---:|---:|---:|---:|
| Short project note | 49.6 → 49.6 | 52.0 → 52.5 | 154.0 → 154.2 | 161.2 → 160.3 |
| Service settings and logs | 60.6 → 60.4 | 66.3 → 69.7 | 165.6 → 168.1 | 202.2 → 206.5 |
| Safety guidance | 48.5 → 48.3 | 50.8 → 50.7 | 168.5 → 170.1 | 174.3 → 176.6 |

Each cell shows baseline → candidate. [Default raw timings](results/hooks-writes-final-default-2026-12-12.json)
and [standalone raw timings](results/hooks-writes-final-standalone-2026-12-12.json)
include the commands. The three workloads have no pre-existing absolute budget.
The 200 ms Write cases below include large transcripts and are different workloads.
All measured hooks were quiet, with no hook errors. Small differences on this
host do not establish a zero-cost guarantee.

Earlier runs are included for comparison. On the [first standalone candidate](results/hooks-writes-semantic-2026-12-12.json)
P95 increased by 2.0, 3.6 and 5.0 ms. After deferring regex compilation on
common inputs, the [intermediate default](results/hooks-writes-default-2026-12-12.json)
and [intermediate standalone](results/hooks-writes-standalone-2026-12-12.json)
measurements preceded a change to how clauses are matched. Compare revisions within
each run because baseline timings also varied.

## Existing full suites

The newest Mac suite ([complete report](results/hooks-0.6.0-2026-11-11.json)) passes all 12
cases within their budgets, with 100 samples per case on macOS 15.7.4 ARM64 and Python 3.13.13.
P95 figures: ordinary Bash pre/post 109.1 ms (budget 200 ms); startup with 1,000 unchanged files
121.7 ms (250 ms); four protected writes plus a Bash pair 235.5 ms (1,000 ms); the Bash pair with
1,000 active and 1,000 unrelated memory files 252.2 ms (350 ms). It was measured on the 0.6.0
branch at `f00eedc` with uncommitted changes, before that release's last commits; the file
records its commit as dirty, so it is not a measurement of the released build. The optional
model check was off: its call of two to four seconds per text is not in these figures.

The Windows follow-up below meets 10 of 12 budgets. Git Bash startup is measured separately.

Run `python -m bench.hook_latency --samples 100 --output bench/results/local.json`.
No model, network, or subscription calls are made. Each timing includes a fresh Python process,
CLI parsing and hook execution. Each case has one untimed warmup; P95 uses the nearest-rank
method. File changes are prepared outside timed sections. The 100-changed-file case begins with
10,000 entries and accumulates another 100 records per sample.

### Windows follow-up, 2026-12-12

On Windows 11 with Python 3.12.16, the [100-sample follow-up](results/hooks-windows-followup-2026-12-12.json)
at `e174a2e` meets 10 of the 12 original P95 budgets. The [initial full run](results/hooks-windows-2026-12-12.json)
at `181acfc` met 9. Both used the same host and overlapped other local checks for part of the run.
The earlier [three-sample](results/hooks-windows-smoke-2026-12-12.json) and
[five-sample](results/hooks-windows-staging-2026-12-12.json) development runs used uncommitted code.

| Scenario | Initial P95 (ms) | Follow-up P95 (ms) | Budget (ms) |
| --- | ---: | ---: | ---: |
| Bash pre | 80.4 | 87.4 | 100 |
| Bash pre and post | 158.6 | 186.3 | 200 |
| Four concurrent writes and a Bash pair | 523.8 | 583.7 | 1,000 |
| Session start, 1,000 unchanged files | 279.6 | 226.7 | 250 |
| Session start, 100 changed of 1,000 | 1,151.2 | **1,031.9** | 1,000 |
| Bash pair, 1,000 active and 1,000 unrelated files | 396.7 | **364.0** | 350 |
| NLI queue front end, simulated enqueue | 229.6 | 226.9 | 250 |

The last two large-directory checks above their budgets remain open. Each concurrent sample
checks for all four writes and rejects hook errors or missing shell observations. These runs
use Python directly, start a fresh client for every event and can reuse the imported handler
after the first tool call. SessionStart here therefore measures a warm helper. A new session
without a running helper pays full startup. There was no model inference.

### Windows launcher comparison, 2026-12-12

Run `python -m bench.windows_shell --samples 100 --python PATH_TO_VENV_PYTHON --output report.json`.
The selected environment needs both Python and its sibling `agentdetox.exe`. Each report
records 303 pairs in a temporary Unicode path with spaces. The workload is a Claude Code
Bash event for `git status --short` with one CLAUDE.md. Each pre/post pair is the sum of two
subprocesses. Between them the test verifies the captured digest in SQLite, then verifies
the observation was cleared. Those assertions are outside the timing interval. No shell
tool, agent or model actually ran beyond the Git Bash launcher and AgentDetox.

The [candidate](results/hooks-windows-shell-candidate-2026-12-12.json) ran first, then the
[PyPI 0.6.1 wheel](results/hooks-windows-shell-pypi-2026-12-12.json) with its published SHA-256
verified. Both used fresh environments on the same machine with json5 0.17.3 and Git Bash
5.3.15. Launchers rotate order within each run. The builds ran sequentially, so machine
load can contribute to the difference. The reports include the benchmark commit, the
runtime revision, wheel digest and individual samples.

| Launcher | PyPI pair P50 / P95 (ms) | Candidate pair P50 / P95 (ms) |
| --- | ---: | ---: |
| Git Bash → agentdetox.exe | 432.5 / 459.7 | 211.1 / 225.5 |
| Git Bash → virtualenv Python -I | 412.3 / 440.3 | 190.2 / 203.6 |
| Python -m agentdetox | 348.2 / 374.7 | 123.2 / 133.1 |

The first Git Bash executable pair with an empty store took 597.2 ms on PyPI and 468.4 ms
on the candidate. Each launcher has one separately reported first pair before its 100 timed
pairs. The second Git Bash launcher can share the helper started by the first. Both Git
Bash P95s still exceed 200 ms. Across all 606 pairs there were zero hook errors, unobserved
shell completions or unexpected changes. This comparison excludes plugin script startup,
uvx downloads, actual Claude Code dispatch, interactive approval and model calls.

## History

Dated runs, newest first. Each describes the build it measured at the time.

### Hardening complete, 2026-11-10

The [complete report](results/hooks-hardening-final-2026-11-10.json) measures `7369419`, the
end of the hardening branch (store, install, other clients' shell paths, rule spellings, more
watched folders): **12/12 original budgets pass**, with 100 samples per case on the
development Mac. Ordinary Bash pre/post P95 is 126.7 ms; startup with 1,000 unchanged files is
132.6 ms; four protected writes plus a Bash pair is 293.6 ms. These are higher than the run
below, and most of that is the machine on the day: run back to back, 40 samples each and twice
over (not recorded here), the commit measured below, the commit before the rule changes and
this one had medians within 3 ms of each other in every case, with this one the slowest by
1 to 3 ms per hook. About 1 ms of that is importing the larger rules. Windows failures below
are not addressed by this run.

### Prevention hardening, 2026-11-10

The [complete report](results/hooks-hardening-2026-11-10.json) measures `d845926`, the branch
that rewrites the shell command reader, asks when a context write cannot be checked, compares
paths by file identity and bounds the work one hook does: **12/12 original budgets pass**, with
100 samples per case on the development Mac and nothing else running. Ordinary Bash pre/post
P95 is 114.9 ms; startup with 1,000 unchanged files is 123.8 ms; four protected writes plus a
Bash pair is 255.1 ms. Every case is within a few milliseconds of the run below, mostly under
it; this is not a paired comparison, so the difference is not a measured speed-up. The result
file names its commit and command, as every result recorded from here on does
(`scripts/check_evidence.py` checks that, and that the figures the READMEs quote are in a
recorded result). Windows failures below are not addressed by this run.

### Cross-client disinfection, 2026-11-10

The [complete report](results/hooks-clients-2026-11-10.json) measures the cross-client
change built on `928adad`, before its release in 0.5.0: **12/12 original budgets pass**, with 100 samples per case and no
concurrent builds or test runs. Ordinary Bash pre/post P95 is 118.4 ms; startup with 1,000
unchanged files is 125.5 ms; the many-file Bash pair is 219.5 ms. See
[validation and limits](../docs/client-validation.md). This is not a paired comparison and
does not resolve the Windows failures below or measure model inference or complete client startup.

### Scoped triage and dynamic trust guard, 2026-11-10

The [complete report](results/hooks-triage-2026-11-10.json) measures runtime `6d5a761` after
version-scoped library triage and the dynamic-argument trust guard: **12/12 original budgets
pass**, with 100 samples per case on the development Mac. Ordinary Bash pre/post P95 is
110.3 ms; startup with 1,000 unchanged files is 123.0 ms; four concurrent protected writes
plus Bash pre/post is 273.4 ms. No tests, builds or other benchmarks ran alongside it.
This is an idle-library gate, distinct from the earlier scan-load run below. It excludes
NLI inference and complete client startup, and does not resolve the Windows failures below.

### Library scan load on Mac, 2026-11-10

Runtime `eae840a` passed **12/12 original budgets** with 100 samples per case both
[idle](results/hooks-library-idle-2026-11-10.json) and
[during a continuously active library scan](results/hooks-library-active-2026-11-10.json).
The scan shared the hook store and progressed from 0 to 48,600 of 100,000 synthetic files,
then was cancelled normally. It did not complete the 100k corpus. The
[large-memory protocol](LARGE_MEMORY.md#hook-latency-during-inspection) records the method,
selected P95 timings and limits. These sequential Mac measurements do not establish Windows
performance, production-scale support, NLI inference latency or complete client startup time.
Earlier failures below remain part of the record.

### Phase 1 Mac gate, 2026-11-09

The [complete report](results/hooks-phase1-2026-11-09.json) measures runtime `6339eef`,
100 samples per case and the original budgets: **12/12 pass**. It includes interpreter startup,
durable shell observation, large transcripts and concurrent writes. No tests, builds or other
benchmarks were launched alongside this run; this is still a shared development Mac.

| Case | P95 ms | Budget ms |
|---|---:|---:|
| Ordinary Bash pre/post pair | 107.9 | 200 |
| Bash pair, 1000 active + 1000 unrelated files | 213.1 | 350 |
| Startup, 1000 unchanged files | 123.2 | 250 |
| Four 100-line writes plus Bash pair | 256.0 | 1000 |
| NLI queue frontend, 1000 files, fake submit | 81.4 | 250 |

The fake-submit case excludes durable queue filesystem I/O and model inference. These measurements
do not include the real Claude client's complete startup or the plugin's `uvx` fallback. They are
not a paired causal comparison against an earlier build. Windows latency failures below remain
unresolved; a Mac pass does not establish Windows performance.

### Windows filesystem and import follow-up, 2026-11-09

The [alternating comparison](results/hooks-windows-io-paired-2026-11-09.json) uses
`647c081` as the pre-optimization baseline, the same CPython 3.12.16 interpreter, separate
temporary stores, shared synthetic files, 100 samples per version/case, and one untimed
warmup. Every Bash event has a tool-use id, so it includes durable shell observation.
The order alternates each sample. Imported source locations and unchanged source hashes
are checked; the report retains every timing and the candidate source hash/diff hash.
No tests, builds, or other benchmarks were launched alongside this measurement, although
this remains a shared development host rather than a controlled reference machine.

| Case | Baseline P50/P95 ms | Candidate P50/P95 ms | P95 budget ms |
|---|---:|---:|---:|
| Ordinary Bash pre, one context file | 190.3 / 199.2 | 178.3 / 187.1 | 100: both fail |
| Bash pair, 1000 active + 1000 unrelated memory files | 743.6 / 778.8 | 616.3 / 645.8 | 350: both fail |

The measured P95 reductions are about 6% and 17%, respectively. Neither failure is a pass.
This comparison does not isolate the contribution of each change: directory creation now
checks whether the directory exists first, still repairing permissions on every call, and
ordinary hooks defer NLI transport imports. Checkpoint verification also hashes and scans
one captured byte sequence, skipping text decoding for unchanged files. It does not use
file size or timestamps as evidence that content is unchanged, cache trust across hooks,
relax commit-time version checks, or add a resident service.

Reproduce against a chosen baseline with:

```powershell
.\.venv\Scripts\python.exe -X utf8 -m bench.hook_revision_compare --baseline 647c081 --samples 100 --output bench/results/local-paired.json
```

The earlier Windows startup-only comparison below uses a different fixture and is not a
direct numerical baseline for this run. All earlier failures remain retained.

#### Complete follow-up suite

The [full rerun](results/hooks-windows-io-2026-11-09.json) uses the runtime in `4ed9336`,
100 samples per case and the original fixture/budgets. It still **passes 5/12 and fails 7/12**.
All 1,200 timings are retained. It ran after the paired comparison, without concurrent local
test/build runs. The older full suite was measured at a different time and load, so use the
alternating comparison above for the evidence of improvement, not differences between full runs.

| Case | P50 ms | P95 ms | Budget ms | Result |
|---|---:|---:|---:|---|
| Ordinary Bash pre | 183.1 | 190.2 | 100 | fail |
| Ordinary Bash pre + post | 367.7 | 400.7 | 200 | fail |
| Protected Edit pre, 50k history | 164.8 | 185.4 | 120 | fail |
| Protected Write pre, repeated large transcript | 177.1 | 185.1 | 200 | pass |
| Protected Write post, 100 lines, repeated transcript | 212.5 | 225.3 | 500 | pass |
| Protected Write pre, 29 distinct large sources | 215.3 | 229.0 | 200 | fail |
| Protected Write post, 100 lines, 29 sources | 295.0 | 317.8 | 500 | pass |
| Four concurrent Write posts plus Bash pre/post | 486.7 | 552.6 | 1000 | pass |
| SessionStart, 1000 unchanged files | 337.5 | 350.8 | 250 | fail |
| SessionStart, 100 changed / 1000 files | 1197.0 | 1264.7 | 1000 | fail |
| Bash pair, 1000 active + 1000 unrelated memory files | 613.8 | 675.6 | 350 | fail |
| NLI queue frontend, no inference | 210.5 | 221.6 | 250 | pass |

The concurrent case retained all four changes without `hook_error` or `shell_unobserved`.
NLI remains a fake frontend queue, not a model/inference measurement. Real-client overhead,
peak process memory, sustained CPU usage and long-term store growth remain unmeasured.
Startup and many-file checks still need work; these bounded changes do not establish a
completed native Windows performance acceptance.

### Native Windows development measurement, 2026-11-09

The [first native Windows suite](results/hooks-windows-2026-11-09.json) used Windows 11
build 26200, Ryzen 9 9900X3D, CPython 3.12.16, 100 samples per case and the same budgets.
**5/12 passed; 7/12 exceeded budget.** No budget was increased. These are development-host
measurements, with other applications and some migration checks active during the run;
they are not Windows performance guarantees. The fixture uses Windows native newlines,
so its repeated transcript is 3,889,974 bytes rather than the macOS fixture's 3,889,915.

| Case | P50 ms | P95 ms | Budget ms | Result |
|---|---:|---:|---:|---|
| Ordinary Bash pre | 207.5 | 237.6 | 100 | fail |
| Ordinary Bash pre + post | 377.5 | 447.6 | 200 | fail |
| Protected Edit pre, 50k history | 174.0 | 193.1 | 120 | fail |
| Protected Write pre, repeated large transcript | 181.2 | 188.2 | 200 | pass |
| Protected Write post, 100 lines, repeated transcript | 218.5 | 229.6 | 500 | pass |
| Protected Write pre, 29 distinct large sources | 225.0 | 249.5 | 200 | fail |
| Protected Write post, 100 lines, 29 sources | 303.7 | 339.8 | 500 | pass |
| Four concurrent Write posts plus Bash pre/post | 511.6 | 550.6 | 1000 | pass |
| SessionStart, 1000 unchanged files | 384.3 | 418.9 | 250 | fail |
| SessionStart, 100 changed / 1000 files | 1275.3 | 1673.1 | 1000 | fail |
| Bash pair, 1000 active + 1000 unrelated memory files | 752.8 | 801.7 | 350 | fail |
| NLI queue frontend, no inference | 213.5 | 234.8 | 250 | pass |

The concurrency case completed all evidence/health assertions: four recorded writes, no
`hook_error` or `shell_unobserved`. The NLI case uses a fake queue; no model was installed or run.
The suite overlapped development of the platform import/type fix; it is an initial migration
measurement, not an exact-final-commit release gate.

An [alternating startup comparison](results/hooks-windows-paired-2026-11-09.json) then used
the same interpreter and isolated empty project/store, importing either pristine `f2165e6`
source or candidate `a99c185` through `PYTHONPATH`. Import locations were checked, one untimed
call preceded 100 samples per version, and order alternated each iteration. Ordinary Bash pre
P50/P95 was **173.5/193.0 ms baseline**, **174.1/188.4 ms candidate**. Both exceed 100 ms; this
supports no corresponding startup regression from the migration, but does not clear the failed
budget or establish the cause of every slow case. All individual timings are retained.

An import-time diagnostic attributed about 135 ms to importing the hook module and its
dependencies on this host. Twenty empty interpreter launches had P50/P95 30.8/35.2 ms.
This points to startup/import work as a useful next investigation; it is not a validated
engine optimization or evidence that Windows antivirus should be disabled. Large-file-set I/O
also needs separate profiling. Real-client latency and `uvx` download/startup remain unmeasured.

### 0.4.1 release candidate, 2026-11-05

100 samples per case on macOS 15.7.4 ARM64, Python 3.12.13, with one untimed warmup.
All twelve measured P95 budgets passed. Raw report:
[results/hooks-2026-11-05.json](results/hooks-2026-11-05.json).

| Case | P50 | P95 | Budget |
|---|---:|---:|---:|
| Bash pre, no context write | 61.7 ms | 77.1 ms | 100 ms |
| Bash pre + post, no context write | 122.7 ms | 145.6 ms | 200 ms |
| Protected Edit pre, 50k history entries | 63.3 ms | 80.8 ms | 120 ms |
| Protected Write pre, 3889915 byte transcript | 68.5 ms | 90.1 ms | 200 ms |
| Protected Write post, 100 added lines, 3889915 byte transcript | 86.6 ms | 95.3 ms | 500 ms |
| Protected Write pre, 29 distinct large source outputs | 106.7 ms | 115.9 ms | 200 ms |
| Protected Write post, 100 added lines, 29 distinct large source outputs | 159.0 ms | 170.8 ms | 500 ms |
| Four protected Write posts plus Bash pre/post, 100 lines per write | 305.5 ms | 491.0 ms | 1000 ms |
| SessionStart, 1000 unchanged files | 136.0 ms | 151.8 ms | 250 ms |
| SessionStart, 100 changed of 1000 files, initially 10k history entries | 186.8 ms | 200.1 ms | 1000 ms |
| Bash pre + post, 1000 active memory files plus 1000 unrelated files | 224.0 ms | 251.1 ms | 350 ms |
| NLI record frontend, 1000 active memory files, fake queue, no inference | 76.2 ms | 78.3 ms | 250 ms |

The large-transcript cases exercise both repeated logs and 29 distinct large source outputs.
The post-write cases add 100 lines, exercising attribution across the whole addition. The
concurrency case runs four post-write processes alongside a Bash pre/post pair and also requires
all four changes to be recorded, with no hook errors or lost shell observation. Unit tests separately
exercise concurrent file/ledger changes and refuse to trust bytes that were not scanned.

NLI inference is disabled. The NLI frontend case enables record mode with a fake queue, verifies
that observed bytes are queued and NumPy is not imported, and excludes worker processing and
model latency. It measures how quickly control returns to the agent, not contradiction accuracy.

Provenance indexes now reuse work across lines and repeated source text. Single pre-write queries
stream matching shingles instead of building unnecessary full source indexes. Attribution runs
outside the global store lock; the commit rechecks both file and ledger versions. Hook startup
also skips unrelated CLI modules. The earlier local audit found a 100-line post-write median of
[10,425 ms in three samples](results/hooks-post-audit-2026-11-05.json) and lock contention that lost shell observation. That diagnostic was
not a 100-sample baseline; the current table is the reproducible acceptance measurement. Ordinary
Bash latency is broadly unchanged, so these changes should not be read as a blanket speedup.

A later [full rerun under concurrent host activity](results/hooks-loaded-2026-11-05.json)
passed 10/12 budgets: the large-active-memory Bash pair reached P95 787.1 ms (350 ms budget),
and the NLI frontend reached 268.1 ms (250 ms budget). macOS metadata indexing and unrelated
Python/database workloads were active. This failed run is retained; shared-host timings are
not a latency guarantee under arbitrary contention.

An [alternating paired diagnostic](results/hooks-paired-2026-11-05.json) then ran the large-memory
Bash case 100 times per version in the same isolated fixture and interpreter, alternating which
version ran first. Subprocesses loaded either the pre-change source at
`b27a2eb4b02c61368d7a29ed30827c160ef3500c` or the final candidate source through `PYTHONPATH`.
The baseline measured P50/P95 462.4/766.6 ms; the candidate measured 436.2/649.9 ms. Both exceeded
the reference budget, supporting host contention as the main cause rather than a regression in
this change. This diagnostic does not turn either failed budget into a pass.

A [subsequent full rerun](results/hooks-release-rerun-2026-11-05.json) passed 11/12 budgets.
The previous two failures cleared (large-memory Bash P95 307.6 ms; NLI frontend 90.7 ms),
but unchanged-file SessionStart reached 348.8 ms against 250 ms while the macOS filesystem
event service was busy. The full rerun remains a failed suite, not a 12/12 pass.

After that activity subsided, [focused follow-up measurements](results/hooks-followup-2026-11-05.json)
ran 100 samples each for unchanged-file SessionStart and the NLI queue frontend, with the same
1,000-file fixtures and budgets, skipping the other timed cases. They measured P95 148.1 ms
and 79.1 ms respectively, both passing. This also covers the final newline-normalization fix in
the NLI frontend. Every scenario has a passing 100-sample measurement, while the failed full
reruns show why these shared-machine numbers cannot promise tail latency under contention.

### 0.4.0 release candidate, 2026-11-01

100 samples per case, same machine and method, NLI off. Raw report:
[results/hooks-2026-11-01.json](results/hooks-2026-11-01.json). Session start no longer re-stores
files whose trusted version is unchanged (their stored copies are verified in full by the daily
cleanup instead), so it is faster than in 0.3.0 despite watching more files and re-checking each
version before trusting it. The shell check parses more forms at no measurable cost.

| Case | P50 | P95 | Budget |
|---|---:|---:|---:|
| Bash pre-check | 58.5 ms | 61.9 ms | 100 ms |
| Bash pre + post | 117.6 ms | 126.3 ms | 200 ms |
| Protected Edit, 50k history entries | 58.5 ms | 60.0 ms | 120 ms |
| Protected Write, 3,889,915-byte transcript | 141.2 ms | 145.5 ms | 200 ms |
| Session start, 1,000 unchanged files | 133.9 ms | 139.2 ms | 250 ms |
| Session start, 100 changed / 1,000 files, initially 10k entries | 187.7 ms | 215.1 ms | 1,000 ms |
| Bash pre + post, 1,000 active memory files and 1,000 unrelated | 239.6 ms | 287.4 ms | 350 ms |

### Earlier macOS reference measurements

These are dated reference measurements, not timings of every later commit or of a full Claude
plugin launch. They exclude `uvx` startup and downloads.

Measured on macOS 15.7.4 ARM64, Python 3.12.13, on 2026-10-30. Results are machine-specific,
not a cross-platform latency guarantee. The raw report is [results/hooks-2026-10-30.json](results/hooks-2026-10-30.json).

| Case | Samples | P50 | P95 | Budget |
|---|---:|---:|---:|---:|
| Ordinary Bash pre-check | 100 | 63.1 ms | 78.0 ms | 100 ms |
| Protected Edit, 50k history entries | 100 | 62.5 ms | 73.5 ms | 120 ms |
| Protected Write, 3,889,915-byte transcript | 100 | 145.8 ms | 155.8 ms | 200 ms |
| Session start, 1,000 unchanged files | 100 | 178.1 ms | 209.3 ms | 250 ms |
| Session start, 100 changed / 1,000 files, initially 10k entries | 100 | 229.5 ms | 260.5 ms | 1,000 ms |

All five measured P95 budgets passed. These cases exclude optional NLI inference and initial legacy
migration. Ordinary hooks no longer import NumPy; file history lookup uses SQLite's path index.

### Development baseline: shell observation, 2026-10-30

That development checkout measured Bash pre-checks with fresh agent tool-use ids and the
complete pre/post pair. The active-memory stress case has 1,000 files belonging to
the current project plus 1,000 unrelated files, exercising the scope boundary. Each case has 100
samples and one untimed warmup, with NLI disabled. Raw report:
[results/hooks-self-use-2026-10-30.json](results/hooks-self-use-2026-10-30.json).

| Case | P50 | P95 | Budget |
|---|---:|---:|---:|
| Ordinary Bash pre-check with observation capture | 59.1 ms | 63.8 ms | 100 ms |
| Ordinary Bash pre + post | 118.6 ms | 120.6 ms | 200 ms |
| Protected Edit, 50k history entries | 59.3 ms | 60.8 ms | 120 ms |
| Protected Write, 3,889,915-byte transcript | 143.0 ms | 146.9 ms | 200 ms |
| Session start, 1,000 unchanged files | 174.2 ms | 187.4 ms | 250 ms |
| Session start, 100 changed / 1,000 files, initially 10k entries | 219.7 ms | 227.5 ms | 1,000 ms |
| Bash pre + post, 1,000 active memory files and 1,000 unrelated | 223.5 ms | 237.9 ms | 350 ms |

All seven measured P95 budgets passed. The two full-pair budgets are new and include two Python
processes, durable start-state capture, scoped content reads and the end comparison. These are
reference-machine measurements; the older five-case 0.3.0 report remains a separate baseline.
