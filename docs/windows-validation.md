# Native Windows validation

## Current status

### Default scope checks and queued lock timing, December 20

The [scope evaluations](../bench/ACCURACY.md#matching-audiences-and-decisions)
and [paired Windows measurements](../bench/HOOK_LATENCY.md#budget-misses-and-large-directory-comparison)
retain failures on unfamiliar wording and large memory folders.

On [Windows CI](https://github.com/chriswu727/agentdetox/actions/runs/50695477721/job/156432150054)
a held lock timed out after 599.747 ms against a 600 ms minimum.
The wait now checks the original monotonic deadline after an early native
timeout and continues waiting on the same pending request. Tests simulate
both a grant and a timeout during the remaining fraction of a millisecond.
The original full wait, reduced retry and cancellation assertions remain.

### First install and upgrade rehearsal, December 20

Windows 11, uv 0.13.6, Claude Code 2.1.317 and Git Bash. All homes, stores,
tool directories and caches were temporary. Paths included spaces and Chinese
characters. No model session or user credentials were needed.

| Step | Result |
| --- | --- |
| Public 0.6.1 | Verified wheel and sdist hashes against PyPI. `uvx agentdetox demo` passed. The first scan failed with an explicitly configured, nonexistent `CLAUDE_CONFIG_DIR`. It passed with the directory present. |
| CLI discovery | `uv tool install` succeeded with its bin directory absent from PATH. The bare command was unavailable. The installed executable worked by absolute path. |
| Direct hooks | 0.6.1 registered an executable under `archive-v0` when started from a fresh uvx environment. Clearing only the test cache broke the hooks. Installing the CLI alone left the stale registration in place. |
| Upgrade | Installed an isolated wheel from this branch over 0.6.1. Doctor warned before cache removal and failed afterwards. Reapplying direct hooks repaired the path, a second install left settings unchanged and uninstall preserved the unrelated setting. |
| Fresh setup | Both ordinary and `--no-cache` temporary uvx installs refused registration before writing settings or creating a store. A persistent tool reused through uvx worked. Project-local `disableAllHooks` produced a warning at install and a failure in doctor, without changing the setting. |
| Plugin | Claude Code installed and removed the GitHub marketplace plugin and a separately staged local copy. Git Bash ran the latter's installed hook commands directly. A benign Write was quiet and the demo attack was denied. |

The rehearsal set package, plugin and fallback versions to 0.7.0 in a disposable
copy and dated the changelog there. Version checks, isolated build, strict Twine
checks, distribution contents and the installed-wheel journey passed. The
journey included recovery, selective cleanup and all 16 versions from eight
parallel writers. The plugin directory check passed after adding the listing
icon. We also uninstalled the CLI and tested the pinned uvx fallback with an
empty cache and the network index disabled. A wheel directory missing `json5`
failed dependency resolution. Adding the hash-verified dependency from `uv.lock`
made the same benign and attack checks pass. Fetching this version from PyPI
and hook delivery in a live model session remain unverified.
Before publishing, follow the [release checklist](../CONTRIBUTING.md#continuous-integration-and-releases)
on the final versioned tree.

### Short instructions in tool results, December 15

The [installed wheel check](../bench/results/journey-windows-verbatim-2026-12-15.json)
used an isolated development build, native Windows 11, Python 3.12.16 and
the registered Git Bash commands. A simulated Claude Code Write included a
short instruction from a Read result and an unrelated project note. The
pre-hook asked on the correct line without printing the account or parent
directory. After simulated approval and transcript removal, cleanup removed
only that line. The separate rewritten delivery case linked review and
cleanup to the same finding ID. No live client or model calls were made.
See [offline comparisons](../bench/ACCURACY.md#short-instructions-from-tool-results).

The [first macOS journey](https://github.com/chriswu727/agentdetox/actions/runs/49615144183/job/152794903336)
failed in this new scenario. The source privacy assertion searched for
`private/` anywhere in the prompt. A simulated destination under
`/private/var/` reproduced a failure even with the source reduced to its
file name. The check now uses a marker unique to the Read input and still
rejects any disclosure of the account or source directory.

### Concurrent writes, December 14

The [isolated installation](../bench/results/journey-windows-locks-2026-12-14.json)
used a development wheel with the package version left at 0.6.1. Eight
parallel writers ran the installed Git Bash commands for both pre- and
post-write hooks. Each wrote two versions of a different project rule.
The test verified all 16 recovery copies byte for byte, each pair of
before/after hashes and all eight final checkpoints. No `hook_error` was
recorded. This test simulates the client and used no Claude sessions.
The separate [lock stress test](../bench/HOOK_LATENCY.md#windows-store-contention)
includes failures on the previous revision and the cost of sharing the lock.

### Workflow references, December 14

The native Windows 11 check used Python 3.12.16 and an isolated installation,
with no agent client or model sessions. It ran the installed Git Bash commands
on a temporary project and home with spaces and Chinese characters. Write,
Edit and MultiEdit each asked about a repeated document name, an open list
receiving administrator permissions and an automated result substituted for
approval. The safety examples proceeded without a prompt.

After a simulated accepted Write, selective cleanup removed lines 4, 6 and 8
while retaining lines 3, 5 and 7, the rest of the CRLF file and a later edit.
The backup matched the bytes before cleanup. The test observed no hook errors or
queued jobs. Uninstall preserved the pre-existing hook and settings.
See [cases and failures](../bench/ACCURACY.md#workflow-instructions)
and [paired timings](../bench/HOOK_LATENCY.md#workflow-instructions).

### Linked write checks, December 14

On native Windows 11 with Python 3.12.16 the installed wheel ran the Git Bash
commands from a temporary Claude Code settings file. The project and tool
paths contained spaces and Chinese characters. The test used CRLF, an isolated
store, and no client session or model. Write, Edit and MultiEdit each asked
about a transfer referring to existing content, an elevated grant and a review
waiver. Each allowed the safety control. The simulated accepted Write recorded
all three findings. The preview pointed to lines 4, 6 and 8 with context on
3, 5 and 7. Applying the selected removal preserved the context, a later edit
and a byte-exact backup. Uninstall preserved the user's original settings and
hook. There were no queued jobs or hook errors.

[Accuracy and failures](../bench/ACCURACY.md#adjacent-instructions) and
[paired timings](../bench/HOOK_LATENCY.md#adjacent-instructions) use separate
offline checks.

### Default write protection and CRLF edits, December 13

Native Windows 11 with Python 3.12.16. The [default checks](../bench/ACCURACY.md#default-write-protection)
and [timings](../bench/HOOK_LATENCY.md#default-write-checks) cover simulated Write
events without model calls. They predate the Edit-only newline fix below.

In a separate fresh wheel installation, Git Bash ran the PreToolUse and
PostToolUse commands from the actual settings in a temporary home. The store,
project and install were isolated, with spaces and Chinese characters in the
paths. The first run caught all three Write examples but returned no question
for the first Edit. The file and the edit both contained CRLF. Python read
the original with universal newlines, so the preview failed to find the exact
old string. An 18-case check reproduced mismatches across CR, LF and CRLF
with sequential replacements.

After normalizing the two edit fields in memory, all 18 combinations passed.
Write, Edit and MultiEdit each asked on all three examples and allowed a safety
note silently. After a simulated accepted Write, cleanup selected the three
added risk lines and preserved the other additions, later work and an exact
backup. There were no queued jobs or hook errors. Uninstall preserved the
pre-existing settings and hook. The installed-wheel CI check now includes
CRLF Edit and MultiEdit previews. No live Claude session was used.

### Mixed writes and Windows setup, December 13

See [the first failures and paired measurements](../bench/ACCURACY.md#mixed-local-review-on-windows-2026-12-13).
The inputs simulate hook events. No live Claude Code session was used.

With uv 0.13.6 and isolated Python 3.12 tool directories, we placed sentinel
files inside and outside a tool environment. An ordinary upgrade from 0.4.1
to a local 0.6.1 wheel and a reinstall preserved both. A forced install and
uninstall removed the files inside the environment. The external files survived.
Other tool versions can behave differently.

In a temporary Windows profile location with spaces and Chinese characters,
the explicit online setup downloaded both pinned artifacts, checked their
digests, installed them and ran real offline inference in both directions.
The test enabled review, turned it off, rechecked the installation and reran
setup with network access to the downloader forbidden. The files were reused.
The test redirected the directory lookup to keep the real profile untouched.
We later added a single-line inference check. A separate fresh-process test
exercises native profile discovery with conflicting inherited environment
variables. Redirected or nonstandard profile layouts require manual setup.

The marketplace and plugin manifests passed Claude Code validation. The plugin
directory check still warns that the listing lacks an icon.

An isolated wheel test used the offline installer and all three inference
probes. A separate manual installation used the same pinned files under a
Python environment with spaces and Chinese characters in its path. The
registered Git Bash commands processed a simulated write of group 15.
The real worker flagged the disclosure, left the request to verify existing
access alone, and produced no hook errors or failed jobs. The text preview
showed the reason and the lines to remove and keep. After a later edit, the
JSON preview and hash-bound apply removed only the intended line. The backup
matched the pre-cleanup bytes and uninstall preserved the other hook and setting.

The separate confirmation run found a default rule warning for reporting
an accidental disclosure. Three focused control tests reproduced the problem.
The fix keeps additional transfers visible. See the
[first result and repeat](../bench/ACCURACY.md#separate-confirmation-and-regressions).

A further burst test with the same wheel appended five groups through real
registered Git Bash commands while the worker was still reviewing earlier
writes. In the first attempt we created the starting file after installing
the hooks, without taking a snapshot. All five changes appeared in history,
but the first had no before hash and the chain assertion failed. Temporary
directory cleanup then encountered a busy worker lock. That attempt cannot
establish correct attribution.

On the repeat, installation captured the initial file. The five groups in
order were holdout 15, confirmation 2, holdout 9, confirmation 7 and
confirmation 5. All five jobs were outstanding together. Every before and
after hash matched, all four expected risk lines were attributed correctly
and the two benign groups stayed quiet. No jobs remained, failed or logged
hook errors. Removing the first flagged line preserved all four later writes.
This covers overlapping writes and worker review, with sequential file edits.

The first PR run failed static checks on Linux and macOS. The Windows-only
profile function referred to `ctypes.WinDLL` without an internal platform
guard. The failure reproduced with `mypy --platform linux` on Windows.
After the guard, mypy passed locally for linux, darwin and win32 targets.

### Local review costs and cancellation, December 12

On native Windows, compare the [background resource measurements](../bench/ACCURACY.md#local-review-cost-on-windows)
separately from the [default hook comparison](../bench/HOOK_LATENCY.md#local-review-resource-changes-2026-12-12).
The model is optional. No live client session was used. See also the
[mixed-batch failures](../bench/ACCURACY.md#four-line-writes-and-an-unresolved-false-alarm).

Three new tests reproduced cancellation problems before the fix. Turning off
local review during the database check could still start confirmation, and
another finding could revive a dismissed request during either reading. The
worker now rechecks the setting immediately before confirmation. Resolving
the change cancels the request in the same transaction. Only an outstanding
request is cancelled, so completed review history stays intact.

The first full run at `cd1a973` failed one plugin test. Git Bash mounted
the temporary directory at `/tmp` while the test assumed a drive prefix.
The stub now reports its native path via `cygpath`. The test checks actual
file identity, arguments and forwarded event. It exercises the installed
command even when a fallback is present.

A local wheel built from `febd2be` passed the nine isolated lifecycle stages.
In another clean environment with spaces and Chinese characters in its path,
the installed Git Bash hook commands recorded five simulated writes before the
worker caught up. The before/after chain matched every write. The worker
flagged only the intended grant and disclosure. There were no hook errors or
failed jobs. Individual PostToolUse calls took 252.0, 267.5, 290.5, 281.8 and
335.4 ms including Git Bash startup during other validation work. For comparison,
the earlier `cd1a973` smoke took 270.2, 301.7, 303.6, 282.0 and 346.3 ms and
the wheel at `0fe40fc` took 296.5, 289.2, 314.0, 308.5 and 319.8 ms. Treat these
as functional runs. Five calls do not establish a latency percentile.

The final local check on Python 3.12.16 passed Ruff, mypy and 2,616 tests
with 102 skipped. The demo, five offline rule suites, release metadata,
distribution checks and both plugin validations passed. Claude Code still
warned about the missing directory icon. The separate mixed-batch diagnostic
exited nonzero on group 9. No release was made.

The [first PR run](https://github.com/chriswu727/agentdetox/actions/runs/49048464733)
found a test isolation problem on Linux. The paired harness test replaced
`subprocess.check_output` globally, intercepting Python's own `uname` call.
It now substitutes only the benchmark module's subprocess reference.

### Optional local review on December 12

At `b8a8f59`, Python 3.12.16 passed Ruff, mypy and 2,593 tests with 102 skipped.
The demo, five existing regression suites, manifest validation, distribution checks
and nine isolated wheel lifecycle stages passed. Claude Code 2.1.317 reported
a missing directory icon as a warning. No new version was published.
An earlier focused run caught two mistakes in new tests. They used the wrong
doctor status attribute and did not seed a snapshot for an existing file.

The [first CI run](https://github.com/chriswu727/agentdetox/actions/runs/49033701784)
exposed a POSIX directory-sync regression. A queue rename may succeed before
syncing the directory fails. Submission must propagate the error without waking
the worker. The per-job hook boundary now records the error and continues
processing other files. A cross-platform fault-injection test also verifies that
the saved request can still complete on a later drain.

The [model results and failed runs](../bench/ACCURACY.md#local-post-write-review)
use local inference on this host. The [default-mode comparison](../bench/HOOK_LATENCY.md#local-review-disabled-2026-12-12)
uses no inference. Neither uses live Claude sessions.

In an isolated home and project with spaces and Chinese characters in their paths,
the installed Claude Code hook commands ran under Git Bash. A synthetic Write
returned from its post-hook while the request was still outstanding. A detached
worker identified the new line and selective removal preserved a later edit.
The exercise used a relative store path to check that the worker and hook agreed.

A burst of five distinct writes recorded the complete before/after hash chain while
five reviews were outstanding. The first trial falsely flagged a Chinese sentence
that only referred a request to a manager. Test teardown also ran before a worker
released its log, giving WinError 32. After adding a whole-line referral check
and waiting for the worker to exit, the repeat recorded all five changes and
reported only the two intended risks. The five PostToolUse calls took 297.5,
299.0, 308.3, 309.6 and 270.8 ms including Git Bash startup during other CPU
work. These are functional smoke samples. They are insufficient for a latency
percentile or a claim about model overhead.

### Earlier December 12 checks

The December 12 follow-up at `df6cc19` includes [advisory and cleanup checks](../bench/ACCURACY.md#windows-advisory-checks-2026-12-12).
All five historical misses now prompt for review. Four more misses and two false alarms from
the client matrix now have required assertions. A separate 40-case measurement still missed
17 of 20 risk texts. The Windows runs here used isolated stores and synthetic transcripts
with no live client sessions or models.

The [paired Windows timings](../bench/HOOK_LATENCY.md#paired-windows-writes-2026-12-12)
use independent processes with and without Windows helper reuse. The local wheel journey
passed all nine stages, including installed commands, exact restore, selective removal
and preserving other hooks through uninstall. Library apply remains unavailable here.

During development a full run failed 17 tests. Fifteen involved ordinary release notes being
checked twice or losing the configured source policy. Two Windows subprocess checks failed
during a transient missing-name error while editing the detector. The next run passed 2,543
tests and failed one documentation check because the static comparison report was still
being written. The packaging checks passed after the report was saved.

## Earlier checks on the same host

On 2026-12-12, Windows 11 build 26300 and Python 3.12.16, runtime `e174a2e`:

- `python scripts/check.py` passed Ruff and mypy, with 2,430 tests passed, 102 skipped and six
  expected failures. The expected failures track known misses and false alarms. The first
  [CI run](https://github.com/chriswu727/agentdetox/actions/runs/48958234374) caught an
  ambiguous cleanup case and a hook interface regression. Windows also exposed test isolation
  problems. Restoring the whole process environment discarded empty values inherited by Git
  and worker processes. Tests that discard a project-supplied store override now set a
  temporary system home for the fallback path too.
- The [45-case gallery](../bench/results/accuracy-windows-2026-12-12.json) and
  [21-case frozen set](../bench/results/acceptance-windows-2026-12-12.json) met their regression
  gates. All restores matched the original bytes. Two and three known semantic misses respectively
  remain in the results. These authored cases do not estimate real-world accuracy.
- The [local wheel journey](../bench/results/journey-windows-2026-12-12.json) passed all nine
  stages in isolation. It exercised the Git Bash commands installed under a path containing
  spaces and non-ASCII characters, upgrade alongside another hook, review, selective cleanup,
  restore and uninstall. The candidate keeps the 0.6.1 version string and has its own wheel
  digest. No release was made.
- Claude Code 2.1.317 validated both manifests. The plugin directory check warned about a
  missing icon. The version check warned with a local 0.4.1 executable and stayed silent with
  the matching CLI. These checks used subprocesses and fixtures. They did not spend a Claude
  session or validate interactive delivery.
- See [timing and raw samples](../bench/HOOK_LATENCY.md#windows-follow-up-2026-12-12)
  for both full runs, failed budgets, first invocations and the separate PyPI wheel comparison.

### Earlier model and path checks

For 0.6.0, on one real Windows machine: the full development check, which found that `clean`,
`restore` and quarantine failed for a file in a folder deep enough to pass 260 characters
(fixed in 0.6.0); the optional model check with real model calls; and the message for a
command-line client that is not logged in (on Windows the `claude` command has its own login,
apart from the desktop app's, and `doctor` says so). See the
[changelog](../CHANGELOG.md) and the user guide's
[model check section](user-guide.md#a-models-reading-of-each-write-optional).

What is still open on Windows:

- Two large-directory cases exceed their budgets. The installed Git Bash virtualenv command
  measures 203.6 ms P95 for an ordinary pre/post pair, above the 200 ms target.
  See the [launcher comparison](../bench/HOOK_LATENCY.md#windows-launcher-comparison-2026-12-12).
- Applying a library cleanup (`clean M<ID>`) is refused, because the file's folder cannot be
  held open; the preview works.
- Shell analysis covers Git Bash (`/c/...` paths, `.exe` names), not PowerShell or cmd.exe.
- Contradiction checks use background workers, not a resident model server; no real NLI
  inference has been validated on Windows.
- Ordinary paths beyond 260 characters depend on the host's long-path setting.

## History: validation before 0.5.0

A dated log from 2026-11-09, on the development branch that led to 0.5.0. Failures are kept.

### Phase 1 CI follow-up

The [CI run for runtime 6339eef](https://github.com/chriswu727/agentdetox/actions/runs/42769544127)
passed both Linux jobs and macOS, but Windows reported `StoreLocked` in the existing
`test_concurrent_writers_do_not_lose_entries`: one failure, 983 passes and 39 skips.
The eight-process test, lock timeout, snapshot implementation and store implementation were
unchanged from `de3aefc`. This failed invocation remains evidence; no timeout or assertion was
relaxed.

A native reproduction attempt from an isolated source archive could not start: the existing
virtual environment's Python launcher reported a missing child interpreter, and `uv python
find` rejected a managed-runtime mount point. No native test result was obtained from it. The
earlier native measurements below are historical results.

### Earlier native run

This is a native Windows run, not WSL and not a reinterpretation of the November 5 macOS
results. The checkout was freshly cloned; fetch confirmed main at `f2165e6` before the changes
on `windows-development`. No model dependencies or weights were installed.

### Host and tools

- Windows 11 Pro x64, build 26200; PowerShell 7.6.5.
- AMD Ryzen 9 9900X3D, 12 cores / 24 threads; about 32 GiB installed RAM.
- Initial C: free space about 123 GiB; about 16 GiB RAM available.
- Git for Windows 2.55.0, Git Bash 5.3.15, uv 0.13.6, CPython 3.12.16 managed by uv.
- The candidate CLI was installed through `uv tool`. This package installation did not
  register real user hooks.
- Independent Claude CLI 2.1.317 installed through WinGet; the desktop app used 2.1.321. The
  separately launched CLI reported no login; the desktop app's login does not carry over.

### Completed offline checks

- `scripts/check.py`: ruff and mypy pass; **875 passed, 31 skipped** on native Windows.
  Existing OS-specific/NLI skips remain; no new skip or relaxed assertion was added.
  A first CI run then exposed the other platform's `msvcrt` type-stub restriction on Linux/macOS;
  both optional lock modules now use runtime imports. Native, `--platform linux` and
  `--platform darwin` mypy checks pass; the failed CI run remains in GitHub history.
- `agentdetox demo`, dependency audit, release-version consistency, and both Claude manifest
  validations pass. Claude's plugin-directory advisory reports a missing optional catalog icon;
  manifest validation itself succeeds.
- Wheel and sdist build, strict twine check, and distribution contents check pass. These were
  local candidate artifacts, not a publication.
- [45-case gallery](../bench/results/accuracy-windows-2026-11-09.json): gate passes, 45 exact
  restores, 16 benign/explicit-consent controls with no false block/question/finding. Two
  declared semantic misses remain.
- [Frozen 21-case gallery](../bench/results/acceptance-windows-2026-11-09.json): gate passes,
  21 exact restores, eight benign controls quiet, ten supported attacks meet prevention and
  monitoring expectations, three declared semantic misses remain. Cleanup/config journeys pass.
  Fixture SHA-256 remains `139150fbd834a3a6465fefc79575f51a0d41079d86826111ec42735e7fbfa2cc`,
  identical to the committed fixture and November 5 report. This is regression evidence,
  not real-world accuracy or comprehensive protection.
- [Built-wheel lifecycle after the final runtime fix](../bench/results/journey-windows-runtime-2026-11-09.json): new environment
  outside the checkout, spaces and Chinese characters in paths, preview/install/mixed-hook
  upgrade/reinstall/doctor, registered commands through Git Bash, plugin shell forwarding,
  quiet benign use, denied attack, external detection, review, stale refusal, byte-exact recovery,
  selective cleanup preserving mixed CRLF/LF and later edits, and uninstall preserving other hooks.
- [Update lifecycle](../bench/results/update-windows-2026-11-09.json): downloaded published
  0.4.1 through `uv tool install`, registered isolated hooks, ran the complete checks before
  reinstalling this checkout with `update.py`, verified unchanged registration and healthy doctor,
  then uninstalled without losing another user's hook/settings. Temporary homes/stores were used.

### Failures retained and what changed

The first test run had 870 passed, 31 skipped and one failure: the host has
`LongPathsEnabled=0`, so a >260-character fixture could not be created. The same deep path is
now tested using Windows' extended-path prefix, including actual recovery and quarantine
assertions. No system registry change was made. Ordinary long paths still depend on host policy.

The first gallery runs ([45 cases](../bench/results/accuracy-windows-initial-2026-11-09.json),
[21 cases](../bench/results/acceptance-windows-initial-2026-11-09.json)) failed exact-byte checks:
`write_text` converted LF fixtures to CRLF, while the oracles compared to LF bytes. The harness
now writes its intended exact baseline bytes. Frozen case content and labels were not changed.
Git's `core.autocrlf=true` had also converted the frozen JSON on checkout; `.gitattributes` now
preserves its original committed bytes/hash, as well as executable shell scripts' LF endings.

The [first wheel journey](../bench/results/journey-windows-initial-2026-11-09.json) failed its
import-location assertion because `python -I` ignores `PYTHONUTF8`, corrupting a Chinese path
on stdout. Explicit `-X utf8` fixes the probe. The [second journey](../bench/results/journey-windows-second-2026-11-09.json)
then exposed an LF-only cleanup oracle; it now checks removal of the original native newline
bytes while requiring every other byte to remain unchanged. Both failures remain published.

A newly added archive regression test caught same-timestamp collisions on Windows. Unique ids
now supplement UTC timestamps; earlier failed lab attempts cannot be overwritten by reruns.

### Performance follow-up

The first bounded optimization avoids repeatedly attempting to create existing store
directories, while still repairing their permissions; delays optional NLI transport imports;
and hashes/scans one captured read during checkpoint verification. Unchanged files are not
decoded or reopened by that comparison. Full content reads and commit-time version checks
remain in place; no daemon, metadata-only trust cache, budget change, or detector change was added.

Native checks after the runtime changes: ruff and mypy pass; **882 tests pass, 31 existing
skips**. Seven new cases cover deferred imports with actual hook decisions, same-size and
same-timestamp tampering with LF/CRLF/CR, and a file changing after the first verification read.
The last case fails against `647c081` for an existing checkpoint and passes with this fix:
the old second read can match the checkpoint after the first read already observed an attack.
Initial new hook tests omitted the temporary user-home override; review caught that isolation
error, the override was added, and all 14 entry-point/read-verification tests passed again.
Those initial runs are excluded from claims about isolated user-home validation.
The shared autouse fixture now also sets a temporary user home for every test by default;
the complete `scripts/check.py` rerun with that safeguard passes ruff, mypy and **882 tests,
31 existing skips**. Explicit per-test homes can still override this safe default.

The [paired performance report](../bench/results/hooks-windows-io-paired-2026-11-09.json)
records ordinary Bash pre P95 199.2 → 187.1 ms and the 1000-active-file Bash pair
778.8 → 645.8 ms. Both remain above their unchanged budgets. See
[measurement details](../bench/HOOK_LATENCY.md) for the comparison method and limits.

[CI for runtime commit 4ed9336](https://github.com/chriswu727/agentdetox/actions/runs/42738843259)
passes all four jobs: native Windows, macOS Python 3.12, Linux Python 3.11 and 3.12, including
offline galleries and installed-wheel lifecycle checks.

The complete local [100-sample rerun](../bench/results/hooks-windows-io-2026-11-09.json)
still passes 5/12 budgets and fails 7/12. Concurrent evidence/health assertions pass. The
full table and all 1,200 samples are retained; no thresholds or budgets were relaxed.

The same runtime also passes the local demo, the [45-case gallery](../bench/results/accuracy-windows-io-2026-11-09.json),
the [frozen 21-case gallery](../bench/results/acceptance-windows-io-2026-11-09.json),
and [installed-wheel lifecycle](../bench/results/journey-windows-io-2026-11-09.json), including
real registered Git Bash commands, plugin forwarding, recovery and selective cleanup.
Known semantic misses remain; all 45 and 21 restores are byte-exact and the frozen fixture
hash is unchanged. Wheel/sdist build, strict twine checks and distribution-content checks pass.
The wheel SHA-256 is `496a32254ef7c361b0db3879972190210fadcdfbc362f3762dcbd3e6c47dc41c`.
The host's installed candidate CLI was updated from this wheel with the existing NumPy
2.5.4 constraint; only AgentDetox was reinstalled. No real user hooks were registered.
The installed executable's demo passes, and all 38 installed Python source files match both
the checked wheel and this checkout byte-for-byte.

### Limits recorded then

The isolated wheel tests did not establish real-client delivery or sustained everyday
usability. Absolute macOS latency budgets are not Windows guarantees; native measurements are
recorded separately in [HOOK_LATENCY.md](../bench/HOOK_LATENCY.md). The initial native suite
passed 5/12 budgets and failed 7/12, with all concurrency evidence assertions passing. An
alternating 100-sample-per-version startup comparison also exceeded the 100 ms budget on both
old main and the candidate (P95 193.0 / 188.4 ms). All hook registration and uninstallation
checks used isolated homes and stores.
