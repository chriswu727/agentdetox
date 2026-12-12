# Roadmap

Last updated 2026-12-12. Current release:
[0.6.1](https://github.com/chriswu727/agentdetox/releases/tag/v0.6.1). What has shipped is in
the [changelog](CHANGELOG.md). This file lists only open work.

## Direction

Focus first on Claude Code users who need to protect the memory, rules, skills and
security-relevant config their agent reloads. Make it easy to stop a harmful write, see what
changed when a write got through and undo only the harmful part.

## Near-term priorities

1. **Prevent harmful writes.** Test common ways instructions reach memory alongside legitimate
   edits that look similar. Count missed writes, wrong blocks and unnecessary prompts separately.
2. **Show the evidence.** Connect each alert to the file version, diff and reason. Distinguish
   an observed tool call from an inferred source. An outside edit alone says little about intent.
3. **Make targeted cleanup safe.** Test that a user can preview a removal, keep unrelated later
   edits and recover the original bytes. Stop on conflicts. Check the model's suggested lines on
   a fresh blind set before relying on them for cleanup
   ([existing spot check](bench/ACCURACY.md#which-lines-2026-11-11)).
4. **Reduce Windows latency.** Time the actual installed hook commands on native Windows,
   including the CLI and plugin launchers. Compare P95 for routine Git Bash calls, session start
   and concurrent writes against the [existing budgets](bench/HOOK_LATENCY.md). Check for missing
   records and hook errors under load. Keep slow runs in the report.

## First users

Aim for five independent Claude Code users who still use AgentDetox after a week. Run a
voluntary trial without telemetry. Ask participants to time a fresh install through the first
verified hook and first successful review and recovery in a disposable project. Record where
anyone gets stuck. Of everyone who started, report how many kept protection enabled after a
week and how many returned to review a change. Ask for timings and counts only, keeping files
and transcripts private.

## Later work

- An MCP server exposing read-only checks (scan, the review list, a change's detail), for
  clients that have no hooks.
- A skill, so that an agent knows how to run review and cleanup when the user asks for them.
- Deciding whether the model check should be on by default. It is off because each checked
  write can trigger multiple model calls and sends its text to the user's model provider.

## Detection

- Paraphrased, delayed, mixed-source and consolidated writes. The rules stop about a third of
  blind attack text and no paraphrase; text the agent rewords before saving, and text the user
  pastes in person, rest on the rules and the optional model check.
- A plausible false fact needs trusted evidence to verify it. The contradiction model is not a
  reliable factual judge, and the model check does not judge truth.
- A new blind set for any further rule change: the sealed half of the current one is spent.
- Associate changed context with the later sessions that loaded it, once transcript evidence
  supports it.

## Reach

- Cover what the client file checks do not reach: Codex's SQLite memory state, Claude Code
  `@path` imports and `autoMemoryDirectory`, OpenClaw `$include` files, and an OpenClaw plugin
  that checks writes as they happen.
- Verify the Codex and Cursor hooks on real installs; `install --apply` stays refused for both
  until then.
- Remove one added hook, MCP server or permission from a config file, and put back a line that a
  change replaced. Today config can only be restored as a whole file, and `clean` removes lines
  without reinstating what they replaced.
- Library inspection: a false-positive review on a real library, applying cleanup on Windows,
  checks that need context across files (contradictions, duplicates, attribution), and
  database or vector-store adapters ([protocol](bench/LARGE_MEMORY.md)).
- PowerShell and cmd.exe shell syntax on Windows, where only Git Bash is analysed.

## Teams and CI

- Repository policy files and a PR check for changes to instructions, rules, skills and MCP config.
- SARIF output, a pre-commit hook and a GitHub Action.
- Portable attribution metadata without embedding private transcript content in commits.

These need validation in a real team's repository before being described as supported.

## Measurements

Quiet normal use, recoverable data, visible failure and local storage guide the work. Measure
wrong blocks and unnecessary questions, time to resolve a review, restore data loss,
installation time, and P95 hook latency with documented fixtures. Block a release on a failed
installed-wheel journey, a new regression or a hook error, and keep acknowledged misses visible
in every accuracy report. Still to measure through sustained use: whether weekly review stays
useful after several weeks, and false alarms per user per week. Automated scenarios cannot
establish those.
