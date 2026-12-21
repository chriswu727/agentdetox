# Privacy

AgentDetox runs locally without telemetry or an AgentDetox account. It sends no files
to an AgentDetox service. One optional check, off by default, sends file text to a model
through your own Claude Code. The demo disables both optional model checks.

Windows Claude Code hooks may pass the event and reply through a local named pipe to a
short-lived Python helper running under the same login. The helper inherits the launch
environment. It opens no network port and writes no event spool files. It exits after
60 seconds idle. Set `AGENTDETOX_WARM=0` before starting Claude Code to disable reuse.

## Network access

The optional Claude check described below uses your Claude Code connection.
The following operations can download software on request.

- `agentdetox fetch-models` downloads the contradiction model from Hugging Face.
- `agentdetox setup-local --download` contacts GitHub and Hugging Face and their
  download hosts for a fixed Windows runner and model. These requests include no
  review text. Use `--from-dir` to install from local files or `--check` to test
  existing files offline. Hooks never trigger these downloads.
- `scan` with the `st` extra downloads its embedding model from Hugging Face on first use.
- The Claude Code plugin, when no `agentdetox` command is installed, runs its pinned release
  through `uvx`, which downloads it from PyPI.

## Local review after writes

The experimental `semantic` setting defaults to `off`. With `record`, the worker sends
added nonblank lines to the installed local llama.cpp process over standard input.
They can include secrets. AgentDetox supplies no transcript, file path, provider key
or prompt file to that process. It requests offline operation and discards diagnostics.
You are trusting the executable, its libraries and the model. Managed files remain
in Windows Local AppData after uninstalling the tool. Results keep a status and
line/category pairs with the original record.

Copy prompts and review text shorten source labels to a tool, host or file name.
For an instruction that shares a destination with recent tool output,
or a change to a prior restriction, the ledger can store a SHA-256 fingerprint
of the action line with the finding ID. When line attribution is available,
the ledger also lists the IDs of findings where the target matched tool output.
For a named recipient, the action ID incorporates a hash of the name and
destination so a different address requires a separate decision.
This adds no transcript excerpt, target address or tool arguments.
For cross-session matching in the development version, a project
`CLAUDE.md` or default auto memory `MEMORY.md` change can also retain
SHA-256 fingerprints of an address, account or key identifier, a ticket
or alias, a recognized role, short qualifying identifiers shared by the
note and tool result, the line and the tool origin. A role comes from
a small vocabulary and is easy to guess from its fingerprint. Descriptive
matches use the existing file snapshot. Auto memory references include a
fingerprint of the project path. Other fields identify the reference
type, tool category, source allowlist ID and earlier change. They travel with the local
history. Unchanged references can carry forward to another version.
Fingerprints can be compared against guesses. The existing file snapshots
still contain the actual text. This check does not open past transcripts.
The diff, stored
records and JSON output can still contain sensitive text. Inspect them before sharing.

## What the optional model check sends

The check is off by default. Two actions can send text from memory, rules and skill files
to the model used by your local `claude` command, under that account and its provider's terms.
AgentDetox has no server in between. Config files are never sent.

- `agentdetox config judge ask` or `record` enables checks on the text each write adds.
  At session start, the check also covers up to eight files changed outside the agent.
  It sends the added text for a known file or the whole text for a new one.
  `agentdetox config judge off` stops these automatic checks.
- `agentdetox agent inspect --judge` requests a check of whole files in scope on that run,
  even when automatic checks are off.

Each text sent for a verdict goes in **one to four calls** of up to 16,000 characters each.
Adjacent parts repeat 1,000 characters. Texts over 61,000 characters are flagged without
sending any part. The first flagged part may be sent once more with line numbers to locate
the finding. The check skips texts already allowed or still in the flag cache.

AgentDetox keeps the category and up to five flagged lines in `judge-flags.json` in its store.
For the first failed verdict call per text, it records a `hook_error` in the event log, which
can include up to 200 characters of the client's output. This also applies when another
part was flagged.

## What it reads

- The files it watches: the agent's memory, instruction and rules files, skills and config.
- Only when you run `agentdetox library scan <folder>`: the names of everything in that folder
  and the content of its `.md`, `.markdown`, `.mdc` and `.txt` files up to 1 MB each. Links are
  not followed. Cleaning a library file stores the versions before and after in `objects/` and a
  quarantine copy, as any recovery does.
- For the provenance check, the end of the current Claude Code session transcript (at most the
  last 4 MB), to compare a memory write with what the agent read in the last three of your
  prompts. The transcript is read, not copied.

## What it stores

Everything lives in `~/.agentdetox` (or `AGENTDETOX_HOME`), private to your user (0700, files 0600):

| Path | Contents |
|---|---|
| `objects/` | Full copies of each watched file at its last trusted version, and of the earlier versions the ledger refers to, named by hash. These include settings files, so any secret written in them (an MCP server's token, say) is copied too |
| `state.sqlite3` | Transactional checkpoints, observed and accepted hashes, changes and per-line attribution evidence, findings and review state, hook events and recovery operations. Shell start states store scoped paths, hashes, file kinds, permissions and tool/session ids until completion. No shell command text is stored by this observation feature |
| `state.v1.sqlite3` | Pre-0.4 metadata database retained when format 1 upgrades to format 3; keep it with the corresponding content objects for a 0.3.x rollback |
| `baseline.json`, `ledger.jsonl`, `events.jsonl` | Original pre-0.3 files retained unchanged after a successful migration. No longer the authoritative store |
| `quarantine/` | Unique recovery backups and manifests; never automatically deleted |
| `events-fallback.jsonl` | Events written while SQLite was unavailable; retained until `health acknowledge fallback` moves them to an acknowledged archive |
| `sqlite-migrated` | Marker preventing a deleted database from silently reimporting stale legacy files |
| `background/` | Durable contradiction jobs containing earlier text and captured bytes, or local review requests containing paths, change id and hashes. Includes retry metadata and retained failures. Private files are removed after completion or retention expiry |
| `pending/` | Legacy contradiction jobs used by 0.4.1; the worker since 0.5.0 adopts them into `background/` |
| `judge-flags.json` | Since 0.6.0, only when the model check has flagged something: for each of the last 5,000 flagged texts, an id derived from it, the category and up to five of its lines the model pointed at, each cut to 300 characters |
| `library.sqlite3`, `library.inventory` | Since 0.5.0, only after `agentdetox library scan`: for each folder you scanned, its path and filesystem identity, every candidate file's relative path, size, content hash and state, per-folder counts of excluded files by extension, run history, and for each finding its id, rule, severity, message, an excerpt of at most 200 characters and line numbers (at most 50 findings per file), and for each finding you dismissed its id, the content hash and detector it was dismissed for, the time and your note of at most 200 characters. No file content beyond those excerpts. The marker file lets a deleted inventory be reported as lost |
| `library.log`, `library.lock` | The detached scan worker's start, finish and error lines, and the lock that allows one scan at a time |
| `config.toml`, `allowlist.json` | Your settings and the ids you allowed |
| `daemon.log`, `*.lock`, `nli.sock` | The model server's log, locks and socket |

Unfinished shell start states expire after 24 hours at the next observed shell start. Hash-addressed
content referenced by a start state survives GC until completion or expiry. These copies can include
configuration secrets under the same private-store permissions as other snapshots.

Since 0.5.0, background work is attempted at most three times before being retained
as failed. Waiting jobs expire seven days after enqueueing, and failed jobs seven days after
their last modification, when a worker next prunes the queue. Expired waiting jobs produce an
event; expiry does not mean a successful check. The queue caps waiting and failed jobs together
at 500 (concurrent submissions may briefly exceed this); a rejected submission records a hook
error. Contradiction jobs contain full text. No queue contents are sent to a provider.

Copies that neither back a watched file nor a ledger entry are deleted once a day; quarantined files
are not. History grows until you explicitly run `history prune --older-than 90d --apply`. Preview first
without `--apply`. Pending findings, accepted versions, latest records and unresolved hook errors
are retained. Original migration files and quarantine backups remain until you delete them.
`agentdetox export --format jsonl` exports change records, including attribution and file paths;
it is not a complete backup. Back up the entire store for recovery.

## Removing it

`claude plugin uninstall agentdetox@agentdetox` or `agentdetox uninstall claude-code`, then `agentdetox daemon stop`,
`uv tool uninstall agentdetox`, and delete `~/.agentdetox`. Deleting the folder also deletes the
quarantined files.
