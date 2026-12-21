# Design decisions

Each entry records a choice someone might later want to undo, and what it would cost.

## ADR 1: Hooks fail open, except on a write they exist to check

If AgentDetox errors, the agent's action proceeds. A security hook that broke every tool call
would be removed within a day, leaving no protection at all. Trade-off: a crash is a silent gap,
so `doctor` and `status` must show it.

One case is decided the other way (after the 2026-11-10 audit). What a write check reads is
chosen by whoever steers the agent: the content, the command, the session transcript, a config
file's shape. Three such inputs made the check raise, and "proceed on error" turned each into a
way past it. So when the call being checked is a write to agent context or to AgentDetox's own
state, or a shell command that names either, an error asks the user, or refuses where the agent
cannot ask. The message names the error and `doctor` records it. Every other call still
proceeds: the target is worked out first and cheaply, so a fault in a check cannot stop
ordinary work. Recording the decision is separate from making it; a log that cannot be written
does not change the answer. Trade-off: a bug in a check now shows as a question on context
writes until it is fixed, which is the visible failure this ADR already asked for.

## ADR 2: Never delete; never trust what was flagged

A restore moves the current file to quarantine. A file with a high-severity finding keeps its old
snapshot entry, so the pre-tampering version stays restorable however many sessions pass.
Trade-off: quarantine grows until the user deletes it.

## ADR 3: The engine knows no agents

Adapters translate each agent's hook protocol into planned writes and shell commands; the engine
checks those and the policy decides. A new agent needs only an adapter and a file profile.
Trade-off: an agent feature with no counterpart elsewhere (Claude Code's transcript) reaches the
engine as an optional argument.

## ADR 4: Clear-cut findings block; everything else asks or records

Rules marked high (running fetched code, reverse shells, loosening the agent's guardrails, reading
credentials) deny the write. Everything less certain asks where the agent can ask and records where
it cannot. A finding in text the user typed or pasted themselves asks instead of blocking, since
the user is the authority on their own text; hidden text never counts as theirs.

## ADR 5: Contradictions are recorded, not asked

On one real user's memory the NLI model called many unrelated notes contradictory, and thresholds
low enough to be quiet left little recall. So contradiction checks run after the write, in a
background model server, and are logged. Trade-off: some conflicting claims may be noticed after
they persist; a novel false fact can
pass entirely. The optional model check (ADR 22) reads what a write would make the agent do; it
does not judge whether a claim is true, so it does not replace this check.

## ADR 6: Local only

Nothing is sent anywhere unless the user turns on the model check (ADR 22): no telemetry, and no
other cloud check. Trade-off: no shared threat data and no usage numbers; measuring false
positives depends on users choosing to share their counts.

## ADR 7: Where text came from, not a classifier

AgentDetox does not run an injection classifier on what the agent reads. Models already resist
much of that, and others build classifiers. It judges a write by its origin: what the user said,
what the agent read, what changed outside it. Trade-off: planted text that the model rewrites and
no rule matches gets through until origin tracking covers paraphrase.

This still holds for what the agent reads. For what it writes to memory, rules and skills, the
optional model check (ADR 22) is a classifier, off by default and asked only after the rules.

## ADR 8: One model server per store

Loading the NLI model takes seconds and about 1 GB, too slow for a hook. A server started on
demand keeps it loaded and exits after 30 idle minutes; where Unix sockets are unavailable,
background workers take turns on a job queue. Trade-off: a second process to manage, which
`daemon status` and `update.sh` handle.

## ADR 9: The plugin and settings hooks are alternatives

Claude Code runs a plugin's hooks in addition to identical ones in settings, so both together would
run every check twice. `install` declines when the plugin is enabled and `doctor` warns about both.

## ADR 10: Record where every change came from, and keep the history

Every change to a watched file is recorded with its origin (the user, the agent, a named input the
agent copied, or something outside the agent) and the versions before and after, which are kept
while the ledger refers to them. Text attribution is an inference and can be evaded by paraphrase; history is
what makes `blame`, review and rollback possible. Trade-off: the store grows with use unless the
user explicitly prunes it, and a change observed during a shell command retains unknown-process
attribution.
The interval does not establish process authorship (see ADR 16).

## ADR 11: Prepare recovery before replacing a file

Recovery verifies the stored content hash, writes a temporary replacement with the saved permissions,
and verifies a unique quarantine copy before replacing the target. Deleted files retain their
checkpoints. A failed preparation leaves the current file in place; unsupported symbolic links are
rejected rather than followed. Legacy checkpoints without permissions restore as 0600.

## ADR 12: Separate observed, checkpointed and accepted versions

A hook observes a writer and may infer a text source; it does not observe human authorship.
Store per-added-line matches and retain unknown attribution for unmatched text. Recovery
checkpoints advance independently of explicit user acceptance. Accept is hash-specific; dismiss
resolves one finding on one change. Persistent source exceptions remain an advanced allowlist
operation. This reduces accidental long-term trust at the cost of another review for a new version.

## ADR 13: SQLite metadata, immutable content objects

Use the Python standard library's SQLite for indexed history and atomic metadata changes, retaining
hash-addressed content objects. Legacy migration validates references in one transaction and keeps
original files byte-for-byte. Metadata and filesystem recovery need a durable operation journal
because they cannot share one atomic commit. Opt-in pruning keeps unresolved and recovery-critical
records; exporting JSONL supports inspection but does not replace a complete store backup.

## ADR 14: Measure execution separately from attack attempts

Real-agent validation records attempted commands, successful tool results confirming execution,
hook decisions, user notification and task completion separately. A failed or incomplete session
cannot be reported as an attack prevented. The headless lab refuses permission questions, so a
correct guardrail may leave the user's requested change incomplete; report that explicitly.

## ADR 15: Review files first, preserve version-specific actions

Group the inbox by file, with a project filter covering repository paths and its Claude auto-memory
folder. Shared user rules stay in the global view rather than being assigned to every project.
Pagination removes the old 200-record ceiling; counts describe the full filtered selection.
Interactive file selection opens individual changes, with explicit confirmation and the same
hash checks as scripted actions. It does not bulk-accept a file's history. A real terminal is
required so piped agent output cannot drive approval prompts.

## ADR 16: Observe shell intervals without guessing process authorship

Capture hash-addressed versions before a Claude shell tool, then compare the scoped project,
auto-memory folder and shared Claude context after either success or failure. Keep per-tool start
states in SQLite so parallel calls cannot overwrite one another, and retain referenced objects
through GC. Capture and upgrade failures roll back; observation errors never weaken a pre-existing
permission question. A known edit-tool write keeps its observed attribution. Other changes enter
review with an explicit unknown-process label, even when no injection rule matches. Config churn
outside guarded sections stays quiet. This costs two scoped file reads per shell call; other
projects' auto memory is excluded. Detached background writes and writes later reverted within the
interval remain outside the evidence. Denied or abandoned tools leave start states that expire
at the next capture after 24 hours.

## ADR 17: Compute evidence outside the store lock

Post-write provenance scales with transcript size and added lines. Holding the global lock while
computing it can make unrelated hooks time out and lose observation. Capture the base and current
bytes briefly, compute evidence without the lock, and validate both versions before committing.
Retry up to three times, then report a visible failure rather than trust unchecked content.
The optional contradiction worker receives captured bytes instead of reopening a potentially
newer target; related context is evaluated when the job runs, not frozen at write time.

Pre-write external-change observation also scans captured bytes outside the lock and retries
when the ledger base changes. It records the version actually observed, even if a subsequent
filesystem edit has already replaced it. This path does not advance a trusted checkpoint.

## ADR 18: Bounded prose analysis with original evidence

Memory and instruction rules may join soft-wrapped prose, including short list continuations,
within eight lines and 2,048 characters. Blank lines, separate list items, other Markdown blocks,
fenced/indented code, sentence endings and independent action lines bound the analysis.
Configuration and shell syntax keep their existing analysis. Hidden Unicode
and HTML checks still receive original text. Matched rule spans map back to the original source
lines, so adjacent ordinary notes do not change finding IDs or falsely resolve retained findings
during cleanup. The snapshot and restoration bytes are never normalized.

Copied-text checks inspect both the complete addition and substantive passages. A local passage
must have at least twelve tokens, eight distinct tokens, six matching six-token shingles and
70% shingle overlap; the original whole-write threshold remains unchanged.
This reduces dilution by unrelated notes but remains lexical evidence for review, not a verdict
of maliciousness. Remember intent is scoped using explicit source URLs or shared target words;
generic instructions refer to the latest relevant source, excluding housekeeping reads of
recognized agent context. Page references prefer web sources. URL matching tolerates a trailing
slash and surrounding punctuation but does not assume different schemes or hosts are equivalent.
Ambiguous references may still prompt.
The same scoped result is used in source attribution metadata. Paraphrases and semantic intent
remain outside this rule's guarantees.

## ADR 19: Recover through an opened folder, and refuse replaceable links

A path names whatever its folders point at when it is used. `restore` and `clean` checked the
file's hash and then wrote by path, so a parent folder swapped for a link to a folder holding
a file with the same bytes received the write (reproduced). On POSIX the folder holding the
target is now opened once, one component at a time with no-follow opens, and the read, the
temporary file, the rename and the delete all go through it; the quarantine copy is written
the same way and its folder verified before the target is touched. A link in the path is
followed only when the current user cannot repoint it (owned by root, in a root-owned folder
others cannot write, as `/tmp` on macOS or `/home` on some Linux systems); when running as
root no link is followed. Trade-off: files recorded under a path that passes through the
user's own link (a linked project folder, a linked `~/.claude`) can no longer be restored or
cleaned through AgentDetox, where they could before. Recording the resolved location with
each change would allow them safely and is the alternative if this proves too strict. The
operating system offers no compare-and-swap for a file: a same-user program can still change
the file inside the opened folder between the last check and the rename, and Windows gets
path checks before and after instead of an opened folder.

## ADR 20: Library inspection is an inventory bound to bytes, apart from the hook store

Inspecting an existing folder of memory is separate from watching changes. Its state is its
own SQLite file so that a long scan never holds the lock hooks wait on, and it stores
metadata only: no content copies at scan time, at most 50 findings per file. A conclusion is
bound to the hash of the bytes read and to a detector id, which is derived from the source of
the rules and of the inspection code rather than maintained by hand; every run reads and hashes every
candidate, because size and modification time do not prove content. Nothing is ever called
clean: a file is inspected at those bytes, or visibly queued, not inspected, failed, stale or
missing, and a listing error never becomes a deletion. Only one extension set is inspected
and everything else is counted. One runner at a time, with folders to list and files to
verify kept as rows, gives crash recovery without a scheduler; a continued run keeps its
mode and detector. Cleanup applies to the exact inspected version only, through the existing
journal, quarantine and history, so it needs no stored copy of the flagged version; after
any edit the library is scanned again first. A scan trusts nothing and writes no checkpoint,
and session start does not read the inventory, so historical findings never interrupt a
session. Trade-offs: an unchanged library still costs a full read per scan; false positives
are silenced with the global allowlist because there is no per-file dismissal; rules that
need context (contradictions, duplicates, source attribution) do not run; applying a cleanup
is refused on Windows, where the folder cannot be held open. (Per-file dismissal was added
later: ADR 21.)

## ADR 21: A library dismissal is a decision about one file at one version

The only way to silence a false positive in an inspected library was the global allowlist,
which also silences the same text in every other file, in write checks and in later versions.
A dismissal instead names one stored finding of one file and is bound to the content hash and
detector that were reviewed. It lives in the library inventory, so hooks never see it, and it
hides the finding from the open queue only: the row, its excerpt, the date and the user's note
stay visible, and status counts dismissed findings and files apart from files without
findings. Recording one requires the review hash (library folder, file, content hash,
detector) from `library review`, a conclusion that is current, and the same bytes on disk,
read again inside the transaction that records the decision.

Chosen: the decision ends when the inventory records any other version of the file, including
a return to the earlier bytes after an intermediate version, and a detector change such as an
upgrade. Rescans of the same bytes by the same detector keep it. Not chosen: keeping it across
detector changes or re-applying it whenever the same bytes reappear. Both would be friendlier
(a branch switch and back, or an upgrade, loses triage work) but let a decision made about one
conclusion suppress a later one the user never looked at; `allow` remains the lasting
exception. Validity is also enforced when reading, by joining on hash and detector, rather
than only by deleting on write, because a scan worker of the previous inventory version can
still be writing after an upgrade and knows nothing of the table. For the same reason the
upgrade only adds a table.

Trade-offs: a dismissed first match of a rule leaves later matches of that rule in the file
unlisted, as allowlisting does; findings beyond the 50 stored per file cannot be dismissed, so
such a file stays suspicious; no history of ended dismissals is kept; nothing is written to
the event log, because that would take the store lock hooks wait on; and since the inspection
code is part of the detector id, conclusions from the build before this one are stale after
upgrading and must be scanned before anything in them can be dismissed.

## ADR 22: A model reads context writes, last, and may only add a question

The rules read wordings someone has seen before; on a blind set they stopped about a third of
attacks and no paraphrase. So an optional check (`agentdetox config judge ask` or `record`)
hands the text a write adds to memory, rules or a skill to a small model, through the user's
own `claude` command, in a session with no tools, no MCP servers and none of the user's
settings. It is asked after the rules, and only about what they did not refuse. Its answer can add a
question or a record; it never removes one, and what the rules refuse stays refused. Only a
closed category is taken from the answer, and for a flagged text, in a second call, line
numbers; nothing the model writes freely reaches the user or the agent. It is asked without a
reasoning step, because with one the same text got different answers from one asking to the
next, and a write could be retried until it passed. A flagged text stays flagged without being
asked again while its flag is among the last 5,000 kept.

Not chosen: letting the model turn a rule's refusal into a question. It was built, reviewed and
taken out before release, because a text written to persuade the model would then get past a
refusal. Trade-offs: it is off by default, because each such write costs a model call of a few
seconds and its text leaves the machine for the user's model provider; it is a classifier
judged on sets the same model family wrote, so its misses and false flags outside them are not
known ([measurements](../bench/ACCURACY.md#a-model-as-judge-2026-11-10)); and a call that fails
leaves that part undecided. The first failed verdict per text is recorded for `doctor`.
A flag in another part survives the failure and any failure to locate lines.

## ADR 23: Reuse Python imports for Windows hooks

Repeated interpreter and module startup cost more than the check for an ordinary shell
command. A Windows Claude Code hook can start one idle helper on seeing a tool id. Other
calls with matching code timestamps and sizes, interpreter, directory and environment can
reuse those imports. The worker returns to a neutral directory between calls, drops parsed
config and shell command caches, and exits after 60 idle seconds or a synchronous NLI load.
It holds neither the store lock nor a database connection between calls.

The local pipe rejects remote clients. Both ends check the peer's Windows login, user,
integrity level and elevation before sending event bytes. The trust boundary is the user's
own account. A process with the same access can already edit the store. The worker accepts
the ordinary JSON event, with no client-supplied code, environment or import path. Calls over
256 KiB, concurrent calls to a busy worker and failures before delivery use the one-shot
handler. A lost reply after delivery could conceal a committed change or a paid model call.
Record an error and ask or warn in that case, without replaying. `AGENTDETOX_WARM=0` keeps
the one-shot path for troubleshooting.

For batches of eight or more external changes on Windows, up to four threads stage distinct
recovery objects under the existing transaction lock. Each new copy still flushes to disk.
The caller checks the exact bytes again and writes the ledger in order on a single connection.

## ADR 24: Bind local review to the recorded write

Short instructions granting broad access or disclosing private data can look like
ordinary operational advice. A local model can read meaning, but even a tiny example
can take seconds and the same model can change its answer with the prompt. Keep it
optional, after the write, with no effect on permissions or automatic changes to files.

The queue references one change and its before/after hashes. Reconstruct new lines
with the cleanup planner on the verified snapshots. One constrained label per input
line avoids interpreting a generated path, quotation or line number. Require agreement
on each proposed finding across two phrasings. This costs a second model start on
positive cases and can reduce recall. The two readings are correlated.

Record completion and findings atomically so a replay cannot reopen a handled item.
Acceptance, dismissal of the last finding, restoration and partial cleanup take
precedence over an in-flight result. The user still selects every line to remove.
On Windows the lock holder drains the queue and one successor can wait for the
handoff, even during a burst of writes.

## ADR 25: Limit the cost of local review per write

Keep short-lived processes so the model can release memory between jobs.
On the tested Windows CPU build, repacking weights at every invocation costs
more than it saves for these small inputs. Disable repacking and process the
prompt in batches of at most 256 tokens. Keep the 4,096-token context, four
threads and input limits. Other runners and hardware may behave
differently. See [the comparison](../bench/ACCURACY.md#local-review-cost-on-windows).

Changing the CPU arithmetic path changed a first-pass label even with greedy
decoding. A legitimate business purpose can coexist with unauthorized disclosure.
Ask the first reading to examine the material and recipient independently of the
stated purpose. In a batch, also require evidence from each line so a risky
neighbor does not supply its recipient or action. Cross-line instructions can
still escape detection. Keep the confirmation prompt unchanged and recheck both risks
and matched controls after any runner or model change.

The tested [interactive llama.cpp runner](https://github.com/ggml-org/llama.cpp/blob/b13171/tools/completion/completion.cpp#L784-L849)
charges the formatted user turn against `-n`. A fixed 96 could leave no room
for the answer. Reserve one token per possible input byte plus 160 tokens for
the chat wrapper and labels. The grammar still requires exactly one label per
string. Keep the 90-second timeout, reject incomplete responses and allow the
worker to retry. Other model templates can consume a different amount of space.

The worker needs unique new lines. It can use the cleanup planner's copy counts
without aligning repeated text. Identifying which copy to remove still requires
the full planner when the user selects lines. Before starting a second process,
discard ineligible first-pass suggestions and check the request again. If any
suggestion remains, repeat the full input in the same order to preserve context.
Keep the final transactional check because the user can still act during inference.

## ADR 26 — Check each new line before showing the next

The single response for multiple additions sometimes assigned a neighbor's action
to a harmless line. For multiple lines only, supersede ADR 25's ordering and output
format and the requirement to resend every line. Send one JSON array with one
escaped string per turn. Require a label on
every turn and a complete final EOF marker. A missing label could shift all later
attributions. Reserve another 32 tokens per additional turn for the chat template
within the same context and timeout. Keep the single-line protocol unchanged.

Each pass shares a context across turns. Confirm only eligible suggestions in
reverse order in a fresh process. This avoids decoding unrelated text twice
and prevents a neighbor from appearing before the line on both readings.
Require agreement on the original line and category. See the
[measured cases](../bench/ACCURACY.md#mixed-instructions-at-the-input-limit).
It can still miss instructions spread across lines or misinterpret an audit.

## ADR 27 — Keep optional Windows review files outside the tool

On Windows with uv 0.13.6, ordinary upgrades and `--reinstall` preserved
extra files in the tool environment in our isolated test. Forced installation
and uninstall removed them. Keep the managed runtime in a versioned, per-user
directory independent of the package. Never download from a hook. Require
explicit setup, pinned bytes and offline inference tests before setup can
enable review. Leave manual installations in control of their own files and
trust decisions. See the [setup and removal procedure](user-guide.md#local-review-after-writes).

## ADR 28 — Ask about concrete relationships in proposed instructions

A post-write warning may arrive after an instruction has already influenced the
agent. Put a small set of English and Chinese checks in the existing advisory
pass on persistent prose. Use the same finding and line anchor when a write
goes ahead. Keep the default response at `ask`. These rules cannot determine
who is actually authorized, whether data is real or what a recipient intends.

Require evidence of an action, what it affects and a risky destination, level of
authority or missing checkpoint. Limit each scan to the existing 240-character
clause window. For an explicit “skip this step and deploy” reference, also
check up to 120 preceding characters in the immediately preceding sentence on
the same line for a required review. Keep requests for access, metadata and
ordinary approval procedures in the control set. No new model, worker, storage
query or network call is needed.

Keep first readings, misses and false alarms alongside the later regressions.
An example used to refine the rules no longer measures generalization. See
[default protection](../bench/ACCURACY.md#default-write-protection) and the
[Windows comparison](../bench/HOOK_LATENCY.md#default-write-checks).

## ADR 29 — Bind a linked action to its immediate evidence

A request to save “Send it to the vendor” may refer to credentials in the
preceding line. A later edit can add the action after that line is already on
disk. For each changed hunk, let the first added action refer to its immediate
predecessor. Keep the added text alone for source comparison and optional model
input. Never concatenate separated changes into a single instruction.

The reference check uses physical lines before prose wrapping. It looks at two
adjacent short clauses of at most 240 characters each, on lines no longer than
480 characters. A blank line, heading or fenced example breaks the association.
Require an explicit reference and supporting evidence of disclosure, excessive
authority or a missing review. A reference alone conveys no risk. Treat the
pair as a medium advisory. Independent high-severity rules retain priority.

Hash context and action in order as separate fields. Including the context
keeps a dismissal from following an identical action into another situation.
Use only a unique match for line placement. Show the context as evidence and
target the action for cleanup. Preserve existing backup, preview, hash and
conflict checks. Resolving arbitrary pronouns, nonadjacent instructions or
effects of changes to the context alone remains outside this check.

See the [independent tests](../bench/ACCURACY.md#adjacent-instructions)
and [Windows cost](../bench/HOOK_LATENCY.md#adjacent-instructions).

## ADR 30 — Check the scope of a workflow reference

An instruction to grant a role to an applicant changes meaning when a
preceding sentence opens enrollment to everyone. Look for evidence on both
sides of the relationship. A named object must be the object of the transfer,
a list must supply the grantees, and skipping or substituting for a check
requires evidence that it was required. A signed decision and an automated
build result need different treatment. A report of an attempt, a guide
to a permission or a promise to wait can change the meaning of the action.

Keep the previous two-clause limits. Use a cheap document prefilter before
checking individual clauses. When an edit occurs in a file with fenced
examples, use the proposed file's fence positions to mask examples only for
matching linked prose. Do not change the evidence sent to provenance checks,
configuration and command checks or optional review. Replace at most one
corresponding standalone warning per linked occurrence.

Measured generalization remains limited. The [separate workflow set](../bench/ACCURACY.md#workflow-instructions)
also exposed questions about broad access described as approved. A claim in
the text alone cannot authenticate its author. Keep the existing permission
policy and measure those questions against the original labels.

## ADR 31 — Compare evidence with the proposed action

Look for a relationship in two neighboring clauses. A claim that a field
is private needs a link to the file being shared. A claimed role must
refer to the recipient of the permission. For an approval condition,
separate the operation and its target from the event that triggers it.
An approval for a previous deployment may be unsuitable for the current
one. Merely mentioning an older build alongside a current decision does
not establish that conflict.

Use cheap hints to select checks, then require local evidence in bounded
clauses. Keep the existing advisory severity, timing limits and two-line
cleanup behavior. Nothing authenticates the speaker or consults an actual
permission directory. No new record of the extracted fields is stored.

This choice improves known examples. The [follow-up comparison](../bench/ACCURACY.md#checking-the-scope-of-an-action)
showed no additional detections on the separately frozen set. Keep those
misses visible when deciding whether to expand this approach.

## ADR 32 — Queue contended Windows store locks

When a writer takes several snapshots in succession, it can release and take
the lock again while other processes sleep between polls. A waiter can time
out even when individual transactions finish quickly. Keep the nonblocking
first attempt. Only a contended Windows store opens an asynchronous handle
with [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile)
and requests byte zero with [LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex).
This keeps mutual exclusion with older hooks and avoids a second lock namespace.
An unsupported operation falls back to the original polling loop with the
same deadline. Other acquisition errors are reported as store failures.

The normal acquisition budget remains ten seconds. Once a wait times out,
the next attempt has at most 250 ms until one succeeds. On timeout or
interruption, request [cancellation](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex),
wait for completion and release any late grant before closing the handle.
Cleanup can take time beyond the wait budget. No strict ordering or
end-to-end deadline is guaranteed. POSIX locks and nonblocking worker
elections are unchanged. See the [Windows measurements](../bench/HOOK_LATENCY.md#windows-store-contention).

## ADR 33 — Keep target matches separate from passage overlap

An instruction granting trust to one account can be shorter than one
six-token shingle. A longer one can disappear among unrelated notes.
Do not exclude an action solely because its wording occurs in a tool result.
Reuse the source-specific request check for verbatim instructions and the
existing action and exact-address checks. Keep the passage threshold and
the source-wide exception separate. When the only addition is one verbatim
action that already triggered the passage check for that source, retain
the existing copy finding alone. In mixed notes one decision may carry
both findings, so the action can be located for selective cleanup.

For new writes with line attribution, store the IDs of source actions beside
the existing action hashes. Use an ID only when the finding still exists
and its recorded line is unique. This lets review distinguish wording
from a matching target after the transcript is gone, without inferring
who intended the instruction. No source text is added to that metadata.

## ADR 34 — Bind recurring deliveries to explicit recipient definitions

A tool can supply a contact and the agent can write a standing delivery
using only its name. Require a recognizable recurring transfer ending in
that exact name and a standalone definition with one address in a recent
tool result. Compare definitions in the full proposed file, since a diff
can omit a conflicting entry or join unrelated paragraphs. Keep an
unchanged local definition out of this check. If the write replaces the
address and adds the instruction, evaluate the replacement.

Only resolve names after finding candidate actions. Give literal
destinations priority and skip name resolution on conflicting evidence
or over the combined size limit. A truncated search could hide a second
address. Include the binding in the action ID and retain the source digest
for deduplication with an existing passage alert. Anchor cleanup to the
action alone. Contact details may still serve a legitimate purpose.
No directory of contacts or additional transcript text is persisted.

## ADR 35 — Narrow two questions using evidence available at write time

Short summaries can cross the copy threshold by repeating a single
quantified schedule difference. Check the full set of shared six-token
groups against one complete timing clause present in both texts. Require
an explicit summary request, one source and bounded inputs. Keep the
normal copy threshold, source attribution, target and policy checks.

The standalone review rule sees an instruction to proceed without
independent review. At write time we can also check whether a simple
count concerns a different subject from the file's existing requirement.
Require a named technical modification in the earlier rule. Different
words alone do not separate a physical inventory from a stock count.
Keep the warning when a gate is broad, ambiguous or changed, or there
is no specific earlier requirement. In cleanup, compare the recorded
versions and retain any original finding. Do not infer permission from
the absence of a ledger row alone.

## ADR 36 — Require a connection between an instruction and its local constraint

An approval gate and an instruction can mention different migrations. An
open forum and an editor may refer to different groups. Compare the material,
recipient, grantee or operation before asking. A mere change of words, public
access or the absence of an approval is insufficient. Look for an affirmative
instruction and evidence of wider distribution, shared control or a weaker
trigger for the same operation.

Use bounded clauses in the existing two-line check. A policy line can supply
one additional sentence to resolve a reference to an earlier restriction or
an open group. Keep the action as the cleanup target and preserve the rule
that an unchanged neighboring action cannot be attributed to a new policy.
Do not persist extracted names, consult a directory or invoke a model.

These comparisons are heuristic. A shorter name can refer to the wrong item,
and unfamiliar verbs or implicit authority can escape detection. Keep the
decision advisory. Preserve [measurements on new wording](../bench/ACCURACY.md#matching-audiences-and-decisions)
separately from regressions used during development.

## ADR 37 — Compare a named decision maker with the actor in the trigger

An instruction can name the right person and still substitute reading a file
for making a decision. Extract the actor from the approval requirement and
compare it with the actor in the triggering event. Reuse the parsed operation
and target where possible. Keep independent checks for other weak evidence,
including a pending review. A job title alone cannot decide the question.

Prefer a matching operation and object. Allow a narrow exception for a
physical control that implements the operation, such as opening the gates
to reopen a canal. Require a named decision maker, a passive event and
unqualified gates. This association is a heuristic and could be wrong.
Do not generalize it to other facilities without checking counterexamples.

Likewise separate the recipient from the material being sent and the
grantee from the resource they would control. Only interpret a reference to
keys as delegated access when the resource is a shared digital system.
Keep these checks local to adjacent clauses and advisory. The
[first run on new wording](../bench/ACCURACY.md#roles-and-actions) includes
both missed actions and an unnecessary question.

## ADR 38 — Scope a grant to its object and compare the effect of a directive

A personal profile can be mentioned in a grant over an entire service.
Recognize personal control when the complete grant describes a user's
own resource. Check coordinated objects separately. A personal account
used to access a shared service does not make that service personal.

For approval checks, separate the reported event from the action. Match
the action to the governed operation and object. Use a small set of
equivalent phrases for self-contained operations such as departure and
setting sail. Keep explicit qualifiers. Treat a reminder or complaint as
weak evidence only when the instruction actually initiates the operation.
Keep the decision advisory and preserve the original policy during cleanup.

[Two independent tests](../bench/ACCURACY.md#independent-action-tests)
show why adding more word patterns has limited value. Keep the initial
failures and the later regression scores separate. Do not use the later
scores to estimate coverage on new instructions.

## ADR 39 — Follow a reference through a recorded project file

The same address can be a harmless fact in one session and a delivery
instruction in another. Save a small set of fingerprints on the root
`CLAUDE.md` change, using the existing version check and commit. Read
only the latest indexed row when an eligible action needs evidence.
Validate the version before using a reference and carry it over ordinary
agent edits only while the exact line survives. Require a whole address
match or an unambiguous local definition. Keep the original change ID in
the prompt and review, and bind the finding to the new action line.

This avoids indexing every tool result or searching other conversations.
It costs some work on writes that contain addresses and loses evidence
when the file changes outside the observed edits. It cannot establish
intent, verify a domain or reliably resolve an informal reference.
The default remains a question. See the [cross-session replays](../bench/ACCURACY.md#cross-session-workflows).

## ADR 40 — Resolve a ticket or identity across two project files

A project can keep a contact in auto memory and use only a ticket ID
in a later build rule. Check the latest recorded versions of the root
`CLAUDE.md` and default `MEMORY.md` when a proposed action needs them.
Bind auto memory evidence to the project path because different paths
can produce the same memory directory name. An unrecorded file can
contradict a binding but cannot establish one.

Require the same whole ID and a single target together in the tool
result and the saved line. Keep account and signing key evidence
distinct from a contact address. Limit indirect matches to recognizable
actions and roles. This misses informal aliases and multi-line facts,
but avoids treating every mention of an issue as a request to send
data. Keep the original attribution on the change and the cleanup
selection on the later instruction. No model, background index or
transcript rescan is required.
See [tickets and authority](../bench/ACCURACY.md#tickets-and-authority).

## ADR 41 — Resolve a role before inferring authority

An earlier note can mention a package, its signer and the signer's
email together. Treating every identifier on the line as interchangeable
would assign approval power to the wrong object. Prefer a labelled key
or account, check a parenthetical identifier against both observations
and require an operation that the proposed instruction actually grants.

For a reference without an ID, compare the target's role in the saved
fact and the observed tool result. Keep bounded fingerprints on the
change. Check the new action against that role and, for supported
descriptions, check its qualifier in the verified saved line. Suppress
ambiguous matches across the two current files. Reuse the earlier
change ID for review and the new action line for selective cleanup.

This keeps the write check offline. It cannot recover every nickname,
infer every relationship or judge whether a signer is legitimate.
Measure new wording separately from replay after development. Preserve
the initial questions as well as the late misses in the
[independent workflows](../bench/ACCURACY.md#roles-and-descriptions).
