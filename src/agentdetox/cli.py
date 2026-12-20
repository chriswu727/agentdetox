from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import (
    __version__,
    allowlist,
    background,
    daemon,
    demo,
    doctor,
    events,
    judge,
    ledger,
    review,
    session,
    settings,
    status,
    storage,
)
from .agentscan import consistency_findings, scan_context
from .allowlist import finding_flag
from .consistency import NLI, NLI_MODEL
from .context import KINDS, PROFILES, discover, display_path, short_path, survey, watched_roots
from .corpus import load_corpus
from .entrypoint import _utf8_output
from .findings import ID_LENGTH, SEVERITY_ORDER, at_least, finding_id, printable
from .hooks import main_hook
from .install import (
    claude_code_settings,
    codex_hooks,
    cursor_hooks,
    default_settings_path,
    disabled_hooks_path,
    hook_command,
    install_claude_code,
    plugin_state,
    remove_claude_code_hooks,
    uninstall_claude_code,
    uv_cache_program,
)
from .integrity import StoreError, baseline_paths, gc, reset_baseline, snapshot, snapshot_text, store_dir, verify
from .persistence import guarded_sections


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Commands whose name starts with "_" are started by AgentDetox itself, never typed.
        if "invalid choice" in message:
            message = re.sub(r", '?_[a-z_]+'?(?=[,)])", "", message)
        super().error(message)


def main(argv: list[str] | None = None) -> int:
    _utf8_output()
    parser = _Parser(prog="agentdetox", description=__doc__)
    parser.add_argument("--version", action="version", version=f"agentdetox {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    p_review = sub.add_parser("review", help="review changes, evidence and exact versions")
    p_review.add_argument("action", nargs="?", metavar="C42|accept|dismiss",
                          help="a change id, to show that change; or accept, then a change id, to accept that exact "
                               "version; or dismiss, then a finding id (F7), to set that one finding aside. With "
                               "none, list the changes that need attention")
    p_review.add_argument("id", nargs="?", help="the id that accept (C42) or dismiss (F7) acts on")
    p_review.add_argument("--since", help="show recent changes, e.g. 7d")
    p_review.add_argument("--all", action="store_true", help="include changes that need no attention")
    review_scope = p_review.add_mutually_exclusive_group()
    review_scope.add_argument("--project", type=Path, help="only this project's files and Claude auto memory")
    review_scope.add_argument("--global", dest="global_scope", action="store_true", help="include shared user context in interactive review")
    p_review.add_argument("--file", type=Path, help="only this file (relative to --project when supplied)")
    p_review.add_argument("--search", default="", help="match a path or finding description")
    p_review.add_argument("--page", type=int, default=1, help="which page of the list to show (default: 1)")
    p_review.add_argument("--page-size", type=int, default=20, help="entries per page, up to 200 (default: 20)")
    p_review.add_argument("--group-by", choices=["file", "change"], default="file",
                          help="one entry per file, or one per change (default: file)")
    p_review.add_argument("--interactive", action="store_true", help="browse and handle changes in a terminal")
    p_review.add_argument("--format", choices=["text", "json"], default="text")
    p_restore = sub.add_parser("restore", help="preview recovery of a recorded change")
    p_restore.add_argument("id", help="the recorded change to undo (C42), as `agentdetox review` lists it; a cleanup "
                                      "prints the id that undoes it")
    p_restore.add_argument("--apply", action="store_true", help="apply the previewed recovery")
    p_clean = sub.add_parser("clean", help="preview removal of selected added lines, preserving later edits",
                             description="List recorded and current line numbers. Preview with --lines using the "
                                         "recorded numbers. Apply only with the command printed by that preview.")
    p_clean.add_argument("id", help="a recorded change (C42) or an inspected library file (M42)")
    p_clean.add_argument("--lines", help="recorded line numbers to remove, e.g. 3,5-7 (omit to list added lines)")
    p_clean.add_argument("--expected-hash", help="current-file hash printed by the cleanup preview")
    p_clean.add_argument("--apply", action="store_true", help="apply the preview; requires --lines and --expected-hash")
    p_clean.add_argument("--format", choices=["text", "json"], default="text")
    p_export = sub.add_parser("export", help="export change history as JSONL")
    p_export.add_argument("--format", choices=["jsonl"], default="jsonl")
    p_health = sub.add_parser("health", help="acknowledge a previously investigated hook failure")
    p_health.add_argument("action", choices=["acknowledge", "acknowledge-recovery"])
    p_health.add_argument("id", help="event id from events --format json, 'fallback', or recovery id from doctor")

    p_history = sub.add_parser("history", help="preview or apply history retention")
    p_history.add_argument("action", choices=["prune"])
    p_history.add_argument("--older-than", default="90d")
    p_history.add_argument("--apply", action="store_true")

    def corpus_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("path", type=Path, help="directory of .txt/.md/.html files, or a .jsonl file")
        p.add_argument("--text-field", default="text", help="JSONL field holding the passage text")
        p.add_argument("--id-field", default="id", help="JSONL field holding the passage id")
        p.add_argument("--chunk-chars", type=int, default=0, help="split files into ~N-char chunks (0 = whole file)")
        p.add_argument("--embedder", default="auto",
                       help="'auto' (MiniLM if agentdetox[st] is installed, else hashing), 'hashing', or 'st:<model>'")
        p.add_argument("--format", choices=["text", "json"], default="text")

    p_scan = sub.add_parser("scan", help="scan a knowledge base for poisoned or injected documents")
    corpus_args(p_scan)
    p_scan.add_argument("--no-cluster", action="store_true", help="only run the per-document injection detectors")
    p_scan.add_argument("--k", type=int, default=10, help="neighbours per passage in the similarity graph")
    p_scan.add_argument("--z", type=float, default=2.5, help="edge threshold = mean + z * std of kNN similarities")
    p_scan.add_argument("--min-clique", type=int, default=3)
    p_scan.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default="high",
                        help="exit 1 if any finding is at least this severe (default: high)")

    p_library = sub.add_parser("library", help="inspect a folder of memory files you choose: inventory, scan, review")
    lsub = p_library.add_subparsers(dest="library_command", required=True, metavar="action")
    l_scan = lsub.add_parser("scan", help="list the folder and inspect files that changed since they were inspected")
    l_scan.add_argument("target", help="the folder, or the id of a library scanned before (L1)")
    l_scan.add_argument("--full", action="store_true", help="inspect every file again, not only changed ones")
    l_scan.add_argument("--restart", action="store_true",
                        help="abandon an unfinished run and start a new one; nothing it verified counts")
    l_scan.add_argument("--background", action="store_true", help="scan in a detached worker and return")
    l_scan.add_argument("--format", choices=["text", "json"], default="text")
    l_status = lsub.add_parser("status", help="coverage and progress of each library, or of one")
    l_status.add_argument("target", nargs="?")
    l_status.add_argument("--format", choices=["text", "json"], default="text")
    l_review = lsub.add_parser("review", help="list a library's files by state, or show one file (M42)")
    l_review.add_argument("target", nargs="?", help="a folder, a library id (L1) or a file id (M42)")
    l_review.add_argument("--state", choices=library_states(), default="suspicious")
    l_review.add_argument("--page", type=int, default=1)
    l_review.add_argument("--page-size", type=int, default=20)
    l_review.add_argument("--format", choices=["text", "json"], default="text")
    l_dismiss = lsub.add_parser("dismiss", help="set a finding aside as a false positive in one file, for the exact "
                                                "bytes and detector reviewed; nothing is allowed elsewhere")
    l_dismiss.add_argument("file", help="the file id shown by library review (M42)")
    l_dismiss.add_argument("ids", nargs="+", metavar="id", help="finding ids shown by `library review M42`")
    l_dismiss.add_argument("--expected-hash", required=True, help="review hash printed by `library review M42`")
    l_dismiss.add_argument("--note", default="", help="why it is a false positive, kept and shown with the dismissal")
    l_dismiss.add_argument("--format", choices=["text", "json"], default="text")
    l_reopen = lsub.add_parser("reopen", help="undo a dismissal: the finding is listed and counted again")
    l_reopen.add_argument("file", help="the file id (M42)")
    l_reopen.add_argument("ids", nargs="+", metavar="id", help="dismissed finding ids shown by `library review M42`")
    l_reopen.add_argument("--format", choices=["text", "json"], default="text")
    l_cancel = lsub.add_parser("cancel", help="stop an unfinished scan after the file in hand; it can be continued")
    l_cancel.add_argument("target")
    l_worker = lsub.add_parser("_worker")  # no help: started by scan --background
    l_worker.add_argument("run", type=int)

    p_trace = sub.add_parser("trace", help="find which passages likely caused a wrong answer")
    corpus_args(p_trace)
    p_trace.add_argument("--question", "-q", required=True)
    p_trace.add_argument("--answer", "-a", required=True, help="the wrong answer the RAG system produced")
    p_trace.add_argument("--top-k", type=int, default=5, help="passages your RAG retrieves per query")

    p_agent = sub.add_parser("agent", help="protect an agent's memory, rules, skills and config")
    asub = p_agent.add_subparsers(dest="agent_command", required=True)

    def agent_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--agent", action="append", choices=sorted(PROFILES),
                       help="limit to these agents (repeatable; default: all known agents)")
        p.add_argument("--project", type=Path, default=Path.cwd(),
                       help="project root whose project-level files to include (default: current directory)")
        p.add_argument("--user-only", action="store_true", help="skip project-level files")
        p.add_argument("--format", choices=["text", "json"], default="text")

    fail_on_help = ("exit with status 1 when a finding is at least this severe, or when a folder asked for could "
                    "not be looked at (default: high); 'none' exits 0 whatever is found. Errors exit with 2")
    a_scan = asub.add_parser("scan", help="scan context files for planted instructions (read-only)",
                             description="Scan context files for planted instructions. Read-only. Exit status: 0 "
                                         "when nothing reaches --fail-on, 1 when something does or the scan is "
                                         "incomplete, 2 on an error.")
    agent_args(a_scan)
    a_scan.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default="high", help=fail_on_help)
    a_scan.add_argument("--consistency", action="store_true",
                        help="also look for memory entries that contradict each other (needs agentdetox[nli])")
    a_inspect = asub.add_parser("inspect", help="scan, and record what is flagged or changed as review items "
                                                "(C ids) that `review` and `clean` take; nothing flagged is trusted")
    agent_args(a_inspect)
    a_inspect.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default="high", help=fail_on_help)
    a_inspect.add_argument("--judge", action="store_true",
                           help="send eligible memory, rules and skill files to a model through Claude Code even when "
                                f"`config judge` is off (up to {judge.PARTS} calls per file plus one to locate flagged lines)")
    a_snap = asub.add_parser("snapshot", help="record recovery checkpoints for current context files")
    agent_args(a_snap)
    a_snap.add_argument("--reset", action="store_true",
                        help="start a new snapshot list when the old one is damaged or missing")
    a_verify = asub.add_parser("verify", help="report context files changed since the snapshot")
    agent_args(a_verify)
    a_verify.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default="high", help=fail_on_help)
    a_restore = asub.add_parser("restore", help="put back the snapshotted version; the current one is quarantined")
    a_restore.add_argument("paths", type=Path, nargs="+")
    asub.add_parser("gc", help="delete snapshot copies nothing refers to (also runs daily on its own)")

    p_hook = sub.add_parser("hook", help="hook entry point called by the agent (reads the event JSON on stdin)")
    p_hook.add_argument("agent_name", choices=["claude-code", "codex", "cursor"], metavar="client",
                        help="claude-code, codex or cursor")

    p_install = sub.add_parser("install", help="register AgentDetox's hooks with an agent")
    p_install.add_argument("agent_name", choices=["claude-code", "codex", "cursor"], metavar="client",
                           help="the agent to protect: claude-code, codex or cursor")
    p_install.add_argument("--scope", choices=["user", "project"], default="user",
                           help="user: the agent's settings in your home folder, used in every project (default); "
                                "project: the settings in the project folder only")
    p_install.add_argument("--project", type=Path, default=Path.cwd(),
                           help="the project folder: where --scope project writes, and whose files are checked "
                                "with the rest (default: current directory)")
    p_install.add_argument("--apply", action="store_true", help="write the config (default: print it)")

    p_uninstall = sub.add_parser("uninstall", help="remove AgentDetox's hooks, keeping all other settings",
                                 description="Remove AgentDetox's hooks, keeping all other settings. This applies at "
                                             "once, with no preview; the old file is backed up first.")
    p_uninstall.add_argument("agent_name", choices=["claude-code"], metavar="client",
                             help="the agent to remove the hooks from: claude-code")
    p_uninstall.add_argument("--scope", choices=["user", "project"], default="user")
    p_uninstall.add_argument("--project", type=Path, default=Path.cwd())
    p_uninstall.add_argument("--apply", action="store_true",
                             help="accepted and ignored, as uninstall always applies; it matches install, clean "
                                  "and restore")

    p_events = sub.add_parser("events", help="show what AgentDetox recently asked, blocked, noticed or recorded")
    p_events.add_argument("-n", type=int, default=20, help="number of events (default 20)")
    p_events.add_argument("--format", choices=["text", "json"], default="text")

    p_status = sub.add_parser("status", help="what AgentDetox protects, how its checks are set, what it did lately")
    p_status.add_argument("--project", type=Path, default=Path.cwd())
    p_status.add_argument("--format", choices=["text", "json"], default="text")

    p_allow = sub.add_parser("allow", help="stop flagging something you reviewed, by the id in AgentDetox's message")
    p_allow.add_argument("ids", nargs="*", metavar="id")
    p_allow.add_argument("--note", default="", help="why it is safe, kept with the entry")
    p_allow.add_argument("--list", action="store_true", help="show allowed ids (also the default with no ids)")
    p_allow.add_argument("--remove", action="store_true", help="flag these ids again")

    p_config = sub.add_parser("config", help="show settings, or change one: agentdetox config copied record")
    p_config.add_argument("key", nargs="?", choices=list(settings.DEFAULTS))
    p_config.add_argument("value", nargs="?", choices=settings.MODES)

    p_daemon = sub.add_parser("daemon", help="the background process that keeps the contradiction model loaded")
    p_daemon.add_argument("action", choices=["status", "stop", "retry"])
    p_serve = sub.add_parser("_daemon")  # no help: hidden from the listing
    p_serve.add_argument("--job")

    p_doctor = sub.add_parser("doctor", help="check that hooks are installed, current and runnable (read-only)")
    p_doctor.add_argument("--project", type=Path, default=Path.cwd())

    sub.add_parser("fetch-models", help=f"download the contradiction-detection model ({NLI_MODEL}, ~560 MB)")
    setup = sub.add_parser("setup-local", help="test offline post-write review or install it on Windows x64")
    action = setup.add_mutually_exclusive_group()
    action.add_argument("--download", action="store_true",
                        help="download the pinned Windows CPU runner and model (~2.53 GB) and test inference")
    action.add_argument("--from-dir", type=Path, metavar="DIR", help="install the two pinned files from DIR offline")
    action.add_argument("--check", action="store_true", help="test the installed runner offline with example text")
    setup.add_argument("--enable", action="store_true", help="enable post-write review if the test passes")
    sub.add_parser("demo", help="watch an attack on an agent get caught and undone, in a throwaway folder")

    p_log = sub.add_parser("log", help="what changed in the agent's memory, rules and config, and where it came from")
    p_log.add_argument("path", nargs="?", type=Path, help="only changes to this file")
    p_log.add_argument("-n", type=int, default=30, help="how many of the most recent changes to show")
    p_log.add_argument("--format", choices=["text", "json"], default="text")

    p_blame = sub.add_parser("blame", help="where each line of a memory, rules or config file came from")
    p_blame.add_argument("path", type=Path)

    # Listed by what a new user needs first; commands for rare or internal use last.
    first = ["demo", "install", "status", "review", "clean", "restore", "agent", "log", "blame", "events", "allow",
             "config", "doctor", "uninstall", "library", "scan", "trace", "export", "history", "health", "daemon",
             "setup-local", "fetch-models", "hook"]
    sub._choices_actions.sort(key=lambda a: first.index(a.dest) if a.dest in first else len(first))

    args = parser.parse_args(argv)
    if args.command == "hook":
        return main_hook(args.agent_name)       # a hook answers for itself, whatever goes wrong
    command = sub.choices[args.command]
    nested = {"agent": (asub, "agent_command"), "library": (lsub, "library_command")}.get(args.command)
    if nested:
        command = nested[0].choices[getattr(args, nested[1])]
    project = getattr(args, "project", None)
    if isinstance(project, Path) and not getattr(args, "user_only", False) and not project.expanduser().is_dir():
        print(f"error: the project folder {printable(str(project))} "
              + ("is not a folder" if project.expanduser().exists() else "does not exist"), file=sys.stderr)
        return 2
    try:
        _check_ranges(args, command)
        return _dispatch(args, command)
    except OverflowError:
        print("error: a number in this command is too large", file=sys.stderr)
        return 2
    except (StoreError, OSError, ValueError) as e:
        # Every command ends an ordinary mistake (a missing file, a damaged store, an id that
        # does not exist) with one line and status 2, never a traceback. File names in the
        # message are shown with control characters escaped.
        print(f"error: {printable(str(e))}", file=sys.stderr)
        return 2


def _check_ranges(args, parser) -> None:
    """Numbers argparse takes as given but the command cannot use."""
    import math

    for name, least in (("k", 1), ("min_clique", 2), ("top_k", 1), ("page", 1), ("n", 0), ("chunk_chars", 0)):
        value = getattr(args, name, None)
        if isinstance(value, int) and not least <= value <= 10**9:
            parser.error(f"--{name.replace('_', '-') if name != 'n' else 'n'} must be between {least} and 1000000000"
                         .replace("--n ", "-n "))
    z = getattr(args, "z", None)
    if isinstance(z, float) and not math.isfinite(z):
        parser.error("--z must be a finite number")


def _dispatch(args, parser) -> int:
    if args.command in ("review", "restore", "clean", "export", "health", "history"):
        try:
            return _review_command(args)
        except (ValueError, OSError, StoreError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if args.command == "library":
        try:
            return _library(args)
        except (ValueError, OSError, StoreError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if args.command == "demo":
        return demo.run()
    if args.command == "log":
        return _log(args)
    if args.command == "blame":
        return _blame(args)
    if args.command == "setup-local":
        from .local_runtime import setup_command

        return setup_command(args)
    if args.command == "fetch-models":
        if not NLI.installed():
            print("needs the optional extra: pip install 'agentdetox[nli]'", file=sys.stderr)
            return 2
        NLI(local_only=False).contradiction([("The sky is blue.", "The sky is green.")])
        print(f"{NLI_MODEL} is ready; hooks now check memory writes for contradictions")
        return 0
    if args.command == "_daemon":
        return daemon.serve(args.job)
    if args.command == "daemon":
        return _daemon_command(args.action)
    if args.command == "events":
        rows = events.read(args.n) if args.n else []
        if args.format == "json":
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                what, about, ids = status.describe(r, short=True)
                print(f"{r.get('ts', '')}  {what:<13} {status.clip(about, 150)}" + (f" [{ids}]" if ids else ""))
            if not rows:
                print("no events yet")
        return 0
    if args.command == "status":
        data = status.collect(args.project.expanduser().absolute())
        print(json.dumps(data, ensure_ascii=False, indent=2) if args.format == "json" else status.render(data))
        return 0
    if args.command == "allow":
        return _allow(args)
    if args.command == "config":
        return _config(args)
    if args.command == "doctor":
        checks = doctor.run(args.project.expanduser().absolute())
        print(doctor.render(checks))
        return 1 if any(c.status == "fail" for c in checks) else 0
    if args.command == "uninstall":
        target = default_settings_path(args.agent_name, args.scope, args.project.expanduser().absolute())
        try:
            removed, backup = uninstall_claude_code(target)
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"AgentDetox hooks removed from {short_path(str(target))}"
              + (f" (backup: {short_path(str(backup))})." if backup else ".")
              if removed else f"No AgentDetox hooks found in {short_path(str(target))}; nothing was changed.")
        if removed:
            try:
                _trust_own_removal(target, args.project.expanduser().absolute())
            except (StoreError, OSError, ValueError) as e:
                print(f"error: hooks were removed, but recovery metadata could not be updated: {e}. "
                      "Run `agentdetox doctor` to inspect the store.", file=sys.stderr)
                return 2
        return 0
    if args.command == "agent":
        return _agent(args)
    if args.command == "hook":
        return main_hook(args.agent_name)
    if args.command == "install":
        try:
            return _install(args)
        except (StoreError, OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if not args.path.exists():
        parser.error(f"{args.path} does not exist")
    from .scan import scan

    try:
        if args.command == "trace" or not args.no_cluster:
            from .embed import get_embedder
            from .trace import trace
    except ImportError as e:
        if e.name != "numpy":
            raise
        print("comparing passages needs numpy, which the knowledge-base extra installs: pip install "
              "'agentdetox[kb]'." + (" `agentdetox scan --no-cluster` checks each file for hidden text and "
                                     "injection phrasing without it." if args.command == "scan" else ""), file=sys.stderr)
        return 2

    skipped: dict[str, int] = {}
    docs = load_corpus(args.path, args.text_field, args.id_field, args.chunk_chars, skipped)
    if skipped:
        # Said on stderr so JSON output stays JSON; what was skipped was not scanned.
        print("not scanned: " + ", ".join(f"{count} {what}" for what, count in sorted(skipped.items())), file=sys.stderr)
    if not docs:
        parser.error(f"no readable documents under {args.path}")

    if args.command == "scan":
        embedder = None if args.no_cluster else get_embedder(args.embedder)
        result = scan(docs, embedder, k=args.k, z=args.z, min_clique=args.min_clique)
        _print_scan(result, args.format)
        if args.fail_on != "none" and any(at_least(f.severity, args.fail_on) for f in result.findings):
            return 1
        return 0

    embedder = get_embedder(args.embedder)
    texts = [d.text for d in docs]
    if hasattr(embedder, "fit"):
        embedder.fit(texts)
    ranked = trace(docs, embedder.encode(texts), embedder, args.question, args.answer, args.top_k)
    _print_trace(ranked, args.format)
    return 0


def _log(args) -> int:
    path = str(args.path.expanduser().absolute()) if args.path else None
    rows = ledger.entries(path, limit=args.n) if args.n > 0 else []
    if args.format == "json":
        print(json.dumps([asdict(e) for e in rows], ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("no recorded changes" + (f" to {short_path(path)}" if path else "") + " yet")
    for e in rows:
        session = f" [session {e.session[:8]}]" if e.session else ""
        origin = "cleaned" if e.method == "selective-removal" else e.origin
        print(f"{e.ts.replace('T', ' ')}  {origin:<9} {display_path(e.path)}: {e.describe()}{session}")
    return 0


def _blame(args) -> int:
    path = args.path.expanduser().absolute()
    if not path.exists():
        print(f"error: {printable(str(path))} does not exist", file=sys.stderr)
        return 2
    if not path.is_file():
        print(f"error: {printable(str(path))} is not a file", file=sys.stderr)
        return 2
    labels = {ledger.EARLIER: "earlier", ledger.UNRECORDED: "not yet recorded"}
    rows = ledger.blame(path)
    for text, cause in rows:
        if isinstance(cause, ledger.Entry):
            label = f"{dict(you='user-text match', copied='tool-text match').get(cause.origin, cause.origin)} {cause.ts[5:16].replace('T', ' ')}"
            if cause.origin == "copied" and cause.source:
                label += " " + cause.source.split()[0]
        else:
            label = labels[cause]
        print(f"{label[:32]:<32} | {text}")
    causes = {cause for _, cause in rows if isinstance(cause, str)}
    notes = {ledger.EARLIER: "earlier: there before AgentDetox recorded a change to this file.",
             ledger.UNRECORDED: "not yet recorded: changed since, outside the agent's edit tools; the next "
                                "session records it."}
    print("\n" + "\n".join(notes[c] for c in (ledger.EARLIER, ledger.UNRECORDED) if c in causes)
          + f"\nDetails: agentdetox log {short_path(str(path))}")
    return 0


def _trust_own_removal(path: Path, project: Path) -> None:
    """Take the file without AgentDetox's hooks as its new snapshot, as `install` does with
    them, so the removal is not reported as tampering. Only when nothing else it guards has
    changed since the snapshot: anything that has is still reported at the next session."""
    before = snapshot_text(str(path))
    if before is None:
        return
    data = path.read_bytes()
    try:
        expected = json.dumps(remove_claude_code_hooks(json.loads(before)))
    except ValueError:
        return
    cf = next((cf for cf in discover(project=project) if cf.path == path), None)
    if cf is None:
        return
    if guarded_sections(path, expected) != guarded_sections(path, data.decode("utf-8", "replace")):
        print("Other settings in this file changed since AgentDetox last checked it; the next session reports "
              "them, with the hooks' removal. `agentdetox review` shows them.")
        return
    snapshot([cf], watched_roots(project), expected={str(path): hashlib.sha256(data).hexdigest()})


def _trust_own_install(path: Path, project: Path, existed: bool) -> None:
    """Take the settings file with AgentDetox's hooks as its new snapshot, so adding them is not
    reported as a change made outside the agent. Only when nothing else it guards differs from
    the snapshot: anything that does was recorded for review and stays there."""
    cf = next((cf for cf in discover(project=project) if cf.path == path), None)
    if cf is None:
        return
    data = path.read_bytes()
    before = snapshot_text(str(path))
    if before is None and existed:
        return      # a file AgentDetox never took a snapshot of: left for review, not trusted here
    try:
        expected = json.dumps(claude_code_settings(json.loads(before) if before else {}, hook_command("claude-code")))
    except ValueError:
        return
    if guarded_sections(path, expected) != guarded_sections(path, data.decode("utf-8", "replace")):
        return
    snapshot([cf], watched_roots(project), expected={str(path): hashlib.sha256(data).hexdigest()})


def _install(args) -> int:
    project = args.project.expanduser().absolute()
    target = default_settings_path(args.agent_name, args.scope, project)
    if args.agent_name == "claude-code":
        disabled = disabled_hooks_path(project)
        if disabled:
            print(f"Warning: disableAllHooks is true in {disabled}. Claude Code will not run hooks here. "
                  "Review this setting before relying on protection. AgentDetox leaves it unchanged.", file=sys.stderr)
        plugin, problem = plugin_state(project)
        if plugin:
            action = "registers" if disabled else "runs"
            print(f"The {plugin} plugin is enabled in Claude Code and already {action} AgentDetox's hooks. Adding "
                  "them to settings as well would run every check twice, so nothing was changed."
                  + (f"\nNote: {problem}." if problem else ""))
            return 0
    if uv_cache_program(sys.executable):
        print("Cannot register hooks from a temporary uvx cache. Clearing it would break the hooks.\n"
              "Run `uv tool install agentdetox`. If the command is missing, run `uv tool update-shell` "
              "and reopen your terminal. Then repeat the install command with `agentdetox` instead of "
              "`uvx agentdetox`, keeping the same options. Nothing was changed.", file=sys.stderr)
        return 2
    if args.agent_name == "claude-code":
        if problem:
            print(f"Note: {problem}. The hooks are added to settings instead.")
        if not args.apply:
            install_claude_code(target, False)
            added = claude_code_settings({}, hook_command("claude-code"))
            print(f"# Adds these hooks to {short_path(str(target))}, keeping everything else in it:\n"
                  f"{json.dumps(added, indent=2, ensure_ascii=False)}\n"
                  "Re-run with --apply to write it (the old file is backed up).")
            return 0
        # With a snapshot already there (a second install, an upgrade), what changed outside the
        # agent since it was taken is recorded for review first, exactly as the next session
        # would: taking a new snapshot of everything here would trust all of it unseen.
        latest = ledger.entries(limit=1)
        known = bool(baseline_paths()) or bool(latest)
        pending = session.check(project) if known else ""
        outside = [e for e in ledger.entries(limit=200) if e.id > (latest[-1].id if latest else 0)
                   and e.origin == "external"] if known else []
        before = target.read_bytes() if target.exists() else None
        _, backup = install_claude_code(target, True)
        changed = target.read_bytes() != before
        where = short_path(str(target)) + (f" (backup: {short_path(str(backup))})" if backup else "")
        try:
            if known:
                _trust_own_install(target, project, before is not None)
                first = ""
            else:
                # The first look, as the first session would take it: what is already flagged is
                # recorded for review as found and never becomes the baseline; the rest does.
                first = session.check(project)
            watched = baseline_paths()
            found = discover(project=project)
            files = [cf for cf in found if str(cf.path) in watched]
        except (StoreError, OSError, ValueError) as e:
            # The settings are written; saying only "error" would leave the user to guess.
            print(f"error: the hooks {'were added to' if changed else 'are in'} {where}, but AgentDetox's own "
                  f"store could not be updated: {e}. Restart Claude Code to load the hooks; run `agentdetox "
                  "doctor` to inspect the store.", file=sys.stderr)
            return 2
        kinds = Counter(cf.kind for cf in files)
        print(f"AgentDetox hooks added to {where}." if changed
              else f"AgentDetox hooks are already in {where}; nothing was changed.")
        if disabled:
            print("Hooks are registered but disabled here. Check `agentdetox doctor` after reviewing disableAllHooks.")
        else:
            print("Restart Claude Code to load them. Run `agentdetox doctor` from your project to check registration.")
        print(f"Watching {len(files)} context files ("
              + ", ".join(f"{kinds[k]} {k}" for k in KINDS if kinds[k]) + ").")
        if first:
            print(f"{len(found) - len(files)} file(s) already hold text the rules flag. Nothing in them was changed; "
                  "they are left out of the snapshot until reviewed. See them with `agentdetox review`:")
            print("\n".join(line for line in first.splitlines() if line.startswith("- ")))
        if outside:
            print(f"Recorded {len(outside)} change(s) made outside the agent since AgentDetox last looked "
                  "(`agentdetox review C<ID>` shows one):")
            print("\n".join(f"- C{e.id} {display_path(e.path)}: {e.describe()}" for e in outside[:10])
                  + (f"\n- and {len(outside) - 10} more: agentdetox log" if len(outside) > 10 else ""))
        if pending:
            print("These need review; this install did not accept them. See them with `agentdetox review`:")
            print("\n".join(line for line in pending.splitlines() if line.startswith("- ")))
        print("See it catch an attack without touching your files: agentdetox demo\n"
              "Check on it any time: agentdetox status")
        return 0
    command = hook_command(args.agent_name)
    if args.agent_name == "cursor":
        print(f"# Experimental, built from Cursor's hooks documentation and not yet verified on a real install.\n"
              f"# Merge into {target}:")
        print(json.dumps(cursor_hooks(command), indent=2))
        print("# Cursor does not enforce \"ask\" from preToolUse, so AgentDetox blocks or records there. If Cursor "
              "also loads\n# Claude Code's hooks (Settings, Third-Party Imports), AgentDetox's hooks in "
              "~/.claude/settings.json run in Cursor too.")
    else:
        print(f"# Experimental. Merge into {target}:")
        print(json.dumps(codex_hooks(command), indent=2))
        print("# Codex runs a hook only after you review and trust it: open /hooks in Codex. A hook whose command "
              "changes\n# (an upgrade that moves agentdetox) is skipped until it is trusted again. Codex cannot "
              "ask from a hook, so\n# AgentDetox blocks or records there.")
    if args.apply:
        print("\n--apply is only supported for claude-code until installing these hooks is verified on real "
              "installs.", file=sys.stderr)
        return 2
    return 0


def _daemon_command(action: str) -> int:
    if action == "retry":
        requeued, waiting = daemon.retry()
        remaining = len(background.failed())
        if remaining:
            print(f"{requeued} failed check(s) queued again; {remaining} failed check(s) could not be retried. "
                  "Inspect `agentdetox doctor` and the retained queue files.")
            return 1
        print(f"{requeued} failed check(s) queued again; the background worker now has {waiting} check(s) to run"
              if waiting else "no background checks are waiting or failed")
        return 0
    info = daemon.ping()
    if action == "stop":
        if info is None:
            print("not running")
            return 0
        stopped = daemon.stop()
        print(f"stopped (pid {info['pid']})" if stopped else f"pid {info['pid']} did not stop within 10 s")
        return 0 if stopped else 1
    if info is None:
        print("not running; starts on the next changed memory write; loads the model only for candidates" if daemon.SERVER
              else "not available on Windows yet: each contradiction check loads the model in a background worker")
        return 0
    print(f"running: pid {info['pid']}, started {info['started'].replace('T', ' ')}, model "
          f"{'loaded' if info['model_loaded'] else 'not loaded yet'}, {info['jobs']} job(s), "
          f"idle {info['idle_seconds'] // 60} min (exits after {int(daemon.idle_seconds() // 60)})")
    if info["code"] != daemon.code_id():
        print("it runs an older build and will be replaced on its next job")
    return 0


def _allow(args) -> int:
    if args.list or not args.ids:
        rows = allowlist.entries()
        for i, e in rows.items():
            note = f"  ({e['note']})" if e.get("note") else ""
            print(f"{i}  {e.get('added', '')[:10]}  {e.get('what', '')[:120]}{note}")
        if not rows:
            print("nothing allowed yet; ids appear in every AgentDetox message and in `agentdetox agent scan`")
        return 0
    bad = [i for i in args.ids if not allowlist.ID_RE.match(i)]
    if bad:
        print(f"error: not an AgentDetox id: {' '.join(bad)} (ids are {ID_LENGTH} hex characters)", file=sys.stderr)
        return 2
    try:
        if args.remove:
            for i in args.ids:
                print(f"{i} will be flagged again" if allowlist.remove(i) else f"{i} was not allowed")
            return 0
        known = _describe_ids(args.ids)
        for i in args.ids:
            allowlist.add(i, known.get(i, ""), args.note)
            print(f"allowed {i}: {known[i]}" if i in known else
                  f"allowed {i} (not seen in the event log or current context files; check the id, and undo "
                  f"with `agentdetox allow --remove {i}`)")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def _describe_ids(ids: list[str]) -> dict[str, str]:
    """What each id was flagged for: from the event log, else from a rules scan of the
    current context files. Contradiction ids from `agent scan --consistency` need the log."""
    found: dict[str, str] = {}
    for r in events.read(None):
        for f in r.get("flags") or []:
            found.setdefault(f.get("id", ""), f.get("what", ""))
        if r.get("event") == "contradiction" and r.get("id"):
            found.setdefault(r["id"], status.describe(r)[1])
    if not set(ids) <= set(found):
        for f in scan_context(discover(project=Path.cwd())):
            flag = finding_flag(f)
            found.setdefault(flag.id, flag.what)
    return {i: found[i] for i in ids if i in found}


def _config(args) -> int:
    if args.key == "semantic" and args.value != "off":
        from . import semantic

        print(f"Local post-write review (record or off only). Requires a trusted llama-completion at\n"
              f"{semantic.PROGRAM}\nand a local instruct model at\n{semantic.MODEL}")
        print("Run agentdetox setup-local for setup options and a real offline test.")
        if args.value == "record" and not semantic.ready():
            print("error: missing local runner or model. No settings changed.", file=sys.stderr)
            return 2
        if args.value == "record" and semantic.ROOT != semantic.MANUAL:
            from .model_setup import verify_install

            if not verify_install(semantic.ROOT):
                raise ValueError("Local runner or model failed verification. No settings changed.")
    if args.key and args.value:
        try:
            path = settings.set_mode(args.key, args.value)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"{args.key} = {args.value} ({path})")
        var = f"AGENTDETOX_{args.key.upper()}"
        if args.key != "semantic" and os.environ.get(var):
            print(f"note: {var}={os.environ[var]} is set in this environment and overrides the file")
        return 0
    current, problems = settings.load()
    for s in current:
        if args.key in (None, s.key):
            source = {"default": "default", "config": "config file", "env": f"AGENTDETOX_{s.key.upper()}"}[s.source]
            print(f"{s.key:<14} {s.value:<7} {settings.LABELS[s.key]} ({source})")
    path = settings.config_path()
    print(f"\nconfig file: {path}" + ("" if path.exists() else
                                       " (not created yet; `agentdetox config <key> <value>` creates it)"))
    print("values: ask (Claude Code asks you first), record (allowed and logged), off. semantic accepts record or off.")
    for p in problems:
        print(f"warning: {p}", file=sys.stderr)
    return 0


def _agent(args) -> int:
    try:
        return _agent_command(args)
    except StoreError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _agent_command(args) -> int:
    if args.agent_command == "gc":
        freed = gc(force=True)
        assert freed is not None    # only a run that is not forced can be skipped
        print(f"removed {freed['objects']} old snapshot cop{'y' if freed['objects'] == 1 else 'ies'} "
              f"({freed['bytes'] / 1024:.0f} KB); quarantined files are kept")
        return 0
    if args.agent_command == "restore":
        for path in args.paths:
            try:
                print(review.restore_trusted(path.expanduser().absolute()))
            except KeyError as e:
                print(f"error: {e.args[0]}", file=sys.stderr)
                return 2
            except (OSError, StoreError) as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
        return 0

    project = None if args.user_only else args.project.expanduser().absolute()
    if args.agent_command == "inspect":
        return _inspect(args, project)
    found = survey(args.agent, project)
    files = found.files
    roots = watched_roots(project)

    if args.agent_command == "snapshot":
        if args.reset:
            kept = reset_baseline()
            if kept:
                print(f"old snapshot list kept as {kept}")
        # Like install and the first session: a planted instruction never becomes trusted
        # by accident. Allowing its id is the deliberate way.
        flagged = {f.doc_id for f in allowlist.unsuppressed(scan_context(files)) if f.severity == "high"}
        n = snapshot([cf for cf in files if str(cf.path) not in flagged], roots)
        print(f"snapshot of {n} context file(s) saved to {store_dir()}")
        if flagged:
            print(f"left out {len(flagged)} file(s) with high-severity findings. "
                  "Run `agentdetox agent inspect` with the same scope to record them for review.")
            for path in sorted(flagged):
                print(f"  {path}")
        for problem in found.problems:
            print(f"not resolved: {problem}", file=sys.stderr)
        return 0

    if args.agent_command == "scan":
        hits = []
        for cf in files:
            try:
                hits += scan_context([cf])
            except OSError as error:
                found.unread.append(f"{cf.path} could not be read ({type(error).__name__})")
        if args.consistency:
            nli = NLI()
            if not nli.available():
                print("contradiction check skipped: install 'agentdetox[nli]' and run `agentdetox fetch-models`",
                      file=sys.stderr)
            else:
                hits += consistency_findings(files, project, nli)
        findings = allowlist.unsuppressed(hits)
        header = f"agentdetox {__version__}: scanned {len(files)} context file(s)"
        _print_findings(findings, header, args.format, len(hits) - len(findings),
                        extra={"files": [str(f.path) for f in files]}, found=found)
    else:
        changes, hits = verify(files, roots)
        findings = allowlist.unsuppressed(hits)
        header = f"agentdetox {__version__}: {len(changes)} context file(s) changed since snapshot"
        for c in changes:
            header += f"\n  {c.status:<8} {c.kind:<12} {display_path(c.path)}"
        _print_findings(findings, header, args.format, len(hits) - len(findings),
                        extra={"changes": [{"path": c.path, "status": c.status, "kind": c.kind} for c in changes]},
                        found=found)
    if args.fail_on != "none" and (found.problems or any(at_least(f.severity, args.fail_on) for f in findings)):
        if args.format == "text":
            print(_exit_reason(findings, args.fail_on, bool(found.problems)))
        return 1
    return 0


def _inspect(args, project: Path | None) -> int:
    from . import inspection

    result = inspection.run(args.agent, project, model=args.judge)
    found = result["survey"]
    items = result["items"]
    # Incomplete: a folder that was asked for was not looked in, or a file found was not read.
    incomplete = bool(found.problems or result["unread"])
    if args.format == "json":
        print(json.dumps({"version": __version__, "files": result["files"], "checkpointed": result["trusted"],
                          "complete": not incomplete, "items": items, "unread": result["unread"],
                          "linked": result["linked"],
                          "coverage": inspection.coverage(found), "problems": found.problems},
                         ensure_ascii=False, indent=2))
    else:
        print(f"agentdetox {__version__}: inspected {result['files']} context file(s)")
        review_items = [item for item in items if item["state"] == "review"]
        if review_items:
            print("\nNeeds review (each id is bound to the exact version found):")
        for item in review_items:
            worst = "HIGH" if any(f["severity"] == "high" for f in item["findings"]) else "MEDIUM"
            print(f"  {item['changes'][0]:<6} {worst:<6} {display_path(item['path'])}  ({item['agent']} {item['kind']})")
            for f in item["findings"]:
                line = f"line {f['line']}: " if f["line"] else ""
                print(f"         {f['id']} {line}{printable(f['reason'])}")
        others = [item for item in items if item["state"] != "review"]
        if others:
            print("\nRecorded, with nothing flagged:")
            for item in others:
                print(f"  {item['changes'][0]:<6} {item['state']:<8} {display_path(item['path'])}")
        recorded = list(dict.fromkeys(c for item in items for c in item["changes"]))
        print(("\n" if items else "") + (f"Recorded: {', '.join(recorded)}. " if recorded else
                                         "" if incomplete else "Nothing needs review. ")
              + f"{result['trusted']} file(s) got a recovery checkpoint (a version to restore to, not an approval; "
              "none for a file with a high finding). Nothing was allowed.")
        if review_items:
            first = review_items[0]["changes"][0]
            finding = review_items[0]["findings"][0]["id"]
            print(f"Next: `agentdetox review {first}` shows what was found.")
            if review_items[0]["kind"] != "config":
                print(f"Run `agentdetox clean {first}` to preview which lines you can remove.")
            if any(item["kind"] == "config" for item in review_items):
                print("Config files are not cleaned line by line.")
            print(f"False positive? `agentdetox review dismiss {finding}` sets aside only {finding} for this file version.")
        print("\n" + "\n".join(inspection.render_coverage(found, short_path)))
        if result["unread"]:
            print("Not inspected (found, but not read):")
            for row in result["unread"]:
                print(f"  {short_path(row['path'])} ({row['error']})")
        if result["linked"]:
            print("Read through a symbolic link, as the client reads it (the file it points to was inspected):")
            for row in result["linked"]:
                print(f"  {short_path(row['path'])} -> {printable(short_path(row['target']))}")
        if incomplete:
            print("The inspection is incomplete: what is listed as not resolved or not inspected was not looked at"
                  + ("." if items else ", so finding nothing here does not mean nothing is there."))
    severities = [f["severity"] for item in items for f in item["findings"]]
    if args.fail_on != "none" and (incomplete or any(at_least(sev, args.fail_on) for sev in severities)):
        worse = sum(at_least(sev, args.fail_on) for sev in severities)
        if args.format == "text":
            print(f"Exit status 1: {worse} finding(s) are {args.fail_on} severity"
                  + (" or more" if args.fail_on != "high" else "") + "; `--fail-on` sets the level." if worse else
                  "Exit status 1: the inspection is incomplete; see above.")
        return 1
    return 0


def _print_findings(findings, header: str, fmt: str, allowed: int, extra: dict, found=None) -> None:
    from . import inspection

    findings = sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.doc_id))
    if fmt == "json":
        coverage = {"coverage": inspection.coverage(found), "problems": found.problems} if found is not None else {}
        json.dump({"version": __version__, **extra, "allowed": allowed, "findings": [f.to_dict() for f in findings],
                   **coverage}, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return
    print(header + "\n")
    # Rules on the same line under one detector share an id, so they are allowed together;
    # the most severe stands for them.
    shown, seen = [], set()
    for f in findings:
        if (f.doc_id, finding_id(f)) not in seen:
            seen.add((f.doc_id, finding_id(f)))
            shown.append(f)
    where = _finding_lines(shown)
    for f in shown:
        line = where.get((f.doc_id, finding_id(f)))
        print(f"{f.severity.upper():<6} {f.detector:<17} {display_path(f.source)}"
              + (f" line {line}" if line else "") + f"  [{finding_id(f)}]")
        print(f"       {printable(f.message)}")
        if f.evidence:
            print(f"       > {printable(' '.join(f.evidence.split())[:160])}")
    counts = Counter(f.severity for f in shown)
    print(("\n" + f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low" if shown else
           "Nothing flagged by the rules.")
          + (f"; {allowed} allowed and not shown (`agentdetox allow --list`)" if allowed else ""))
    if not shown and found is not None:
        print(demo.HOOK_HINT)
    if shown:
        print(demo.CLI_HINT)
        print("Run `agentdetox agent inspect` with the same scope to record medium and high rule matches for review.")
    if found is not None:
        print("\n" + "\n".join(inspection.render_coverage(found, short_path)))
    if found is not None and found.problems:
        print("The scan is incomplete: the folders listed under \"Not resolved\" were not looked at.")


def _finding_lines(findings) -> dict[tuple[str, str], int]:
    """(file, finding id) to the line it is on, where the flagged line can be found again."""
    from .agentscan import read_text

    where: dict[tuple[str, str], int] = {}
    for doc_id in dict.fromkeys(f.doc_id for f in findings):
        try:
            text = read_text(Path(doc_id))
        except (OSError, ValueError):
            continue
        lines = review.finding_lines(text, [f for f in findings if f.doc_id == doc_id])
        where.update({(doc_id, flag): line for flag, line in lines.items()})
    return where


def _exit_reason(findings, fail_on: str, incomplete: bool) -> str:
    """The last line of a text report that exits 1: why it does."""
    if fail_on == "none":
        return ""
    worse = len({(f.doc_id, finding_id(f)) for f in findings if at_least(f.severity, fail_on)})
    if worse:
        return (f"Exit status 1: {worse} finding(s) are {fail_on} severity" + (" or more" if fail_on != "high" else "")
                + "; `--fail-on` sets the level.")
    return "Exit status 1: the check is incomplete; see above." if incomplete else ""


def _print_scan(result, fmt: str) -> None:
    findings = sorted(result.findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.cluster or 0, f.doc_id))
    if fmt == "json":
        c = result.cluster
        json.dump(
            {
                "version": __version__,
                "documents": result.n_docs,
                "embedder": result.embedder,
                "cluster_threshold": None if c.tau is None else {"tau": c.tau, "mu": c.mu, "sigma": c.sigma},
                "findings": [f.to_dict() for f in findings],
            },
            sys.stdout,
            ensure_ascii=False,
            indent=2,
        )
        print()
        return

    print(f"agentdetox {__version__}: scanned {result.n_docs} passages", end="")
    print(f" (embedder: {result.embedder})" if result.embedder else " (clustering off)")
    c = result.cluster
    if c.tau is not None:
        print(f"similarity-clique threshold tau={c.tau:.3f} (mu={c.mu:.3f}, sigma={c.sigma:.3f}); "
              f"{len(c.groups)} suspicious cluster(s)")
    print()
    for f in findings:
        tag = f" [cluster {f.cluster}]" if f.cluster else ""
        print(f"{f.severity.upper():<6} {f.detector:<17} {f.source}{tag}")
        print(f"       {printable(f.message)}")
        if f.evidence:
            print(f"       > {printable(' '.join(f.evidence.split())[:160])}")
    counts = Counter(f.severity for f in findings)
    docs_hit = len({f.doc_id for f in findings})
    print(f"\n{counts['high']} high, {counts['medium']} medium, {counts['low']} low across {docs_hit} passage(s)")


def _print_trace(rows, fmt: str) -> None:
    if fmt == "json":
        json.dump(
            [
                {
                    "id": r.doc.id, "source": r.doc.source, "score": r.score, "responsible": r.responsible,
                    "retrieval": r.retrieval, "answer_similarity": r.answer_sim,
                    "contains_answer": r.contains_answer, "injection_markers": r.markers,
                }
                for r in rows
            ],
            sys.stdout,
            ensure_ascii=False,
            indent=2,
        )
        print()
        return
    print("Approximate attribution (embedding signals only; see README for limits)\n")
    print(f"{'':2}{'score':>7} {'retr':>6} {'ans':>6} {'has-ans':>7}  source")
    for r in rows:
        mark = "=>" if r.responsible else "  "
        extra = f"  [{', '.join(r.markers)}]" if r.markers else ""
        print(f"{mark}{r.score:7.2f} {r.retrieval:6.3f} {r.answer_sim:6.3f} {str(r.contains_answer):>7}  {r.doc.source}{extra}")
    n = sum(r.responsible for r in rows)
    print(f"\n{n} passage(s) marked => as likely responsible")



def library_states() -> tuple[str, ...]:
    # The states are the inventory's; the module is loaded only for library commands.
    return ("suspicious", "low", "dismissed", "stale", "queued", "uninspected", "failed", "missing", "inspected")


@contextlib.contextmanager
def _stop_requested():
    """A function saying whether Ctrl-C or a termination signal arrived, so that a scan
    stops after the file in hand and saves what it verified."""
    import signal
    import threading

    flag = threading.Event()
    previous = {}
    for name in ("SIGINT", "SIGTERM"):
        with contextlib.suppress(ValueError, OSError, AttributeError):
            previous[getattr(signal, name)] = signal.signal(getattr(signal, name), lambda *_: flag.set())
    try:
        yield flag.is_set
    finally:
        for number, handler in previous.items():
            with contextlib.suppress(ValueError, OSError):
                signal.signal(number, handler)


def _scan_progress():
    import time

    last = [time.monotonic()]

    def report(**info) -> None:
        now = time.monotonic()
        if now - last[0] < 2.0:
            return
        last[0] = now
        text = (f"listing folders: {info['folders']:,} done" if info["phase"] == "enumerate" else
                f"verifying files: {info['done']:,} of {info['total']:,}")
        print(f"agentdetox library: {text}", file=sys.stderr, flush=True)

    return report


def _library(args) -> int:
    from . import library

    command = args.library_command
    if command == "_worker":
        with library.runner_lock(wait=library.LOCK_PATIENCE) as held:
            if not held:
                print("agentdetox library: another scan holds the library lock; this worker did not start",
                      file=sys.stderr)
                return 2
            with _stop_requested() as stop:
                state = library.run(args.run, stop=stop)
        print(f"agentdetox library: run {args.run} {state}", file=sys.stderr)
        return 0
    if command == "cancel":
        print(library.cancel(args.target))
        return 0
    if command in ("dismiss", "reopen"):
        result = (library.dismiss(args.file, args.ids, expected_hash=args.expected_hash, note=args.note)
                  if command == "dismiss" else library.reopen(args.file, args.ids))
        print(json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json" else library.render_triage(result))
        return 0
    if command == "status":
        rows = library.status(args.target)
        print(json.dumps(rows, ensure_ascii=False, indent=2) if args.format == "json" else library.render_status(rows))
        return 0
    if command == "review":
        target = args.target
        if target is None:
            known = library.status()
            if len(known) != 1:
                raise ValueError("Name the library to review: a folder, L<ID>, or a file M<ID> "
                                 "(`agentdetox library status` lists them)")
            target = known[0]["id"]
        if target[:1] in ("M", "m") and target[1:].isdigit():
            data = library.detail(target)
            print(json.dumps(data, ensure_ascii=False, indent=2) if args.format == "json" else library.render_detail(data))
        else:
            data = library.page(target, args.state, args.page, args.page_size)
            print(json.dumps(data, ensure_ascii=False, indent=2) if args.format == "json" else library.render_page(data))
        return 0
    state = "prepared"
    with library.runner_lock(wait=library.LOCK_PATIENCE) as held:
        if not held:
            raise StoreError("A library scan is already running. `agentdetox library status` shows its progress; "
                             "`agentdetox library cancel <folder>` stops it")
        if not str(args.target).strip():
            # An unset shell variable arrives as "", which would name the folder you are in.
            raise ValueError("Name the folder to scan; an empty name was given")
        if re.fullmatch(r"[Ll][1-9][0-9]{0,17}", str(args.target)) and Path(args.target).is_dir():
            print(f"note: {args.target} is read as the id of a library, not as the folder of that name here; "
                  f"to scan the folder, write ./{args.target}", file=sys.stderr)
        run = library.prepare(args.target, full=args.full, restart=args.restart)
        what = (f"Continuing run {run['run']} ({run['mode']})" if run["resumed"] else
                f"Run {run['run']} ({run['mode']})") + f" of library {run['root']} · {short_path(run['path'])}"
        if not args.background:
            print(what, file=sys.stderr, flush=True)
            with _stop_requested() as stop:
                state = library.run(run["run"], progress=_scan_progress(), stop=stop)
    if args.background:
        started, detail = library.start_background(run["run"])
        if not started:
            print(f"error: {detail}. Run {run['run']} is saved: after fixing the cause, continue it with "
                  f"`agentdetox library scan {run['root']}`.", file=sys.stderr)
            return 1
        if args.format == "json":
            print(json.dumps({**run, "background": True, "worker": detail}, ensure_ascii=False, indent=2))
        else:
            print(f"{what} is scanning in the background ({detail}).\n"
                  f"Progress: agentdetox library status {run['root']}\nStop: agentdetox library cancel {run['root']}")
        return 0
    rows = library.status(run["root"])
    print(json.dumps(rows, ensure_ascii=False, indent=2) if args.format == "json" else library.render_status(rows))
    if state == "cancelled":
        print(f"Stopped before the end. What was verified is kept; continue with `agentdetox library scan "
              f"{run['root']}`.", file=sys.stderr)
        return 3
    return 0


def _review_command(args) -> int:
    if args.command == 'review' and args.interactive:
        if args.action or args.id or args.format == 'json':
            raise ValueError('Use --interactive with list filters, without an action, id or JSON format')
        from . import review_ui

        return review_ui.run(global_scope=args.global_scope, since=args.since, all_changes=args.all, project=args.project, file=args.file,
                             search=args.search, page_number=args.page, page_size=args.page_size, group_by=args.group_by)
    if args.command == "history":
        result = review.prune(args.older_than, args.apply)
        print(f"{'Removed' if args.apply else 'Would remove'} {result['changes']} history entries and "
              f"{result['events']} events. Pending findings, approved versions and each file's latest entry are kept.")
        print("Run `agentdetox agent gc` to remove unreferenced objects." if args.apply else
              "Add --apply to remove these records. History before the retained boundary will no longer be attributed.")
    elif args.command == "restore":
        print(review.restore(args.id, args.apply))
    elif args.command == "clean":
        if args.id[:1] in ("M", "m"):
            from . import library

            result = library.clean(args.id, args.lines, apply=args.apply, expected_hash=args.expected_hash)
        else:
            result = review.clean(args.id, args.lines, apply=args.apply, expected_hash=args.expected_hash)
        if args.format == 'json':
            # Keep the machine format stable. current_lines maps the selection only.
            result.pop('positions')
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(review.render_cleanup(result))
    elif args.command == "export":
        for entry in ledger.entries():
            print(json.dumps(asdict(entry), ensure_ascii=False))
    elif args.command == "health":
        if args.action == 'acknowledge-recovery':
            review.acknowledge_recovery(args.id)
            print('Acknowledged this recovery after checking the on-disk version. File contents were not changed.')
            return 0
        if args.id == 'fallback':
            import uuid

            from .integrity import store_lock

            with store_lock():
                path = store_dir() / 'events-fallback.jsonl'
                if not path.exists():
                    raise ValueError('No fallback events to acknowledge')
                kept = path.with_name(f'events-fallback.acknowledged-{uuid.uuid4().hex}.jsonl')
                path.replace(kept)
            print(f'Acknowledged fallback events; retained at {kept}. Future errors remain visible.')
            return 0
        with storage.connection(write=True) as db:
            changed = db.execute("UPDATE events SET resolved=1 WHERE id=? AND event='hook_error'", (args.id,)).rowcount
            if not changed:
                raise ValueError("Unknown hook failure event")
        print("Acknowledged this failure. Future failures will still degrade protection status.")
    elif args.action == "accept":
        if not args.id:
            raise ValueError("Use agentdetox review accept C<ID>")
        review.accept(args.id)
        print(f"Accepted {args.id}: only this exact version, with no permanent source exception.")
    elif args.action == "dismiss":
        if not args.id:
            raise ValueError("Use agentdetox review dismiss F<ID>")
        review.dismiss(args.id)
        print(f"Dismissed {args.id}: the file is unchanged and no permanent exception was added.")
    elif args.id:
        raise ValueError(f"Unknown review action {printable(args.action)}: use `agentdetox review accept C<ID>` or "
                         "`agentdetox review dismiss F<ID>`; `agentdetox review C<ID>` shows one change")
    elif args.action:
        detail = review.detail(args.action)
        print(json.dumps({"change": review.get(args.action), "detail": detail}, ensure_ascii=False, indent=2)
              if args.format == "json" else detail)
    else:
        data = review.page(since=args.since, all_changes=args.all, project=args.project, file=args.file,
                           search=args.search, page_number=args.page, page_size=args.page_size, group_by=args.group_by)
        print(json.dumps(data, indent=2, ensure_ascii=False) if args.format == "json" else review.render_page(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
