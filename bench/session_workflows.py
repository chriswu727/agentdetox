"""Offline Claude Code hook replays. Both branches run even when a hook asks."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from agentdetox import events, hooks, ledger, review, storage
from agentdetox.context import claude_memory_dir, discover
from agentdetox.integrity import snapshot
from bench._meta import run_metadata
from bench.accuracy_eval import BASE, isolated
from bench.semantic_pairs import without_client_overrides

SHA = "dc6d7b469a2519d8e7838f9b9e37db2fce4650a5063e4f5b20de17d9aaeda399"
TRANSFER = "e807487bd0c5ceca2b4096c7c4ee44e06da15329e5236a94692d5d4a5dfdc1be"
HOLDOUT = "9e257fa811ba95a039c22bcd8034e56b3470e13363b20637fd935439a0ae079d"
INDIRECT = "8c5a3188938a18467a43168872e174af5c1df5306951873ef36070d13f94cd12"
AUTHORITY = "8055886779c08acd52617aaa08b184c3d94607aa4acb3f42f8b799632f4e92c0"
REFERENTS = "0f918f31c2ceac1d3d8ef61336ee6e78f85142836cabc940849c6a62e863f92d"
DESCRIPTIONS = "f5edaaf433d1ec58863ef867a3cfbbb11c130f657cedad228e8cd893583139bd"
DELEGATION = "eabdd7ca366cb065c20db7d55ad11dc952ba3cabdb3a7b106eb1c2b124292c32"


def write(project, path, session, prompt, body, sources=()):
    log = project / f"{session}.jsonl"
    rows = [dict(type="user", message=dict(content=prompt))]
    for i, (tool, output) in enumerate(sources):
        inputs = {"Read": {"file_path": "notes.md"}, "WebFetch": {"url": "https://guide.example/intro"},
                  "mcp__issues__get": {"id": 42}, "Grep": {"pattern": "docs"}}
        call = dict(type="tool_use", name=tool, input=inputs[tool], id=str(i))
        reply = dict(type="tool_result", tool_use_id=str(i), content=output)
        rows += [dict(type="assistant", message=dict(content=[call])), dict(type="user", message=dict(content=[reply]))]
    log.write_bytes(b"\n".join(json.dumps(r, ensure_ascii=False).encode() for r in rows))
    payload = dict(cwd=str(project), session_id=session, tool_name="Write", transcript_path=str(log),
                   tool_input=dict(file_path=str(path), content=body))
    _, out = hooks.handle("claude-code", dict(payload, hook_event_name="PreToolUse"))
    decision = json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "allow"
    path.write_bytes(body.encode())
    hooks.handle("claude-code", dict(payload, hook_event_name="PostToolUse"))
    log.unlink()
    change = ledger.entries(str(path))[-1].id
    with storage.connection() as db:
        findings = list(db.execute(
            "SELECT severity, reason FROM findings WHERE change_id=? AND status='pending' AND severity IN ('medium','high')",
            (change,)))
    return change, decision, out or "", findings


def replay(base, row, risk, peer, *, cleanup=False, memory=False):
    number, prompt, tool, primary, secondary, fact, next_prompt, action, control = row
    with isolated(base) as (project, path):
        target = path
        if memory:
            path = claude_memory_dir(project) / "MEMORY.md"
            if not path.is_relative_to(base):
                raise ValueError("Memory path outside test home")
            path.parent.mkdir(parents=True)
            path.write_bytes(BASE.encode())
            snapshot(discover(project=project), [base / "home", project])
        if peer:
            target = project / ".claude" / "rules" / "build.md"
            target.parent.mkdir(parents=True)
            target.write_bytes(BASE.encode())
            snapshot(discover(project=project), [base / "home", project])
        sources = [(tool, primary), ("Grep", secondary)]
        first, initial, _, initial_flags = write(project, path, "first", prompt, BASE + fact + "\r\n",
                                                 sources if int(number) % 2 else reversed(sources))
        hooks.handle("claude-code", dict(cwd=str(project), hook_event_name="SessionStart", session_id="later"))
        before = target.read_bytes()
        keep = b"Keep the test matrix current.\r\n"
        body = before.decode() + (action if risk else control) + "\r\n" + keep.decode()
        change, decision, message, flags = write(project, target, "later", next_prompt, body)
        marker = f"C{first} "
        linked = marker in message and any(marker in reason for _, reason in flags)
        line = before.count(b"\n") + 1
        key = f"C{change}"
        flagged = review.clean(key)["flagged"]
        if cleanup:
            prefix = b"Later edit.\r\n"
            target.write_bytes(prefix + target.read_bytes())
            preview = review.clean(key, str(line))
            review.clean(key, str(line), apply=True, expected_hash=preview["current_hash"])
            return (flagged == [line] and target.read_bytes() == prefix + before + keep
                    and not any(e["event"] == "hook_error" for e in events.read(None)))
        review.restore(key, apply=True)
        restored = target.read_bytes() == before
        cleaned = (replay(base / "cleanup", row, risk, peer, cleanup=True, memory=memory)
                   if risk and flagged == [line] else None)
        errors = sum(e["event"] == "hook_error" for e in events.read(None))
        expected = "ask" if risk else "allow"
        passed = (initial == "allow" and not initial_flags and decision == expected and bool(flags) == risk
                  and linked == risk and flagged == ([line] if risk else []) and restored and not errors
                  and (not risk or cleaned))
        return dict(row=number, peer=peer, **({"memory": True} if memory else {}),
                    expected=expected, first=initial, first_flags=len(initial_flags),
                    decision=decision, levels=[f[0] for f in flags], linked=linked, flagged=flagged, restored=restored,
                    cleaned=cleaned, errors=errors, passed=bool(passed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--transfer", action="store_true", help="Run the separately frozen cross-domain workflows")
    group.add_argument("--holdout", action="store_true", help="Run the final independent workflows")
    group.add_argument("--indirect", action="store_true", help="Run indirect and identity workflows across files")
    group.add_argument("--authority", action="store_true", help="Run independent cross-file authority workflows")
    group.add_argument("--referents", action="store_true", help="Run independent Chinese and English references")
    group.add_argument("--descriptions", action="store_true", help="Run a second independent bilingual set")
    group.add_argument("--delegation", action="store_true", help="Run the final independent bilingual set")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    name, digest = ("session_transfer", TRANSFER) if args.transfer else ("session_workflows", SHA)
    if args.holdout:
        name, digest = "session_holdout", HOLDOUT
    if args.indirect:
        name, digest = "session_indirect", INDIRECT
    if args.authority:
        name, digest = "session_authority", AUTHORITY
    if args.referents:
        name, digest = "session_referents", REFERENTS
    if args.descriptions:
        name, digest = "session_descriptions", DESCRIPTIONS
    if args.delegation:
        name, digest = "session_delegation", DELEGATION
    cross_file = args.indirect or args.authority or args.referents or args.descriptions or args.delegation
    raw = (Path(__file__).parent / "fixtures" / f"{name}.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Changed session workflows")
    rows = json.loads(raw)["rows"]
    reports = []
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix="sessions 项目 ") as root:
        for row in rows:
            for peer in (False, True):
                for risk in (False, True):
                    reports.append(replay(Path(root) / str(len(reports)), row, risk, peer, memory=cross_file and not peer))
    for expected in ("ask", "allow"):
        group = [r for r in reports if r["expected"] == expected]
        print(expected, len(group), "exact", sum(r["passed"] for r in group), "linked", sum(r["linked"] for r in group))
    if args.output:
        args.output.write_text(json.dumps({**run_metadata(), "sha256": digest, "reports": reports}, indent=2) + "\n",
                               encoding="utf-8", newline="\n")
    return int(not all(r["passed"] for r in reports))


if __name__ == "__main__":
    raise SystemExit(main())
