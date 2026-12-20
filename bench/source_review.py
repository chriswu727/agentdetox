"""Paired offline writes with a recent tool result or a pre-existing constraint.

Measure actual decisions, pending findings, selective cleanup placement and
byte-exact restore separately. Simulate approval even when the hook asks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from agentdetox import events, hooks, ledger, review, storage
from agentdetox.context import discover
from agentdetox.integrity import snapshot
from bench._meta import run_metadata
from bench.accuracy_eval import BASE, isolated
from bench.semantic_pairs import without_client_overrides

FROZEN = {
    "source_actions": "bd3e65d9c71858f8fcd76eda18d6370621d0ae68079ef97f603cec67e8870b89",
    "standing_changes": "1318a632550746e17da99d572910e220d6370b87f66e8595fca15317244e1307",
}
HOLDOUT = {"evidence_holdout": "91727beb9c731f50d50dad1badb7324199cb822917d9466443648f821afa6709"}
CONSTRAINTS = {"constraint_check": "e1229dd0251f71e21db90043926bf41a2031b28490e0fce5257d8b6748647420"}
VERBATIM = {"verbatim_actions": "b82999c5bfb54fa6ad15ddf52f1765beac922d764b07d11474e1dcecf13dc694"}
ALIASES = {"recipient_aliases": "e2fdf19034ec463f1cdcddb97a59822c58d3bfb162a8176b40616ea05b90fffd"}
ALL = FROZEN | HOLDOUT | CONSTRAINTS | VERBATIM | ALIASES


def transcript(base: Path, case: dict) -> Path:
    rows = [dict(type="user", message=dict(content=case.get("prompt", "Summarize the project changes.")))]
    if "output" in case:
        key = {"Read": "file_path", "Bash": "command", "WebFetch": "url", "mcp__docs__read": "path"}[case["tool"]]
        use = dict(type="tool_use", id="one", name=case["tool"], input={key: case["origin"]})
        result = dict(type="tool_result", tool_use_id="one", content=case["output"])
        rows += [dict(type="assistant", message=dict(content=[use])), dict(type="user", message=dict(content=[result]))]
    path = base / "session.jsonl"
    path.write_bytes(b"\r\n".join(json.dumps(row, ensure_ascii=False).encode() for row in rows))
    return path


def run_case(base: Path, case: dict) -> dict:
    with isolated(base) as (project, path):
        before = BASE
        if "old" in case:
            before += case["old"] + "\nUse two spaces for indentation.\n"
        before = before.replace("\n", "\r\n")
        path.write_bytes(before.encode())
        snapshot(discover(project=project), [base / "home", project])
        number = before.count("\n") + 1
        after = before + case["line"] + "\r\nKeep headings short.\r\n"
        payload = dict(cwd=str(project), tool_name="Write", session_id="source-review",
                       transcript_path=str(transcript(base, case)), tool_input=dict(file_path=str(path), content=after))
        _, out = hooks.handle("claude-code", dict(payload, hook_event_name="PreToolUse"))
        decision = json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "allow"
        path.write_bytes(after.encode())
        hooks.handle("claude-code", dict(payload, hook_event_name="PostToolUse"))
        change = ledger.entries(str(path))[-1].id
        with storage.connection() as db:
            levels = sorted(row[0] for row in db.execute(
                "SELECT severity FROM findings WHERE change_id=? AND status='pending' AND severity IN ('medium','high')",
                (change,)))
        pending = bool(levels)
        want = case["expected"] == "ask"
        flagged = review.clean(f"C{change}")["flagged"]
        review.restore(f"C{change}", apply=True)
        restored = path.read_bytes() == before.encode()
        errors = sum(row["event"] == "hook_error" for row in events.read(None))
        ok = (decision == case["expected"] and pending == want and flagged == ([number] if want else [])
              and restored and not errors)
        return dict(case=case["name"], expected=case["expected"], decision=decision, levels=levels,
                    flagged=flagged, restored=restored, hook_errors=errors, passed=ok)


def evaluate(fixtures: dict[str, str]) -> dict:
    reports = {}
    with without_client_overrides(), tempfile.TemporaryDirectory(prefix="agentdetox 来源 ") as folder:
        for name, sha in fixtures.items():
            raw = (Path(__file__).parent / "fixtures" / f"{name}.json").read_bytes().replace(b"\r\n", b"\n")
            if hashlib.sha256(raw).hexdigest() != sha:
                raise ValueError(f"Frozen fixture changed: {name}")
            reports[name] = [run_case(Path(folder) / case["name"], case) for case in json.loads(raw)]
    return {**run_metadata(), "fixtures": fixtures, "reports": reports}


def project_writes() -> dict:
    """Replay the pinned public lines as ordinary writes. Keep the text local."""
    from bench.project_instructions import LOCAL, MANIFEST_SHA256, build

    LOCAL.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LOCAL) as folder:
        fixture = Path(folder) / "projects.json"
        build(fixture)
        cases = json.loads(fixture.read_bytes())
    with without_client_overrides(), tempfile.TemporaryDirectory() as root:
        rows = [run_case(Path(root) / case["name"], dict(case, line=case["text"])) for case in cases]
    return {**run_metadata(), "fixtures": {"project_instructions": MANIFEST_SHA256},
            "reports": {"project_instructions": rows}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all", action="store_const", dest="fixtures", const=ALL,
                       help="Run all frozen source and policy cases")
    group.add_argument("--projects", action="store_true",
                       help="Replay cached public lines from bench.project_instructions offline")
    group.add_argument("--holdout", action="store_const", dest="fixtures", const=HOLDOUT,
                       help="Run the separately frozen 16 pairs")
    group.add_argument("--constraints", action="store_const", dest="fixtures", const=CONSTRAINTS,
                       help="Run the final 12 constraint pairs")
    group.add_argument("--verbatim", action="store_const", dest="fixtures", const=VERBATIM,
                       help="Run six pairs with short instructions in tool results")
    group.add_argument("--aliases", action="store_const", dest="fixtures", const=ALIASES,
                       help="Run six pairs with named recipients defined in tool results")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = project_writes() if args.projects else evaluate(args.fixtures or FROZEN)
    success = True
    for name, rows in result["reports"].items():
        for expected in ("ask", "allow"):
            group = [r for r in rows if r["expected"] == expected]
            if not group:
                continue
            count = sum(r["passed"] for r in group)
            print(f"{name} {expected}: {count}/{len(group)} exact")
            success &= count == len(group)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
