"""The Claude Code plugin: kept in step with the package, and its hook script finds
AgentDetox the way the README says."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from agentdetox import __version__
from agentdetox.install import claude_code_settings

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "agentdetox"
SCRIPT = PLUGIN / "scripts" / "hook"


def _matchers(hooks: dict) -> dict:
    return {event: [g.get("matcher") for g in groups] for event, groups in hooks.items()}


def test_plugin_matches_the_package():
    manifest = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    pinned = re.search(r"^VERSION=(\S+)$", SCRIPT.read_text(encoding="utf-8"), re.M).group(1)
    assert manifest["version"] == pinned == __version__
    hooks = json.loads((PLUGIN / "hooks/hooks.json").read_text(encoding="utf-8"))["hooks"]
    assert _matchers(hooks) == _matchers(claude_code_settings({}, "x")["hooks"])
    main, probe = hooks["SessionStart"][0]["hooks"]
    assert probe["command"] == main["command"] + " --check-version"
    for event in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
        assert hooks[event][0]["hooks"] == [main]
    market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
    [entry] = market["plugins"]
    assert entry["name"] == manifest["name"] and (ROOT / entry["source"]).resolve() == PLUGIN
    # Keys Claude Code 2.1.111 rejects as unrecognised (`claude plugin validate`), though later versions accept them.
    assert "description" not in market and "displayName" not in manifest


def run(tmp_path, event, path_dirs=(), *, probe=False):
    shell, tools = "sh", ["/usr/bin", "/bin"]
    env = {"HOME": str(tmp_path / "home")}
    if os.name == "nt":
        with pytest.MonkeyPatch.context() as imports:
            imports.syspath_prepend(str(ROOT))
            from scripts.platform_tools import git_bash
        sh = Path(git_bash()).with_name("sh.exe")
        shell = str(sh)
        tools = [str(sh.parent), str(sh.parent.parent / "usr/bin")]
        env["SystemRoot"] = os.environ["SystemRoot"]
    env["PATH"] = os.pathsep.join([*map(str, path_dirs), *tools])
    payload = json.dumps({"hook_event_name": event, "cwd": str(tmp_path)})
    args = [shell, str(SCRIPT)] + (["--check-version"] if probe else [])
    return subprocess.run(args, input=payload, capture_output=True, text=True, encoding="utf-8",
                          cwd=tmp_path, env=env, timeout=20, check=True)


def stub(path: Path, name: str, version: str = __version__) -> None:
    path.mkdir(parents=True, exist_ok=True)
    # Git Bash can mount the Windows temp directory at /tmp. Report the
    # native path of the executable instead of guessing the mount prefix.
    executable = '$(cygpath -am "$0")' if os.name == "nt" else '$0'
    script = ('#!/bin/sh\necho "$*" >> calls\n'
              f'''if [ "$1" = --version ]; then printf 'agentdetox {version}\\r\\n'; exit 0; fi\n'''
              f'echo "{executable} $*"; cat\n')
    (path / name).write_text(script, encoding="utf-8", newline="\n")
    (path / name).chmod(0o755)


def test_script_prefers_the_installed_command(tmp_path):
    stub(tmp_path / "home/.local/bin", "agentdetox")
    stub(tmp_path / "elsewhere", "uvx")
    out = run(tmp_path, "PreToolUse", [tmp_path / "elsewhere"]).stdout
    command, payload = out.split("\n", 1)
    path, args = command.rsplit(" hook ", 1)
    assert Path(path).samefile(tmp_path / "home/.local/bin/agentdetox")
    assert args == "claude-code" and json.loads(payload)["hook_event_name"] == "PreToolUse"
    assert (tmp_path / "calls").read_text() == "hook claude-code\n"


def test_script_falls_back_to_the_pinned_release_through_uvx(tmp_path):
    stub(tmp_path / "bin", "uvx")
    out = run(tmp_path, "PreToolUse", [tmp_path / "bin"]).stdout
    assert f"--from agentdetox=={__version__} agentdetox hook claude-code" in out
    assert not run(tmp_path, "SessionStart", [tmp_path / "bin"], probe=True).stdout
    assert len((tmp_path / "calls").read_text().splitlines()) == 1


def test_without_agentdetox_the_user_is_told_once_and_the_agent_works(tmp_path):
    started = run(tmp_path, "SessionStart")
    out = json.loads(started.stdout)
    assert started.returncode == 0 and "not installed" in out["systemMessage"]
    assert "Mention this to the user once" in out["hookSpecificOutput"]["additionalContext"]
    assert not run(tmp_path, "SessionStart", probe=True).stdout
    write = run(tmp_path, "PreToolUse")
    assert (write.returncode, write.stdout) == (0, "")


@pytest.mark.parametrize("version", ["0.4.1", "99.0.0"])
def test_session_start_warns_when_the_local_cli_and_plugin_differ(tmp_path, version):
    tmp_path /= "开发 home"
    stub(tmp_path / "home/.local/bin", "agentdetox", version)
    stub(tmp_path / "bin", "agentdetox")
    probe = run(tmp_path, "SessionStart", [tmp_path / "bin"], probe=True)
    out = json.loads(probe.stdout)
    assert version in out["systemMessage"] and __version__ in out["systemMessage"]
    assert "uv tool upgrade agentdetox" in out["systemMessage"]
    assert "claude plugin update agentdetox@agentdetox" in out["systemMessage"]
    assert out["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert out["systemMessage"] in out["hookSpecificOutput"]["additionalContext"]
    assert '"SessionStart"' in run(tmp_path, "SessionStart", [tmp_path / "bin"]).stdout
    assert (tmp_path / "calls").read_text().splitlines() == ["--version", "hook claude-code"]


def test_path_cli_with_matching_version_is_quiet_even_with_crlf(tmp_path):
    stub(tmp_path / "bin", "agentdetox")
    assert not run(tmp_path, "SessionStart", [tmp_path / "bin"], probe=True).stdout
    assert (tmp_path / "calls").read_text() == "--version\n"


def test_unexpected_version_output_is_not_forwarded(tmp_path):
    stub(tmp_path / "bin", "agentdetox", '0.0.0 "unexpected output"')
    probe = run(tmp_path, "SessionStart", [tmp_path / "bin"], probe=True)
    assert "unexpected output" not in probe.stdout
    assert "could not verify" in json.loads(probe.stdout)["systemMessage"]
