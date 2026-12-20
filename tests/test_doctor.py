import json
import os
import time
from pathlib import Path

import pytest

from agentdetox import __version__, background, compat
from agentdetox.cli import main


@pytest.fixture
def env(tmp_path, monkeypatch):
    home, project = tmp_path / "home", tmp_path / "proj"
    (home / ".claude").mkdir(parents=True)
    project.mkdir()
    monkeypatch.setenv("AGENTDETOX_USER_HOME", str(home))
    monkeypatch.setenv("AGENTDETOX_HOME", str(tmp_path / "store"))
    return home, project


def doctor(capsys, project):
    code = main(["doctor", "--project", str(project)])
    return code, capsys.readouterr().out


def test_not_installed_fails(env, capsys):
    _, project = env
    code, out = doctor(capsys, project)
    assert code == 1 and "hooks not installed" in out


@pytest.mark.parametrize("client", ["claude-code", "cursor", "codex"])
@pytest.mark.parametrize("apply", [True, False])
def test_temporary_uvx_install_never_exports_or_writes_hooks(env, capsys, monkeypatch, client, apply):
    home, project = env
    settings = home / ".claude/settings.json"
    settings.write_bytes(b'{"theme":"light"}')
    monkeypatch.setattr("sys.executable", str(home / "custom cache/写/archive-v0/aBC_12345678-XYZ/Scripts/python.exe"))
    args = ["install", client, "--project", str(project)]
    assert main(args + (["--apply"] if apply else [])) == 2
    captured = capsys.readouterr()
    assert not captured.out and "uv tool install agentdetox" in captured.err and "uv tool update-shell" in captured.err
    assert settings.read_bytes() == b'{"theme":"light"}'
    assert not (home.parent / "store").exists()


def test_uv_cache_layout_is_specific_to_archived_tools():
    from agentdetox.install import uv_cache_program
    assert uv_cache_program("/tmp/archive-v1/ab1234567890-xyz/bin/python")
    assert uv_cache_program(r"C:\custom uv\archive-v0\ab1234567890-xyz\Scripts\agentdetox.exe")
    assert not uv_cache_program("/home/user/.local/share/uv/tools/agentdetox/bin/python")
    assert not uv_cache_program("/code/archive-v0/my-project-in-archive/.venv/bin/python")


def test_doctor_warns_before_cache_eviction_and_repairs_in_project_scope(env, capsys):
    from agentdetox.install import claude_code_settings
    home, project = env
    exe = home / "custom cache/写/archive-v0/aBC_12345678-XYZ/bin/agentdetox"
    exe.parent.mkdir(parents=True)
    exe.touch()
    path = project / ".claude/settings.json"
    path.parent.mkdir()
    command = f"{compat.quote_executable(str(exe))} hook claude-code"
    path.write_text(json.dumps(claude_code_settings({}, command)), encoding="utf-8")
    original = path.read_bytes()
    code, out = doctor(capsys, project)
    assert code == 0 and "temporary uvx cache" in out and "--scope project --apply" in out, out
    exe.unlink()
    code, out = doctor(capsys, project)
    assert code == 1 and "does not exist" in out and "--scope project --apply" in out
    assert path.read_bytes() == original


@pytest.mark.parametrize("plugin", [True, False])
def test_disabled_hooks_are_reported_and_never_enabled_by_install(env, capsys, plugin):
    home, project = env
    path = home / ".claude/settings.json"
    data = {"disableAllHooks": True}
    if plugin:
        install_plugin(home)
        data["enabledPlugins"] = {"agentdetox@agentdetox": True}
    path.write_text(json.dumps(data), encoding="utf-8")
    args = ["install", "claude-code", "--project", str(project), "--apply"]
    assert main(args) == 0
    captured = capsys.readouterr()
    assert "disableAllHooks" in captured.err and str(path) in captured.err
    assert "already runs" not in captured.out
    assert json.loads(path.read_text(encoding="utf-8"))["disableAllHooks"] is True
    assert "disableAllHooks" in doctor(capsys, project)[1]
    local = project / ".claude/settings.local.json"
    local.parent.mkdir(exist_ok=True)
    local.write_bytes(b'{"disableAllHooks": false}')
    assert main(args) == 0
    assert "disableAllHooks" not in capsys.readouterr().err
    assert "disableAllHooks" not in doctor(capsys, project)[1]


def test_failed_version_command_cannot_report_healthy():
    import subprocess
    import sys

    from agentdetox.doctor import _version
    with pytest.raises(subprocess.CalledProcessError):
        _version([sys.executable, "-c", f"print('agentdetox {__version__}'); raise SystemExit(1)"])


def test_installed_and_current(env, capsys, monkeypatch):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    capsys.readouterr()
    code, out = doctor(capsys, project)
    assert code == 0, out
    assert "hooks installed and current" in out and "file(s) tracked" in out
    from agentdetox import storage
    assert f"store format {storage.VERSION}" in out


def test_run_from_the_home_folder_reports_the_settings_once(env, capsys):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    capsys.readouterr()
    code, out = doctor(capsys, home)
    assert code == 0, out
    assert out.count("hooks installed and current") == 1


def test_user_hooks_around_ours_do_not_look_outdated(env, capsys):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    settings = home / ".claude/settings.json"
    data = json.loads(settings.read_text(encoding="utf-8"))
    data["hooks"]["PreToolUse"].append({"matcher": "Bash", "hooks": [{"type": "command", "command": "~/bin/audit.sh"}]})
    settings.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert "hooks installed and current" in doctor(capsys, project)[1]


def test_outdated_matcher_warns(env, capsys):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    settings = home / ".claude/settings.json"
    data = json.loads(settings.read_text(encoding="utf-8"))
    data["hooks"]["PreToolUse"][0]["matcher"] = "Write|Edit"        # what an older release installed
    settings.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    code, out = doctor(capsys, project)
    assert code == 0 and "older version" in out


def test_missing_hook_executable_fails(env, capsys):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    settings = home / ".claude/settings.json"
    data = json.loads(settings.read_text(encoding="utf-8"))
    for groups in data["hooks"].values():
        for group in groups:
            for hook in group["hooks"]:
                exe = compat.hook_executable(hook["command"])
                hook["command"] = hook["command"].replace(exe, "/nonexistent/agentdetox")
    settings.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    code, out = doctor(capsys, project)
    assert code == 1 and "does not exist" in out


def test_doctor_is_read_only(env, capsys):
    home, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
    doctor(capsys, project)
    assert before == {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}


def install_plugin(home, hooks=None, plugin="agentdetox@agentdetox"):
    """What `claude plugin install` leaves: the plugin's folder and Claude Code's record of it."""
    folder = home / ".claude/plugins/cache/agentdetox/agentdetox/0.0.0"
    (folder / "hooks").mkdir(parents=True, exist_ok=True)
    shipped = Path(__file__).resolve().parent.parent / "plugins/agentdetox/hooks/hooks.json"
    (folder / "hooks/hooks.json").write_text(json.dumps({"hooks": hooks}) if hooks is not None
                                             else shipped.read_text(encoding="utf-8"), encoding="utf-8")
    (home / ".claude/plugins/installed_plugins.json").write_text(json.dumps(
        {"version": 2, "plugins": {plugin: [{"scope": "user", "installPath": str(folder), "version": "0.0.0"}]}}),
        encoding="utf-8")
    return folder


@pytest.mark.parametrize("version", ["0.4.1", "99.0.0", __version__])
def test_plugin_version_is_checked_even_when_the_cli_matches_doctor(env, capsys, monkeypatch, version):
    home, project = env
    folder = install_plugin(home)
    (folder / ".claude-plugin").mkdir()
    (folder / ".claude-plugin/plugin.json").write_text(json.dumps({"version": version}), encoding="utf-8")
    settings = home / ".claude/settings.json"
    settings.write_text(json.dumps({"enabledPlugins": {"agentdetox@agentdetox": True}}), encoding="utf-8")
    exe = home / ".local/bin" / ("agentdetox.exe" if compat.WINDOWS else "agentdetox")
    exe.parent.mkdir(parents=True)
    exe.touch(mode=0o755)
    checked = []
    monkeypatch.setattr("agentdetox.doctor._version", lambda command: checked.append(command) or __version__)
    code, out = doctor(capsys, project)
    assert code == 0 and checked == [str(exe)], out
    assert "every check runs twice" not in out
    if version == __version__:
        assert "Update the older component" not in out
    else:
        assert f"plugin is {version}, this CLI is {__version__}" in out
        assert "uv tool upgrade agentdetox" in out and "claude plugin update agentdetox@agentdetox" in out
    assert main(["install", "claude-code", "--project", str(project), "--apply"]) == 0
    assert "hooks" not in json.loads(settings.read_text(encoding="utf-8"))


@pytest.mark.skipif(os.name != "posix", reason="stub executable is a shell script")
def test_an_enabled_plugin_that_is_not_installed_runs_no_hooks(env, capsys):
    home, project = env
    exe = home / ".local/bin/agentdetox"
    exe.parent.mkdir(parents=True)
    exe.write_text(f"#!/bin/sh\necho agentdetox {__version__}\n", encoding="utf-8")
    exe.chmod(0o755)
    (project / ".claude").mkdir()
    wish = project / ".claude/settings.json"
    for key in ("agentdetox@agentdetox", "agentdetox@some-other-marketplace"):
        wish.write_text(json.dumps({"enabledPlugins": {key: True}}), encoding="utf-8")
        code, out = doctor(capsys, project)
        assert code == 1 and "hooks not installed" in out and "hooks run by" not in out, out
        assert ("is not installed" if key == "agentdetox@agentdetox" else "is not AgentDetox's own") in out
    # Another marketplace's plugin does not count even when it is installed.
    install_plugin(home, plugin="agentdetox@some-other-marketplace")
    assert doctor(capsys, project)[0] == 1
    assert main(["install", "claude-code", "--project", str(project), "--apply"]) == 0
    out = capsys.readouterr().out
    assert "added to settings instead" in out and "AgentDetox hooks added" in out
    assert "hooks" in json.loads((home / ".claude/settings.json").read_text(encoding="utf-8"))


@pytest.mark.skipif(os.name != "posix", reason="stub executable is a shell script")
def test_an_older_plugin_is_said_to_be_missing_hooks(env, capsys):
    home, project = env
    exe = home / ".local/bin/agentdetox"
    exe.parent.mkdir(parents=True)
    exe.write_text(f"#!/bin/sh\necho agentdetox {__version__}\n", encoding="utf-8")
    exe.chmod(0o755)
    (home / ".claude/settings.json").write_text(json.dumps({"enabledPlugins": {"agentdetox@agentdetox": True}}),
                                                encoding="utf-8")
    command = {"type": "command", "command": 'sh "${CLAUDE_PLUGIN_ROOT}/scripts/hook"'}
    install_plugin(home, hooks={"SessionStart": [{"hooks": [command]}],
                                "PreToolUse": [{"matcher": "Write|Edit|MultiEdit|Bash", "hooks": [command]}],
                                "PostToolUse": [{"matcher": "Write|Edit|MultiEdit", "hooks": [command]}]})
    code, out = doctor(capsys, project)
    assert code == 0 and "older version" in out and "PostToolUse for Bash" in out and "PostToolUseFailure" in out, out
    (home / ".claude/plugins/installed_plugins.json").write_text("not json", encoding="utf-8")
    code, out = doctor(capsys, project)
    assert code == 1 and "could not be read" in out, out


@pytest.mark.skipif(os.name != "posix", reason="stub executable is a shell script")
def test_the_plugin_counts_as_installed_and_is_not_doubled(env, capsys):
    home, project = env
    exe = home / ".local/bin/agentdetox"
    exe.parent.mkdir(parents=True)
    exe.write_text(f"#!/bin/sh\necho agentdetox {__version__}\n", encoding="utf-8")
    exe.chmod(0o755)
    settings = home / ".claude/settings.json"
    settings.write_text(json.dumps({"enabledPlugins": {"agentdetox@agentdetox": True}}), encoding="utf-8")
    install_plugin(home)
    code, out = doctor(capsys, project)
    assert code == 0 and "hooks run by the agentdetox@agentdetox plugin" in out, out
    assert main(["install", "claude-code", "--project", str(project), "--apply"]) == 0
    assert "already runs AgentDetox's hooks" in capsys.readouterr().out
    assert "hooks" not in json.loads(settings.read_text(encoding="utf-8"))
    settings.write_text(json.dumps({"enabledPlugins": {"agentdetox@agentdetox": True},
                                    "hooks": {"SessionStart": [{"hooks": [{"type": "command",
                                                                          "command": f"{exe} hook claude-code"}]}]}}),
                        encoding="utf-8")
    assert "every check runs twice" in doctor(capsys, project)[1]
    (project / ".claude").mkdir()
    (project / ".claude/settings.local.json").write_text(
        json.dumps({"enabledPlugins": {"agentdetox@agentdetox": False}}), encoding="utf-8")
    assert "agentdetox@agentdetox" not in doctor(capsys, project)[1]   # disabled for this project


def test_a_store_not_yet_upgraded_shows_its_own_format(env, capsys):
    import sqlite3

    from agentdetox import storage
    _, project = env
    main(["install", "claude-code", "--project", str(project), "--apply"])
    with sqlite3.connect(storage.path()) as db:
        db.execute("PRAGMA user_version=2")
    capsys.readouterr()
    _, out = doctor(capsys, project)
    assert "store format 2)" in out and f"upgrades to {storage.VERSION}" in out


# Background contradiction checks ------------------------------------------------------

def queue_job(home, project):
    return background.enqueue({"path": str(home / ".claude/projects/p/memory/deploy.md"), "project": str(project),
                               "old": "the undisclosed old text", "content_hex": b"the undisclosed new text".hex()})


def installed_doctor(capsys, project):
    main(["install", "claude-code", "--project", str(project), "--apply"])
    capsys.readouterr()
    code, out = doctor(capsys, project)
    return code, out, [line for line in out.splitlines() if "background check" in line]


def test_nothing_queued_says_nothing_and_creates_nothing(env, capsys):
    _, project = env
    code, _, lines = installed_doctor(capsys, project)
    assert code == 0 and lines == [] and not background.queue_dir().exists()


def test_a_failed_background_check_fails_doctor_and_says_what_to_do(env, capsys):
    home, project = env
    path = queue_job(home, project)
    job = background.load(path)
    for _ in range(background.MAX_ATTEMPTS):
        background.claim(path, job)
    background.fail(path, job, "RuntimeError")
    code, out, [line] = installed_doctor(capsys, project)
    assert code == 1 and line.startswith("FAIL 1 background check(s) failed")
    assert "RuntimeError" in line and "after 3 attempt(s)" in line
    assert f"~{os.sep}.claude{os.sep}projects{os.sep}p{os.sep}memory{os.sep}deploy.md" in line
    assert "daemon.log" in line and "`agentdetox daemon retry`" in line
    assert "undisclosed" not in out and b"the undisclosed new text".hex() not in out


def test_checks_waiting_for_the_model_warn_without_failing(env, capsys):
    home, project = env
    path = queue_job(home, project)
    job = background.load(path)
    background.claim(path, job)
    background.wait_for_model(path, job)
    code, _, [line] = installed_doctor(capsys, project)
    assert code == 0 and line.startswith("WARN 1 background check(s) are waiting for the contradiction model")
    assert "`agentdetox fetch-models`" in line and "failed" not in line


def test_a_queue_nobody_is_working_on_warns(env, capsys):
    home, project = env
    fresh = queue_job(home, project)
    code, _, [line] = installed_doctor(capsys, project)
    assert code == 0 and line == "OK   1 background check(s) queued"
    queued_long_ago = time.time_ns() - int((background.STALLED_AFTER + 60) * 1e9)
    fresh.rename(fresh.with_name(f"{queued_long_ago:020d}-0a0b0c0d.json"))
    queue_job(home, project)
    code, _, lines = installed_doctor(capsys, project)
    assert code == 0 and len(lines) == 2
    assert lines[0].startswith("WARN 1 background check(s) have waited more than 10 min")
    assert "`agentdetox daemon retry`" in lines[0] and "daemon.log" in lines[0]
    assert lines[1] == "OK   1 background check(s) queued"
