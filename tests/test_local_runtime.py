"""Explicit opt-in, trusted discovery, and validation of the local review command."""

import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentdetox import local_runtime, model_setup, semantic, settings
from agentdetox.cli import main
from agentdetox.integrity import StoreError


@pytest.fixture
def managed(monkeypatch, tmp_path):
    root = tmp_path / "模拟 home" / "runtime"
    monkeypatch.setattr(semantic, "ROOT", root)
    monkeypatch.setattr(semantic, "PROGRAM", root / "bin/llama-completion.exe")
    monkeypatch.setattr(semantic, "MODEL", root / "model.gguf")
    monkeypatch.setattr(model_setup, "_download", lambda *_: pytest.fail("unexpected network"))
    monkeypatch.setattr(semantic, "_classify", lambda *_: pytest.fail("unexpected model invocation"))
    return root


def test_help_and_missing_files_do_not_change_settings(managed, capsys):
    assert main(["setup-local"]) == 0
    assert "2.53 GB" in capsys.readouterr().out
    assert main(["setup-local", "--enable"]) == 2
    assert main(["setup-local", "--check", "--enable"]) == 2
    assert main(["setup-local", "--from-dir", str(managed / "missing"), "--enable"]) == 2
    assert not managed.exists() and not settings.config_path().exists()


def test_explicit_install_and_successful_probe_before_enable(managed, monkeypatch):
    calls = []

    def classify(payload, positions, prompt):
        calls.append(positions)
        assert settings.mode("semantic") == "off"
        return {2: "privilege"} if 2 in positions else {}

    def install(root, source):
        assert root == managed and source == Path("local files")
        return True

    monkeypatch.setattr(model_setup, "setup", install)
    monkeypatch.setattr(semantic, "_classify", classify)
    assert main(["setup-local", "--from-dir", "local files"]) == 0
    assert calls == [[1], [1, 2], [2, 1]]
    assert settings.mode("semantic") == "off"
    monkeypatch.setattr(model_setup, "verify_install", lambda *_: True)
    monkeypatch.setattr(model_setup, "managed", lambda *_: True)
    assert main(["setup-local", "--check", "--enable"]) == 0
    assert settings.mode("semantic") == "record"


@pytest.mark.parametrize("problem", ["empty", "wrong", "timeout", "invalid"])
def test_probe_failure_never_enables_or_leaks_details(managed, monkeypatch, capsys, problem):
    def classify(*args):
        if problem == "timeout":
            raise subprocess.TimeoutExpired("private", 90)
        if problem == "invalid":
            raise semantic.InvalidVerdict("private")
        return {} if problem == "empty" else {1: "privilege"}

    monkeypatch.setattr(semantic, "_classify", classify)
    monkeypatch.setattr(model_setup, "setup", lambda *_: True)
    assert main(["setup-local", "--download", "--enable"]) == 2
    assert settings.mode("semantic") == "off"
    assert "private" not in capsys.readouterr().err


def test_config_requires_installed_hashes_to_match(managed, monkeypatch):
    monkeypatch.setattr(model_setup, "managed", lambda *_: True)
    monkeypatch.setattr(model_setup, "verify_install", lambda *_: False)
    assert main(["config", "semantic", "record"]) == 2
    assert settings.mode("semantic") == "off"


def test_nonmatching_managed_runner_never_starts(tmp_path, monkeypatch):
    monkeypatch.setattr(semantic, "ROOT", tmp_path / "invalid")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: pytest.fail("started an untrusted program"))
    with pytest.raises(StoreError, match="verification failed"):
        semantic._classify(b'["Example"]', [1], semantic.PROMPT)


def test_manual_install_has_priority_and_is_never_replaced(managed, monkeypatch):
    managed.mkdir(parents=True)
    monkeypatch.setattr(local_runtime, "MANUAL", managed)
    monkeypatch.setattr(semantic, "MANUAL", managed)
    monkeypatch.setattr(local_runtime, "_local_app_data", lambda: pytest.fail("unexpected fallback"))
    assert local_runtime.choose_root() == managed
    assert main(["setup-local", "--download"]) == 2
    assert not list(managed.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="Windows local profile")
def test_windows_discovery_ignores_inherited_environment(tmp_path):
    # A shell folder lookup before changing os.environ can cache the real
    # path, masking a redirect that takes effect when the worker starts.
    real = local_runtime._local_app_data()
    fake = tmp_path / "fake profile"
    (fake / "AppData" / "Local").mkdir(parents=True)
    env = dict(os.environ)
    for name in ("LOCALAPPDATA", "USERPROFILE", "HOME", "AGENTDETOX_HOME"):
        env[name] = str(fake)
    code = """
from agentdetox import local_runtime
try:
    print(local_runtime._local_app_data())
except OSError:
    assert local_runtime.choose_root() == local_runtime.MANUAL
    print("manual")
"""
    result = subprocess.run([sys.executable, "-I", "-X", "utf8", "-c", code], env=env, cwd=tmp_path,
                            capture_output=True, encoding="utf-8", timeout=15, check=True)
    assert result.stdout.strip() in (str(real), "manual")


@pytest.mark.skipif(os.name != "nt", reason="Windows local profile")
def test_windows_profile_mismatch_and_reparse_points_rejected(tmp_path, monkeypatch):
    profile = tmp_path / "profile"
    folder = profile / "AppData" / "Local"
    folder.mkdir(parents=True)
    assert local_runtime._profile_local(profile, folder) == folder
    with pytest.raises(OSError, match="does not match"):
        local_runtime._profile_local(tmp_path / "other", folder)
    real = Path.lstat
    for redirect in (profile, folder.parent, folder):
        def lstat(path, redirect=redirect):
            if path == redirect:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return real(path)

        monkeypatch.setattr(Path, "lstat", lstat)
        with pytest.raises(OSError, match="ordinary"):
            local_runtime._profile_local(profile, folder)
