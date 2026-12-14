"""Offline tests for explicit local review setup with tiny synthetic assets."""

import hashlib
import io
import stat
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from agentdetox import model_setup as setup

FILES = {"llama-completion.exe": b"test runner", "libomp.dll": b"test library", "LICENSE-LLVM-OpenMP": b"notice"}


@pytest.fixture
def assets(tmp_path, monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(setup, "HTTPSConnection", reject)
    source = tmp_path / "downloads"
    source.mkdir()
    archive = source / setup._ARCHIVE.name
    with zipfile.ZipFile(archive, "w") as bundle:
        for name, data in FILES.items():
            bundle.writestr(name, data)
        bundle.writestr("other.exe", b"not needed")
        bundle.writestr("../outside", b"not a permitted name")
    (source / setup._MODEL.name).write_bytes(b"model")
    for key in ("_ARCHIVE", "_MODEL"):
        asset = getattr(setup, key)
        data = (source / asset.name).read_bytes()
        monkeypatch.setattr(setup, key, replace(asset, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    entries = b"".join(n.encode() + b"\0" + hashlib.sha256(FILES[n]).digest() for n in sorted(FILES))
    monkeypatch.setattr(setup, "_FILES", set(FILES))
    monkeypatch.setattr(setup, "_BIN_SIZE", sum(map(len, FILES.values())))
    monkeypatch.setattr(setup, "_BIN_SHA256", hashlib.sha256(entries).hexdigest())
    return tmp_path / "本地 review" / "managed", source


def test_published_once_and_reverified_without_network(assets):
    root, source = assets
    assert not setup.verify_install(root)
    assert setup.setup(root, source)
    assert setup.managed(root) and setup.verify_runner(root) and setup.verify_install(root)
    assert {p.name: p.read_bytes() for p in (root / "bin").iterdir()} == FILES
    assert (root / "model.gguf").read_bytes() == b"model"
    assert {p.name for p in root.iterdir()} == {setup.MARKER, "bin", "model.gguf"}
    assert not setup.setup(root, None)
    assert not setup.setup(root, source / "missing")
    assert list(root.parent.iterdir()) == [root]


@pytest.mark.parametrize("asset", ["_ARCHIVE", "_MODEL"])
def test_integrity_failure_precedes_extraction(assets, monkeypatch, asset):
    root, source = assets
    path = source / getattr(setup, asset).name
    path.write_bytes(b"x" * path.stat().st_size)
    monkeypatch.setattr(setup, "_extract", lambda *_: pytest.fail("unverified content extracted"))
    with pytest.raises(setup.SetupError, match="SHA-256"):
        setup.setup(root, source)
    assert not list(root.parent.iterdir())


@pytest.mark.parametrize("name", ["bin/libomp.dll", "bin/another.dll", setup.MARKER, "model.gguf"])
def test_no_repair_or_overwrite_of_tampered_installation(assets, name):
    root, source = assets
    setup.setup(root, source)
    changed = root / name
    data = b"x" * (changed.stat().st_size if changed.exists() else 10)
    changed.write_bytes(data)
    if name != "model.gguf":
        assert not setup.verify_runner(root)
    assert not setup.verify_install(root)
    with pytest.raises(setup.SetupError, match="Move it aside"):
        setup.setup(root, None)
    assert changed.read_bytes() == data


def test_full_integrity_check_handles_inaccessible_model(assets, monkeypatch):
    root, source = assets
    setup.setup(root, source)
    digest = setup._digest

    def unreadable(path):
        if path.name == "model.gguf":
            raise PermissionError
        return digest(path)

    monkeypatch.setattr(setup, "_digest", unreadable)
    assert setup.verify_runner(root)
    assert not setup.verify_install(root)


def test_unknown_directory_and_competing_publish(assets, monkeypatch):
    root, source = assets
    extract = setup._extract

    def competing_publish(*args):
        extract(*args)
        root.mkdir()
        (root / "mine").write_bytes(b"untouched")

    monkeypatch.setattr(setup, "_extract", competing_publish)
    with pytest.raises(setup.SetupError):
        setup.setup(root, source)
    with pytest.raises(setup.SetupError, match="Move it aside"):
        setup.setup(root, None)
    assert (root / "mine").read_bytes() == b"untouched"
    assert list(root.parent.iterdir()) == [root]


@pytest.mark.parametrize("name", [".", "bin", "bin/libomp.dll", "model.gguf", setup.MARKER])
def test_reparse_points_rejected_even_with_valid_bytes(assets, monkeypatch, name):
    root, source = assets
    setup.setup(root, source)
    real = Path.lstat

    def lstat(path):
        info = real(path)
        if path == root / name:
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return info

    monkeypatch.setattr(Path, "lstat", lstat)
    assert not setup.managed(root)
    with pytest.raises(setup.SetupError):
        setup.setup(root, None)


def test_disk_space_before_network(assets, monkeypatch):
    root, _ = assets
    monkeypatch.setattr(setup.shutil, "disk_usage", lambda p: SimpleNamespace(free=1))
    with pytest.raises(setup.SetupError, match="disk space"):
        setup.setup(root, None)
    assert not list(root.parent.iterdir())


def response(body=b"", status=200, location=None):
    stream = io.BytesIO(body)
    stream.status = status
    stream.getheader = lambda key: location
    return stream


def network(monkeypatch, *responses):
    factory = MagicMock()
    factory.return_value.getresponse.side_effect = responses
    monkeypatch.setattr(setup, "HTTPSConnection", factory)
    return factory


def test_download_follows_pinned_https_redirects_only(assets, monkeypatch, capsys):
    root, source = assets
    streams = []
    for asset in (setup._ARCHIVE, setup._MODEL):
        streams.extend([response(status=302, location=f"https://{asset.cdn}/asset?signature=private"),
                        response((source / asset.name).read_bytes())])
    connections = network(monkeypatch, *streams)
    assert setup.setup(root, None)
    assert [c.args[0] for c in connections.call_args_list] == [
        "github.com", setup._ARCHIVE.cdn, "huggingface.co", setup._MODEL.cdn]
    assert all(stream.closed for stream in streams)
    err = capsys.readouterr().err
    assert "100%" in err and "private" not in err


@pytest.mark.parametrize("location", ["http://github.com/file", "https://github.com.example.net/file",
                                      "https://user@github.com/file", "https://github.com:8080/file"])
def test_untrusted_redirect_and_signed_url_are_never_forwarded(assets, monkeypatch, capsys, location):
    root, _ = assets
    connections = network(monkeypatch, response(status=302, location=location + "?token=hidden"))
    with pytest.raises(setup.SetupError, match="Unexpected download host") as exc:
        setup.setup(root, None)
    assert connections.call_count == 1
    assert "hidden" not in str(exc.value) + capsys.readouterr().err
    assert not list(root.parent.iterdir())


@pytest.mark.parametrize("failure", ["short", "oversize", "timeout", "http"])
def test_incomplete_download_leaves_no_install(assets, monkeypatch, capsys, failure):
    root, _ = assets
    second = {"short": response(b""), "oversize": response(b"x" * (setup._ARCHIVE.size + 1)),
              "timeout": TimeoutError("token=hidden"), "http": response(status=403)}[failure]
    network(monkeypatch, response(status=302, location=f"https://{setup._ARCHIVE.cdn}/file?token=hidden"), second)
    with pytest.raises(setup.SetupError) as exc:
        setup.setup(root, None)
    assert "hidden" not in str(exc.value) + capsys.readouterr().err
    assert not list(root.parent.iterdir())
