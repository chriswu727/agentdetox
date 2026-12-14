"""Explicit installation of the pinned Windows x64 CPU runner and model."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import sys
import tempfile
import zipfile
from contextlib import closing, contextmanager
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import urljoin, urlsplit

MARKER = "agentdetox-local.json"


class SetupError(RuntimeError):
    """A safe diagnostic for the CLI, without signed download URLs."""


@dataclass(frozen=True)
class _Asset:
    name: str
    size: int
    sha256: str
    base: str
    cdn: str


_ARCHIVE = _Asset(
    "llama-b13171-bin-win-cpu-x64.zip", 25_741_203,
    "5d91f747a77f5418ba825ec7f6b7a51c31fdbada720a51ad6ba3c3982525fbef",
    "https://github.com/ggml-org/llama.cpp/releases/download/b13171/", "release-assets.githubusercontent.com",
)
_MODEL = _Asset(
    "Qwen3-4B-Instruct-2507-Q4_K_M.gguf", 2_497_281_120,
    "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597",
    "https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/a06e946bb6b655725eafa393f4a9745d460374c9/",
    "us.aws.cdn.hf.co",
)
ARCHIVE_NAME = _ARCHIVE.name
MODEL_NAME = _MODEL.name
_FILES = {
    "llama-completion.exe", "llama-completion-impl.dll", "llama-common.dll", "llama.dll",
    "ggml.dll", "ggml-base.dll", "libomp.dll", "LICENSE-LLVM-OpenMP",
    *(f"ggml-cpu-{cpu}.dll" for cpu in (
        "alderlake", "cannonlake", "cascadelake", "cooperlake", "haswell", "icelake", "ivybridge",
        "piledriver", "sandybridge", "sapphirerapids", "skylakex", "sse42", "x64", "zen4",
    )),
}
_BIN_SIZE = 36_821_789
# Hash sorted filename + NUL + raw SHA-256 for each selected member, independently
# of any writable installation metadata. See _runner_digest.
_BIN_SHA256 = "e18c35af7da5659915ac6b13741959007fbf175018c58ce343cc2c42f82afced"


def _marker() -> bytes:
    return json.dumps(dict(version=1, archive=_ARCHIVE.sha256, model=_MODEL.sha256)).encode()


def _check(path: Path, *, directory: bool = False) -> int:
    info = path.lstat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise SetupError("Expected ordinary directories and files without links or reparse points.")
    return info.st_size


def _digest(path: Path) -> bytes:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def _runner_digest(folder: Path) -> str:
    h = hashlib.sha256()
    for name in sorted(_FILES):
        h.update(name.encode() + b"\0" + _digest(folder / name))
    return h.hexdigest()


def managed(root: Path) -> bool:
    """Fast layout check only. The worker verifies binaries before use."""
    try:
        _check(root.parent, directory=True)
        _check(root, directory=True)
        folder = root / "bin"
        _check(folder, directory=True)
        return (
            {p.name for p in root.iterdir()} == {"bin", "model.gguf", MARKER}
            and _check(root / MARKER) == len(_marker()) and (root / MARKER).read_bytes() == _marker()
            and _check(root / "model.gguf") == _MODEL.size
            and {p.name for p in folder.iterdir()} == _FILES
            and sum(_check(folder / name) for name in _FILES) == _BIN_SIZE
        )
    except (OSError, SetupError):
        return False


def verify_runner(root: Path) -> bool:
    """Check installed executable and library bytes against the built-in pin."""
    try:
        return managed(root) and _runner_digest(root / "bin") == _BIN_SHA256
    except OSError:
        return False


def verify_install(root: Path) -> bool:
    """Full explicit integrity check, including the large model."""
    try:
        return verify_runner(root) and _digest(root / "model.gguf").hex() == _MODEL.sha256
    except OSError:
        return False


@contextmanager
def _download(asset: _Asset):
    url = asset.base + asset.name
    for _ in range(5):
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.netloc not in {urlsplit(asset.base).netloc, asset.cdn}:
            raise SetupError(f"Unexpected download host for {asset.name}.")
        target = parts.path + ("?" + parts.query if parts.query else "")
        # Do not forward credentials, cookies, or signed query strings to another host.
        with closing(HTTPSConnection(parts.netloc, timeout=60)) as connection:
            connection.request("GET", target, headers={"User-Agent": "AgentDetox model setup"})
            with connection.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308) and response.getheader("Location"):
                    url = urljoin(url, response.getheader("Location"))
                    continue
                if response.status != 200:
                    raise SetupError(f"Download failed for {asset.name} (HTTP {response.status}).")
                yield response
                return
    raise SetupError(f"Too many redirects for {asset.name}.")


def _stage(asset: _Asset, source: Path | None, destination: Path) -> None:
    if source is not None:
        try:
            if _check(source / asset.name) != asset.size:
                raise SetupError(f"Unexpected file size for {asset.name}.")
        except FileNotFoundError:
            raise SetupError(f"Missing {asset.name} in the selected directory.") from None
    digest = hashlib.sha256()
    count = 0
    threshold = 10
    if source is None:
        print(f"Downloading {asset.name} ({asset.size / 2**20:.1f} MiB)", file=sys.stderr, flush=True)
    with (source / asset.name).open("rb") if source is not None else _download(asset) as stream:
        with destination.open("xb") as out:
            while chunk := stream.read(min(1024 * 1024, asset.size - count + 1)):
                count += len(chunk)
                if count > asset.size:
                    raise SetupError(f"File exceeds the expected size for {asset.name}.")
                digest.update(chunk)
                out.write(chunk)
                if source is None and count * 100 >= threshold * asset.size:
                    print(f"{asset.name} {count * 100 // asset.size}%", file=sys.stderr, flush=True)
                    threshold += 10
    if count != asset.size or digest.hexdigest() != asset.sha256:
        raise SetupError(f"File size or SHA-256 mismatch for {asset.name}.")


def _extract(archive: Path, folder: Path) -> None:
    folder.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as bundle:
        if sum(bundle.getinfo(name).file_size for name in _FILES) != _BIN_SIZE:
            raise SetupError("Unexpected runner file sizes.")
        for name in _FILES:
            with bundle.open(name) as member, (folder / name).open("xb") as out:
                shutil.copyfileobj(member, out)


def setup(root: Path, source: Path | None) -> bool:
    """Install to an absent trusted root or verify it in place. Never enable review."""
    try:
        if not root.is_absolute() or ".." in root.parts or root == root.parent:
            raise SetupError("Expected an absolute local installation directory.")
        root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _check(root.parent, directory=True)
        try:
            root.lstat()
        except FileNotFoundError:
            pass
        else:
            if verify_install(root):
                return False
            raise SetupError("Existing installation is unrecognized or damaged. Move it aside before retrying.")
        if source is not None:
            _check(source, directory=True)
        needed = _ARCHIVE.size + _MODEL.size + _BIN_SIZE + 16 * 1024**2
        if shutil.disk_usage(root.parent).free < needed:
            raise SetupError(f"Insufficient disk space. Allow at least {needed / 2**30:.2f} GiB.")
        with tempfile.TemporaryDirectory(dir=root.parent, prefix=".agentdetox-") as tmp:
            archive = Path(tmp) / _ARCHIVE.name
            staged = Path(tmp) / "install"
            staged.mkdir(mode=0o700)
            _stage(_ARCHIVE, source, archive)
            _stage(_MODEL, source, staged / "model.gguf")
            _extract(archive, staged / "bin")
            (staged / MARKER).write_bytes(_marker())
            if not verify_runner(staged):
                raise SetupError("The extracted runner failed verification.")
            # Windows rename fails if a competing installer already published.
            staged.rename(root)
        return True
    except (OSError, HTTPException, ValueError, KeyError, zipfile.BadZipFile):
        raise SetupError("Could not install local review. Check the source, network and directory permissions.") from None
