"""Reuse imports across Windows tool calls. No saved decisions, open store or network listener.

One local, single-client pipe per interpreter, code revision, directory and environment.
A busy pipe means the caller checks for itself, just like a cold start. Only bytes cross
the pipe. Never unpickle a request or accept a client's environment or import path.
"""

from __future__ import annotations

import os
import sys
from importlib import import_module

from .entrypoint import LostReply

win = import_module("_winapi")
# The built-in digest avoids loading OpenSSL in each short-lived client.
digest = import_module("_blake2").blake2s
IDLE_MS = 60_000
MAX_BYTES = 256 * 1024
_LOCAL = 0x8  # PIPE_REJECT_REMOTE_CLIENTS
_NO_IMPERSONATION = 0x100000  # SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS


def _address() -> str:
    # scandir gets size and timestamps in the Windows directory enumeration itself.
    with os.scandir(os.path.dirname(__file__)) as files:
        revision = sorted((f.name, f.stat().st_size, f.stat().st_mtime_ns) for f in files if f.name.endswith(".py"))
    scope = (__file__, sys.executable, os.getcwd(), sorted(os.environ.items()), revision)
    return r"\\.\pipe\agentdetox-" + digest(ascii(scope).encode()).hexdigest()


def _token(pid: int) -> tuple[int, bytes, bytes, int]:
    """Compare logon, user, integrity level and elevation. Git Bash changes its token's
    ModifiedId every launch, even under the very same user and integrity level."""
    c = import_module("ctypes")

    api = c.windll.advapi32
    process = win.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    token = c.c_void_p()
    try:
        if not api.OpenProcessToken(c.c_void_p(process), 8, c.byref(token)):  # TOKEN_QUERY
            raise OSError("Cannot query pipe peer")
        if api.IsTokenRestricted(token):
            raise OSError("Restricted token")

        def info(kind: int):
            data = (c.c_uint32 * 1)() if kind == 20 else (c.c_uint64 * 32)()
            if not api.GetTokenInformation(token, kind, data, c.sizeof(data), c.byref(c.c_ulong())):
                raise OSError("Cannot identify pipe peer")
            return data

        def sid(kind: int) -> bytes:
            data = info(kind)
            pointer = c.c_void_p(data[0])  # SID_AND_ATTRIBUTES.Sid
            return c.string_at(pointer, api.GetLengthSid(pointer))

        # TokenStatistics.AuthenticationId, TokenUser, TokenIntegrityLevel, TokenElevation
        return info(10)[1], sid(1), sid(25), info(20)[0]
    finally:
        if token.value:
            win.CloseHandle(token.value)
        win.CloseHandle(process)


def _verify(pipe: int, *, server: bool) -> None:
    c = import_module("ctypes")

    api = c.windll.kernel32
    peer = api.GetNamedPipeServerProcessId if server else api.GetNamedPipeClientProcessId
    pid = c.c_ulong()
    if not peer(c.c_void_p(pipe), c.byref(pid)) or _token(pid.value) != _token(os.getpid()):
        raise OSError("Different pipe peer")


def _wait(operation, timeout: int) -> None:
    if win.WaitForSingleObject(operation.event, timeout) != win.WAIT_OBJECT_0:
        operation.cancel()
        operation.GetOverlappedResult(True)
        raise TimeoutError
    if operation.GetOverlappedResult(True)[1]:
        raise OSError("Incomplete pipe message")


def _read(pipe: int, timeout: int) -> bytes:
    operation, _ = win.ReadFile(pipe, MAX_BYTES, overlapped=True)
    _wait(operation, timeout)
    return operation.getbuffer()


def _send(pipe: int, message: bytes) -> None:
    operation, _ = win.WriteFile(pipe, message, overlapped=True)
    _wait(operation, 1000)


def _start(address: str) -> None:
    import subprocess

    # Leave the venv executable and project directory free for removal or upgrade.
    # Use only the package root and installed dependencies, never the project's sys.path.
    root = os.path.dirname(os.path.dirname(__file__))
    bootstrap = ("import sys; sys.path.extend(sys.argv[1:3]); "
                 "sys.executable, sys.prefix = sys.argv[3:5]; "
                 "from agentdetox.winhooks import serve; serve(sys.argv[5], sys.argv[6])")
    subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-I", "-S", "-c", bootstrap, root,
                      os.path.join(sys.prefix, "Lib", "site-packages"), sys.executable, sys.prefix,
                      address, os.getcwd()], cwd=sys.base_prefix, env=os.environ.copy(), creationflags=0x08000000,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def request(raw: bytes) -> tuple[int, str, str] | None:
    if not raw or len(raw) > MAX_BYTES or os.environ.get("AGENTDETOX_WARM") == "0":
        return None
    address = _address()
    try:
        pipe = win.CreateFile(address, win.GENERIC_READ | win.GENERIC_WRITE, 0, win.NULL,
                              win.OPEN_EXISTING, win.FILE_FLAG_OVERLAPPED | _NO_IMPERSONATION, win.NULL)
    except FileNotFoundError:
        import json

        event = json.loads(raw)
        if isinstance(event, dict) and event.get("tool_use_id"):
            _start(address)
        return None
    try:
        win.SetNamedPipeHandleState(pipe, win.PIPE_READMODE_MESSAGE, None, None)
        _verify(pipe, server=True)
        if _read(pipe, 1000) != b"ready":
            return None
        _send(pipe, raw)
        try:
            # stdout is JSON or empty. It cannot contain a literal NUL.
            code, out, err = _read(pipe, 45_000).decode().split("\0", 2)
            return int(code), out, err
        except (OSError, ValueError) as error:
            raise LostReply from error
    finally:
        win.CloseHandle(pipe)


def serve(address: str, cwd: str) -> None:
    import contextlib
    import io

    flags = win.PIPE_ACCESS_DUPLEX | win.FILE_FLAG_OVERLAPPED | win.FILE_FLAG_FIRST_PIPE_INSTANCE
    mode = win.PIPE_TYPE_MESSAGE | win.PIPE_READMODE_MESSAGE | _LOCAL
    while True:
        try:
            pipe = win.CreateNamedPipe(address, flags, mode, 1, MAX_BYTES, MAX_BYTES, 0, win.NULL)
        except OSError:
            return  # Another caller started the worker first.
        try:
            from . import context, engine, hooks, integrity, shell

            _wait(win.ConnectNamedPipe(pipe, overlapped=True), IDLE_MS)
            _verify(pipe, server=False)
            with contextlib.chdir(cwd):
                if _address() != address:
                    return
                _send(pipe, b"ready")
                raw = _read(pipe, 1000)
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = hooks.main_hook("claude-code", raw)
                shell._lexed.cache_clear()
                context._parsed.clear()
                integrity._lock_refused = False
            _send(pipe, f"{code}\0{out.getvalue()}\0{err.getvalue()}".encode(errors="replace"))
            del raw, out, err
            # Wait for the client handle to close before creating the next instance.
            with contextlib.suppress(BrokenPipeError):
                _read(pipe, 1000)
            if engine._NLI_INSTANCE:
                return  # Do not turn an optional synchronous check into a resident model.
        except (OSError, ValueError):
            return
        finally:
            win.CloseHandle(pipe)
