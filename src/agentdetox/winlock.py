"""Wait for byte zero of an already open store lock, only on Windows contention."""

from __future__ import annotations

import contextlib
import math
import time
from collections.abc import Iterator
from ctypes import POINTER, Structure, byref, c_size_t, c_void_p
from ctypes.wintypes import BOOL, DWORD, HANDLE
from importlib import import_module

win = import_module("_winapi")
crt = import_module("msvcrt")
c = import_module("ctypes")
kernel = c.WinDLL("kernel32", use_last_error=True)


class _Overlapped(Structure):
    _fields_ = [("Internal", c_size_t), ("InternalHigh", c_size_t),
                ("Offset", DWORD), ("OffsetHigh", DWORD), ("hEvent", HANDLE)]


_op = POINTER(_Overlapped)
kernel.ReOpenFile.argtypes = [HANDLE, DWORD, DWORD, DWORD]
kernel.ReOpenFile.restype = HANDLE
kernel.LockFileEx.argtypes = [HANDLE, DWORD, DWORD, DWORD, DWORD, _op]
kernel.UnlockFileEx.argtypes = [HANDLE, DWORD, DWORD, DWORD, _op]
kernel.GetOverlappedResultEx.argtypes = [HANDLE, _op, POINTER(DWORD), DWORD, BOOL]
kernel.CancelIoEx.argtypes = [HANDLE, _op]

_SHARE_READ_WRITE = 0x03
_EXCLUSIVE = 0x02
_IO_INCOMPLETE = 996


def _finish(handle: int, op: _Overlapped, deadline: float | None) -> bool:
    # This private handle has only one outstanding operation, so the handle
    # itself signals completion. Never share it with the original descriptor.
    while True:
        ms = win.INFINITE
        if deadline is not None:
            ms = min(math.ceil((deadline - time.perf_counter()) * 1000), win.INFINITE - 1)
            if ms <= 0:
                return False
        if kernel.GetOverlappedResultEx(handle, byref(op), byref(DWORD()), ms, False):
            return True
        error = c.get_last_error()
        if error not in (win.WAIT_TIMEOUT, _IO_INCOMPLETE):
            raise c.WinError(error)
        # Windows can report a timeout before the high-resolution deadline.
        # Wait out the remainder on this request, keeping our queue position.


def _unlock(handle: int) -> None:
    op = _Overlapped()
    if not kernel.UnlockFileEx(handle, 0, 1, 0, byref(op)):
        error = c.get_last_error()
        if error != win.ERROR_IO_PENDING:
            raise c.WinError(error)
        _finish(handle, op, None)


def _cancel(handle: int, op: _Overlapped) -> None:
    # CancelIoEx only requests cancellation. Even ERROR_NOT_FOUND can mean
    # the lock just arrived. Drain before freeing op and release a late grant.
    kernel.CancelIoEx(handle, byref(op))
    try:
        if _finish(handle, op, None):
            _unlock(handle)
    except OSError as exc:
        if getattr(exc, "winerror", None) != win.ERROR_OPERATION_ABORTED:
            raise


def _acquire(handle: int, deadline: float) -> bool:
    if time.perf_counter() >= deadline:
        return False
    op = _Overlapped()
    settled = False
    try:
        # Include submission in the cleanup guard. Python can deliver a
        # KeyboardInterrupt as soon as LockFileEx returns with pending I/O.
        if kernel.LockFileEx(handle, _EXCLUSIVE, 0, 1, 0, byref(op)):
            settled = True
            return True
        error = c.get_last_error()
        if error != win.ERROR_IO_PENDING:
            settled = True
            raise c.WinError(error)
        settled = _finish(handle, op, deadline)
        return settled
    finally:
        if not settled:
            _cancel(handle, op)


@contextlib.contextmanager
def wait_for_lock(fd: int, deadline: float) -> Iterator[bool]:
    """Queue one exclusive request on the same file and byte as msvcrt.locking."""
    handle = kernel.ReOpenFile(crt.get_osfhandle(fd), win.GENERIC_READ | win.GENERIC_WRITE,
                               _SHARE_READ_WRITE, win.FILE_FLAG_OVERLAPPED)
    if handle == c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        acquired = _acquire(handle, deadline)
        try:
            yield acquired
        finally:
            if acquired:
                _unlock(handle)
    finally:
        win.CloseHandle(handle)
