from __future__ import annotations

import sys


class LostReply(Exception):
    """The helper received the event. Replaying it could repeat a write or model call."""


def _utf8_output() -> None:
    # Memory is often Chinese or other non-Latin text. Windows encodes piped output (an
    # agent running `agentdetox status`) as cp1252 and would crash on it; agents read UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if (getattr(stream, "encoding", None) or "").lower().replace("-", "") != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--version"]:
        from . import __version__

        print(f"agentdetox {__version__}")
        return 0
    if len(args) == 2 and args[0] == "hook" and args[1] in ("claude-code", "codex", "cursor"):
        _utf8_output()
        raw = sys.stdin.buffer.read()
        if sys.platform == "win32" and args[1] == "claude-code":
            try:
                from . import winhooks

                reply = winhooks.request(raw)
            except LostReply:
                from .hooks import main_hook

                return main_hook(args[1], raw, lost_reply=True)
            except Exception:  # noqa: BLE001 - not delivered, run the hook locally
                reply = None
            if reply is not None:
                code, out, err = reply
                sys.stdout.write(out)
                sys.stderr.write(err)
                return code
        from .hooks import main_hook

        return main_hook(args[1], raw)
    from .cli import main as cli_main

    return cli_main(args)
