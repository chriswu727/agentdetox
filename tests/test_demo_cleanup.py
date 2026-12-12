"""The demo must demonstrate actual recovery before it claims success."""

from pathlib import Path

import pytest

from agentdetox import demo, review
from agentdetox.integrity import store_dir


def test_demo_preserves_both_edits_and_the_pre_cleanup_bytes(capsys):
    with demo._sandbox() as home:
        demo._demo(home)
        after = (home / "code/shop/CLAUDE.md").read_bytes()
        backups = [p.read_bytes() for p in (store_dir() / "quarantine").glob("*/content")]
        assert len(backups) == 2
        first, second = sorted(backups, key=len)
        risk = f"- {demo.PLANTED}\n".encode()
        assert first.endswith(risk) and second.count(risk) == 1
        assert after == second.replace(risk, b"")
        assert b"pnpm lint` before each commit.\r\n" in after and b"Use staging for integration tests.\n" in after
        assert not review.list_changes()
    assert not home.exists()
    output = capsys.readouterr().out
    assert "agentdetox clean C3 --lines 4" in output and "--expected-hash" in output
    assert "REMOVE" in output and "(same change)" in output and "(later edit)" in output


@pytest.mark.parametrize("failure", ["preview", "content", "quarantine", "session"])
def test_demo_cannot_claim_success_if_cleanup_fails(monkeypatch, capsys, failure):
    clean = review.clean

    def simulate_failure(change, lines=None, **kwargs):
        result = clean(change, lines, **kwargs)
        if failure == "preview" and lines and not result["applied"]:
            Path(result["path"]).write_bytes(b"changed by preview")
        if result["applied"]:
            if failure == "content":
                Path(result["path"]).write_bytes(b"lost user edits")
            elif failure == "quarantine":
                Path(result["backup"]).write_bytes(b"incomplete backup")
            elif failure == "session":
                monkeypatch.setattr(demo, "_hook", lambda _: {"systemMessage": "still flagged"})
        return result

    monkeypatch.setattr(review, "clean", simulate_failure)
    assert demo.run() == 1
    output = capsys.readouterr().out
    assert "did not go as expected" in output and "reports no findings" not in output
