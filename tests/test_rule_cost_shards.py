"""Keep the full scan and write workloads intact when CI splits them."""

from collections import Counter
from itertools import chain

import pytest

from bench import rule_cost


@pytest.mark.parametrize("options", [[], ["--quick"]])
def test_shards_cover_every_occurrence_and_kind(monkeypatch, options):
    def workloads(*extra):
        calls = []

        def capture(fragments, kinds=rule_cost.KINDS):
            calls.append((fragments, kinds))
            return []

        monkeypatch.setattr(rule_cost, "superlinear", capture)
        assert rule_cost.main([*options, *extra]) == 0
        (scans, kinds), (writes, write_kinds) = calls
        assert kinds == ("memory", "skill", "config", "shell")
        assert write_kinds == ("write",)
        return scans, writes

    full = workloads()
    assert workloads("--shard", "1", "1") == full
    shards = [workloads("--shard", str(i), "5") for i in range(1, 6)]
    for expected, parts in zip(full, zip(*shards, strict=True), strict=True):
        assert Counter(chain.from_iterable(parts)) == Counter(expected)
        assert max(map(len, parts)) - min(map(len, parts)) <= 1
        assert all(part == expected[i::5] for i, part in enumerate(parts))


@pytest.mark.parametrize("index, count", [(0, 5), (-1, 3), (1, 0), (3, 2), (1, len(rule_cost.FRAGMENTS) + 1)])
def test_reject_invalid_or_empty_shards(index, count, capsys):
    with pytest.raises(SystemExit) as error:
        rule_cost.main(["--quick", "--shard", str(index), str(count)])
    assert error.value.code == 2
    assert "--shard requires" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["memory", "write"])
def test_shard_rechecks_and_fails_on_a_slow_rule(monkeypatch, capsys, kind):
    calls = Counter()

    def cost(text, scan):
        assert text.startswith("b")
        calls[scan, len(text)] += 1
        return 1.0 if scan == kind and len(text) == rule_cost.LARGE else 0.1

    monkeypatch.setattr(rule_cost, "FRAGMENTS", ["a", "b"])
    monkeypatch.setattr(rule_cost, "cost", cost)
    assert rule_cost.main(["--quick", "--shard", "2", "2"]) == 1
    assert calls[kind, rule_cost.LARGE] == calls[kind, rule_cost.SMALL] == 3
    out = capsys.readouterr().out
    assert "Shard 2/2 | whole-file fragments 1 x 4 kinds | write comparisons 1" in out
    assert "superlinear: 1" in out and f"{kind:7} 'b'" in out
