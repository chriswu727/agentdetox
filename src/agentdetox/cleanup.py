"""Explicit removal of added lines, preserving unselected bytes and later edits."""

from __future__ import annotations

import difflib
import re
from collections import Counter
from dataclasses import dataclass

from .integrity import StoreError

MAX_BYTES = 1_000_000
MAX_LINES = 10_000


@dataclass
class Plan:
    added: dict[int, bytes]
    positions: dict[int, int]  # recorded -> current, only where the line can be safely selected
    selected: list[int]
    current_lines: list[int]
    content: bytes


def text_lines(data: bytes) -> list[bytes]:
    if len(data) > MAX_BYTES:
        raise StoreError('Selective cleanup supports files up to 1 MB; inspect this file manually')
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        raise StoreError('Selective cleanup requires UTF-8 text; no file was changed') from None
    if b'\0' in data:
        raise StoreError('Selective cleanup does not support binary content')
    # Split on LF only: bytes.splitlines also treats lone CR as a line boundary.
    lines = data.split(b'\n')
    lines = [line + b'\n' for line in lines[:-1]] + ([lines[-1]] if lines[-1] else [])
    if len(lines) > MAX_LINES:
        raise StoreError('Selective cleanup supports at most 10000 lines; inspect this file manually')
    return lines


def selection(value: str, limit: int) -> list[int]:
    chosen: set[int] = set()
    for part in value.split(','):
        if not re.fullmatch(r'[1-9][0-9]*(?:-[1-9][0-9]*)?', part):
            raise ValueError('Use added line numbers such as --lines 3,5-7')
        ends = [int(n) for n in part.split('-')]
        first, last = ends[0], ends[-1]
        if not 1 <= first <= last <= limit:
            raise ValueError(f'Line selection must be within 1-{limit}, in ascending ranges')
        chosen.update(range(first, last + 1))
    return sorted(chosen)


def plan(before: bytes, after: bytes, current: bytes, lines: str | None = None) -> Plan:
    old, recorded, now = (text_lines(data) for data in (before, after, current))
    # Comparing line by line is quadratic in repeated lines. The two cases that need no
    # comparison (nothing before; the file still is the recorded version) are answered
    # directly, which is every cleanup of a library file.
    if not old:
        added = {j + 1: line for j, line in enumerate(recorded)}
    else:
        added = {j + 1: recorded[j]
                 for tag, _, _, start, end in difflib.SequenceMatcher(None, old, recorded, autojunk=False).get_opcodes()
                 if tag in ('insert', 'replace') for j in range(start, end)}
    selected = selection(lines, len(recorded)) if lines is not None else []
    if any(n not in added for n in selected):
        raise ValueError('Select only lines added or replaced by this change; existing lines cannot be removed')
    if current == after:
        # Two identical blocks can trade places without changing the file's bytes.
        # A line shared with an older block must not be silently deleted in its
        # place. Adjacent copies are equivalent because removing either gives the
        # same bytes. Explicit choices among entirely new lines remain supported.
        positions = {n: n for n in added}
        if old:
            existing = {line for j, line in enumerate(recorded, 1) if j not in added}
            blocks = Counter(line for i, line in enumerate(recorded) if not i or recorded[i - 1] != line)
            positions = {n: n for n, line in added.items() if line not in existing or blocks[line] == 1}
            if any(n not in positions for n in selected):
                raise StoreError('A selected line also occurs in a pre-existing block; inspect it manually')
    else:
        mapping = {i + 1: j + 1 for block in difflib.SequenceMatcher(None, recorded, now, autojunk=False).get_matching_blocks()
                   for i, j in zip(range(block.a, block.a + block.size), range(block.b, block.b + block.size))}
        if any(n not in mapping for n in selected):
            raise StoreError('Selected lines were edited or removed later; inspect the current file and latest change')
        # The list, preview and write must agree on which lines can still be identified.
        then_count, now_count = Counter(recorded), Counter(now)
        positions = {n: mapping[n] for n, line in added.items()
                     if n in mapping and then_count[line] == now_count[line] == 1}
        if any(n not in positions for n in selected):
            raise StoreError('Selected lines have ambiguous repeated matches; inspect the current file manually')
    removed = {positions[n] for n in selected}
    content = b''.join(line for n, line in enumerate(now, 1) if n not in removed)
    return Plan(added, positions, selected, sorted(removed), content)
