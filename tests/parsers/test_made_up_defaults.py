"""Parsers must not invent a value for something the device did not print.

Every fixture is parsed again with one line removed at a time. A field read from
that line should disappear; if it turns into ``0``, ``""``, ``False`` or a
placeholder instead, users can't tell it from a value the device reported.

``made_up_defaults.json`` lists the fields that already do this. Remove entries as
parsers are fixed. Only add one if the value is correct when the line is missing.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from conftest import discover_test_cases

if TYPE_CHECKING:
    from collections.abc import Iterator

    from muninn.parser import BaseParser
    from muninn.runtime import Muninn

_KNOWN = Path(__file__).with_name("made_up_defaults.json")
# Keeps the test fast on long tables.
_MAX_LINES = 100
_PLACEHOLDERS = {"", "0.0.0.0", "n/a", "none", "null", "unknown"}  # noqa: S104


def _flatten(value: object, path: tuple[object, ...] = ()) -> Iterator[tuple]:
    """Yield the path and value of every item, with ``...`` for dicts and lists."""
    if isinstance(value, (dict, list)):
        yield path, ...
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for key, item in items:
            yield from _flatten(item, (*path, key))
    else:
        yield path, value


def _is_made_up(old: object, new: object, removed: str) -> bool:
    if isinstance(old, bool):
        return old and new is False
    # A total that merely changes was counted, not read from the removed line.
    if old == new or str(old) not in removed:
        return False
    return new in (0, None) or str(new).lower() in _PLACEHOLDERS


def made_up_fields(parser: type[BaseParser[object, object]], output: str) -> set[str]:
    """Return fields that get a made-up value when their line is missing."""
    original = dict(_flatten(parser.parse(output)))
    entries = {path for path, value in original.items() if value is ...}
    lines = output.splitlines()
    found = set()
    tried = {""}
    for index, removed in enumerate(lines):
        # Rows that differ only in their numbers take the same path: try one.
        shape = re.sub(r"\d+", "0", removed.strip())
        if shape in tried:
            continue
        if len(tried) > _MAX_LINES:
            break
        tried.add(shape)
        try:
            result = dict(
                _flatten(parser.parse("\n".join(lines[:index] + lines[index + 1 :])))
            )
        except Exception:  # noqa: S112 - refusing incomplete output is fine
            continue
        # Without its heading, an entry's lines would be read into the one before.
        if not entries <= result.keys():
            continue
        found |= {
            str(path[-1])
            for path, new in result.items()
            # Removing a row shifts the list items after it.
            if path in original
            and not (path and isinstance(path[-1], int))
            and _is_made_up(original[path], new, removed)
        }
    return found


@pytest.mark.no_cover  # tracing makes this three times slower
def test_no_new_made_up_defaults(runtime: Muninn) -> None:
    """Only the listed fields may have a made-up value."""
    found = defaultdict(set)
    for os_name, command, case in discover_test_cases():
        (candidate,) = runtime.registry.get_parser_candidates(os_name, command)
        parser = candidate.parser_cls
        found[parser.__module__.removeprefix("muninn.parsers.")] |= made_up_fields(
            parser, (case / "input.txt").read_text()
        )
    actual = {module: sorted(fields) for module, fields in found.items() if fields}
    assert actual == json.loads(_KNOWN.read_text())
