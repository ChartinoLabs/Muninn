"""Parse Huawei VRP 'virtual-cable-test' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.virtual_cable_test import (
        VirtualCableTestResultWithNulls,
    )

PairName = Annotated[str, SchemaDoc("Cable pair letter.")]


class Pair(TypedDict, total=False):
    """Reported length and diagnostic state."""

    length: str
    state: str


class VirtualCableTestResult(TypedDict):
    """Cable diagnostics by pair."""

    pairs: dict[PairName, Pair]


_MESSAGES = {
    "Warning: The command will stop service for a while. Continue? [Y/N]:Y",
    "Info: This operation may take a few seconds. Please wait for a moment..done.",
    "Info: The test result is only for reference.",
}


@register(OS.HUAWEI_VRP, "virtual-cable-test")
class VirtualCableTestParser(
    BaseParser[VirtualCableTestResult, "VirtualCableTestResultWithNulls"]
):
    """Parse 'virtual-cable-test'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> VirtualCableTestResult:
        """Read the reported virtual cable test data."""
        pairs: dict[str, Pair] = {}
        seen: set[tuple[str, str]] = set()
        for line in lines(output):
            if line in _MESSAGES:
                continue
            match = re.fullmatch(r"Pair (\S+) (length|state):\s*(.+)", line)
            if not match or (match[1], match[2]) in seen:
                raise ValueError(f"Invalid or repeated pair field: {line}")
            name, key, value = match.groups()
            seen.add((name, key))
            if populated(value):
                entry = pairs.setdefault(name, {})
                if key == "length":
                    entry["length"] = value
                else:
                    entry["state"] = value
        if not pairs:
            raise ValueError("No cable diagnostics")
        return {"pairs": pairs}
