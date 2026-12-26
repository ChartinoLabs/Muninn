"""Parse the IOS-XE tunnel protocol allocation report."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._switching import interface_key
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_counters_protocol_status import (
        ShowInterfacesCountersProtocolStatusResultWithNulls,
    )

_ROW = re.compile(rf"({INTERFACE_NAME}):\s*(.+)")


class ShowInterfacesCountersProtocolStatusResult(TypedDict):
    """Protocols allocated to each tunnel interface."""

    protocols_allocated: dict[InterfaceName, list[str]]


@register(
    OS.CISCO_IOSXE,
    r"show interfaces (?P<tunnel>tu(?:nnel)? ?\d+) counters protocol status",
    doc_template="show interfaces <tunnel> counters protocol status",
)
class ShowInterfacesCountersProtocolStatusParser(
    BaseParser[
        ShowInterfacesCountersProtocolStatusResult,
        "ShowInterfacesCountersProtocolStatusResultWithNulls",
    ]
):
    """Parse 'show interfaces <tunnel> counters protocol status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesCountersProtocolStatusResult:
        """Keep protocol names in the printed order."""
        lines = cli_lines(output)
        if not lines or lines[0] != "Protocols allocated:":
            raise ValueError(f"Expected protocol allocation heading: {lines[:1]}")
        allocated: dict[str, list[str]] = {}
        for line in lines[1:]:
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid protocol allocation: {line}")
            name = interface_key(match, allocated)
            protocols = [value.strip() for value in match[2].split(",")]
            if not all(protocols):
                raise ValueError(f"Missing protocol: {line}")
            allocated[name] = [p for p in protocols if not is_unset(p)]
        if not allocated:
            raise ValueError("Missing tunnel protocol allocations")
        return {"protocols_allocated": allocated}
