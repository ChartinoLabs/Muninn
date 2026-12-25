"""Parser for 'show nat64 timeouts' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    FLAG,
    NUMBER,
    continuation,
    flags,
    insert,
    match_row,
    missing,
    table_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_timeouts import ShowNat64TimeoutsResultWithNulls


TimeoutName = Annotated[
    str, SchemaDoc("NAT64 timeout name, such as 'all flows' or 'udp'.")
]


class Timeout(TypedDict):
    """Timeout duration and configuration flags."""

    seconds: NotRequired[int | str]
    cli_configured: NotRequired[bool | str]
    uses_all: NotRequired[bool | str]


class ShowNat64TimeoutsResult(TypedDict):
    """Timeouts keyed by flow type."""

    timeouts: dict[TimeoutName, Timeout]


_FLOW = re.compile(r"\S+(?: flows)?")
_VALUES = re.compile(rf"({NUMBER}|(?i:never))\s+({FLAG})\s+({FLAG})")


@register(OS.CISCO_IOSXE, "show nat64 timeouts")
class ShowNat64TimeoutsParser(
    BaseParser[ShowNat64TimeoutsResult, "ShowNat64TimeoutsResultWithNulls"]
):
    """Parse 'show nat64 timeouts' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64TimeoutsResult:
        """Pair each flow type with its timeout and configuration flags."""
        lines = table_lines(output, "NAT64 Timeout", "Seconds CLI Cfg Uses 'All'")
        timeouts: dict[str, Timeout] = {}
        for name in lines:
            match_row(_FLOW, name)
            values = continuation(lines, name, _VALUES)
            entry = Timeout(**flags(cli_configured=values[2], uses_all=values[3]))
            seconds = values[1]
            if not missing(seconds):
                entry["seconds"] = int(seconds) if seconds.isdecimal() else seconds
            insert(timeouts, name, entry, name)
        if not timeouts:
            raise ValueError("No NAT64 timeouts found")
        return ShowNat64TimeoutsResult(timeouts=timeouts)
