"""Parse IOS-XE platform PM interface numbers."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_pm_interface_numbers import (
        ShowPlatformPmInterfaceNumbersResultWithNulls,
    )


class InterfaceNumbers(TypedDict, total=False):
    """Port manager identifiers, pointer, and status words."""

    iif_id: int
    gid: int
    slot: int
    unit: int
    slun: int
    hwidb_ptr: str
    status: str
    status2: str
    state: str
    snmp_if_index: int


class ShowPlatformPmInterfaceNumbersResult(TypedDict):
    """Port manager data by interface."""

    interfaces: dict[InterfaceName, InterfaceNumbers]


_ROW = (
    rf"({INTERFACE_NAME})"
    + rf"\s+({NUMBER})" * 5
    + rf"\s+({CELL})" * 4
    + rf"\s+({NUMBER})"
)
_FIELDS = (
    "iif_id",
    "gid",
    "slot",
    "unit",
    "slun",
    "hwidb_ptr",
    "status",
    "status2",
    "state",
    "snmp_if_index",
)


def _row(lines: Lines) -> re.Match[str]:
    if row := lines.client(_ROW):
        return row
    line = lines.rows.popleft()
    # The iif-id is unpadded. Every following column shifts with its width.
    if first := re.match(rf"({INTERFACE_NAME})\s+({NUMBER})", line):
        start = max(14, first.end(1) + 1)
        end = first.start(2) - 2 if first.start(2) >= start + 3 else first.end()
        gaps = (
            start - 1,
            *(end + offset for offset in (1, 6, 11, 16, 21, 36, 47, 58, 69)),
        )
        if row := re.fullmatch(_ROW, sparse_row(line, gaps)):
            return row
    raise ValueError(f"Invalid interface numbers: {line}")


@register(OS.CISCO_IOSXE, "show platform pm interface-numbers")
class ShowPlatformPmInterfaceNumbersParser(
    BaseParser[
        ShowPlatformPmInterfaceNumbersResult,
        "ShowPlatformPmInterfaceNumbersResultWithNulls",
    ]
):
    """Parse platform PM interface numbers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformPmInterfaceNumbersResult:
        """Read PM interface numbers from the CLI output."""
        lines = Lines(output, "show platform pm interface-numbers")
        lines.expect(
            r"interface\s+iif-id\s+gid\s+slot\s+unit\s+slun\s+HWIDB-Ptr\s+status\s+"
            r"status2\s+state\s+snmp-if-index"
        )
        lines.expect("-+")
        interfaces: dict[str, InterfaceNumbers] = {}
        while lines.rows:
            row = _row(lines)
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            entry = InterfaceNumbers()
            for field, value in zip(_FIELDS, row.groups()[1:], strict=True):
                if not is_unset(value):
                    cast(dict, entry)[field] = (
                        value
                        if field in {"hwidb_ptr", "status", "status2", "state"}
                        else int(value)
                    )
            add(interfaces, name, entry, row[0])
        if not interfaces:
            raise ValueError("Missing interface numbers")
        return ShowPlatformPmInterfaceNumbersResult(interfaces=interfaces)
