"""Parse IOS-XE platform host access table."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_host_access_table import (
        ShowPlatformHostAccessTableResultWithNulls,
    )


SourceMac = Annotated[str, SchemaDoc("Source MAC address.")]


class HostAccess(TypedDict):
    """Access policy for a source on one VLAN."""

    access_mode: NotRequired[str]
    feature: NotRequired[str]
    type: NotRequired[str]


class ShowPlatformHostAccessTableResult(TypedDict):
    """Interface policy and per-host exceptions."""

    interface: str
    current_feature: NotRequired[str]
    sources: dict[SourceMac, dict[VlanId, HostAccess]]
    default_access_mode: NotRequired[str]


@register(
    OS.CISCO_IOSXE,
    rf"show platform host-access-table (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform host-access-table <interface>",
)
class ShowPlatformHostAccessTableParser(
    BaseParser[
        ShowPlatformHostAccessTableResult, "ShowPlatformHostAccessTableResultWithNulls"
    ]
):
    """Parse platform host access table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHostAccessTableResult:
        """Read host access table from the CLI output."""
        lines = Lines(
            output, rf"sh(?:ow)? platform host-access-table {INTERFACE_ARGUMENT}"
        )
        name = lines.expect(rf"Host Access Table for ({INTERFACE_NAME})")[1]
        result = ShowPlatformHostAccessTableResult(
            interface=canonical_interface_name(name, os=OS.CISCO_IOSXE), sources={}
        )
        lines.expect("=+")
        if feature := lines.value(r"Current feature:\s*(.+)"):
            result["current_feature"] = feature
        lines.expect(r"Source Address\s+vlan\s+Access Mode\s+feature\s+type")
        lines.expect("-+")
        pattern = rf"({MAC_ADDRESS})\s+(\d+)\s+({CELL})\s+({CELL})\s+({CELL})"
        while lines.rows and not re.match(r"Default\s", lines.next_line):
            line = lines.rows.popleft()
            row = re.fullmatch(pattern, sparse_row(line, (19, 29, 46, 57)))
            if not row:
                raise ValueError(f"Invalid host access row: {line}")
            entry = HostAccess()
            if not is_unset(row[3]):
                entry["access_mode"] = row[3]
            if not is_unset(row[4]):
                entry["feature"] = row[4]
            if not is_unset(row[5]):
                entry["type"] = row[5]
            add(result["sources"].setdefault(row[1], {}), row[2], entry, line)
        if default := lines.value(r"Default\s+(.+)"):
            result["default_access_mode"] = default
        lines.finish()
        if not result["sources"] and "default_access_mode" not in result:
            raise ValueError("Missing host access policy")
        return result
