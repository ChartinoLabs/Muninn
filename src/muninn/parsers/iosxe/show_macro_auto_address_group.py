"""Parse IOS-XE show macro auto address-group output."""

import re
from collections.abc import Iterator
from itertools import islice
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, report_rows
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macro_auto_address_group import (
        ShowMacroAutoAddressGroupResultWithNulls,
    )

GroupName = Annotated[str, SchemaDoc("Auto Smartports MAC address group name.")]


class AddressGroup(TypedDict):
    """MAC addresses in one Auto Smartports group."""

    mac_addresses: list[str]


class ShowMacroAutoAddressGroupResult(TypedDict):
    """Address groups keyed by the printed group name."""

    address_groups: dict[GroupName, AddressGroup]


_COMMAND = r"show macro auto address-group (?P<group_name>[^\s|]+)"


def _member(row: str, rows: Iterator[str], header: re.Match[str]) -> re.Match[str]:
    """Keep a long group name with its address and reject data in the OUI column."""
    mac_start = header.start(2)
    if re.fullmatch(rf"\S{{{header.start(1)},}}", row):
        mac_start += len(row) + 1
        row += "\n" + next(rows, "").rstrip()
    member = re.fullmatch(rf"(\S+)\s+(?:{PLACEHOLDER}\s+)?({MAC_ADDRESS})", row)
    if not member or member.start(2) < mac_start:
        raise ValueError(f"Invalid MAC address group row: {row}")
    return member


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show macro auto address-group <group-name>",
)
class ShowMacroAutoAddressGroupParser(
    BaseParser[
        ShowMacroAutoAddressGroupResult, "ShowMacroAutoAddressGroupResultWithNulls"
    ]
):
    """Parse MAC address group membership."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacroAutoAddressGroupResult:
        """Collect MAC addresses without overwriting repeated group names."""
        rows = iter(report_rows(output, _COMMAND))
        lines = Lines("\n".join(islice(rows, 3)))
        lines.expect("MAC Address Group Configuration:")
        header = lines.expect(r"Group Name\s+(OUI)\s+(MAC ADDRESS)")
        lines.expect(SEPARATOR_DASH)
        groups: dict[str, AddressGroup] = {}
        for line in rows:
            row = _member(line.strip(), rows, header)
            group = groups.setdefault(row[1], AddressGroup(mac_addresses=[]))
            if row[2] in group["mac_addresses"]:
                raise ValueError(f"Duplicate MAC address in group: {row[0]}")
            group["mac_addresses"].append(row[2])
        if not groups:
            raise ValueError("No MAC address group entries found")
        return {"address_groups": groups}
